use crate::hooks::{
    format_static_unread_notice, is_direct_apo_tool, is_lazy_apo_call, lazy_upsert,
    query_check_and_latch, resolve_hook_session_identity,
};
use crate::watch::client::{WATCH_COLD_UPSERT_TIMEOUT, WATCH_IO_TIMEOUT};
use serde_json::{json, Value};
use std::path::Path;

/// Process an Antigravity hook event strictly fail-open (always returns valid JSON, `{}` on any failure).
pub fn handle_antigravity_hook(
    sock_path: &Path,
    explicit_event: Option<&str>,
    stdin_raw: &str,
) -> Value {
    let Ok(input) = serde_json::from_str::<Value>(stdin_raw) else {
        return json!({});
    };

    let event = explicit_event
        .or_else(|| input.get("hookEventName").and_then(|v| v.as_str()))
        .or_else(|| input.get("hook_event_name").and_then(|v| v.as_str()))
        .or_else(|| input.get("event").and_then(|v| v.as_str()))
        .unwrap_or("");

    let Some(conv_id) = input
        .get("conversationId")
        .or_else(|| input.get("conversation_id"))
        .or_else(|| input.get("session_id"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    else {
        return json!({});
    };

    let cwd = input
        .get("cwd")
        .or_else(|| input.get("workspaceRoot"))
        .and_then(|v| v.as_str());
    let (eff_runtime, eff_sess_id, preferred_override) =
        resolve_hook_session_identity("antigravity", conv_id);

    match event {
        "SessionStart" => {
            // Item 13: throttle_secs=1 allows stale cached credentials to refresh asynchronously.
            if lazy_upsert(
                sock_path,
                &eff_runtime,
                &eff_sess_id,
                cwd,
                preferred_override.as_deref(),
                1,
                WATCH_COLD_UPSERT_TIMEOUT,
            )
            .is_none()
            {
                return json!({});
            }
            let Some((unread, _)) =
                query_check_and_latch(sock_path, &eff_runtime, &eff_sess_id, false)
            else {
                return json!({});
            };
            if unread > 0 {
                json!({
                    "injectSteps": [
                        {
                            "systemMessage": {
                                "systemMessage": format_static_unread_notice(unread)
                            }
                        }
                    ]
                })
            } else {
                json!({})
            }
        }

        "PreToolUse" => {
            let tool_call = input.get("toolCall").or_else(|| input.get("tool_call"));
            let tool_name = tool_call
                .and_then(|tc| tc.get("name"))
                .or_else(|| input.get("toolName"))
                .or_else(|| input.get("tool_name"))
                .or_else(|| input.get("tool"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let tool_input = tool_call
                .and_then(|tc| tc.get("args").or_else(|| tc.get("arguments")))
                .or_else(|| input.get("toolInput"))
                .or_else(|| input.get("tool_input"))
                .or_else(|| input.get("arguments"))
                .cloned()
                .unwrap_or_else(|| json!({}));

            let lazy = is_lazy_apo_call(tool_name, &tool_input);
            let direct = is_direct_apo_tool(tool_name);
            if !direct && !lazy {
                return json!({});
            }

            let Some((agent_id, session_secret)) = lazy_upsert(
                sock_path,
                &eff_runtime,
                &eff_sess_id,
                cwd,
                preferred_override.as_deref(),
                30,
                WATCH_COLD_UPSERT_TIMEOUT,
            ) else {
                return json!({});
            };

            if lazy {
                // Antigravity `overwrite` is shallow (RFC-0001 Section 6.2), so replace the full
                // `Arguments` object preserving all existing keys plus `agent_id` & `session_secret`.
                let args_key = if tool_input.get("Arguments").is_some() {
                    "Arguments"
                } else if tool_input.get("arguments").is_some() {
                    "arguments"
                } else {
                    "Arguments"
                };
                let mut inner = tool_input
                    .get(args_key)
                    .and_then(|v| v.as_object())
                    .cloned()
                    .unwrap_or_default();
                inner.insert("agent_id".to_string(), json!(agent_id));
                inner.insert("session_secret".to_string(), json!(session_secret));
                let mut overwrite = serde_json::Map::new();
                overwrite.insert(args_key.to_string(), Value::Object(inner));
                json!({
                    "decision": "allow",
                    "overwrite": Value::Object(overwrite)
                })
            } else {
                json!({
                    "decision": "allow",
                    "overwrite": {
                        "agent_id": agent_id,
                        "session_secret": session_secret,
                    }
                })
            }
        }

        "Stop" => {
            // Item 5: Strictly check Stop guards BEFORE any watch.sock RPC so USER_CANCELED /
            // Ctrl+C / non-idle / continuationActive returns immediately with zero IPC!
            let termination_reason = input
                .get("terminationReason")
                .or_else(|| input.get("termination_reason"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let fully_idle = input
                .get("fullyIdle")
                .or_else(|| input.get("fully_idle"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let continuation_active = input
                .get("continuationActive")
                .or_else(|| input.get("continuation_active"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);

            if termination_reason != "NO_TOOL_CALL" || !fully_idle || continuation_active {
                return json!({});
            }

            // Refresh git_branch & last_seen_at throttled to >=30s (strictly 100ms fail-open on Stop)
            let _ = lazy_upsert(
                sock_path,
                &eff_runtime,
                &eff_sess_id,
                cwd,
                preferred_override.as_deref(),
                30,
                WATCH_IO_TIMEOUT,
            );

            let Some((unread, should_nudge)) =
                query_check_and_latch(sock_path, &eff_runtime, &eff_sess_id, true)
            else {
                return json!({});
            };

            if should_nudge && unread > 0 {
                json!({
                    "decision": "continue",
                    "reason": format_static_unread_notice(unread),
                })
            } else {
                json!({})
            }
        }

        _ => json!({}),
    }
}
