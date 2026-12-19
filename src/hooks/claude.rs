use crate::hooks::{
    format_static_unread_notice, is_direct_apo_tool, is_lazy_apo_call, lazy_upsert,
    query_check_and_latch, resolve_hook_session_identity,
};
use crate::watch::client::{WATCH_COLD_UPSERT_TIMEOUT, WATCH_IO_TIMEOUT};
use serde_json::{json, Value};
use std::path::Path;

/// Process a Claude Code hook event strictly fail-open (always returns valid JSON, `{}` on any failure).
pub fn handle_claude_hook(
    sock_path: &Path,
    explicit_event: Option<&str>,
    stdin_raw: &str,
) -> Value {
    let Ok(input) = serde_json::from_str::<Value>(stdin_raw) else {
        return json!({});
    };

    let event = explicit_event
        .or_else(|| input.get("hook_event_name").and_then(|v| v.as_str()))
        .or_else(|| input.get("event").and_then(|v| v.as_str()))
        .unwrap_or("");

    let Some(session_id) = input
        .get("session_id")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    else {
        return json!({});
    };

    let cwd = input.get("cwd").and_then(|v| v.as_str());
    let (eff_runtime, eff_sess_id, preferred_override) =
        resolve_hook_session_identity("claude", session_id);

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
                    "hookSpecificOutput": {
                        "hookEventName": "SessionStart",
                        "additionalContext": format_static_unread_notice(unread),
                    }
                })
            } else {
                json!({})
            }
        }

        "PreToolUse" => {
            let tool_name = input
                .get("tool_name")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let tool_input = input.get("tool_input").cloned().unwrap_or_else(|| json!({}));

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

            let mut updated = if tool_input.is_object() {
                tool_input
            } else {
                json!({})
            };

            if lazy {
                let args_key = if updated.get("Arguments").is_some() {
                    "Arguments"
                } else if updated.get("arguments").is_some() {
                    "arguments"
                } else {
                    "Arguments"
                };
                let mut inner = updated
                    .get(args_key)
                    .and_then(|v| v.as_object())
                    .cloned()
                    .unwrap_or_default();
                inner.insert("agent_id".to_string(), json!(agent_id));
                inner.insert("session_secret".to_string(), json!(session_secret));
                if let Some(obj) = updated.as_object_mut() {
                    obj.insert(args_key.to_string(), Value::Object(inner));
                }
            } else if let Some(obj) = updated.as_object_mut() {
                obj.insert("agent_id".to_string(), json!(agent_id));
                obj.insert("session_secret".to_string(), json!(session_secret));
            }

            json!({
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "allow",
                    "updatedInput": updated,
                }
            })
        }

        "Stop" => {
            let stop_hook_active = input
                .get("stop_hook_active")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);

            // Item 5: Check Stop guard BEFORE any watch.sock RPC!
            if stop_hook_active {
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
                    "decision": "block",
                    "reason": format_static_unread_notice(unread),
                })
            } else {
                json!({})
            }
        }

        _ => json!({}),
    }
}
