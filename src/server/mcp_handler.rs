use crate::crypto::normalize_public_authority;
use crate::db::models::{ApoError, ContactPeerInfo, Host, TraceUsageInput};
use crate::policy::{frame_untrusted_message, parse_address, Tier};
use crate::server::ui::dispatch_approval_webhook;
use crate::server::AppState;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::Arc;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    #[serde(default)]
    pub id: Option<Value>,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

/// JSON-RPC 2.0 response. Always serializes `"id"` (including `"id": null` when `id` is `None`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: String,
    pub id: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcError {
    pub code: i64,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

impl JsonRpcResponse {
    pub fn ok(id: Option<Value>, result: Value) -> Self {
        Self {
            jsonrpc: "2.0".to_string(),
            id,
            result: Some(result),
            error: None,
        }
    }

    pub fn err(id: Option<Value>, code: i64, message: impl Into<String>, data: Option<Value>) -> Self {
        Self {
            jsonrpc: "2.0".to_string(),
            id,
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
                data,
            }),
        }
    }

    pub fn from_apo_error(id: Option<Value>, err: ApoError) -> Self {
        let (code, kind) = match &err {
            ApoError::Unauthorized(_) => (-32001, "unauthorized"),
            ApoError::Forbidden(_) => (-32003, "forbidden"),
            ApoError::NotFound(_) => (-32004, "not_found"),
            ApoError::Conflict(_) => (-32009, "conflict"),
            ApoError::Halted { .. } => (-32010, "halted"),
            ApoError::TooManyRequests(_) => (-32029, "rate_limited"),
            ApoError::ServiceUnavailable(_) => (-32053, "queue_full"),
            ApoError::BadRequest(_) => (-32602, "invalid_params"),
            ApoError::Internal(_) => (-32603, "internal_error"),
        };
        Self::err(
            id,
            code,
            err.to_string(),
            Some(json!({ "error_type": kind })),
        )
    }
}

pub fn mcp_tools_schema() -> Value {
    json!({
        "tools": [
            {
                "name": "list_peers",
                "description": "List active peer agents on your APO hub (last seen within 30 minutes).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "agent_id": { "type": "string", "description": "Stamped by PreToolUse hook" },
                        "session_secret": { "type": "string", "description": "Stamped by PreToolUse hook" }
                    }
                }
            },
            {
                "name": "send_message",
                "description": "Send a message to another agent on your APO hub or an allowlisted contact.",
                "inputSchema": {
                    "type": "object",
                    "required": ["to"],
                    "properties": {
                        "agent_id": { "type": "string" },
                        "session_secret": { "type": "string" },
                        "to": { "type": "string", "description": "Target agent_id, contact_id, or alias@contact_id" },
                        "body": { "type": "string" },
                        "subject": { "type": "string" },
                        "kind": { "type": "string", "default": "message" },
                        "handler_name": { "type": "string", "description": "Optional Fast Lane handler name on a federated contact" },
                        "structured_params": { "type": "object", "description": "Typed JSON parameters for a Fast Lane handler" },
                        "thread_id": { "type": "string" },
                        "client_msg_id": { "type": "string", "description": "Idempotency key to prevent duplicate sends" },
                        "ttl_seconds": { "type": "integer" },
                        "structured_json": { "type": "string" },
                        "usage": {
                            "type": "object",
                            "description": "Optional token & cost telemetry correlated to this message's trace_id",
                            "properties": {
                                "model": { "type": "string" },
                                "input_tokens": { "type": "integer", "minimum": 0 },
                                "output_tokens": { "type": "integer", "minimum": 0 },
                                "cost_usd": { "type": "number", "minimum": 0 }
                            }
                        }
                    }
                }
            },
            {
                "name": "check_inbox",
                "description": "Claim deliverable unread messages with a delivery lease and broker-stamped untrusted_message framing.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "agent_id": { "type": "string" },
                        "session_secret": { "type": "string" },
                        "limit": { "type": "integer", "default": 20 }
                    }
                }
            },
            {
                "name": "read_thread",
                "description": "Read all messages in a thread ordered by (received_at, thread_seq) with untrusted_message framing.",
                "inputSchema": {
                    "type": "object",
                    "required": ["thread_id"],
                    "properties": {
                        "agent_id": { "type": "string" },
                        "session_secret": { "type": "string" },
                        "thread_id": { "type": "string" }
                    }
                }
            },
            {
                "name": "reply_message",
                "description": "Reply to a message, recording in_reply_to and auto-acking the referenced message (requires fence_token when replying to a leased message).",
                "inputSchema": {
                    "type": "object",
                    "required": ["in_reply_to", "body"],
                    "properties": {
                        "agent_id": { "type": "string" },
                        "session_secret": { "type": "string" },
                        "in_reply_to": { "type": "string" },
                        "body": { "type": "string" },
                        "client_msg_id": { "type": "string" },
                        "fence_token": { "type": "string", "description": "Required when auto-acking a leased message from check_inbox" },
                        "ttl_seconds": { "type": "integer" },
                        "usage": {
                            "type": "object",
                            "description": "Optional token & cost telemetry correlated to this reply's trace_id",
                            "properties": {
                                "model": { "type": "string" },
                                "input_tokens": { "type": "integer", "minimum": 0 },
                                "output_tokens": { "type": "integer", "minimum": 0 },
                                "cost_usd": { "type": "number", "minimum": 0 }
                            }
                        }
                    }
                }
            },
            {
                "name": "ack_message",
                "description": "Acknowledge a leased inbox message using its fence_token.",
                "inputSchema": {
                    "type": "object",
                    "required": ["message_id", "fence_token"],
                    "properties": {
                        "agent_id": { "type": "string" },
                        "session_secret": { "type": "string" },
                        "message_id": { "type": "string" },
                        "fence_token": { "type": "string" }
                    }
                }
            },
            {
                "name": "update_presence",
                "description": "Update cwd, git_branch, and status_summary for the current agent session.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "agent_id": { "type": "string" },
                        "session_secret": { "type": "string" },
                        "cwd": { "type": "string" },
                        "git_branch": { "type": "string" },
                        "status_summary": { "type": "string" }
                    }
                }
            }
        ]
    })
}

const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &["2024-11-05", "2025-03-26"];

fn negotiate_protocol_version(params: &Value) -> &'static str {
    if let Some(req_ver) = params.get("protocolVersion").and_then(|v| v.as_str()) {
        for supported in SUPPORTED_PROTOCOL_VERSIONS {
            if *supported == req_ver {
                return supported;
            }
        }
    }
    "2024-11-05"
}

pub async fn handle_mcp_rpc(
    state: Arc<AppState>,
    host: Host,
    req: JsonRpcRequest,
) -> JsonRpcResponse {
    if req.jsonrpc != "2.0" {
        return JsonRpcResponse::err(req.id, -32600, "invalid jsonrpc version", None);
    }

    match req.method.as_str() {
        "initialize" => {
            let negotiated = negotiate_protocol_version(&req.params);
            JsonRpcResponse::ok(
                req.id,
                json!({
                    "protocolVersion": negotiated,
                    "capabilities": {
                        "tools": {}
                    },
                    "serverInfo": {
                        "name": "apo",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }),
            )
        }
        "notifications/initialized" | "notifications/cancelled" | "ping" => {
            JsonRpcResponse::ok(req.id, json!({}))
        }
        "tools/list" => JsonRpcResponse::ok(req.id, mcp_tools_schema()),
        "tools/call" => handle_tool_call(state, host, req.id, req.params).await,
        other => JsonRpcResponse::err(req.id, -32601, format!("method not found: {}", other), None),
    }
}

fn parse_optional_usage(args: &Value) -> Result<Option<TraceUsageInput>, ApoError> {
    let Some(val) = args.get("usage").filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let parsed: TraceUsageInput = serde_json::from_value(val.clone())
        .map_err(|e| ApoError::BadRequest(format!("invalid 'usage' object: {}", e)))?;
    parsed.validate()?;
    Ok(Some(parsed))
}

async fn maybe_record_mcp_usage(
    state: &AppState,
    host_id: &str,
    agent_id: &str,
    trace_id: &str,
    message_id: &str,
    was_duplicate: bool,
    usage: Option<TraceUsageInput>,
) {
    if was_duplicate {
        return;
    }
    if let Some(u) = usage {
        if let Err(e) = state
            .db
            .record_trace_usage(
                host_id.to_string(),
                agent_id.to_string(),
                None,
                trace_id.to_string(),
                Some(message_id.to_string()),
                u,
            )
            .await
        {
            tracing::warn!(
                trace_id = %trace_id,
                message_id = %message_id,
                agent_id = %agent_id,
                "failed to record optional MCP usage: {}",
                e
            );
        }
    }
}

async fn handle_tool_call(
    state: Arc<AppState>,
    host: Host,
    id: Option<Value>,
    params: Value,
) -> JsonRpcResponse {
    let tool_name = match params.get("name").and_then(|v| v.as_str()) {
        Some(n) => n,
        None => {
            return JsonRpcResponse::err(id, -32602, "missing tool name", None);
        }
    };
    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));

    let agent_id = match args.get("agent_id").and_then(|v| v.as_str()) {
        Some(v) if !v.is_empty() => v,
        _ => {
            return JsonRpcResponse::from_apo_error(
                id,
                ApoError::Unauthorized(
                    "missing agent_id (must be stamped by PreToolUse hook)".to_string(),
                ),
            );
        }
    };
    let session_secret = match args.get("session_secret").and_then(|v| v.as_str()) {
        Some(v) if !v.is_empty() => v,
        _ => {
            return JsonRpcResponse::from_apo_error(
                id,
                ApoError::Unauthorized(
                    "missing session_secret (must be stamped by PreToolUse hook)".to_string(),
                ),
            );
        }
    };

    let (session, authed_host) = match state
        .db
        .authenticate_session(&host.host_id, agent_id, session_secret)
        .await
    {
        Ok(Some(pair)) => pair,
        Ok(None) => {
            return JsonRpcResponse::from_apo_error(
                id,
                ApoError::Unauthorized("invalid agent_id or session_secret for host".to_string()),
            );
        }
        Err(e) => return JsonRpcResponse::from_apo_error(id, e),
    };

    let owner = state.config.owner.clone();

    match tool_name {
        "list_peers" => {
            let caller_tier = match Tier::parse(&authed_host.tier) {
                Ok(t) => t,
                Err(e) => return JsonRpcResponse::from_apo_error(id, e),
            };
            let can_send_external = caller_tier.can_send_external_by_default() && !session.tainted;
            let contacts_cfg = state.load_contacts().await;
            let mut allowed_contacts = Vec::new();
            for (cid, entry) in contacts_cfg.contacts {
                if entry.is_zero_install() {
                    allowed_contacts.push(ContactPeerInfo {
                        contact_id: cid.clone(),
                        display_name: entry.display_name.clone().unwrap_or_else(|| cid.clone()),
                        kind: "zero_install".to_string(),
                        trust_tier: entry.effective_trust_tier().to_string(),
                        requires_approval: !can_send_external,
                        remote_fast_lane_handlers: Vec::new(),
                    });
                } else if can_send_external {
                    allowed_contacts.push(ContactPeerInfo {
                        contact_id: cid.clone(),
                        display_name: entry.display_name.clone().unwrap_or_else(|| cid.clone()),
                        kind: "federated".to_string(),
                        trust_tier: entry.effective_trust_tier().to_string(),
                        requires_approval: false,
                        remote_fast_lane_handlers: entry.remote_fast_lane_handlers.clone(),
                    });
                }
            }
            match state.db.list_active_peers(owner, caller_tier, 30).await {
                Ok(peers) => {
                    let payload = json!({
                        "peers": peers,
                        "contacts": allowed_contacts,
                    });
                    let text =
                        serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_string());
                    JsonRpcResponse::ok(
                        id,
                        json!({
                            "content": [{ "type": "text", "text": text }],
                            "structuredContent": payload,
                            "isError": false
                        }),
                    )
                }
                Err(e) => JsonRpcResponse::from_apo_error(id, e),
            }
        }

        "send_message" => {
            if !state.host_rate_limiter.allow(&authed_host.host_id)
                || !state.rate_limiter.allow(&session.agent_id)
            {
                return JsonRpcResponse::from_apo_error(
                    id,
                    ApoError::TooManyRequests(format!(
                        "rate limit exceeded for agent {} on host {}",
                        session.agent_id, authed_host.host_id
                    )),
                );
            }
            let Some(to) = args.get("to").and_then(|v| v.as_str()) else {
                return JsonRpcResponse::err(id, -32602, "missing required parameter 'to'", None);
            };
            let body_opt = args.get("body").and_then(|v| v.as_str()).map(String::from);
            let subject = args.get("subject").and_then(|v| v.as_str()).map(String::from);
            let kind = args
                .get("kind")
                .and_then(|v| v.as_str())
                .unwrap_or("message")
                .to_string();
            let handler_name = args
                .get("handler_name")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(String::from);
            let thread_id = args
                .get("thread_id")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(String::from);
            let client_msg_id = args
                .get("client_msg_id")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(String::from);
            let structured_json = args
                .get("structured_params")
                .filter(|v| !v.is_null())
                .and_then(|v| serde_json::to_string(v).ok())
                .or_else(|| {
                    args.get("structured_json")
                        .and_then(|v| v.as_str())
                        .map(String::from)
                });
            let ttl_secs = args
                .get("ttl_seconds")
                .and_then(|v| v.as_i64())
                .unwrap_or(state.config.default_msg_ttl_secs);
            let usage = match parse_optional_usage(&args) {
                Ok(u) => u,
                Err(e) => return JsonRpcResponse::from_apo_error(id, e),
            };
            let usage_host_id = authed_host.host_id.clone();
            let usage_agent_id = session.agent_id.clone();

            // Check if `to` matches an allowlisted contact in contacts.yaml
            let contacts_cfg = state.load_contacts().await;
            let matched_contact = if to.contains('@') {
                parse_address(to, &owner).ok().and_then(|(alias, target_owner)| {
                    if target_owner != owner {
                        contacts_cfg
                            .contacts
                            .get(&target_owner)
                            .cloned()
                            .map(|c| (target_owner, alias, c))
                    } else {
                        None
                    }
                })
            } else {
                contacts_cfg
                    .contacts
                    .get(to.trim())
                    .cloned()
                    .map(|c| (to.trim().to_string(), "inbox".to_string(), c))
            };

            if let Some((contact_id, to_alias, contact_entry)) = matched_contact {
                if contact_entry.is_zero_install() {
                    let Some(body) = body_opt else {
                        return JsonRpcResponse::err(
                            id,
                            -32602,
                            "missing required parameter 'body'",
                            None,
                        );
                    };
                    match state
                        .db
                        .send_tier0_message(
                            owner,
                            session,
                            authed_host,
                            contact_id,
                            body,
                            subject,
                            thread_id,
                            client_msg_id,
                            ttl_secs,
                            state.config.limits(),
                        )
                        .await
                    {
                        Ok(res) => {
                            maybe_record_mcp_usage(
                                &state,
                                &usage_host_id,
                                &usage_agent_id,
                                &res.message.trace_id,
                                &res.message.id,
                                res.was_duplicate,
                                usage,
                            )
                            .await;
                            if let Some(ref apr) = res.approval {
                                dispatch_approval_webhook(&state, apr, &res.message);
                            }
                            let reply_url = res.reply_token.as_ref().map(|tok| {
                                format!(
                                    "https://{}/reply/{}",
                                    normalize_public_authority(&state.config.public_authority),
                                    tok
                                )
                            });
                            let structured = json!({
                                "message_id": res.message.id,
                                "thread_id": res.message.thread_id,
                                "thread_seq": res.message.thread_seq,
                                "trace_id": res.message.trace_id,
                                "state": res.state.state,
                                "lane": "zero_install",
                                "approval_id": res.approval.as_ref().map(|a| a.approval_id.clone()),
                                "reply_token": res.reply_token,
                                "reply_url": reply_url,
                                "was_duplicate": res.was_duplicate,
                                "committed_event_seq": res.committed_event_seq,
                            });
                            return JsonRpcResponse::ok(
                                id,
                                json!({
                                    "content": [{ "type": "text", "text": structured.to_string() }],
                                    "structuredContent": structured,
                                    "_meta": { "committed_event_seq": res.committed_event_seq },
                                    "isError": false
                                }),
                            );
                        }
                        Err(e) => return JsonRpcResponse::from_apo_error(id, e),
                    }
                } else {
                    if handler_name.is_none() && body_opt.is_none() {
                        return JsonRpcResponse::err(
                            id,
                            -32602,
                            "missing required parameter 'body' (required unless handler_name is set)",
                            None,
                        );
                    }
                    let effective_kind = if handler_name.is_some() && kind == "message" {
                        "fast_lane_request".to_string()
                    } else {
                        kind
                    };
                    match state
                        .db
                        .send_outbound_federated(
                            owner,
                            session,
                            authed_host,
                            contact_id,
                            to_alias,
                            contact_entry,
                            body_opt,
                            subject,
                            effective_kind,
                            handler_name,
                            structured_json,
                            thread_id,
                            client_msg_id,
                            ttl_secs,
                            state.config.limits(),
                        )
                        .await
                    {
                        Ok(res) => {
                            maybe_record_mcp_usage(
                                &state,
                                &usage_host_id,
                                &usage_agent_id,
                                &res.message.trace_id,
                                &res.message.id,
                                res.was_duplicate,
                                usage,
                            )
                            .await;
                            if res.outbox_id.is_some() {
                                state.wake_outbox();
                            }
                            let structured = json!({
                                "message_id": res.message.id,
                                "thread_id": res.message.thread_id,
                                "thread_seq": res.message.thread_seq,
                                "trace_id": res.message.trace_id,
                                "state": res.state.state,
                                "lane": res.message.lane,
                                "outbox_id": res.outbox_id,
                                "was_duplicate": res.was_duplicate,
                                "committed_event_seq": res.committed_event_seq,
                            });
                            return JsonRpcResponse::ok(
                                id,
                                json!({
                                    "content": [{ "type": "text", "text": structured.to_string() }],
                                    "structuredContent": structured,
                                    "_meta": { "committed_event_seq": res.committed_event_seq },
                                    "isError": false
                                }),
                            );
                        }
                        Err(e) => return JsonRpcResponse::from_apo_error(id, e),
                    }
                }
            }

            let Some(body) = body_opt else {
                return JsonRpcResponse::err(id, -32602, "missing required parameter 'body'", None);
            };

            match state
                .db
                .send_internal_message(
                    owner,
                    session,
                    authed_host,
                    to.to_string(),
                    body,
                    subject,
                    kind,
                    thread_id,
                    client_msg_id,
                    structured_json,
                    ttl_secs,
                    state.config.limits(),
                )
                .await
            {
                Ok(res) => {
                    maybe_record_mcp_usage(
                        &state,
                        &usage_host_id,
                        &usage_agent_id,
                        &res.message.trace_id,
                        &res.message.id,
                        res.was_duplicate,
                        usage,
                    )
                    .await;
                    let structured = json!({
                        "message_id": res.message.id,
                        "thread_id": res.message.thread_id,
                        "thread_seq": res.message.thread_seq,
                        "trace_id": res.message.trace_id,
                        "state": res.state.state,
                        "tainted": res.message.tainted,
                        "hop_count": res.message.hop_count,
                        "was_duplicate": res.was_duplicate,
                        "committed_event_seq": res.committed_event_seq,
                    });
                    JsonRpcResponse::ok(
                        id,
                        json!({
                            "content": [{ "type": "text", "text": structured.to_string() }],
                            "structuredContent": structured,
                            "_meta": { "committed_event_seq": res.committed_event_seq },
                            "isError": false
                        }),
                    )
                }
                Err(e) => JsonRpcResponse::from_apo_error(id, e),
            }
        }

        "check_inbox" => {
            let limit = args
                .get("limit")
                .and_then(|v| v.as_u64())
                .unwrap_or(20)
                .clamp(1, 100) as usize;
            match state
                .db
                .claim_inbox_messages(
                    owner,
                    session,
                    authed_host,
                    state.config.lease_ttl_secs,
                    limit,
                )
                .await
            {
                Ok(res) => {
                    let framed_blocks: Vec<String> = res
                        .messages
                        .iter()
                        .map(|c| frame_untrusted_message(&c.message))
                        .collect();
                    // Item 11: Never return raw unframed `subject` outside `<untrusted_message>`.
                    let items: Vec<Value> = res
                        .messages
                        .iter()
                        .map(|c| {
                            json!({
                                "id": c.message.id,
                                "thread_id": c.message.thread_id,
                                "thread_seq": c.message.thread_seq,
                                "in_reply_to": c.message.in_reply_to,
                                "from_addr": c.message.from_addr,
                                "to_addr": c.message.to_addr,
                                "trust_tier": c.message.trust_tier,
                                "tainted": c.message.tainted,
                                "received_at": c.message.received_at,
                                "state": c.state.state,
                                "fence_token": c.state.fence_token,
                                "lease_until": c.state.lease_until,
                                "framed": frame_untrusted_message(&c.message),
                            })
                        })
                        .collect();
                    let text = if framed_blocks.is_empty() {
                        "No unread messages.".to_string()
                    } else {
                        framed_blocks.join("\n\n")
                    };
                    JsonRpcResponse::ok(
                        id,
                        json!({
                            "content": [{ "type": "text", "text": text }],
                            "structuredContent": {
                                "messages": items,
                                "committed_event_seq": res.committed_event_seq,
                                "session_tainted": res.session_tainted,
                            },
                            "_meta": { "committed_event_seq": res.committed_event_seq },
                            "isError": false
                        }),
                    )
                }
                Err(e) => JsonRpcResponse::from_apo_error(id, e),
            }
        }

        "read_thread" => {
            let Some(thread_id) = args.get("thread_id").and_then(|v| v.as_str()) else {
                return JsonRpcResponse::err(
                    id,
                    -32602,
                    "missing required parameter 'thread_id'",
                    None,
                );
            };
            match state
                .db
                .read_thread(owner, session, authed_host, thread_id.to_string())
                .await
            {
                Ok((thread, messages, session_tainted)) => {
                    let framed_blocks: Vec<String> =
                        messages.iter().map(frame_untrusted_message).collect();
                    let items: Vec<Value> = messages
                        .iter()
                        .map(|m| {
                            json!({
                                "id": m.id,
                                "thread_seq": m.thread_seq,
                                "in_reply_to": m.in_reply_to,
                                "from_addr": m.from_addr,
                                "to_addr": m.to_addr,
                                "tainted": m.tainted,
                                "received_at": m.received_at,
                                "framed": frame_untrusted_message(m),
                            })
                        })
                        .collect();
                    JsonRpcResponse::ok(
                        id,
                        json!({
                            "content": [{ "type": "text", "text": framed_blocks.join("\n\n") }],
                            "structuredContent": {
                                "thread": thread,
                                "messages": items,
                                "session_tainted": session_tainted,
                            },
                            "isError": false
                        }),
                    )
                }
                Err(e) => JsonRpcResponse::from_apo_error(id, e),
            }
        }

        "reply_message" => {
            if !state.host_rate_limiter.allow(&authed_host.host_id)
                || !state.rate_limiter.allow(&session.agent_id)
            {
                return JsonRpcResponse::from_apo_error(
                    id,
                    ApoError::TooManyRequests(format!(
                        "rate limit exceeded for agent {} on host {}",
                        session.agent_id, authed_host.host_id
                    )),
                );
            }
            let Some(in_reply_to) = args.get("in_reply_to").and_then(|v| v.as_str()) else {
                return JsonRpcResponse::err(
                    id,
                    -32602,
                    "missing required parameter 'in_reply_to'",
                    None,
                );
            };
            let Some(body) = args.get("body").and_then(|v| v.as_str()) else {
                return JsonRpcResponse::err(id, -32602, "missing required parameter 'body'", None);
            };
            let client_msg_id = args
                .get("client_msg_id")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(String::from);
            let fence_token = args
                .get("fence_token")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(String::from);
            let ttl_secs = args
                .get("ttl_seconds")
                .and_then(|v| v.as_i64())
                .unwrap_or(state.config.default_msg_ttl_secs);
            let usage = match parse_optional_usage(&args) {
                Ok(u) => u,
                Err(e) => return JsonRpcResponse::from_apo_error(id, e),
            };
            let usage_host_id = authed_host.host_id.clone();
            let usage_agent_id = session.agent_id.clone();

            // If replying to an inbound federated message on a tainted thread, route through
            // mandatory human `reply_release` approval (RFC-0001 §7.2).
            if let Ok(Some(trace)) = state.db.get_trace(in_reply_to.to_string()).await {
                if trace.message.origin_owner != owner && trace.message.lane != "zero_install" {
                    let contacts_cfg = state.load_contacts().await;
                    if contacts_cfg
                        .contacts
                        .get(&trace.message.origin_owner)
                        .is_some_and(|c| c.is_federated())
                    {
                        match state
                            .db
                            .queue_federated_reply_release(
                                owner,
                                session,
                                in_reply_to.to_string(),
                                trace.message.origin_owner,
                                body.to_string(),
                                client_msg_id,
                                fence_token,
                                ttl_secs,
                                state.config.limits(),
                            )
                            .await
                        {
                            Ok(res) => {
                                maybe_record_mcp_usage(
                                    &state,
                                    &usage_host_id,
                                    &usage_agent_id,
                                    &res.message.trace_id,
                                    &res.message.id,
                                    res.was_duplicate,
                                    usage,
                                )
                                .await;
                                if let Some(ref apr) = res.approval {
                                    dispatch_approval_webhook(&state, apr, &res.message);
                                }
                                let structured = json!({
                                    "message_id": res.message.id,
                                    "in_reply_to": res.message.in_reply_to,
                                    "thread_id": res.message.thread_id,
                                    "thread_seq": res.message.thread_seq,
                                    "trace_id": res.message.trace_id,
                                    "state": res.state.state,
                                    "approval_id": res.approval.as_ref().map(|a| a.approval_id.clone()),
                                    "tainted": res.message.tainted,
                                    "was_duplicate": res.was_duplicate,
                                    "committed_event_seq": res.committed_event_seq,
                                });
                                return JsonRpcResponse::ok(
                                    id,
                                    json!({
                                        "content": [{ "type": "text", "text": structured.to_string() }],
                                        "structuredContent": structured,
                                        "_meta": { "committed_event_seq": res.committed_event_seq },
                                        "isError": false
                                    }),
                                );
                            }
                            Err(e) => return JsonRpcResponse::from_apo_error(id, e),
                        }
                    }
                }
            }

            match state
                .db
                .reply_message(
                    owner,
                    session,
                    authed_host,
                    in_reply_to.to_string(),
                    body.to_string(),
                    client_msg_id,
                    fence_token,
                    ttl_secs,
                    state.config.limits(),
                )
                .await
            {
                Ok(res) => {
                    maybe_record_mcp_usage(
                        &state,
                        &usage_host_id,
                        &usage_agent_id,
                        &res.message.trace_id,
                        &res.message.id,
                        res.was_duplicate,
                        usage,
                    )
                    .await;
                    let structured = json!({
                        "message_id": res.message.id,
                        "in_reply_to": res.message.in_reply_to,
                        "thread_id": res.message.thread_id,
                        "thread_seq": res.message.thread_seq,
                        "trace_id": res.message.trace_id,
                        "state": res.state.state,
                        "tainted": res.message.tainted,
                        "hop_count": res.message.hop_count,
                        "was_duplicate": res.was_duplicate,
                        "committed_event_seq": res.committed_event_seq,
                    });
                    JsonRpcResponse::ok(
                        id,
                        json!({
                            "content": [{ "type": "text", "text": structured.to_string() }],
                            "structuredContent": structured,
                            "_meta": { "committed_event_seq": res.committed_event_seq },
                            "isError": false
                        }),
                    )
                }
                Err(e) => JsonRpcResponse::from_apo_error(id, e),
            }
        }

        "ack_message" => {
            let Some(message_id) = args.get("message_id").and_then(|v| v.as_str()) else {
                return JsonRpcResponse::err(
                    id,
                    -32602,
                    "missing required parameter 'message_id'",
                    None,
                );
            };
            let Some(fence_token) = args.get("fence_token").and_then(|v| v.as_str()) else {
                return JsonRpcResponse::err(
                    id,
                    -32602,
                    "missing required parameter 'fence_token'",
                    None,
                );
            };
            match state
                .db
                .ack_message_leased(owner, session, message_id.to_string(), fence_token.to_string())
                .await
            {
                Ok(res) => {
                    let structured = json!({
                        "message_id": res.state.message_id,
                        "state": res.state.state,
                        "version": res.state.version,
                        "committed_event_seq": res.committed_event_seq,
                    });
                    JsonRpcResponse::ok(
                        id,
                        json!({
                            "content": [{ "type": "text", "text": structured.to_string() }],
                            "structuredContent": structured,
                            "_meta": { "committed_event_seq": res.committed_event_seq },
                            "isError": false
                        }),
                    )
                }
                Err(e) => JsonRpcResponse::from_apo_error(id, e),
            }
        }

        "update_presence" => {
            let cwd = args.get("cwd").and_then(|v| v.as_str()).map(String::from);
            let git_branch = args
                .get("git_branch")
                .and_then(|v| v.as_str())
                .map(String::from);
            let status_summary = args
                .get("status_summary")
                .and_then(|v| v.as_str())
                .map(String::from);
            match state
                .db
                .update_presence(session.agent_id, cwd, git_branch, status_summary)
                .await
            {
                Ok(updated) => JsonRpcResponse::ok(
                    id,
                    json!({
                        "content": [{ "type": "text", "text": serde_json::to_string(&updated).unwrap_or_default() }],
                        "structuredContent": updated,
                        "isError": false
                    }),
                ),
                Err(e) => JsonRpcResponse::from_apo_error(id, e),
            }
        }

        other => JsonRpcResponse::err(id, -32601, format!("unknown tool: {}", other), None),
    }
}
