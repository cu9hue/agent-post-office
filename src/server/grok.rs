use super::mcp_handler::{
    call_authenticated, handle_mcp_rpc, JsonRpcRequest, JsonRpcResponse,
    SUPPORTED_PROTOCOL_VERSIONS,
};
use super::{extract_bearer, ApiError, PlaneState};
use crate::db::grok::grok_host_id;
use crate::db::models::ApoError;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};

/// Stateless Streamable HTTP for server-side Grok connectors. A bot never gets
/// the host token or the ability to stamp an identity into a tool call.
pub(super) async fn post_mcp(
    State(plane): State<PlaneState>,
    Path(agent_id): Path<String>,
    headers: HeaderMap,
    Json(req): Json<JsonRpcRequest>,
) -> Result<Response, ApiError> {
    if headers.contains_key("origin") {
        return Ok(StatusCode::FORBIDDEN.into_response());
    }
    if let Some(version) = headers.get("mcp-protocol-version") {
        if !SUPPORTED_PROTOCOL_VERSIONS.contains(&version.to_str().unwrap_or("")) {
            return Ok(StatusCode::BAD_REQUEST.into_response());
        }
    }
    let denied = || ApiError(ApoError::Unauthorized("invalid Grok credential".into()));
    let token = extract_bearer(&headers).ok_or_else(denied)?;
    let app = plane.app;
    let (session, host) = app
        .db
        .authenticate_session(&grok_host_id(&agent_id), &agent_id, &token)
        .await?
        .filter(|(s, _)| s.runtime == "grok")
        .ok_or_else(denied)?;
    if req.jsonrpc != "2.0" {
        return Ok(StatusCode::BAD_REQUEST.into_response());
    }
    if req.id.is_none() {
        return Ok(if req.method.starts_with("notifications/") {
            StatusCode::ACCEPTED
        } else {
            StatusCode::BAD_REQUEST
        }
        .into_response());
    }
    if req.method == "tools/call" {
        let name = req.params.get("name").and_then(Value::as_str).unwrap_or("");
        let args = req
            .params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));
        if name.is_empty()
            || !args.is_object()
            || args.get("agent_id").is_some()
            || args.get("session_secret").is_some()
        {
            return Ok(Json(JsonRpcResponse::err(
                req.id,
                -32602,
                "invalid tool name or arguments",
                None,
            ))
            .into_response());
        }
        let mut reply = call_authenticated(app, session, host, req.id, name, args).await;
        // Some connectors only show text. Keep the fence token available for replies.
        if name == "check_inbox" {
            if let Some(result) = reply.result.as_mut() {
                result["content"][0]["text"] =
                    Value::String(result["structuredContent"].to_string());
            }
        }
        return Ok(Json(reply).into_response());
    }
    let mut response = handle_mcp_rpc(app, host, req).await;
    if let Some(tools) = response
        .result
        .as_mut()
        .and_then(|result| result.get_mut("tools"))
        .and_then(Value::as_array_mut)
    {
        for tool in tools {
            if let Some(props) = tool["inputSchema"]["properties"].as_object_mut() {
                props.remove("agent_id");
                props.remove("session_secret");
            }
        }
    }
    Ok(Json(response).into_response())
}
