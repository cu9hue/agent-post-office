use super::mcp_handler::{
    call_authenticated, handle_mcp_rpc, JsonRpcRequest, JsonRpcResponse,
    SUPPORTED_PROTOCOL_VERSIONS,
};
use super::{extract_bearer, ApiError, PlaneState};
use crate::db::bot::BotKind;
use crate::db::models::{ApoError, Host, Session};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use serde_json::{json, Value};

async fn authenticate(
    plane: &PlaneState,
    kind: BotKind,
    agent_id: &str,
    headers: &HeaderMap,
) -> Result<(Session, Host), ApiError> {
    if headers.contains_key("origin") {
        return Err(ApiError(ApoError::Forbidden(
            "browser origins are not permitted".into(),
        )));
    }
    let denied = || ApiError(ApoError::Unauthorized("invalid bot credential".into()));
    let token = extract_bearer(headers).ok_or_else(denied)?;
    plane
        .app
        .db
        .authenticate_session(&kind.host_id(agent_id), agent_id, &token)
        .await?
        .filter(|(s, _)| s.runtime == kind.runtime())
        .ok_or_else(denied)
}

fn valid_args(args: &Value) -> bool {
    args.is_object() && args.get("agent_id").is_none() && args.get("session_secret").is_none()
}

/// A JSON adapter for sessions without an MCP client. All access checks and
/// lease semantics are shared with the MCP tools.
pub(super) async fn post_tool(
    State(plane): State<PlaneState>,
    Path((agent_id, tool)): Path<(String, String)>,
    headers: HeaderMap,
    Json(args): Json<Value>,
) -> Result<Response, ApiError> {
    let (session, host) = authenticate(&plane, BotKind::Bot, &agent_id, &headers).await?;
    if !valid_args(&args) {
        return Err(ApiError(ApoError::BadRequest(
            "invalid tool arguments".into(),
        )));
    }
    let reply = call_authenticated(plane.app, session, host, None, &tool, args).await;
    if let Some(error) = reply.error {
        let status = match error.code {
            -32602 => StatusCode::BAD_REQUEST,
            -32001 => StatusCode::UNAUTHORIZED,
            -32003 => StatusCode::FORBIDDEN,
            -32004 | -32601 => StatusCode::NOT_FOUND,
            -32009 => StatusCode::CONFLICT,
            -32029 => StatusCode::TOO_MANY_REQUESTS,
            -32010 | -32053 => StatusCode::SERVICE_UNAVAILABLE,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        };
        return Ok((status, Json(error)).into_response());
    }
    Ok(Json(reply.result.unwrap_or_default()["structuredContent"].take()).into_response())
}

/// Stateless Streamable HTTP for server-side connectors.
pub(super) async fn post_mcp(
    State(plane): State<PlaneState>,
    Extension(kind): Extension<BotKind>,
    Path(agent_id): Path<String>,
    headers: HeaderMap,
    Json(req): Json<JsonRpcRequest>,
) -> Result<Response, ApiError> {
    let (session, host) = authenticate(&plane, kind, &agent_id, &headers).await?;
    let app = plane.app;
    if let Some(version) = headers.get("mcp-protocol-version") {
        if !SUPPORTED_PROTOCOL_VERSIONS.contains(&version.to_str().unwrap_or("")) {
            return Ok(StatusCode::BAD_REQUEST.into_response());
        }
    }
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
        if name.is_empty() || !valid_args(&args) {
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
