use crate::config::HostConfig;
use crate::server::mcp_handler::{JsonRpcRequest, JsonRpcResponse};
use crate::watch::client::watch_sync_barrier;
use anyhow::Result;
use serde_json::Value;
use std::path::Path;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

/// Forward a single JSON-RPC 2.0 request to `POST /mcp` on `apo serve` and,
/// when `committed_event_seq` is present on `check_inbox` / `ack_message` / `reply_message`,
/// issue a read-only sync barrier poke `{"op":"sync","min_seq":N}` to `watch.sock`.
pub async fn forward_mcp_request(
    client: &reqwest::Client,
    hub_url: &str,
    host_token: &str,
    watch_sock: &Path,
    req: &JsonRpcRequest,
) -> JsonRpcResponse {
    let endpoint = format!("{}/mcp", hub_url.trim_end_matches('/'));
    let http_res = client
        .post(&endpoint)
        .bearer_auth(host_token)
        .json(req)
        .send()
        .await;

    let resp = match http_res {
        Ok(r) if r.status().is_success() => match r.json::<JsonRpcResponse>().await {
            Ok(parsed) => parsed,
            Err(e) => JsonRpcResponse::err(
                req.id.clone(),
                -32603,
                format!("invalid JSON-RPC response from hub: {}", e),
                None,
            ),
        },
        Ok(r) => {
            let status = r.status();
            let text = r.text().await.unwrap_or_default();
            JsonRpcResponse::err(
                req.id.clone(),
                -32001,
                format!("hub returned HTTP {}: {}", status, text),
                None,
            )
        }
        Err(e) => JsonRpcResponse::err(
            req.id.clone(),
            -32002,
            format!("failed reaching APO hub: {}", e),
            None,
        ),
    };

    // Read-only watch.sock sync barrier poke on check_inbox / ack_message / reply_message
    if req.method == "tools/call" && resp.error.is_none() {
        let tool_name = req
            .params
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if matches!(tool_name, "check_inbox" | "ack_message" | "reply_message") {
            if let Some(min_seq) = extract_committed_event_seq(resp.result.as_ref()) {
                let sock = watch_sock.to_path_buf();
                let _ = tokio::task::spawn_blocking(move || {
                    let _ = watch_sync_barrier(&sock, min_seq);
                })
                .await;
            }
        }
    }

    resp
}

fn extract_committed_event_seq(result: Option<&Value>) -> Option<i64> {
    let res = result?;
    if let Some(seq) = res
        .get("_meta")
        .and_then(|m| m.get("committed_event_seq"))
        .and_then(|v| v.as_i64())
    {
        return Some(seq);
    }
    res.get("structuredContent")
        .and_then(|s| s.get("committed_event_seq"))
        .and_then(|v| v.as_i64())
}

/// Stateless stdio JSON-RPC 2.0 MCP proxy loop reading from `reader` and writing to `writer`.
pub async fn run_stdio_proxy<R, W>(config: &HostConfig, reader: R, mut writer: W) -> Result<()>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let host_token = config.read_host_token()?;
    let watch_sock = config.watch_socket_path();
    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(30))
        .build()?;

    let mut lines = BufReader::new(reader).lines();
    while let Some(line) = lines.next_line().await? {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Item 15: Parse raw JSON first to distinguish -32700 (parse error) from
        // -32600 (invalid request schema or unsupported batch array).
        let raw_val: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err_resp = JsonRpcResponse::err(
                    None,
                    -32700,
                    format!("parse error: {}", e),
                    None,
                );
                let mut out = serde_json::to_string(&err_resp)?;
                out.push('\n');
                writer.write_all(out.as_bytes()).await?;
                writer.flush().await?;
                continue;
            }
        };

        if raw_val.is_array() || !raw_val.is_object() {
            let err_resp = JsonRpcResponse::err(
                None,
                -32600,
                "invalid request: expected JSON-RPC 2.0 request object (batch arrays unsupported)",
                None,
            );
            let mut out = serde_json::to_string(&err_resp)?;
            out.push('\n');
            writer.write_all(out.as_bytes()).await?;
            writer.flush().await?;
            continue;
        }

        let maybe_id = raw_val.get("id").cloned();
        let req: JsonRpcRequest = match serde_json::from_value(raw_val) {
            Ok(r) => r,
            Err(e) => {
                let err_resp = JsonRpcResponse::err(
                    maybe_id,
                    -32600,
                    format!("invalid request: {}", e),
                    None,
                );
                let mut out = serde_json::to_string(&err_resp)?;
                out.push('\n');
                writer.write_all(out.as_bytes()).await?;
                writer.flush().await?;
                continue;
            }
        };

        // JSON-RPC 2.0 Section 4.1: any message with omitted/absent `id` is a Notification
        // and MUST NOT produce any stdout response.
        let is_notification = req.id.is_none();

        // Short-circuit lifecycle notifications locally without an unnecessary HTTP round-trip.
        if is_notification
            && matches!(
                req.method.as_str(),
                "notifications/initialized" | "notifications/cancelled"
            )
        {
            continue;
        }

        let resp =
            forward_mcp_request(&client, &config.hub.url, &host_token, &watch_sock, &req).await;

        if !is_notification {
            let mut out = serde_json::to_string(&resp)?;
            out.push('\n');
            writer.write_all(out.as_bytes()).await?;
            writer.flush().await?;
        }
    }
    Ok(())
}
