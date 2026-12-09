use anyhow::{anyhow, Context, Result};
use http::{Method, Request};
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use serde_json::Value;
use std::path::Path;
use std::time::Duration;
use tokio::net::UnixStream;

const CONTROL_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Send an HTTP/1.1 request over the Human Control Plane Unix socket (`control.sock`).
pub async fn unix_control_request(
    sock_path: &Path,
    method: Method,
    uri: &str,
    body: Option<Value>,
    bearer_token: Option<&str>,
) -> Result<(u16, Value)> {
    tokio::time::timeout(
        CONTROL_REQUEST_TIMEOUT,
        unix_control_request_inner(sock_path, method, uri, body, bearer_token),
    )
    .await
    .map_err(|_| anyhow!("control.sock request timed out after {}s", CONTROL_REQUEST_TIMEOUT.as_secs()))?
}

async fn unix_control_request_inner(
    sock_path: &Path,
    method: Method,
    uri: &str,
    body: Option<Value>,
    bearer_token: Option<&str>,
) -> Result<(u16, Value)> {
    let stream = UnixStream::connect(sock_path)
        .await
        .with_context(|| format!("connect to control.sock at {}", sock_path.display()))?;
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .context("http1 handshake over control.sock")?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let payload = match body {
        Some(v) => Bytes::from(serde_json::to_vec(&v)?),
        None => Bytes::new(),
    };

    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("host", "localhost")
        .header("content-type", "application/json");
    if let Some(tok) = bearer_token {
        builder = builder.header("authorization", format!("Bearer {}", tok));
    }

    let req = builder.body(Full::new(payload))?;
    let resp = sender.send_request(req).await?;
    let status = resp.status().as_u16();
    let collected = resp.into_body().collect().await?.to_bytes();
    let json_val: Value = if collected.is_empty() {
        serde_json::json!({})
    } else {
        serde_json::from_slice(&collected)
            .unwrap_or_else(|_| serde_json::json!({ "raw": String::from_utf8_lossy(&collected) }))
    };
    Ok((status, json_val))
}

/// Stream SSE lines over `control.sock` and invoke `on_line` for each line.
pub async fn unix_control_sse<F>(
    sock_path: &Path,
    uri: &str,
    last_event_id: Option<i64>,
    mut on_line: F,
) -> Result<()>
where
    F: FnMut(&str) -> bool,
{
    let stream = UnixStream::connect(sock_path)
        .await
        .with_context(|| format!("connect to control.sock at {}", sock_path.display()))?;
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut builder = Request::builder()
        .method(Method::GET)
        .uri(uri)
        .header("host", "localhost")
        .header("accept", "text/event-stream");
    if let Some(id) = last_event_id {
        builder = builder.header("last-event-id", id.to_string());
    }
    let req = builder.body(Full::new(Bytes::new()))?;
    let resp = sender.send_request(req).await?;
    if !resp.status().is_success() {
        return Err(anyhow!("control SSE failed with status {}", resp.status()));
    }

    const MAX_SSE_LINE_BYTES: usize = 1024 * 1024;
    let mut body = resp.into_body();
    let mut raw_buf: Vec<u8> = Vec::new();
    while let Some(frame_res) = body.frame().await {
        let frame = frame_res?;
        if let Ok(data) = frame.into_data() {
            raw_buf.extend_from_slice(&data);
            if raw_buf.len() > MAX_SSE_LINE_BYTES && !raw_buf.contains(&b'\n') {
                return Err(anyhow!("SSE line exceeds 1 MiB limit"));
            }
            while let Some(pos) = raw_buf.iter().position(|&b| b == b'\n') {
                if pos > MAX_SSE_LINE_BYTES {
                    return Err(anyhow!("SSE line exceeds 1 MiB limit"));
                }
                let mut line_bytes: Vec<u8> = raw_buf.drain(..=pos).collect();
                if line_bytes.ends_with(b"\n") {
                    line_bytes.pop();
                }
                if line_bytes.ends_with(b"\r") {
                    line_bytes.pop();
                }
                let line = String::from_utf8_lossy(&line_bytes);
                if !on_line(&line) {
                    return Ok(());
                }
            }
        }
    }
    Ok(())
}
