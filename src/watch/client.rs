use anyhow::{anyhow, Context, Result};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

/// Strict fail-open timeouts from RFC-0001 Section 9.2:
/// 50ms connect / 100ms read-write timeout.
pub const WATCH_CONNECT_TIMEOUT: Duration = Duration::from_millis(50);
pub const WATCH_IO_TIMEOUT: Duration = Duration::from_millis(100);

/// Perform a 1-line NDJSON RPC against `watch.sock` with strict sub-100ms fail-open timeouts.
pub fn watch_rpc_sync(sock_path: &Path, request: &Value) -> Result<Value> {
    // UnixStream::connect on local domain sockets is non-blocking/instant if listening,
    // and we bound read/write strictly to 100ms so hooks never stall.
    let mut stream = UnixStream::connect(sock_path)
        .with_context(|| format!("connect watch.sock {}", sock_path.display()))?;
    stream.set_read_timeout(Some(WATCH_IO_TIMEOUT))?;
    stream.set_write_timeout(Some(WATCH_CONNECT_TIMEOUT))?;

    let mut line = serde_json::to_string(request)?;
    line.push('\n');
    stream.write_all(line.as_bytes())?;
    stream.flush()?;

    let mut reader = BufReader::new(stream);
    let mut resp_line = String::new();
    let n = reader.read_line(&mut resp_line)?;
    if n == 0 {
        return Err(anyhow!("empty response from watch.sock"));
    }
    let parsed: Value = serde_json::from_str(resp_line.trim())?;
    Ok(parsed)
}

/// Read-only sync barrier poke (`{"op":"sync","min_seq":N}`) called by `apo mcp`
/// after `check_inbox` / `ack_message` / `reply_message`.
pub fn watch_sync_barrier(sock_path: &Path, min_seq: i64) -> Result<bool> {
    let resp = watch_rpc_sync(
        sock_path,
        &json!({
            "op": "sync",
            "min_seq": min_seq,
        }),
    )?;
    Ok(resp
        .get("synced")
        .and_then(|v| v.as_bool())
        .unwrap_or(false))
}

pub fn watch_ping(sock_path: &Path) -> Result<Value> {
    watch_rpc_sync(sock_path, &json!({ "op": "ping" }))
}
