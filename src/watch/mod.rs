pub mod client;
pub mod install;
pub mod notify;
pub mod state;
pub mod worker;

use crate::config::HostConfig;
use crate::crypto::set_file_mode_0600;
use crate::db::models::{AgentInboxSummary, StreamEvent};
use crate::server::UpsertSessionResponse;
use crate::watch::notify::send_notification;
use crate::watch::state::WatchState;
use crate::watch::worker::WorkerScheduler;
use anyhow::{Context, Result};
use chrono::Utc;
use futures_util::StreamExt;
use serde::Deserialize;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::watch;

struct WatchContext {
    config: HostConfig,
    host_token: String,
    http: reqwest::Client,
    state: WatchState,
    workers: WorkerScheduler,
    seq_tx: watch::Sender<i64>,
    seq_rx: watch::Receiver<i64>,
}

pub struct RunningWatch {
    pub sock_path: PathBuf,
    pub state: WatchState,
    shutdown_tx: Option<watch::Sender<bool>>,
}

impl RunningWatch {
    pub fn shutdown(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
    }
}

impl Drop for RunningWatch {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Start `apo watch`: local NDJSON `watch.sock` + authenticated `/v1/host/events` SSE loop.
pub async fn start_watch(config: HostConfig) -> Result<RunningWatch> {
    let host_token = config.read_host_token()?;
    let state_path = config.state_db_path();
    let state = WatchState::open(&state_path)?;
    let initial_seq = state.get_last_event_seq().unwrap_or(0);
    let (seq_tx, seq_rx) = watch::channel(initial_seq);

    let http = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(5))
        .build()?;
    let workers = WorkerScheduler::new(config.headless_workers.clone());

    let ctx = Arc::new(WatchContext {
        config: config.clone(),
        host_token,
        http,
        state: state.clone(),
        workers,
        seq_tx,
        seq_rx,
    });

    let sock_path = config.watch_socket_path();
    if let Some(parent) = sock_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if sock_path.exists() {
        let _ = std::fs::remove_file(&sock_path);
    }
    let listener = UnixListener::bind(&sock_path)
        .with_context(|| format!("bind watch.sock at {}", sock_path.display()))?;
    set_file_mode_0600(&sock_path)?;

    let (shutdown_tx, mut shutdown_rx_sock) = watch::channel(false);
    let mut shutdown_rx_sse = shutdown_tx.subscribe();

    // Task 1: 1-line NDJSON watch.sock RPC server
    let ctx_sock = ctx.clone();
    let sock_cleanup = sock_path.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx_sock.changed() => break,
                res = listener.accept() => {
                    let Ok((stream, _)) = res else { continue; };
                    let c = ctx_sock.clone();
                    tokio::spawn(async move {
                        let _ = handle_watch_conn(c, stream).await;
                    });
                }
            }
        }
        let _ = std::fs::remove_file(&sock_cleanup);
    });

    // Task 2: Authenticated /v1/host/events SSE consumer with Last-Event-ID & resync
    let ctx_sse = ctx.clone();
    tokio::spawn(async move {
        let mut backoff = Duration::from_millis(250);
        loop {
            if *shutdown_rx_sse.borrow() {
                break;
            }
            // Reconcile inbox summary before/on reconnect so watermarks are accurate.
            let _ = reconcile_inbox_summary(&ctx_sse).await;

            let sse_future = run_host_sse_once(&ctx_sse);
            tokio::select! {
                _ = shutdown_rx_sse.changed() => break,
                res = sse_future => {
                    match res {
                        Ok(()) => {
                            backoff = Duration::from_millis(250);
                        }
                        Err(e) => {
                            tracing::debug!("host SSE disconnected: {}", e);
                            tokio::select! {
                                _ = shutdown_rx_sse.changed() => break,
                                _ = tokio::time::sleep(backoff) => {}
                            }
                            backoff = (backoff * 2).min(Duration::from_secs(10));
                        }
                    }
                }
            }
        }
    });

    Ok(RunningWatch {
        sock_path,
        state,
        shutdown_tx: Some(shutdown_tx),
    })
}

async fn handle_watch_conn(ctx: Arc<WatchContext>, stream: UnixStream) -> Result<()> {
    let (reader, mut writer) = stream.into_split();
    let mut buf_reader = BufReader::new(reader);
    let mut line = String::new();
    let n = buf_reader.read_line(&mut line).await?;
    if n == 0 {
        return Ok(());
    }

    let resp = match serde_json::from_str::<Value>(line.trim()) {
        Ok(req) => dispatch_watch_rpc(&ctx, req).await,
        Err(e) => json!({ "ok": false, "error": format!("invalid json: {}", e) }),
    };

    let mut out = serde_json::to_string(&resp)?;
    out.push('\n');
    writer.write_all(out.as_bytes()).await?;
    writer.flush().await?;
    Ok(())
}

async fn dispatch_watch_rpc(ctx: &WatchContext, req: Value) -> Value {
    let op = req.get("op").and_then(|v| v.as_str()).unwrap_or("");
    match op {
        "ping" => {
            let seq = *ctx.seq_rx.borrow();
            json!({ "ok": true, "event_seq": seq })
        }

        // Read-only barrier poke: waits <=100ms for authenticated SSE to reach >= min_seq.
        "sync" => {
            let min_seq = req.get("min_seq").and_then(|v| v.as_i64()).unwrap_or(0);
            let mut rx = ctx.seq_rx.clone();
            if *rx.borrow() >= min_seq {
                return json!({ "ok": true, "synced": true, "event_seq": *rx.borrow() });
            }
            let wait = tokio::time::timeout(Duration::from_millis(100), async move {
                while *rx.borrow() < min_seq {
                    if rx.changed().await.is_err() {
                        break;
                    }
                }
                *rx.borrow()
            })
            .await;

            match wait {
                Ok(seq) => json!({ "ok": true, "synced": seq >= min_seq, "event_seq": seq }),
                Err(_) => {
                    let cur = *ctx.seq_rx.borrow();
                    json!({ "ok": true, "synced": cur >= min_seq, "event_seq": cur })
                }
            }
        }

        // Lazy session upsert (cached in watch-state.db with optional throttle)
        "upsert_session" => {
            let Some(runtime) = req.get("runtime").and_then(|v| v.as_str()) else {
                return json!({ "ok": false, "error": "missing runtime" });
            };
            let Some(session_id) = req.get("session_id").and_then(|v| v.as_str()) else {
                return json!({ "ok": false, "error": "missing session_id" });
            };
            let cwd = req.get("cwd").and_then(|v| v.as_str()).map(String::from);
            let git_branch = req
                .get("git_branch")
                .and_then(|v| v.as_str())
                .map(String::from);
            let preferred_agent_id = req
                .get("preferred_agent_id")
                .and_then(|v| v.as_str())
                .map(String::from);
            let throttle_secs = req
                .get("throttle_secs")
                .and_then(|v| v.as_i64())
                .unwrap_or(0);

            let now_epoch = Utc::now().timestamp();
            let cached = ctx
                .state
                .get_cached_session(runtime, session_id)
                .ok()
                .flatten();

            if let Some(ref c) = cached {
                if !c.session_secret.is_empty()
                    && (throttle_secs == 0 || (now_epoch - c.last_upsert_epoch) < throttle_secs)
                {
                    return json!({
                        "ok": true,
                        "agent_id": c.agent_id,
                        "session_secret": c.session_secret,
                        "cached": true,
                    });
                }
            }

            let refresh_only = cached
                .as_ref()
                .is_some_and(|c| !c.session_secret.is_empty());
            let url = format!(
                "{}/v1/host/sessions/upsert",
                ctx.config.hub.url.trim_end_matches('/')
            );
            let resp = ctx
                .http
                .post(&url)
                .bearer_auth(&ctx.host_token)
                .timeout(Duration::from_secs(3))
                .json(&json!({
                    "runtime": runtime,
                    "runtime_sess_id": session_id,
                    "cwd": cwd,
                    "git_branch": git_branch,
                    "preferred_agent_id": preferred_agent_id,
                    "refresh_only": refresh_only,
                }))
                .send()
                .await;

            match resp {
                Ok(r) if r.status().is_success() => match r.json::<UpsertSessionResponse>().await {
                    Ok(body) => {
                        match ctx.state.upsert_cached_session(
                            runtime,
                            session_id,
                            &body.agent_id,
                            body.session_secret.as_deref(),
                            now_epoch,
                        ) {
                            Ok(saved) => json!({
                                "ok": true,
                                "agent_id": saved.agent_id,
                                "session_secret": saved.session_secret,
                                "cached": false,
                            }),
                            Err(e) => json!({ "ok": false, "error": e.to_string() }),
                        }
                    }
                    Err(e) => json!({ "ok": false, "error": format!("decode upsert: {}", e) }),
                },
                Ok(r) => json!({ "ok": false, "error": format!("hub upsert status {}", r.status()) }),
                Err(e) => {
                    // Fail gracefully to cached credentials if hub is temporarily unreachable
                    if let Some(c) = cached.filter(|c| !c.session_secret.is_empty()) {
                        json!({
                            "ok": true,
                            "agent_id": c.agent_id,
                            "session_secret": c.session_secret,
                            "cached": true,
                        })
                    } else {
                        json!({ "ok": false, "error": format!("hub upsert failed: {}", e) })
                    }
                }
            }
        }

        // Atomic check_and_latch: returns static counts only (zero peer text)
        "check_and_latch" => {
            let Some(runtime) = req.get("runtime").and_then(|v| v.as_str()) else {
                return json!({ "ok": false, "error": "missing runtime" });
            };
            let Some(session_id) = req.get("session_id").and_then(|v| v.as_str()) else {
                return json!({ "ok": false, "error": "missing session_id" });
            };
            let latch = req.get("latch").and_then(|v| v.as_bool()).unwrap_or(true);
            match ctx.state.check_and_latch(runtime, session_id, latch) {
                Ok(res) => json!({
                    "ok": true,
                    "found": res.found,
                    "agent_id": res.agent_id,
                    "unread_count": res.unread_count,
                    "latest_deliverable_seq": res.latest_deliverable_seq,
                    "last_nudged_seq": res.last_nudged_seq,
                    "should_nudge": res.should_nudge,
                }),
                Err(e) => json!({ "ok": false, "error": e.to_string() }),
            }
        }

        // Reject any write backdoor or unknown operation
        other => json!({
            "ok": false,
            "error": format!("unsupported watch.sock op '{}' (read-only barrier & query interface)", other),
        }),
    }
}

#[derive(Debug, Deserialize)]
struct InboxSummaryResponse {
    current_event_seq: i64,
    agents: Vec<AgentInboxSummary>,
}

async fn reconcile_inbox_summary(ctx: &WatchContext) -> Result<()> {
    let url = format!(
        "{}/v1/host/inbox/summary",
        ctx.config.hub.url.trim_end_matches('/')
    );
    let resp = ctx
        .http
        .get(&url)
        .bearer_auth(&ctx.host_token)
        .timeout(Duration::from_secs(5))
        .send()
        .await?;
    if !resp.status().is_success() {
        return Ok(());
    }
    let summary: InboxSummaryResponse = resp.json().await?;
    for a in summary.agents {
        let _ = ctx.state.record_inbox_update(
            &a.agent_id,
            a.unread_count,
            if a.latest_deliverable_seq > 0 {
                Some(a.latest_deliverable_seq)
            } else {
                None
            },
        );
    }
    let next = ctx
        .state
        .advance_last_event_seq(summary.current_event_seq)?;
    let _ = ctx.seq_tx.send(next);
    Ok(())
}

async fn run_host_sse_once(ctx: &WatchContext) -> Result<()> {
    let last_seq = ctx.state.get_last_event_seq().unwrap_or(0);
    let url = format!(
        "{}/v1/host/events",
        ctx.config.hub.url.trim_end_matches('/')
    );
    let mut req = ctx
        .http
        .get(&url)
        .bearer_auth(&ctx.host_token)
        .header("accept", "text/event-stream");
    if last_seq > 0 {
        req = req.header("last-event-id", last_seq.to_string());
    }

    let resp = req.send().await?;
    if !resp.status().is_success() {
        anyhow::bail!("SSE status {}", resp.status());
    }

    let mut stream = resp.bytes_stream();
    let mut buf = String::new();
    let mut event_name = String::new();
    let mut event_id: Option<i64> = None;
    let mut data_lines: Vec<String> = Vec::new();

    while let Some(chunk) = stream.next().await {
        let bytes = chunk?;
        buf.push_str(&String::from_utf8_lossy(&bytes));
        while let Some(pos) = buf.find('\n') {
            let raw_line = buf[..pos].trim_end_matches('\r').to_string();
            buf.drain(..=pos);

            if raw_line.is_empty() {
                if !data_lines.is_empty() || !event_name.is_empty() {
                    let data = data_lines.join("\n");
                    process_sse_frame(ctx, &event_name, event_id, &data).await;
                    event_name.clear();
                    event_id = None;
                    data_lines.clear();
                }
                continue;
            }
            if raw_line.starts_with(':') {
                continue;
            }
            if let Some(v) = raw_line.strip_prefix("event:") {
                event_name = v.trim().to_string();
            } else if let Some(v) = raw_line.strip_prefix("id:") {
                event_id = v.trim().parse::<i64>().ok();
            } else if let Some(v) = raw_line.strip_prefix("data:") {
                data_lines.push(v.trim_start().to_string());
            }
        }
    }
    Ok(())
}

async fn process_sse_frame(
    ctx: &WatchContext,
    event_name: &str,
    _event_id: Option<i64>,
    data: &str,
) {
    if event_name == "resync_required" {
        tracing::warn!("SSE resync_required received; reconciling inbox summary");
        let _ = reconcile_inbox_summary(ctx).await;
        return;
    }

    let Ok(ev) = serde_json::from_str::<StreamEvent>(data) else {
        return;
    };

    if let Ok(payload) = serde_json::from_str::<Value>(&ev.payload_json) {
        let unread_count = payload.get("unread_count").and_then(|v| v.as_i64());
        if let (Some(agent_id), Some(unread)) = (ev.target_agent_id.as_deref(), unread_count) {
            let deliverable_seq = if ev.event_type == "message.deliverable" {
                Some(ev.event_seq)
            } else {
                None
            };
            let _ = ctx
                .state
                .record_inbox_update(agent_id, unread, deliverable_seq);

            if ev.event_type == "message.deliverable" {
                if ctx.workers.is_headless_worker(agent_id) {
                    ctx.workers.schedule_wake(agent_id);
                } else {
                    // Static notification text only (never raw untrusted peer text!)
                    let msg = if unread == 1 {
                        "1 unread message in APO inbox.".to_string()
                    } else {
                        format!("{} unread messages in APO inbox.", unread)
                    };
                    let _ = send_notification(&ctx.config.notifications, "APO", &msg, None).await;
                }
            }
        }
    }

    if let Ok(next_seq) = ctx.state.advance_last_event_seq(ev.event_seq) {
        let _ = ctx.seq_tx.send(next_seq);
    }
}
