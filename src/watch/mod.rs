pub mod client;
pub mod install;
pub mod notify;
pub mod paradev;
pub mod state;
pub mod worker;

use crate::config::{expand_tilde, HostConfig};
use crate::crypto::{set_dir_mode_0700, set_file_mode_0600};
use crate::db::models::{AgentInboxSummary, StreamEvent};
use crate::hooks::detect_git_branch;
use crate::server::UpsertSessionResponse;
use crate::watch::notify::send_notification;
use crate::watch::state::{CachedSession, WatchState};
use crate::watch::worker::{headless_session_id, FlockGuard, WorkerScheduler};
use anyhow::{anyhow, Context, Result};
use chrono::Utc;
use futures_util::StreamExt;
use rand::Rng;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{watch, Mutex as AsyncMutex};

const MAX_WATCH_SOCK_REQUEST_BYTES: u64 = 64 * 1024;
const WATCH_SOCK_READ_TIMEOUT: Duration = Duration::from_millis(100);
const MIN_HEALTHY_SSE_DURATION: Duration = Duration::from_secs(10);
pub const DEFAULT_SSE_IDLE_TIMEOUT: Duration = Duration::from_secs(45);
pub const DEFAULT_HEADLESS_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(600);
const HEADLESS_RETRY_INTERVAL: Duration = Duration::from_secs(5);
const SSE_HEADERS_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_SSE_LINE_BYTES: usize = 1024 * 1024;
const MAX_SSE_DATA_BYTES: usize = 2 * 1024 * 1024;

type UpsertLocks = HashMap<(String, String), Weak<AsyncMutex<()>>>;

struct WatchContext {
    config: HostConfig,
    host_token: String,
    http: reqwest::Client,
    state: WatchState,
    workers: WorkerScheduler,
    seq_tx: watch::Sender<i64>,
    seq_rx: watch::Receiver<i64>,
    upsert_locks: Mutex<UpsertLocks>,
    sse_idle_timeout: Duration,
}

impl WatchContext {
    fn upsert_lock(&self, runtime: &str, session_id: &str) -> Arc<AsyncMutex<()>> {
        let mut locks = self.upsert_locks.lock().unwrap();
        locks.retain(|_, lock| lock.strong_count() > 0);
        let slot = locks
            .entry((runtime.into(), session_id.into()))
            .or_default();
        if let Some(lock) = slot.upgrade() {
            return lock;
        }
        let lock = Arc::new(AsyncMutex::new(()));
        *slot = Arc::downgrade(&lock);
        lock
    }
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
    start_watch_with_sse_idle_timeout(config, DEFAULT_SSE_IDLE_TIMEOUT).await
}

/// Start `apo watch` with an explicit SSE idle timeout (used in tests and custom profiles).
pub async fn start_watch_with_sse_idle_timeout(
    config: HostConfig,
    sse_idle_timeout: Duration,
) -> Result<RunningWatch> {
    let host_token = config.read_host_token()?;
    let state_path = config.state_db_path();
    let state = WatchState::open(&state_path)?;
    let initial_seq = state.get_last_event_seq().unwrap_or(0);
    let (seq_tx, seq_rx) = watch::channel(initial_seq);

    let http = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(5))
        .build()?;
    let workers = WorkerScheduler::new(config.headless_workers.clone()).with_state(state.clone());

    let ctx = Arc::new(WatchContext {
        config: config.clone(),
        host_token,
        http,
        state: state.clone(),
        workers,
        seq_tx,
        seq_rx,
        upsert_locks: Mutex::default(),
        sse_idle_timeout,
    });

    let sock_path = config.watch_socket_path();
    // Item 17: Enforce 0700 on parent dir and acquire exclusive daemon `watch.lock` BEFORE unlinking!
    if let Some(parent) = sock_path.parent() {
        std::fs::create_dir_all(parent)?;
        set_dir_mode_0700(parent)?;
    }
    let lock_path = sock_path.with_extension("lock");
    let daemon_lock = FlockGuard::try_acquire(&lock_path)?
        .ok_or_else(|| anyhow!("another apo watch instance already holds {}", lock_path.display()))?;

    if sock_path.exists() {
        let _ = std::fs::remove_file(&sock_path);
    }
    let listener = UnixListener::bind(&sock_path)
        .with_context(|| format!("bind watch.sock at {}", sock_path.display()))?;
    set_file_mode_0600(&sock_path)?;

    let (shutdown_tx, mut shutdown_rx_sock) = watch::channel(false);
    let mut shutdown_rx_sse = shutdown_tx.subscribe();

    // Task 1: 1-line NDJSON watch.sock RPC server (bounded 64 KiB read + 100ms timeout).
    // Item 12: Move `daemon_lock` into the accept-loop task so `watch.sock` is ALWAYS unlinked
    // BEFORE `watch.lock` is released on shutdown!
    let ctx_sock = ctx.clone();
    let sock_cleanup = sock_path.clone();
    tokio::spawn(async move {
        let _lock = daemon_lock;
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
        drop(_lock);
    });

    // Task 2: Authenticated /v1/host/events SSE consumer with Last-Event-ID, resync, and backoff+jitter
    let ctx_sse = ctx.clone();
    tokio::spawn(async move {
        let mut backoff = Duration::from_millis(250);
        let mut skip_next_reconcile = false;
        loop {
            if *shutdown_rx_sse.borrow() {
                break;
            }
            // Item 12: Avoid double-reconciling immediately after `resync_required` already reconciled!
            if !skip_next_reconcile {
                let _ = reconcile_inbox_summary(&ctx_sse).await;
            }
            skip_next_reconcile = false;

            let started = Instant::now();
            let sse_future = run_host_sse_once(&ctx_sse);
            tokio::select! {
                _ = shutdown_rx_sse.changed() => break,
                res = sse_future => {
                    let healthy = match res {
                        Ok(outcome) => {
                            if outcome.just_reconciled {
                                skip_next_reconcile = true;
                            }
                            outcome.yielded_real_event
                                || started.elapsed() >= MIN_HEALTHY_SSE_DURATION
                        }
                        Err(e) => {
                            tracing::debug!("host SSE disconnected: {}", e);
                            false
                        }
                    };
                    if healthy {
                        backoff = Duration::from_millis(250);
                    }
                    let jitter_ms =
                        rand::thread_rng().gen_range(0..=(backoff.as_millis() as u64 / 4).max(1));
                    let sleep_dur = backoff + Duration::from_millis(jitter_ms);
                    tokio::select! {
                        _ = shutdown_rx_sse.changed() => break,
                        _ = tokio::time::sleep(sleep_dur) => {}
                    }
                    if !healthy {
                        backoff = (backoff * 2).min(Duration::from_secs(10));
                    }
                }
            }
        }
    });

    // Task 3: Register and periodically heartbeat configured `[[headless_workers]]` so sleeping
    // remote workers remain discoverable in `list_peers` and have cached credentials on wake.
    if !ctx.config.headless_workers.is_empty() {
        let ctx_hb = ctx.clone();
        let mut shutdown_rx_hb = shutdown_tx.subscribe();
        tokio::spawn(async move {
            loop {
                if *shutdown_rx_hb.borrow() {
                    break;
                }
                let mut all_ok = true;
                for worker in &ctx_hb.config.headless_workers {
                    let sess_id = headless_session_id(&worker.agent_id);
                    let cwd_path = expand_tilde(&worker.cwd);
                    let cwd_str = cwd_path.to_string_lossy().into_owned();
                    let git_branch = detect_git_branch(Some(&cwd_str));
                    if let Err(e) = perform_hub_upsert(
                        &ctx_hb,
                        "headless",
                        &sess_id,
                        Some(&cwd_str),
                        git_branch.as_deref(),
                        Some(&worker.agent_id),
                        Upsert::Heartbeat,
                        None,
                    )
                    .await
                    {
                        tracing::debug!(
                            "headless worker '{}' heartbeat failed: {}",
                            worker.agent_id,
                            e
                        );
                        all_ok = false;
                    }
                }
                let wait_dur = if all_ok {
                    DEFAULT_HEADLESS_HEARTBEAT_INTERVAL
                } else {
                    HEADLESS_RETRY_INTERVAL
                };
                tokio::select! {
                    _ = shutdown_rx_hb.changed() => break,
                    _ = tokio::time::sleep(wait_dur) => {}
                }
            }
        });
    }

    if let Some(cfg) = config.paradev {
        let mut done = shutdown_tx.subscribe();
        tokio::spawn(async move {
            tokio::select! {
                _ = done.changed() => (),
                _ = paradev::run(ctx, cfg) => (),
            }
        });
    }

    Ok(RunningWatch {
        sock_path,
        state,
        shutdown_tx: Some(shutdown_tx),
    })
}

async fn handle_watch_conn(ctx: Arc<WatchContext>, stream: UnixStream) -> Result<()> {
    let (reader, mut writer) = stream.into_split();
    let limited = reader.take(MAX_WATCH_SOCK_REQUEST_BYTES);
    let mut buf_reader = BufReader::new(limited);
    let mut raw_line = Vec::new();
    let read_res = tokio::time::timeout(
        WATCH_SOCK_READ_TIMEOUT,
        buf_reader.read_until(b'\n', &mut raw_line),
    )
    .await;

    let n = match read_res {
        Ok(Ok(n)) => n,
        _ => return Ok(()),
    };
    if n == 0 {
        return Ok(());
    }
    if raw_line.len() as u64 >= MAX_WATCH_SOCK_REQUEST_BYTES && !raw_line.ends_with(b"\n") {
        let err = json!({ "ok": false, "error": "request exceeds 64 KiB limit" });
        let _ = writer.write_all(format!("{}\n", err).as_bytes()).await;
        return Ok(());
    }

    let line = String::from_utf8_lossy(&raw_line);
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

fn cached_credentials(ctx: &WatchContext, runtime: &str, session_id: &str) -> Value {
    match ctx.state.get_cached_session(runtime, session_id) {
        Ok(Some(s)) if !s.session_secret.is_empty() => {
            json!({"ok":true, "cached":true,"agent_id":s.agent_id,"session_secret":s.session_secret})
        }
        _ => json!({"ok":false,"error":"unregistered session"}),
    }
}

async fn dispatch_watch_rpc(ctx: &Arc<WatchContext>, req: Value) -> Value {
    let op = req.get("op").and_then(|v| v.as_str()).unwrap_or("");
    // Native hooks and the CLI share the mailbox discovered by the watcher.
    let paradev_id = match (
        ctx.config.paradev.as_ref(),
        req["paradev_terminal"].as_str(),
    ) {
        (Some(_), Some(terminal)) => {
            let engine = match (op, req["runtime"].as_str()) {
                ("paradev_session", _) => req["engine"].as_str(),
                ("upsert_session" | "check_and_latch", Some("claude")) => Some("claude"),
                ("upsert_session" | "check_and_latch", Some("antigravity")) => Some("agy"),
                _ => None,
            };
            if engine.is_some() || op == "paradev_session" {
                // A hook can run before discovery. Never fall back to a second native mailbox.
                let Ok(Some(id)) = ctx.state.paradev_session(terminal, engine) else {
                    return json!({"ok":false,"error":"unregistered Paradev terminal"});
                };
                Some(id)
            } else {
                None
            }
        }
        _ => None,
    };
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

        "paradev_session" | "upsert_session" if op == "paradev_session" || paradev_id.is_some() => {
            match paradev_id {
                Some(id) => cached_credentials(ctx, "paradev", &id),
                None => json!({"ok":false,"error":"unregistered Paradev terminal"}),
            }
        }

        // Item 5 + Item 13: Lazy session upsert.
        // Cached callers never wait on a background refresh.
        "headless_session" | "upsert_session" => {
            // Startup mail can wake a worker before its heartbeat. Join registration
            // using only the configured worker identity, ignoring other caller fields.
            let req = if op == "headless_session" {
                let Some(id) = req["worker_id"]
                    .as_str()
                    .filter(|id| ctx.workers.is_headless_worker(id))
                else {
                    return json!({"ok":false,"error":"unknown headless worker"});
                };
                json!({
                    "runtime": "headless",
                    "session_id": headless_session_id(id),
                    "preferred_agent_id": id,
                })
            } else {
                req
            };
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
                if !c.session_secret.is_empty() {
                    let metadata_changed = (cwd.is_some() && cwd != c.last_cwd)
                        || (git_branch.is_some() && git_branch != c.last_git_branch);
                    let throttle_expired =
                        throttle_secs > 0 && (now_epoch - c.last_upsert_epoch) >= throttle_secs;

                    if metadata_changed || throttle_expired {
                        let bg_ctx = ctx.clone();
                        let runtime = runtime.to_string();
                        let session_id = session_id.to_string();
                        tokio::spawn(async move {
                            let _ = perform_hub_upsert(
                                &bg_ctx,
                                &runtime,
                                &session_id,
                                cwd.as_deref(),
                                git_branch.as_deref(),
                                preferred_agent_id.as_deref(),
                                Upsert::BackgroundRefresh,
                                None,
                            )
                            .await;
                        });
                    }

                    return json!({
                        "ok": true,
                        "agent_id": c.agent_id,
                        "session_secret": c.session_secret,
                        "cached": true,
                    });
                }
            }

            // First-time registration (no cached secret yet): perform hub upsert now
            match perform_hub_upsert(
                ctx,
                runtime,
                session_id,
                cwd.as_deref(),
                git_branch.as_deref(),
                preferred_agent_id.as_deref(),
                Upsert::Register,
                None,
            )
            .await
            {
                Ok((saved, cached)) => json!({
                    "ok": true,
                    "agent_id": saved.agent_id,
                    "session_secret": saved.session_secret,
                    "cached": cached,
                }),
                Err(e) => json!({ "ok": false, "error": e.to_string() }),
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
            let (runtime, session_id) = match paradev_id.as_deref() {
                Some(id) => ("paradev", id),
                None => (runtime, session_id),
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

enum Upsert {
    Register,
    BackgroundRefresh,
    Heartbeat,
}

#[allow(clippy::too_many_arguments)]
async fn perform_hub_upsert(
    ctx: &WatchContext,
    runtime: &str,
    session_id: &str,
    cwd: Option<&str>,
    git_branch: Option<&str>,
    preferred_agent_id: Option<&str>,
    mode: Upsert,
    initial_summary: Option<&str>,
) -> Result<(CachedSession, bool /* cached */)> {
    let lock = ctx.upsert_lock(runtime, session_id);
    let _guard = match mode {
        Upsert::BackgroundRefresh => lock.try_lock()?,
        _ => lock.lock().await,
    };
    // Another hook or heartbeat may have registered while we waited. Repeating
    // registration would invalidate the secret already returned to that caller.
    let cached = ctx
        .state
        .get_cached_session(runtime, session_id)?
        .filter(|session| !session.session_secret.is_empty());
    let refresh_only = cached.is_some();
    if let (Upsert::Register, Some(session)) = (mode, cached) {
        return Ok((session, true));
    }

    let url = format!(
        "{}/v1/host/sessions/upsert",
        ctx.config.hub.url.trim_end_matches('/')
    );
    let send_upsert = |pref: Option<&str>| {
        ctx.http
            .post(&url)
            .bearer_auth(&ctx.host_token)
            .timeout(Duration::from_secs(3))
            .json(&json!({
                "runtime": runtime,
                "runtime_sess_id": session_id,
                "cwd": cwd,
                "git_branch": git_branch,
                "preferred_agent_id": pref,
                "refresh_only": refresh_only,
                "initial_summary": initial_summary,
            }))
            .send()
    };

    let mut r = send_upsert(preferred_agent_id)
        .await
        .context("hub upsert request failed")?;
    // If a pinned interactive repo ID (e.g. `.apo-agent` or `APO_PREFERRED_AGENT_ID`) is already
    // claimed by another active session (409 Conflict), fall back to a derived ID so the second
    // session still registers cleanly without weakening server-side anti-squatting.
    if r.status() == reqwest::StatusCode::CONFLICT
        && preferred_agent_id.is_some()
        && runtime != "headless"
    {
        r = send_upsert(None)
            .await
            .context("hub upsert fallback request failed")?;
    }
    if !r.status().is_success() {
        anyhow::bail!("hub upsert status {}", r.status());
    }
    let body: UpsertSessionResponse = r.json().await.context("decode hub upsert")?;
    let now_epoch = Utc::now().timestamp();
    let saved = ctx.state.upsert_cached_session(
        runtime,
        session_id,
        &body.agent_id,
        body.session_secret.as_deref(),
        now_epoch,
        cwd,
        git_branch,
    )?;
    Ok((saved, false))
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
        anyhow::bail!("inbox summary status {}", resp.status());
    }
    let summary: InboxSummaryResponse = resp.json().await?;
    if summary.current_event_seq < ctx.state.get_last_event_seq()? {
        ctx.state.reset_event_watermarks()?;
    }
    for a in summary.agents {
        ctx.state.record_inbox_update(
            &a.agent_id,
            a.unread_count,
            if a.latest_deliverable_seq > 0 {
                Some(a.latest_deliverable_seq)
            } else {
                None
            },
            summary.current_event_seq,
        )?;
        if a.unread_count > 0 && ctx.workers.is_headless_worker(&a.agent_id) {
            ctx.workers.schedule_wake(&a.agent_id);
        }
    }
    let next = ctx
        .state
        .advance_last_event_seq(summary.current_event_seq)?;
    let _ = ctx.seq_tx.send(next);
    Ok(())
}

struct SseRunOutcome {
    yielded_real_event: bool,
    just_reconciled: bool,
}

enum FrameAction {
    RealEvent,
    Ignored,
    ReconciledReconnect,
}

/// Consume `/v1/host/events` until EOF, error, or `resync_required`.
/// Item 12: Bounded line buffer (1 MiB) and data buffer (2 MiB); distinguishes real events from `resync_required`.
async fn run_host_sse_once(ctx: &WatchContext) -> Result<SseRunOutcome> {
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

    let resp = tokio::time::timeout(SSE_HEADERS_TIMEOUT, req.send())
        .await
        .map_err(|_| anyhow!("SSE response headers timeout"))??;
    if !resp.status().is_success() {
        anyhow::bail!("SSE status {}", resp.status());
    }

    let mut stream = resp.bytes_stream();
    let mut raw_buf: Vec<u8> = Vec::new();
    let mut event_name = String::new();
    let mut event_id: Option<i64> = None;
    let mut data_lines: Vec<String> = Vec::new();
    let mut data_bytes: usize = 0;
    let mut yielded_real_event = false;

    loop {
        let chunk = match tokio::time::timeout(ctx.sse_idle_timeout, stream.next()).await {
            Ok(Some(c)) => c,
            Ok(None) => break,
            Err(_) => {
                anyhow::bail!(
                    "SSE idle timeout after {:?} (no frames or keepalives received)",
                    ctx.sse_idle_timeout
                );
            }
        };
        let bytes = chunk?;
        raw_buf.extend_from_slice(&bytes);
        if raw_buf.len() > MAX_SSE_LINE_BYTES && !raw_buf.contains(&b'\n') {
            anyhow::bail!("SSE line exceeds {} byte cap", MAX_SSE_LINE_BYTES);
        }
        while let Some(pos) = raw_buf.iter().position(|&b| b == b'\n') {
            if pos > MAX_SSE_LINE_BYTES {
                anyhow::bail!("SSE line exceeds {} byte cap", MAX_SSE_LINE_BYTES);
            }
            let mut line_bytes: Vec<u8> = raw_buf.drain(..=pos).collect();
            if line_bytes.ends_with(b"\n") {
                line_bytes.pop();
            }
            if line_bytes.ends_with(b"\r") {
                line_bytes.pop();
            }
            let raw_line = String::from_utf8_lossy(&line_bytes).into_owned();

            if raw_line.is_empty() {
                if !data_lines.is_empty() || !event_name.is_empty() {
                    let data = data_lines.join("\n");
                    let action = process_sse_frame(ctx, &event_name, event_id, &data).await?;
                    event_name.clear();
                    event_id = None;
                    data_lines.clear();
                    data_bytes = 0;
                    match action {
                        FrameAction::RealEvent => yielded_real_event = true,
                        FrameAction::Ignored => {}
                        FrameAction::ReconciledReconnect => {
                            return Ok(SseRunOutcome {
                                yielded_real_event,
                                just_reconciled: true,
                            });
                        }
                    }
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
                let piece = v.trim_start().to_string();
                data_bytes = data_bytes.saturating_add(piece.len());
                if data_bytes > MAX_SSE_DATA_BYTES {
                    anyhow::bail!("SSE frame data exceeds {} byte cap", MAX_SSE_DATA_BYTES);
                }
                data_lines.push(piece);
            }
        }
    }
    Ok(SseRunOutcome {
        yielded_real_event,
        just_reconciled: false,
    })
}

async fn process_sse_frame(
    ctx: &WatchContext,
    event_name: &str,
    _event_id: Option<i64>,
    data: &str,
) -> Result<FrameAction> {
    if event_name == "resync_required" {
        tracing::warn!("SSE resync_required received; reconciling inbox summary and reconnecting");
        reconcile_inbox_summary(ctx).await?;
        return Ok(FrameAction::ReconciledReconnect);
    }

    let Ok(ev) = serde_json::from_str::<StreamEvent>(data) else {
        return Ok(FrameAction::Ignored);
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
                .record_inbox_update(agent_id, unread, deliverable_seq, ev.event_seq);

            if ev.event_type == "message.deliverable" {
                if ctx.workers.is_headless_worker(agent_id) {
                    ctx.workers.schedule_wake(agent_id);
                } else {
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
    Ok(FrameAction::RealEvent)
}
