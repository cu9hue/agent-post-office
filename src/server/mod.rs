pub mod control_client;
pub mod mcp_handler;

use crate::config::{expand_tilde, HubConfig};
use crate::crypto::{constant_time_eq, set_dir_mode_0700, set_file_mode_0600, sha256_hex, KeyPair};
use crate::db::models::{ApoError, Host, StreamEvent};
use crate::db::Database;
use crate::policy::Tier;
use crate::server::mcp_handler::{handle_mcp_rpc, JsonRpcRequest};
use anyhow::{Context, Result};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use futures_util::stream::Stream;
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, UnixListener};
use tokio::sync::broadcast;
use tower::Service;

/// Token-bucket rate limiter with automatic idle-bucket eviction when map exceeds 1024 entries (Item 6).
pub struct AgentRateLimiter {
    capacity: f64,
    refill_per_sec: f64,
    buckets: Mutex<HashMap<String, (f64, Instant)>>,
}

impl AgentRateLimiter {
    pub fn new(per_minute: u32) -> Self {
        let cap = per_minute.max(1) as f64;
        Self {
            capacity: cap,
            refill_per_sec: cap / 60.0,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    pub fn allow(&self, key: &str) -> bool {
        let mut map = self.buckets.lock().unwrap();
        let now = Instant::now();
        if map.len() > 1024 {
            let cap = self.capacity;
            let rate = self.refill_per_sec;
            map.retain(|_, (tokens, last)| {
                let refilled = (*tokens + now.duration_since(*last).as_secs_f64() * rate).min(cap);
                refilled < cap
            });
        }
        let (tokens, last) = map.entry(key.to_string()).or_insert((self.capacity, now));
        let elapsed = now.duration_since(*last).as_secs_f64();
        *tokens = (*tokens + elapsed * self.refill_per_sec).min(self.capacity);
        *last = now;
        if *tokens >= 1.0 {
            *tokens -= 1.0;
            true
        } else {
            false
        }
    }

    pub fn bucket_count(&self) -> usize {
        self.buckets.lock().unwrap().len()
    }
}

pub struct AppState {
    pub config: HubConfig,
    pub db: Database,
    pub keypair: KeyPair,
    pub events_tx: broadcast::Sender<StreamEvent>,
    pub rate_limiter: AgentRateLimiter,
    pub host_rate_limiter: AgentRateLimiter,
}

#[derive(Clone)]
struct PlaneState {
    app: Arc<AppState>,
    is_unix_control_sock: bool,
}

impl AppState {
    pub fn new(config: HubConfig, db: Database, keypair: KeyPair) -> Arc<Self> {
        let (events_tx, _) = broadcast::channel(1024);
        // Item 6: Attach broadcaster to single-writer DB so StreamEvents emit in exact commit order!
        db.attach_broadcaster(events_tx.clone());
        let rate_limiter = AgentRateLimiter::new(config.rate_limit_per_min);
        let host_rate_limiter = AgentRateLimiter::new(config.rate_limit_per_min.saturating_mul(2));
        Arc::new(Self {
            config,
            db,
            keypair,
            events_tx,
            rate_limiter,
            host_rate_limiter,
        })
    }
}

#[derive(Debug)]
pub struct ApiError(pub ApoError);

impl From<ApoError> for ApiError {
    fn from(e: ApoError) -> Self {
        Self(e)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = match &self.0 {
            ApoError::Unauthorized(_) => StatusCode::UNAUTHORIZED,
            ApoError::Forbidden(_) => StatusCode::FORBIDDEN,
            ApoError::NotFound(_) => StatusCode::NOT_FOUND,
            ApoError::Conflict(_) => StatusCode::CONFLICT,
            ApoError::Halted { .. } => StatusCode::SERVICE_UNAVAILABLE,
            ApoError::TooManyRequests(_) => StatusCode::TOO_MANY_REQUESTS,
            ApoError::ServiceUnavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
            ApoError::BadRequest(_) => StatusCode::BAD_REQUEST,
            ApoError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        };
        let body = json!({ "error": self.0.to_string() });
        (status, Json(body)).into_response()
    }
}

/// Case-insensitive `Bearer <token>` extraction per RFC 7235.
fn extract_bearer(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(axum::http::header::AUTHORIZATION)?.to_str().ok()?;
    let trimmed = raw.trim();
    if trimmed.len() < 7 || !trimmed[..7].eq_ignore_ascii_case("bearer ") {
        return None;
    }
    let token = trimmed[7..].trim();
    if token.is_empty() {
        None
    } else {
        Some(token.to_string())
    }
}

async fn require_host_auth(state: &AppState, headers: &HeaderMap) -> Result<Host, ApiError> {
    let token = extract_bearer(headers)
        .ok_or_else(|| ApiError(ApoError::Unauthorized("missing host bearer token".to_string())))?;
    let host = state
        .db
        .authenticate_host(&token)
        .await?
        .ok_or_else(|| ApiError(ApoError::Unauthorized("invalid or revoked host token".to_string())))?;
    Ok(host)
}

/// Strict Human Control Plane auth (Item 12):
/// - On `control.sock`: allowed without any `Authorization` header (peer UID verified on accept + `0700` dir + `0600` socket).
/// - Whenever ANY `Authorization` header is present (any scheme, any casing, on HTTP OR `control.sock`):
///   fail closed unless it is a valid `Bearer <human_control_token>` (rejecting host tokens & malformed headers with 403).
async fn require_control_auth(
    plane: &PlaneState,
    headers: &HeaderMap,
) -> Result<(), ApiError> {
    let has_auth_header = headers.contains_key(axum::http::header::AUTHORIZATION);
    if !has_auth_header {
        if plane.is_unix_control_sock {
            return Ok(());
        }
        return Err(ApiError(ApoError::Unauthorized(
            "missing human control plane token".to_string(),
        )));
    }

    let token = extract_bearer(headers).ok_or_else(|| {
        ApiError(ApoError::Forbidden(
            "malformed Authorization header on Human Control Plane".to_string(),
        ))
    })?;

    // Explicitly reject any host token on the Human Control Plane with 403 Forbidden.
    if plane.app.db.authenticate_host(&token).await?.is_some() {
        return Err(ApiError(ApoError::Forbidden(
            "host tokens are forbidden on the Human Control Plane".to_string(),
        )));
    }

    let provided_hash = sha256_hex(token.as_bytes());
    if !constant_time_eq(&provided_hash, &plane.app.config.control_token_hash) {
        return Err(ApiError(ApoError::Forbidden(
            "invalid human control plane token".to_string(),
        )));
    }
    Ok(())
}

/// Build the combined HTTP router (Host Plane + Human Control Plane with strict Bearer auth).
pub fn build_http_router(app: Arc<AppState>) -> Router {
    let plane = PlaneState {
        app,
        is_unix_control_sock: false,
    };
    Router::new()
        .route("/healthz", get(healthz))
        // Host Plane
        .route("/mcp", post(post_mcp))
        .route("/v1/host/sessions/upsert", post(post_host_session_upsert))
        .route("/v1/host/events", get(get_host_events))
        .route("/v1/host/inbox/summary", get(get_host_inbox_summary))
        // Human Control Plane (TCP HTTP - requires human control token, rejects host tokens)
        .route("/v1/control/events", get(get_control_events))
        .route("/v1/control/halts", get(get_halts).post(post_halt))
        .route("/v1/control/halts/{scope}", delete(delete_halt))
        .route("/v1/control/trace/{msg_id}", get(get_trace))
        .route("/v1/control/hosts", get(get_hosts))
        .route("/v1/control/hosts/enroll", post(post_enroll_host))
        .route("/v1/control/hosts/{host_id}/revoke", post(post_revoke_host))
        .route("/v1/control/sessions", get(get_sessions))
        .route("/v1/control/audit/verify", get(get_audit_verify))
        .route("/v1/control/status", get(get_control_status))
        .with_state(plane)
}

/// Build the Unix socket router for `control.sock` (Human Control Plane only, 0700 dir + 0600 sock + peer UID gated).
pub fn build_control_unix_router(app: Arc<AppState>) -> Router {
    let plane = PlaneState {
        app,
        is_unix_control_sock: true,
    };
    Router::new()
        .route("/healthz", get(healthz))
        .route("/v1/control/events", get(get_control_events))
        .route("/v1/control/halts", get(get_halts).post(post_halt))
        .route("/v1/control/halts/{scope}", delete(delete_halt))
        .route("/v1/control/trace/{msg_id}", get(get_trace))
        .route("/v1/control/hosts", get(get_hosts))
        .route("/v1/control/hosts/enroll", post(post_enroll_host))
        .route("/v1/control/hosts/{host_id}/revoke", post(post_revoke_host))
        .route("/v1/control/sessions", get(get_sessions))
        .route("/v1/control/audit/verify", get(get_audit_verify))
        .route("/v1/control/status", get(get_control_status))
        .with_state(plane)
}

async fn healthz() -> impl IntoResponse {
    Json(json!({ "ok": true }))
}

// -----------------------------------------------------------------------------
// Host Plane Handlers
// -----------------------------------------------------------------------------

async fn post_mcp(
    State(plane): State<PlaneState>,
    headers: HeaderMap,
    Json(req): Json<JsonRpcRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let host = require_host_auth(&plane.app, &headers).await?;
    let resp = handle_mcp_rpc(plane.app.clone(), host, req).await;
    Ok(Json(resp))
}

#[derive(Debug, Deserialize)]
pub struct UpsertSessionRequest {
    pub runtime: String,
    pub runtime_sess_id: String,
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default)]
    pub git_branch: Option<String>,
    #[serde(default)]
    pub preferred_agent_id: Option<String>,
    #[serde(default)]
    pub refresh_only: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct UpsertSessionResponse {
    pub agent_id: String,
    pub host_id: String,
    pub tier: String,
    pub tainted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_secret: Option<String>,
}

async fn post_host_session_upsert(
    State(plane): State<PlaneState>,
    headers: HeaderMap,
    Json(body): Json<UpsertSessionRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let host = require_host_auth(&plane.app, &headers).await?;
    // Item 6: Enforce per-host rate limiting on session upserts.
    if !plane.app.host_rate_limiter.allow(&host.host_id) {
        return Err(ApiError(ApoError::TooManyRequests(format!(
            "host rate limit exceeded for {}",
            host.host_id
        ))));
    }
    let tier = host.tier.clone();
    let (sess, raw_secret) = plane
        .app
        .db
        .upsert_session(
            host,
            body.runtime,
            body.runtime_sess_id,
            body.cwd,
            body.git_branch,
            body.preferred_agent_id,
            body.refresh_only,
        )
        .await?;
    Ok(Json(UpsertSessionResponse {
        agent_id: sess.agent_id,
        host_id: sess.host_id,
        tier,
        tainted: sess.tainted,
        session_secret: raw_secret,
    }))
}

#[derive(Debug, Default, Deserialize)]
struct SseQuery {
    #[serde(default)]
    last_event_id: Option<i64>,
}

fn parse_last_event_id(headers: &HeaderMap, query: &SseQuery) -> Result<Option<i64>, ApiError> {
    let parsed = if let Some(val) = headers
        .get("last-event-id")
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.trim().parse::<i64>().ok())
    {
        Some(val)
    } else {
        query.last_event_id
    };

    // Item 8: Reject negative Last-Event-ID cursors explicitly.
    if let Some(id) = parsed {
        if id < 0 {
            return Err(ApiError(ApoError::BadRequest(
                "Last-Event-ID must be non-negative".to_string(),
            )));
        }
    }
    Ok(parsed)
}

async fn get_host_events(
    State(plane): State<PlaneState>,
    headers: HeaderMap,
    Query(query): Query<SseQuery>,
) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, ApiError> {
    let host = require_host_auth(&plane.app, &headers).await?;
    let last_event_id = parse_last_event_id(&headers, &query)?;

    // Subscribe BEFORE snapshot query so zero live events are dropped across the boundary.
    let rx = plane.app.events_tx.subscribe();
    let snapshot = plane
        .app
        .db
        .query_host_stream_replay_snapshot(host.host_id.clone(), last_event_id)
        .await?;

    let stream = async_stream_sse(
        snapshot.needs_resync,
        snapshot.min_retained_event_seq,
        last_event_id.unwrap_or(0),
        snapshot.events,
        rx,
        Some(host.host_id),
    );
    Ok(Sse::new(stream).keep_alive(KeepAlive::new().interval(Duration::from_secs(15))))
}

async fn get_host_inbox_summary(
    State(plane): State<PlaneState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let host = require_host_auth(&plane.app, &headers).await?;
    let (current_event_seq, agents) = plane
        .app
        .db
        .get_host_inbox_summary(host.host_id, plane.app.config.owner.clone())
        .await?;
    Ok(Json(json!({
        "current_event_seq": current_event_seq,
        "agents": agents,
    })))
}

// -----------------------------------------------------------------------------
// Human Control Plane Handlers
// -----------------------------------------------------------------------------

async fn get_control_events(
    State(plane): State<PlaneState>,
    headers: HeaderMap,
    Query(query): Query<SseQuery>,
) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, ApiError> {
    require_control_auth(&plane, &headers).await?;
    let last_event_id = parse_last_event_id(&headers, &query)?;
    let rx = plane.app.events_tx.subscribe();
    let snapshot = plane
        .app
        .db
        .query_control_stream_replay_snapshot(last_event_id)
        .await?;

    let stream = async_stream_sse(
        snapshot.needs_resync,
        snapshot.min_retained_event_seq,
        last_event_id.unwrap_or(0),
        snapshot.events,
        rx,
        None,
    );
    Ok(Sse::new(stream).keep_alive(KeepAlive::new().interval(Duration::from_secs(15))))
}

#[derive(Debug, Deserialize)]
pub struct SetHaltRequest {
    pub scope: String,
    pub reason: String,
}

async fn get_halts(
    State(plane): State<PlaneState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    require_control_auth(&plane, &headers).await?;
    let halts = plane.app.db.list_halts().await?;
    Ok(Json(json!({ "halts": halts })))
}

async fn post_halt(
    State(plane): State<PlaneState>,
    headers: HeaderMap,
    Json(body): Json<SetHaltRequest>,
) -> Result<impl IntoResponse, ApiError> {
    require_control_auth(&plane, &headers).await?;
    if body.scope.trim().is_empty() {
        return Err(ApiError(ApoError::BadRequest("scope is required".to_string())));
    }
    let (halt, _ev) = plane
        .app
        .db
        .set_halt(body.scope, body.reason, "human_operator".to_string())
        .await?;
    Ok(Json(halt))
}

async fn delete_halt(
    State(plane): State<PlaneState>,
    headers: HeaderMap,
    Path(scope): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    require_control_auth(&plane, &headers).await?;
    let (removed, _ev) = plane
        .app
        .db
        .remove_halt(scope.clone(), "human_operator".to_string())
        .await?;
    Ok(Json(json!({ "scope": scope, "removed": removed })))
}

async fn get_trace(
    State(plane): State<PlaneState>,
    headers: HeaderMap,
    Path(msg_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    require_control_auth(&plane, &headers).await?;
    let bundle = plane
        .app
        .db
        .get_trace(msg_id.clone())
        .await?
        .ok_or_else(|| ApiError(ApoError::NotFound(format!("message not found: {}", msg_id))))?;
    Ok(Json(bundle))
}

async fn get_hosts(
    State(plane): State<PlaneState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    require_control_auth(&plane, &headers).await?;
    let hosts = plane.app.db.list_hosts().await?;
    Ok(Json(json!({ "hosts": hosts })))
}

#[derive(Debug, Deserialize)]
pub struct EnrollHostRequest {
    pub machine_label: String,
    #[serde(default = "default_tier_str")]
    pub tier: String,
    #[serde(default)]
    pub expires_at: Option<String>,
}

fn default_tier_str() -> String {
    "untrusted_dev".to_string()
}

async fn post_enroll_host(
    State(plane): State<PlaneState>,
    headers: HeaderMap,
    Json(body): Json<EnrollHostRequest>,
) -> Result<impl IntoResponse, ApiError> {
    require_control_auth(&plane, &headers).await?;
    let tier = Tier::parse(&body.tier)?;
    let db = plane.app.db.clone();
    let label = body.machine_label;
    let exp = body.expires_at;
    let (host, token) = tokio::task::spawn_blocking(move || {
        db.enroll_host_sync(&label, tier, exp, "human_operator")
    })
    .await
    .map_err(|e| ApiError(ApoError::Internal(anyhow::anyhow!("join enroll: {}", e))))??;
    Ok(Json(json!({
        "host": host,
        "token": token,
    })))
}

async fn post_revoke_host(
    State(plane): State<PlaneState>,
    headers: HeaderMap,
    Path(host_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    require_control_auth(&plane, &headers).await?;
    let revoked = plane
        .app
        .db
        .revoke_host(host_id.clone(), "human_operator".to_string())
        .await?;
    Ok(Json(json!({ "host_id": host_id, "revoked": revoked })))
}

async fn get_sessions(
    State(plane): State<PlaneState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    require_control_auth(&plane, &headers).await?;
    let sessions = plane.app.db.list_all_sessions().await?;
    Ok(Json(json!({ "sessions": sessions })))
}

async fn get_audit_verify(
    State(plane): State<PlaneState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    require_control_auth(&plane, &headers).await?;
    let cp_path = PathBuf::from(&plane.app.config.checkpoint_path);
    let pinned_pub = plane.app.keypair.public_hex();
    let report = plane
        .app
        .db
        .verify_audit(Some(cp_path), Some(pinned_pub))
        .await?;
    Ok(Json(report))
}

async fn get_control_status(
    State(plane): State<PlaneState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    require_control_auth(&plane, &headers).await?;
    let hosts = plane.app.db.list_hosts().await?;
    let sessions = plane.app.db.list_all_sessions().await?;
    let halts = plane.app.db.list_halts().await?;
    let min_retained = plane.app.db.get_min_retained_event_seq().await?;
    Ok(Json(json!({
        "owner": plane.app.config.owner,
        "public_authority": plane.app.config.public_authority,
        "kid": plane.app.keypair.kid,
        "hosts_count": hosts.len(),
        "sessions_count": sessions.len(),
        "active_halts": halts,
        "min_retained_event_seq": min_retained,
    })))
}

// -----------------------------------------------------------------------------
// SSE Stream Builder
// -----------------------------------------------------------------------------

fn sse_event_from_stream_event(ev: &StreamEvent) -> Event {
    let data = serde_json::to_string(ev).unwrap_or_else(|_| "{}".to_string());
    Event::default()
        .id(ev.event_seq.to_string())
        .event(ev.event_type.clone())
        .data(data)
}

fn async_stream_sse(
    needs_resync: bool,
    min_retained: i64,
    last_event_id: i64,
    replay: Vec<StreamEvent>,
    rx: broadcast::Receiver<StreamEvent>,
    host_filter: Option<String>,
) -> impl Stream<Item = Result<Event, Infallible>> {
    let (tx, mpsc_rx) = tokio::sync::mpsc::channel::<Result<Event, Infallible>>(128);
    tokio::spawn(async move {
        let mut rx = rx;
        if needs_resync {
            let ev = Event::default().event("resync_required").data(
                json!({
                    "min_retained_event_seq": min_retained,
                    "last_event_id": last_event_id,
                })
                .to_string(),
            );
            if tx.send(Ok(ev)).await.is_err() {
                return;
            }
        }

        let mut last_sent_seq = last_event_id;
        for ev in replay {
            if ev.event_seq > last_sent_seq {
                last_sent_seq = ev.event_seq;
                if tx.send(Ok(sse_event_from_stream_event(&ev))).await.is_err() {
                    return;
                }
            }
        }

        loop {
            match rx.recv().await {
                Ok(ev) => {
                    if ev.event_seq <= last_sent_seq {
                        continue;
                    }
                    if let Some(ref wanted_host) = host_filter {
                        if ev.target_host_id.as_deref() != Some(wanted_host.as_str()) {
                            continue;
                        }
                    }
                    last_sent_seq = ev.event_seq;
                    if tx.send(Ok(sse_event_from_stream_event(&ev))).await.is_err() {
                        break;
                    }
                }
                // Item 6: On Lagged, emit resync_required and terminate cleanly so the client
                // reconnects and backfills from DB instead of advancing across the gap.
                Err(broadcast::error::RecvError::Lagged(skipped)) => {
                    let ev = Event::default().event("resync_required").data(
                        json!({
                            "reason": "broadcast_lagged",
                            "skipped": skipped,
                            "last_sent_seq": last_sent_seq,
                        })
                        .to_string(),
                    );
                    let _ = tx.send(Ok(ev)).await;
                    break;
                }
                Err(broadcast::error::RecvError::Closed) => break,
            }
        }
    });
    tokio_stream::wrappers::ReceiverStream::new(mpsc_rx)
}

// -----------------------------------------------------------------------------
// Server Startup (HTTP + Unix control.sock)
// -----------------------------------------------------------------------------

pub struct RunningServer {
    pub http_addr: SocketAddr,
    pub control_sock_path: PathBuf,
    pub state: Arc<AppState>,
    shutdown_tx: Option<tokio::sync::watch::Sender<bool>>,
}

impl RunningServer {
    pub fn shutdown(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
    }
}

impl Drop for RunningServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

pub async fn start_server(
    config: HubConfig,
    db: Database,
    keypair: KeyPair,
) -> Result<RunningServer> {
    let state = AppState::new(config.clone(), db, keypair);
    let http_router = build_http_router(state.clone());
    let unix_router = build_control_unix_router(state.clone());

    let tcp_listener = TcpListener::bind(&config.bind)
        .await
        .with_context(|| format!("bind HTTP listener on {}", config.bind))?;
    let http_addr = tcp_listener.local_addr()?;

    let control_sock_path = expand_tilde(&config.control_socket);
    // Item 12: Enforce 0700 on parent dir BEFORE bind to eliminate bind-before-chmod race!
    if let Some(parent) = control_sock_path.parent() {
        std::fs::create_dir_all(parent)?;
        set_dir_mode_0700(parent)?;
    }
    if control_sock_path.exists() {
        let _ = std::fs::remove_file(&control_sock_path);
    }
    let unix_listener = UnixListener::bind(&control_sock_path)
        .with_context(|| format!("bind control.sock at {}", control_sock_path.display()))?;
    set_file_mode_0600(&control_sock_path)?;

    let (shutdown_tx, mut shutdown_rx_http) = tokio::sync::watch::channel(false);
    let mut shutdown_rx_unix = shutdown_tx.subscribe();
    let mut shutdown_rx_bg = shutdown_tx.subscribe();

    // HTTP server task
    tokio::spawn(async move {
        let server = axum::serve(tcp_listener, http_router).with_graceful_shutdown(async move {
            let _ = shutdown_rx_http.changed().await;
        });
        if let Err(e) = server.await {
            tracing::error!("HTTP server error: {}", e);
        }
    });

    // Unix control.sock server task (verifies peer_cred().uid() == geteuid() on every connection)
    let sock_for_cleanup = control_sock_path.clone();
    tokio::spawn(async move {
        let expected_uid = unsafe { libc::geteuid() };
        loop {
            tokio::select! {
                _ = shutdown_rx_unix.changed() => {
                    break;
                }
                accept_res = unix_listener.accept() => {
                    let Ok((stream, _)) = accept_res else {
                        continue;
                    };
                    // Item 12: Strictly verify peer UID matches hub effective UID
                    match stream.peer_cred() {
                        Ok(cred) if cred.uid() == expected_uid => {}
                        Ok(cred) => {
                            tracing::warn!(
                                "rejected control.sock connection from uid {} (expected {})",
                                cred.uid(),
                                expected_uid
                            );
                            continue;
                        }
                        Err(e) => {
                            tracing::warn!("rejected control.sock connection (peer_cred failed): {}", e);
                            continue;
                        }
                    }

                    let app = unix_router.clone();
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let hyper_service = hyper::service::service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                            let mut svc = app.clone();
                            async move {
                                let req = req.map(axum::body::Body::new);
                                svc.call(req).await
                            }
                        });
                        if let Err(e) = hyper::server::conn::http1::Builder::new()
                            .serve_connection(io, hyper_service)
                            .await
                        {
                            tracing::debug!("control.sock connection closed: {}", e);
                        }
                    });
                }
            }
        }
        let _ = std::fs::remove_file(&sock_for_cleanup);
    });

    // Background expiry sweeper + expired-lease redelivery + signed audit checkpoint task
    let bg_state = state.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(30));
        loop {
            tokio::select! {
                _ = shutdown_rx_bg.changed() => break,
                _ = interval.tick() => {
                    let _ = bg_state.db.expire_overdue_messages(bg_state.config.owner.clone()).await;
                    let _ = bg_state.db.sweep_expired_leases(bg_state.config.owner.clone()).await;
                    let db = bg_state.db.clone();
                    let key = bg_state.keypair.clone();
                    let cp_path = PathBuf::from(&bg_state.config.checkpoint_path);
                    let _ = tokio::task::spawn_blocking(move || {
                        let _ = db.write_checkpoint_sync(&key, &cp_path);
                    }).await;
                }
            }
        }
    });

    Ok(RunningServer {
        http_addr,
        control_sock_path,
        state,
        shutdown_tx: Some(shutdown_tx),
    })
}
