pub mod a2a;
pub mod audit_mirror;
mod bot;
mod bot_wakeup;
pub mod control_client;
pub mod federation;
pub mod mcp_handler;
pub mod outbox;
pub mod tier0;
pub mod ui;

use crate::config::{expand_tilde, ContactsConfig, HubConfig};
use crate::crypto::{constant_time_eq, set_dir_mode_0700, set_file_mode_0600, sha256_hex, KeyPair};
use crate::db::models::{
    ApoError, AuditVerifyReport, CircuitBreaker, ControlContactInfo, Host, StreamEvent,
    StreamReplaySnapshot, TraceUsageInput,
};
use crate::db::{bot::BotKind, Database};
use crate::policy::sandbox::FastLaneSemaphores;
use crate::policy::Tier;
use crate::server::mcp_handler::{handle_mcp_rpc, JsonRpcRequest};
use crate::server::ui::{execute_approval_approve, UiAuthStore};
use anyhow::{Context, Result};
use axum::extract::{DefaultBodyLimit, Path, Query, Request, State};
use axum::http::header::{
    ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS, ACCESS_CONTROL_ALLOW_ORIGIN,
    ACCESS_CONTROL_MAX_AGE, CONTENT_TYPE, ORIGIN, VARY,
};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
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
use std::sync::atomic::{AtomicI64, AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, UnixListener};
use tokio::sync::{broadcast, Notify};
use tokio_util::sync::CancellationToken;
use tower::Service;

/// Token-bucket rate limiter with automatic idle-bucket eviction when map exceeds 1024 entries (Item 6).
pub struct AgentRateLimiter {
    capacity: f64,
    buckets: Mutex<HashMap<String, (f64, Instant, f64)>>,
}

impl AgentRateLimiter {
    pub fn new(per_minute: u32) -> Self {
        let cap = per_minute.max(1) as f64;
        Self {
            capacity: cap,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    pub fn allow(&self, key: &str) -> bool {
        self.allow_with_limit(key, self.capacity.round() as u32)
    }

    pub fn allow_with_limit(&self, key: &str, per_minute: u32) -> bool {
        let cap = per_minute.max(1) as f64;
        let refill = cap / 60.0;
        let mut map = self.buckets.lock().unwrap();
        let now = Instant::now();
        if map.len() > 1024 {
            map.retain(|_, (tokens, last, entry_cap)| {
                let entry_rate = *entry_cap / 60.0;
                let refilled =
                    (*tokens + now.duration_since(*last).as_secs_f64() * entry_rate).min(*entry_cap);
                refilled < *entry_cap
            });
        }
        let (tokens, last, entry_cap) = map.entry(key.to_string()).or_insert((cap, now, cap));
        *entry_cap = cap;
        let elapsed = now.duration_since(*last).as_secs_f64();
        *tokens = (*tokens + elapsed * refill).min(cap);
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

pub const MAX_TIER0_PIN_FAILURES: u32 = 5;
pub const MAX_TRACE_USAGE_BODY_BYTES: usize = 16 * 1024;
pub const MAX_PEER_CLOCK_OFFSET_SECS: i64 = 300;
pub const PEER_CLOCK_OFFSET_TTL: Duration = Duration::from_secs(600);

#[derive(Debug, Clone, PartialEq, Eq)]
struct ContactsFileFingerprint {
    exists: bool,
    modified: Option<std::time::SystemTime>,
    len: u64,
    ino: u64,
}

#[derive(Debug, Default)]
struct ContactsCache {
    fingerprint: Option<ContactsFileFingerprint>,
    config: ContactsConfig,
    parse_failed: bool,
}

impl ContactsCache {
    fn refresh(&mut self, path: &std::path::Path) -> Result<Option<ContactsConfig>> {
        let fp = contacts_file_fingerprint(path).context("cannot read contacts metadata")?;
        if self.fingerprint.as_ref() != Some(&fp) {
            match ContactsConfig::load(path) {
                Ok(config) => {
                    self.config = config;
                    self.parse_failed = false;
                    self.fingerprint = Some(fp);
                }
                Err(err) => {
                    // Retry transient I/O errors, but parse malformed YAML only once per version.
                    if err.is::<serde_yaml::Error>() {
                        self.fingerprint = Some(fp);
                        self.parse_failed = true;
                    }
                    return Err(err);
                }
            }
        }
        Ok((!self.parse_failed).then(|| self.config.clone()))
    }
}

fn contacts_file_fingerprint(path: &std::path::Path) -> Option<ContactsFileFingerprint> {
    match std::fs::metadata(path) {
        Ok(meta) => {
            #[cfg(unix)]
            let ino = {
                use std::os::unix::fs::MetadataExt;
                meta.ino()
            };
            #[cfg(not(unix))]
            let ino = 0u64;
            Some(ContactsFileFingerprint {
                exists: true,
                modified: meta.modified().ok(),
                len: meta.len(),
                ino,
            })
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(ContactsFileFingerprint {
            exists: false,
            modified: None,
            len: 0,
            ino: 0,
        }),
        Err(_) => None,
    }
}

pub struct AppState {
    pub config: HubConfig,
    pub db: Database,
    pub keypair: KeyPair,
    pub extra_keypairs: Mutex<Vec<KeyPair>>,
    pub events_tx: broadcast::Sender<StreamEvent>,
    pub rate_limiter: AgentRateLimiter,
    pub host_rate_limiter: AgentRateLimiter,
    work_rate_limiter: AgentRateLimiter,
    pub contact_rate_limiter: AgentRateLimiter,
    pub preauth_ip_rate_limiter: AgentRateLimiter,
    pub preauth_global_rate_limiter: AgentRateLimiter,
    pub fast_lane_semaphores: FastLaneSemaphores,
    pub ui_auth: UiAuthStore,
    pub ui_port: AtomicU16,
    pub ui_addr: Mutex<Option<SocketAddr>>,
    pub outbox_notify: Arc<Notify>,
    pub outbox_http: reqwest::Client,
    pub webhook_http: reqwest::Client,
    pub webhook_semaphore: Arc<tokio::sync::Semaphore>,
    pub audit_mirror_tx: tokio::sync::watch::Sender<Option<crate::crypto::AuditCheckpoint>>,
    contacts_cache: Arc<tokio::sync::Mutex<ContactsCache>>,
    global_halt_cancel: Mutex<CancellationToken>,
    scoped_halt_cancels: Mutex<HashMap<String, CancellationToken>>,
    peer_clock_offsets: Mutex<HashMap<String, (i64, Instant)>>,
    breaker_threshold_val: AtomicI64,
    breaker_open_secs_val: AtomicI64,
    outbox_backoff_base_ms_val: AtomicI64,
    outbox_max_attempts_val: AtomicI64,
    pub last_mirrored_webhook_seq: AtomicI64,
}

#[derive(Clone)]
pub(crate) struct PlaneState {
    pub app: Arc<AppState>,
    pub is_unix_control_sock: bool,
}

impl AppState {
    pub fn new(config: HubConfig, db: Database, keypair: KeyPair) -> Arc<Self> {
        let (events_tx, _) = broadcast::channel(1024);
        // Item 6: Attach broadcaster to single-writer DB so StreamEvents emit in exact commit order!
        db.attach_broadcaster(events_tx.clone());
        let rate_limiter = AgentRateLimiter::new(config.rate_limit_per_min);
        let work_rate_limiter = AgentRateLimiter::new(config.rate_limit_per_min);
        let host_rate_limiter = AgentRateLimiter::new(config.rate_limit_per_min.saturating_mul(2));
        let contact_rate_limiter = AgentRateLimiter::new(config.rate_limit_per_min);
        let preauth_ip_rate_limiter =
            AgentRateLimiter::new(config.rate_limit_per_min.saturating_mul(2));
        let preauth_global_rate_limiter =
            AgentRateLimiter::new(config.rate_limit_per_min.saturating_mul(10));
        let outbox_http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()
            .expect("failed to build hardened outbox HTTP client");
        let webhook_http = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()
            .expect("failed to build hardened webhook HTTP client");
        let (audit_mirror_tx, _) = tokio::sync::watch::channel(None);
        let breaker_threshold = config.breaker_threshold.max(1);
        let breaker_open_secs = config.breaker_open_secs.max(1);
        let outbox_backoff_base_ms = config.outbox_backoff_base_ms.max(20);
        let outbox_max_attempts = config.outbox_max_attempts.max(1);
        Arc::new(Self {
            config,
            db,
            keypair,
            extra_keypairs: Mutex::new(Vec::new()),
            events_tx,
            rate_limiter,
            host_rate_limiter,
            work_rate_limiter,
            contact_rate_limiter,
            preauth_ip_rate_limiter,
            preauth_global_rate_limiter,
            fast_lane_semaphores: FastLaneSemaphores::new(),
            ui_auth: UiAuthStore::new(),
            ui_port: AtomicU16::new(0),
            ui_addr: Mutex::new(None),
            outbox_notify: Arc::new(Notify::new()),
            outbox_http,
            webhook_http,
            webhook_semaphore: Arc::new(tokio::sync::Semaphore::new(8)),
            audit_mirror_tx,
            contacts_cache: Arc::default(),
            global_halt_cancel: Mutex::new(CancellationToken::new()),
            scoped_halt_cancels: Mutex::new(HashMap::new()),
            peer_clock_offsets: Mutex::new(HashMap::new()),
            breaker_threshold_val: AtomicI64::new(breaker_threshold),
            breaker_open_secs_val: AtomicI64::new(breaker_open_secs),
            outbox_backoff_base_ms_val: AtomicI64::new(outbox_backoff_base_ms),
            outbox_max_attempts_val: AtomicI64::new(outbox_max_attempts),
            last_mirrored_webhook_seq: AtomicI64::new(0),
        })
    }

    /// Write a signed audit checkpoint to the local sink and independently mirror to `[audit].mirror_file`
    /// if configured (logging file-mirror failures without aborting so callers can still mirror via webhook).
    pub async fn sync_audit_checkpoint_files_only(
        &self,
    ) -> Result<Option<crate::crypto::AuditCheckpoint>, ApoError> {
        let db = self.db.clone();
        let key = self.keypair.clone();
        let cp_path = expand_tilde(&self.config.checkpoint_path);
        let mirror_path = self
            .config
            .audit
            .mirror_file
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(expand_tilde);

        let cp_opt = tokio::task::spawn_blocking(move || db.write_checkpoint_sync(&key, &cp_path))
            .await
            .map_err(|e| ApoError::Internal(anyhow::anyhow!("checkpoint task join failed: {}", e)))??;

        if let (Some(cp), Some(mp)) = (cp_opt.clone(), mirror_path) {
            let mp_for_log = mp.clone();
            let mirror_res = tokio::task::spawn_blocking(move || {
                crate::db::audit::mirror_checkpoint_to_file(&cp, &mp)
            })
            .await;
            match mirror_res {
                Ok(Ok(_)) => {}
                Ok(Err(err)) => {
                    tracing::warn!(
                        path = %mp_for_log.display(),
                        "failed to mirror audit checkpoint to mirror_file (continuing): {}",
                        err
                    );
                }
                Err(join_err) => {
                    tracing::warn!(
                        path = %mp_for_log.display(),
                        "mirror_file task panicked (continuing): {}",
                        join_err
                    );
                }
            }
        }

        Ok(cp_opt)
    }

    /// Write a signed audit checkpoint to the local sink, independently mirror to `[audit].mirror_file`
    /// if configured, and notify the dedicated webhook mirror worker via `tokio::sync::watch`.
    pub async fn sync_audit_checkpoint(
        self: &Arc<Self>,
    ) -> Result<Option<crate::crypto::AuditCheckpoint>, ApoError> {
        let cp_opt = self.sync_audit_checkpoint_files_only().await?;
        if let Some(ref cp) = cp_opt {
            audit_mirror::dispatch_checkpoint_webhook(self, cp.clone());
        }
        Ok(cp_opt)
    }

    pub async fn load_contacts(&self) -> ContactsConfig {
        match self.try_load_contacts().await {
            Some(config) => config,
            None => self.contacts_cache.lock().await.config.clone(),
        }
    }

    // Federation and outbox dispatch must distinguish a failed read from valid removal.
    async fn try_load_contacts(&self) -> Option<ContactsConfig> {
        let path = self.config.contacts_file_path();
        // Serialize refreshes so an older read cannot overwrite a newer policy.
        let mut cache = self.contacts_cache.clone().lock_owned().await;
        let path_for_io = path.clone();
        let error = match tokio::task::spawn_blocking(move || cache.refresh(&path_for_io)).await {
            Ok(Ok(config)) => return config,
            Ok(Err(err)) => err,
            Err(err) => err.into(),
        };
        tracing::warn!(
            "failed to load contacts config {}: {}. Inbound federation and outbox dispatch paused",
            path.display(),
            error
        );
        None
    }

    /// Return all currently active local Ed25519 keypairs (primary + any rotated keys).
    pub fn active_keypairs(&self) -> Vec<KeyPair> {
        let mut keys = vec![self.keypair.clone()];
        if let Ok(extra) = self.extra_keypairs.lock() {
            keys.extend(extra.iter().cloned());
        }
        keys
    }

    pub fn add_active_keypair(&self, kp: KeyPair) {
        if let Ok(mut extra) = self.extra_keypairs.lock() {
            if !extra.iter().any(|k| k.kid == kp.kid) && kp.kid != self.keypair.kid {
                extra.push(kp);
            }
        }
    }

    pub fn wake_outbox(&self) {
        self.outbox_notify.notify_one();
    }

    /// Obtain cancellation tokens for `(global, contact:<id>, agent:<id>)` scopes.
    /// Must be captured BEFORE checking `halts` in SQLite to avoid check-then-act races.
    pub fn halt_cancel_tokens(
        &self,
        contact_id: &str,
        sender_agent_id: &str,
    ) -> (CancellationToken, CancellationToken, CancellationToken) {
        let global_tok = self.global_halt_cancel.lock().unwrap().clone();
        let mut scoped = self.scoped_halt_cancels.lock().unwrap();
        let contact_scope = format!("contact:{}", contact_id);
        let agent_scope = format!("agent:{}", sender_agent_id);
        let contact_tok = scoped.entry(contact_scope).or_default().clone();
        let agent_tok = scoped.entry(agent_scope).or_default().clone();
        (global_tok, contact_tok, agent_tok)
    }

    /// Cancel only in-flight outbound HTTP calls matching `scope` (`global` | `contact:<id>` | `agent:<id>`)
    /// and rotate a fresh token for future sends.
    pub fn trigger_halt_cancellation(&self, scope: &str) {
        if scope == "global" {
            let mut guard = self.global_halt_cancel.lock().unwrap();
            guard.cancel();
            *guard = CancellationToken::new();
        } else {
            let mut scoped = self.scoped_halt_cancels.lock().unwrap();
            if let Some(tok) = scoped.get_mut(scope) {
                tok.cancel();
                *tok = CancellationToken::new();
            }
        }
    }

    pub fn get_peer_clock_offset(&self, contact_id: &str) -> i64 {
        let mut map = self.peer_clock_offsets.lock().unwrap();
        let now = Instant::now();
        if map.len() > 1024 {
            map.retain(|_, (_, recorded_at)| {
                now.saturating_duration_since(*recorded_at) <= PEER_CLOCK_OFFSET_TTL
            });
        }
        match map.get(contact_id).copied() {
            Some((offset, recorded_at))
                if now.saturating_duration_since(recorded_at) <= PEER_CLOCK_OFFSET_TTL =>
            {
                offset.clamp(-MAX_PEER_CLOCK_OFFSET_SECS, MAX_PEER_CLOCK_OFFSET_SECS)
            }
            Some(_) => {
                map.remove(contact_id);
                0
            }
            None => 0,
        }
    }

    pub fn set_peer_clock_offset(&self, contact_id: &str, offset_secs: i64) -> Result<(), String> {
        self.set_peer_clock_offset_at(contact_id, offset_secs, Instant::now())
    }

    pub fn set_peer_clock_offset_at(
        &self,
        contact_id: &str,
        offset_secs: i64,
        recorded_at: Instant,
    ) -> Result<(), String> {
        let mut map = self.peer_clock_offsets.lock().unwrap();
        if offset_secs.abs() > MAX_PEER_CLOCK_OFFSET_SECS {
            map.remove(contact_id);
            return Err(format!(
                "peer clock skew {}s exceeds ±{}s safety bound",
                offset_secs, MAX_PEER_CLOCK_OFFSET_SECS
            ));
        }
        let now = Instant::now();
        if map.len() > 1024 {
            map.retain(|_, (_, ts)| now.saturating_duration_since(*ts) <= PEER_CLOCK_OFFSET_TTL);
        }
        map.insert(contact_id.to_string(), (offset_secs, recorded_at));
        Ok(())
    }

    pub fn breaker_threshold(&self) -> i64 {
        self.breaker_threshold_val.load(Ordering::Relaxed)
    }

    pub fn breaker_open_secs(&self) -> i64 {
        self.breaker_open_secs_val.load(Ordering::Relaxed)
    }

    pub fn outbox_backoff_base_ms(&self) -> i64 {
        self.outbox_backoff_base_ms_val.load(Ordering::Relaxed)
    }

    pub fn outbox_max_attempts(&self) -> i64 {
        self.outbox_max_attempts_val.load(Ordering::Relaxed)
    }

    pub fn configure_outbox_tuning(
        &self,
        breaker_threshold: i64,
        breaker_open_secs: i64,
        backoff_base_ms: i64,
    ) {
        self.breaker_threshold_val
            .store(breaker_threshold.max(1), Ordering::Relaxed);
        self.breaker_open_secs_val
            .store(breaker_open_secs.max(1), Ordering::Relaxed);
        self.outbox_backoff_base_ms_val
            .store(backoff_base_ms.max(20), Ordering::Relaxed);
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

const OPENAPI_YAML: &str = include_str!("../../docs/openapi.yaml");

/// Validate that an HTTP `Origin` header is an explicit loopback origin
/// (`http://127.0.0.1:<port>`, `http://localhost:<port>`, or `http://[::1]:<port>`)
/// with no path, query, fragment, userinfo, or wildcard.
pub fn validate_loopback_cors_origin(origin: &str, explicit_allowlist: &[String]) -> Option<String> {
    let trimmed = origin.trim();
    if trimmed.is_empty() || trimmed == "*" || trimmed.contains('*') {
        return None;
    }
    let parsed = url::Url::parse(trimmed).ok()?;
    if parsed.scheme() != "http" {
        return None;
    }
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || (parsed.path() != "/" && !parsed.path().is_empty())
    {
        return None;
    }
    // Reject trailing slashes in raw Origin header (RFC 6454 serialized origins have no trailing slash)
    if trimmed.ends_with('/') {
        return None;
    }
    let is_loopback = match parsed.host()? {
        url::Host::Ipv4(ip) => ip.is_loopback(),
        url::Host::Ipv6(ip) => ip.is_loopback(),
        url::Host::Domain(dom) => dom.eq_ignore_ascii_case("localhost"),
    };
    if !is_loopback {
        return None;
    }
    let normalized = parsed.origin().ascii_serialization();
    if normalized != trimmed {
        return None;
    }
    if !explicit_allowlist.is_empty() {
        let matched = explicit_allowlist
            .iter()
            .filter(|entry| {
                let e = entry.trim();
                !e.is_empty() && !e.contains('*')
            })
            .any(|entry| entry.trim() == normalized);
        if !matched {
            return None;
        }
    }
    Some(normalized)
}

fn append_vary_headers(headers: &mut HeaderMap, tokens: &[&str]) {
    let mut existing: Vec<String> = Vec::new();
    for val in headers.get_all(VARY) {
        if let Ok(s) = val.to_str() {
            for part in s.split(',') {
                let t = part.trim();
                if t.is_empty() {
                    continue;
                }
                if t == "*" {
                    return;
                }
                if !existing.iter().any(|e| e.eq_ignore_ascii_case(t)) {
                    existing.push(t.to_string());
                }
            }
        }
    }
    for token in tokens {
        if !existing.iter().any(|e| e.eq_ignore_ascii_case(token)) {
            existing.push((*token).to_string());
        }
    }
    if let Ok(hv) = HeaderValue::from_str(&existing.join(", ")) {
        headers.insert(VARY, hv);
    }
}

async fn control_cors_middleware(
    State(plane): State<PlaneState>,
    req: Request,
    next: Next,
) -> Response {
    if !req.uri().path().starts_with("/v1/control/") {
        return next.run(req).await;
    }

    let cors_cfg = &plane.app.config.control_cors;
    let origin_header = req
        .headers()
        .get(ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(String::from);

    let allowed_origin = if cors_cfg.allow_loopback_dev {
        origin_header
            .as_deref()
            .and_then(|orig| validate_loopback_cors_origin(orig, &cors_cfg.allowed_origins))
    } else {
        None
    };

    if req.method() == Method::OPTIONS {
        if let Some(orig) = allowed_origin {
            let mut resp = StatusCode::NO_CONTENT.into_response();
            let headers = resp.headers_mut();
            if let Ok(hv) = HeaderValue::from_str(&orig) {
                headers.insert(ACCESS_CONTROL_ALLOW_ORIGIN, hv);
            }
            append_vary_headers(
                headers,
                &[
                    "Origin",
                    "Access-Control-Request-Method",
                    "Access-Control-Request-Headers",
                ],
            );
            headers.insert(
                ACCESS_CONTROL_ALLOW_METHODS,
                HeaderValue::from_static("GET, POST, DELETE, OPTIONS"),
            );
            headers.insert(
                ACCESS_CONTROL_ALLOW_HEADERS,
                HeaderValue::from_static("Authorization, Content-Type, Last-Event-ID"),
            );
            headers.insert(ACCESS_CONTROL_MAX_AGE, HeaderValue::from_static("600"));
            return resp;
        }
        let mut resp = (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "cors_origin_denied" })),
        )
            .into_response();
        if cors_cfg.allow_loopback_dev {
            append_vary_headers(
                resp.headers_mut(),
                &[
                    "Origin",
                    "Access-Control-Request-Method",
                    "Access-Control-Request-Headers",
                ],
            );
        }
        return resp;
    }

    let mut resp = next.run(req).await;
    if cors_cfg.allow_loopback_dev {
        if let Some(orig) = allowed_origin {
            if let Ok(hv) = HeaderValue::from_str(&orig) {
                resp.headers_mut().insert(ACCESS_CONTROL_ALLOW_ORIGIN, hv);
            }
        }
        append_vary_headers(resp.headers_mut(), &["Origin"]);
    }
    resp
}

fn attach_control_plane_routes(router: Router<PlaneState>) -> Router<PlaneState> {
    router
        .route("/v1/control/openapi.yaml", get(get_control_openapi))
        .route("/v1/control/events", get(get_control_events))
        .route("/v1/control/threads", get(get_threads))
        .route("/v1/control/threads/{id}", get(get_thread_by_id))
        .route("/v1/control/halts", get(get_halts).post(post_halt))
        .route("/v1/control/halts/{scope}", delete(delete_halt))
        .route("/v1/control/halt", post(post_halt))
        .route("/v1/control/resume", post(post_resume))
        .route("/v1/control/trace/{msg_id}", get(get_trace))
        .route("/v1/control/traces/{trace_id}", get(get_trace_detail))
        .route("/v1/control/hosts", get(get_hosts))
        .route("/v1/control/hosts/enroll", post(post_enroll_host))
        .route("/v1/control/hosts/{host_id}/revoke", post(post_revoke_host))
        .route("/v1/control/sessions", get(get_sessions))
        .route("/v1/control/peers", get(get_control_peers))
        .route("/v1/control/contacts", get(get_control_contacts))
        .route("/v1/control/audit", get(get_audit_events))
        .route("/v1/control/audit/verify", get(get_audit_verify))
        .route("/v1/control/status", get(get_control_status))
        .route("/v1/control/approvals", get(get_approvals))
        .route(
            "/v1/control/approvals/{id}/bootstrap-nonce",
            post(post_approval_bootstrap_nonce),
        )
        .route(
            "/v1/control/approvals/{id}/approve",
            post(post_approval_approve),
        )
        .route(
            "/v1/control/approvals/{id}/reject",
            post(post_approval_reject),
        )
        .route("/v1/control/outbox", get(get_outbox))
}

/// Build the combined HTTP router (Host Plane + Federation Plane + A2A Card + Tier 0 Reply Links + Human Control Plane).
/// Note: Embedded Approval UI (`/ui/*`) is NEVER mounted here; it lives exclusively on the dedicated `127.0.0.1` listener.
pub fn build_http_router(app: Arc<AppState>) -> Router {
    let plane = PlaneState {
        app,
        is_unix_control_sock: false,
    };
    let base = Router::new()
        .route("/healthz", get(healthz))
        // A2A Discovery Agent Card (default-deny: contact-scoped signed GET unless opted into public_agent_card)
        .route("/.well-known/agent.json", get(a2a::get_well_known_agent_card))
        // Tier 0 Zero-Install Coworker Reply Links
        .route(
            "/reply/{token}",
            get(tier0::get_reply_link).post(tier0::post_reply_link),
        )
        // Federation Plane (hard 64 KiB body limit before JSON parsing or crypto)
        .route(
            "/v1/federation/inbox",
            post(federation::post_federation_inbox)
                .layer(DefaultBodyLimit::max(federation::MAX_FEDERATION_BODY_BYTES)),
        )
        .route(
            "/v1/federation/tasks/{remote_msg_id}",
            get(federation::get_federation_task),
        )
        // Host Plane
        .route("/mcp", post(post_mcp))
        .route(
            "/mcp/grok/{agent_id}",
            post(bot::post_mcp).layer(axum::Extension(BotKind::Grok)),
        )
        .route(
            "/mcp/bot/{agent_id}",
            post(bot::post_mcp).layer(axum::Extension(BotKind::Bot)),
        )
        .route("/v1/bots/{agent_id}/{tool}", post(bot::post_tool))
        .route("/v1/host/sessions/upsert", post(post_host_session_upsert))
        .route("/v1/host/events", get(get_host_events))
        .route("/v1/host/inbox/summary", get(get_host_inbox_summary))
        .route(
            "/v1/host/traces/{trace_id}/usage",
            post(post_host_trace_usage).layer(DefaultBodyLimit::max(MAX_TRACE_USAGE_BODY_BYTES)),
        );

    attach_control_plane_routes(base)
        .layer(middleware::from_fn_with_state(
            plane.clone(),
            control_cors_middleware,
        ))
        .with_state(plane)
}

/// Build the Unix socket router for `control.sock` (Human Control Plane only, 0700 dir + 0600 sock + peer UID gated).
pub fn build_control_unix_router(app: Arc<AppState>) -> Router {
    let plane = PlaneState {
        app,
        is_unix_control_sock: true,
    };
    attach_control_plane_routes(Router::new().route("/healthz", get(healthz))).with_state(plane)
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
    #[serde(default)]
    pub initial_summary: Option<String>,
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
        .upsert_session_with_summary(
            host,
            body.runtime,
            body.runtime_sess_id,
            body.cwd,
            body.git_branch,
            body.preferred_agent_id,
            body.refresh_only,
            body.initial_summary
                .map(|s| crate::policy::sanitize_display_name(&s, "")),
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
        plane.app.db.clone(),
        snapshot,
        last_event_id.unwrap_or(0),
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

#[derive(Debug, Deserialize)]
pub struct RecordTraceUsageRequest {
    pub agent_id: String,
    #[serde(default)]
    pub session_secret: Option<String>,
    #[serde(default)]
    pub message_id: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub input_tokens: i64,
    #[serde(default)]
    pub output_tokens: i64,
    #[serde(default)]
    pub cost_usd: f64,
}

async fn post_host_trace_usage(
    State(plane): State<PlaneState>,
    headers: HeaderMap,
    Path(trace_id): Path<String>,
    Json(body): Json<RecordTraceUsageRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let host = require_host_auth(&plane.app, &headers).await?;
    if !plane.app.host_rate_limiter.allow(&host.host_id) {
        return Err(ApiError(ApoError::TooManyRequests(format!(
            "rate limit exceeded for host {}",
            host.host_id
        ))));
    }
    let agent_id_trimmed = body.agent_id.trim();
    if agent_id_trimmed.is_empty() {
        return Err(ApiError(ApoError::BadRequest(
            "agent_id is required".to_string(),
        )));
    }
    let session_secret = body
        .session_secret
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ApiError(ApoError::Unauthorized(
                "missing session_secret".to_string(),
            ))
        })?
        .to_string();

    // Verify (host_id, agent_id, session_secret) BEFORE consuming the shared per-agent
    // rate-limit bucket so a compromised untrusted_dev host cannot starve privileged_ops agents.
    plane
        .app
        .db
        .verify_host_agent_session(
            host.host_id.clone(),
            agent_id_trimmed.to_string(),
            session_secret.clone(),
        )
        .await?;

    if !plane.app.rate_limiter.allow(agent_id_trimmed) {
        return Err(ApiError(ApoError::TooManyRequests(format!(
            "rate limit exceeded for agent {} on host {}",
            agent_id_trimmed, host.host_id
        ))));
    }

    let usage = TraceUsageInput {
        model: body.model,
        input_tokens: body.input_tokens,
        output_tokens: body.output_tokens,
        cost_usd: body.cost_usd,
    };
    let record = plane
        .app
        .db
        .record_trace_usage(
            plane.app.config.owner.clone(),
            host.host_id,
            body.agent_id,
            session_secret,
            trace_id,
            body.message_id,
            usage,
        )
        .await?;
    Ok(Json(json!({ "usage": record })))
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
        plane.app.db.clone(),
        snapshot,
        last_event_id.unwrap_or(0),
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
    let scope = body.scope.trim().to_string();
    let (halt, _ev) = plane
        .app
        .db
        .set_halt(scope.clone(), body.reason, "human_operator".to_string())
        .await?;
    // Immediately cancel matching in-flight outbox HTTP requests via scoped CancellationToken
    plane.app.trigger_halt_cancellation(&scope);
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
    plane.app.wake_outbox();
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

async fn get_control_openapi(
    State(plane): State<PlaneState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    require_control_auth(&plane, &headers).await?;
    let mut resp = (StatusCode::OK, OPENAPI_YAML).into_response();
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/yaml; charset=utf-8"),
    );
    Ok(resp)
}

#[derive(Debug, Default, Deserialize)]
struct ThreadsQuery {
    #[serde(default)]
    limit: Option<usize>,
}

async fn get_threads(
    State(plane): State<PlaneState>,
    headers: HeaderMap,
    Query(query): Query<ThreadsQuery>,
) -> Result<impl IntoResponse, ApiError> {
    require_control_auth(&plane, &headers).await?;
    let threads = plane.app.db.list_threads(query.limit).await?;
    Ok(Json(json!({ "threads": threads })))
}

async fn get_thread_by_id(
    State(plane): State<PlaneState>,
    headers: HeaderMap,
    Path(thread_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    require_control_auth(&plane, &headers).await?;
    let detail = plane
        .app
        .db
        .get_thread_detail(thread_id.clone())
        .await?
        .ok_or_else(|| ApiError(ApoError::NotFound(format!("thread not found: {}", thread_id))))?;
    Ok(Json(detail))
}

#[derive(Debug, Deserialize)]
pub struct ResumeHaltRequest {
    pub scope: String,
}

async fn post_resume(
    State(plane): State<PlaneState>,
    headers: HeaderMap,
    Json(body): Json<ResumeHaltRequest>,
) -> Result<impl IntoResponse, ApiError> {
    require_control_auth(&plane, &headers).await?;
    let scope = body.scope.trim().to_string();
    if scope.is_empty() {
        return Err(ApiError(ApoError::BadRequest(
            "scope is required".to_string(),
        )));
    }
    let (removed, _ev) = plane
        .app
        .db
        .remove_halt(scope.clone(), "human_operator".to_string())
        .await?;
    plane.app.wake_outbox();
    Ok(Json(json!({ "scope": scope, "removed": removed })))
}

async fn get_trace_detail(
    State(plane): State<PlaneState>,
    headers: HeaderMap,
    Path(trace_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    require_control_auth(&plane, &headers).await?;
    let detail = plane
        .app
        .db
        .get_trace_detail(trace_id.clone())
        .await?
        .ok_or_else(|| ApiError(ApoError::NotFound(format!("trace not found: {}", trace_id))))?;
    Ok(Json(detail))
}

async fn get_control_peers(
    State(plane): State<PlaneState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    require_control_auth(&plane, &headers).await?;
    let peers = plane
        .app
        .db
        .list_control_peers(plane.app.config.owner.clone())
        .await?;
    let hosts = plane.app.db.list_hosts().await?;
    Ok(Json(json!({
        "peers": peers,
        "hosts": hosts,
    })))
}

async fn get_control_contacts(
    State(plane): State<PlaneState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    require_control_auth(&plane, &headers).await?;
    let contacts_cfg = plane.app.load_contacts().await;
    let breakers = plane.app.db.list_circuit_breakers().await?;
    let breaker_map: HashMap<String, CircuitBreaker> = breakers
        .into_iter()
        .map(|b| (b.contact_id.clone(), b))
        .collect();

    let mut contacts = Vec::new();
    for (cid, entry) in &contacts_cfg.contacts {
        let kind = if entry.is_zero_install() {
            "zero_install"
        } else {
            "federated"
        };
        let breaker = breaker_map.get(cid).cloned().unwrap_or(CircuitBreaker {
            contact_id: cid.clone(),
            state: "closed".to_string(),
            failures: 0,
            next_probe_at: None,
        });
        contacts.push(ControlContactInfo {
            contact_id: cid.clone(),
            display_name: entry.display_name.clone().unwrap_or_else(|| cid.clone()),
            kind: kind.to_string(),
            trust_tier: entry.effective_trust_tier().to_string(),
            endpoint: entry.endpoint.clone(),
            public_authority: entry.effective_public_authority(),
            tailscale_login: entry.tailscale_login.clone(),
            key_ids: entry.keys.iter().map(|k| k.kid.clone()).collect(),
            allowed_inbound_fast_lane_handlers: entry.allowed_inbound_fast_lane_handlers.clone(),
            remote_fast_lane_handlers: entry.remote_fast_lane_handlers.clone(),
            circuit_breaker: breaker,
        });
    }
    let fast_lane_handlers: Vec<String> = contacts_cfg.fast_lane_handlers.keys().cloned().collect();
    Ok(Json(json!({
        "contacts": contacts,
        "fast_lane_handlers": fast_lane_handlers,
    })))
}

#[derive(Debug, Default, Deserialize)]
struct AuditListQuery {
    #[serde(default)]
    event_type: Option<String>,
    #[serde(default)]
    actor: Option<String>,
    #[serde(default)]
    trace_id: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    before_seq: Option<i64>,
}

async fn get_audit_events(
    State(plane): State<PlaneState>,
    headers: HeaderMap,
    Query(query): Query<AuditListQuery>,
) -> Result<impl IntoResponse, ApiError> {
    require_control_auth(&plane, &headers).await?;
    let event_type = query.event_type.filter(|s| !s.trim().is_empty());
    let actor = query.actor.filter(|s| !s.trim().is_empty());
    let trace_id = query.trace_id.filter(|s| !s.trim().is_empty());
    let events = plane
        .app
        .db
        .list_audit_events(event_type, actor, trace_id, query.limit, query.before_seq)
        .await?;
    Ok(Json(json!({ "events": events })))
}

#[derive(Debug, Default, Deserialize)]
struct AuditVerifyQuery {
    #[serde(default)]
    source: Option<String>,
}

async fn get_audit_verify(
    State(plane): State<PlaneState>,
    headers: HeaderMap,
    Query(query): Query<AuditVerifyQuery>,
) -> Result<impl IntoResponse, ApiError> {
    require_control_auth(&plane, &headers).await?;
    let cp_path = expand_tilde(&plane.app.config.checkpoint_path);
    let mirror_path = plane
        .app
        .config
        .audit
        .mirror_file
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(expand_tilde);
    let keyring: Vec<(String, String)> = plane
        .app
        .active_keypairs()
        .into_iter()
        .map(|kp| (kp.kid.clone(), kp.public_hex()))
        .collect();

    let source = query
        .source
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("all")
        .to_ascii_lowercase();

    let sources = match source.as_str() {
        "local" => vec![crate::db::audit::CheckpointSource {
            label: None,
            path: cp_path,
            require_non_empty: false,
        }],
        "mirror" => {
            let Some(mp) = mirror_path else {
                return Err(ApiError(ApoError::BadRequest(
                    "audit.mirror_file is not configured".to_string(),
                )));
            };
            vec![crate::db::audit::CheckpointSource {
                label: Some("mirror".to_string()),
                path: mp,
                require_non_empty: true,
            }]
        }
        "all" => {
            let mut list = vec![crate::db::audit::CheckpointSource {
                label: None,
                path: cp_path,
                require_non_empty: false,
            }];
            if let Some(mp) = mirror_path {
                list.push(crate::db::audit::CheckpointSource {
                    label: Some("mirror".to_string()),
                    path: mp,
                    require_non_empty: true,
                });
            }
            list
        }
        other => {
            return Err(ApiError(ApoError::BadRequest(format!(
                "invalid audit verify source '{}': expected 'all', 'local', or 'mirror'",
                other
            ))));
        }
    };
    let report: AuditVerifyReport = plane
        .app
        .db
        .verify_audit_keyring_sources(sources, keyring)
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
    let current_event_seq = plane.app.db.get_current_event_seq().await?;
    Ok(Json(json!({
        "owner": plane.app.config.owner,
        "public_authority": plane.app.config.public_authority,
        "kid": plane.app.keypair.kid,
        "hosts_count": hosts.len(),
        "sessions_count": sessions.len(),
        "active_halts": halts,
        "min_retained_event_seq": min_retained,
        "current_event_seq": current_event_seq,
    })))
}

#[derive(Debug, Default, Deserialize)]
struct StatusFilterQuery {
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    before: Option<String>,
}

async fn get_approvals(
    State(plane): State<PlaneState>,
    headers: HeaderMap,
    Query(query): Query<StatusFilterQuery>,
) -> Result<impl IntoResponse, ApiError> {
    require_control_auth(&plane, &headers).await?;
    let status = query.status.filter(|s| !s.trim().is_empty());
    let before = query.before.filter(|s| !s.trim().is_empty());
    let approvals = plane
        .app
        .db
        .list_approvals(status, query.limit, before)
        .await?;
    Ok(Json(json!({ "approvals": approvals })))
}

async fn post_approval_bootstrap_nonce(
    State(plane): State<PlaneState>,
    headers: HeaderMap,
    Path(approval_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    require_control_auth(&plane, &headers).await?;
    let exists = plane.app.db.get_approval(approval_id.clone()).await?;
    if exists.is_none() {
        return Err(ApiError(ApoError::NotFound(format!(
            "approval not found: {}",
            approval_id
        ))));
    }
    let (nonce, expires_at) = plane.app.ui_auth.mint_bootstrap_nonce(&approval_id);
    let ui_addr = plane.app.ui_addr.lock().unwrap().unwrap_or_else(|| {
        SocketAddr::from(([127, 0, 0, 1], plane.app.ui_port.load(Ordering::Relaxed)))
    });
    let auth_url = format!("http://{}/ui/auth?nonce={}", ui_addr, nonce);
    Ok(Json(json!({
        "approval_id": approval_id,
        "nonce": nonce,
        "expires_at": expires_at,
        "auth_url": auth_url,
    })))
}

#[derive(Debug, Default, Deserialize)]
struct ApprovalDecisionBody {
    #[serde(default)]
    reply: Option<String>,
    #[serde(default)]
    note: Option<String>,
}

async fn post_approval_approve(
    State(plane): State<PlaneState>,
    headers: HeaderMap,
    Path(approval_id): Path<String>,
    body: Option<Json<ApprovalDecisionBody>>,
) -> Result<impl IntoResponse, ApiError> {
    require_control_auth(&plane, &headers).await?;
    let payload = body.map(|b| b.0).unwrap_or_default();
    let res = execute_approval_approve(
        &plane.app,
        approval_id,
        "human_operator".to_string(),
        payload.reply,
        payload.note,
    )
    .await?;
    Ok(Json(res))
}

async fn post_approval_reject(
    State(plane): State<PlaneState>,
    headers: HeaderMap,
    Path(approval_id): Path<String>,
    body: Option<Json<ApprovalDecisionBody>>,
) -> Result<impl IntoResponse, ApiError> {
    require_control_auth(&plane, &headers).await?;
    let payload = body.map(|b| b.0).unwrap_or_default();
    let apr = plane
        .app
        .db
        .reject_pending_approval(approval_id, "human_operator".to_string(), payload.note)
        .await?;
    Ok(Json(json!({ "approval": apr })))
}

async fn get_outbox(
    State(plane): State<PlaneState>,
    headers: HeaderMap,
    Query(query): Query<StatusFilterQuery>,
) -> Result<impl IntoResponse, ApiError> {
    require_control_auth(&plane, &headers).await?;
    let status = query.status.filter(|s| !s.trim().is_empty());
    let before = query.before.filter(|s| !s.trim().is_empty());
    let items = plane
        .app
        .db
        .list_outbox(status, query.limit, before)
        .await?;
    Ok(Json(json!({ "outbox": items })))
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
    db: Database,
    mut snapshot: StreamReplaySnapshot,
    last_event_id: i64,
    rx: broadcast::Receiver<StreamEvent>,
    host_filter: Option<String>,
) -> impl Stream<Item = Result<Event, Infallible>> {
    let (tx, mpsc_rx) = tokio::sync::mpsc::channel::<Result<Event, Infallible>>(128);
    tokio::spawn(async move {
        let mut rx = rx;
        let mut last_sent_seq = last_event_id;
        loop {
            if snapshot.needs_resync {
                let restored = last_sent_seq > snapshot.high_water_seq;
                let mut payload = json!({
                    "min_retained_event_seq": snapshot.min_retained_event_seq,
                    "last_event_id": last_sent_seq,
                });
                if restored {
                    payload["reset_event_seq"] = json!(snapshot.high_water_seq);
                }
                let ev = Event::default()
                    .event("resync_required")
                    .data(payload.to_string());
                if tx.send(Ok(ev)).await.is_err() || restored {
                    return;
                }
            }

            let full_page = snapshot.events.len() == crate::db::REPLAY_PAGE_SIZE;
            for ev in snapshot.events {
                last_sent_seq = ev.event_seq;
                if tx.send(Ok(sse_event_from_stream_event(&ev))).await.is_err() {
                    return;
                }
            }
            if !full_page || last_sent_seq >= snapshot.high_water_seq {
                break;
            }
            snapshot = match db
                .query_stream_replay_page(
                    host_filter.clone(),
                    Some(last_sent_seq),
                    Some(snapshot.high_water_seq),
                )
                .await
            {
                Ok(page) => page,
                Err(e) => {
                    tracing::warn!("SSE replay failed: {e}");
                    return;
                }
            };
        }

        drop(db);
        loop {
            let next = tokio::select! {
                _ = tx.closed() => return,
                next = rx.recv() => next,
            };
            match next {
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
    pub ui_addr: SocketAddr,
    pub control_sock_path: PathBuf,
    pub state: Arc<AppState>,
    shutdown_tx: Option<tokio::sync::watch::Sender<bool>>,
    task_handles: Vec<tokio::task::JoinHandle<()>>,
}

impl RunningServer {
    pub fn shutdown(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
    }

    /// Signal graceful shutdown and wait up to 10 seconds for spawned HTTP, UI, Unix control,
    /// outbox, and sweeper tasks to drain cleanly before aborting stragglers.
    pub async fn shutdown_and_drain(&mut self) {
        self.shutdown();
        let mut handles = std::mem::take(&mut self.task_handles);
        let drain = async {
            for h in &mut handles {
                let _ = h.await;
            }
        };
        if tokio::time::timeout(Duration::from_secs(10), drain)
            .await
            .is_err()
        {
            tracing::warn!("timed out waiting for background server tasks to drain; aborting stragglers");
            for h in &handles {
                if !h.is_finished() {
                    h.abort();
                }
            }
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
    let wakeups = bot_wakeup::load(&config.db_path)?;
    let extra_keys = config.load_extra_keypairs()?;
    let state = AppState::new(config.clone(), db, keypair);
    for ek in extra_keys {
        state.add_active_keypair(ek);
    }
    let http_router = build_http_router(state.clone());
    let unix_router = build_control_unix_router(state.clone());

    let tcp_listener = TcpListener::bind(&config.bind)
        .await
        .with_context(|| format!("bind HTTP listener on {}", config.bind))?;
    let http_addr = tcp_listener.local_addr()?;

    // Dedicated loopback listener for Embedded Approval UI (`/ui/*`), isolated from Tailnet/federation!
    let ui_bind_str = config.effective_ui_bind()?;
    let ui_listener = TcpListener::bind(&ui_bind_str)
        .await
        .with_context(|| format!("bind isolated Approval UI listener on {}", ui_bind_str))?;
    let ui_addr = ui_listener.local_addr()?;
    state.ui_port.store(ui_addr.port(), Ordering::Relaxed);
    *state.ui_addr.lock().unwrap() = Some(ui_addr);
    let ui_router = ui::build_ui_router(state.clone(), ui_addr);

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
    let mut shutdown_rx_ui = shutdown_tx.subscribe();
    let mut shutdown_rx_unix = shutdown_tx.subscribe();
    let mut shutdown_rx_bg = shutdown_tx.subscribe();
    let shutdown_rx_outbox = shutdown_tx.subscribe();
    let shutdown_rx_audit_mirror = shutdown_tx.subscribe();

    let mut task_handles = Vec::new();

    // HTTP server task (Host + Federation + Tier 0 + Control Plane) with ConnectInfo<SocketAddr>
    task_handles.push(tokio::spawn(async move {
        let server = axum::serve(
            tcp_listener,
            http_router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            let _ = shutdown_rx_http.changed().await;
        });
        if let Err(e) = server.await {
            tracing::error!("HTTP server error: {}", e);
        }
    }));

    // Dedicated loopback Approval UI server task
    task_handles.push(tokio::spawn(async move {
        let server = axum::serve(ui_listener, ui_router).with_graceful_shutdown(async move {
            let _ = shutdown_rx_ui.changed().await;
        });
        if let Err(e) = server.await {
            tracing::error!("UI server error: {}", e);
        }
    }));

    // Store-and-forward re-signed outbox dispatcher
    task_handles.push(outbox::spawn_outbox_dispatcher(
        state.clone(),
        shutdown_rx_outbox,
    ));

    for wakeup in wakeups {
        task_handles.push(tokio::spawn(wakeup.run(state.clone(), shutdown_tx.subscribe())));
    }

    // Dedicated audit checkpoint webhook mirror worker (isolated from approval webhooks, flushes on shutdown)
    task_handles.push(audit_mirror::spawn_audit_mirror_worker(
        state.clone(),
        shutdown_rx_audit_mirror,
    ));

    // Unix control.sock server task (verifies peer_cred().uid() == geteuid() on every connection)
    let sock_for_cleanup = control_sock_path.clone();
    task_handles.push(tokio::spawn(async move {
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
    }));

    // Background expiry sweeper + expired-lease redelivery + expired approvals + signed audit checkpoint task
    let bg_state = state.clone();
    task_handles.push(tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(30));
        loop {
            tokio::select! {
                _ = shutdown_rx_bg.changed() => break,
                _ = interval.tick() => {
                    if let Err(e) = bg_state.db.expire_overdue_messages(bg_state.config.owner.clone()).await {
                        tracing::warn!("expire_overdue_messages failed: {}", e);
                    }
                    if let Err(e) = bg_state.db.sweep_expired_leases(bg_state.config.owner.clone()).await {
                        tracing::warn!("sweep_expired_leases failed: {}", e);
                    }
                    if let Err(e) = bg_state.db.sweep_expired_approvals().await {
                        tracing::warn!("sweep_expired_approvals failed: {}", e);
                    }
                    if let Err(e) = bg_state.db.prune_expired_nonces().await {
                        tracing::warn!("prune_expired_nonces failed: {}", e);
                    }
                    if let Err(e) = bg_state.sync_audit_checkpoint().await {
                        tracing::warn!("sync_audit_checkpoint failed: {}", e);
                    }
                }
            }
        }
    }));

    Ok(RunningServer {
        http_addr,
        ui_addr,
        control_sock_path,
        state,
        shutdown_tx: Some(shutdown_tx),
        task_handles,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn replay_releases_idle_subscription_when_client_disconnects() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&dir.path().join("hub.db")).unwrap();
        let snapshot = db.query_control_stream_replay_snapshot(None).await.unwrap();
        let (tx, rx) = broadcast::channel(4);
        db.attach_broadcaster(tx.clone());
        drop(async_stream_sse(db, snapshot, 0, rx, None));
        tokio::time::timeout(Duration::from_secs(1), tx.closed())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn replay_resyncs_when_saved_cursor_exceeds_restored_hub() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&dir.path().join("hub.db")).unwrap();
        db.write_tx_sync(|conn| {
            conn.execute(
                "INSERT INTO stream_events (event_seq, ts, event_type, target_host_id, payload_json)
                 VALUES (4, 'ts', 'test', 'a', '{}')",
                [],
            )?;
            Ok(())
        })
        .unwrap();
        let host = db
            .query_host_stream_replay_snapshot("a".into(), Some(10))
            .await
            .unwrap();
        let control = db
            .query_control_stream_replay_snapshot(Some(10))
            .await
            .unwrap();
        assert!(host.needs_resync && control.needs_resync);
        let (_tx, rx) = broadcast::channel(4);
        let stream = async_stream_sse(db, control, 10, rx, None);
        let body = Sse::new(stream).into_response().into_body();
        let bytes = tokio::time::timeout(Duration::from_secs(1), axum::body::to_bytes(body, 4096))
            .await
            .unwrap()
            .unwrap();
        let frame = std::str::from_utf8(&bytes).unwrap();
        assert!(frame.contains("event: resync_required"));
        let data = frame
            .lines()
            .find_map(|line| line.strip_prefix("data: "))
            .unwrap();
        let payload: serde_json::Value = serde_json::from_str(data).unwrap();
        assert_eq!(payload["reset_event_seq"], 4);
    }

    #[tokio::test]
    async fn replay_pages_to_the_original_boundary_before_live_events() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&dir.path().join("hub.db")).unwrap();
        db.write_tx_sync(|conn| {
            conn.execute_batch(
                "WITH RECURSIVE seq(n) AS (VALUES(1) UNION ALL SELECT n + 1 FROM seq WHERE n < 600)
                 INSERT INTO stream_events (event_seq, ts, event_type, target_host_id, payload_json)
                 SELECT n, 'ts', 'test', CASE WHEN n % 2 = 0 THEN 'a' END, '{}' FROM seq",
            )?;
            Ok(())
        })
        .unwrap();
        let host = db
            .query_host_stream_replay_snapshot("a".into(), Some(0))
            .await
            .unwrap();
        let control = db
            .query_control_stream_replay_snapshot(Some(0))
            .await
            .unwrap();
        assert!(host.events.len() < 300 && control.events.len() < 600);
        db.write_tx_sync(|conn| {
            conn.execute(
                "INSERT INTO stream_events (ts, event_type, target_host_id, payload_json)
                 VALUES ('ts', 'late', 'a', '{}')",
                [],
            )?;
            Ok(())
        })
        .unwrap();
        for (snapshot, filter, step) in [(host, Some("a".to_string()), 2), (control, None, 1)] {
            let (tx, rx) = broadcast::channel(4);
            for event_seq in [600, 602] {
                tx.send(StreamEvent {
                    event_seq,
                    ts: "ts".into(),
                    event_type: "live".into(),
                    target_host_id: Some("a".into()),
                    target_agent_id: None,
                    payload_json: "{}".into(),
                })
                .unwrap();
            }
            drop(tx);
            let stream = async_stream_sse(db.clone(), snapshot, 0, rx, filter);
            let body = Sse::new(stream).into_response().into_body();
            let bytes = axum::body::to_bytes(body, 1 << 20).await.unwrap();
            let ids: Vec<_> = std::str::from_utf8(&bytes)
                .unwrap()
                .lines()
                .filter_map(|line| line.strip_prefix("id: "))
                .map(|id| id.parse::<usize>().unwrap())
                .collect();
            let expected: Vec<_> = (step..=600).step_by(step).chain([602]).collect();
            assert_eq!(ids, expected);
        }
    }

    #[test]
    fn append_vary_preserves_existing_tokens_without_duplicates() {
        let mut headers = HeaderMap::new();
        headers.insert(VARY, HeaderValue::from_static("Accept-Encoding"));
        append_vary_headers(&mut headers, &["Origin"]);
        assert_eq!(
            headers.get(VARY).and_then(|v| v.to_str().ok()),
            Some("Accept-Encoding, Origin")
        );

        append_vary_headers(
            &mut headers,
            &[
                "origin",
                "Access-Control-Request-Method",
                "Access-Control-Request-Headers",
            ],
        );
        assert_eq!(
            headers.get(VARY).and_then(|v| v.to_str().ok()),
            Some(
                "Accept-Encoding, Origin, Access-Control-Request-Method, Access-Control-Request-Headers"
            )
        );
    }
}
