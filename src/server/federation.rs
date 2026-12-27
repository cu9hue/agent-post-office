use crate::config::{ContactEntry, ContactsConfig};
use crate::crypto::{
    federation_signing_preimage, format_utc_rfc3339, generate_token, normalize_public_authority,
    parse_federation_timestamp, sha256_hex, utc_now_rfc3339, verify_ed25519, KeyPair,
};
use crate::db::models::{ApoError, FederationEnvelope};
use crate::policy::sandbox::{
    run_fast_lane_handler_with_permit, validate_fast_lane_input,
};
use crate::server::ui::dispatch_approval_webhook;
use crate::server::{ApiError, AppState, PlaneState};
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Extension, Path, State};
use axum::http::header::{CONTENT_TYPE, DATE};
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::Utc;
use serde_json::json;
use std::net::{IpAddr, SocketAddr};
use std::time::SystemTime;

pub const FEDERATION_MEDIA_TYPE: &str = "application/apo.envelope.v1+json";
pub const MAX_FEDERATION_BODY_BYTES: usize = 64 * 1024;
pub const MAX_CLOCK_SKEW_SECS: i64 = 60;
pub const NONCE_TTL_SECS: i64 = 300;

/// Helper to build signed federation HTTP headers for `POST` or `GET` requests.
#[allow(clippy::too_many_arguments)]
pub fn build_signed_federation_headers(
    keypair: &KeyPair,
    sender_owner: &str,
    method: &str,
    recipient_public_authority: &str,
    path_and_query: &str,
    recipient_pubkey_fp: &str,
    content_type: &str,
    raw_body: &[u8],
    timestamp_override: Option<String>,
    nonce_override: Option<String>,
) -> Vec<(&'static str, String)> {
    let authority = normalize_public_authority(recipient_public_authority);
    let ts = timestamp_override.unwrap_or_else(|| format_utc_rfc3339(Utc::now()));
    let nonce = nonce_override.unwrap_or_else(|| generate_token("nce"));
    let body_hash = sha256_hex(raw_body);
    let preimage = federation_signing_preimage(
        method,
        &authority,
        path_and_query,
        sender_owner,
        recipient_pubkey_fp,
        &keypair.kid,
        &ts,
        &nonce,
        content_type,
        &body_hash,
    );
    let sig = keypair.sign_bytes(&preimage);
    vec![
        ("X-APO-Sender", sender_owner.to_string()),
        ("X-APO-Key-Id", keypair.kid.clone()),
        ("X-APO-Timestamp", ts),
        ("X-APO-Nonce", nonce),
        ("X-APO-Signature", sig),
    ]
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn clock_skew_response(detail: &str) -> Response {
    let mut resp = (
        StatusCode::UNAUTHORIZED,
        Json(json!({
            "error": "clock_skew",
            "detail": detail,
        })),
    )
        .into_response();
    let date_val = httpdate::fmt_http_date(SystemTime::now());
    if let Ok(hv) = HeaderValue::from_str(&date_val) {
        resp.headers_mut().insert(DATE, hv);
    }
    resp
}

fn unauthorized_json(code: &str, detail: &str) -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({
            "error": code,
            "detail": detail,
        })),
    )
        .into_response()
}

/// Uniform 401 response for sender/contact/key/signature failures so unauthenticated callers
/// cannot enumerate allowlisted contacts or active key IDs.
fn uniform_unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({
            "error": "unauthorized",
        })),
    )
        .into_response()
}

/// Apply pre-auth per-IP and global rate limiting BEFORE touching contacts.yaml, crypto, or DB.
pub(crate) fn check_preauth_rate_limit(
    app: &AppState,
    peer_ip: Option<IpAddr>,
) -> Result<(), Response> {
    let ip_key = peer_ip
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| "unknown".to_string());
    if !app.preauth_ip_rate_limiter.allow(&ip_key)
        || !app.preauth_global_rate_limiter.allow("__global__")
    {
        tracing::warn!(peer_ip = %ip_key, "pre-auth federation/A2A request rate limited");
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({ "error": "rate_limited" })),
        )
            .into_response());
    }
    Ok(())
}

pub(crate) struct VerifiedFederationCaller {
    pub(crate) sender_id: String,
    pub(crate) contact: ContactEntry,
    pub(crate) contacts_cfg: ContactsConfig,
}

/// DoS-safe canonical Ed25519 authentication per RFC-0001 §8.1:
/// 0. Pre-auth IP + global rate limiting BEFORE disk/crypto/DB.
/// 1. Timestamp skew (±60s) -> 401 `clock_skew` + authoritative RFC 7231 `Date` header.
/// 2. Contact + `kid` lookup (rejecting expired `valid_until`) -> uniform 401 `unauthorized`.
/// 3. Verify canonical length-prefixed Ed25519 signature BEFORE touching SQLite `nonces`.
/// 4. Per-contact rate limit + persistent SQLite `nonces`.
pub(crate) async fn verify_federation_request(
    app: &AppState,
    peer_ip: Option<IpAddr>,
    method: &str,
    path_and_query: &str,
    content_type: &str,
    raw_body: &[u8],
    headers: &HeaderMap,
) -> Result<VerifiedFederationCaller, Response> {
    check_preauth_rate_limit(app, peer_ip)?;

    let Some(sender_id) = header_str(headers, "x-apo-sender") else {
        return Err(unauthorized_json("missing_header", "missing X-APO-Sender"));
    };
    let Some(key_id) = header_str(headers, "x-apo-key-id") else {
        return Err(unauthorized_json("missing_header", "missing X-APO-Key-Id"));
    };
    let Some(ts_raw) = header_str(headers, "x-apo-timestamp") else {
        return Err(unauthorized_json("missing_header", "missing X-APO-Timestamp"));
    };
    let Some(nonce) = header_str(headers, "x-apo-nonce") else {
        return Err(unauthorized_json("missing_header", "missing X-APO-Nonce"));
    };
    let Some(signature_hex) = header_str(headers, "x-apo-signature") else {
        return Err(unauthorized_json("missing_header", "missing X-APO-Signature"));
    };

    // Step 2: Timestamp skew (±60s) BEFORE contact/crypto/DB
    let parsed_ts = match parse_federation_timestamp(ts_raw) {
        Ok(dt) => dt,
        Err(e) => {
            tracing::warn!(sender = sender_id, "federation auth rejected: invalid timestamp ({})", e);
            return Err(clock_skew_response(&e.to_string()));
        }
    };
    let skew_secs = (Utc::now() - parsed_ts).num_seconds().abs();
    if skew_secs > MAX_CLOCK_SKEW_SECS {
        tracing::warn!(sender = sender_id, skew_secs, "federation auth rejected: clock_skew");
        return Err(clock_skew_response(&format!(
            "timestamp skew {}s exceeds ±{}s window",
            skew_secs, MAX_CLOCK_SKEW_SECS
        )));
    }

    // Step 3: Contact + kid lookup (reject expired valid_until) with uniform 401 response
    let Some(contacts_cfg) = app.try_load_contacts().await else {
        return Err(ApiError(ApoError::ServiceUnavailable(
            "federation policy unavailable".into(),
        )).into_response());
    };
    let Some(contact) = contacts_cfg.contacts.get(sender_id).cloned() else {
        tracing::warn!(sender = sender_id, "federation auth rejected: unknown_sender");
        return Err(uniform_unauthorized());
    };
    if !contact.is_federated() {
        tracing::warn!(sender = sender_id, "federation auth rejected: contact_not_federated");
        return Err(uniform_unauthorized());
    }
    let now_utc = utc_now_rfc3339();
    let Some(key) = contact.find_valid_key(key_id, &now_utc) else {
        tracing::warn!(sender = sender_id, kid = key_id, "federation auth rejected: invalid_or_expired_key");
        return Err(uniform_unauthorized());
    };

    // Step 4: Verify Ed25519 signature BEFORE touching SQLite `nonces`!
    let canonical_authority = normalize_public_authority(&app.config.public_authority);
    let body_hash = sha256_hex(raw_body);
    let mut sig_valid = false;
    for active_kp in app.active_keypairs() {
        let recipient_fp = active_kp.pubkey_fingerprint();
        let preimage = federation_signing_preimage(
            method,
            &canonical_authority,
            path_and_query,
            sender_id,
            &recipient_fp,
            key_id,
            ts_raw,
            nonce,
            content_type,
            &body_hash,
        );
        if verify_ed25519(&key.public_key, &preimage, signature_hex).unwrap_or(false) {
            sig_valid = true;
            break;
        }
    }
    if !sig_valid {
        tracing::warn!(sender = sender_id, kid = key_id, "federation auth rejected: invalid_signature");
        return Err(uniform_unauthorized());
    }

    // Step 4b: Per-contact rate limit BEFORE writing to SQLite `nonces` (covers both inbox & tasks).
    let per_min = contact
        .rate_limit
        .unwrap_or(app.config.rate_limit_per_min);
    if !app.contact_rate_limiter.allow_with_limit(sender_id, per_min) {
        tracing::warn!(sender = sender_id, per_min, "federation request rate limited");
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({
                "error": "rate_limited",
                "contact_id": sender_id,
            })),
        )
            .into_response());
    }

    // Step 5: Persistent SQLite replay nonce cache (ONLY after signature & rate-limit pass!)
    match app
        .db
        .record_federation_nonce(sender_id.to_string(), nonce.to_string(), NONCE_TTL_SECS)
        .await
    {
        Ok(true) => {}
        Ok(false) => {
            tracing::warn!(sender = sender_id, "federation auth rejected: replay_nonce");
            return Err(unauthorized_json(
                "replay_nonce",
                "nonce has already been used within the replay window",
            ));
        }
        Err(e) => {
            return Err(ApiError(e).into_response());
        }
    }

    Ok(VerifiedFederationCaller {
        sender_id: sender_id.to_string(),
        contact,
        contacts_cfg,
    })
}

/// Pre-auth hardened `POST /v1/federation/inbox` (RFC-0001 §8.1–8.2).
pub(crate) async fn post_federation_inbox(
    State(plane): State<PlaneState>,
    peer_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    uri: Uri,
    headers: HeaderMap,
    raw_body: Bytes,
) -> Response {
    let peer_ip = peer_info.map(|Extension(ConnectInfo(addr))| addr.ip());
    // 1. Hard 64 KiB body limit BEFORE JSON parsing or crypto.
    if raw_body.len() > MAX_FEDERATION_BODY_BYTES {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(json!({
                "error": "payload_too_large",
                "max_bytes": MAX_FEDERATION_BODY_BYTES,
            })),
        )
            .into_response();
    }

    // Require Content-Type: application/apo.envelope.v1+json
    let content_type_raw = match headers.get(CONTENT_TYPE).and_then(|v| v.to_str().ok()) {
        Some(ct) => ct.trim(),
        None => {
            return (
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                Json(json!({
                    "error": "unsupported_media_type",
                    "expected": FEDERATION_MEDIA_TYPE,
                })),
            )
                .into_response();
        }
    };
    let media_type = content_type_raw
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if media_type != FEDERATION_MEDIA_TYPE {
        return (
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Json(json!({
                "error": "unsupported_media_type",
                "expected": FEDERATION_MEDIA_TYPE,
            })),
        )
            .into_response();
    }

    let path_and_query = uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/v1/federation/inbox");

    let caller = match verify_federation_request(
        &plane.app,
        peer_ip,
        "POST",
        path_and_query,
        content_type_raw,
        &raw_body,
        &headers,
    )
    .await
    {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    // Parse envelope AFTER cryptographic verification & nonce insertion
    let mut envelope: FederationEnvelope = match serde_json::from_slice(&raw_body) {
        Ok(e) => e,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "error": "invalid_json",
                    "detail": e.to_string(),
                })),
            )
                .into_response();
        }
    };

    if envelope.protocol_version != "1" {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": "unsupported_protocol_version",
                "expected": "1",
            })),
        )
            .into_response();
    }
    if envelope.remote_msg_id.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "missing_remote_msg_id" })),
        )
            .into_response();
    }

    // Determine whether this is an inbound Fast Lane request (not a fast_lane_response reply)
    let is_fast_lane_req = envelope.handler_name.is_some()
        && envelope.kind != "fast_lane_response"
        && envelope.kind != "reply";

    // For non-Fast-Lane requests, fast-path already-ingested duplicate messages cleanly.
    // Fast Lane requests go through `ingest_federation_inbound` so retryable failures/expired
    // leases can be safely reclaimed and re-executed.
    if !is_fast_lane_req {
        if let Ok(Some(existing)) = plane
            .app
            .db
            .find_federation_task_scoped(caller.sender_id.clone(), envelope.remote_msg_id.clone())
            .await
        {
            return (
                StatusCode::OK,
                Json(json!({
                    "task_id": existing.task_id,
                    "state": existing.state,
                    "duplicate": true,
                })),
            )
                .into_response();
        }
    }

    let mut fast_lane_exec = None;
    let mut fast_lane_lease_secs = None;
    if is_fast_lane_req {
        let handler_name = envelope.handler_name.as_deref().unwrap_or("");
        if !caller
            .contact
            .allowed_inbound_fast_lane_handlers
            .iter()
            .any(|h| h == handler_name)
        {
            tracing::warn!(
                sender = %caller.sender_id,
                handler = handler_name,
                "rejected unauthorized inbound Fast Lane handler"
            );
            return (
                StatusCode::FORBIDDEN,
                Json(json!({
                    "error": "fast_lane_handler_not_allowed",
                    "handler_name": handler_name,
                })),
            )
                .into_response();
        }
        let Some(cfg) = caller.contacts_cfg.fast_lane_handlers.get(handler_name).cloned() else {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({
                    "error": "fast_lane_handler_not_configured",
                    "handler_name": handler_name,
                })),
            )
                .into_response();
        };

        // Broker STRIPS any freeform body BEFORE validation or persistence!
        envelope.body = None;

        // Pre-validate structured_params against input_schema (additionalProperties: false)
        let params_val = envelope
            .structured_params
            .clone()
            .unwrap_or_else(|| json!({}));
        if let Err(e) = validate_fast_lane_input(&cfg, &params_val) {
            return ApiError(e).into_response();
        }

        // Acquire Fast Lane concurrency permit BEFORE persisting to SQLite so 429 never poisons idempotency!
        let permit = match plane
            .app
            .fast_lane_semaphores
            .try_acquire(handler_name, cfg.max_concurrency)
        {
            Ok(p) => p,
            Err(e) => return ApiError(e).into_response(),
        };

        fast_lane_lease_secs = Some((cfg.timeout_seconds as i64).saturating_add(30));
        fast_lane_exec = Some((handler_name.to_string(), cfg, params_val, permit));
    }

    let ingest = match plane
        .app
        .db
        .ingest_federation_inbound(
            plane.app.config.owner.clone(),
            caller.sender_id.clone(),
            caller.contact.clone(),
            envelope,
            is_fast_lane_req,
            fast_lane_lease_secs,
            plane.app.config.limits(),
            plane.app.config.default_msg_ttl_secs,
        )
        .await
    {
        Ok(res) => res,
        Err(e) => return ApiError(e).into_response(),
    };

    if ingest.duplicate {
        return (
            StatusCode::OK,
            Json(json!({
                "task_id": ingest.task_id,
                "state": ingest.state,
                "duplicate": true,
            })),
        )
            .into_response();
    }

    // Fast Lane execution path (sandboxed, zero LLM)
    if let Some((handler_name, handler_cfg, params_val, permit)) = fast_lane_exec {
        let Some(execution_fence) = ingest.execution_fence else {
            return ApiError(ApoError::Conflict(
                "missing Fast Lane execution lease".into(),
            ))
            .into_response();
        };
        match run_fast_lane_handler_with_permit(&handler_name, &handler_cfg, &params_val, permit)
            .await
        {
            Ok(output_val) => {
                match plane
                    .app
                    .db
                    .complete_fast_lane_execution(
                        plane.app.config.owner.clone(),
                        ingest.task_id.clone(),
                        execution_fence,
                        output_val.clone(),
                        plane.app.config.default_msg_ttl_secs,
                    )
                    .await
                {
                    Ok((reply_msg, outbox_id)) => {
                        plane.app.wake_outbox();
                        return (
                            StatusCode::OK,
                            Json(json!({
                                "task_id": ingest.task_id,
                                "state": "completed",
                                "reply_message_id": reply_msg.id,
                                "outbox_id": outbox_id,
                                "structured_result": output_val,
                            })),
                        )
                            .into_response();
                    }
                    Err(e) => return ApiError(e).into_response(),
                }
            }
            Err(err) => {
                let retryable = matches!(
                    err,
                    ApoError::TooManyRequests(_)
                        | ApoError::ServiceUnavailable(_)
                        | ApoError::Internal(_)
                );
                if let Err(db_err) = plane
                    .app
                    .db
                    .fail_fast_lane_execution(
                        ingest.task_id.clone(),
                        execution_fence,
                        err.to_string(),
                        retryable,
                    )
                    .await
                {
                    tracing::warn!(
                        task_id = %ingest.task_id,
                        handler = %handler_name,
                        "fail_fast_lane_execution DB update failed: {}",
                        db_err
                    );
                    return ApiError(db_err).into_response();
                }
                let status = match &err {
                    ApoError::TooManyRequests(_) => StatusCode::TOO_MANY_REQUESTS,
                    ApoError::ServiceUnavailable(_) => StatusCode::GATEWAY_TIMEOUT,
                    ApoError::BadRequest(_) => StatusCode::BAD_REQUEST,
                    _ => StatusCode::BAD_GATEWAY,
                };
                return (
                    status,
                    Json(json!({
                        "error": err.to_string(),
                        "task_id": ingest.task_id,
                        "state": if retryable { "delivered" } else { "rejected" },
                    })),
                )
                    .into_response();
            }
        }
    }

    // Ad-Hoc Lane: push SSRF-safe async webhook notification if configured
    if let Some(ref apr) = ingest.approval {
        dispatch_approval_webhook(&plane.app, apr, &ingest.message);
    }

    let mut resp_body = json!({
        "task_id": ingest.task_id,
        "state": ingest.state,
        "duplicate": false,
    });
    if let Some(ref apr) = ingest.approval {
        resp_body["approval_id"] = json!(apr.approval_id);
        resp_body["approval_mode"] = json!(apr.mode);
    }
    (StatusCode::OK, Json(resp_body)).into_response()
}

/// Sender-scoped reconciliation `GET /v1/federation/tasks/{remote_msg_id}` (RFC-0001 §8.2).
/// Full canonical signed GET (Content-Type = "", sha256("")) + nonce check.
/// Returns uniform `404` for absent or foreign task IDs.
pub(crate) async fn get_federation_task(
    State(plane): State<PlaneState>,
    peer_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    Path(remote_msg_id): Path<String>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let peer_ip = peer_info.map(|Extension(ConnectInfo(addr))| addr.ip());
    let path_and_query = uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/v1/federation/tasks/");

    let caller = match verify_federation_request(
        &plane.app,
        peer_ip,
        "GET",
        path_and_query,
        "",
        b"",
        &headers,
    )
    .await
    {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    match plane
        .app
        .db
        .find_federation_task_scoped(caller.sender_id, remote_msg_id)
        .await
    {
        Ok(Some(task)) => (StatusCode::OK, Json(task)).into_response(),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "not_found" })),
        )
            .into_response(),
        Err(e) => ApiError(e).into_response(),
    }
}
