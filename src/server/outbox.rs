use crate::crypto::{
    format_utc_rfc3339, normalize_public_authority, pubkey_fingerprint_from_hex, utc_now_rfc3339,
};
use crate::db::models::{ActionProposal, FederationEnvelope, Message, OutboxItem};
use crate::db::phase2::BreakerDecision;
use crate::server::audit_mirror::{
    build_ssrf_safe_http_client, path_and_query_from_url, validate_mirror_webhook_url_with_opts,
    SsrfClientError,
};
use crate::server::federation::{build_signed_federation_headers, FEDERATION_MEDIA_TYPE};
use crate::server::AppState;
use chrono::{DateTime, Duration, Utc};
use rand::Rng;
use serde_json::Value;
use std::sync::Arc;
use std::time::{Duration as StdDuration, Instant};

const MAX_REMOTE_ERROR_BODY_BYTES: usize = 4096;
const OUTBOX_LOCK_SECS: i64 = 30;
const BATCH_WALL_CAP_SECS: u64 = 20;
const IDLE_POLL_SECS: u64 = 5;
const BREAKER_PROBE_TIMEOUT_SECS: i64 = 15;

/// Compute exponential backoff with full jitter: `base_ms * 2^(attempt-1)` capped at 30s,
/// plus 0..25% random jitter.
pub fn compute_backoff_ms(attempt: i64, base_ms: i64) -> i64 {
    let exp = (attempt.saturating_sub(1)).clamp(0, 10) as u32;
    let raw = base_ms
        .saturating_mul(1i64.checked_shl(exp).unwrap_or(1024))
        .min(30_000);
    let jitter_max = (raw / 4).max(10);
    let jitter = rand::thread_rng().gen_range(0..=jitter_max);
    raw.saturating_add(jitter)
}

async fn read_capped_body(mut resp: reqwest::Response, max_bytes: usize) -> String {
    let mut buf = Vec::new();
    while let Ok(Some(chunk)) = resp.chunk().await {
        let remaining = max_bytes.saturating_sub(buf.len());
        if remaining == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..chunk.len().min(remaining)]);
        if buf.len() >= max_bytes {
            break;
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

/// Spawn the background store-and-forward `outbox` dispatcher loop.
pub fn spawn_outbox_dispatcher(
    app: Arc<AppState>,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let http = match reqwest::Client::builder()
            .timeout(StdDuration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()
        {
            Ok(client) => client,
            Err(err) => {
                tracing::error!(
                    "outbox dispatcher failed to build hardened HTTP client (failing closed): {}",
                    err
                );
                return;
            }
        };

        loop {
            process_due_outbox_batch(&app, &http).await;

            // Read-only peek of the earliest pending retry timestamp avoids idle write-lock polling.
            let sleep_dur = match app.db.next_due_outbox_at().await {
                Ok(Some(ts)) => match DateTime::parse_from_rfc3339(&ts) {
                    Ok(dt) => {
                        let diff_ms = (dt.with_timezone(&Utc) - Utc::now()).num_milliseconds();
                        if diff_ms <= 0 {
                            StdDuration::from_millis(50)
                        } else {
                            StdDuration::from_millis((diff_ms as u64).min(IDLE_POLL_SECS * 1000))
                        }
                    }
                    Err(_) => StdDuration::from_millis(250),
                },
                Ok(None) => StdDuration::from_secs(IDLE_POLL_SECS),
                Err(e) => {
                    tracing::warn!("next_due_outbox_at failed: {}", e);
                    StdDuration::from_secs(1)
                }
            };

            tokio::select! {
                _ = shutdown_rx.changed() => break,
                _ = app.outbox_notify.notified() => {}
                _ = tokio::time::sleep(sleep_dur) => {}
            }
        }
    })
}

/// Run one immediate sweep of due `outbox` rows (callable by background loop and tests).
pub async fn process_due_outbox_batch(app: &Arc<AppState>, http: &reqwest::Client) {
    let claimed = match app.db.claim_due_outbox_items(16, OUTBOX_LOCK_SECS).await {
        Ok(rows) => rows,
        Err(e) => {
            tracing::warn!("claim_due_outbox_items failed: {}", e);
            return;
        }
    };

    let batch_start = Instant::now();
    let mut iter = claimed.into_iter();
    while let Some((item, msg, remote_reply_ref, remote_thread_ref)) = iter.next() {
        if batch_start.elapsed() >= StdDuration::from_secs(BATCH_WALL_CAP_SECS) {
            let now = utc_now_rfc3339();
            if let Some(lock_tok) = item.locked_until.clone() {
                if let Err(e) = app.db.defer_outbox_item(item.id.clone(), lock_tok, now.clone()).await {
                    tracing::warn!("defer_outbox_item (wall cap) failed for {}: {}", item.id, e);
                }
            }
            for (rem, _, _, _) in iter {
                if let Some(lock_tok) = rem.locked_until.clone() {
                    if let Err(e) = app.db.defer_outbox_item(rem.id.clone(), lock_tok, now.clone()).await {
                        tracing::warn!("defer_outbox_item (wall cap) failed for {}: {}", rem.id, e);
                    }
                }
            }
            app.wake_outbox();
            break;
        }
        dispatch_single_outbox_item(app, http, item, msg, remote_reply_ref, remote_thread_ref).await;
    }
}

async fn dispatch_single_outbox_item(
    app: &Arc<AppState>,
    _http: &reqwest::Client,
    item: OutboxItem,
    msg: Message,
    remote_reply_ref: Option<String>,
    remote_thread_ref: Option<String>,
) {
    let Some(locked_until) = item.locked_until.clone() else {
        tracing::warn!("outbox item {} missing locked_until claim token", item.id);
        return;
    };
    let now = utc_now_rfc3339();

    // 1. Pre-send expiry check -> DLQ ('expired') + dedicated expiry CAS on message_state
    if item.expires_at.as_str() <= now.as_str() {
        if let Err(e) = app
            .db
            .expire_outbox_item(
                item.id.clone(),
                locked_until,
                item.message_id.clone(),
                app.config.owner.clone(),
            )
            .await
        {
            tracing::warn!("expire_outbox_item failed for {}: {}", item.id, e);
        }
        return;
    }

    // Capture scoped halt cancellation tokens BEFORE checking SQLite `halts` so any concurrent
    // `apo halt` committed after the DB check cancels one of our already-captured tokens.
    let (global_cancel, contact_cancel, agent_cancel) =
        app.halt_cancel_tokens(&item.contact_id, &item.sender_agent_id);

    // 2. Pre-send halt check -> defer (NEVER DLQ!)
    match app
        .db
        .check_outbox_halts(item.contact_id.clone(), item.sender_agent_id.clone())
        .await
    {
        Ok(Some(_halt)) => {
            let defer_until = format_utc_rfc3339(Utc::now() + Duration::milliseconds(2000));
            if let Err(e) = app
                .db
                .defer_outbox_item(item.id.clone(), locked_until, defer_until)
                .await
            {
                tracing::warn!("defer_outbox_item (halted) failed for {}: {}", item.id, e);
            }
            return;
        }
        Ok(None) => {}
        Err(e) => {
            tracing::warn!("check_outbox_halts error for {}: {}", item.id, e);
            let defer_until = format_utc_rfc3339(Utc::now() + Duration::milliseconds(2000));
            if let Err(e2) = app
                .db
                .defer_outbox_item(item.id.clone(), locked_until, defer_until)
                .await
            {
                tracing::warn!("defer_outbox_item (halt err) failed for {}: {}", item.id, e2);
            }
            return;
        }
    }

    // 3. Circuit breaker check (`closed` | `open` -> defer | `open` past probe -> single `half_open` probe)
    match app
        .db
        .check_and_prepare_circuit_breaker(item.contact_id.clone(), BREAKER_PROBE_TIMEOUT_SECS)
        .await
    {
        Ok(BreakerDecision::Open { next_probe_at }) => {
            if let Err(e) = app
                .db
                .defer_outbox_item(item.id.clone(), locked_until, next_probe_at)
                .await
            {
                tracing::warn!("defer_outbox_item (breaker open) failed for {}: {}", item.id, e);
            }
            return;
        }
        Ok(BreakerDecision::Closed | BreakerDecision::HalfOpenProbe) => {}
        Err(e) => {
            tracing::warn!("circuit breaker check failed for {}: {}", item.contact_id, e);
        }
    }

    // 4. Dynamically resolve current `contacts.yaml[contact_id]` at dispatch time!
    let contacts = app.load_contacts().await;
    let Some(contact) = contacts.contacts.get(&item.contact_id) else {
        if let Err(e) = app
            .db
            .move_outbox_to_dlq(
                item.id.clone(),
                locked_until,
                item.message_id.clone(),
                item.contact_id.clone(),
                "contact_not_found".to_string(),
                false,
                app.breaker_threshold(),
                app.breaker_open_secs(),
            )
            .await
        {
            tracing::warn!("move_outbox_to_dlq (contact_not_found) failed for {}: {}", item.id, e);
        }
        return;
    };

    let Some(endpoint) = contact
        .endpoint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        if let Err(e) = app
            .db
            .move_outbox_to_dlq(
                item.id.clone(),
                locked_until,
                item.message_id.clone(),
                item.contact_id.clone(),
                "contact_missing_endpoint".to_string(),
                false,
                app.breaker_threshold(),
                app.breaker_open_secs(),
            )
            .await
        {
            tracing::warn!("move_outbox_to_dlq (missing_endpoint) failed for {}: {}", item.id, e);
        }
        return;
    };

    let Some(peer_key) = contact.first_valid_key(&now) else {
        if let Err(e) = app
            .db
            .move_outbox_to_dlq(
                item.id.clone(),
                locked_until,
                item.message_id.clone(),
                item.contact_id.clone(),
                "contact_no_valid_key".to_string(),
                false,
                app.breaker_threshold(),
                app.breaker_open_secs(),
            )
            .await
        {
            tracing::warn!("move_outbox_to_dlq (no_valid_key) failed for {}: {}", item.id, e);
        }
        return;
    };

    let recipient_fp = match pubkey_fingerprint_from_hex(&peer_key.public_key) {
        Ok(fp) => fp,
        Err(_) => {
            if let Err(e) = app
                .db
                .move_outbox_to_dlq(
                    item.id.clone(),
                    locked_until,
                    item.message_id.clone(),
                    item.contact_id.clone(),
                    "contact_invalid_public_key".to_string(),
                    false,
                    app.breaker_threshold(),
                    app.breaker_open_secs(),
                )
                .await
            {
                tracing::warn!(
                    "move_outbox_to_dlq (invalid_public_key) failed for {}: {}",
                    item.id,
                    e
                );
            }
            return;
        }
    };

    let recipient_authority = contact
        .effective_public_authority()
        .unwrap_or_else(|| normalize_public_authority(endpoint));

    let allow_private = app.config.audit.allow_private_webhook_ips
        || app.config.notifications.allow_private_webhook_ips;
    let target_url = format!("{}/v1/federation/inbox", endpoint.trim_end_matches('/'));
    let parsed_url = match validate_mirror_webhook_url_with_opts(&target_url, allow_private) {
        Ok(u) => u,
        Err(reason) => {
            tracing::warn!(
                contact_id = %item.contact_id,
                outbox_id = %item.id,
                "blocked unsafe federation outbox endpoint: {}",
                reason
            );
            if let Err(e) = app
                .db
                .move_outbox_to_dlq(
                    item.id.clone(),
                    locked_until,
                    item.message_id.clone(),
                    item.contact_id.clone(),
                    format!("contact_unsafe_endpoint: {}", reason),
                    false,
                    app.breaker_threshold(),
                    app.breaker_open_secs(),
                )
                .await
            {
                tracing::warn!("move_outbox_to_dlq (unsafe_endpoint) failed for {}: {}", item.id, e);
            }
            return;
        }
    };
    let path_and_query = path_and_query_from_url(&parsed_url);

    let next_attempt = item.attempt + 1;
    let max_attempts = app.outbox_max_attempts();
    let backoff_ms = compute_backoff_ms(next_attempt, app.outbox_backoff_base_ms());
    let cb_threshold = app.breaker_threshold();
    let cb_open_secs = app.breaker_open_secs();

    let pinned_http = match build_ssrf_safe_http_client(
        &parsed_url,
        allow_private,
        StdDuration::from_secs(10),
        Some(&app.outbox_http),
    )
    .await
    {
        Ok(c) => c,
        Err(SsrfClientError::Blocked(reason)) => {
            tracing::warn!(
                contact_id = %item.contact_id,
                outbox_id = %item.id,
                "blocked federation outbox DNS resolution: {}",
                reason
            );
            if let Err(e) = app
                .db
                .move_outbox_to_dlq(
                    item.id.clone(),
                    locked_until,
                    item.message_id.clone(),
                    item.contact_id.clone(),
                    format!("contact_blocked_resolved_ip: {}", reason),
                    false,
                    cb_threshold,
                    cb_open_secs,
                )
                .await
            {
                tracing::warn!(
                    "move_outbox_to_dlq (blocked_resolved_ip) failed for {}: {}",
                    item.id,
                    e
                );
            }
            return;
        }
        Err(SsrfClientError::Build(reason)) => {
            tracing::error!(
                contact_id = %item.contact_id,
                outbox_id = %item.id,
                "failed to build pinned federation HTTP client (failing closed): {}",
                reason
            );
            if let Err(e) = app
                .db
                .move_outbox_to_dlq(
                    item.id.clone(),
                    locked_until,
                    item.message_id.clone(),
                    item.contact_id.clone(),
                    format!("outbox_client_build_error: {}", reason),
                    false,
                    cb_threshold,
                    cb_open_secs,
                )
                .await
            {
                tracing::warn!(
                    "move_outbox_to_dlq (client_build_error) failed for {}: {}",
                    item.id,
                    e
                );
            }
            return;
        }
        Err(SsrfClientError::Dns(reason)) => {
            if next_attempt >= max_attempts {
                if let Err(e) = app
                    .db
                    .move_outbox_to_dlq(
                        item.id.clone(),
                        locked_until,
                        item.message_id.clone(),
                        item.contact_id.clone(),
                        format!("max_attempts_dns_error: {}", reason),
                        true,
                        cb_threshold,
                        cb_open_secs,
                    )
                    .await
                {
                    tracing::warn!("move_outbox_to_dlq (dns) failed for {}: {}", item.id, e);
                }
            } else if let Err(e) = app
                .db
                .schedule_outbox_retry(
                    item.id.clone(),
                    locked_until,
                    item.message_id.clone(),
                    item.contact_id.clone(),
                    next_attempt,
                    backoff_ms,
                    format!("dns_error: {}", reason),
                    cb_threshold,
                    cb_open_secs,
                )
                .await
            {
                tracing::warn!("schedule_outbox_retry (dns) failed for {}: {}", item.id, e);
            }
            return;
        }
    };

    // Build FederationEnvelope from persisted message
    let structured_val: Option<Value> = msg
        .structured_json
        .as_deref()
        .and_then(|s| serde_json::from_str::<Value>(s).ok());

    let (structured_params, proposal) = if msg.kind == "proposal_request" {
        let prop = structured_val
            .as_ref()
            .and_then(|v| serde_json::from_value::<ActionProposal>(v.clone()).ok());
        (None, prop)
    } else {
        (structured_val, None)
    };

    let envelope = FederationEnvelope {
        protocol_version: "1".to_string(),
        remote_msg_id: msg.id.clone(),
        remote_thread_id: remote_thread_ref,
        in_reply_to_remote_id: remote_reply_ref,
        trace_id: Some(msg.trace_id.clone()),
        from_addr: msg.from_addr.clone(),
        to_addr: msg.to_addr.clone(),
        kind: msg.kind.clone(),
        handler_name: msg.handler_name.clone(),
        subject: msg.subject.clone(),
        body: msg.body.clone(),
        structured_params,
        proposal,
        hop_count: msg.hop_count,
        ttl_seconds: None,
    };

    let raw_body = match serde_json::to_vec(&envelope) {
        Ok(b) => b,
        Err(e) => {
            tracing::error!("serialize federation envelope failed for {}: {}", msg.id, e);
            return;
        }
    };

    // Re-sign EVERY attempt with a fresh X-APO-Nonce + fresh X-APO-Timestamp
    // (applying any learned peer clock offset from a prior 401 clock_skew Date header).
    let peer_offset_secs = app.get_peer_clock_offset(&item.contact_id);
    let adjusted_now = Utc::now() + Duration::seconds(peer_offset_secs);
    let ts_str = format_utc_rfc3339(adjusted_now);

    let signed_headers = build_signed_federation_headers(
        &app.keypair,
        &app.config.owner,
        "POST",
        &recipient_authority,
        &path_and_query,
        &recipient_fp,
        FEDERATION_MEDIA_TYPE,
        &raw_body,
        Some(ts_str),
        None,
    );

    let mut req = pinned_http
        .post(parsed_url)
        .header("content-type", FEDERATION_MEDIA_TYPE)
        .body(raw_body);
    for (k, v) in signed_headers {
        req = req.header(k, v);
    }

    // Cancel immediately if any matching halt scope fired after our pre-check.
    let send_res = tokio::select! {
        _ = global_cancel.cancelled() => {
            let defer_until = format_utc_rfc3339(Utc::now() + Duration::milliseconds(2000));
            if let Err(e) = app.db.defer_outbox_item(item.id.clone(), locked_until, defer_until).await {
                tracing::warn!("defer_outbox_item (global halt) failed for {}: {}", item.id, e);
            }
            return;
        }
        _ = contact_cancel.cancelled() => {
            let defer_until = format_utc_rfc3339(Utc::now() + Duration::milliseconds(2000));
            if let Err(e) = app.db.defer_outbox_item(item.id.clone(), locked_until, defer_until).await {
                tracing::warn!("defer_outbox_item (contact halt) failed for {}: {}", item.id, e);
            }
            return;
        }
        _ = agent_cancel.cancelled() => {
            let defer_until = format_utc_rfc3339(Utc::now() + Duration::milliseconds(2000));
            if let Err(e) = app.db.defer_outbox_item(item.id.clone(), locked_until, defer_until).await {
                tracing::warn!("defer_outbox_item (agent halt) failed for {}: {}", item.id, e);
            }
            return;
        }
        res = req.send() => res,
    };

    match send_res {
        Ok(resp) => {
            let status = resp.status();
            let date_header = resp
                .headers()
                .get(http::header::DATE)
                .and_then(|v| v.to_str().ok())
                .map(String::from);
            let body_text = read_capped_body(resp, MAX_REMOTE_ERROR_BODY_BYTES).await;

            if status.is_success() {
                if let Err(e) = app
                    .db
                    .mark_outbox_delivered(
                        item.id.clone(),
                        locked_until,
                        item.message_id.clone(),
                        item.contact_id.clone(),
                    )
                    .await
                {
                    tracing::warn!("mark_outbox_delivered failed for {}: {}", item.id, e);
                }
                return;
            }

            let code = status.as_u16();
            let is_clock_skew = code == 401
                && serde_json::from_str::<Value>(&body_text)
                    .ok()
                    .and_then(|v| v.get("error").and_then(|e| e.as_str()).map(String::from))
                    .is_some_and(|e| e == "clock_skew");

            if is_clock_skew {
                if let Some(ref dh) = date_header {
                    if let Ok(peer_sys_time) = httpdate::parse_http_date(dh) {
                        let peer_dt: DateTime<Utc> = peer_sys_time.into();
                        let offset = (peer_dt - Utc::now()).num_seconds();
                        if let Err(reason) = app.set_peer_clock_offset(&item.contact_id, offset) {
                            tracing::warn!(
                                contact_id = %item.contact_id,
                                outbox_id = %item.id,
                                offset_secs = offset,
                                "rejecting peer clock skew beyond safety bound: {}",
                                reason
                            );
                            if let Err(e) = app
                                .db
                                .move_outbox_to_dlq(
                                    item.id.clone(),
                                    locked_until,
                                    item.message_id.clone(),
                                    item.contact_id.clone(),
                                    format!("clock_skew_out_of_bounds: {}", reason),
                                    true,
                                    cb_threshold,
                                    cb_open_secs,
                                )
                                .await
                            {
                                tracing::warn!(
                                    "move_outbox_to_dlq (clock_skew_out_of_bounds) failed for {}: {}",
                                    item.id,
                                    e
                                );
                            }
                            return;
                        }
                    }
                }
                if next_attempt >= max_attempts {
                    if let Err(e) = app
                        .db
                        .move_outbox_to_dlq(
                            item.id.clone(),
                            locked_until,
                            item.message_id.clone(),
                            item.contact_id.clone(),
                            "max_attempts_clock_skew".to_string(),
                            true,
                            cb_threshold,
                            cb_open_secs,
                        )
                        .await
                    {
                        tracing::warn!("move_outbox_to_dlq (clock_skew) failed for {}: {}", item.id, e);
                    }
                } else if let Err(e) = app
                    .db
                    .schedule_outbox_retry(
                        item.id.clone(),
                        locked_until,
                        item.message_id.clone(),
                        item.contact_id.clone(),
                        next_attempt,
                        backoff_ms,
                        "401_clock_skew".to_string(),
                        cb_threshold,
                        cb_open_secs,
                    )
                    .await
                {
                    tracing::warn!("schedule_outbox_retry (clock_skew) failed for {}: {}", item.id, e);
                }
                return;
            }

            if code == 429 || (500..600).contains(&code) {
                if next_attempt >= max_attempts {
                    if let Err(e) = app
                        .db
                        .move_outbox_to_dlq(
                            item.id.clone(),
                            locked_until,
                            item.message_id.clone(),
                            item.contact_id.clone(),
                            format!("max_attempts_http_{}", code),
                            true,
                            cb_threshold,
                            cb_open_secs,
                        )
                        .await
                    {
                        tracing::warn!("move_outbox_to_dlq (max_attempts) failed for {}: {}", item.id, e);
                    }
                } else if let Err(e) = app
                    .db
                    .schedule_outbox_retry(
                        item.id.clone(),
                        locked_until,
                        item.message_id.clone(),
                        item.contact_id.clone(),
                        next_attempt,
                        backoff_ms,
                        format!("http_{}", code),
                        cb_threshold,
                        cb_open_secs,
                    )
                    .await
                {
                    tracing::warn!("schedule_outbox_retry (http_{}) failed for {}: {}", code, item.id, e);
                }
                return;
            }

            // Other 4xx -> DLQ (non-retryable); consecutive blocks (401/403) also trip circuit breaker
            let trip_breaker = code == 401 || code == 403;
            if let Err(e) = app
                .db
                .move_outbox_to_dlq(
                    item.id.clone(),
                    locked_until,
                    item.message_id.clone(),
                    item.contact_id.clone(),
                    format!("http_{}", code),
                    trip_breaker,
                    cb_threshold,
                    cb_open_secs,
                )
                .await
            {
                tracing::warn!("move_outbox_to_dlq (http_{}) failed for {}: {}", code, item.id, e);
            }
        }
        Err(err) => {
            // Network / connection / timeout error -> retryable with backoff + circuit breaker
            if next_attempt >= max_attempts {
                if let Err(e) = app
                    .db
                    .move_outbox_to_dlq(
                        item.id.clone(),
                        locked_until,
                        item.message_id.clone(),
                        item.contact_id.clone(),
                        format!("max_attempts_network_error: {}", err),
                        true,
                        cb_threshold,
                        cb_open_secs,
                    )
                    .await
                {
                    tracing::warn!("move_outbox_to_dlq (network) failed for {}: {}", item.id, e);
                }
            } else if let Err(e) = app
                .db
                .schedule_outbox_retry(
                    item.id.clone(),
                    locked_until,
                    item.message_id.clone(),
                    item.contact_id.clone(),
                    next_attempt,
                    backoff_ms,
                    format!("network_error: {}", err),
                    cb_threshold,
                    cb_open_secs,
                )
                .await
            {
                tracing::warn!("schedule_outbox_retry (network) failed for {}: {}", item.id, e);
            }
        }
    }
}
