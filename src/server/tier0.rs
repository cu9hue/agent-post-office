use crate::crypto::{
    constant_time_eq, derive_csrf_token, html_escape, sha256_hex, utc_now_rfc3339,
    verify_csrf_token,
};
use crate::server::PlaneState;
use axum::extract::{ConnectInfo, Extension, Form, Path, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, REFERRER_POLICY};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use std::net::SocketAddr;

pub const ZERO_JS_CSP: &str = "default-src 'none'; form-action 'self'; frame-ancestors 'none'";

pub fn html_security_response(status: StatusCode, html: String) -> Response {
    let mut resp = (status, html).into_response();
    let headers = resp.headers_mut();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    headers.insert(
        CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(ZERO_JS_CSP),
    );
    headers.insert(
        axum::http::header::HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

fn csrf_scope_for_reply() -> &'static str {
    "tier0_reply"
}

/// Prefetcher-safe, strictly read-only `GET /reply/{token}` (RFC-0001 §7.1).
/// Never consumes or mutates `reply_tokens` on GET.
pub(crate) async fn get_reply_link(
    State(plane): State<PlaneState>,
    Path(raw_token): Path<String>,
    peer_info: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    let peer_ip = peer_info.map(|Extension(ConnectInfo(addr))| addr.ip());
    if crate::server::federation::check_preauth_rate_limit(&plane.app, peer_ip).is_err() {
        return html_security_response(
            StatusCode::TOO_MANY_REQUESTS,
            "<!DOCTYPE html><html><body><h1>Too Many Requests</h1><p>Please try again later.</p></body></html>"
                .to_string(),
        );
    }

    let token_hash = sha256_hex(raw_token.as_bytes());
    let lookup = match plane.app.db.lookup_reply_token_readonly(token_hash.clone()).await {
        Ok(v) => v,
        Err(e) => {
            return html_security_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!(
                    "<!DOCTYPE html><html><body><h1>Error</h1><p>{}</p></body></html>",
                    html_escape(&e.to_string())
                ),
            );
        }
    };

    let Some((rec, msg)) = lookup else {
        return html_security_response(
            StatusCode::NOT_FOUND,
            "<!DOCTYPE html><html><body><h1>Not Found</h1><p>This reply link does not exist.</p></body></html>"
                .to_string(),
        );
    };

    let now = utc_now_rfc3339();
    if rec.consumed_at.is_some() || rec.expires_at.as_str() <= now.as_str() {
        return html_security_response(
            StatusCode::GONE,
            "<!DOCTYPE html><html><body><h1>Link Expired or Used</h1><p>This reply link has already been used or has expired.</p></body></html>"
                .to_string(),
        );
    }

    let contacts = plane.app.load_contacts().await;
    let contact = contacts.contacts.get(&rec.contact_id);
    let display_name = contact
        .and_then(|c| c.display_name.as_deref())
        .unwrap_or(&rec.contact_id);
    let needs_pin_input = contact.is_some_and(|c| {
        c.pin_hash.as_deref().is_some_and(|h| !h.trim().is_empty())
            && c.tailscale_login
                .as_deref()
                .is_none_or(|l| l.trim().is_empty())
    });
    let has_fallback_pin = contact
        .is_some_and(|c| c.pin_hash.as_deref().is_some_and(|h| !h.trim().is_empty()));

    let csrf_token = derive_csrf_token(&plane.app.keypair, csrf_scope_for_reply(), &token_hash, 3600);
    let escaped_owner = html_escape(&plane.app.config.owner);
    let escaped_from = html_escape(&msg.from_addr);
    let escaped_contact = html_escape(display_name);
    let escaped_subject = html_escape(msg.subject.as_deref().unwrap_or("Question"));
    let escaped_body = html_escape(msg.body.as_deref().unwrap_or(""));
    let escaped_csrf = html_escape(&csrf_token);
    let escaped_action = format!("/reply/{}", html_escape(&raw_token));

    let pin_field = if needs_pin_input {
        "<p><label>Verification PIN:<br><input type=\"password\" name=\"pin\" required autocomplete=\"off\"></label></p>"
    } else if has_fallback_pin {
        "<p><label>Verification PIN (optional on Tailnet):<br><input type=\"password\" name=\"pin\" autocomplete=\"off\"></label></p>"
    } else {
        ""
    };

    let html = format!(
        "<!DOCTYPE html>\
<html lang=\"en\"><head><meta charset=\"utf-8\"><title>APO Reply</title></head>\
<body>\
<h1>Reply to {owner}</h1>\
<p><strong>For:</strong> {contact}</p>\
<p><strong>From:</strong> {from}</p>\
<p><strong>Subject:</strong> {subject}</p>\
<pre>{body}</pre>\
<form method=\"POST\" action=\"{action}\">\
<input type=\"hidden\" name=\"csrf_token\" value=\"{csrf}\">\
{pin_field}\
<p><label>Your reply:<br><textarea name=\"reply\" rows=\"6\" cols=\"60\" required></textarea></label></p>\
<p><button type=\"submit\">Send Reply</button></p>\
</form>\
</body></html>",
        owner = escaped_owner,
        contact = escaped_contact,
        from = escaped_from,
        subject = escaped_subject,
        body = escaped_body,
        action = escaped_action,
        csrf = escaped_csrf,
        pin_field = pin_field,
    );

    html_security_response(StatusCode::OK, html)
}

#[derive(Debug, Deserialize)]
pub struct ReplyForm {
    pub csrf_token: String,
    pub reply: String,
    #[serde(default)]
    pub pin: Option<String>,
}

/// Atomic single-use `POST /reply/{token}` (RFC-0001 §7.1).
/// Applies pre-auth IP/global rate limiting, verifies CSRF token, enforces persistent SQLite
/// PIN lockout (5 failures), verifies `Tailscale-User-Login` (from explicitly configured
/// `trust_loopback_tailscale_proxy` or `trusted_proxy_ips` only) OR constant-time `pin_hash`,
/// atomically consumes `reply_tokens`, inserts a tainted `org_peer_human` reply, and wakes Alice's agent.
pub(crate) async fn post_reply_link(
    State(plane): State<PlaneState>,
    Path(raw_token): Path<String>,
    peer_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<ReplyForm>,
) -> Response {
    let peer_ip = peer_info.as_ref().map(|Extension(ConnectInfo(addr))| addr.ip());
    if crate::server::federation::check_preauth_rate_limit(&plane.app, peer_ip).is_err() {
        return html_security_response(
            StatusCode::TOO_MANY_REQUESTS,
            "<!DOCTYPE html><html><body><h1>Too Many Requests</h1><p>Please try again later.</p></body></html>"
                .to_string(),
        );
    }

    let token_hash = sha256_hex(raw_token.as_bytes());

    if !verify_csrf_token(
        &plane.app.keypair,
        csrf_scope_for_reply(),
        &token_hash,
        &form.csrf_token,
    ) {
        tracing::warn!(token_prefix = &token_hash[..12], "tier0 reply rejected: invalid CSRF token");
        return html_security_response(
            StatusCode::FORBIDDEN,
            "<!DOCTYPE html><html><body><h1>Forbidden</h1><p>Invalid or expired CSRF token.</p></body></html>"
                .to_string(),
        );
    }

    let lookup = match plane.app.db.lookup_reply_token_readonly(token_hash.clone()).await {
        Ok(v) => v,
        Err(e) => {
            return html_security_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!(
                    "<!DOCTYPE html><html><body><h1>Error</h1><p>{}</p></body></html>",
                    html_escape(&e.to_string())
                ),
            );
        }
    };

    let Some((rec, _msg)) = lookup else {
        return html_security_response(
            StatusCode::NOT_FOUND,
            "<!DOCTYPE html><html><body><h1>Not Found</h1><p>This reply link does not exist.</p></body></html>"
                .to_string(),
        );
    };

    if rec.pin_failures >= crate::server::MAX_TIER0_PIN_FAILURES as i64 {
        tracing::warn!(
            token_prefix = &token_hash[..12],
            pin_failures = rec.pin_failures,
            "tier0 reply rejected: token locked after failed PIN attempts"
        );
        return html_security_response(
            StatusCode::TOO_MANY_REQUESTS,
            "<!DOCTYPE html><html><body><h1>Too Many Attempts</h1><p>This reply link has been locked due to repeated failed verification attempts.</p></body></html>"
                .to_string(),
        );
    }

    let now = utc_now_rfc3339();
    if rec.consumed_at.is_some() || rec.expires_at.as_str() <= now.as_str() {
        return html_security_response(
            StatusCode::GONE,
            "<!DOCTYPE html><html><body><h1>Link Expired or Used</h1><p>This reply link has already been used or has expired.</p></body></html>"
                .to_string(),
        );
    }

    let contacts = plane.app.load_contacts().await;
    let Some(contact) = contacts.contacts.get(&rec.contact_id) else {
        tracing::warn!(contact_id = %rec.contact_id, "tier0 reply rejected: contact removed");
        return html_security_response(
            StatusCode::FORBIDDEN,
            "<!DOCTYPE html><html><body><h1>Forbidden</h1><p>Contact is no longer allowlisted.</p></body></html>"
                .to_string(),
        );
    };

    // Trust `Tailscale-User-Login` ONLY when delivered by an explicitly trusted reverse proxy:
    // loopback when `trust_loopback_tailscale_proxy = true`, OR an explicitly configured
    // `trusted_proxy_ips` address.
    let from_trusted_proxy = peer_ip.is_some_and(|ip| {
        (plane.app.config.trust_loopback_tailscale_proxy && ip.is_loopback())
            || plane
                .app
                .config
                .trusted_proxy_ips
                .iter()
                .any(|allowed| {
                    allowed
                        .trim()
                        .parse::<std::net::IpAddr>()
                        .is_ok_and(|parsed| parsed == ip)
                })
    });

    let ts_header = if from_trusted_proxy {
        headers
            .get("tailscale-user-login")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
    } else {
        None
    };

    let expected_ts = contact
        .tailscale_login
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    let expected_pin_hash = contact
        .pin_hash
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    let mut verified_actor: Option<String> = None;

    if let (Some(ref got), Some(ref expected)) = (&ts_header, &expected_ts) {
        if constant_time_eq(got, expected) {
            verified_actor = Some(format!("tailscale:{}", got));
        }
    }

    let mut pin_attempted = false;
    if verified_actor.is_none() {
        if let Some(ref exp_hash) = expected_pin_hash {
            if let Some(ref provided_pin) = form.pin {
                if !provided_pin.is_empty() {
                    pin_attempted = true;
                    let provided_hash = sha256_hex(provided_pin.as_bytes());
                    if constant_time_eq(&provided_hash, exp_hash) {
                        verified_actor = Some(format!("pin:{}", rec.contact_id));
                    }
                }
            }
        }
    }

    let Some(actor) = verified_actor else {
        if pin_attempted || expected_pin_hash.is_some() {
            let failures = plane
                .app
                .db
                .record_reply_token_pin_failure(token_hash.clone())
                .await
                .unwrap_or(rec.pin_failures.saturating_add(1));
            tracing::warn!(
                contact_id = %rec.contact_id,
                token_prefix = &token_hash[..12],
                failures,
                "tier0 identity verification failed"
            );
            if failures >= crate::server::MAX_TIER0_PIN_FAILURES as i64 {
                return html_security_response(
                    StatusCode::TOO_MANY_REQUESTS,
                    "<!DOCTYPE html><html><body><h1>Too Many Attempts</h1><p>This reply link has been locked due to repeated failed verification attempts.</p></body></html>"
                        .to_string(),
                );
            }
        } else {
            tracing::warn!(
                contact_id = %rec.contact_id,
                from_trusted_proxy,
                "tier0 identity verification failed"
            );
        }
        return html_security_response(
            StatusCode::FORBIDDEN,
            "<!DOCTYPE html><html><body><h1>Forbidden</h1><p>Identity verification failed.</p></body></html>"
                .to_string(),
        );
    };

    let reply_body = form.reply.trim();
    if reply_body.is_empty() {
        return html_security_response(
            StatusCode::BAD_REQUEST,
            "<!DOCTYPE html><html><body><h1>Bad Request</h1><p>Reply cannot be empty.</p></body></html>"
                .to_string(),
        );
    }

    match plane
        .app
        .db
        .consume_reply_token_and_record_reply(
            plane.app.config.owner.clone(),
            token_hash,
            reply_body.to_string(),
            actor,
            plane.app.config.default_msg_ttl_secs,
        )
        .await
    {
        Ok(saved_msg) => html_security_response(
            StatusCode::OK,
            format!(
                "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Reply Sent</title></head>\
<body><h1>Reply Sent</h1><p>Thank you. Your reply ({}) has been delivered.</p></body></html>",
                html_escape(&saved_msg.id)
            ),
        ),
        Err(crate::db::models::ApoError::Halted { scope, reason }) => html_security_response(
            StatusCode::SERVICE_UNAVAILABLE,
            format!(
                "<!DOCTYPE html><html><body><h1>Service Halted</h1><p>Replies are currently halted ({}): {}.</p></body></html>",
                html_escape(&scope),
                html_escape(&reason)
            ),
        ),
        Err(crate::db::models::ApoError::TooManyRequests(_)) => html_security_response(
            StatusCode::TOO_MANY_REQUESTS,
            "<!DOCTYPE html><html><body><h1>Too Many Attempts</h1><p>This reply link has been locked due to repeated failed verification attempts.</p></body></html>"
                .to_string(),
        ),
        Err(crate::db::models::ApoError::Conflict(_)) => html_security_response(
            StatusCode::GONE,
            "<!DOCTYPE html><html><body><h1>Link Already Used</h1><p>This reply link has already been consumed or expired.</p></body></html>"
                .to_string(),
        ),
        Err(crate::db::models::ApoError::NotFound(_)) => html_security_response(
            StatusCode::NOT_FOUND,
            "<!DOCTYPE html><html><body><h1>Not Found</h1><p>This reply link does not exist.</p></body></html>"
                .to_string(),
        ),
        Err(e) => html_security_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!(
                "<!DOCTYPE html><html><body><h1>Error</h1><p>{}</p></body></html>",
                html_escape(&e.to_string())
            ),
        ),
    }
}
