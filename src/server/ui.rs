use crate::crypto::{
    compute_proposal_hash, constant_time_eq, derive_csrf_token, format_utc_rfc3339, generate_id,
    generate_token, html_escape, sha256_hex, verify_csrf_token,
};
use crate::db::models::{ActionProposal, ApoError, Approval, Message};
use crate::policy::sandbox::run_proposal_tool;
use crate::server::tier0::{html_security_response, ZERO_JS_CSP};
use crate::server::AppState;
use axum::extract::{Form, Path, Query, Request, State};
use axum::http::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, COOKIE, HOST, LOCATION, REFERRER_POLICY, SET_COOKIE,
};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration as StdDuration;

pub const UI_COOKIE_NAME: &str = "apo_approval";
pub const BOOTSTRAP_NONCE_TTL_SECS: i64 = 120;
pub const UI_SESSION_TTL_SECS: i64 = 600;

#[derive(Debug, Clone)]
struct BootstrapNonceEntry {
    approval_id: String,
    expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct UiSession {
    pub session_id: String,
    pub approval_id: String,
    pub expires_at: DateTime<Utc>,
}

/// In-memory hashed store for 2-minute single-use bootstrap nonces and 10-minute
/// approval-scoped `HttpOnly; SameSite=Strict` cookies (never exposes master Control Plane token).
#[derive(Default)]
pub struct UiAuthStore {
    nonces: Mutex<HashMap<String /* sha256(nonce) */, BootstrapNonceEntry>>,
    sessions: Mutex<HashMap<String /* sha256(cookie) */, UiSession>>,
}

impl UiAuthStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn mint_bootstrap_nonce(&self, approval_id: &str) -> (String, String /* expires_at */) {
        let raw_nonce = generate_token("bnc");
        let hash = sha256_hex(raw_nonce.as_bytes());
        let now = Utc::now();
        let exp = now + Duration::seconds(BOOTSTRAP_NONCE_TTL_SECS);
        let mut map = self.nonces.lock().unwrap();
        map.retain(|_, v| v.expires_at > now);
        map.insert(
            hash,
            BootstrapNonceEntry {
                approval_id: approval_id.to_string(),
                expires_at: exp,
            },
        );
        (raw_nonce, format_utc_rfc3339(exp))
    }

    /// Read-only check for `GET /ui/auth?nonce=...` (never consumes the nonce!).
    pub fn peek_bootstrap_nonce(&self, raw_nonce: &str) -> Option<String> {
        let hash = sha256_hex(raw_nonce.trim().as_bytes());
        let now = Utc::now();
        let map = self.nonces.lock().unwrap();
        map.get(&hash)
            .filter(|entry| entry.expires_at > now)
            .map(|entry| entry.approval_id.clone())
    }

    /// Atomically consume a bootstrap nonce and mint an approval-scoped session cookie.
    pub fn consume_bootstrap_nonce_and_mint_cookie(
        &self,
        raw_nonce: &str,
    ) -> Option<(String /* approval_id */, String /* raw_cookie */)> {
        let hash = sha256_hex(raw_nonce.trim().as_bytes());
        let now = Utc::now();
        let approval_id = {
            let mut map = self.nonces.lock().unwrap();
            map.retain(|_, v| v.expires_at > now);
            let entry = map.remove(&hash)?;
            if entry.expires_at <= now {
                return None;
            }
            entry.approval_id
        };

        let raw_cookie = generate_token("uick");
        let cookie_hash = sha256_hex(raw_cookie.as_bytes());
        let session_id = generate_id("uis");
        let exp = now + Duration::seconds(UI_SESSION_TTL_SECS);
        {
            let mut smap = self.sessions.lock().unwrap();
            smap.retain(|_, v| v.expires_at > now);
            smap.insert(
                cookie_hash,
                UiSession {
                    session_id,
                    approval_id: approval_id.clone(),
                    expires_at: exp,
                },
            );
        }
        Some((approval_id, raw_cookie))
    }

    pub fn verify_cookie_for_approval(
        &self,
        headers: &HeaderMap,
        approval_id: &str,
    ) -> Option<UiSession> {
        let cookie_header = headers.get(COOKIE)?.to_str().ok()?;
        let raw_val = cookie_header.split(';').find_map(|pair| {
            let (k, v) = pair.trim().split_once('=')?;
            if k.trim() == UI_COOKIE_NAME {
                Some(v.trim())
            } else {
                None
            }
        })?;
        if raw_val.is_empty() {
            return None;
        }
        let hash = sha256_hex(raw_val.as_bytes());
        let now = Utc::now();
        let smap = self.sessions.lock().unwrap();
        let sess = smap.get(&hash)?;
        if sess.expires_at <= now || !constant_time_eq(&sess.approval_id, approval_id) {
            return None;
        }
        Some(sess.clone())
    }
}

#[derive(Clone)]
pub struct UiState {
    pub app: Arc<AppState>,
    pub addr: SocketAddr,
}

/// Build the dedicated loopback Approval UI router with strict `Host` validation
/// (blocking DNS rebinding) — NEVER exposed on the main Tailnet/federation listener.
pub fn build_ui_router(app: Arc<AppState>, addr: SocketAddr) -> Router {
    let state = UiState { app, addr };
    Router::new()
        .route("/ui/auth", get(get_ui_auth).post(post_ui_auth))
        .route("/ui/approvals/{id}", get(get_ui_approval))
        .route("/ui/approvals/{id}/approve", post(post_ui_approve))
        .route("/ui/approvals/{id}/reject", post(post_ui_reject))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            enforce_loopback_host_header,
        ))
        .with_state(state)
}

/// Strict `Host` header validation (`<bound-loopback-ip>:<port>` or `localhost:<port>`) blocking DNS rebinding.
async fn enforce_loopback_host_header(
    State(ui): State<UiState>,
    req: Request,
    next: Next,
) -> Response {
    let allowed_ip = format!("{}:{}", ui.addr.ip(), ui.addr.port());
    let allowed_localhost = format!("localhost:{}", ui.addr.port());
    let host_ok = req
        .headers()
        .get(HOST)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_ascii_lowercase())
        .is_some_and(|h| h == allowed_ip || h == allowed_localhost);

    if !host_ok {
        tracing::warn!("UI request rejected: invalid Host header");
        return html_security_response(
            StatusCode::FORBIDDEN,
            "<!DOCTYPE html><html><body><h1>Forbidden</h1><p>Invalid Host header (DNS rebinding protection).</p></body></html>"
                .to_string(),
        );
    }
    next.run(req).await
}

#[derive(Debug, Deserialize)]
struct AuthQuery {
    #[serde(default)]
    nonce: String,
}

/// Strictly read-only `GET /ui/auth?nonce=<nonce>`: renders a zero-JS POST form to exchange the nonce.
async fn get_ui_auth(State(ui): State<UiState>, Query(q): Query<AuthQuery>) -> Response {
    if q.nonce.trim().is_empty() || ui.app.ui_auth.peek_bootstrap_nonce(&q.nonce).is_none() {
        return html_security_response(
            StatusCode::UNAUTHORIZED,
            "<!DOCTYPE html><html><body><h1>Invalid or Expired Link</h1><p>Request a fresh approval link.</p></body></html>"
                .to_string(),
        );
    }

    let escaped_nonce = html_escape(q.nonce.trim());
    let html = format!(
        "<!DOCTYPE html>\
<html lang=\"en\"><head><meta charset=\"utf-8\"><title>APO Approval Auth</title></head>\
<body>\
<h1>Open APO Approval</h1>\
<p>Click below to open this approval in an isolated session.</p>\
<form method=\"POST\" action=\"/ui/auth\">\
<input type=\"hidden\" name=\"nonce\" value=\"{nonce}\">\
<button type=\"submit\">Continue to Approval</button>\
</form>\
</body></html>",
        nonce = escaped_nonce
    );
    html_security_response(StatusCode::OK, html)
}

#[derive(Debug, Deserialize)]
struct AuthForm {
    nonce: String,
}

/// Atomically consumes the single-use 2-minute bootstrap nonce and sets a short-lived
/// `HttpOnly; SameSite=Strict; Path=/ui/approvals/<id>` cookie scoped strictly to that approval.
async fn post_ui_auth(State(ui): State<UiState>, Form(form): Form<AuthForm>) -> Response {
    let Some((approval_id, raw_cookie)) = ui
        .app
        .ui_auth
        .consume_bootstrap_nonce_and_mint_cookie(&form.nonce)
    else {
        tracing::warn!("UI auth rejected: invalid or consumed bootstrap nonce");
        return html_security_response(
            StatusCode::UNAUTHORIZED,
            "<!DOCTYPE html><html><body><h1>Invalid or Used Nonce</h1><p>This bootstrap link has already been used or expired.</p></body></html>"
                .to_string(),
        );
    };

    let target_path = format!("/ui/approvals/{}", approval_id);
    let cookie_val = format!(
        "{}={}; HttpOnly; SameSite=Strict; Path={}; Max-Age={}",
        UI_COOKIE_NAME, raw_cookie, target_path, UI_SESSION_TTL_SECS
    );

    let mut resp = (StatusCode::SEE_OTHER, "").into_response();
    let headers = resp.headers_mut();
    if let Ok(hv) = HeaderValue::from_str(&cookie_val) {
        headers.insert(SET_COOKIE, hv);
    }
    if let Ok(loc) = HeaderValue::from_str(&target_path) {
        headers.insert(LOCATION, loc);
    }
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    headers.insert(
        CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(ZERO_JS_CSP),
    );
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

fn ui_csrf_binding(session: &UiSession, approval_id: &str) -> String {
    format!("{}:{}", session.session_id, approval_id)
}

async fn get_ui_approval(
    State(ui): State<UiState>,
    Path(approval_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let Some(session) = ui
        .app
        .ui_auth
        .verify_cookie_for_approval(&headers, &approval_id)
    else {
        tracing::warn!(approval_id = %approval_id, "UI approval page rejected: invalid session cookie");
        return html_security_response(
            StatusCode::UNAUTHORIZED,
            "<!DOCTYPE html><html><body><h1>Unauthorized</h1><p>Missing or invalid approval session cookie.</p></body></html>"
                .to_string(),
        );
    };

    let item = match ui.app.db.get_approval(approval_id.clone()).await {
        Ok(Some(it)) => it,
        Ok(None) => {
            return html_security_response(
                StatusCode::NOT_FOUND,
                "<!DOCTYPE html><html><body><h1>Not Found</h1><p>Approval not found.</p></body></html>"
                    .to_string(),
            );
        }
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

    let apr = &item.approval;
    let msg = &item.message;
    let csrf = derive_csrf_token(
        &ui.app.keypair,
        "ui_approval",
        &ui_csrf_binding(&session, &approval_id),
        UI_SESSION_TTL_SECS,
    );

    let esc_id = html_escape(&apr.approval_id);
    let esc_mode = html_escape(&apr.mode);
    let esc_decision = html_escape(&apr.decision);
    let esc_from = html_escape(&msg.from_addr);
    let esc_to = html_escape(&msg.to_addr);
    let esc_subject = html_escape(msg.subject.as_deref().unwrap_or("(none)"));
    let esc_body = html_escape(msg.body.as_deref().unwrap_or(""));
    let esc_csrf = html_escape(&csrf);
    let esc_expires = html_escape(&apr.expires_at);

    let mode_details = match apr.mode.as_str() {
        "proposal_exec" => {
            let pretty_prop = apr
                .proposal_json
                .as_deref()
                .and_then(|s| serde_json::from_str::<Value>(s).ok())
                .and_then(|v| serde_json::to_string_pretty(&v).ok())
                .unwrap_or_else(|| apr.proposal_json.clone().unwrap_or_default());
            let esc_prop = html_escape(&pretty_prop);
            let esc_hash = html_escape(apr.proposal_hash.as_deref().unwrap_or(""));
            format!(
                "<h2>Action Proposal</h2>\
<p><strong>Proposal Hash:</strong> <code>{hash}</code></p>\
<pre>{prop}</pre>",
                hash = esc_hash,
                prop = esc_prop
            )
        }
        "human_qa" => format!(
            "<h2>Question (Ad-Hoc Human Q&amp;A)</h2><pre>{}</pre>",
            esc_body
        ),
        "tier0_mint" => format!(
            "<h2>Tier 0 Zero-Install Link Mint Request</h2><pre>{}</pre>",
            esc_body
        ),
        "reply_release" => format!(
            "<h2>Outbound Tainted Thread Reply Release</h2><pre>{}</pre>",
            esc_body
        ),
        _ => format!("<pre>{}</pre>", esc_body),
    };

    let action_forms = if apr.decision == "pending" {
        let reply_input = if apr.mode == "human_qa" {
            "<p><label>Your Answer (sent directly without LLM):<br><textarea name=\"reply\" rows=\"6\" cols=\"60\" required></textarea></label></p>"
        } else {
            ""
        };
        format!(
            "<form method=\"POST\" action=\"/ui/approvals/{id}/approve\">\
<input type=\"hidden\" name=\"csrf_token\" value=\"{csrf}\">\
{reply_input}\
<p><label>Note (optional): <input type=\"text\" name=\"note\"></label></p>\
<p><button type=\"submit\">Approve</button></p>\
</form>\
<form method=\"POST\" action=\"/ui/approvals/{id}/reject\">\
<input type=\"hidden\" name=\"csrf_token\" value=\"{csrf}\">\
<p><label>Rejection reason (optional): <input type=\"text\" name=\"note\"></label></p>\
<p><button type=\"submit\">Reject</button></p>\
</form>",
            id = esc_id,
            csrf = esc_csrf,
            reply_input = reply_input
        )
    } else {
        format!(
            "<p><strong>Already decided:</strong> {} (exec_state={})</p>",
            esc_decision,
            html_escape(&apr.exec_state)
        )
    };

    let html = format!(
        "<!DOCTYPE html>\
<html lang=\"en\"><head><meta charset=\"utf-8\"><title>APO Approval {id}</title></head>\
<body>\
<h1>APO Approval: {id}</h1>\
<p><strong>Mode:</strong> {mode} | <strong>Status:</strong> {decision} | <strong>Expires:</strong> {expires}</p>\
<p><strong>From:</strong> {from} &rarr; <strong>To:</strong> {to}</p>\
<p><strong>Subject:</strong> {subject}</p>\
{details}\
{forms}\
</body></html>",
        id = esc_id,
        mode = esc_mode,
        decision = esc_decision,
        expires = esc_expires,
        from = esc_from,
        to = esc_to,
        subject = esc_subject,
        details = mode_details,
        forms = action_forms,
    );
    html_security_response(StatusCode::OK, html)
}

#[derive(Debug, Deserialize)]
struct UiDecisionForm {
    csrf_token: String,
    #[serde(default)]
    reply: Option<String>,
    #[serde(default)]
    note: Option<String>,
}

async fn post_ui_approve(
    State(ui): State<UiState>,
    Path(approval_id): Path<String>,
    headers: HeaderMap,
    Form(form): Form<UiDecisionForm>,
) -> Response {
    let Some(session) = ui
        .app
        .ui_auth
        .verify_cookie_for_approval(&headers, &approval_id)
    else {
        return html_security_response(
            StatusCode::UNAUTHORIZED,
            "<!DOCTYPE html><html><body><h1>Unauthorized</h1><p>Invalid approval session cookie.</p></body></html>"
                .to_string(),
        );
    };

    if !verify_csrf_token(
        &ui.app.keypair,
        "ui_approval",
        &ui_csrf_binding(&session, &approval_id),
        &form.csrf_token,
    ) {
        return html_security_response(
            StatusCode::FORBIDDEN,
            "<!DOCTYPE html><html><body><h1>Forbidden</h1><p>Invalid or expired CSRF token.</p></body></html>"
                .to_string(),
        );
    }

    match execute_approval_approve(
        &ui.app,
        approval_id,
        "human_ui".to_string(),
        form.reply,
        form.note,
    )
    .await
    {
        Ok(res) => {
            let mut extra = String::new();
            if let Some(ref url) = res.reply_url {
                extra.push_str(&format!(
                    "<p><strong>Tier 0 Reply Link:</strong> <code>{}</code></p>",
                    html_escape(url)
                ));
            }
            if let Some(ref pres) = res.proposal_result {
                let pretty = serde_json::to_string_pretty(pres).unwrap_or_default();
                extra.push_str(&format!(
                    "<h2>Proposal Execution Result</h2><pre>{}</pre>",
                    html_escape(&pretty)
                ));
            }
            html_security_response(
                StatusCode::OK,
                format!(
                    "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Approved</title></head>\
<body><h1>Approved</h1><p>Approval {} completed (mode={}).</p>{}</body></html>",
                    html_escape(&res.approval.approval_id),
                    html_escape(&res.approval.mode),
                    extra
                ),
            )
        }
        Err(e) => {
            let status = match &e {
                ApoError::BadRequest(_) => StatusCode::BAD_REQUEST,
                ApoError::NotFound(_) => StatusCode::NOT_FOUND,
                ApoError::Conflict(_) => StatusCode::CONFLICT,
                ApoError::Forbidden(_) => StatusCode::FORBIDDEN,
                _ => StatusCode::INTERNAL_SERVER_ERROR,
            };
            html_security_response(
                status,
                format!(
                    "<!DOCTYPE html><html><body><h1>Approval Failed</h1><p>{}</p></body></html>",
                    html_escape(&e.to_string())
                ),
            )
        }
    }
}

async fn post_ui_reject(
    State(ui): State<UiState>,
    Path(approval_id): Path<String>,
    headers: HeaderMap,
    Form(form): Form<UiDecisionForm>,
) -> Response {
    let Some(session) = ui
        .app
        .ui_auth
        .verify_cookie_for_approval(&headers, &approval_id)
    else {
        return html_security_response(
            StatusCode::UNAUTHORIZED,
            "<!DOCTYPE html><html><body><h1>Unauthorized</h1><p>Invalid approval session cookie.</p></body></html>"
                .to_string(),
        );
    };

    if !verify_csrf_token(
        &ui.app.keypair,
        "ui_approval",
        &ui_csrf_binding(&session, &approval_id),
        &form.csrf_token,
    ) {
        return html_security_response(
            StatusCode::FORBIDDEN,
            "<!DOCTYPE html><html><body><h1>Forbidden</h1><p>Invalid or expired CSRF token.</p></body></html>"
                .to_string(),
        );
    }

    match ui
        .app
        .db
        .reject_pending_approval(approval_id, "human_ui".to_string(), form.note)
        .await
    {
        Ok(apr) => html_security_response(
            StatusCode::OK,
            format!(
                "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Rejected</title></head>\
<body><h1>Rejected</h1><p>Approval {} has been rejected.</p></body></html>",
                html_escape(&apr.approval_id)
            ),
        ),
        Err(e) => {
            let status = match &e {
                ApoError::NotFound(_) => StatusCode::NOT_FOUND,
                ApoError::Conflict(_) => StatusCode::CONFLICT,
                _ => StatusCode::INTERNAL_SERVER_ERROR,
            };
            html_security_response(
                status,
                format!(
                    "<!DOCTYPE html><html><body><h1>Reject Failed</h1><p>{}</p></body></html>",
                    html_escape(&e.to_string())
                ),
            )
        }
    }
}

// -----------------------------------------------------------------------------
// Shared Approval Execution & Deterministic Proposal Runner (RFC §7.2)
// -----------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalActionResponse {
    pub approval: Approval,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reply_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reply_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outbox_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reply_message_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proposal_result: Option<Value>,
}

/// Approve a pending approval (used by both Human Control Plane REST API and `127.0.0.1` Approval UI).
/// If `mode == "proposal_exec"`, also immediately invokes the single-use deterministic proposal runner.
pub async fn execute_approval_approve(
    app: &Arc<AppState>,
    approval_id: String,
    actor: String,
    reply_text: Option<String>,
    note: Option<String>,
) -> Result<ApprovalActionResponse, ApoError> {
    let outcome = app
        .db
        .approve_pending_approval(
            app.config.owner.clone(),
            approval_id.clone(),
            actor,
            reply_text,
            note,
            app.config.default_msg_ttl_secs,
        )
        .await?;

    if outcome.outbox_id.is_some() {
        app.wake_outbox();
    }

    let reply_url = outcome.reply_token.as_ref().map(|tok| {
        format!(
            "https://{}/reply/{}",
            crate::crypto::normalize_public_authority(&app.config.public_authority),
            tok
        )
    });

    if outcome.approval.mode == "proposal_exec" {
        let (final_apr, prop_res, prop_outbox) =
            execute_approved_proposal(app, approval_id).await?;
        return Ok(ApprovalActionResponse {
            approval: final_apr,
            reply_token: None,
            reply_url: None,
            outbox_id: prop_outbox,
            reply_message_id: None,
            proposal_result: Some(prop_res),
        });
    }

    Ok(ApprovalActionResponse {
        approval: outcome.approval,
        reply_token: outcome.reply_token,
        reply_url,
        outbox_id: outcome.outbox_id,
        reply_message_id: outcome.reply_message_id,
        proposal_result: None,
    })
}

/// Deterministic Proposal Runner (RFC-0001 §7.2):
/// 1. Atomically claims `exec_state: 'none' -> 'running'` via CAS (`decision = 'approved' AND version = ? AND expires_at > ?`).
/// 2. Verifies `proposal_hash == SHA256_lp(approval_id, message_id, tool, canonical_json(args), expires_at)`.
/// 3. Runs the registered deterministic tool inside a detached task so client disconnects never
///    leave `exec_state = 'running'` stranded or leak subprocesses.
/// 4. Transitions `exec_state: 'running' -> 'done'` and enqueues signed reply in `outbox`.
pub async fn execute_approved_proposal(
    app: &Arc<AppState>,
    approval_id: String,
) -> Result<(Approval, Value, Option<String>), ApoError> {
    let claimed = app.db.claim_proposal_exec_cas(approval_id.clone()).await?;
    let Some((apr, msg)) = claimed else {
        return Err(ApoError::Conflict(format!(
            "proposal {} already executed, running, not approved, or expired",
            approval_id
        )));
    };

    let app_owned = app.clone();
    let handle = tokio::spawn(async move {
        let stored_hash = apr.proposal_hash.as_deref().unwrap_or("");
        let raw_prop_json = apr.proposal_json.as_deref().unwrap_or("");
        let parsed_prop: Result<ActionProposal, _> = serde_json::from_str(raw_prop_json);

        let exec_result: Result<Value, ApoError> = match parsed_prop {
            Err(e) => Err(ApoError::BadRequest(format!(
                "invalid stored proposal_json: {}",
                e
            ))),
            Ok(prop) => {
                let recomputed = compute_proposal_hash(
                    &apr.approval_id,
                    &apr.message_id,
                    &prop.tool,
                    &prop.args,
                    &apr.expires_at,
                );
                if !constant_time_eq(&recomputed, stored_hash) {
                    Err(ApoError::Forbidden(
                        "proposal_hash_mismatch: stored proposal tampered before execution"
                            .to_string(),
                    ))
                } else {
                    let contacts_cfg = app_owned.load_contacts().await;
                    match contacts_cfg.proposal_tools.get(&prop.tool) {
                        Some(tool_cfg) => run_proposal_tool(&prop.tool, tool_cfg, &prop.args).await,
                        None => Err(ApoError::NotFound(format!(
                            "deterministic proposal tool '{}' is not registered",
                            prop.tool
                        ))),
                    }
                }
            }
        };

        match exec_result {
            Ok(val) => {
                let (final_apr, outbox_id) = app_owned
                    .db
                    .finish_proposal_exec(
                        app_owned.config.owner.clone(),
                        apr.approval_id,
                        msg.id,
                        val.clone(),
                        true,
                        app_owned.config.default_msg_ttl_secs,
                    )
                    .await?;
                if outbox_id.is_some() {
                    app_owned.wake_outbox();
                }
                Ok((final_apr, val, outbox_id))
            }
            Err(err) => {
                let err_val = json!({ "error": err.to_string() });
                if let Err(db_err) = app_owned
                    .db
                    .finish_proposal_exec(
                        app_owned.config.owner.clone(),
                        apr.approval_id.clone(),
                        msg.id.clone(),
                        err_val,
                        false,
                        app_owned.config.default_msg_ttl_secs,
                    )
                    .await
                {
                    tracing::warn!(
                        approval_id = %apr.approval_id,
                        "finish_proposal_exec failure finalizer failed: {}",
                        db_err
                    );
                }
                Err(err)
            }
        }
    });

    handle
        .await
        .map_err(|e| ApoError::Internal(anyhow::anyhow!("proposal runner task failed: {}", e)))?
}

// -----------------------------------------------------------------------------
// SSRF-Safe Approval Webhook Notification Push
// -----------------------------------------------------------------------------

/// Validate a `[notifications].webhook_url` for SSRF safety (default: blocks private/RFC1918/ULA/CGNAT).
pub fn validate_webhook_url(raw: &str) -> Result<url::Url, String> {
    validate_webhook_url_with_opts(raw, false)
}

/// Validate a `[notifications].webhook_url` for SSRF safety:
/// - Scheme MUST be `https` or `http`.
/// - Rejects embedded URL userinfo (`username`/`password`).
/// - Rejects link-local / cloud metadata IPs (`169.254.0.0/16`, `100.100.100.200`, `0.0.0.0/8`,
///   IPv4-mapped/compatible IPv6 via `v6.to_ipv4()`, NAT64 `64:ff9b::/96`, `fe80::/10`, `fec0::/10`,
///   `fd00:ec2::254`, `::`, broadcast, multicast) and `*.internal` (with trailing dots normalized).
/// - Blocks RFC1918, ULA (`fc00::/7`), and CGNAT (`100.64.0.0/10`) unless `allow_private` is `true`.
pub fn validate_webhook_url_with_opts(raw: &str, allow_private: bool) -> Result<url::Url, String> {
    let parsed = url::Url::parse(raw.trim()).map_err(|e| format!("invalid webhook_url: {}", e))?;
    match parsed.scheme() {
        "https" | "http" => {}
        other => {
            return Err(format!("disallowed webhook scheme '{}'", other));
        }
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("disallowed userinfo in webhook_url".to_string());
    }
    let Some(host) = parsed.host() else {
        return Err("webhook_url missing host".to_string());
    };
    match host {
        url::Host::Ipv4(ip) => {
            if is_blocked_ip_with_opts(IpAddr::V4(ip), allow_private) {
                return Err(format!("disallowed webhook IPv4 address {}", ip));
            }
        }
        url::Host::Ipv6(ip) => {
            if is_blocked_ip_with_opts(IpAddr::V6(ip), allow_private) {
                return Err(format!("disallowed webhook IPv6 address {}", ip));
            }
        }
        url::Host::Domain(dom) => {
            if is_disallowed_metadata_domain(dom) {
                return Err(format!("disallowed metadata domain {}", dom));
            }
        }
    }
    Ok(parsed)
}

pub(crate) fn is_loopback_domain(dom: &str) -> bool {
    dom.trim_end_matches('.').eq_ignore_ascii_case("localhost")
}

pub(crate) fn is_disallowed_metadata_domain(dom: &str) -> bool {
    let normalized = dom.trim_end_matches('.').to_ascii_lowercase();
    normalized.is_empty()
        || normalized == "metadata.google.internal"
        || normalized.ends_with(".internal")
        || normalized == "internal"
}

pub fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4().is_some_and(|v4| v4.is_loopback())
        }
    }
}

pub fn is_blocked_ip_with_opts(ip: IpAddr, allow_private: bool) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            let always_blocked = v4.is_link_local() // 169.254.0.0/16 (AWS/GCP/Azure IMDS)
                || v4.is_unspecified()
                || oct[0] == 0 // 0.0.0.0/8
                || v4.is_broadcast()
                || v4.is_multicast()
                || oct == [100, 100, 100, 200]; // Alibaba Cloud metadata
            if always_blocked {
                return true;
            }
            if !allow_private {
                let is_cgnat = oct[0] == 100 && (oct[1] & 0xc0) == 64; // 100.64.0.0/10
                if v4.is_private() || is_cgnat {
                    return true;
                }
            }
            false
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() {
                return false;
            }
            // Catch both IPv4-mapped (::ffff:a.b.c.d) and IPv4-compatible (::a.b.c.d) IPv6 addresses.
            if let Some(embedded_v4) = v6.to_ipv4() {
                return embedded_v4.is_loopback()
                    || is_blocked_ip_with_opts(IpAddr::V4(embedded_v4), allow_private);
            }
            let segs = v6.segments();
            let is_nat64_well_known = segs[0] == 0x0064
                && segs[1] == 0xff9b
                && segs[2] == 0
                && segs[3] == 0
                && segs[4] == 0
                && segs[5] == 0; // 64:ff9b::/96
            let is_nat64_local =
                segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001; // 64:ff9b:1::/48
            let always_blocked = v6.is_unspecified()
                || v6.is_multicast()
                || (segs[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
                || (segs[0] & 0xffc0) == 0xfec0 // fec0::/10 deprecated site-local
                || (segs[0] == 0xfd00 && segs[1] == 0x0ec2) // AWS IPv6 IMDS fd00:ec2::254
                || is_nat64_well_known
                || is_nat64_local;
            if always_blocked {
                return true;
            }
            if !allow_private && (segs[0] & 0xfe00) == 0xfc00 {
                // fc00::/7 Unique Local Addresses (ULA)
                return true;
            }
            false
        }
    }
}

pub fn is_blocked_resolved_ip(
    ip: IpAddr,
    is_loopback_hostname: bool,
    allow_private: bool,
) -> bool {
    is_blocked_ip_with_opts(ip, allow_private) || (!is_loopback_hostname && is_loopback_ip(ip))
}

/// Fire an async SSRF-safe webhook POST for `approval_requested` events (static metadata only).
pub fn dispatch_approval_webhook(app: &Arc<AppState>, approval: &Approval, message: &Message) {
    let backend = app.config.notifications.backend.trim().to_ascii_lowercase();
    if backend != "webhook" && backend != "both" {
        return;
    }
    let raw_url = app.config.notifications.webhook_url.trim().to_string();
    if raw_url.is_empty() {
        return;
    }
    let allow_private = app.config.notifications.allow_private_webhook_ips;
    let parsed_url = match validate_webhook_url_with_opts(&raw_url, allow_private) {
        Ok(u) => u,
        Err(reason) => {
            tracing::warn!("skipping unsafe approval webhook URL: {}", reason);
            return;
        }
    };

    let payload = json!({
        "event": "approval_requested",
        "approval_id": approval.approval_id,
        "message_id": approval.message_id,
        "mode": approval.mode,
        "from_addr": message.from_addr,
        "expires_at": approval.expires_at,
    });

    let app_clone = app.clone();
    let approval_id = approval.approval_id.clone();
    tokio::spawn(async move {
        let Ok(_permit) = app_clone.webhook_semaphore.clone().acquire_owned().await else {
            return;
        };

        // For DNS hostnames, resolve with timeout, verify all target IPs, and pin ALL validated
        // SocketAddrs so DNS rebinding cannot redirect to loopback, private, or cloud metadata IPs.
        let domain_owned = match parsed_url.host() {
            Some(url::Host::Domain(d)) => Some(d.to_string()),
            _ => None,
        };
        let send_res = match domain_owned {
            Some(domain) => {
                let port = parsed_url.port_or_known_default().unwrap_or(443);
                let is_loopback_host = is_loopback_domain(&domain);
                let lookup_res = tokio::time::timeout(
                    StdDuration::from_secs(5),
                    tokio::net::lookup_host((domain.as_str(), port)),
                )
                .await;
                let addrs = match lookup_res {
                    Ok(Ok(iter)) => iter.collect::<Vec<_>>(),
                    Ok(Err(e)) => {
                        tracing::warn!(
                            approval_id = %approval_id,
                            "approval webhook DNS lookup failed for {}: {}",
                            domain,
                            e
                        );
                        return;
                    }
                    Err(_) => {
                        tracing::warn!(
                            approval_id = %approval_id,
                            "approval webhook DNS lookup timed out for {}",
                            domain
                        );
                        return;
                    }
                };
                if addrs.is_empty() {
                    tracing::warn!(approval_id = %approval_id, "approval webhook DNS returned no addresses");
                    return;
                }
                if let Some(bad) = addrs
                    .iter()
                    .find(|a| is_blocked_resolved_ip(a.ip(), is_loopback_host, allow_private))
                {
                    tracing::warn!(
                        approval_id = %approval_id,
                        ip = %bad.ip(),
                        "blocked approval webhook DNS resolution to disallowed IP"
                    );
                    return;
                }
                let Ok(pinned_client) = reqwest::Client::builder()
                    .timeout(StdDuration::from_secs(5))
                    .redirect(reqwest::redirect::Policy::none())
                    .no_proxy()
                    .resolve_to_addrs(&domain, &addrs)
                    .build()
                else {
                    return;
                };
                pinned_client.post(parsed_url).json(&payload).send().await
            }
            None => {
                app_clone
                    .webhook_http
                    .post(parsed_url)
                    .json(&payload)
                    .send()
                    .await
            }
        };

        match send_res {
            Ok(resp) if !resp.status().is_success() => {
                tracing::warn!(
                    approval_id = %approval_id,
                    status = %resp.status(),
                    "approval webhook returned non-2xx status"
                );
            }
            Err(e) => {
                tracing::warn!(
                    approval_id = %approval_id,
                    "approval webhook delivery failed: {}",
                    e
                );
            }
            Ok(_) => {}
        }
    });
}
