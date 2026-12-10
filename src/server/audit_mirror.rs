use crate::crypto::{normalize_public_authority, AuditCheckpoint};
use crate::server::federation::build_signed_federation_headers;
use crate::server::ui::{
    is_blocked_ip_with_opts, is_blocked_resolved_ip, is_disallowed_metadata_domain,
    is_loopback_domain,
};
use crate::server::AppState;
use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

const MIRROR_MAX_ATTEMPTS: usize = 4;
const MIRROR_BACKOFF_MS: [u64; 3] = [150, 400, 1000];
const MIRROR_DNS_TIMEOUT: Duration = Duration::from_secs(5);
const MIRROR_SHUTDOWN_FLUSH_TIMEOUT: Duration = Duration::from_secs(3);

/// Errors returned while constructing an SSRF-hardened, DNS-pinned HTTP client.
#[derive(Debug, Clone)]
pub enum SsrfClientError {
    Blocked(String),
    Dns(String),
    Build(String),
}

impl std::fmt::Display for SsrfClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SsrfClientError::Blocked(msg)
            | SsrfClientError::Dns(msg)
            | SsrfClientError::Build(msg) => write!(f, "{}", msg),
        }
    }
}

/// Build an SSRF-hardened HTTP client (`Policy::none()`, `.no_proxy()`, bounded timeout) for a URL
/// already validated by `validate_mirror_webhook_url_with_opts`.
/// For DNS hostnames, resolves with a timeout, checks every returned IP with
/// `is_blocked_resolved_ip`, and pins all validated addresses via `resolve_to_addrs`.
pub async fn build_ssrf_safe_http_client(
    parsed_url: &url::Url,
    allow_private: bool,
    timeout: Duration,
    literal_ip_client: Option<&reqwest::Client>,
) -> Result<reqwest::Client, SsrfClientError> {
    match parsed_url.host() {
        Some(url::Host::Domain(domain)) => {
            let port = parsed_url.port_or_known_default().unwrap_or(443);
            let is_loopback_host = is_loopback_domain(domain);
            let addrs: Vec<_> = tokio::time::timeout(
                MIRROR_DNS_TIMEOUT,
                tokio::net::lookup_host((domain, port)),
            )
            .await
            .map_err(|_| SsrfClientError::Dns(format!("DNS lookup timed out for {}", domain)))?
            .map_err(|e| SsrfClientError::Dns(format!("DNS lookup failed for {}: {}", domain, e)))?
            .collect();
            if addrs.is_empty() {
                return Err(SsrfClientError::Dns(format!(
                    "DNS returned no addresses for {}",
                    domain
                )));
            }
            if let Some(bad) = addrs
                .iter()
                .find(|a| is_blocked_resolved_ip(a.ip(), is_loopback_host, allow_private))
            {
                return Err(SsrfClientError::Blocked(format!(
                    "blocked DNS resolution for {} to disallowed IP {}",
                    domain,
                    bad.ip()
                )));
            }
            reqwest::Client::builder()
                .timeout(timeout)
                .redirect(reqwest::redirect::Policy::none())
                .no_proxy()
                .resolve_to_addrs(domain, &addrs)
                .build()
                .map_err(|e| SsrfClientError::Build(format!("build pinned HTTP client: {}", e)))
        }
        Some(url::Host::Ipv4(_)) | Some(url::Host::Ipv6(_)) => {
            if let Some(client) = literal_ip_client {
                Ok(client.clone())
            } else {
                reqwest::Client::builder()
                    .timeout(timeout)
                    .redirect(reqwest::redirect::Policy::none())
                    .no_proxy()
                    .build()
                    .map_err(|e| SsrfClientError::Build(format!("build HTTP client: {}", e)))
            }
        }
        None => Err(SsrfClientError::Blocked("URL missing host".to_string())),
    }
}

/// Validate `[audit].mirror_webhook_url` for SSRF safety (default: blocks RFC1918/ULA/CGNAT).
pub fn validate_mirror_webhook_url(raw: &str) -> Result<url::Url, String> {
    validate_mirror_webhook_url_with_opts(raw, false)
}

/// Validate `[audit].mirror_webhook_url` for SSRF safety:
/// - Requires `https://` for all non-loopback targets (`http://` allowed ONLY for loopback
///   `127.0.0.1`, `[::1]`, or `localhost` to support local receivers and integration tests).
/// - Rejects embedded URL userinfo (`username`/`password`).
/// - Rejects link-local / cloud metadata IPs (`169.254.0.0/16`, `100.100.100.200`, `0.0.0.0/8`,
///   IPv4-mapped/compatible IPv6 via `v6.to_ipv4()`, NAT64 `64:ff9b::/96`, `fe80::/10`, `fec0::/10`,
///   `fd00:ec2::254`, `::`, broadcast, multicast) and `*.internal` domains (trailing dots normalized).
/// - Blocks RFC1918, ULA (`fc00::/7`), and CGNAT (`100.64.0.0/10`) unless `allow_private` is `true`.
pub fn validate_mirror_webhook_url_with_opts(
    raw: &str,
    allow_private: bool,
) -> Result<url::Url, String> {
    let parsed =
        url::Url::parse(raw.trim()).map_err(|e| format!("invalid mirror_webhook_url: {}", e))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("disallowed userinfo in mirror_webhook_url".to_string());
    }
    let Some(host) = parsed.host() else {
        return Err("mirror_webhook_url missing host".to_string());
    };

    let is_loopback_host = match &host {
        url::Host::Ipv4(ip) => ip.is_loopback(),
        url::Host::Ipv6(ip) => ip.is_loopback(),
        url::Host::Domain(dom) => is_loopback_domain(dom),
    };

    match parsed.scheme() {
        "https" => {}
        "http" if is_loopback_host => {}
        "http" => {
            return Err(
                "mirror_webhook_url requires https:// for non-loopback targets".to_string(),
            );
        }
        other => {
            return Err(format!("disallowed mirror_webhook_url scheme '{}'", other));
        }
    }

    match host {
        url::Host::Ipv4(ip) => {
            if is_blocked_ip_with_opts(IpAddr::V4(ip), allow_private) {
                return Err(format!("disallowed mirror_webhook_url IPv4 address {}", ip));
            }
        }
        url::Host::Ipv6(ip) => {
            if is_blocked_ip_with_opts(IpAddr::V6(ip), allow_private) {
                return Err(format!("disallowed mirror_webhook_url IPv6 address {}", ip));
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

fn target_authority_from_url(url: &url::Url) -> String {
    let host_str = url.host_str().unwrap_or("");
    let raw = match url.port() {
        Some(port) => format!("{}:{}", host_str, port),
        None => host_str.to_string(),
    };
    normalize_public_authority(&raw)
}

/// Preserve empty queries (`Some("")`) as `"{path}?"` so the signing preimage matches the wire URI.
pub fn path_and_query_from_url(url: &url::Url) -> String {
    match url.query() {
        Some(q) => format!("{}?{}", url.path(), q),
        None => url.path().to_string(),
    }
}

/// Deliver one canonical Ed25519-signed `POST` of an `AuditCheckpoint` to an SSRF-validated
/// `mirror_webhook_url`, timing out DNS and pinning all resolved addresses to defeat DNS rebinding.
pub async fn deliver_checkpoint_webhook_once(
    app: &AppState,
    raw_url: &str,
    cp: &AuditCheckpoint,
) -> Result<(), String> {
    let allow_private = app.config.audit.allow_private_webhook_ips;
    let parsed_url = validate_mirror_webhook_url_with_opts(raw_url, allow_private)?;
    let raw_body =
        serde_json::to_vec(cp).map_err(|e| format!("serialize checkpoint JSON: {}", e))?;

    let authority = target_authority_from_url(&parsed_url);
    let path_and_query = path_and_query_from_url(&parsed_url);
    let recipient_fp = app
        .config
        .audit
        .mirror_webhook_recipient_fp
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(String::from)
        .unwrap_or_else(|| app.keypair.pubkey_fingerprint());

    let signed_headers = build_signed_federation_headers(
        &app.keypair,
        &app.config.owner,
        "POST",
        &authority,
        &path_and_query,
        &recipient_fp,
        "application/json",
        &raw_body,
        None,
        None,
    );

    let client = build_ssrf_safe_http_client(
        &parsed_url,
        allow_private,
        Duration::from_secs(5),
        Some(&app.webhook_http),
    )
    .await
    .map_err(|e| e.to_string())?;

    let mut req = client
        .post(parsed_url)
        .header("content-type", "application/json")
        .header("x-apo-event", "audit.checkpoint")
        .body(raw_body);
    for (k, v) in signed_headers {
        req = req.header(k, v);
    }

    let resp = req
        .send()
        .await
        .map_err(|e| format!("HTTP send failed: {}", e))?;
    if !resp.status().is_success() {
        return Err(format!("mirror webhook returned HTTP {}", resp.status()));
    }
    Ok(())
}

fn configured_mirror_webhook_url(app: &AppState) -> Option<String> {
    app.config
        .audit
        .mirror_webhook_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
}

/// Queue the latest `AuditCheckpoint` for delivery by the dedicated background mirror worker
/// via `tokio::sync::watch` (never spawns unbounded tasks and never contends with approval webhooks).
pub fn dispatch_checkpoint_webhook(app: &Arc<AppState>, cp: AuditCheckpoint) {
    let Some(raw_url) = configured_mirror_webhook_url(app) else {
        return;
    };

    if let Err(reason) =
        validate_mirror_webhook_url_with_opts(&raw_url, app.config.audit.allow_private_webhook_ips)
    {
        tracing::warn!(
            seq = cp.seq,
            "skipping unsafe audit mirror_webhook_url: {}",
            reason
        );
        return;
    }

    let prev = app.last_mirrored_webhook_seq.load(Ordering::Acquire);
    if cp.seq <= prev {
        return;
    }

    // Monotonically publish only strictly newer checkpoints to prevent out-of-order regressions.
    app.audit_mirror_tx.send_if_modified(|slot| {
        if slot.as_ref().is_some_and(|existing| existing.seq >= cp.seq) {
            return false;
        }
        *slot = Some(cp);
        true
    });
}

/// Dedicated background worker that delivers the latest `AuditCheckpoint` from `app.audit_mirror_tx`
/// in strictly monotonic order, stops cleanly on `shutdown_rx`, and flushes the final checkpoint on shutdown.
pub fn spawn_audit_mirror_worker(
    app: Arc<AppState>,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut cp_rx = app.audit_mirror_tx.subscribe();

        'worker: loop {
            if *shutdown_rx.borrow() {
                break;
            }

            let maybe_cp = cp_rx.borrow_and_update().clone();
            let Some(cp) = maybe_cp else {
                tokio::select! {
                    _ = shutdown_rx.changed() => break 'worker,
                    res = cp_rx.changed() => {
                        if res.is_err() {
                            break 'worker;
                        }
                        continue 'worker;
                    }
                }
            };

            if cp.seq <= app.last_mirrored_webhook_seq.load(Ordering::Acquire) {
                tokio::select! {
                    _ = shutdown_rx.changed() => break 'worker,
                    res = cp_rx.changed() => {
                        if res.is_err() {
                            break 'worker;
                        }
                        continue 'worker;
                    }
                }
            }

            let Some(raw_url) = configured_mirror_webhook_url(&app) else {
                tokio::select! {
                    _ = shutdown_rx.changed() => break 'worker,
                    res = cp_rx.changed() => {
                        if res.is_err() {
                            break 'worker;
                        }
                        continue 'worker;
                    }
                }
            };

            for attempt in 0..MIRROR_MAX_ATTEMPTS {
                if *shutdown_rx.borrow() {
                    break 'worker;
                }
                match deliver_checkpoint_webhook_once(&app, &raw_url, &cp).await {
                    Ok(()) => {
                        app.last_mirrored_webhook_seq
                            .fetch_max(cp.seq, Ordering::AcqRel);
                        break;
                    }
                    Err(err) => {
                        tracing::warn!(
                            seq = cp.seq,
                            attempt = attempt + 1,
                            "audit checkpoint mirror webhook delivery failed: {}",
                            err
                        );
                        if let Some(&delay_ms) = MIRROR_BACKOFF_MS.get(attempt) {
                            tokio::select! {
                                _ = shutdown_rx.changed() => break 'worker,
                                res = cp_rx.changed() => {
                                    if res.is_err() {
                                        break 'worker;
                                    }
                                    // A newer checkpoint arrived during backoff; supersede immediately.
                                    continue 'worker;
                                }
                                _ = tokio::time::sleep(Duration::from_millis(delay_ms)) => {}
                            }
                        }
                    }
                }
            }

            // Wait for a newer checkpoint (or shutdown) before looping again if all retries failed
            // on the same seq so we don't spin tightly.
            if cp.seq > app.last_mirrored_webhook_seq.load(Ordering::Acquire) {
                tokio::select! {
                    _ = shutdown_rx.changed() => break 'worker,
                    res = cp_rx.changed() => {
                        if res.is_err() {
                            break 'worker;
                        }
                    }
                }
            }
        }

        // Flush final checkpoint (local sink + mirror_file + bounded webhook delivery) on shutdown.
        let final_cp = match app.sync_audit_checkpoint_files_only().await {
            Ok(cp_opt) => cp_opt,
            Err(err) => {
                tracing::warn!("final audit checkpoint flush on shutdown failed: {}", err);
                cp_rx.borrow().clone()
            }
        };

        if let (Some(cp), Some(raw_url)) = (final_cp, configured_mirror_webhook_url(&app)) {
            if cp.seq > app.last_mirrored_webhook_seq.load(Ordering::Acquire) {
                if let Err(reason) = validate_mirror_webhook_url_with_opts(
                    &raw_url,
                    app.config.audit.allow_private_webhook_ips,
                ) {
                    tracing::warn!(
                        seq = cp.seq,
                        "skipping final shutdown mirror webhook flush: {}",
                        reason
                    );
                } else {
                    match tokio::time::timeout(
                        MIRROR_SHUTDOWN_FLUSH_TIMEOUT,
                        deliver_checkpoint_webhook_once(&app, &raw_url, &cp),
                    )
                    .await
                    {
                        Ok(Ok(())) => {
                            app.last_mirrored_webhook_seq
                                .fetch_max(cp.seq, Ordering::AcqRel);
                        }
                        Ok(Err(err)) => {
                            tracing::warn!(
                                seq = cp.seq,
                                "final shutdown mirror webhook flush failed: {}",
                                err
                            );
                        }
                        Err(_) => {
                            tracing::warn!(
                                seq = cp.seq,
                                "final shutdown mirror webhook flush timed out"
                            );
                        }
                    }
                }
            }
        }
    })
}
