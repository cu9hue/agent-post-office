use crate::crypto::{normalize_public_authority, AuditCheckpoint};
use crate::server::federation::build_signed_federation_headers;
use crate::server::ui::is_blocked_ip;
use crate::server::AppState;
use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

const MIRROR_MAX_ATTEMPTS: usize = 4;
const MIRROR_BACKOFF_MS: [u64; 3] = [150, 400, 1000];

/// Validate `[audit].mirror_webhook_url` for SSRF safety:
/// - Requires `https://` for all non-loopback targets (`http://` allowed ONLY for loopback
///   `127.0.0.1`, `[::1]`, or `localhost` to support local receivers and integration tests).
/// - Rejects link-local / cloud metadata IPs (`169.254.0.0/16`, `::ffff:169.254.0.0/112`,
///   `fe80::/10`, `fd00:ec2::254`, `0.0.0.0`, `::`, broadcast, multicast) and `*.internal` /
///   `metadata.google.internal` domains.
pub fn validate_mirror_webhook_url(raw: &str) -> Result<url::Url, String> {
    let parsed =
        url::Url::parse(raw.trim()).map_err(|e| format!("invalid mirror_webhook_url: {}", e))?;
    let Some(host) = parsed.host() else {
        return Err("mirror_webhook_url missing host".to_string());
    };

    let is_loopback_host = match &host {
        url::Host::Ipv4(ip) => ip.is_loopback(),
        url::Host::Ipv6(ip) => ip.is_loopback(),
        url::Host::Domain(dom) => dom.eq_ignore_ascii_case("localhost"),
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
            if is_blocked_ip(IpAddr::V4(ip)) {
                return Err(format!("disallowed mirror_webhook_url IPv4 address {}", ip));
            }
        }
        url::Host::Ipv6(ip) => {
            if is_blocked_ip(IpAddr::V6(ip)) {
                return Err(format!("disallowed mirror_webhook_url IPv6 address {}", ip));
            }
        }
        url::Host::Domain(dom) => {
            let lower = dom.to_ascii_lowercase();
            if lower == "metadata.google.internal" || lower.ends_with(".internal") {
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

fn path_and_query_from_url(url: &url::Url) -> String {
    match url.query() {
        Some(q) if !q.is_empty() => format!("{}?{}", url.path(), q),
        _ => url.path().to_string(),
    }
}

/// Deliver one canonical Ed25519-signed `POST` of an `AuditCheckpoint` to an SSRF-validated
/// `mirror_webhook_url`, pinning resolved DNS addresses to defeat DNS rebinding.
pub async fn deliver_checkpoint_webhook_once(
    app: &AppState,
    raw_url: &str,
    cp: &AuditCheckpoint,
) -> Result<(), String> {
    let parsed_url = validate_mirror_webhook_url(raw_url)?;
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

    let client = match parsed_url.host() {
        Some(url::Host::Domain(domain)) => {
            let port = parsed_url.port_or_known_default().unwrap_or(443);
            let addrs: Vec<_> = tokio::net::lookup_host((domain, port))
                .await
                .map_err(|e| format!("DNS lookup failed for {}: {}", domain, e))?
                .collect();
            if addrs.is_empty() {
                return Err(format!("DNS returned no addresses for {}", domain));
            }
            if let Some(bad) = addrs.iter().find(|a| is_blocked_ip(a.ip())) {
                return Err(format!(
                    "blocked mirror_webhook_url DNS resolution to disallowed IP {}",
                    bad.ip()
                ));
            }
            let pinned = addrs[0];
            reqwest::Client::builder()
                .timeout(Duration::from_secs(5))
                .redirect(reqwest::redirect::Policy::none())
                .resolve(domain, pinned)
                .build()
                .map_err(|e| format!("build pinned HTTP client: {}", e))?
        }
        _ => app.webhook_http.clone(),
    };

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

/// Spawn a non-blocking, retry-with-backoff signed POST delivery of `cp` to `[audit].mirror_webhook_url`.
/// Outages or SSRF rejections never stall `apo serve`.
pub fn dispatch_checkpoint_webhook(app: &Arc<AppState>, cp: AuditCheckpoint) {
    let Some(raw_url) = app
        .config
        .audit
        .mirror_webhook_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
    else {
        return;
    };

    // Fast-fail SSRF check before spawning retries.
    if let Err(reason) = validate_mirror_webhook_url(&raw_url) {
        tracing::warn!(seq = cp.seq, "skipping unsafe audit mirror_webhook_url: {}", reason);
        return;
    }

    // Deduplicate: skip if we already delivered or queued this exact seq or higher.
    let prev = app.last_mirrored_webhook_seq.load(Ordering::Acquire);
    if cp.seq <= prev {
        return;
    }

    let app_clone = app.clone();
    tokio::spawn(async move {
        let Ok(_permit) = app_clone.webhook_semaphore.clone().acquire_owned().await else {
            return;
        };

        for attempt in 0..MIRROR_MAX_ATTEMPTS {
            match deliver_checkpoint_webhook_once(&app_clone, &raw_url, &cp).await {
                Ok(()) => {
                    app_clone
                        .last_mirrored_webhook_seq
                        .fetch_max(cp.seq, Ordering::AcqRel);
                    return;
                }
                Err(err) => {
                    tracing::warn!(
                        seq = cp.seq,
                        attempt = attempt + 1,
                        "audit checkpoint mirror webhook delivery failed: {}",
                        err
                    );
                    if let Some(&delay_ms) = MIRROR_BACKOFF_MS.get(attempt) {
                        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    }
                }
            }
        }
    });
}
