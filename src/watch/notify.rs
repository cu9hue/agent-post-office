use crate::config::{expand_tilde, NotificationsConfig};
use anyhow::Result;
use serde_json::json;
use std::path::PathBuf;
use std::time::Duration;
use tokio::process::Command;

pub fn notifier_app_dir() -> PathBuf {
    expand_tilde("~/Library/Application Support/apo/APO Notifier.app")
}

pub fn notifier_app_binary() -> PathBuf {
    notifier_app_dir().join("Contents/MacOS/apo-notifier")
}

/// Guard leading `-` in `terminal-notifier` arguments so values cannot be misinterpreted as flags.
fn guard_leading_dash(s: &str) -> String {
    if s.starts_with('-') {
        format!(" {}", s)
    } else {
        s.to_string()
    }
}

/// Build an argv-safe command tuple `(program, args)` for desktop notifications.
/// Strictly zero shell interpolation (`sh -c` is never used).
pub fn build_notification_argv(
    backend: &str,
    title: &str,
    message: &str,
    url: Option<&str>,
) -> Option<(String, Vec<String>)> {
    match backend {
        "none" | "webhook" => None,
        "terminal_notifier" => {
            let mut args = vec![
                "-title".to_string(),
                guard_leading_dash(title),
                "-message".to_string(),
                guard_leading_dash(message),
            ];
            // Item 16d: Strictly validate URL scheme is http:// or https:// before passing to -open.
            if let Some(u) = url.filter(|u| u.starts_with("http://") || u.starts_with("https://")) {
                args.push("-open".to_string());
                args.push(u.to_string());
            }
            Some(("terminal-notifier".to_string(), args))
        }
        "notifier_app" | "both" => {
            let bin = notifier_app_binary();
            if bin.exists() {
                let mut args = vec![
                    "--title".to_string(),
                    title.to_string(),
                    "--message".to_string(),
                    message.to_string(),
                ];
                if let Some(u) =
                    url.filter(|u| u.starts_with("http://") || u.starts_with("https://"))
                {
                    args.push("--url".to_string());
                    args.push(u.to_string());
                }
                Some((bin.to_string_lossy().to_string(), args))
            } else if cfg!(target_os = "macos") {
                Some(build_osascript_argv(title, message))
            } else {
                None
            }
        }
        "osascript" => Some(build_osascript_argv(title, message)),
        _ => None,
    }
}

/// Argv-parameterized `/usr/bin/osascript` invocation — strings passed strictly via `argv`,
/// never interpolated into AppleScript source.
pub fn build_osascript_argv(title: &str, message: &str) -> (String, Vec<String>) {
    (
        "/usr/bin/osascript".to_string(),
        vec![
            "-e".to_string(),
            "on run argv\ndisplay notification (item 2 of argv) with title (item 1 of argv)\nend run"
                .to_string(),
            "--".to_string(),
            title.to_string(),
            message.to_string(),
        ],
    )
}

/// Dispatch a static-text notification according to `[notifications]` config.
pub async fn send_notification(
    cfg: &NotificationsConfig,
    title: &str,
    message: &str,
    url: Option<&str>,
) -> Result<()> {
    let backend = cfg.backend.trim().to_ascii_lowercase();
    if backend == "none" {
        return Ok(());
    }
    if backend == "webhook" || backend == "both" {
        let raw_url = cfg.webhook_url.trim();
        if !raw_url.is_empty() {
            let parsed_url = crate::server::audit_mirror::validate_mirror_webhook_url_with_opts(
                raw_url,
                cfg.allow_private_webhook_ips,
            )
            .map_err(|reason| anyhow::anyhow!("unsafe notification webhook_url: {}", reason))?;
            let client = crate::server::audit_mirror::build_ssrf_safe_http_client(
                &parsed_url,
                cfg.allow_private_webhook_ips,
                Duration::from_secs(5),
                None,
            )
            .await
            .map_err(|err| anyhow::anyhow!("notification webhook client blocked: {}", err))?;
            let _ = client
                .post(parsed_url)
                .json(&json!({
                    "title": title,
                    "message": message,
                    "url": url,
                }))
                .send()
                .await;
        }
        if backend == "webhook" {
            return Ok(());
        }
    }

    if let Some((prog, args)) = build_notification_argv(&backend, title, message, url) {
        let mut child = Command::new(prog).args(args).kill_on_drop(true).spawn()?;
        if tokio::time::timeout(Duration::from_secs(5), child.wait())
            .await
            .is_err()
        {
            child.kill().await?;
            anyhow::bail!("desktop notification timed out");
        }
    }
    Ok(())
}
