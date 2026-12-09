use crate::config::{HostConfig, HubEndpointConfig, NotificationsConfig};
use crate::crypto::{set_dir_mode_0700, set_file_mode_0600};
use anyhow::{Context, Result};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone)]
pub struct InstallOptions {
    pub hub_url: String,
    pub public_authority: String,
    pub token: String,
    pub apo_home: PathBuf,
    pub user_home: PathBuf,
    pub apo_bin: String,
    pub skip_service: bool,
    pub skip_hooks: bool,
    pub skip_notifier: bool,
}

#[derive(Debug, Clone)]
pub struct InstallSummary {
    pub config_path: PathBuf,
    pub token_path: PathBuf,
    pub service_path: Option<PathBuf>,
    pub claude_settings_path: Option<PathBuf>,
    pub agy_hooks_path: Option<PathBuf>,
    pub agy_mcp_path: Option<PathBuf>,
    pub notifier_app_path: Option<PathBuf>,
}

pub fn run_install(opts: &InstallOptions) -> Result<InstallSummary> {
    std::fs::create_dir_all(&opts.apo_home)?;
    set_dir_mode_0700(&opts.apo_home)?;

    let token_path = opts.apo_home.join("host.token");
    std::fs::write(&token_path, format!("{}\n", opts.token.trim()))?;
    set_file_mode_0600(&token_path)?;

    let watch_sock = opts.apo_home.join("watch.sock");
    let state_db = opts.apo_home.join("watch-state.db");
    let config_path = opts.apo_home.join("config.toml");

    let cfg = HostConfig {
        hub: HubEndpointConfig {
            url: opts.hub_url.trim_end_matches('/').to_string(),
            public_authority: opts.public_authority.clone(),
            host_token_file: token_path.to_string_lossy().to_string(),
            watch_socket: watch_sock.to_string_lossy().to_string(),
            state_db: state_db.to_string_lossy().to_string(),
        },
        notifications: NotificationsConfig::default(),
        headless_workers: Vec::new(),
    };
    cfg.save(&config_path)?;

    let service_path = if opts.skip_service {
        None
    } else {
        Some(write_watch_service(&opts.user_home, &opts.apo_bin, &config_path)?)
    };

    let (claude_settings_path, agy_hooks_path, agy_mcp_path) = if opts.skip_hooks {
        (None, None, None)
    } else {
        let claude = configure_claude_code(&opts.user_home, &opts.apo_bin, &config_path)?;
        let (agy_h, agy_m) = configure_antigravity(&opts.user_home, &opts.apo_bin, &config_path)?;
        (Some(claude), Some(agy_h), Some(agy_m))
    };

    let notifier_app_path = if opts.skip_notifier || !cfg!(target_os = "macos") {
        None
    } else {
        Some(create_macos_notifier_app(&opts.user_home)?)
    };

    Ok(InstallSummary {
        config_path,
        token_path,
        service_path,
        claude_settings_path,
        agy_hooks_path,
        agy_mcp_path,
        notifier_app_path,
    })
}

/// Generate launchd plist (macOS) or systemd user unit (Linux) for `apo watch`.
pub fn write_watch_service(
    user_home: &Path,
    apo_bin: &str,
    config_path: &Path,
) -> Result<PathBuf> {
    if cfg!(target_os = "macos") {
        let dir = user_home.join("Library/LaunchAgents");
        std::fs::create_dir_all(&dir)?;
        let plist_path = dir.join("dev.apo.watch.plist");
        let log_dir = user_home.join("Library/Logs/apo");
        std::fs::create_dir_all(&log_dir)?;
        let plist = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>dev.apo.watch</string>
    <key>ProgramArguments</key>
    <array>
        <string>{apo_bin}</string>
        <string>watch</string>
        <string>--config</string>
        <string>{cfg}</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>{stdout}</string>
    <key>StandardErrorPath</key>
    <string>{stderr}</string>
</dict>
</plist>
"#,
            apo_bin = xml_escape(apo_bin),
            cfg = xml_escape(&config_path.to_string_lossy()),
            stdout = xml_escape(&log_dir.join("watch.out.log").to_string_lossy()),
            stderr = xml_escape(&log_dir.join("watch.err.log").to_string_lossy()),
        );
        std::fs::write(&plist_path, plist)?;
        Ok(plist_path)
    } else {
        let dir = user_home.join(".config/systemd/user");
        std::fs::create_dir_all(&dir)?;
        let unit_path = dir.join("apo-watch.service");
        let unit = format!(
            r#"[Unit]
Description=Agent Post Office (apo watch)
After=network-online.target

[Service]
ExecStart={apo_bin} watch --config {cfg}
Restart=always
RestartSec=2

[Install]
WantedBy=default.target
"#,
            apo_bin = apo_bin,
            cfg = config_path.display(),
        );
        std::fs::write(&unit_path, unit)?;
        Ok(unit_path)
    }
}

/// Wire `apo mcp` and `SessionStart`/`PreToolUse`/`Stop` hooks into `~/.claude/settings.json`.
pub fn configure_claude_code(
    user_home: &Path,
    apo_bin: &str,
    config_path: &Path,
) -> Result<PathBuf> {
    let settings_path = user_home.join(".claude/settings.json");
    if let Some(parent) = settings_path.parent() {
        std::fs::create_dir_all(parent)?;
    }

    let mut root = read_json_object_or_empty(&settings_path)?;

    // Register MCP server
    let mcp_servers = ensure_object_field(&mut root, "mcpServers");
    mcp_servers.insert(
        "apo".to_string(),
        json!({
            "command": apo_bin,
            "args": ["mcp", "--config", config_path.to_string_lossy()],
        }),
    );

    // Register SessionStart, PreToolUse, Stop hooks without duplicating on re-run
    let hooks = ensure_object_field(&mut root, "hooks");
    for event in ["SessionStart", "PreToolUse", "Stop"] {
        let cmd = format!("{} hook claude {}", apo_bin, event);
        let entry = json!({
            "matcher": "",
            "hooks": [{ "type": "command", "command": cmd }]
        });
        let arr = hooks
            .entry(event.to_string())
            .or_insert_with(|| Value::Array(Vec::new()));
        if let Some(list) = arr.as_array_mut() {
            let already = list.iter().any(|item| {
                item.to_string().contains("hook claude")
                    && item.to_string().contains(event)
            });
            if !already {
                list.push(entry);
            }
        }
    }

    std::fs::write(&settings_path, serde_json::to_string_pretty(&root)?)?;
    Ok(settings_path)
}

/// Wire `apo mcp` and `SessionStart`/`PreToolUse`/`Stop` hooks (skipping `PreInvocation`)
/// into `~/.gemini/config/hooks.json` and `~/.gemini/config/mcp_config.json`.
pub fn configure_antigravity(
    user_home: &Path,
    apo_bin: &str,
    config_path: &Path,
) -> Result<(PathBuf, PathBuf)> {
    let config_dir = user_home.join(".gemini/config");
    std::fs::create_dir_all(&config_dir)?;

    // 1. hooks.json
    let hooks_path = config_dir.join("hooks.json");
    let mut hooks_root = read_json_object_or_empty(&hooks_path)?;
    for event in ["SessionStart", "PreToolUse", "Stop"] {
        let cmd = format!("{} hook antigravity {}", apo_bin, event);
        let entry = json!({
            "command": cmd,
            "timeoutMs": 500
        });
        let arr = hooks_root
            .entry(event.to_string())
            .or_insert_with(|| Value::Array(Vec::new()));
        if let Some(list) = arr.as_array_mut() {
            let already = list.iter().any(|item| {
                item.to_string().contains("hook antigravity")
                    && item.to_string().contains(event)
            });
            if !already {
                list.push(entry);
            }
        }
    }
    std::fs::write(&hooks_path, serde_json::to_string_pretty(&hooks_root)?)?;

    // 2. mcp_config.json
    let mcp_path = config_dir.join("mcp_config.json");
    let mut mcp_root = read_json_object_or_empty(&mcp_path)?;
    let servers = ensure_object_field(&mut mcp_root, "mcpServers");
    servers.insert(
        "apo".to_string(),
        json!({
            "command": apo_bin,
            "args": ["mcp", "--config", config_path.to_string_lossy()],
        }),
    );
    std::fs::write(&mcp_path, serde_json::to_string_pretty(&mcp_root)?)?;

    Ok((hooks_path, mcp_path))
}

/// Build and ad-hoc sign (`codesign -s -`) `~/Library/Application Support/apo/APO Notifier.app`
/// with `LSUIElement = true` and argv-safe notification delivery.
pub fn create_macos_notifier_app(user_home: &Path) -> Result<PathBuf> {
    let app_dir = user_home.join("Library/Application Support/apo/APO Notifier.app");
    let macos_dir = app_dir.join("Contents/MacOS");
    std::fs::create_dir_all(&macos_dir)?;

    let plist_path = app_dir.join("Contents/Info.plist");
    let info_plist = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleIdentifier</key>
    <string>dev.apo.notifier</string>
    <key>CFBundleName</key>
    <string>APO Notifier</string>
    <key>CFBundleExecutable</key>
    <string>apo-notifier</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleVersion</key>
    <string>1.0</string>
    <key>LSUIElement</key>
    <true/>
</dict>
</plist>
"#;
    std::fs::write(&plist_path, info_plist)?;

    let exe_path = macos_dir.join("apo-notifier");
    let script = r#"#!/bin/sh
TITLE="APO"
MSG=""
while [ $# -gt 0 ]; do
    case "$1" in
        --title) TITLE="$2"; shift 2 ;;
        --message) MSG="$2"; shift 2 ;;
        --url) shift 2 ;;
        *) shift ;;
    esac
done
exec /usr/bin/osascript -e 'on run argv
display notification (item 2 of argv) with title (item 1 of argv)
end run' -- "$TITLE" "$MSG"
"#;
    std::fs::write(&exe_path, script)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(&exe_path)?.permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&exe_path, perms)?;
    }

    if cfg!(target_os = "macos") {
        let status = Command::new("codesign")
            .args(["-s", "-", "--force"])
            .arg(&app_dir)
            .status()
            .context("invoke codesign for APO Notifier.app")?;
        if !status.success() {
            tracing::warn!("codesign returned non-zero status: {}", status);
        }
    }

    Ok(app_dir)
}

fn read_json_object_or_empty(path: &Path) -> Result<serde_json::Map<String, Value>> {
    if !path.exists() {
        return Ok(serde_json::Map::new());
    }
    let raw = std::fs::read_to_string(path)?;
    if raw.trim().is_empty() {
        return Ok(serde_json::Map::new());
    }
    let val: Value = serde_json::from_str(&raw)
        .with_context(|| format!("parse existing JSON at {}", path.display()))?;
    Ok(val.as_object().cloned().unwrap_or_default())
}

fn ensure_object_field<'a>(
    root: &'a mut serde_json::Map<String, Value>,
    key: &str,
) -> &'a mut serde_json::Map<String, Value> {
    let entry = root
        .entry(key.to_string())
        .or_insert_with(|| Value::Object(serde_json::Map::new()));
    if !entry.is_object() {
        *entry = Value::Object(serde_json::Map::new());
    }
    entry.as_object_mut().unwrap()
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}
