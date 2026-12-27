use crate::config::{HostConfig, HubEndpointConfig, NotificationsConfig};
use crate::crypto::{generate_id, set_dir_mode_0700, write_secret_file_0600};
use anyhow::{anyhow, Context, Result};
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
    pub claude_mcp_path: Option<PathBuf>,
    pub agy_hooks_path: Option<PathBuf>,
    pub agy_mcp_path: Option<PathBuf>,
    pub notifier_app_path: Option<PathBuf>,
}

/// POSIX single-quote escaping (`'` -> `'\''`) for hook command strings.
pub fn shell_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn validate_no_newlines(label: &str, value: &str) -> Result<()> {
    if value.contains('\n') || value.contains('\r') {
        return Err(anyhow!("{} must not contain newline characters", label));
    }
    Ok(())
}

/// Atomically write JSON while preserving existing file mode (or defaulting to `0600` if new)
/// and calling `sync_all()` before `rename` (Item 7).
fn write_json_atomic(path: &Path, value: &Value) -> Result<()> {
    use std::io::Write;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }

    #[cfg(unix)]
    let mode: u32 = {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path)
            .map(|m| m.permissions().mode() & 0o777)
            .unwrap_or(0o600)
    };

    let tmp = path.with_extension(format!("json.tmp.{}", generate_id("cfg")));
    let body = serde_json::to_string_pretty(value)?;

    let mut opts = std::fs::OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode);
    }

    let mut file = opts
        .open(&tmp)
        .with_context(|| format!("create temp JSON file {}", tmp.display()))?;
    file.write_all(body.as_bytes())?;
    file.sync_all()?;
    drop(file);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(&tmp)?.permissions();
        perms.set_mode(mode);
        std::fs::set_permissions(&tmp, perms)?;
    }

    std::fs::rename(&tmp, path)
        .with_context(|| format!("atomically write {}", path.display()))?;
    Ok(())
}

pub fn run_install(opts: &InstallOptions) -> Result<InstallSummary> {
    validate_no_newlines("apo_bin", &opts.apo_bin)?;
    validate_no_newlines("hub_url", &opts.hub_url)?;

    std::fs::create_dir_all(&opts.apo_home)?;
    set_dir_mode_0700(&opts.apo_home)?;

    // Item 13: Create host.token atomically with 0600 before writing bytes.
    let token_path = opts.apo_home.join("host.token");
    write_secret_file_0600(&token_path, format!("{}\n", opts.token.trim()).as_bytes())?;

    let watch_sock = opts.apo_home.join("watch.sock");
    let state_db = opts.apo_home.join("watch-state.db");
    let config_path = opts.apo_home.join("config.toml");
    validate_no_newlines("config_path", &config_path.to_string_lossy())?;

    // Item 14: Load-and-patch existing config.toml so `[[headless_workers]]` & `[notifications]` are preserved!
    let cfg = if config_path.exists() {
        let mut existing = HostConfig::load(&config_path)?;
        existing.hub = HubEndpointConfig {
            url: opts.hub_url.trim_end_matches('/').to_string(),
            public_authority: opts.public_authority.clone(),
            host_token_file: token_path.to_string_lossy().to_string(),
            watch_socket: watch_sock.to_string_lossy().to_string(),
            state_db: state_db.to_string_lossy().to_string(),
        };
        existing
    } else {
        HostConfig {
            hub: HubEndpointConfig {
                url: opts.hub_url.trim_end_matches('/').to_string(),
                public_authority: opts.public_authority.clone(),
                host_token_file: token_path.to_string_lossy().to_string(),
                watch_socket: watch_sock.to_string_lossy().to_string(),
                state_db: state_db.to_string_lossy().to_string(),
            },
            notifications: NotificationsConfig::default(),
            paradev: None,
            headless_workers: Vec::new(),
        }
    };
    cfg.save(&config_path)?;

    let service_path = if opts.skip_service {
        None
    } else {
        Some(write_watch_service(&opts.user_home, &opts.apo_bin, &config_path)?)
    };

    let (claude_settings_path, claude_mcp_path, agy_hooks_path, agy_mcp_path) = if opts.skip_hooks {
        (None, None, None, None)
    } else {
        let (claude_s, claude_m) =
            configure_claude_code(&opts.user_home, &opts.apo_bin, &config_path)?;
        let (agy_h, agy_m) = configure_antigravity(&opts.user_home, &opts.apo_bin, &config_path)?;
        (Some(claude_s), Some(claude_m), Some(agy_h), Some(agy_m))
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
        claude_mcp_path,
        agy_hooks_path,
        agy_mcp_path,
        notifier_app_path,
    })
}

/// Probe a read-only host endpoint. A public health response cannot verify enrollment.
pub async fn check_host_auth(http: &reqwest::Client, cfg: &HostConfig) -> Result<()> {
    let token = cfg.read_host_token()?;
    anyhow::ensure!(!token.is_empty(), "empty host token");
    let url = format!(
        "{}/v1/host/inbox/summary",
        cfg.hub.url.trim_end_matches('/')
    );
    let response = http.get(url).bearer_auth(token).send().await?;
    anyhow::ensure!(
        response.status().is_success(),
        "inbox summary returned {}",
        response.status()
    );
    response
        .json::<super::InboxSummaryResponse>()
        .await
        .context("invalid inbox summary")?;
    Ok(())
}

/// Generate launchd plist (macOS) or systemd user unit (Linux) for `apo watch`.
pub fn write_watch_service(
    user_home: &Path,
    apo_bin: &str,
    config_path: &Path,
) -> Result<PathBuf> {
    validate_no_newlines("apo_bin", apo_bin)?;
    let cfg_str = config_path.to_string_lossy();
    validate_no_newlines("config_path", &cfg_str)?;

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
            cfg = xml_escape(&cfg_str),
            stdout = xml_escape(&log_dir.join("watch.out.log").to_string_lossy()),
            stderr = xml_escape(&log_dir.join("watch.err.log").to_string_lossy()),
        );
        std::fs::write(&plist_path, plist)?;
        Ok(plist_path)
    } else {
        let dir = user_home.join(".config/systemd/user");
        std::fs::create_dir_all(&dir)?;
        let unit_path = dir.join("apo-watch.service");
        let q_bin = systemd_quote(apo_bin);
        let q_cfg = systemd_quote(&cfg_str);
        let unit = format!(
            r#"[Unit]
Description=Agent Post Office (apo watch)
After=network-online.target

[Service]
ExecStart={q_bin} watch --config {q_cfg}
Restart=always
RestartSec=2

[Install]
WantedBy=default.target
"#,
        );
        std::fs::write(&unit_path, unit)?;
        Ok(unit_path)
    }
}

/// Escape paths for systemd `ExecStart=` (escaping `\`, `"`, `%` specifiers, and `$` env expansion) (Item 16c).
pub fn systemd_quote(s: &str) -> String {
    let escaped = s
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('%', "%%")
        .replace('$', "$$");
    format!("\"{}\"", escaped)
}

fn is_apo_hook(hook: &Value, prefix: &str, quoted_bin: &str, previous_bin: Option<&str>) -> bool {
    let Some((bin, args)) = hook["command"].as_str().and_then(|s| s.split_once(prefix)) else {
        return false;
    };
    (bin == quoted_bin || Some(bin) == previous_bin || bin == "apo")
        && (args.is_empty() || args.starts_with(" --config "))
}

/// Wire `SessionStart`/`PreToolUse`/`Stop` hooks into `~/.claude/settings.json` and
/// user-scope `mcpServers.apo` into `~/.claude.json` (where Claude Code loads user MCP servers).
/// Item 14: Single-quotes paths, passes `--config`, updates existing APO hook entries in place,
/// and writes atomically.
pub fn configure_claude_code(
    user_home: &Path,
    apo_bin: &str,
    config_path: &Path,
) -> Result<(PathBuf, PathBuf)> {
    let settings_path = user_home.join(".claude/settings.json");
    if let Some(parent) = settings_path.parent() {
        std::fs::create_dir_all(parent)?;
    }

    let mut root = read_json_object_or_empty(&settings_path)?;

    // Clean up any stale `mcpServers.apo` previously written to settings.json (Claude Code reads
    // user-scope MCP servers from `~/.claude.json`, not `~/.claude/settings.json`).
    if let Some(stale_mcp) = root.get_mut("mcpServers").and_then(|v| v.as_object_mut()) {
        stale_mcp.remove("apo");
        if stale_mcp.is_empty() {
            root.remove("mcpServers");
        }
    }

    let quoted_bin = shell_single_quote(apo_bin);
    let quoted_cfg = shell_single_quote(&config_path.to_string_lossy());
    let claude_json_path = user_home.join(".claude.json");
    let mut claude_root = read_json_object_or_empty(&claude_json_path)?;
    let previous_bin = claude_root
        .get("mcpServers")
        .and_then(|servers| servers["apo"]["command"].as_str())
        .map(shell_single_quote);

    // Register or update in place SessionStart, PreToolUse (narrowed to mcp__apo__.*), Stop hooks
    let hooks = ensure_object_field(&mut root, "hooks");
    for (event, matcher) in [
        ("SessionStart", ""),
        ("PreToolUse", "mcp__apo__.*"),
        ("Stop", ""),
    ] {
        let cmd = format!("{} hook claude {} --config {}", quoted_bin, event, quoted_cfg);
        let entry = json!({
            "matcher": matcher,
            "hooks": [{ "type": "command", "command": cmd }]
        });
        let arr = hooks
            .entry(event.to_string())
            .or_insert_with(|| Value::Array(Vec::new()));
        if let Some(list) = arr.as_array_mut() {
            let prefix = format!(" hook claude {event}");
            let existing = list
                .iter_mut()
                .filter_map(|group| group.get_mut("hooks")?.as_array_mut())
                .flatten()
                .find(|hook| {
                    hook["type"] == "command"
                        && is_apo_hook(hook, &prefix, &quoted_bin, previous_bin.as_deref())
                });
            if let Some(hook) = existing {
                hook["command"] = Value::String(cmd);
            } else {
                list.push(entry);
            }
        }
    }

    write_json_atomic(&settings_path, &Value::Object(root))?;

    // Register user-scope MCP server in `~/.claude.json`
    let mcp_servers = ensure_object_field(&mut claude_root, "mcpServers");
    mcp_servers.insert(
        "apo".to_string(),
        json!({
            "type": "stdio",
            "command": apo_bin,
            "args": ["mcp", "--config", config_path.to_string_lossy()],
        }),
    );
    write_json_atomic(&claude_json_path, &Value::Object(claude_root))?;

    Ok((settings_path, claude_json_path))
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

    let quoted_bin = shell_single_quote(apo_bin);
    let quoted_cfg = shell_single_quote(&config_path.to_string_lossy());

    let mcp_path = config_dir.join("mcp_config.json");
    let mut mcp_root = read_json_object_or_empty(&mcp_path)?;
    let previous_bin = mcp_root
        .get("mcpServers")
        .and_then(|servers| servers["apo"]["command"].as_str())
        .map(shell_single_quote);

    // 1. hooks.json (update in place on reinstall, atomic write)
    let hooks_path = config_dir.join("hooks.json");
    let mut hooks_root = read_json_object_or_empty(&hooks_path)?;
    for (event, timeout_ms) in [("SessionStart", 2500), ("PreToolUse", 2500), ("Stop", 500)] {
        let cmd = format!(
            "{} hook antigravity {} --config {}",
            quoted_bin, event, quoted_cfg
        );
        let entry = json!({
            "command": cmd,
            "timeoutMs": timeout_ms
        });
        let arr = hooks_root
            .entry(event.to_string())
            .or_insert_with(|| Value::Array(Vec::new()));
        if let Some(list) = arr.as_array_mut() {
            let prefix = format!(" hook antigravity {event}");
            if let Some(existing) = list
                .iter_mut()
                .find(|item| is_apo_hook(item, &prefix, &quoted_bin, previous_bin.as_deref()))
            {
                existing["command"] = Value::String(cmd);
            } else {
                list.push(entry);
            }
        }
    }
    write_json_atomic(&hooks_path, &Value::Object(hooks_root))?;

    // 2. mcp_config.json (atomic write)
    let servers = ensure_object_field(&mut mcp_root, "mcpServers");
    servers.insert(
        "apo".to_string(),
        json!({
            "command": apo_bin,
            "args": ["mcp", "--config", config_path.to_string_lossy()],
        }),
    );
    write_json_atomic(&mcp_path, &Value::Object(mcp_root))?;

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

    // Item 25: Guard `shift 2` with `[ $# -ge 2 ] || break` so odd-length argv never loops/errors.
    let exe_path = macos_dir.join("apo-notifier");
    let script = r#"#!/bin/sh
TITLE="APO"
MSG=""
while [ $# -gt 0 ]; do
    case "$1" in
        --title) [ $# -ge 2 ] || break; TITLE="$2"; shift 2 ;;
        --message) [ $# -ge 2 ] || break; MSG="$2"; shift 2 ;;
        --url) [ $# -ge 2 ] || break; shift 2 ;;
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

    // Item 25: Fail installation cleanly if ad-hoc codesign returns non-zero.
    if cfg!(target_os = "macos") {
        let status = Command::new("codesign")
            .args(["-s", "-", "--force"])
            .arg(&app_dir)
            .status()
            .context("invoke codesign for APO Notifier.app")?;
        if !status.success() {
            return Err(anyhow!(
                "codesign failed for {} with status {}",
                app_dir.display(),
                status
            ));
        }
    }

    Ok(app_dir)
}

/// Render a hardened Linux `systemd` service unit for `apo serve` under a dedicated OS user
/// (default `_apo`) so co-located agents cannot read `control.token` or connect to `control.sock`.
pub fn render_hub_systemd_unit(
    apo_bin: &str,
    data_dir: &Path,
    service_user: &str,
) -> Result<String> {
    validate_no_newlines("apo_bin", apo_bin)?;
    let dir_str = data_dir.to_string_lossy();
    validate_no_newlines("data_dir", &dir_str)?;
    let user = service_user.trim();
    if user.is_empty()
        || !user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(anyhow!(
            "invalid systemd service user '{}': must match ^[a-zA-Z0-9._-]+$",
            service_user
        ));
    }

    let q_bin = systemd_quote(apo_bin);
    let q_dir = systemd_quote(&dir_str);
    let protect_home = if dir_str.starts_with("/home/") || dir_str.starts_with("/Users/") {
        "false"
    } else {
        "true"
    };

    Ok(format!(
        r#"[Unit]
Description=Agent Post Office Hub (apo serve)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User={user}
Group={user}
ExecStart={q_bin} serve --data-dir {q_dir}
Restart=always
RestartSec=2
UMask=0077
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome={protect_home}
ReadWritePaths={q_dir}

[Install]
WantedBy=multi-user.target
"#
    ))
}

/// Write the rendered `apo-hub.service` unit file to `out_path`.
pub fn write_hub_systemd_unit(
    apo_bin: &str,
    data_dir: &Path,
    service_user: &str,
    out_path: &Path,
) -> Result<PathBuf> {
    let unit = render_hub_systemd_unit(apo_bin, data_dir, service_user)?;
    if let Some(parent) = out_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(out_path, unit)?;
    Ok(out_path.to_path_buf())
}

const SYSTEMD_UPGRADE_HINT: &str = "An active watcher keeps its previous configuration. After headless workers finish, run 'systemctl --user restart apo-watch.service' to apply changes.";

/// Format the manual service activation command(s) for the current OS.
pub fn format_service_start_hint(service_path: &Path) -> String {
    let quoted = shell_single_quote(&service_path.to_string_lossy());
    if cfg!(target_os = "macos") {
        let uid = current_euid();
        format!(
            "launchctl bootout gui/{uid}/dev.apo.watch 2>/dev/null || true; launchctl bootstrap gui/{uid} {quoted}"
        )
    } else {
        format!("systemctl --user daemon-reload && systemctl --user enable --now apo-watch.service && loginctl enable-linger \"$USER\"\n  # {SYSTEMD_UPGRADE_HINT}")
    }
}

/// Start/reload the installed `apo watch` user service (`launchctl` on macOS, `systemctl --user` on Linux).
/// Returns a concise status message on success, or an error with the failing command.
pub fn start_watch_service(service_path: &Path) -> Result<String> {
    if cfg!(target_os = "macos") {
        let uid = current_euid();
        let domain = format!("gui/{}", uid);
        let label_target = format!("gui/{}/dev.apo.watch", uid);
        // Best-effort unload any prior instance before bootstrapping the updated plist
        let _ = Command::new("launchctl")
            .args(["bootout", &label_target])
            .status();
        let out = Command::new("launchctl")
            .args(["bootstrap", &domain])
            .arg(service_path)
            .output()
            .context("invoke launchctl bootstrap")?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(anyhow!(
                "launchctl bootstrap {} {} failed ({}): {}",
                domain,
                service_path.display(),
                out.status,
                stderr
            ));
        }
        Ok(format!("started launchd agent ({})", label_target))
    } else {
        start_systemd_service(Path::new("systemctl"))
    }
}

fn start_systemd_service(systemctl: &Path) -> Result<String> {
    // A restart kills the entire service cgroup, including workers from older configs.
    for args in [
        &["--user", "daemon-reload"][..],
        &["--user", "enable", "--now", "apo-watch.service"],
    ] {
        let operation = args.join(" ");
        let out = Command::new(systemctl)
            .args(args)
            .output()
            .with_context(|| format!("invoke systemctl {operation}"))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(anyhow!(
                "systemctl {operation} failed ({}): {}",
                out.status,
                stderr.trim()
            ));
        }
    }
    Ok(format!(
        "enabled apo-watch.service. Run `loginctl enable-linger \"$USER\"` to keep it running after SSH logout.\n  {SYSTEMD_UPGRADE_HINT}"
    ))
}

#[cfg(unix)]
fn current_euid() -> u32 {
    unsafe { libc::geteuid() }
}

#[cfg(not(unix))]
fn current_euid() -> u32 {
    0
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn systemd_starts_inactive_watchers_without_restarting_active_workers() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("systemctl");
        std::fs::write(&bin, "#!/bin/sh\necho \"$@\" >> \"$0.calls\"\n").unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o700)).unwrap();
        let message = start_systemd_service(&bin).unwrap();
        let calls = std::fs::read_to_string(bin.with_extension("calls")).unwrap();
        assert_eq!(
            calls,
            "--user daemon-reload\n--user enable --now apo-watch.service\n"
        );
        assert!(message.contains("systemctl --user restart apo-watch.service"));
        assert!(message.contains("workers"));
    }
}
