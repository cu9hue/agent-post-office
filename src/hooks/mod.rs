pub mod antigravity;
pub mod claude;

use crate::policy::validate_agent_id;
use crate::watch::client::{watch_rpc_sync, watch_rpc_sync_with_timeout};
use crate::watch::worker::{
    headless_session_id, APO_HEADLESS_WORKER_ID_ENV, APO_PREFERRED_AGENT_ID_ENV,
};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const APO_TOOL_NAMES: &[&str] = &[
    "list_peers",
    "send_message",
    "check_inbox",
    "start_work",
    "renew_work",
    "work_status",
    "read_thread",
    "reply_message",
    "ack_message",
    "update_presence",
];

pub fn is_direct_apo_tool(tool_name: &str) -> bool {
    if APO_TOOL_NAMES.contains(&tool_name) {
        return true;
    }
    if let Some(rest) = tool_name.strip_prefix("mcp__apo__") {
        return APO_TOOL_NAMES.contains(&rest);
    }
    if let Some(rest) = tool_name.strip_prefix("apo:") {
        return APO_TOOL_NAMES.contains(&rest);
    }
    false
}

pub fn is_lazy_apo_call(tool_name: &str, tool_input: &Value) -> bool {
    if tool_name != "call_mcp_tool" {
        return false;
    }
    let server = tool_input
        .get("ServerName")
        .or_else(|| tool_input.get("server_name"))
        .and_then(|v| v.as_str());
    server == Some("apo")
}

/// Pure-Rust fast git branch lookup (no subprocess spawn -> sub-millisecond).
pub fn detect_git_branch(cwd: Option<&str>) -> Option<String> {
    let start = Path::new(cwd?);
    let mut cur = Some(start);
    while let Some(dir) = cur {
        let dot_git = dir.join(".git");
        let head_path = if dot_git.is_dir() {
            dot_git.join("HEAD")
        } else if dot_git.is_file() {
            // Worktree / submodule: `gitdir: <path>`
            let content = std::fs::read_to_string(&dot_git).ok()?;
            let gitdir = content.trim().strip_prefix("gitdir:")?.trim();
            let resolved = if Path::new(gitdir).is_absolute() {
                Path::new(gitdir).to_path_buf()
            } else {
                dir.join(gitdir)
            };
            resolved.join("HEAD")
        } else {
            cur = dir.parent();
            continue;
        };

        if let Ok(head) = std::fs::read_to_string(head_path) {
            let trimmed = head.trim();
            if let Some(branch) = trimmed.strip_prefix("ref: refs/heads/") {
                return Some(branch.to_string());
            }
            let short: String = trimmed.chars().take(7).collect();
            if short.len() >= 7 {
                return Some(short);
            }
        }
        return None;
    }
    None
}

/// Static-only unread count prompt (never contains untrusted peer message text).
pub fn format_static_unread_notice(unread_count: i64) -> String {
    if unread_count == 1 {
        "APO: 1 unread message. Call check_inbox.".to_string()
    } else {
        format!("APO: {} unread messages. Call check_inbox.", unread_count)
    }
}

pub(crate) fn headless_worker_id() -> Option<String> {
    let worker_id = std::env::var(APO_HEADLESS_WORKER_ID_ENV).ok()?;
    let id = worker_id.trim();
    validate_agent_id(id).ok()?;
    Some(id.to_string())
}

/// Resolve the `(runtime, session_id)` key used against `watch.sock`.
/// Spawned `[[headless_workers]]` children carry `APO_HEADLESS_WORKER_ID` so they share a stable
/// `("headless", "headless:<agent_id>")` mailbox across wakes and heartbeats.
pub(crate) fn resolve_hook_session_identity(
    runtime: &str,
    session_id: &str,
) -> (String, String, Option<String>) {
    if let Some(id) = headless_worker_id() {
        return ("headless".to_string(), headless_session_id(&id), Some(id));
    }
    (runtime.to_string(), session_id.to_string(), None)
}

/// Resolve an optional pinned `preferred_agent_id` for interactive sessions:
/// 1. `APO_PREFERRED_AGENT_ID` env var (highest precedence)
/// 2. `.apo-agent` file in `cwd` or an ancestor up to the git root (max 6 levels, never above `$HOME`)
///    Only regular, non-symlink files owned by the current UID and not group/world-writable are read.
pub fn resolve_pinned_agent_id(cwd: Option<&str>) -> Option<String> {
    if let Ok(env_id) = std::env::var(APO_PREFERRED_AGENT_ID_ENV) {
        let trimmed = env_id.trim();
        if !trimmed.is_empty() && validate_agent_id(trimmed).is_ok() {
            return Some(trimmed.to_string());
        }
    }

    let start = Path::new(cwd?);
    let home_dir = std::env::var_os("HOME").map(PathBuf::from);
    let mut cur = Some(start);
    for _ in 0..6 {
        let dir = cur?;
        let candidate = dir.join(".apo-agent");
        if let Some(id) = read_safe_agent_pin_file(&candidate) {
            return Some(id);
        }
        // Stop climbing once we reach the repo root or user's HOME directory
        if dir.join(".git").exists() || home_dir.as_deref() == Some(dir) {
            break;
        }
        cur = dir.parent();
    }
    None
}

fn read_safe_agent_pin_file(path: &Path) -> Option<String> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() || meta.len() > 256 {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let my_uid = unsafe { libc::geteuid() };
        if meta.uid() != my_uid {
            return None;
        }
        if (meta.permissions().mode() & 0o022) != 0 {
            return None;
        }
    }
    let raw = std::fs::read_to_string(path).ok()?;
    let first_line = raw
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && !line.starts_with('#'))?;
    if validate_agent_id(first_line).is_ok() {
        Some(first_line.to_string())
    } else {
        None
    }
}

pub(crate) fn lazy_upsert(
    sock_path: &Path,
    runtime: &str,
    session_id: &str,
    cwd: Option<&str>,
    preferred_override: Option<&str>,
    throttle_secs: i64,
    read_timeout: Duration,
) -> Option<(String /* agent_id */, String /* session_secret */)> {
    let git_branch = detect_git_branch(cwd);
    let preferred_agent_id = preferred_override
        .map(|s| s.to_string())
        .or_else(|| resolve_pinned_agent_id(cwd));
    let resp = watch_rpc_sync_with_timeout(
        sock_path,
        &json!({
            "op": "upsert_session",
            "runtime": runtime,
            "paradev_terminal": crate::watch::paradev::terminal_id(),
            "session_id": session_id,
            "cwd": cwd,
            "git_branch": git_branch,
            "preferred_agent_id": preferred_agent_id,
            "throttle_secs": throttle_secs,
        }),
        read_timeout,
    )
    .ok()?;

    if resp.get("ok").and_then(|v| v.as_bool()) != Some(true) {
        return None;
    }
    let agent_id = resp.get("agent_id")?.as_str()?.to_string();
    let secret = resp.get("session_secret")?.as_str()?.to_string();
    if agent_id.is_empty() || secret.is_empty() {
        return None;
    }
    Some((agent_id, secret))
}

pub(crate) fn query_check_and_latch(
    sock_path: &Path,
    runtime: &str,
    session_id: &str,
    latch: bool,
) -> Option<(i64 /* unread_count */, bool /* should_nudge */)> {
    let resp = watch_rpc_sync(
        sock_path,
        &json!({
            "op": "check_and_latch",
            "runtime": runtime,
            "paradev_terminal": crate::watch::paradev::terminal_id(),
            "session_id": session_id,
            "latch": latch,
        }),
    )
    .ok()?;
    if resp.get("ok").and_then(|v| v.as_bool()) != Some(true) {
        return None;
    }
    let unread = resp.get("unread_count").and_then(|v| v.as_i64()).unwrap_or(0);
    let should_nudge = resp
        .get("should_nudge")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    Some((unread, should_nudge))
}
