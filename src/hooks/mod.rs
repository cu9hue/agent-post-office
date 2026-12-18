pub mod antigravity;
pub mod claude;

use crate::watch::client::{watch_rpc_sync, watch_rpc_sync_with_timeout};
use crate::watch::worker::APO_PREFERRED_AGENT_ID_ENV;
use serde_json::{json, Value};
use std::path::Path;
use std::time::Duration;

pub const APO_TOOL_NAMES: &[&str] = &[
    "list_peers",
    "send_message",
    "check_inbox",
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

pub(crate) fn lazy_upsert(
    sock_path: &Path,
    runtime: &str,
    session_id: &str,
    cwd: Option<&str>,
    throttle_secs: i64,
    read_timeout: Duration,
) -> Option<(String /* agent_id */, String /* session_secret */)> {
    let git_branch = detect_git_branch(cwd);
    let preferred_agent_id = std::env::var(APO_PREFERRED_AGENT_ID_ENV)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let resp = watch_rpc_sync_with_timeout(
        sock_path,
        &json!({
            "op": "upsert_session",
            "runtime": runtime,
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
