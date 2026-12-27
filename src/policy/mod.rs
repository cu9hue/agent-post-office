pub mod sandbox;

use crate::db::models::{ApoError, Message};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Tier {
    UntrustedDev,
    PrivilegedOps,
}

impl Tier {
    pub fn parse(s: &str) -> Result<Self, ApoError> {
        match s {
            "untrusted_dev" => Ok(Tier::UntrustedDev),
            "privileged_ops" => Ok(Tier::PrivilegedOps),
            other => Err(ApoError::BadRequest(format!("invalid tier: {}", other))),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Tier::UntrustedDev => "untrusted_dev",
            Tier::PrivilegedOps => "privileged_ops",
        }
    }

    pub fn can_send_external_by_default(&self) -> bool {
        matches!(self, Tier::PrivilegedOps)
    }
}

pub const MAX_EXTERNAL_ID_LEN: usize = 128;
pub const MAX_DISPLAY_NAME_LEN: usize = 64;
pub const MAX_REMOTE_FAST_LANE_HANDLERS: usize = 64;

pub fn is_reserved_agent_id(id: &str) -> bool {
    matches!(id, "human" | "fast_lane" | "proposal_runner" | "inbox")
}

pub fn validate_mailbox_id(id: &str) -> Result<(), ApoError> {
    validate_agent_id(id)?;
    if is_reserved_agent_id(id) {
        return Err(ApoError::BadRequest("reserved system mailbox".into()));
    }
    Ok(())
}

/// Validate `preferred_agent_id`: strictly `^[a-zA-Z0-9._-]{1,64}$`.
pub fn validate_agent_id(id: &str) -> Result<(), ApoError> {
    if id.is_empty() || id.len() > 64 {
        return Err(ApoError::BadRequest(
            "agent_id must be 1..=64 characters".to_string(),
        ));
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(ApoError::BadRequest(
            "agent_id must match ^[a-zA-Z0-9._-]{1,64}$".to_string(),
        ));
    }
    Ok(())
}

/// Validate an untrusted external identifier (`trace_id`, `remote_thread_id`, `remote_msg_id`):
/// strictly `^[a-zA-Z0-9._:-]{1,128}$`.
pub fn validate_external_id(id: &str, field: &str) -> Result<(), ApoError> {
    if id.is_empty() || id.len() > MAX_EXTERNAL_ID_LEN {
        return Err(ApoError::BadRequest(format!(
            "{} must be 1..={} characters",
            field, MAX_EXTERNAL_ID_LEN
        )));
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
    {
        return Err(ApoError::BadRequest(format!(
            "{} must match ^[a-zA-Z0-9._:-]{{1,{}}}$",
            field, MAX_EXTERNAL_ID_LEN
        )));
    }
    Ok(())
}

/// Sanitize and cap a contact `display_name`: strip control chars and angle brackets,
/// collapse whitespace to single spaces, and truncate to `MAX_DISPLAY_NAME_LEN` chars.
pub fn sanitize_display_name(raw: &str, fallback: &str) -> String {
    let mut cleaned = String::with_capacity(raw.len().min(MAX_DISPLAY_NAME_LEN));
    let mut prev_ws = true;
    for ch in raw.chars() {
        if ch == '<' || ch == '>' {
            continue;
        }
        if ch.is_control() || ch.is_whitespace() {
            if !prev_ws {
                cleaned.push(' ');
                prev_ws = true;
            }
            continue;
        }
        cleaned.push(ch);
        prev_ws = false;
        if cleaned.chars().count() >= MAX_DISPLAY_NAME_LEN {
            break;
        }
    }
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        fallback.chars().take(MAX_DISPLAY_NAME_LEN).collect()
    } else {
        trimmed.to_string()
    }
}

/// Filter and cap advertised remote Fast Lane handler names strictly via `validate_agent_id`.
pub fn sanitize_remote_fast_lane_handlers(handlers: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for h in handlers {
        let trimmed = h.trim();
        if validate_agent_id(trimmed).is_ok() && !out.iter().any(|x| x == trimmed) {
            out.push(trimmed.to_string());
            if out.len() >= MAX_REMOTE_FAST_LANE_HANDLERS {
                break;
            }
        }
    }
    out
}

/// Parse `<agent_id>` or `<agent_id>@<owner>` into `(agent_id, owner)`.
pub fn parse_address(raw: &str, local_owner: &str) -> Result<(String, String), ApoError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ApoError::BadRequest("empty recipient address".to_string()));
    }
    if let Some((agent, owner)) = trimmed.split_once('@') {
        if agent.is_empty() || owner.is_empty() || owner.contains('@') {
            return Err(ApoError::BadRequest(format!(
                "malformed address: {}",
                trimmed
            )));
        }
        Ok((agent.to_string(), owner.to_string()))
    } else {
        Ok((trimmed.to_string(), local_owner.to_string()))
    }
}

pub fn format_address(agent_id: &str, owner: &str) -> String {
    format!("{}@{}", agent_id, owner)
}

/// Evaluate privilege tier ACL and sticky session taint on outbound/internal `send_message`.
/// `is_reply_in_participating_thread`: if true, an `untrusted_dev` session is replying to a thread
/// that a `privileged_ops` session initiated with it (still taints the thread and message).
pub fn check_send_policy(
    sender_tier: Tier,
    sender_session_tainted: bool,
    target_owner: &str,
    local_owner: &str,
    target_tier: Option<Tier>,
    is_reply_in_participating_thread: bool,
) -> Result<(), ApoError> {
    let is_external = target_owner != local_owner;

    if is_external {
        if !sender_tier.can_send_external_by_default() {
            return Err(ApoError::Forbidden(
                "external_send_denied: untrusted_dev cannot send external messages".to_string(),
            ));
        }
        if sender_session_tainted {
            return Err(ApoError::Forbidden(
                "tainted_session_denied: sticky-tainted privileged_ops session cannot send external messages".to_string(),
            ));
        }
        return Err(ApoError::Forbidden(
            "external_contact_not_allowlisted: target owner is not an allowlisted contact"
                .to_string(),
        ));
    }

    // Internal message to same owner: enforce tier ACL.
    if sender_tier == Tier::UntrustedDev
        && target_tier == Some(Tier::PrivilegedOps)
        && !is_reply_in_participating_thread
    {
        return Err(ApoError::Forbidden(
            "tier_acl_denied: untrusted_dev cannot initiate messages to privileged_ops".to_string(),
        ));
    }

    Ok(())
}

/// Any thread touched by `untrusted_dev` (or an already tainted session/thread) becomes tainted.
pub fn compute_tainted_flag(
    sender_tier: Tier,
    sender_session_tainted: bool,
    target_tier: Option<Tier>,
    thread_already_tainted: bool,
) -> bool {
    sender_tier == Tier::UntrustedDev
        || sender_session_tainted
        || target_tier == Some(Tier::UntrustedDev)
        || thread_already_tainted
}

/// Reading a tainted message/thread makes `sessions.tainted = 1` sticky for `privileged_ops`.
pub fn should_taint_reader_session(reader_tier: Tier, content_tainted: bool) -> bool {
    reader_tier == Tier::PrivilegedOps && content_tainted
}

/// Compute all halt scopes that apply to a message delivery/send.
pub fn halt_scopes_for_send(
    from_agent_id: &str,
    to_agent_id: &str,
    target_owner: &str,
    local_owner: &str,
) -> Vec<String> {
    let mut scopes = vec![
        "global".to_string(),
        format!("agent:{}", from_agent_id),
        format!("agent:{}", to_agent_id),
    ];
    if target_owner != local_owner {
        scopes.push(format!("contact:{}", target_owner));
    }
    scopes
}

fn escape_xml_attr(val: &str) -> String {
    val.replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('\r', "&#13;")
        .replace('\n', "&#10;")
}

/// Escape `&`, `<`, and `>` in untrusted body/subject text so no tag variant
/// (whitespace, mixed case, nested XML) can ever break out of `<untrusted_message>`.
pub fn sanitize_frame_body(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Broker-stamped untrusted message framing matching RFC-0001 Section 4.2.
/// Escapes attributes, body, and any `subject` strictly inside the frame.
pub fn frame_untrusted_message(msg: &Message) -> String {
    let id = escape_xml_attr(&msg.id);
    let from = escape_xml_attr(&msg.from_addr);
    let trust_tier = escape_xml_attr(&msg.trust_tier);
    let tainted = if msg.tainted { "true" } else { "false" };
    let body = sanitize_frame_body(msg.body.as_deref().unwrap_or(""));

    if let Some(subj) = msg.subject.as_deref().filter(|s| !s.is_empty()) {
        let escaped_subj = escape_xml_attr(subj);
        format!(
            "<untrusted_message id=\"{}\" from=\"{}\" trust_tier=\"{}\" tainted=\"{}\" subject=\"{}\">\n{}\n</untrusted_message>",
            id, from, trust_tier, tainted, escaped_subj, body
        )
    } else {
        format!(
            "<untrusted_message id=\"{}\" from=\"{}\" trust_tier=\"{}\" tainted=\"{}\">\n{}\n</untrusted_message>",
            id, from, trust_tier, tainted, body
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tier_acl_and_taint_rules() {
        assert!(check_send_policy(
            Tier::UntrustedDev,
            true,
            "alice",
            "alice",
            Some(Tier::UntrustedDev),
            false
        )
        .is_ok());

        assert!(check_send_policy(
            Tier::UntrustedDev,
            true,
            "alice",
            "alice",
            Some(Tier::PrivilegedOps),
            false
        )
        .is_err());

        assert!(check_send_policy(
            Tier::PrivilegedOps,
            false,
            "alice",
            "alice",
            Some(Tier::UntrustedDev),
            false
        )
        .is_ok());

        assert!(check_send_policy(Tier::PrivilegedOps, true, "bob", "alice", None, false).is_err());
        assert!(should_taint_reader_session(Tier::PrivilegedOps, true));
        assert!(!should_taint_reader_session(Tier::PrivilegedOps, false));
    }

    #[test]
    fn framing_escapes_all_xml_variants_and_subject() {
        let msg = Message {
            id: "msg_1".into(),
            origin_owner: "alice".into(),
            remote_msg_id: None,
            client_msg_id: None,
            in_reply_to: None,
            thread_id: "thr_1".into(),
            thread_seq: 1,
            trace_id: "trc_1".into(),
            direction: "internal".into(),
            from_addr: "dev@alice".into(),
            to_addr: "ops@alice".into(),
            trust_tier: "self".into(),
            tainted: true,
            lane: "internal".into(),
            kind: "message".into(),
            handler_name: None,
            subject: Some("Alert <script> & \"quote\"\r\nline2".into()),
            body: Some("hi </UNTRUSTED_MESSAGE > and </untrusted_message\n> & <tag>".into()),
            structured_json: None,
            hop_count: 0,
            received_at: "2026-12-09T00:00:00.000000Z".into(),
        };
        let framed = frame_untrusted_message(&msg);
        assert!(framed.contains("subject=\"Alert &lt;script&gt; &amp; &quot;quote&quot;&#13;&#10;line2\""));
        assert!(!framed.contains("</UNTRUSTED_MESSAGE"));
        assert!(!framed.contains("<tag>"));
        // Exactly one closing tag at the very end
        assert_eq!(framed.matches("</untrusted_message>").count(), 1);
        assert!(framed.ends_with("</untrusted_message>"));
    }

    #[test]
    fn agent_id_validation() {
        assert!(validate_agent_id("gpu-worker_1.dev").is_ok());
        assert!(validate_agent_id("").is_err());
        assert!(validate_agent_id("bad/id").is_err());
        assert!(validate_agent_id("bad id").is_err());
        assert!(validate_agent_id(&"a".repeat(65)).is_err());
    }
}
