use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ApoError {
    #[error("unauthorized: {0}")]
    Unauthorized(String),
    #[error("forbidden: {0}")]
    Forbidden(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("halted ({scope}): {reason}")]
    Halted { scope: String, reason: String },
    #[error("too many requests: {0}")]
    TooManyRequests(String),
    #[error("service unavailable: {0}")]
    ServiceUnavailable(String),
    #[error("bad request: {0}")]
    BadRequest(String),
    #[error("internal error: {0}")]
    Internal(#[from] anyhow::Error),
}

impl From<rusqlite::Error> for ApoError {
    fn from(e: rusqlite::Error) -> Self {
        ApoError::Internal(anyhow::Error::from(e))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Host {
    pub host_id: String,
    pub machine_label: String,
    pub tier: String,
    pub expires_at: Option<String>,
    pub revoked_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Session {
    pub agent_id: String,
    pub host_id: String,
    pub runtime: String,
    pub runtime_sess_id: String,
    pub tainted: bool,
    pub seen_cursor: i64,
    pub cwd: Option<String>,
    pub git_branch: Option<String>,
    pub status_summary: Option<String>,
    pub last_seen_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerInfo {
    pub agent_id: String,
    pub addr: String,
    pub host_id: String,
    pub machine_label: String,
    pub tier: String,
    pub runtime: String,
    pub tainted: bool,
    pub cwd: Option<String>,
    pub git_branch: Option<String>,
    pub status_summary: Option<String>,
    pub last_seen_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Thread {
    pub thread_id: String,
    pub origin_owner: String,
    pub remote_thread_id: Option<String>,
    pub tainted: bool,
    pub turn_count: i64,
    pub next_thread_seq: i64,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Message {
    pub id: String,
    pub origin_owner: String,
    pub remote_msg_id: Option<String>,
    pub client_msg_id: Option<String>,
    pub in_reply_to: Option<String>,
    pub thread_id: String,
    pub thread_seq: i64,
    pub trace_id: String,
    pub direction: String,
    pub from_addr: String,
    pub to_addr: String,
    pub trust_tier: String,
    pub tainted: bool,
    pub lane: String,
    pub kind: String,
    pub handler_name: Option<String>,
    pub subject: Option<String>,
    pub body: Option<String>,
    pub structured_json: Option<String>,
    pub hop_count: i64,
    pub received_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessageState {
    pub message_id: String,
    pub state: String,
    pub version: i64,
    pub expires_at: Option<String>,
    pub claimed_by: Option<String>,
    pub lease_until: Option<String>,
    pub fence_token: Option<String>,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessageTransition {
    pub seq: i64,
    pub message_id: String,
    pub from_state: Option<String>,
    pub to_state: String,
    pub actor: String,
    pub ts: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub seq: i64,
    pub ts: String,
    pub trace_id: String,
    pub event_type: String,
    pub actor: String,
    pub details_json: String,
    pub prev_hash: String,
    pub event_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StreamEvent {
    pub event_seq: i64,
    pub ts: String,
    pub event_type: String,
    pub target_host_id: Option<String>,
    pub target_agent_id: Option<String>,
    pub payload_json: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StreamReplaySnapshot {
    pub min_retained_event_seq: i64,
    pub needs_resync: bool,
    pub events: Vec<StreamEvent>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Halt {
    pub scope: String,
    pub reason: String,
    pub halted_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClaimedMessage {
    pub message: Message,
    pub state: MessageState,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SendMessageResult {
    pub message: Message,
    pub state: MessageState,
    pub committed_event_seq: i64,
    pub stream_events: Vec<StreamEvent>,
    pub was_duplicate: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckInboxResult {
    pub messages: Vec<ClaimedMessage>,
    pub committed_event_seq: i64,
    pub stream_events: Vec<StreamEvent>,
    pub session_tainted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AckResult {
    pub state: MessageState,
    pub committed_event_seq: i64,
    pub stream_events: Vec<StreamEvent>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentInboxSummary {
    pub agent_id: String,
    pub runtime: String,
    pub runtime_sess_id: String,
    pub unread_count: i64,
    pub latest_deliverable_seq: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceBundle {
    pub message: Message,
    pub state: MessageState,
    pub transitions: Vec<MessageTransition>,
    pub audit_events: Vec<AuditEvent>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditVerifyReport {
    pub valid: bool,
    pub total_events: usize,
    pub last_seq: i64,
    pub last_hash: String,
    pub checkpoints_verified: usize,
    pub errors: Vec<String>,
}
