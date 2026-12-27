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
    #[serde(default)]
    pub working: bool,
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
    pub high_water_seq: i64,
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
pub struct SendMessageResult {
    pub message: Message,
    pub state: MessageState,
    pub committed_event_seq: i64,
    pub stream_events: Vec<StreamEvent>,
    pub was_duplicate: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckInboxResult {
    pub messages: Vec<MessageWithState>,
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
    #[serde(default)]
    pub usage: TraceUsageSummary,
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

// -----------------------------------------------------------------------------
// Phase 2 Models: Tier 0 Reply Links, Federation, Outbox, Approvals, Breakers
// -----------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContactPeerInfo {
    pub contact_id: String,
    pub display_name: String,
    pub kind: String, // "zero_install" | "federated"
    pub trust_tier: String,
    pub requires_approval: bool,
    pub remote_fast_lane_handlers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplyTokenRecord {
    pub token_hash: String,
    pub message_id: String,
    pub thread_id: String,
    pub contact_id: String,
    pub expires_at: String,
    pub consumed_at: Option<String>,
    #[serde(default)]
    pub pin_failures: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Approval {
    pub approval_id: String,
    pub message_id: String,
    pub mode: String, // "human_qa" | "proposal_exec" | "tier0_mint" | "reply_release"
    pub proposal_hash: Option<String>,
    pub proposal_json: Option<String>,
    pub decision: String, // "pending" | "approved" | "rejected" | "expired"
    pub exec_state: String, // "none" | "running" | "done"
    pub version: i64,
    pub decided_by: Option<String>,
    pub note: Option<String>,
    pub expires_at: String,
    pub created_at: String,
    pub decided_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalWithMessage {
    pub approval: Approval,
    pub message: Message,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutboxItem {
    pub id: String,
    pub message_id: String,
    pub sender_agent_id: String,
    pub contact_id: String,
    pub attempt: i64,
    pub next_retry_at: String,
    pub locked_until: Option<String>,
    pub expires_at: String,
    pub status: String, // "pending" | "delivered" | "dlq"
    pub dlq_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CircuitBreaker {
    pub contact_id: String,
    pub state: String, // "closed" | "open" | "half_open"
    pub failures: i64,
    pub next_probe_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActionProposal {
    pub tool: String,
    pub args: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FederationEnvelope {
    pub protocol_version: String,
    pub remote_msg_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_thread_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_reply_to_remote_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
    pub from_addr: String,
    pub to_addr: String,
    #[serde(default = "default_env_kind")]
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handler_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub structured_params: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proposal: Option<ActionProposal>,
    #[serde(default)]
    pub hop_count: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_seconds: Option<i64>,
}

fn default_env_kind() -> String {
    "message".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Tier0SendResult {
    pub message: Message,
    pub state: MessageState,
    pub approval: Option<Approval>,
    pub reply_token: Option<String>,
    pub committed_event_seq: i64,
    pub was_duplicate: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutboundFederatedResult {
    pub message: Message,
    pub state: MessageState,
    pub outbox_id: Option<String>,
    pub approval: Option<Approval>,
    pub committed_event_seq: i64,
    pub was_duplicate: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FederationTaskStatus {
    pub task_id: String,
    pub remote_msg_id: String,
    pub thread_id: String,
    pub state: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FederationInboundResult {
    pub task_id: String,
    pub state: String,
    pub duplicate: bool,
    #[serde(skip)]
    pub execution_fence: Option<String>,
    pub approval: Option<Approval>,
    pub message: Message,
}

// -----------------------------------------------------------------------------
// Phase 3 Models: Trace Usage Telemetry & Control Plane Views
// -----------------------------------------------------------------------------

pub const MAX_USAGE_COST_USD_PER_RECORD: f64 = 1e9;
pub const MAX_USAGE_TOTAL_COST_USD: f64 = 1e15;
pub const MAX_USAGE_MODEL_LEN: usize = 256;

/// Saturating, finite non-negative addition for aggregated USD cost sums so JSON serialization
/// can never produce `null` (from `Infinity` or `NaN`).
pub fn saturating_add_cost_usd(acc: f64, delta: f64) -> f64 {
    let base = if acc.is_finite() && acc >= 0.0 {
        acc.min(MAX_USAGE_TOTAL_COST_USD)
    } else if acc.is_infinite() && acc.is_sign_positive() {
        MAX_USAGE_TOTAL_COST_USD
    } else {
        0.0
    };
    if delta.is_infinite() && delta.is_sign_positive() {
        return MAX_USAGE_TOTAL_COST_USD;
    }
    if !delta.is_finite() || delta <= 0.0 {
        return base;
    }
    let sum = base + delta;
    if sum.is_finite() {
        sum.min(MAX_USAGE_TOTAL_COST_USD)
    } else {
        MAX_USAGE_TOTAL_COST_USD
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceUsageInput {
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub input_tokens: i64,
    #[serde(default)]
    pub output_tokens: i64,
    #[serde(default)]
    pub cost_usd: f64,
}

impl TraceUsageInput {
    pub fn validate(&self) -> Result<(), ApoError> {
        if self.input_tokens < 0 {
            return Err(ApoError::BadRequest(
                "usage.input_tokens must be non-negative".to_string(),
            ));
        }
        if self.output_tokens < 0 {
            return Err(ApoError::BadRequest(
                "usage.output_tokens must be non-negative".to_string(),
            ));
        }
        if !self.cost_usd.is_finite()
            || self.cost_usd < 0.0
            || self.cost_usd > MAX_USAGE_COST_USD_PER_RECORD
        {
            return Err(ApoError::BadRequest(format!(
                "usage.cost_usd must be finite, non-negative, and <= {}",
                MAX_USAGE_COST_USD_PER_RECORD
            )));
        }
        if let Some(ref model) = self.model {
            if model.len() > MAX_USAGE_MODEL_LEN {
                return Err(ApoError::BadRequest(format!(
                    "usage.model length must be <= {} bytes",
                    MAX_USAGE_MODEL_LEN
                )));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceUsageRecord {
    pub id: String,
    pub trace_id: String,
    pub message_id: Option<String>,
    pub agent_id: String,
    pub model: Option<String>,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cost_usd: f64,
    pub recorded_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceUsageBreakdown {
    pub agent_id: String,
    pub model: Option<String>,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cost_usd: f64,
    pub entries: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TraceUsageSummary {
    pub total_input_tokens: i64,
    pub total_output_tokens: i64,
    pub total_cost_usd: f64,
    pub breakdown: Vec<TraceUsageBreakdown>,
    pub records: Vec<TraceUsageRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessageWithState {
    pub message: Message,
    pub state: MessageState,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceDetail {
    pub trace_id: String,
    pub messages: Vec<MessageWithState>,
    pub transitions: Vec<MessageTransition>,
    pub approvals: Vec<Approval>,
    pub outbox: Vec<OutboxItem>,
    pub audit_events: Vec<AuditEvent>,
    pub usage: TraceUsageSummary,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreadSummary {
    pub thread: Thread,
    pub participants: Vec<String>,
    pub message_count: i64,
    pub latest_message: Option<Message>,
    pub latest_state: Option<String>,
    pub trust_tiers: Vec<String>,
    pub lanes: Vec<String>,
    pub total_input_tokens: i64,
    pub total_output_tokens: i64,
    pub total_cost_usd: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreadDetail {
    pub thread: Thread,
    pub participants: Vec<String>,
    pub messages: Vec<MessageWithState>,
    pub usage: TraceUsageSummary,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlPeerInfo {
    pub agent_id: String,
    pub addr: String,
    pub host_id: String,
    pub machine_label: String,
    pub tier: String,
    pub host_revoked: bool,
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
pub struct ControlContactInfo {
    pub contact_id: String,
    pub display_name: String,
    pub kind: String,
    pub trust_tier: String,
    pub endpoint: Option<String>,
    pub public_authority: Option<String>,
    pub tailscale_login: Option<String>,
    pub key_ids: Vec<String>,
    pub allowed_inbound_fast_lane_handlers: Vec<String>,
    pub remote_fast_lane_handlers: Vec<String>,
    pub circuit_breaker: CircuitBreaker,
}
