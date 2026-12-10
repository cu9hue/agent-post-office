export interface Halt {
  scope: string;
  reason: string;
  halted_at: string;
}

export interface ControlStatus {
  owner: string;
  public_authority: string;
  kid: string;
  hosts_count: number;
  sessions_count: number;
  active_halts: Halt[];
  min_retained_event_seq: number;
  current_event_seq?: number;
}

export interface Host {
  host_id: string;
  machine_label: string;
  tier: string;
  expires_at: string | null;
  revoked_at: string | null;
}

export interface ControlPeerInfo {
  agent_id: string;
  addr: string;
  host_id: string;
  machine_label: string;
  tier: string;
  host_revoked: boolean;
  runtime: string;
  runtime_sess_id: string;
  tainted: boolean;
  seen_cursor: number;
  cwd: string | null;
  git_branch: string | null;
  status_summary: string | null;
  last_seen_at: string;
}

export interface CircuitBreaker {
  contact_id: string;
  state: 'closed' | 'open' | 'half_open' | string;
  failures: number;
  next_probe_at: string | null;
}

export interface ControlContactInfo {
  contact_id: string;
  display_name: string;
  kind: 'zero_install' | 'federated' | string;
  trust_tier: string;
  endpoint: string | null;
  public_authority: string | null;
  tailscale_login: string | null;
  key_ids: string[];
  allowed_inbound_fast_lane_handlers: string[];
  remote_fast_lane_handlers: string[];
  circuit_breaker: CircuitBreaker;
}

export interface Thread {
  thread_id: string;
  origin_owner: string;
  remote_thread_id: string | null;
  tainted: boolean;
  turn_count: number;
  next_thread_seq: number;
  created_at: string;
}

export interface Message {
  id: string;
  origin_owner: string;
  remote_msg_id: string | null;
  client_msg_id: string | null;
  in_reply_to: string | null;
  thread_id: string;
  thread_seq: number;
  trace_id: string;
  direction: string;
  from_addr: string;
  to_addr: string;
  trust_tier: string;
  tainted: boolean;
  lane: string;
  kind: string;
  handler_name: string | null;
  subject: string | null;
  body: string | null;
  structured_json: string | null;
  hop_count: number;
  received_at: string;
}

export interface MessageState {
  message_id: string;
  state: string;
  version: number;
  expires_at: string | null;
  claimed_by: string | null;
  lease_until: string | null;
  fence_token: string | null;
  updated_at: string;
}

export interface MessageWithState {
  message: Message;
  state: MessageState;
}

export interface MessageTransition {
  seq: number;
  message_id: string;
  from_state: string | null;
  to_state: string;
  actor: string;
  ts: string;
}

export interface TraceUsageRecord {
  id: string;
  trace_id: string;
  message_id: string | null;
  agent_id: string;
  model: string | null;
  input_tokens: number;
  output_tokens: number;
  cost_usd: number;
  recorded_at: string;
}

export interface TraceUsageBreakdown {
  agent_id: string;
  model: string | null;
  input_tokens: number;
  output_tokens: number;
  cost_usd: number;
  entries: number;
}

export interface TraceUsageSummary {
  total_input_tokens: number;
  total_output_tokens: number;
  total_cost_usd: number;
  breakdown: TraceUsageBreakdown[];
  records: TraceUsageRecord[];
}

export interface ThreadSummary {
  thread: Thread;
  participants: string[];
  message_count: number;
  latest_message: Message | null;
  latest_state: string | null;
  trust_tiers: string[];
  lanes: string[];
  total_input_tokens: number;
  total_output_tokens: number;
  total_cost_usd: number;
}

export interface ThreadDetail {
  thread: Thread;
  participants: string[];
  messages: MessageWithState[];
  usage: TraceUsageSummary;
}

export interface Approval {
  approval_id: string;
  message_id: string;
  mode: 'human_qa' | 'proposal_exec' | 'tier0_mint' | 'reply_release' | string;
  proposal_hash: string | null;
  proposal_json: string | null;
  decision: 'pending' | 'approved' | 'rejected' | 'expired' | string;
  exec_state: 'none' | 'running' | 'done' | string;
  version: number;
  decided_by: string | null;
  note: string | null;
  expires_at: string;
  created_at: string;
  decided_at: string | null;
}

export interface ApprovalWithMessage {
  approval: Approval;
  message: Message;
}

export interface ApprovalActionResponse {
  approval: Approval;
  reply_token?: string | null;
  reply_url?: string | null;
  outbox_id?: string | null;
  reply_message_id?: string | null;
  proposal_result?: unknown;
}

export interface OutboxItem {
  id: string;
  message_id: string;
  sender_agent_id: string;
  contact_id: string;
  attempt: number;
  next_retry_at: string;
  locked_until: string | null;
  expires_at: string;
  status: 'pending' | 'delivered' | 'dlq' | string;
  dlq_reason: string | null;
}

export interface AuditEvent {
  seq: number;
  ts: string;
  trace_id: string;
  event_type: string;
  actor: string;
  details_json: string;
  prev_hash: string;
  event_hash: string;
}

export interface AuditVerifyReport {
  valid: boolean;
  total_events: number;
  last_seq: number;
  last_hash: string;
  checkpoints_verified: number;
  errors: string[];
}

export interface TraceDetail {
  trace_id: string;
  messages: MessageWithState[];
  transitions: MessageTransition[];
  approvals: Approval[];
  outbox: OutboxItem[];
  audit_events: AuditEvent[];
  usage: TraceUsageSummary;
}

export interface StreamEvent {
  event_seq: number;
  ts: string;
  event_type: string;
  target_host_id: string | null;
  target_agent_id: string | null;
  payload_json: string;
}
