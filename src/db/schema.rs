use anyhow::Result;
use rusqlite::Connection;

/// SQLite WAL schema including delivery, execution and trace accounting.
pub const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS hosts (
    host_id             TEXT PRIMARY KEY,
    machine_label       TEXT NOT NULL,
    tier                TEXT NOT NULL,      -- 'untrusted_dev' | 'privileged_ops'
    token_hash          TEXT NOT NULL,
    expires_at          TEXT,
    revoked_at          TEXT
);

CREATE TABLE IF NOT EXISTS sessions (
    agent_id            TEXT PRIMARY KEY,
    host_id             TEXT NOT NULL REFERENCES hosts(host_id),
    runtime             TEXT NOT NULL,      -- 'claude' | 'antigravity' | 'headless' | 'paradev' | 'bot' | 'grok'
    runtime_sess_id     TEXT NOT NULL,
    session_secret_hash TEXT NOT NULL,
    tainted             INTEGER NOT NULL DEFAULT 0,   -- sticky on privileged_ops
    seen_cursor         INTEGER NOT NULL DEFAULT 0,   -- last check_inbox event_seq
    cwd                 TEXT,
    git_branch          TEXT,
    status_summary      TEXT,
    last_seen_at        TEXT NOT NULL,
    UNIQUE(host_id, runtime, runtime_sess_id)
);

CREATE TABLE IF NOT EXISTS threads (
    thread_id           TEXT PRIMARY KEY,
    origin_owner        TEXT NOT NULL,
    remote_thread_id    TEXT,
    tainted             INTEGER NOT NULL DEFAULT 0,
    turn_count          INTEGER NOT NULL DEFAULT 0,
    next_thread_seq     INTEGER NOT NULL DEFAULT 1,
    created_at          TEXT NOT NULL,
    UNIQUE(origin_owner, remote_thread_id)
);

CREATE TABLE IF NOT EXISTS thread_participants (
    thread_id           TEXT NOT NULL REFERENCES threads(thread_id),
    participant_owner   TEXT NOT NULL,
    participant_addr    TEXT NOT NULL,
    PRIMARY KEY(thread_id, participant_owner, participant_addr)
);

-- Immutable messages (BEFORE UPDATE / BEFORE DELETE ABORT triggers)
CREATE TABLE IF NOT EXISTS messages (
    id                  TEXT PRIMARY KEY,
    origin_owner        TEXT NOT NULL,
    remote_msg_id       TEXT,
    client_msg_id       TEXT,
    in_reply_to         TEXT REFERENCES messages(id),
    thread_id           TEXT NOT NULL REFERENCES threads(thread_id),
    thread_seq          INTEGER NOT NULL,
    trace_id            TEXT NOT NULL,
    direction           TEXT NOT NULL,      -- 'internal' | 'inbound' | 'outbound'
    from_addr           TEXT NOT NULL,
    to_addr             TEXT NOT NULL,
    trust_tier          TEXT NOT NULL,
    tainted             INTEGER NOT NULL DEFAULT 0,
    lane                TEXT NOT NULL,      -- 'internal' | 'ad_hoc' | 'fast_lane' | 'zero_install'
    kind                TEXT NOT NULL,
    handler_name        TEXT,
    subject             TEXT,
    body                TEXT,               -- NULL on Fast Lane
    structured_json     TEXT,
    hop_count           INTEGER NOT NULL DEFAULT 0,
    received_at         TEXT NOT NULL,
    UNIQUE(thread_id, thread_seq),
    UNIQUE(origin_owner, remote_msg_id),
    UNIQUE(origin_owner, from_addr, client_msg_id)
);

CREATE TABLE IF NOT EXISTS message_state (
    message_id          TEXT PRIMARY KEY REFERENCES messages(id),
    state               TEXT NOT NULL,      -- 'queued'|'pending_approval'|'delivered'|'in_progress'|'completed'|'rejected'|'expired'
    version             INTEGER NOT NULL DEFAULT 1,
    expires_at          TEXT,
    claimed_by          TEXT,
    lease_until         TEXT,
    fence_token         TEXT,
    updated_at          TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS message_work (
    message_id TEXT PRIMARY KEY REFERENCES messages(id),
    claim_version INTEGER NOT NULL,
    attempt INTEGER NOT NULL,
    progress INTEGER NOT NULL CHECK(progress BETWEEN 0 AND 100),
    outcome TEXT CHECK(outcome IN ('completed','failed','cancelled')),
    updated_at TEXT NOT NULL
);

-- Append-only transitions (BEFORE UPDATE / BEFORE DELETE ABORT triggers)
CREATE TABLE IF NOT EXISTS message_transitions (
    seq                 INTEGER PRIMARY KEY AUTOINCREMENT,
    message_id          TEXT NOT NULL REFERENCES messages(id),
    from_state          TEXT,
    to_state            TEXT NOT NULL,
    actor               TEXT NOT NULL,
    ts                  TEXT NOT NULL
);

-- Store-and-forward outbound queue + DLQ (endpoint resolved dynamically from contacts.yaml)
CREATE TABLE IF NOT EXISTS outbox (
    id                  TEXT PRIMARY KEY,
    message_id          TEXT NOT NULL REFERENCES messages(id),
    sender_agent_id     TEXT NOT NULL,
    contact_id          TEXT NOT NULL,
    attempt             INTEGER NOT NULL DEFAULT 0,
    next_retry_at       TEXT NOT NULL,
    locked_until        TEXT,
    expires_at          TEXT NOT NULL,
    status              TEXT NOT NULL,      -- 'pending' | 'delivered' | 'dlq'
    dlq_reason          TEXT
);

CREATE TABLE IF NOT EXISTS approvals (
    approval_id         TEXT PRIMARY KEY,
    message_id          TEXT NOT NULL REFERENCES messages(id),
    mode                TEXT NOT NULL,      -- 'human_qa' | 'proposal_exec' | 'tier0_mint' | 'reply_release'
    proposal_hash       TEXT,               -- length-prefixed SHA-256 of (approval_id, message_id, tool, canonical_args, expires_at)
    proposal_json       TEXT,
    decision            TEXT NOT NULL,      -- 'pending' | 'approved' | 'rejected' | 'expired'
    exec_state          TEXT NOT NULL DEFAULT 'none', -- 'none' | 'running' | 'done'
    version             INTEGER NOT NULL DEFAULT 1,
    decided_by          TEXT,
    note                TEXT,
    expires_at          TEXT NOT NULL,
    created_at          TEXT NOT NULL,
    decided_at          TEXT
);

-- Persistent 5-minute federation replay cache (written ONLY after Ed25519 verify)
CREATE TABLE IF NOT EXISTS nonces (
    sender_id           TEXT NOT NULL,
    nonce               TEXT NOT NULL,
    expires_at          TEXT NOT NULL,
    PRIMARY KEY(sender_id, nonce)
);

-- Tier 0 Zero-Install single-use browser reply tokens (SHA-256 hashed)
CREATE TABLE IF NOT EXISTS reply_tokens (
    token_hash          TEXT PRIMARY KEY,
    message_id          TEXT NOT NULL REFERENCES messages(id),
    thread_id           TEXT NOT NULL REFERENCES threads(thread_id),
    contact_id          TEXT NOT NULL,
    expires_at          TEXT NOT NULL,
    consumed_at         TEXT,
    pin_failures        INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS circuit_breakers (
    contact_id          TEXT PRIMARY KEY,
    state               TEXT NOT NULL,      -- 'closed' | 'open' | 'half_open'
    failures            INTEGER NOT NULL DEFAULT 0,
    next_probe_at       TEXT
);

-- Serialized hash-chained drop-copy audit log (NO AUTOINCREMENT; single-writer BEGIN IMMEDIATE; BEFORE UPDATE/DELETE ABORT)
CREATE TABLE IF NOT EXISTS audit_events (
    seq                 INTEGER PRIMARY KEY,
    ts                  TEXT NOT NULL,
    trace_id            TEXT NOT NULL,
    event_type          TEXT NOT NULL,
    actor               TEXT NOT NULL,
    details_json        TEXT NOT NULL,
    prev_hash           TEXT NOT NULL UNIQUE,
    event_hash          TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS stream_events (
    event_seq           INTEGER PRIMARY KEY AUTOINCREMENT,
    ts                  TEXT NOT NULL,
    event_type          TEXT NOT NULL,
    target_host_id      TEXT,               -- NULL for human-control-only events
    target_agent_id     TEXT,
    payload_json        TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS stream_meta (
    key                 TEXT PRIMARY KEY,   -- 'min_retained_event_seq'
    value               TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS halts (
    scope               TEXT PRIMARY KEY,   -- 'global' | 'contact:<id>' | 'agent:<id>'
    reason              TEXT NOT NULL,
    halted_at           TEXT NOT NULL
);

-- Phase 3 additive telemetry table: token & cost correlation per trace_id
CREATE TABLE IF NOT EXISTS trace_usage (
    id                  TEXT PRIMARY KEY,
    trace_id            TEXT NOT NULL,
    message_id          TEXT,
    agent_id            TEXT NOT NULL,
    model               TEXT,
    input_tokens        INTEGER NOT NULL DEFAULT 0,
    output_tokens       INTEGER NOT NULL DEFAULT 0,
    cost_usd            REAL NOT NULL DEFAULT 0.0,
    recorded_at         TEXT NOT NULL
);

-- Operational indexes
CREATE INDEX IF NOT EXISTS idx_outbox_due          ON outbox(status, next_retry_at);
CREATE INDEX IF NOT EXISTS idx_outbox_message_id   ON outbox(message_id);
CREATE INDEX IF NOT EXISTS idx_messages_inbox      ON messages(to_addr, received_at);
CREATE INDEX IF NOT EXISTS idx_msg_state_lease     ON message_state(state, lease_until);
CREATE INDEX IF NOT EXISTS idx_msg_state_expires   ON message_state(state, expires_at);
CREATE INDEX IF NOT EXISTS idx_stream_delivery_message
    ON stream_events(target_host_id, target_agent_id, CAST(json_extract(payload_json, '$.message_id') AS TEXT), event_seq)
    WHERE event_type = 'message.deliverable' AND json_valid(payload_json);
CREATE INDEX IF NOT EXISTS idx_stream_host_seq     ON stream_events(target_host_id, event_seq);
CREATE INDEX IF NOT EXISTS idx_approvals_pending   ON approvals(decision, created_at);
CREATE INDEX IF NOT EXISTS idx_approvals_message_id ON approvals(message_id);
CREATE INDEX IF NOT EXISTS idx_nonces_expires      ON nonces(expires_at);
CREATE INDEX IF NOT EXISTS idx_trace_usage_trace   ON trace_usage(trace_id, recorded_at);

-- Immutability / append-only triggers
CREATE TRIGGER IF NOT EXISTS trg_messages_no_update
BEFORE UPDATE ON messages
BEGIN
    SELECT RAISE(ABORT, 'messages table is immutable');
END;

CREATE TRIGGER IF NOT EXISTS trg_messages_no_delete
BEFORE DELETE ON messages
BEGIN
    SELECT RAISE(ABORT, 'messages table is immutable');
END;

CREATE TRIGGER IF NOT EXISTS trg_message_transitions_no_update
BEFORE UPDATE ON message_transitions
BEGIN
    SELECT RAISE(ABORT, 'message_transitions table is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_message_transitions_no_delete
BEFORE DELETE ON message_transitions
BEGIN
    SELECT RAISE(ABORT, 'message_transitions table is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_audit_events_no_update
BEFORE UPDATE ON audit_events
BEGIN
    SELECT RAISE(ABORT, 'audit_events table is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_audit_events_no_delete
BEFORE DELETE ON audit_events
BEGIN
    SELECT RAISE(ABORT, 'audit_events table is append-only');
END;

INSERT OR IGNORE INTO stream_meta(key, value) VALUES ('min_retained_event_seq', '1');
"#;

/// Configure per-connection pragmas (`busy_timeout` FIRST so subsequent statements never fail
/// immediately on SQLITE_BUSY; does NOT toggle `journal_mode` on every reader open).
pub fn configure_pragmas(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "PRAGMA busy_timeout = 5000;
         PRAGMA foreign_keys = ON;
         PRAGMA synchronous = NORMAL;",
    )?;
    Ok(())
}

/// Additive migration: ensure `reply_tokens.pin_failures` exists on databases created before
/// persistent Tier 0 PIN lockout was added.
fn ensure_reply_tokens_pin_failures_column(conn: &Connection) -> Result<()> {
    let mut stmt = conn.prepare("PRAGMA table_info(reply_tokens)")?;
    let cols: Vec<String> = stmt
        .query_map([], |r| r.get::<_, String>(1))?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    if !cols.iter().any(|c| c == "pin_failures") {
        conn.execute(
            "ALTER TABLE reply_tokens ADD COLUMN pin_failures INTEGER NOT NULL DEFAULT 0",
            [],
        )?;
    }
    Ok(())
}

/// Initialize database schema and enable WAL mode once on the writer connection.
pub fn init_schema(conn: &Connection) -> Result<()> {
    configure_pragmas(conn)?;
    conn.execute_batch("PRAGMA journal_mode = WAL;")?;
    conn.execute_batch(SCHEMA_SQL)?;
    ensure_reply_tokens_pin_failures_column(conn)?;
    Ok(())
}
