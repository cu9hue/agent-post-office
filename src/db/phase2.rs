use crate::config::{BrokerLimits, ContactEntry};
use crate::crypto::{
    compute_expiry_rfc3339, compute_proposal_hash, constant_time_eq, format_utc_rfc3339,
    generate_id, generate_token, sha256_hex, utc_now_rfc3339,
};
use crate::db::audit::append_audit_in_tx;
use crate::db::models::*;
use crate::db::{
    check_halts_in_tx, count_deliverable_for_addr, current_max_stream_seq,
    ensure_thread_participant, expire_message_cas_in_tx, find_message_by_client_id,
    insert_stream_event_in_tx, load_message, load_message_state, row_to_message,
    transition_state_cas_in_tx, Database,
};
use crate::policy::{
    format_address, is_reserved_agent_id, parse_address, validate_agent_id, validate_external_id,
    Tier,
};
use chrono::{Duration, Utc};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};

#[derive(Debug, Clone)]
pub enum BreakerDecision {
    Closed,
    HalfOpenProbe,
    Open { next_probe_at: String },
}

#[derive(Debug, Clone)]
pub struct ApprovalApproveOutcome {
    pub approval: Approval,
    pub message: Message,
    pub reply_token: Option<String>,
    pub outbox_id: Option<String>,
    pub reply_message_id: Option<String>,
}

fn finish_fast_lane_in_tx(
    conn: &Connection,
    message_id: &str,
    execution_fence: &str,
    next_state: &str,
    now: &str,
) -> Result<(), ApoError> {
    let st = load_message_state(conn, message_id)?;
    if st.state != "in_progress"
        || st.claimed_by.as_deref() != Some("fast_lane")
        || st.lease_until.as_deref().is_none_or(|until| until <= now)
        || !st
            .fence_token
            .as_deref()
            .is_some_and(|token| constant_time_eq(token, execution_fence))
    {
        return Err(ApoError::Conflict("stale Fast Lane execution lease".into()));
    }
    if !transition_state_cas_in_tx(
        conn,
        message_id,
        "in_progress",
        st.version,
        next_state,
        now,
        "fast_lane",
        Some((None, None, None)),
    )? {
        return Err(ApoError::Conflict("Fast Lane completion conflict".into()));
    }
    Ok(())
}

impl Database {
    // -------------------------------------------------------------------------
    // Phase 2a: Tier 0 Zero-Install Coworker Reply Links
    // -------------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    pub async fn send_tier0_message(
        &self,
        owner: String,
        sender_session: Session,
        sender_host: Host,
        contact_id: String,
        body: String,
        subject: Option<String>,
        thread_id: Option<String>,
        client_msg_id: Option<String>,
        ttl_secs: i64,
        hub_limits: BrokerLimits,
    ) -> Result<Tier0SendResult, ApoError> {
        self.send_tier0_message_with_usage(
            owner,
            sender_session,
            sender_host,
            contact_id,
            body,
            subject,
            thread_id,
            client_msg_id,
            ttl_secs,
            hub_limits,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn send_tier0_message_with_usage(
        &self,
        owner: String,
        sender_session: Session,
        sender_host: Host,
        contact_id: String,
        body: String,
        subject: Option<String>,
        thread_id: Option<String>,
        client_msg_id: Option<String>,
        ttl_secs: i64,
        hub_limits: BrokerLimits,
        usage: Option<TraceUsageInput>,
    ) -> Result<Tier0SendResult, ApoError> {
        if ttl_secs <= 0 {
            return Err(ApoError::BadRequest(
                "ttl_secs must be positive".to_string(),
            ));
        }
        if let Some(ref u) = usage {
            u.validate()?;
        }
        let sender_tier = Tier::parse(&sender_host.tier)?;
        let from_addr = format_address(&sender_session.agent_id, &owner);
        let to_addr = format_address("human", &contact_id);
        let client_msg_id = client_msg_id.filter(|s| !s.is_empty());

        self.write_tx_emitting(move |conn| {
            let now_dt = Utc::now();
            let now = format_utc_rfc3339(now_dt);

            conn.execute(
                "UPDATE sessions SET last_seen_at = ?1 WHERE agent_id = ?2",
                params![now, sender_session.agent_id],
            )?;

            let halt_scopes = vec![
                "global".to_string(),
                format!("agent:{}", sender_session.agent_id),
                format!("contact:{}", contact_id),
            ];
            if let Some(halt) = check_halts_in_tx(conn, &halt_scopes)? {
                return Err(ApoError::Halted {
                    scope: halt.scope,
                    reason: halt.reason,
                });
            }

            // Idempotency check
            if let Some(ref cid) = client_msg_id {
                if let Some(existing_msg) = find_message_by_client_id(conn, &owner, &from_addr, cid)?
                {
                    let state = load_message_state(conn, &existing_msg.id)?;
                    let approval = find_approval_for_message_in_tx(conn, &existing_msg.id)?;
                    let latest_seq = current_max_stream_seq(conn)?;
                    return Ok((
                        Tier0SendResult {
                            message: existing_msg,
                            state,
                            approval,
                            reply_token: None,
                            committed_event_seq: latest_seq,
                            was_duplicate: true,
                        },
                        Vec::new(),
                    ));
                }
            }

            let sender_tainted: bool = conn.query_row(
                "SELECT tainted FROM sessions WHERE agent_id = ?1",
                params![sender_session.agent_id],
                |r| Ok(r.get::<_, i64>(0)? != 0),
            )?;

            let requires_approval = sender_tier == Tier::UntrustedDev || sender_tainted;

            if requires_approval {
                let pending_approvals: i64 = conn.query_row(
                    "SELECT COUNT(*) FROM approvals WHERE decision = 'pending' AND expires_at > ?1",
                    params![now],
                    |r| r.get(0),
                )?;
                if pending_approvals >= hub_limits.max_mailbox_queue_depth {
                    return Err(ApoError::ServiceUnavailable(format!(
                        "pending approvals queue full ({}/{})",
                        pending_approvals, hub_limits.max_mailbox_queue_depth
                    )));
                }
            }

            // Create or advance thread. When `requires_approval` is true, defer marking
            // `threads.tainted = 1` and adding the external participant until approval succeeds.
            let (resolved_thread_id, thread_seq) = if let Some(ref tid) = thread_id {
                let is_part: bool = conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM thread_participants WHERE thread_id = ?1 AND participant_addr = ?2)",
                    params![tid, from_addr],
                    |r| Ok(r.get::<_, i64>(0)? != 0),
                )?;
                if !is_part {
                    return Err(ApoError::Forbidden(
                        "thread_acl_denied: sender is not a participant in requested thread"
                            .to_string(),
                    ));
                }
                let (seq, turns): (i64, i64) = conn.query_row(
                    "SELECT next_thread_seq, turn_count FROM threads WHERE thread_id = ?1",
                    params![tid],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?;
                if turns >= hub_limits.max_turn_count {
                    return Err(ApoError::Forbidden(format!(
                        "turn_count ceiling exceeded ({} >= {})",
                        turns, hub_limits.max_turn_count
                    )));
                }
                if requires_approval {
                    conn.execute(
                        "UPDATE threads SET next_thread_seq = next_thread_seq + 1, turn_count = turn_count + 1 WHERE thread_id = ?1",
                        params![tid],
                    )?;
                } else {
                    conn.execute(
                        "UPDATE threads SET next_thread_seq = next_thread_seq + 1, turn_count = turn_count + 1, tainted = 1 WHERE thread_id = ?1",
                        params![tid],
                    )?;
                    ensure_thread_participant(conn, tid, &contact_id, &to_addr)?;
                }
                (tid.clone(), seq)
            } else {
                let tid = generate_id("thr");
                let initial_tainted = if requires_approval { 0i64 } else { 1i64 };
                conn.execute(
                    "INSERT INTO threads (thread_id, origin_owner, remote_thread_id, tainted, turn_count, next_thread_seq, created_at)
                     VALUES (?1, ?2, NULL, ?3, 1, 2, ?4)",
                    params![tid, owner, initial_tainted, now],
                )?;
                ensure_thread_participant(conn, &tid, &owner, &from_addr)?;
                if !requires_approval {
                    ensure_thread_participant(conn, &tid, &contact_id, &to_addr)?;
                }
                (tid, 1)
            };

            let msg_id = generate_id("msg");
            let trace_id = generate_id("trc");
            // Keep message_state, approval, and reply_token expirations aligned.
            let expires_at = compute_expiry_rfc3339(now_dt, ttl_secs);
            let msg_expires_at = expires_at.clone();
            let link_expires_at = expires_at;

            conn.execute(
                "INSERT INTO messages (
                    id, origin_owner, remote_msg_id, client_msg_id, in_reply_to,
                    thread_id, thread_seq, trace_id, direction, from_addr, to_addr,
                    trust_tier, tainted, lane, kind, handler_name, subject, body,
                    structured_json, hop_count, received_at
                 ) VALUES (
                    ?1, ?2, NULL, ?3, NULL,
                    ?4, ?5, ?6, 'outbound', ?7, ?8,
                    'self', ?9, 'zero_install', 'tier0_question', NULL, ?10, ?11,
                    ?12, 0, ?13
                 )",
                params![
                    msg_id,
                    owner,
                    client_msg_id,
                    resolved_thread_id,
                    thread_seq,
                    trace_id,
                    from_addr,
                    to_addr,
                    if requires_approval { 1i64 } else { 0i64 },
                    subject,
                    body,
                    json!({ "contact_id": contact_id }).to_string(),
                    now
                ],
            )?;

            conn.execute(
                "INSERT INTO message_state (message_id, state, version, expires_at, claimed_by, lease_until, fence_token, updated_at)
                 VALUES (?1, 'queued', 1, ?2, NULL, NULL, NULL, ?3)",
                params![msg_id, msg_expires_at, now],
            )?;
            conn.execute(
                "INSERT INTO message_transitions (message_id, from_state, to_state, actor, ts)
                 VALUES (?1, NULL, 'queued', ?2, ?3)",
                params![msg_id, sender_session.agent_id, now],
            )?;

            let mut emitted = Vec::new();
            let (approval, reply_token) = if requires_approval {
                let ok = transition_state_cas_in_tx(
                    conn,
                    &msg_id,
                    "queued",
                    1,
                    "pending_approval",
                    &now,
                    "broker",
                    None,
                )?;
                if !ok {
                    return Err(ApoError::Conflict(
                        "failed queued->pending_approval CAS".to_string(),
                    ));
                }

                let approval_id = generate_id("apr");
                let proposal_json = json!({ "contact_id": contact_id }).to_string();
                conn.execute(
                    "INSERT INTO approvals (
                        approval_id, message_id, mode, proposal_hash, proposal_json,
                        decision, exec_state, version, decided_by, note, expires_at, created_at, decided_at
                     ) VALUES (?1, ?2, 'tier0_mint', NULL, ?3, 'pending', 'none', 1, NULL, NULL, ?4, ?5, NULL)",
                    params![approval_id, msg_id, proposal_json, link_expires_at, now],
                )?;

                let ev = insert_stream_event_in_tx(
                    conn,
                    &now,
                    "approval.requested",
                    None,
                    None,
                    &json!({
                        "approval_id": approval_id,
                        "message_id": msg_id,
                        "mode": "tier0_mint",
                        "contact_id": contact_id,
                        "from_addr": from_addr,
                    })
                    .to_string(),
                )?;
                emitted.push(ev);

                append_audit_in_tx(
                    conn,
                    &now,
                    &trace_id,
                    "tier0.approval_requested",
                    &sender_session.agent_id,
                    &json!({
                        "approval_id": approval_id,
                        "message_id": msg_id,
                        "contact_id": contact_id,
                    })
                    .to_string(),
                )?;

                let apr = load_approval_in_tx(conn, &approval_id)?;
                (Some(apr), None)
            } else {
                let ok = transition_state_cas_in_tx(
                    conn,
                    &msg_id,
                    "queued",
                    1,
                    "delivered",
                    &now,
                    "broker",
                    None,
                )?;
                if !ok {
                    return Err(ApoError::Conflict(
                        "failed queued->delivered CAS".to_string(),
                    ));
                }

                let raw_token = generate_token("rpl");
                let token_hash = sha256_hex(raw_token.as_bytes());
                conn.execute(
                    "INSERT INTO reply_tokens (token_hash, message_id, thread_id, contact_id, expires_at, consumed_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, NULL)",
                    params![token_hash, msg_id, resolved_thread_id, contact_id, link_expires_at],
                )?;

                let ev = insert_stream_event_in_tx(
                    conn,
                    &now,
                    "tier0.link_minted",
                    None,
                    None,
                    &json!({
                        "message_id": msg_id,
                        "thread_id": resolved_thread_id,
                        "contact_id": contact_id,
                        "expires_at": link_expires_at,
                    })
                    .to_string(),
                )?;
                emitted.push(ev);

                append_audit_in_tx(
                    conn,
                    &now,
                    &trace_id,
                    "tier0.link_minted",
                    &sender_session.agent_id,
                    &json!({
                        "message_id": msg_id,
                        "contact_id": contact_id,
                        "token_hash_prefix": &token_hash[..12],
                        "expires_at": link_expires_at,
                    })
                    .to_string(),
                )?;

                (None, Some(raw_token))
            };

            if let Some(ref u) = usage {
                let (_, usage_ev) = crate::db::phase3::insert_trace_usage_in_tx(
                    conn,
                    &now,
                    &trace_id,
                    Some(&msg_id),
                    &sender_session.agent_id,
                    u,
                )?;
                emitted.push(usage_ev);
            }

            let committed_seq = emitted
                .last()
                .map(|e| e.event_seq)
                .unwrap_or(current_max_stream_seq(conn)?);
            let message = load_message(conn, &msg_id)?;
            let state = load_message_state(conn, &msg_id)?;

            Ok((
                Tier0SendResult {
                    message,
                    state,
                    approval,
                    reply_token,
                    committed_event_seq: committed_seq,
                    was_duplicate: false,
                },
                emitted,
            ))
        })
        .await
    }

    /// Strictly read-only lookup for `GET /reply/:token` (prefetcher-safe).
    pub async fn lookup_reply_token_readonly(
        &self,
        token_hash: String,
    ) -> Result<Option<(ReplyTokenRecord, Message)>, ApoError> {
        self.read(move |conn| {
            let rec: Option<ReplyTokenRecord> = conn
                .query_row(
                    "SELECT token_hash, message_id, thread_id, contact_id, expires_at, consumed_at, pin_failures
                     FROM reply_tokens
                     WHERE token_hash = ?1",
                    params![token_hash],
                    |r| {
                        Ok(ReplyTokenRecord {
                            token_hash: r.get(0)?,
                            message_id: r.get(1)?,
                            thread_id: r.get(2)?,
                            contact_id: r.get(3)?,
                            expires_at: r.get(4)?,
                            consumed_at: r.get(5)?,
                            pin_failures: r.get(6)?,
                        })
                    },
                )
                .optional()?;
            let Some(rec) = rec else {
                return Ok(None);
            };
            let msg = load_message(conn, &rec.message_id)?;
            Ok(Some((rec, msg)))
        })
        .await
    }

    /// Persist a failed Tier 0 PIN verification attempt on `reply_tokens` so lockout survives restarts.
    pub async fn record_reply_token_pin_failure(
        &self,
        token_hash: String,
    ) -> Result<i64, ApoError> {
        self.write_tx(move |conn| {
            conn.execute(
                "UPDATE reply_tokens
                 SET pin_failures = pin_failures + 1
                 WHERE token_hash = ?1 AND consumed_at IS NULL",
                params![token_hash],
            )?;
            let count: Option<i64> = conn
                .query_row(
                    "SELECT pin_failures FROM reply_tokens WHERE token_hash = ?1",
                    params![token_hash],
                    |r| r.get(0),
                )
                .optional()?;
            Ok(count.unwrap_or(0))
        })
        .await
    }

    /// Atomically consume a Tier 0 reply token, insert the tainted `org_peer_human` reply,
    /// mark `threads.tainted = 1`, emit `message.deliverable` to wake Alice's agent, and audit.
    pub async fn consume_reply_token_and_record_reply(
        &self,
        owner: String,
        token_hash: String,
        reply_body: String,
        verified_actor: String,
        default_ttl_secs: i64,
    ) -> Result<Message, ApoError> {
        self.write_tx_emitting(move |conn| {
            let now_dt = Utc::now();
            let now = format_utc_rfc3339(now_dt);

            let rec: Option<ReplyTokenRecord> = conn
                .query_row(
                    "SELECT token_hash, message_id, thread_id, contact_id, expires_at, consumed_at, pin_failures
                     FROM reply_tokens
                     WHERE token_hash = ?1",
                    params![token_hash],
                    |r| {
                        Ok(ReplyTokenRecord {
                            token_hash: r.get(0)?,
                            message_id: r.get(1)?,
                            thread_id: r.get(2)?,
                            contact_id: r.get(3)?,
                            expires_at: r.get(4)?,
                            consumed_at: r.get(5)?,
                            pin_failures: r.get(6)?,
                        })
                    },
                )
                .optional()?;
            let Some(rec) = rec else {
                return Err(ApoError::NotFound("reply token not found".to_string()));
            };

            let max_pin_failures = crate::server::MAX_TIER0_PIN_FAILURES as i64;
            if rec.pin_failures >= max_pin_failures {
                return Err(ApoError::TooManyRequests(
                    "reply token locked due to repeated failed verification attempts".to_string(),
                ));
            }

            let orig = load_message(conn, &rec.message_id)?;
            let mut halt_scopes = vec![
                "global".to_string(),
                format!("contact:{}", rec.contact_id),
            ];
            if let Ok((agent_id, target_owner)) = parse_address(&orig.from_addr, &owner) {
                if target_owner == owner {
                    halt_scopes.push(format!("agent:{}", agent_id));
                }
            }
            if let Some(halt) = check_halts_in_tx(conn, &halt_scopes)? {
                return Err(ApoError::Halted {
                    scope: halt.scope,
                    reason: halt.reason,
                });
            }

            let consumed = conn.execute(
                "UPDATE reply_tokens
                 SET consumed_at = ?1, pin_failures = 0
                 WHERE token_hash = ?2
                   AND consumed_at IS NULL
                   AND expires_at > ?1
                   AND pin_failures < ?3",
                params![now, token_hash, max_pin_failures],
            )?;
            if consumed == 0 {
                return Err(ApoError::Conflict(
                    "reply token already consumed or expired".to_string(),
                ));
            }

            let orig_state = load_message_state(conn, &orig.id)?;
            if orig_state.state == "delivered" || orig_state.state == "in_progress" {
                let _ = transition_state_cas_in_tx(
                    conn,
                    &orig.id,
                    &orig_state.state,
                    orig_state.version,
                    "completed",
                    &now,
                    &verified_actor,
                    Some((None, None, None)),
                )?;
            }

            let thread_seq: i64 = conn.query_row(
                "SELECT next_thread_seq FROM threads WHERE thread_id = ?1",
                params![rec.thread_id],
                |r| r.get(0),
            )?;
            conn.execute(
                "UPDATE threads
                 SET next_thread_seq = next_thread_seq + 1,
                     turn_count = turn_count + 1,
                     tainted = 1
                 WHERE thread_id = ?1",
                params![rec.thread_id],
            )?;

            let reply_id = generate_id("msg");
            let from_addr = format_address("human", &rec.contact_id);
            let to_addr = orig.from_addr.clone();
            let expires_at = compute_expiry_rfc3339(now_dt, default_ttl_secs);

            conn.execute(
                "INSERT INTO messages (
                    id, origin_owner, remote_msg_id, client_msg_id, in_reply_to,
                    thread_id, thread_seq, trace_id, direction, from_addr, to_addr,
                    trust_tier, tainted, lane, kind, handler_name, subject, body,
                    structured_json, hop_count, received_at
                 ) VALUES (
                    ?1, ?2, NULL, NULL, ?3,
                    ?4, ?5, ?6, 'inbound', ?7, ?8,
                    'org_peer_human', 1, 'zero_install', 'reply', NULL, ?9, ?10,
                    NULL, ?11, ?12
                 )",
                params![
                    reply_id,
                    rec.contact_id,
                    orig.id,
                    rec.thread_id,
                    thread_seq,
                    orig.trace_id,
                    from_addr,
                    to_addr,
                    orig.subject,
                    reply_body,
                    orig.hop_count,
                    now
                ],
            )?;

            conn.execute(
                "INSERT INTO message_state (message_id, state, version, expires_at, claimed_by, lease_until, fence_token, updated_at)
                 VALUES (?1, 'queued', 1, ?2, NULL, NULL, NULL, ?3)",
                params![reply_id, expires_at, now],
            )?;
            conn.execute(
                "INSERT INTO message_transitions (message_id, from_state, to_state, actor, ts)
                 VALUES (?1, NULL, 'queued', ?2, ?3)",
                params![reply_id, verified_actor, now],
            )?;
            let cas_ok = transition_state_cas_in_tx(
                conn,
                &reply_id,
                "queued",
                1,
                "delivered",
                &now,
                "broker",
                None,
            )?;
            if !cas_ok {
                return Err(ApoError::Conflict(
                    "failed queued->delivered CAS on tier0 reply".to_string(),
                ));
            }

            let mut emitted = Vec::new();
            if let Ok((to_agent_id, target_owner)) = parse_address(&to_addr, &owner) {
                if target_owner == owner {
                    let target_host: Option<String> = conn
                        .query_row(
                            "SELECT s.host_id FROM sessions s
                             JOIN hosts h ON h.host_id = s.host_id
                             WHERE s.agent_id = ?1
                               AND h.revoked_at IS NULL
                               AND (h.expires_at IS NULL OR h.expires_at > ?2)",
                            params![to_agent_id, now],
                            |r| r.get(0),
                        )
                        .optional()?;
                    if let Some(host_id) = target_host {
                        let unread = count_deliverable_for_addr(conn, &to_addr, &now)?;
                        let ev = insert_stream_event_in_tx(
                            conn,
                            &now,
                            "message.deliverable",
                            Some(&host_id),
                            Some(&to_agent_id),
                            &json!({
                                "message_id": reply_id,
                                "in_reply_to": orig.id,
                                "thread_id": rec.thread_id,
                                "from_addr": from_addr,
                                "to_agent_id": to_agent_id,
                                "unread_count": unread,
                                "lane": "zero_install",
                            })
                            .to_string(),
                        )?;
                        emitted.push(ev);
                    }
                }
            }

            append_audit_in_tx(
                conn,
                &now,
                &orig.trace_id,
                "tier0.reply_received",
                &verified_actor,
                &json!({
                    "message_id": reply_id,
                    "in_reply_to": orig.id,
                    "thread_id": rec.thread_id,
                    "contact_id": rec.contact_id,
                    "tainted": true,
                    "trust_tier": "org_peer_human",
                })
                .to_string(),
            )?;

            let reply_msg = load_message(conn, &reply_id)?;
            Ok((reply_msg, emitted))
        })
        .await
    }

    // -------------------------------------------------------------------------
    // Phase 2b: Persistent Nonce Replay Cache
    // -------------------------------------------------------------------------

    /// Insert `(sender_id, nonce, expires_at)` AFTER Ed25519 signature verification.
    /// Returns `Ok(true)` if fresh; `Ok(false)` if replay (duplicate `(sender_id, nonce)`).
    pub async fn record_federation_nonce(
        &self,
        sender_id: String,
        nonce: String,
        ttl_secs: i64,
    ) -> Result<bool, ApoError> {
        self.write_tx(move |conn| {
            let now_dt = Utc::now();
            let now = format_utc_rfc3339(now_dt);
            let expires_at = compute_expiry_rfc3339(now_dt, ttl_secs);
            // Prune expired entry for this exact (sender_id, nonce) if any, then insert.
            conn.execute(
                "DELETE FROM nonces WHERE sender_id = ?1 AND nonce = ?2 AND expires_at <= ?3",
                params![sender_id, nonce, now],
            )?;
            let inserted = conn.execute(
                "INSERT OR IGNORE INTO nonces (sender_id, nonce, expires_at) VALUES (?1, ?2, ?3)",
                params![sender_id, nonce, expires_at],
            )?;
            Ok(inserted == 1)
        })
        .await
    }

    pub async fn prune_expired_nonces(&self) -> Result<usize, ApoError> {
        self.write_tx(move |conn| {
            let now = utc_now_rfc3339();
            let deleted =
                conn.execute("DELETE FROM nonces WHERE expires_at <= ?1", params![now])?;
            Ok(deleted)
        })
        .await
    }

    // -------------------------------------------------------------------------
    // Phase 2b: Sender-Scoped Reconciliation & Inbound Federation
    // -------------------------------------------------------------------------

    pub async fn find_federation_task_scoped(
        &self,
        verified_sender: String,
        remote_msg_id: String,
    ) -> Result<Option<FederationTaskStatus>, ApoError> {
        self.read(move |conn| {
            let row = conn
                .query_row(
                    "SELECT m.id, m.remote_msg_id, m.thread_id, ms.state, ms.updated_at
                     FROM messages m
                     JOIN message_state ms ON ms.message_id = m.id
                     WHERE m.origin_owner = ?1 AND m.remote_msg_id = ?2",
                    params![verified_sender, remote_msg_id],
                    |r| {
                        Ok(FederationTaskStatus {
                            task_id: r.get(0)?,
                            remote_msg_id: r.get(1)?,
                            thread_id: r.get(2)?,
                            state: r.get(3)?,
                            updated_at: r.get(4)?,
                        })
                    },
                )
                .optional()?;
            Ok(row)
        })
        .await
    }

    /// Ingest an authenticated inbound federated envelope into SQLite.
    /// Handles `(origin_owner, remote_msg_id)` idempotency, halts, thread ACLs, clamped ceilings,
    /// inbound replies to local agents, Fast Lane staging, and Ad-Hoc approvals (`human_qa` / `proposal_exec`).
    #[allow(clippy::too_many_arguments)]
    pub async fn ingest_federation_inbound(
        &self,
        local_owner: String,
        verified_sender: String,
        contact: ContactEntry,
        envelope: FederationEnvelope,
        is_fast_lane: bool,
        fast_lane_lease_secs: Option<i64>,
        hub_limits: BrokerLimits,
        default_ttl_secs: i64,
    ) -> Result<FederationInboundResult, ApoError> {
        let trust_tier = contact.effective_trust_tier().to_string();
        let max_hops = contact
            .max_hops_ceiling
            .map(|c| c.min(hub_limits.max_hop_count))
            .unwrap_or(hub_limits.max_hop_count);
        let max_turns = contact
            .max_thread_turns_ceiling
            .map(|c| c.min(hub_limits.max_turn_count))
            .unwrap_or(hub_limits.max_turn_count);
        let normalized_remote_msg_id = envelope.remote_msg_id.trim().to_string();
        validate_external_id(&normalized_remote_msg_id, "remote_msg_id")?;

        let normalized_remote_thread_id: Option<String> = envelope
            .remote_thread_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from);
        if let Some(ref rtid) = normalized_remote_thread_id {
            validate_external_id(rtid, "remote_thread_id")?;
        }

        let validated_trace_id: Option<String> = envelope
            .trace_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from);
        if let Some(ref tid) = validated_trace_id {
            validate_external_id(tid, "trace_id")?;
        }

        if let Some(hname) = envelope
            .handler_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            validate_agent_id(hname)?;
        }

        let raw_from = envelope.from_addr.trim();
        let from_local_part = if raw_from.contains('@') {
            let (agent, _) = parse_address(raw_from, &verified_sender)?;
            agent
        } else {
            raw_from.to_string()
        };
        validate_agent_id(&from_local_part)?;
        let validated_from_addr = format_address(&from_local_part, &verified_sender);
        let params_str = envelope.structured_params.as_ref().map(Value::to_string);

        self.write_tx_emitting(move |conn| {
            let now_dt = Utc::now();
            let now = format_utc_rfc3339(now_dt);
            let fl_lease_secs = fast_lane_lease_secs.unwrap_or(60).clamp(5, 3600);
            let fl_lease_until = compute_expiry_rfc3339(now_dt, fl_lease_secs);
            let check_halts = || {
                let scopes = ["global".to_string(), format!("contact:{}", verified_sender)];
                if let Some(halt) = check_halts_in_tx(conn, &scopes)? {
                    return Err(ApoError::Halted { scope: halt.scope, reason: halt.reason });
                }
                Ok(())
            };

            // 1. Idempotency check FIRST on UNIQUE(origin_owner, remote_msg_id)
            let existing: Option<Message> = conn
                .query_row(
                    "SELECT id, origin_owner, remote_msg_id, client_msg_id, in_reply_to,
                            thread_id, thread_seq, trace_id, direction, from_addr, to_addr,
                            trust_tier, tainted, lane, kind, handler_name, subject, body,
                            structured_json, hop_count, received_at
                     FROM messages
                     WHERE origin_owner = ?1 AND remote_msg_id = ?2",
                    params![verified_sender, normalized_remote_msg_id],
                    row_to_message,
                )
                .optional()?;
            if let Some(existing_msg) = existing {
                let st = load_message_state(conn, &existing_msg.id)?;
                if is_fast_lane && existing_msg.lane == "fast_lane" {
                    if st.state == "delivered"
                        || (st.state == "in_progress"
                            && st
                                .lease_until
                                .as_deref()
                                .is_some_and(|lu| lu <= now.as_str()))
                    {
                        check_halts()?;
                        if existing_msg.to_addr != format_address("fast_lane", &local_owner)
                            || existing_msg.from_addr != validated_from_addr
                            || existing_msg.kind != envelope.kind
                            || existing_msg.handler_name != envelope.handler_name
                            || existing_msg.structured_json != params_str
                            || existing_msg.subject != envelope.subject
                            || existing_msg.hop_count != envelope.hop_count
                        {
                            return Err(ApoError::Conflict(
                                "remote_msg_id already used for a different Fast Lane request".into(),
                            ));
                        }
                        let fence = generate_id("fnc");
                        let reclaimed = transition_state_cas_in_tx(
                            conn,
                            &existing_msg.id,
                            &st.state,
                            st.version,
                            "in_progress",
                            &now,
                            "fast_lane",
                            Some((
                                Some("fast_lane".to_string()),
                                Some(fl_lease_until.clone()),
                                Some(fence.clone()),
                            )),
                        )?;
                        if reclaimed {
                            return Ok((
                                FederationInboundResult {
                                    task_id: existing_msg.id.clone(),
                                    state: "in_progress".to_string(),
                                    duplicate: false,
                                    execution_fence: Some(fence),
                                    approval: None,
                                    message: existing_msg,
                                },
                                Vec::new(),
                            ));
                        }
                        return Err(ApoError::ServiceUnavailable(
                            "fast_lane_execution_in_progress".to_string(),
                        ));
                    }
                    if st.state == "in_progress" {
                        return Err(ApoError::ServiceUnavailable(
                            "fast_lane_execution_in_progress".to_string(),
                        ));
                    }
                }
                let apr = find_approval_for_message_in_tx(conn, &existing_msg.id)?;
                return Ok((
                    FederationInboundResult {
                        task_id: existing_msg.id.clone(),
                        state: st.state,
                        duplicate: true,
                        execution_fence: None,
                        approval: apr,
                        message: existing_msg,
                    },
                    Vec::new(),
                ));
            }

            // 2. Halts check (`global` and `contact:<sender>`)
            check_halts()?;

            // 3. Hop ceiling check
            let effective_hop = envelope.hop_count;
            if effective_hop < 0 || effective_hop > max_hops {
                return Err(ApoError::Forbidden(format!(
                    "hop_count ceiling exceeded ({} > {})",
                    effective_hop, max_hops
                )));
            }

            // 4. Resolve parent / existing thread (enforcing thread_participants ACL!)
            let mut parent_local_msg: Option<Message> = None;
            if let Some(ref reply_ref) = envelope.in_reply_to_remote_id {
                // `reply_ref` can be our local outbound message ID (when peer replies to us)
                // or a remote_msg_id from this sender.
                if let Ok(m) = load_message(conn, reply_ref) {
                    parent_local_msg = Some(m);
                } else {
                    parent_local_msg = conn
                        .query_row(
                            "SELECT id, origin_owner, remote_msg_id, client_msg_id, in_reply_to,
                                    thread_id, thread_seq, trace_id, direction, from_addr, to_addr,
                                    trust_tier, tainted, lane, kind, handler_name, subject, body,
                                    structured_json, hop_count, received_at
                             FROM messages
                             WHERE origin_owner = ?1 AND remote_msg_id = ?2",
                            params![verified_sender, reply_ref],
                            row_to_message,
                        )
                        .optional()?;
                }
            }

            let target_thread_id: Option<String> = if let Some(ref pm) = parent_local_msg {
                Some(pm.thread_id.clone())
            } else if let Some(ref rtid) = normalized_remote_thread_id {
                // Check if `rtid` is a local thread_id we own, OR mapped via (origin_owner, remote_thread_id)
                let local_tid: Option<String> = conn
                    .query_row(
                        "SELECT thread_id FROM threads WHERE thread_id = ?1",
                        params![rtid],
                        |r| r.get(0),
                    )
                    .optional()?;
                if local_tid.is_some() {
                    local_tid
                } else {
                    conn.query_row(
                        "SELECT thread_id FROM threads WHERE origin_owner = ?1 AND remote_thread_id = ?2",
                        params![verified_sender, rtid],
                        |r| r.get(0),
                    )
                    .optional()?
                }
            } else {
                None
            };

            let from_addr = validated_from_addr.clone();

            // Only route directly to a local agent inbox if the parent was outbound from a real
            // local agent session (never synthetic senders like human@, fast_lane@, proposal_runner@).
            let is_reply_to_local_outbound = if let Some(ref pm) = parent_local_msg {
                if pm.direction == "outbound" && pm.origin_owner == local_owner {
                    if let Ok((parent_agent, parent_owner)) =
                        parse_address(&pm.from_addr, &local_owner)
                    {
                        if parent_owner == local_owner && !is_reserved_agent_id(&parent_agent) {
                            conn.query_row(
                                "SELECT EXISTS(SELECT 1 FROM sessions WHERE agent_id = ?1)",
                                params![parent_agent],
                                |r| Ok(r.get::<_, i64>(0)? != 0),
                            )?
                        } else {
                            false
                        }
                    } else {
                        false
                    }
                } else {
                    false
                }
            } else {
                false
            };

            // Enforce queue depth ceilings before mutating threads/messages.
            if !is_fast_lane {
                if is_reply_to_local_outbound {
                    let target_addr = &parent_local_msg.as_ref().unwrap().from_addr;
                    let pending_depth = count_deliverable_for_addr(conn, target_addr, &now)?;
                    if pending_depth >= hub_limits.max_mailbox_queue_depth {
                        return Err(ApoError::ServiceUnavailable(format!(
                            "mailbox queue full for {} ({}/{})",
                            target_addr, pending_depth, hub_limits.max_mailbox_queue_depth
                        )));
                    }
                } else {
                    let pending_approvals: i64 = conn.query_row(
                        "SELECT COUNT(*) FROM approvals WHERE decision = 'pending' AND expires_at > ?1",
                        params![now],
                        |r| r.get(0),
                    )?;
                    if pending_approvals >= hub_limits.max_mailbox_queue_depth {
                        return Err(ApoError::ServiceUnavailable(format!(
                            "pending approvals queue full ({}/{})",
                            pending_approvals, hub_limits.max_mailbox_queue_depth
                        )));
                    }
                }
            }

            let (resolved_thread_id, thread_seq) = if let Some(ref tid) = target_thread_id {
                // Verify verified_sender is an authorized participant owner in this thread!
                let is_participant: bool = conn.query_row(
                    "SELECT EXISTS(
                        SELECT 1 FROM thread_participants
                        WHERE thread_id = ?1 AND participant_owner = ?2
                     )",
                    params![tid, verified_sender],
                    |r| Ok(r.get::<_, i64>(0)? != 0),
                )?;
                if !is_participant {
                    return Err(ApoError::Forbidden(
                        "thread_acl_denied: remote sender is not a participant in this thread"
                            .to_string(),
                    ));
                }
                let (seq, turn_count): (i64, i64) = conn.query_row(
                    "SELECT next_thread_seq, turn_count FROM threads WHERE thread_id = ?1",
                    params![tid],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?;
                if turn_count >= max_turns {
                    return Err(ApoError::Forbidden(format!(
                        "turn_count ceiling exceeded ({} >= {})",
                        turn_count, max_turns
                    )));
                }
                conn.execute(
                    "UPDATE threads
                     SET next_thread_seq = next_thread_seq + 1,
                         turn_count = turn_count + 1,
                         tainted = 1
                     WHERE thread_id = ?1",
                    params![tid],
                )?;
                ensure_thread_participant(conn, tid, &verified_sender, &from_addr)?;
                (tid.clone(), seq)
            } else {
                let tid = generate_id("thr");
                conn.execute(
                    "INSERT INTO threads (thread_id, origin_owner, remote_thread_id, tainted, turn_count, next_thread_seq, created_at)
                     VALUES (?1, ?2, ?3, 1, 1, 2, ?4)",
                    params![tid, verified_sender, normalized_remote_thread_id, now],
                )?;
                ensure_thread_participant(conn, &tid, &verified_sender, &from_addr)?;
                let local_part_addr = format_address("inbox", &local_owner);
                ensure_thread_participant(conn, &tid, &local_owner, &local_part_addr)?;
                (tid, 1)
            };

            let msg_id = generate_id("msg");
            let trace_id = validated_trace_id
                .clone()
                .unwrap_or_else(|| generate_id("trc"));
            let ttl_secs = envelope.ttl_seconds.unwrap_or(default_ttl_secs);
            let expires_at = compute_expiry_rfc3339(now_dt, ttl_secs);

            let (lane, body_to_store, structured_json_to_store, to_addr) = if is_fast_lane {
                // Fast Lane: strictly STRIP any freeform body!
                (
                    "fast_lane",
                    None,
                    params_str,
                    format_address("fast_lane", &local_owner),
                )
            } else if is_reply_to_local_outbound {
                let pm = parent_local_msg.as_ref().unwrap();
                let body_val = if envelope.body.is_some() {
                    envelope.body.clone()
                } else {
                    params_str.clone()
                };
                let reply_lane = if envelope.kind == "fast_lane_response" {
                    "fast_lane"
                } else {
                    "ad_hoc"
                };
                (reply_lane, body_val, params_str, pm.from_addr.clone())
            } else {
                (
                    "ad_hoc",
                    envelope.body.clone(),
                    params_str,
                    format_address("inbox", &local_owner),
                )
            };

            let in_reply_to_local_id = parent_local_msg.as_ref().map(|pm| pm.id.clone());

            conn.execute(
                "INSERT INTO messages (
                    id, origin_owner, remote_msg_id, client_msg_id, in_reply_to,
                    thread_id, thread_seq, trace_id, direction, from_addr, to_addr,
                    trust_tier, tainted, lane, kind, handler_name, subject, body,
                    structured_json, hop_count, received_at
                 ) VALUES (
                    ?1, ?2, ?3, NULL, ?4,
                    ?5, ?6, ?7, 'inbound', ?8, ?9,
                    ?10, 1, ?11, ?12, ?13, ?14, ?15,
                    ?16, ?17, ?18
                 )",
                params![
                    msg_id,
                    verified_sender,
                    normalized_remote_msg_id,
                    in_reply_to_local_id,
                    resolved_thread_id,
                    thread_seq,
                    trace_id,
                    from_addr,
                    to_addr,
                    trust_tier,
                    lane,
                    envelope.kind,
                    envelope.handler_name,
                    envelope.subject,
                    body_to_store,
                    structured_json_to_store,
                    effective_hop,
                    now
                ],
            )?;

            conn.execute(
                "INSERT INTO message_state (message_id, state, version, expires_at, claimed_by, lease_until, fence_token, updated_at)
                 VALUES (?1, 'queued', 1, ?2, NULL, NULL, NULL, ?3)",
                params![msg_id, expires_at, now],
            )?;
            conn.execute(
                "INSERT INTO message_transitions (message_id, from_state, to_state, actor, ts)
                 VALUES (?1, NULL, 'queued', ?2, ?3)",
                params![msg_id, verified_sender, now],
            )?;

            let mut emitted = Vec::new();
            let mut created_approval = None;

            if is_fast_lane {
                let claimed = transition_state_cas_in_tx(
                    conn,
                    &msg_id,
                    "queued",
                    1,
                    "in_progress",
                    &now,
                    "fast_lane",
                    Some((
                        Some("fast_lane".to_string()),
                        Some(fl_lease_until),
                        Some(generate_id("fnc")),
                    )),
                )?;
                if !claimed {
                    return Err(ApoError::Conflict("Fast Lane claim failed".into()));
                }
                append_audit_in_tx(
                    conn,
                    &now,
                    &trace_id,
                    "federation.fast_lane_received",
                    &verified_sender,
                    &json!({
                        "message_id": msg_id,
                        "remote_msg_id": normalized_remote_msg_id,
                        "handler_name": envelope.handler_name,
                    })
                    .to_string(),
                )?;
            } else if is_reply_to_local_outbound {
                transition_state_cas_in_tx(
                    conn,
                    &msg_id,
                    "queued",
                    1,
                    "delivered",
                    &now,
                    "broker",
                    None,
                )?;
                if let Ok((to_agent_id, target_owner)) = parse_address(&to_addr, &local_owner) {
                    if target_owner == local_owner {
                        let target_host: Option<String> = conn
                            .query_row(
                                "SELECT s.host_id FROM sessions s
                                 JOIN hosts h ON h.host_id = s.host_id
                                 WHERE s.agent_id = ?1
                                   AND h.revoked_at IS NULL
                                   AND (h.expires_at IS NULL OR h.expires_at > ?2)",
                                params![to_agent_id, now],
                                |r| r.get(0),
                            )
                            .optional()?;
                        if let Some(host_id) = target_host {
                            let unread = count_deliverable_for_addr(conn, &to_addr, &now)?;
                            let ev = insert_stream_event_in_tx(
                                conn,
                                &now,
                                "message.deliverable",
                                Some(&host_id),
                                Some(&to_agent_id),
                                &json!({
                                    "message_id": msg_id,
                                    "in_reply_to": in_reply_to_local_id,
                                    "thread_id": resolved_thread_id,
                                    "from_addr": from_addr,
                                    "to_agent_id": to_agent_id,
                                    "unread_count": unread,
                                    "lane": lane,
                                })
                                .to_string(),
                            )?;
                            emitted.push(ev);
                        }
                    }
                }
                append_audit_in_tx(
                    conn,
                    &now,
                    &trace_id,
                    "federation.reply_received",
                    &verified_sender,
                    &json!({
                        "message_id": msg_id,
                        "remote_msg_id": normalized_remote_msg_id,
                        "in_reply_to": in_reply_to_local_id,
                        "tainted": true,
                    })
                    .to_string(),
                )?;
            } else {
                // Ad-Hoc Lane -> pending_approval (`human_qa` or `proposal_exec`)
                transition_state_cas_in_tx(
                    conn,
                    &msg_id,
                    "queued",
                    1,
                    "pending_approval",
                    &now,
                    "broker",
                    None,
                )?;

                let approval_id = generate_id("apr");
                let (mode, proposal_hash, proposal_json) = if let Some(ref prop) = envelope.proposal
                {
                    let hash = compute_proposal_hash(
                        &approval_id,
                        &msg_id,
                        &prop.tool,
                        &prop.args,
                        &expires_at,
                    );
                    let pjson = serde_json::to_string(prop).unwrap_or_else(|_| "{}".to_string());
                    ("proposal_exec", Some(hash), Some(pjson))
                } else {
                    ("human_qa", None, None)
                };

                conn.execute(
                    "INSERT INTO approvals (
                        approval_id, message_id, mode, proposal_hash, proposal_json,
                        decision, exec_state, version, decided_by, note, expires_at, created_at, decided_at
                     ) VALUES (?1, ?2, ?3, ?4, ?5, 'pending', 'none', 1, NULL, NULL, ?6, ?7, NULL)",
                    params![
                        approval_id,
                        msg_id,
                        mode,
                        proposal_hash,
                        proposal_json,
                        expires_at,
                        now
                    ],
                )?;

                let ev = insert_stream_event_in_tx(
                    conn,
                    &now,
                    "approval.requested",
                    None,
                    None,
                    &json!({
                        "approval_id": approval_id,
                        "message_id": msg_id,
                        "mode": mode,
                        "from_addr": from_addr,
                        "origin_owner": verified_sender,
                    })
                    .to_string(),
                )?;
                emitted.push(ev);

                append_audit_in_tx(
                    conn,
                    &now,
                    &trace_id,
                    "federation.ad_hoc_received",
                    &verified_sender,
                    &json!({
                        "message_id": msg_id,
                        "remote_msg_id": normalized_remote_msg_id,
                        "approval_id": approval_id,
                        "mode": mode,
                        "proposal_hash": proposal_hash,
                    })
                    .to_string(),
                )?;

                created_approval = Some(load_approval_in_tx(conn, &approval_id)?);
            }

            let msg = load_message(conn, &msg_id)?;
            let st = load_message_state(conn, &msg_id)?;
            Ok((
                FederationInboundResult {
                    task_id: msg_id,
                    state: st.state,
                    duplicate: false,
                    execution_fence: st.fence_token,
                    approval: created_approval,
                    message: msg,
                },
                emitted,
            ))
        })
        .await
    }

    /// Complete a Fast Lane execution: mark inbound completed, commit outbound reply + outbox row
    /// atomically, emit `fast_lane.executed` control-plane event, and log to `audit_events`.
    pub async fn complete_fast_lane_execution(
        &self,
        local_owner: String,
        inbound_msg_id: String,
        execution_fence: String,
        output_val: Value,
        default_ttl_secs: i64,
    ) -> Result<(Message, String /* outbox_id */), ApoError> {
        self.write_tx_emitting(move |conn| {
            let now_dt = Utc::now();
            let now = format_utc_rfc3339(now_dt);
            let inbound = load_message(conn, &inbound_msg_id)?;
            finish_fast_lane_in_tx(conn, &inbound_msg_id, &execution_fence, "completed", &now)?;
            let contact_id = &inbound.origin_owner;
            let handler_name = &inbound.handler_name;

            let thread_seq: i64 = conn.query_row(
                "SELECT next_thread_seq FROM threads WHERE thread_id = ?1",
                params![inbound.thread_id],
                |r| r.get(0),
            )?;
            conn.execute(
                "UPDATE threads SET next_thread_seq = next_thread_seq + 1, turn_count = turn_count + 1 WHERE thread_id = ?1",
                params![inbound.thread_id],
            )?;

            let reply_id = generate_id("msg");
            let from_addr = format_address("fast_lane", &local_owner);
            let to_addr = inbound.from_addr.clone();
            let expires_at = compute_expiry_rfc3339(now_dt, default_ttl_secs);
            let output_str = serde_json::to_string(&output_val).unwrap_or_else(|_| "{}".to_string());

            conn.execute(
                "INSERT INTO messages (
                    id, origin_owner, remote_msg_id, client_msg_id, in_reply_to,
                    thread_id, thread_seq, trace_id, direction, from_addr, to_addr,
                    trust_tier, tainted, lane, kind, handler_name, subject, body,
                    structured_json, hop_count, received_at
                 ) VALUES (
                    ?1, ?2, NULL, NULL, ?3,
                    ?4, ?5, ?6, 'outbound', ?7, ?8,
                    'self', 1, 'fast_lane', 'fast_lane_response', ?9, ?10, NULL,
                    ?11, ?12, ?13
                 )",
                params![
                    reply_id,
                    local_owner,
                    inbound.id,
                    inbound.thread_id,
                    thread_seq,
                    inbound.trace_id,
                    from_addr,
                    to_addr,
                    handler_name,
                    inbound.subject,
                    output_str,
                    inbound.hop_count,
                    now
                ],
            )?;

            conn.execute(
                "INSERT INTO message_state (message_id, state, version, expires_at, claimed_by, lease_until, fence_token, updated_at)
                 VALUES (?1, 'queued', 1, ?2, NULL, NULL, NULL, ?3)",
                params![reply_id, expires_at, now],
            )?;
            conn.execute(
                "INSERT INTO message_transitions (message_id, from_state, to_state, actor, ts)
                 VALUES (?1, NULL, 'queued', 'fast_lane', ?2)",
                params![reply_id, now],
            )?;

            let outbox_id = generate_id("obx");
            conn.execute(
                "INSERT INTO outbox (id, message_id, sender_agent_id, contact_id, attempt, next_retry_at, locked_until, expires_at, status, dlq_reason)
                 VALUES (?1, ?2, 'fast_lane', ?3, 0, ?4, NULL, ?5, 'pending', NULL)",
                params![outbox_id, reply_id, contact_id, now, expires_at],
            )?;

            let ev = insert_stream_event_in_tx(
                conn,
                &now,
                "fast_lane.executed",
                None,
                None,
                &json!({
                    "inbound_message_id": inbound.id,
                    "reply_message_id": reply_id,
                    "outbox_id": outbox_id,
                    "contact_id": contact_id,
                    "handler_name": handler_name,
                })
                .to_string(),
            )?;

            append_audit_in_tx(
                conn,
                &now,
                &inbound.trace_id,
                "fast_lane.executed",
                "fast_lane",
                &json!({
                    "inbound_message_id": inbound.id,
                    "reply_message_id": reply_id,
                    "outbox_id": outbox_id,
                    "contact_id": contact_id,
                    "handler_name": handler_name,
                })
                .to_string(),
            )?;

            let reply_msg = load_message(conn, &reply_id)?;
            Ok(((reply_msg, outbox_id), vec![ev]))
        })
        .await
    }

    pub async fn fail_fast_lane_execution(
        &self,
        inbound_msg_id: String,
        execution_fence: String,
        error_msg: String,
        retryable: bool,
    ) -> Result<(), ApoError> {
        self.write_tx(move |conn| {
            let now = utc_now_rfc3339();
            let inbound = load_message(conn, &inbound_msg_id)?;
            let next_state = if retryable { "delivered" } else { "rejected" };
            finish_fast_lane_in_tx(conn, &inbound_msg_id, &execution_fence, next_state, &now)?;
            append_audit_in_tx(
                conn,
                &now,
                &inbound.trace_id,
                "fast_lane.failed",
                "fast_lane",
                &json!({
                    "inbound_message_id": inbound.id,
                    "handler_name": inbound.handler_name,
                    "error": error_msg,
                    "retryable": retryable,
                })
                .to_string(),
            )?;
            Ok(())
        })
        .await
    }

    // -------------------------------------------------------------------------
    // Phase 2b: Outbound Federated Send & Reply Release
    // -------------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    pub async fn send_outbound_federated(
        &self,
        owner: String,
        sender_session: Session,
        sender_host: Host,
        contact_id: String,
        to_alias: String,
        contact: ContactEntry,
        body: Option<String>,
        subject: Option<String>,
        kind: String,
        handler_name: Option<String>,
        structured_json: Option<String>,
        thread_id: Option<String>,
        client_msg_id: Option<String>,
        ttl_secs: i64,
        hub_limits: BrokerLimits,
    ) -> Result<OutboundFederatedResult, ApoError> {
        self.send_outbound_federated_with_usage(
            owner,
            sender_session,
            sender_host,
            contact_id,
            to_alias,
            contact,
            body,
            subject,
            kind,
            handler_name,
            structured_json,
            thread_id,
            client_msg_id,
            ttl_secs,
            hub_limits,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn send_outbound_federated_with_usage(
        &self,
        owner: String,
        sender_session: Session,
        sender_host: Host,
        contact_id: String,
        to_alias: String,
        contact: ContactEntry,
        body: Option<String>,
        subject: Option<String>,
        kind: String,
        handler_name: Option<String>,
        structured_json: Option<String>,
        thread_id: Option<String>,
        client_msg_id: Option<String>,
        ttl_secs: i64,
        hub_limits: BrokerLimits,
        usage: Option<TraceUsageInput>,
    ) -> Result<OutboundFederatedResult, ApoError> {
        if ttl_secs <= 0 {
            return Err(ApoError::BadRequest(
                "ttl_secs must be positive".to_string(),
            ));
        }
        if let Some(ref u) = usage {
            u.validate()?;
        }
        let sender_tier = Tier::parse(&sender_host.tier)?;
        if !sender_tier.can_send_external_by_default() {
            return Err(ApoError::Forbidden(
                "external_send_denied: untrusted_dev cannot send external federated messages"
                    .to_string(),
            ));
        }
        let from_addr = format_address(&sender_session.agent_id, &owner);
        let to_addr = format_address(&to_alias, &contact_id);
        let client_msg_id = client_msg_id.filter(|s| !s.is_empty());
        let max_hops = contact
            .max_hops_ceiling
            .map(|c| c.min(hub_limits.max_hop_count))
            .unwrap_or(hub_limits.max_hop_count);
        let max_turns = contact
            .max_thread_turns_ceiling
            .map(|c| c.min(hub_limits.max_turn_count))
            .unwrap_or(hub_limits.max_turn_count);

        self.write_tx_emitting(move |conn| {
            let now_dt = Utc::now();
            let now = format_utc_rfc3339(now_dt);

            conn.execute(
                "UPDATE sessions SET last_seen_at = ?1 WHERE agent_id = ?2",
                params![now, sender_session.agent_id],
            )?;

            let sender_tainted: bool = conn.query_row(
                "SELECT tainted FROM sessions WHERE agent_id = ?1",
                params![sender_session.agent_id],
                |r| Ok(r.get::<_, i64>(0)? != 0),
            )?;
            if sender_tainted {
                return Err(ApoError::Forbidden(
                    "tainted_session_denied: sticky-tainted privileged_ops session cannot send external messages"
                        .to_string(),
                ));
            }

            let halt_scopes = vec![
                "global".to_string(),
                format!("agent:{}", sender_session.agent_id),
                format!("contact:{}", contact_id),
            ];
            if let Some(halt) = check_halts_in_tx(conn, &halt_scopes)? {
                return Err(ApoError::Halted {
                    scope: halt.scope,
                    reason: halt.reason,
                });
            }

            if let Some(ref cid) = client_msg_id {
                if let Some(existing_msg) = find_message_by_client_id(conn, &owner, &from_addr, cid)?
                {
                    let state = load_message_state(conn, &existing_msg.id)?;
                    let obx_id: Option<String> = conn
                        .query_row(
                            "SELECT id FROM outbox WHERE message_id = ?1 LIMIT 1",
                            params![existing_msg.id],
                            |r| r.get(0),
                        )
                        .optional()?;
                    let latest_seq = current_max_stream_seq(conn)?;
                    return Ok((
                        OutboundFederatedResult {
                            message: existing_msg,
                            state,
                            outbox_id: obx_id,
                            approval: None,
                            committed_event_seq: latest_seq,
                            was_duplicate: true,
                        },
                        Vec::new(),
                    ));
                }
            }

            let pending_outbox: i64 = conn.query_row(
                "SELECT COUNT(*) FROM outbox WHERE status = 'pending' AND contact_id = ?1",
                params![contact_id],
                |r| r.get(0),
            )?;
            if pending_outbox >= hub_limits.max_mailbox_queue_depth {
                return Err(ApoError::ServiceUnavailable(format!(
                    "outbox queue full for contact {} ({}/{})",
                    contact_id, pending_outbox, hub_limits.max_mailbox_queue_depth
                )));
            }

            let (resolved_thread_id, thread_seq, msg_tainted, effective_hop) =
                if let Some(ref tid) = thread_id {
                    let is_part: bool = conn.query_row(
                        "SELECT EXISTS(SELECT 1 FROM thread_participants WHERE thread_id = ?1 AND participant_addr = ?2)",
                        params![tid, from_addr],
                        |r| Ok(r.get::<_, i64>(0)? != 0),
                    )?;
                    if !is_part {
                        return Err(ApoError::Forbidden(
                            "thread_acl_denied: sender is not a participant in requested thread"
                                .to_string(),
                        ));
                    }
                    let (seq, turns, t_tainted): (i64, i64, bool) = conn.query_row(
                        "SELECT next_thread_seq, turn_count, tainted FROM threads WHERE thread_id = ?1",
                        params![tid],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get::<_, i64>(2)? != 0)),
                    )?;
                    if turns >= max_turns {
                        return Err(ApoError::Forbidden(format!(
                            "turn_count ceiling exceeded ({} >= {})",
                            turns, max_turns
                        )));
                    }
                    let existing_hop: i64 = conn.query_row(
                        "SELECT COALESCE(MAX(hop_count), 0) FROM messages WHERE thread_id = ?1",
                        params![tid],
                        |r| r.get(0),
                    )?;
                    let next_hop = existing_hop.saturating_add(1);
                    if next_hop > max_hops {
                        return Err(ApoError::Forbidden(format!(
                            "hop_count ceiling exceeded ({} > {})",
                            next_hop, max_hops
                        )));
                    }
                    conn.execute(
                        "UPDATE threads SET next_thread_seq = next_thread_seq + 1, turn_count = turn_count + 1 WHERE thread_id = ?1",
                        params![tid],
                    )?;
                    ensure_thread_participant(conn, tid, &contact_id, &to_addr)?;
                    (tid.clone(), seq, t_tainted, next_hop)
                } else {
                    let tid = generate_id("thr");
                    conn.execute(
                        "INSERT INTO threads (thread_id, origin_owner, remote_thread_id, tainted, turn_count, next_thread_seq, created_at)
                         VALUES (?1, ?2, NULL, 0, 1, 2, ?3)",
                        params![tid, owner, now],
                    )?;
                    ensure_thread_participant(conn, &tid, &owner, &from_addr)?;
                    ensure_thread_participant(conn, &tid, &contact_id, &to_addr)?;
                    (tid, 1, false, 0)
                };

            let msg_id = generate_id("msg");
            let trace_id = generate_id("trc");
            let expires_at = compute_expiry_rfc3339(now_dt, ttl_secs);
            let lane = if handler_name.is_some() {
                "fast_lane"
            } else {
                "ad_hoc"
            };
            let stored_body = if handler_name.is_some() { None } else { body };

            conn.execute(
                "INSERT INTO messages (
                    id, origin_owner, remote_msg_id, client_msg_id, in_reply_to,
                    thread_id, thread_seq, trace_id, direction, from_addr, to_addr,
                    trust_tier, tainted, lane, kind, handler_name, subject, body,
                    structured_json, hop_count, received_at
                 ) VALUES (
                    ?1, ?2, NULL, ?3, NULL,
                    ?4, ?5, ?6, 'outbound', ?7, ?8,
                    'self', ?9, ?10, ?11, ?12, ?13, ?14,
                    ?15, ?16, ?17
                 )",
                params![
                    msg_id,
                    owner,
                    client_msg_id,
                    resolved_thread_id,
                    thread_seq,
                    trace_id,
                    from_addr,
                    to_addr,
                    if msg_tainted { 1i64 } else { 0i64 },
                    lane,
                    kind,
                    handler_name,
                    subject,
                    stored_body,
                    structured_json,
                    effective_hop,
                    now
                ],
            )?;

            conn.execute(
                "INSERT INTO message_state (message_id, state, version, expires_at, claimed_by, lease_until, fence_token, updated_at)
                 VALUES (?1, 'queued', 1, ?2, NULL, NULL, NULL, ?3)",
                params![msg_id, expires_at, now],
            )?;
            conn.execute(
                "INSERT INTO message_transitions (message_id, from_state, to_state, actor, ts)
                 VALUES (?1, NULL, 'queued', ?2, ?3)",
                params![msg_id, sender_session.agent_id, now],
            )?;

            // Commit atomically to `outbox` in the SAME write_tx (storing contact_id, never stale URL!)
            let outbox_id = generate_id("obx");
            conn.execute(
                "INSERT INTO outbox (id, message_id, sender_agent_id, contact_id, attempt, next_retry_at, locked_until, expires_at, status, dlq_reason)
                 VALUES (?1, ?2, ?3, ?4, 0, ?5, NULL, ?6, 'pending', NULL)",
                params![
                    outbox_id,
                    msg_id,
                    sender_session.agent_id,
                    contact_id,
                    now,
                    expires_at
                ],
            )?;

            let ev = insert_stream_event_in_tx(
                conn,
                &now,
                "outbox.enqueued",
                None,
                None,
                &json!({
                    "outbox_id": outbox_id,
                    "message_id": msg_id,
                    "contact_id": contact_id,
                    "lane": lane,
                })
                .to_string(),
            )?;

            append_audit_in_tx(
                conn,
                &now,
                &trace_id,
                "federation.outbound_enqueued",
                &sender_session.agent_id,
                &json!({
                    "message_id": msg_id,
                    "outbox_id": outbox_id,
                    "contact_id": contact_id,
                    "lane": lane,
                    "handler_name": handler_name,
                })
                .to_string(),
            )?;

            let mut emitted = vec![ev];
            if let Some(ref u) = usage {
                let (_, usage_ev) = crate::db::phase3::insert_trace_usage_in_tx(
                    conn,
                    &now,
                    &trace_id,
                    Some(&msg_id),
                    &sender_session.agent_id,
                    u,
                )?;
                emitted.push(usage_ev);
            }

            let committed_event_seq = emitted.last().map(|e| e.event_seq).unwrap_or(0);
            let message = load_message(conn, &msg_id)?;
            let state = load_message_state(conn, &msg_id)?;
            Ok((
                OutboundFederatedResult {
                    message,
                    state,
                    outbox_id: Some(outbox_id),
                    approval: None,
                    committed_event_seq,
                    was_duplicate: false,
                },
                emitted,
            ))
        })
        .await
    }

    /// Create a `reply_release` approval when a local agent drafts a reply to an external federated
    /// contact on a tainted thread (cannot bypass human approval per RFC §7.2).
    #[allow(clippy::too_many_arguments)]
    pub async fn queue_federated_reply_release(
        &self,
        owner: String,
        sender_session: Session,
        in_reply_to: String,
        contact_id: String,
        body: String,
        client_msg_id: Option<String>,
        fence_token: Option<String>,
        ttl_secs: i64,
        hub_limits: BrokerLimits,
    ) -> Result<OutboundFederatedResult, ApoError> {
        self.queue_federated_reply_release_with_usage(
            owner,
            sender_session,
            in_reply_to,
            contact_id,
            body,
            client_msg_id,
            fence_token,
            ttl_secs,
            hub_limits,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn queue_federated_reply_release_with_usage(
        &self,
        owner: String,
        sender_session: Session,
        in_reply_to: String,
        contact_id: String,
        body: String,
        client_msg_id: Option<String>,
        fence_token: Option<String>,
        ttl_secs: i64,
        hub_limits: BrokerLimits,
        usage: Option<TraceUsageInput>,
    ) -> Result<OutboundFederatedResult, ApoError> {
        if ttl_secs <= 0 {
            return Err(ApoError::BadRequest(
                "ttl_secs must be positive".to_string(),
            ));
        }
        if let Some(ref u) = usage {
            u.validate()?;
        }
        let from_addr = format_address(&sender_session.agent_id, &owner);
        let client_msg_id = client_msg_id.filter(|s| !s.is_empty());

        enum ReplyReleaseOutcome {
            Queued(Box<OutboundFederatedResult>),
            ParentExpired,
        }

        let outcome = self
            .write_tx_emitting(move |conn| {
                let now_dt = Utc::now();
                let now = format_utc_rfc3339(now_dt);

                conn.execute(
                    "UPDATE sessions SET last_seen_at = ?1 WHERE agent_id = ?2",
                    params![now, sender_session.agent_id],
                )?;

                if let Some(ref cid) = client_msg_id {
                    if let Some(existing_msg) =
                        find_message_by_client_id(conn, &owner, &from_addr, cid)?
                    {
                        let state = load_message_state(conn, &existing_msg.id)?;
                        let apr = find_approval_for_message_in_tx(conn, &existing_msg.id)?;
                        let latest_seq = current_max_stream_seq(conn)?;
                        return Ok((
                            ReplyReleaseOutcome::Queued(Box::new(OutboundFederatedResult {
                                message: existing_msg,
                                state,
                                outbox_id: None,
                                approval: apr,
                                committed_event_seq: latest_seq,
                                was_duplicate: true,
                            })),
                            Vec::new(),
                        ));
                    }
                }

                let halt_scopes = vec![
                    "global".to_string(),
                    format!("agent:{}", sender_session.agent_id),
                    format!("contact:{}", contact_id),
                ];
                if let Some(halt) = check_halts_in_tx(conn, &halt_scopes)? {
                    return Err(ApoError::Halted {
                        scope: halt.scope,
                        reason: halt.reason,
                    });
                }

                let parent = load_message(conn, &in_reply_to).map_err(|_| {
                    ApoError::NotFound(format!("parent message not found: {}", in_reply_to))
                })?;

                // Caller MUST be either parent.from_addr or parent.to_addr AND a participant in the thread.
                if parent.from_addr != from_addr && parent.to_addr != from_addr {
                    return Err(ApoError::Forbidden(
                        "reply_denied: caller is neither sender nor recipient of parent message"
                            .to_string(),
                    ));
                }
                let is_part: bool = conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM thread_participants WHERE thread_id = ?1 AND participant_addr = ?2)",
                    params![parent.thread_id, from_addr],
                    |r| Ok(r.get::<_, i64>(0)? != 0),
                )?;
                if !is_part {
                    return Err(ApoError::Forbidden(
                        "thread_acl_denied: caller is not a participant in parent thread"
                            .to_string(),
                    ));
                }

                if parent.hop_count > hub_limits.max_hop_count {
                    return Err(ApoError::Forbidden(format!(
                        "hop_count ceiling exceeded ({} > {})",
                        parent.hop_count, hub_limits.max_hop_count
                    )));
                }

                let (seq, turns): (i64, i64) = conn.query_row(
                    "SELECT next_thread_seq, turn_count FROM threads WHERE thread_id = ?1",
                    params![parent.thread_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?;
                if turns >= hub_limits.max_turn_count {
                    return Err(ApoError::Forbidden(format!(
                        "turn_count ceiling exceeded ({} >= {})",
                        turns, hub_limits.max_turn_count
                    )));
                }

                let pending_approvals: i64 = conn.query_row(
                    "SELECT COUNT(*) FROM approvals WHERE decision = 'pending' AND expires_at > ?1",
                    params![now],
                    |r| r.get(0),
                )?;
                if pending_approvals >= hub_limits.max_mailbox_queue_depth {
                    return Err(ApoError::ServiceUnavailable(format!(
                        "pending approvals queue full ({}/{})",
                        pending_approvals, hub_limits.max_mailbox_queue_depth
                    )));
                }

                // Auto-ack parent message if caller is its recipient (matching Database::reply_message).
                let mut emitted = Vec::new();
                if fence_token.is_some() && parent.to_addr != from_addr {
                    return Err(ApoError::Conflict("no recipient lease for this reply".into()));
                }
                if parent.to_addr == from_addr {
                    let parent_state = load_message_state(conn, &parent.id)?;
                    if fence_token.is_some() && parent_state.state != "in_progress" {
                        return Err(ApoError::Conflict("stale fence_token on reply_message".into()));
                    }
                    if let Some(ref exp) = parent_state.expires_at {
                        if exp.as_str() <= now.as_str()
                            && !matches!(
                                parent_state.state.as_str(),
                                "completed" | "rejected" | "expired"
                            )
                        {
                            let (_, exp_ev) = expire_message_cas_in_tx(
                                conn,
                                &parent.id,
                                &now,
                                "broker",
                                Some(&owner),
                            )?;
                            if let Some(ev) = exp_ev {
                                emitted.push(ev);
                            }
                            return Ok((ReplyReleaseOutcome::ParentExpired, emitted));
                        }
                    }

                    if parent_state.state == "in_progress" {
                        if parent_state.claimed_by.as_deref()
                            != Some(sender_session.agent_id.as_str())
                        {
                            return Err(ApoError::Conflict(
                                "lease held by a different agent".to_string(),
                            ));
                        }
                        if let Some(ref expected_fence) = parent_state.fence_token {
                            let Some(ref provided_fence) = fence_token else {
                                return Err(ApoError::Conflict(
                                    "missing fence_token for leased parent message".to_string(),
                                ));
                            };
                            if !constant_time_eq(expected_fence, provided_fence) {
                                return Err(ApoError::Conflict(
                                    "stale fence_token on reply_message auto-ack".to_string(),
                                ));
                            }
                        }
                        if let Some(ref lu) = parent_state.lease_until {
                            if lu.as_str() <= now.as_str() {
                                return Err(ApoError::Conflict(
                                    "delivery lease expired before reply_message".to_string(),
                                ));
                            }
                        }
                        let acked = transition_state_cas_in_tx(
                            conn,
                            &parent.id,
                            "in_progress",
                            parent_state.version,
                            "completed",
                            &now,
                            &sender_session.agent_id,
                            Some((None, None, None)),
                        )?;
                        if !acked {
                            return Err(ApoError::Conflict(
                                "CAS conflict auto-acking parent message".to_string(),
                            ));
                        }
                    } else if parent_state.state == "delivered" {
                        let acked = transition_state_cas_in_tx(
                            conn,
                            &parent.id,
                            "delivered",
                            parent_state.version,
                            "completed",
                            &now,
                            &sender_session.agent_id,
                            Some((None, None, None)),
                        )?;
                        if !acked {
                            return Err(ApoError::Conflict(
                                "CAS conflict auto-acking delivered parent message".to_string(),
                            ));
                        }
                    }
                }

                let to_addr = if parent.from_addr == from_addr {
                    parent.to_addr.clone()
                } else {
                    parent.from_addr.clone()
                };
                conn.execute(
                    "UPDATE threads SET next_thread_seq = next_thread_seq + 1, turn_count = turn_count + 1, tainted = 1 WHERE thread_id = ?1",
                    params![parent.thread_id],
                )?;

                let msg_id = generate_id("msg");
                let expires_at = compute_expiry_rfc3339(now_dt, ttl_secs);
                conn.execute(
                    "INSERT INTO messages (
                        id, origin_owner, remote_msg_id, client_msg_id, in_reply_to,
                        thread_id, thread_seq, trace_id, direction, from_addr, to_addr,
                        trust_tier, tainted, lane, kind, handler_name, subject, body,
                        structured_json, hop_count, received_at
                     ) VALUES (
                        ?1, ?2, NULL, ?3, ?4,
                        ?5, ?6, ?7, 'outbound', ?8, ?9,
                        'self', 1, 'ad_hoc', 'reply', NULL, ?10, ?11,
                        ?12, ?13, ?14
                     )",
                    params![
                        msg_id,
                        owner,
                        client_msg_id,
                        parent.id,
                        parent.thread_id,
                        seq,
                        parent.trace_id,
                        from_addr,
                        to_addr,
                        parent.subject,
                        body,
                        json!({ "contact_id": contact_id }).to_string(),
                        parent.hop_count,
                        now
                    ],
                )?;

                conn.execute(
                    "INSERT INTO message_state (message_id, state, version, expires_at, claimed_by, lease_until, fence_token, updated_at)
                     VALUES (?1, 'queued', 1, ?2, NULL, NULL, NULL, ?3)",
                    params![msg_id, expires_at, now],
                )?;
                conn.execute(
                    "INSERT INTO message_transitions (message_id, from_state, to_state, actor, ts)
                     VALUES (?1, NULL, 'queued', ?2, ?3)",
                    params![msg_id, sender_session.agent_id, now],
                )?;
                let cas_ok = transition_state_cas_in_tx(
                    conn,
                    &msg_id,
                    "queued",
                    1,
                    "pending_approval",
                    &now,
                    "broker",
                    None,
                )?;
                if !cas_ok {
                    return Err(ApoError::Conflict(
                        "failed queued->pending_approval CAS on reply_release".to_string(),
                    ));
                }

                let approval_id = generate_id("apr");
                conn.execute(
                    "INSERT INTO approvals (
                        approval_id, message_id, mode, proposal_hash, proposal_json,
                        decision, exec_state, version, decided_by, note, expires_at, created_at, decided_at
                     ) VALUES (?1, ?2, 'reply_release', NULL, ?3, 'pending', 'none', 1, NULL, NULL, ?4, ?5, NULL)",
                    params![
                        approval_id,
                        msg_id,
                        json!({ "contact_id": contact_id }).to_string(),
                        expires_at,
                        now
                    ],
                )?;

                let ev = insert_stream_event_in_tx(
                    conn,
                    &now,
                    "approval.requested",
                    None,
                    None,
                    &json!({
                        "approval_id": approval_id,
                        "message_id": msg_id,
                        "mode": "reply_release",
                        "contact_id": contact_id,
                    })
                    .to_string(),
                )?;
                let committed_event_seq = ev.event_seq;
                emitted.push(ev);

                append_audit_in_tx(
                    conn,
                    &now,
                    &parent.trace_id,
                    "reply_release.requested",
                    &sender_session.agent_id,
                    &json!({
                        "approval_id": approval_id,
                        "message_id": msg_id,
                        "contact_id": contact_id,
                    })
                    .to_string(),
                )?;

                let mut committed_event_seq = committed_event_seq;
                if let Some(ref u) = usage {
                    let (_, usage_ev) = crate::db::phase3::insert_trace_usage_in_tx(
                        conn,
                        &now,
                        &parent.trace_id,
                        Some(&msg_id),
                        &sender_session.agent_id,
                        u,
                    )?;
                    committed_event_seq = usage_ev.event_seq;
                    emitted.push(usage_ev);
                }

                let msg = load_message(conn, &msg_id)?;
                let st = load_message_state(conn, &msg_id)?;
                let apr = load_approval_in_tx(conn, &approval_id)?;
                Ok((
                    ReplyReleaseOutcome::Queued(Box::new(OutboundFederatedResult {
                        message: msg,
                        state: st,
                        outbox_id: None,
                        approval: Some(apr),
                        committed_event_seq,
                        was_duplicate: false,
                    })),
                    emitted,
                ))
            })
            .await?;

        match outcome {
            ReplyReleaseOutcome::Queued(res) => Ok(*res),
            ReplyReleaseOutcome::ParentExpired => Err(ApoError::Conflict(
                "parent message has expired".to_string(),
            )),
        }
    }

    // -------------------------------------------------------------------------
    // Phase 2b: Outbox Dispatcher & Circuit Breakers
    // -------------------------------------------------------------------------

    /// Claim due `pending` outbox rows inside `BEGIN IMMEDIATE` with `locked_until`.
    pub async fn claim_due_outbox_items(
        &self,
        limit: usize,
        lock_secs: i64,
    ) -> Result<Vec<(OutboxItem, Message, Option<String> /* remote_reply_ref */, Option<String> /* remote_thread_ref */)>, ApoError>
    {
        self.write_tx(move |conn| {
            let now_dt = Utc::now();
            let now = format_utc_rfc3339(now_dt);
            let locked_until = format_utc_rfc3339(now_dt + Duration::seconds(lock_secs));

            let mut stmt = conn.prepare(
                "SELECT id, message_id, sender_agent_id, contact_id, attempt, next_retry_at,
                        locked_until, expires_at, status, dlq_reason
                 FROM outbox
                 WHERE status = 'pending'
                   AND next_retry_at <= ?1
                   AND (locked_until IS NULL OR locked_until <= ?1)
                 ORDER BY next_retry_at ASC
                 LIMIT ?2",
            )?;
            let items: Vec<OutboxItem> = stmt
                .query_map(params![now, limit as i64], row_to_outbox)?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            drop(stmt);

            let mut claimed = Vec::with_capacity(items.len());
            for mut item in items {
                let updated = conn.execute(
                    "UPDATE outbox SET locked_until = ?1
                     WHERE id = ?2 AND status = 'pending'
                       AND (locked_until IS NULL OR locked_until <= ?3)",
                    params![locked_until, item.id, now],
                )?;
                if updated == 1 {
                    item.locked_until = Some(locked_until.clone());
                    let msg = load_message(conn, &item.message_id)?;
                    // Look up remote_msg_id of parent (if replying to an inbound message)
                    let remote_reply_ref: Option<String> = if let Some(ref parent_id) = msg.in_reply_to {
                        conn.query_row(
                            "SELECT remote_msg_id FROM messages WHERE id = ?1",
                            params![parent_id],
                            |r| r.get::<_, Option<String>>(0),
                        )
                        .optional()?
                        .flatten()
                        .or_else(|| Some(parent_id.clone()))
                    } else {
                        None
                    };
                    let remote_thread_ref: Option<String> = conn
                        .query_row(
                            "SELECT remote_thread_id FROM threads WHERE thread_id = ?1",
                            params![msg.thread_id],
                            |r| r.get::<_, Option<String>>(0),
                        )
                        .optional()?
                        .flatten()
                        .or_else(|| Some(msg.thread_id.clone()));
                    claimed.push((item, msg, remote_reply_ref, remote_thread_ref));
                }
            }
            Ok(claimed)
        })
        .await
    }

    pub async fn check_outbox_halts(
        &self,
        contact_id: String,
        sender_agent_id: String,
    ) -> Result<Option<Halt>, ApoError> {
        self.read(move |conn| {
            let scopes = vec![
                "global".to_string(),
                format!("contact:{}", contact_id),
                format!("agent:{}", sender_agent_id),
            ];
            check_halts_in_tx(conn, &scopes)
        })
        .await
    }

    /// Read-only peek of the earliest pending `next_retry_at` timestamp so the outbox dispatcher
    /// can sleep until work is due instead of polling write locks when idle.
    pub async fn next_due_outbox_at(&self) -> Result<Option<String>, ApoError> {
        self.read(|conn| {
            let next_at: Option<String> = conn
                .query_row(
                    "SELECT MIN(CASE
                        WHEN locked_until IS NOT NULL AND locked_until > next_retry_at THEN locked_until
                        ELSE next_retry_at
                     END)
                     FROM outbox
                     WHERE status = 'pending'",
                    [],
                    |r| r.get(0),
                )
                .optional()?
                .flatten();
            Ok(next_at)
        })
        .await
    }

    pub async fn expire_outbox_item(
        &self,
        outbox_id: String,
        expected_locked_until: String,
        message_id: String,
        owner: String,
    ) -> Result<bool, ApoError> {
        self.write_tx_emitting(move |conn| {
            let now = utc_now_rfc3339();
            let updated = conn.execute(
                "UPDATE outbox
                 SET status = 'dlq', dlq_reason = 'expired', locked_until = NULL
                 WHERE id = ?1 AND status = 'pending' AND locked_until = ?2",
                params![outbox_id, expected_locked_until],
            )?;
            if updated != 1 {
                return Ok((false, Vec::new()));
            }
            let (_, ev) =
                expire_message_cas_in_tx(conn, &message_id, &now, "outbox_dispatcher", Some(&owner))?;
            let emitted = ev.into_iter().collect();
            Ok((true, emitted))
        })
        .await
    }

    /// Defer a halted or circuit-breaker-paused outbox row WITHOUT moving it to DLQ.
    pub async fn defer_outbox_item(
        &self,
        outbox_id: String,
        expected_locked_until: String,
        next_retry_at: String,
    ) -> Result<bool, ApoError> {
        self.write_tx(move |conn| {
            let updated = conn.execute(
                "UPDATE outbox
                 SET next_retry_at = ?1, locked_until = NULL
                 WHERE id = ?2 AND status = 'pending' AND locked_until = ?3",
                params![next_retry_at, outbox_id, expected_locked_until],
            )?;
            Ok(updated == 1)
        })
        .await
    }

    pub async fn mark_outbox_delivered(
        &self,
        outbox_id: String,
        expected_locked_until: String,
        message_id: String,
        contact_id: String,
    ) -> Result<bool, ApoError> {
        self.write_tx(move |conn| {
            let now = utc_now_rfc3339();
            let updated = conn.execute(
                "UPDATE outbox
                 SET status = 'delivered', locked_until = NULL
                 WHERE id = ?1 AND status = 'pending' AND locked_until = ?2",
                params![outbox_id, expected_locked_until],
            )?;
            if updated != 1 {
                return Ok(false);
            }
            let st = load_message_state(conn, &message_id)?;
            if st.state == "queued" {
                let _ = transition_state_cas_in_tx(
                    conn,
                    &message_id,
                    "queued",
                    st.version,
                    "delivered",
                    &now,
                    "outbox_dispatcher",
                    None,
                )?;
            }
            // Close / reset peer circuit breaker on successful delivery
            conn.execute(
                "INSERT INTO circuit_breakers (contact_id, state, failures, next_probe_at)
                 VALUES (?1, 'closed', 0, NULL)
                 ON CONFLICT(contact_id) DO UPDATE
                   SET state = 'closed', failures = 0, next_probe_at = NULL",
                params![contact_id],
            )?;
            let msg = load_message(conn, &message_id)?;
            append_audit_in_tx(
                conn,
                &now,
                &msg.trace_id,
                "outbox.delivered",
                "outbox_dispatcher",
                &json!({
                    "outbox_id": outbox_id,
                    "message_id": message_id,
                    "contact_id": contact_id,
                })
                .to_string(),
            )?;
            Ok(true)
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn schedule_outbox_retry(
        &self,
        outbox_id: String,
        expected_locked_until: String,
        message_id: String,
        contact_id: String,
        next_attempt: i64,
        backoff_ms: i64,
        reason: String,
        breaker_threshold: i64,
        breaker_open_secs: i64,
    ) -> Result<bool, ApoError> {
        self.write_tx(move |conn| {
            let now_dt = Utc::now();
            let now = format_utc_rfc3339(now_dt);
            let next_retry = format_utc_rfc3339(now_dt + Duration::milliseconds(backoff_ms.max(50)));
            let updated = conn.execute(
                "UPDATE outbox
                 SET attempt = ?1, next_retry_at = ?2, locked_until = NULL
                 WHERE id = ?3 AND status = 'pending' AND locked_until = ?4",
                params![next_attempt, next_retry, outbox_id, expected_locked_until],
            )?;
            if updated != 1 {
                return Ok(false);
            }
            record_breaker_failure_in_tx(
                conn,
                &contact_id,
                now_dt,
                breaker_threshold,
                breaker_open_secs,
            )?;
            let msg = load_message(conn, &message_id)?;
            append_audit_in_tx(
                conn,
                &now,
                &msg.trace_id,
                "outbox.retry_scheduled",
                "outbox_dispatcher",
                &json!({
                    "outbox_id": outbox_id,
                    "message_id": message_id,
                    "contact_id": contact_id,
                    "attempt": next_attempt,
                    "backoff_ms": backoff_ms,
                    "reason": reason,
                })
                .to_string(),
            )?;
            Ok(true)
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn move_outbox_to_dlq(
        &self,
        outbox_id: String,
        expected_locked_until: String,
        message_id: String,
        contact_id: String,
        dlq_reason: String,
        trip_breaker: bool,
        breaker_threshold: i64,
        breaker_open_secs: i64,
    ) -> Result<bool, ApoError> {
        self.write_tx(move |conn| {
            let now_dt = Utc::now();
            let now = format_utc_rfc3339(now_dt);
            let updated = conn.execute(
                "UPDATE outbox
                 SET status = 'dlq', dlq_reason = ?1, locked_until = NULL
                 WHERE id = ?2 AND status = 'pending' AND locked_until = ?3",
                params![dlq_reason, outbox_id, expected_locked_until],
            )?;
            if updated != 1 {
                return Ok(false);
            }
            let st = load_message_state(conn, &message_id)?;
            if st.state == "queued" {
                let _ = transition_state_cas_in_tx(
                    conn,
                    &message_id,
                    "queued",
                    st.version,
                    "rejected",
                    &now,
                    "outbox_dispatcher",
                    None,
                )?;
            }
            if trip_breaker {
                record_breaker_failure_in_tx(
                    conn,
                    &contact_id,
                    now_dt,
                    breaker_threshold,
                    breaker_open_secs,
                )?;
            }
            let msg = load_message(conn, &message_id)?;
            append_audit_in_tx(
                conn,
                &now,
                &msg.trace_id,
                "outbox.dlq",
                "outbox_dispatcher",
                &json!({
                    "outbox_id": outbox_id,
                    "message_id": message_id,
                    "contact_id": contact_id,
                    "dlq_reason": dlq_reason,
                })
                .to_string(),
            )?;
            Ok(true)
        })
        .await
    }

    /// Check circuit breaker for `contact_id`; transitions `open -> half_open` when `next_probe_at <= now`
    /// and reserves a single in-flight probe window (`probe_timeout_secs`) so concurrent callers stay `Open`.
    pub async fn check_and_prepare_circuit_breaker(
        &self,
        contact_id: String,
        probe_timeout_secs: i64,
    ) -> Result<BreakerDecision, ApoError> {
        self.write_tx(move |conn| {
            let now_dt = Utc::now();
            let now = format_utc_rfc3339(now_dt);
            let cb: Option<CircuitBreaker> = conn
                .query_row(
                    "SELECT contact_id, state, failures, next_probe_at
                     FROM circuit_breakers
                     WHERE contact_id = ?1",
                    params![contact_id],
                    |r| {
                        Ok(CircuitBreaker {
                            contact_id: r.get(0)?,
                            state: r.get(1)?,
                            failures: r.get(2)?,
                            next_probe_at: r.get(3)?,
                        })
                    },
                )
                .optional()?;
            let Some(cb) = cb else {
                return Ok(BreakerDecision::Closed);
            };
            if cb.state == "open" || cb.state == "half_open" {
                if let Some(ref probe_at) = cb.next_probe_at {
                    if probe_at.as_str() > now.as_str() {
                        return Ok(BreakerDecision::Open {
                            next_probe_at: probe_at.clone(),
                        });
                    }
                }
                let probe_deadline = compute_expiry_rfc3339(now_dt, probe_timeout_secs.max(5));
                conn.execute(
                    "UPDATE circuit_breakers
                     SET state = 'half_open', next_probe_at = ?1
                     WHERE contact_id = ?2",
                    params![probe_deadline, contact_id],
                )?;
                return Ok(BreakerDecision::HalfOpenProbe);
            }
            Ok(BreakerDecision::Closed)
        })
        .await
    }

    pub async fn get_circuit_breaker(
        &self,
        contact_id: String,
    ) -> Result<Option<CircuitBreaker>, ApoError> {
        self.read(move |conn| {
            let cb = conn
                .query_row(
                    "SELECT contact_id, state, failures, next_probe_at
                     FROM circuit_breakers WHERE contact_id = ?1",
                    params![contact_id],
                    |r| {
                        Ok(CircuitBreaker {
                            contact_id: r.get(0)?,
                            state: r.get(1)?,
                            failures: r.get(2)?,
                            next_probe_at: r.get(3)?,
                        })
                    },
                )
                .optional()?;
            Ok(cb)
        })
        .await
    }

    pub async fn list_outbox(
        &self,
        status_filter: Option<String>,
        limit: Option<usize>,
        before: Option<String>,
    ) -> Result<Vec<OutboxItem>, ApoError> {
        let eff_limit = limit.unwrap_or(100).clamp(1, 500) as i64;
        self.read(move |conn| {
            let mut out = Vec::new();
            let mut stmt = conn.prepare(
                "SELECT id, message_id, sender_agent_id, contact_id, attempt, next_retry_at,
                        locked_until, expires_at, status, dlq_reason
                 FROM outbox
                 WHERE (?1 IS NULL OR status = ?1)
                   AND (?2 IS NULL OR next_retry_at < ?2)
                 ORDER BY next_retry_at ASC
                 LIMIT ?3",
            )?;
            for r in stmt.query_map(params![status_filter, before, eff_limit], row_to_outbox)? {
                out.push(r?);
            }
            Ok(out)
        })
        .await
    }

    // -------------------------------------------------------------------------
    // Phase 2c: Approvals & Deterministic Proposal Runner CAS
    // -------------------------------------------------------------------------

    pub async fn list_approvals(
        &self,
        status_filter: Option<String>,
        limit: Option<usize>,
        before: Option<String>,
    ) -> Result<Vec<ApprovalWithMessage>, ApoError> {
        let eff_limit = limit.unwrap_or(100).clamp(1, 500) as i64;
        self.read(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT a.approval_id, a.message_id, a.mode, a.proposal_hash, a.proposal_json,
                        a.decision, a.exec_state, a.version, a.decided_by, a.note, a.expires_at,
                        a.created_at, a.decided_at,
                        m.id, m.origin_owner, m.remote_msg_id, m.client_msg_id, m.in_reply_to,
                        m.thread_id, m.thread_seq, m.trace_id, m.direction, m.from_addr, m.to_addr,
                        m.trust_tier, m.tainted, m.lane, m.kind, m.handler_name, m.subject, m.body,
                        m.structured_json, m.hop_count, m.received_at
                 FROM approvals a
                 JOIN messages m ON m.id = a.message_id
                 WHERE (?1 IS NULL OR a.decision = ?1)
                   AND (?2 IS NULL OR a.created_at < ?2)
                 ORDER BY a.created_at DESC, a.rowid DESC
                 LIMIT ?3",
            )?;
            let rows = stmt
                .query_map(params![status_filter, before, eff_limit], |r| {
                    let apr = Approval {
                        approval_id: r.get(0)?,
                        message_id: r.get(1)?,
                        mode: r.get(2)?,
                        proposal_hash: r.get(3)?,
                        proposal_json: r.get(4)?,
                        decision: r.get(5)?,
                        exec_state: r.get(6)?,
                        version: r.get(7)?,
                        decided_by: r.get(8)?,
                        note: r.get(9)?,
                        expires_at: r.get(10)?,
                        created_at: r.get(11)?,
                        decided_at: r.get(12)?,
                    };
                    let msg = Message {
                        id: r.get(13)?,
                        origin_owner: r.get(14)?,
                        remote_msg_id: r.get(15)?,
                        client_msg_id: r.get(16)?,
                        in_reply_to: r.get(17)?,
                        thread_id: r.get(18)?,
                        thread_seq: r.get(19)?,
                        trace_id: r.get(20)?,
                        direction: r.get(21)?,
                        from_addr: r.get(22)?,
                        to_addr: r.get(23)?,
                        trust_tier: r.get(24)?,
                        tainted: r.get::<_, i64>(25)? != 0,
                        lane: r.get(26)?,
                        kind: r.get(27)?,
                        handler_name: r.get(28)?,
                        subject: r.get(29)?,
                        body: r.get(30)?,
                        structured_json: r.get(31)?,
                        hop_count: r.get(32)?,
                        received_at: r.get(33)?,
                    };
                    Ok(ApprovalWithMessage {
                        approval: apr,
                        message: msg,
                    })
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            Ok(rows)
        })
        .await
    }

    pub async fn sweep_expired_approvals(&self) -> Result<usize, ApoError> {
        self.write_tx(move |conn| {
            let now = utc_now_rfc3339();
            let updated = conn.execute(
                "UPDATE approvals
                 SET decision = 'expired', version = version + 1
                 WHERE decision = 'pending' AND expires_at <= ?1",
                params![now],
            )?;
            Ok(updated)
        })
        .await
    }

    pub async fn get_approval(
        &self,
        approval_id: String,
    ) -> Result<Option<ApprovalWithMessage>, ApoError> {
        self.read(move |conn| {
            let apr: Option<Approval> = conn
                .query_row(
                    "SELECT approval_id, message_id, mode, proposal_hash, proposal_json,
                            decision, exec_state, version, decided_by, note, expires_at,
                            created_at, decided_at
                     FROM approvals WHERE approval_id = ?1",
                    params![approval_id],
                    row_to_approval,
                )
                .optional()?;
            let Some(apr) = apr else {
                return Ok(None);
            };
            let msg = load_message(conn, &apr.message_id)?;
            Ok(Some(ApprovalWithMessage {
                approval: apr,
                message: msg,
            }))
        })
        .await
    }

    pub async fn get_latest_pending_approval(&self) -> Result<Option<ApprovalWithMessage>, ApoError> {
        self.read(|conn| {
            let now = utc_now_rfc3339();
            let apr: Option<Approval> = conn
                .query_row(
                    "SELECT approval_id, message_id, mode, proposal_hash, proposal_json,
                            decision, exec_state, version, decided_by, note, expires_at,
                            created_at, decided_at
                     FROM approvals
                     WHERE decision = 'pending' AND expires_at > ?1
                     ORDER BY created_at DESC, rowid DESC
                     LIMIT 1",
                    params![now],
                    row_to_approval,
                )
                .optional()?;
            let Some(apr) = apr else {
                return Ok(None);
            };
            let msg = load_message(conn, &apr.message_id)?;
            Ok(Some(ApprovalWithMessage {
                approval: apr,
                message: msg,
            }))
        })
        .await
    }

    /// Approve a pending approval across all 4 modes:
    /// - `tier0_mint`: mints single-use reply token (`SHA256` stored in `reply_tokens`) + marks delivered.
    /// - `human_qa`: requires `reply_text`, marks inbound completed, commits signed outbound reply into `outbox`.
    /// - `reply_release`: releases agent-drafted reply on tainted thread into `outbox`.
    /// - `proposal_exec`: marks `decision = 'approved'` (caller then executes single-use `claim_proposal_exec_cas`).
    #[allow(clippy::too_many_arguments)]
    pub async fn approve_pending_approval(
        &self,
        local_owner: String,
        approval_id: String,
        actor: String,
        reply_text: Option<String>,
        note: Option<String>,
        default_ttl_secs: i64,
    ) -> Result<ApprovalApproveOutcome, ApoError> {
        enum ApproveTxOutcome {
            Approved(Box<ApprovalApproveOutcome>),
            Expired(String),
        }

        let outcome = self
            .write_tx_emitting(move |conn| {
                let now_dt = Utc::now();
                let now = format_utc_rfc3339(now_dt);
                let apr = load_approval_in_tx(conn, &approval_id)?;
                if apr.decision != "pending" {
                    return Err(ApoError::Conflict(format!(
                        "approval {} already decided: {}",
                        approval_id, apr.decision
                    )));
                }
                if apr.expires_at.as_str() <= now.as_str() {
                    conn.execute(
                        "UPDATE approvals SET decision = 'expired', version = version + 1 WHERE approval_id = ?1 AND decision = 'pending'",
                        params![approval_id],
                    )?;
                    let (_, ev) = expire_message_cas_in_tx(
                        conn,
                        &apr.message_id,
                        &now,
                        &actor,
                        Some(&local_owner),
                    )?;
                    return Ok((
                        ApproveTxOutcome::Expired(approval_id),
                        ev.into_iter().collect(),
                    ));
                }

                if apr.mode == "human_qa"
                    && reply_text
                        .as_deref()
                        .is_none_or(|r| r.trim().is_empty())
                {
                    return Err(ApoError::BadRequest(
                        "reply text is required to approve a human_qa approval".to_string(),
                    ));
                }

                let updated = conn.execute(
                    "UPDATE approvals
                     SET decision = 'approved',
                         version = version + 1,
                         decided_by = ?1,
                         note = ?2,
                         decided_at = ?3
                     WHERE approval_id = ?4
                       AND decision = 'pending'
                       AND version = ?5
                       AND expires_at > ?3",
                    params![actor, note, now, approval_id, apr.version],
                )?;
                if updated != 1 {
                    return Err(ApoError::Conflict(
                        "CAS conflict approving pending approval".to_string(),
                    ));
                }

                let msg = load_message(conn, &apr.message_id)?;
                let msg_state = load_message_state(conn, &msg.id)?;
                let mut emitted = Vec::new();
                let mut minted_reply_token = None;
                let mut outbox_id_opt = None;
                let mut reply_msg_id_opt = None;

                match apr.mode.as_str() {
                    "tier0_mint" => {
                        let transitioned = msg_state.state == "pending_approval"
                            && transition_state_cas_in_tx(
                                conn,
                                &msg.id,
                                "pending_approval",
                                msg_state.version,
                                "delivered",
                                &now,
                                &actor,
                                None,
                            )?;
                        if !transitioned {
                            return Err(ApoError::Conflict(format!(
                                "cannot approve tier0_mint: message {} is in state '{}' or expired",
                                msg.id, msg_state.state
                            )));
                        }
                        let contact_id = apr
                            .proposal_json
                            .as_deref()
                            .and_then(|s| serde_json::from_str::<Value>(s).ok())
                            .and_then(|v| v.get("contact_id").and_then(|c| c.as_str()).map(String::from))
                            .or_else(|| {
                                parse_address(&msg.to_addr, &local_owner)
                                    .ok()
                                    .map(|(_, o)| o)
                            })
                            .ok_or_else(|| {
                                ApoError::Internal(anyhow::anyhow!("missing contact_id on tier0_mint"))
                            })?;

                        // Now that approval succeeded, mark thread tainted and add external participant.
                        conn.execute(
                            "UPDATE threads SET tainted = 1 WHERE thread_id = ?1",
                            params![msg.thread_id],
                        )?;
                        ensure_thread_participant(conn, &msg.thread_id, &contact_id, &msg.to_addr)?;

                        let raw_token = generate_token("rpl");
                        let token_hash = sha256_hex(raw_token.as_bytes());
                        let link_expires = msg_state
                            .expires_at
                            .clone()
                            .unwrap_or_else(|| compute_expiry_rfc3339(now_dt, default_ttl_secs));
                        conn.execute(
                            "INSERT INTO reply_tokens (token_hash, message_id, thread_id, contact_id, expires_at, consumed_at)
                             VALUES (?1, ?2, ?3, ?4, ?5, NULL)",
                            params![token_hash, msg.id, msg.thread_id, contact_id, link_expires],
                        )?;

                        let ev = insert_stream_event_in_tx(
                            conn,
                            &now,
                            "tier0.link_minted",
                            None,
                            None,
                            &json!({
                                "approval_id": approval_id,
                                "message_id": msg.id,
                                "contact_id": contact_id,
                                "expires_at": link_expires,
                            })
                            .to_string(),
                        )?;
                        emitted.push(ev);

                        append_audit_in_tx(
                            conn,
                            &now,
                            &msg.trace_id,
                            "tier0.mint_approved",
                            &actor,
                            &json!({
                                "approval_id": approval_id,
                                "message_id": msg.id,
                                "contact_id": contact_id,
                                "token_hash_prefix": &token_hash[..12],
                            })
                            .to_string(),
                        )?;
                        minted_reply_token = Some(raw_token);
                    }

                    "human_qa" => {
                        let transitioned = msg_state.state == "pending_approval"
                            && transition_state_cas_in_tx(
                                conn,
                                &msg.id,
                                "pending_approval",
                                msg_state.version,
                                "completed",
                                &now,
                                &actor,
                                None,
                            )?;
                        if !transitioned {
                            return Err(ApoError::Conflict(format!(
                                "cannot approve human_qa: message {} is in state '{}' or expired",
                                msg.id, msg_state.state
                            )));
                        }
                        let answer_body = reply_text.unwrap_or_default();
                        let thread_seq: i64 = conn.query_row(
                            "SELECT next_thread_seq FROM threads WHERE thread_id = ?1",
                            params![msg.thread_id],
                            |r| r.get(0),
                        )?;
                        conn.execute(
                            "UPDATE threads SET next_thread_seq = next_thread_seq + 1, turn_count = turn_count + 1 WHERE thread_id = ?1",
                            params![msg.thread_id],
                        )?;

                        let reply_id = generate_id("msg");
                        let from_addr = format_address("human", &local_owner);
                        let to_addr = msg.from_addr.clone();
                        let expires_at = compute_expiry_rfc3339(now_dt, default_ttl_secs);

                        conn.execute(
                            "INSERT INTO messages (
                                id, origin_owner, remote_msg_id, client_msg_id, in_reply_to,
                                thread_id, thread_seq, trace_id, direction, from_addr, to_addr,
                                trust_tier, tainted, lane, kind, handler_name, subject, body,
                                structured_json, hop_count, received_at
                             ) VALUES (
                                ?1, ?2, NULL, NULL, ?3,
                                ?4, ?5, ?6, 'outbound', ?7, ?8,
                                'self', 1, 'ad_hoc', 'reply', NULL, ?9, ?10,
                                NULL, ?11, ?12
                             )",
                            params![
                                reply_id,
                                local_owner,
                                msg.id,
                                msg.thread_id,
                                thread_seq,
                                msg.trace_id,
                                from_addr,
                                to_addr,
                                msg.subject,
                                answer_body,
                                msg.hop_count,
                                now
                            ],
                        )?;
                        conn.execute(
                            "INSERT INTO message_state (message_id, state, version, expires_at, claimed_by, lease_until, fence_token, updated_at)
                             VALUES (?1, 'queued', 1, ?2, NULL, NULL, NULL, ?3)",
                            params![reply_id, expires_at, now],
                        )?;
                        conn.execute(
                            "INSERT INTO message_transitions (message_id, from_state, to_state, actor, ts)
                             VALUES (?1, NULL, 'queued', ?2, ?3)",
                            params![reply_id, actor, now],
                        )?;

                        let contact_id = msg.origin_owner.clone();
                        let obx_id = generate_id("obx");
                        conn.execute(
                            "INSERT INTO outbox (id, message_id, sender_agent_id, contact_id, attempt, next_retry_at, locked_until, expires_at, status, dlq_reason)
                             VALUES (?1, ?2, 'human_operator', ?3, 0, ?4, NULL, ?5, 'pending', NULL)",
                            params![obx_id, reply_id, contact_id, now, expires_at],
                        )?;

                        let ev = insert_stream_event_in_tx(
                            conn,
                            &now,
                            "approval.approved",
                            None,
                            None,
                            &json!({
                                "approval_id": approval_id,
                                "mode": "human_qa",
                                "message_id": msg.id,
                                "reply_message_id": reply_id,
                                "outbox_id": obx_id,
                            })
                            .to_string(),
                        )?;
                        emitted.push(ev);

                        append_audit_in_tx(
                            conn,
                            &now,
                            &msg.trace_id,
                            "approval.human_qa_answered",
                            &actor,
                            &json!({
                                "approval_id": approval_id,
                                "message_id": msg.id,
                                "reply_message_id": reply_id,
                                "outbox_id": obx_id,
                            })
                            .to_string(),
                        )?;
                        outbox_id_opt = Some(obx_id);
                        reply_msg_id_opt = Some(reply_id);
                    }

                    "reply_release" => {
                        let transitioned = msg_state.state == "pending_approval"
                            && transition_state_cas_in_tx(
                                conn,
                                &msg.id,
                                "pending_approval",
                                msg_state.version,
                                "queued",
                                &now,
                                &actor,
                                None,
                            )?;
                        if !transitioned {
                            return Err(ApoError::Conflict(format!(
                                "cannot approve reply_release: message {} is in state '{}' or expired",
                                msg.id, msg_state.state
                            )));
                        }
                        let contact_id = apr
                            .proposal_json
                            .as_deref()
                            .and_then(|s| serde_json::from_str::<Value>(s).ok())
                            .and_then(|v| v.get("contact_id").and_then(|c| c.as_str()).map(String::from))
                            .or_else(|| {
                                parse_address(&msg.to_addr, &local_owner)
                                    .ok()
                                    .map(|(_, o)| o)
                            })
                            .ok_or_else(|| {
                                ApoError::Internal(anyhow::anyhow!(
                                    "missing contact_id on reply_release"
                                ))
                            })?;

                        let sender_agent_id = parse_address(&msg.from_addr, &local_owner)
                            .map(|(a, _)| a)
                            .unwrap_or_else(|_| "human_operator".to_string());
                        let expires_at = msg_state
                            .expires_at
                            .unwrap_or_else(|| compute_expiry_rfc3339(now_dt, default_ttl_secs));
                        let obx_id = generate_id("obx");
                        conn.execute(
                            "INSERT INTO outbox (id, message_id, sender_agent_id, contact_id, attempt, next_retry_at, locked_until, expires_at, status, dlq_reason)
                             VALUES (?1, ?2, ?3, ?4, 0, ?5, NULL, ?6, 'pending', NULL)",
                            params![obx_id, msg.id, sender_agent_id, contact_id, now, expires_at],
                        )?;

                        let ev = insert_stream_event_in_tx(
                            conn,
                            &now,
                            "approval.approved",
                            None,
                            None,
                            &json!({
                                "approval_id": approval_id,
                                "mode": "reply_release",
                                "message_id": msg.id,
                                "outbox_id": obx_id,
                            })
                            .to_string(),
                        )?;
                        emitted.push(ev);

                        append_audit_in_tx(
                            conn,
                            &now,
                            &msg.trace_id,
                            "approval.reply_released",
                            &actor,
                            &json!({
                                "approval_id": approval_id,
                                "message_id": msg.id,
                                "outbox_id": obx_id,
                            })
                            .to_string(),
                        )?;
                        outbox_id_opt = Some(obx_id);
                    }

                    "proposal_exec" => {
                        if msg_state.state != "pending_approval"
                            || msg_state
                                .expires_at
                                .as_deref()
                                .is_some_and(|exp| exp <= now.as_str())
                        {
                            return Err(ApoError::Conflict(format!(
                                "cannot approve proposal_exec: message {} is in state '{}' or expired",
                                msg.id, msg_state.state
                            )));
                        }
                        let ev = insert_stream_event_in_tx(
                            conn,
                            &now,
                            "approval.approved",
                            None,
                            None,
                            &json!({
                                "approval_id": approval_id,
                                "mode": "proposal_exec",
                                "message_id": msg.id,
                                "proposal_hash": apr.proposal_hash,
                            })
                            .to_string(),
                        )?;
                        emitted.push(ev);

                        append_audit_in_tx(
                            conn,
                            &now,
                            &msg.trace_id,
                            "approval.proposal_approved",
                            &actor,
                            &json!({
                                "approval_id": approval_id,
                                "message_id": msg.id,
                                "proposal_hash": apr.proposal_hash,
                            })
                            .to_string(),
                        )?;
                    }

                    other => {
                        return Err(ApoError::BadRequest(format!(
                            "unsupported approval mode: {}",
                            other
                        )));
                    }
                }

                let updated_apr = load_approval_in_tx(conn, &approval_id)?;
                Ok((
                    ApproveTxOutcome::Approved(Box::new(ApprovalApproveOutcome {
                        approval: updated_apr,
                        message: msg,
                        reply_token: minted_reply_token,
                        outbox_id: outbox_id_opt,
                        reply_message_id: reply_msg_id_opt,
                    })),
                    emitted,
                ))
            })
            .await?;

        match outcome {
            ApproveTxOutcome::Approved(res) => Ok(*res),
            ApproveTxOutcome::Expired(id) => {
                Err(ApoError::Conflict(format!("approval {} has expired", id)))
            }
        }
    }

    pub async fn reject_pending_approval(
        &self,
        approval_id: String,
        actor: String,
        note: Option<String>,
    ) -> Result<Approval, ApoError> {
        self.write_tx_emitting(move |conn| {
            let now = utc_now_rfc3339();
            let apr = load_approval_in_tx(conn, &approval_id)?;
            if apr.decision != "pending" {
                return Err(ApoError::Conflict(format!(
                    "approval {} already decided: {}",
                    approval_id, apr.decision
                )));
            }
            let updated = conn.execute(
                "UPDATE approvals
                 SET decision = 'rejected',
                     version = version + 1,
                     decided_by = ?1,
                     note = ?2,
                     decided_at = ?3
                 WHERE approval_id = ?4
                   AND decision = 'pending'
                   AND version = ?5",
                params![actor, note, now, approval_id, apr.version],
            )?;
            if updated != 1 {
                return Err(ApoError::Conflict(
                    "CAS conflict rejecting pending approval".to_string(),
                ));
            }

            let msg = load_message(conn, &apr.message_id)?;
            let st = load_message_state(conn, &msg.id)?;
            if st.state == "pending_approval" {
                let _ = transition_state_cas_in_tx(
                    conn,
                    &msg.id,
                    "pending_approval",
                    st.version,
                    "rejected",
                    &now,
                    &actor,
                    None,
                )?;
            }

            let ev = insert_stream_event_in_tx(
                conn,
                &now,
                "approval.rejected",
                None,
                None,
                &json!({
                    "approval_id": approval_id,
                    "message_id": msg.id,
                    "mode": apr.mode,
                })
                .to_string(),
            )?;

            append_audit_in_tx(
                conn,
                &now,
                &msg.trace_id,
                "approval.rejected",
                &actor,
                &json!({
                    "approval_id": approval_id,
                    "message_id": msg.id,
                    "mode": apr.mode,
                    "note": note,
                })
                .to_string(),
            )?;

            let updated_apr = load_approval_in_tx(conn, &approval_id)?;
            Ok((updated_apr, vec![ev]))
        })
        .await
    }

    /// Atomic single-use execution CAS per RFC-0001 §7.2:
    /// `WHERE approval_id = ? AND decision = 'approved' AND exec_state = 'none' AND version = ? AND expires_at > ?`
    /// -> `exec_state = 'running'`. Retries can NEVER double-execute!
    pub async fn claim_proposal_exec_cas(
        &self,
        approval_id: String,
    ) -> Result<Option<(Approval, Message)>, ApoError> {
        self.write_tx(move |conn| {
            let now = utc_now_rfc3339();
            let apr = load_approval_in_tx(conn, &approval_id)?;
            if apr.mode != "proposal_exec"
                || apr.decision != "approved"
                || apr.exec_state != "none"
            {
                return Ok(None);
            }
            let updated = conn.execute(
                "UPDATE approvals
                 SET exec_state = 'running', version = version + 1
                 WHERE approval_id = ?1
                   AND decision = 'approved'
                   AND exec_state = 'none'
                   AND version = ?2
                   AND expires_at > ?3",
                params![approval_id, apr.version, now],
            )?;
            if updated != 1 {
                return Ok(None);
            }
            let claimed_apr = load_approval_in_tx(conn, &approval_id)?;
            let msg = load_message(conn, &claimed_apr.message_id)?;
            Ok(Some((claimed_apr, msg)))
        })
        .await
    }

    /// Finish deterministic proposal execution (`exec_state = 'running' -> 'done'`),
    /// update inbound message state, optionally enqueue signed reply into `outbox`, and audit.
    #[allow(clippy::too_many_arguments)]
    pub async fn finish_proposal_exec(
        &self,
        local_owner: String,
        approval_id: String,
        message_id: String,
        result_val: Value,
        success: bool,
        default_ttl_secs: i64,
    ) -> Result<(Approval, Option<String> /* outbox_id */), ApoError> {
        self.write_tx_emitting(move |conn| {
            let now_dt = Utc::now();
            let now = format_utc_rfc3339(now_dt);
            let apr = load_approval_in_tx(conn, &approval_id)?;
            conn.execute(
                "UPDATE approvals
                 SET exec_state = 'done', version = version + 1
                 WHERE approval_id = ?1 AND exec_state = 'running' AND version = ?2",
                params![approval_id, apr.version],
            )?;

            let msg = load_message(conn, &message_id)?;
            let st = load_message_state(conn, &message_id)?;
            let next_msg_state = if success { "completed" } else { "rejected" };
            if st.state == "pending_approval" || st.state == "in_progress" {
                let _ = transition_state_cas_in_tx(
                    conn,
                    &message_id,
                    &st.state,
                    st.version,
                    next_msg_state,
                    &now,
                    "proposal_runner",
                    None,
                )?;
            }

            let mut emitted = Vec::new();
            let mut outbox_id_opt = None;

            if success && msg.origin_owner != local_owner {
                let thread_seq: i64 = conn.query_row(
                    "SELECT next_thread_seq FROM threads WHERE thread_id = ?1",
                    params![msg.thread_id],
                    |r| r.get(0),
                )?;
                conn.execute(
                    "UPDATE threads SET next_thread_seq = next_thread_seq + 1, turn_count = turn_count + 1 WHERE thread_id = ?1",
                    params![msg.thread_id],
                )?;
                let reply_id = generate_id("msg");
                let from_addr = format_address("proposal_runner", &local_owner);
                let to_addr = msg.from_addr.clone();
                let expires_at = compute_expiry_rfc3339(now_dt, default_ttl_secs);
                let result_str =
                    serde_json::to_string(&result_val).unwrap_or_else(|_| "{}".to_string());

                conn.execute(
                    "INSERT INTO messages (
                        id, origin_owner, remote_msg_id, client_msg_id, in_reply_to,
                        thread_id, thread_seq, trace_id, direction, from_addr, to_addr,
                        trust_tier, tainted, lane, kind, handler_name, subject, body,
                        structured_json, hop_count, received_at
                     ) VALUES (
                        ?1, ?2, NULL, NULL, ?3,
                        ?4, ?5, ?6, 'outbound', ?7, ?8,
                        'self', 1, 'ad_hoc', 'reply', NULL, ?9, ?10,
                        ?10, ?11, ?12
                     )",
                    params![
                        reply_id,
                        local_owner,
                        msg.id,
                        msg.thread_id,
                        thread_seq,
                        msg.trace_id,
                        from_addr,
                        to_addr,
                        msg.subject,
                        result_str,
                        msg.hop_count,
                        now
                    ],
                )?;
                conn.execute(
                    "INSERT INTO message_state (message_id, state, version, expires_at, claimed_by, lease_until, fence_token, updated_at)
                     VALUES (?1, 'queued', 1, ?2, NULL, NULL, NULL, ?3)",
                    params![reply_id, expires_at, now],
                )?;
                conn.execute(
                    "INSERT INTO message_transitions (message_id, from_state, to_state, actor, ts)
                     VALUES (?1, NULL, 'queued', 'proposal_runner', ?2)",
                    params![reply_id, now],
                )?;

                let obx_id = generate_id("obx");
                conn.execute(
                    "INSERT INTO outbox (id, message_id, sender_agent_id, contact_id, attempt, next_retry_at, locked_until, expires_at, status, dlq_reason)
                     VALUES (?1, ?2, 'proposal_runner', ?3, 0, ?4, NULL, ?5, 'pending', NULL)",
                    params![obx_id, reply_id, msg.origin_owner, now, expires_at],
                )?;
                outbox_id_opt = Some(obx_id);
            }

            let ev = insert_stream_event_in_tx(
                conn,
                &now,
                "proposal.executed",
                None,
                None,
                &json!({
                    "approval_id": approval_id,
                    "message_id": message_id,
                    "success": success,
                    "outbox_id": outbox_id_opt,
                })
                .to_string(),
            )?;
            emitted.push(ev);

            append_audit_in_tx(
                conn,
                &now,
                &msg.trace_id,
                "proposal.executed",
                "proposal_runner",
                &json!({
                    "approval_id": approval_id,
                    "message_id": message_id,
                    "proposal_hash": apr.proposal_hash,
                    "success": success,
                    "outbox_id": outbox_id_opt,
                })
                .to_string(),
            )?;

            let final_apr = load_approval_in_tx(conn, &approval_id)?;
            Ok(((final_apr, outbox_id_opt), emitted))
        })
        .await
    }
}

// -----------------------------------------------------------------------------
// Helpers
// -----------------------------------------------------------------------------

fn row_to_approval(r: &rusqlite::Row<'_>) -> rusqlite::Result<Approval> {
    Ok(Approval {
        approval_id: r.get(0)?,
        message_id: r.get(1)?,
        mode: r.get(2)?,
        proposal_hash: r.get(3)?,
        proposal_json: r.get(4)?,
        decision: r.get(5)?,
        exec_state: r.get(6)?,
        version: r.get(7)?,
        decided_by: r.get(8)?,
        note: r.get(9)?,
        expires_at: r.get(10)?,
        created_at: r.get(11)?,
        decided_at: r.get(12)?,
    })
}

fn row_to_outbox(r: &rusqlite::Row<'_>) -> rusqlite::Result<OutboxItem> {
    Ok(OutboxItem {
        id: r.get(0)?,
        message_id: r.get(1)?,
        sender_agent_id: r.get(2)?,
        contact_id: r.get(3)?,
        attempt: r.get(4)?,
        next_retry_at: r.get(5)?,
        locked_until: r.get(6)?,
        expires_at: r.get(7)?,
        status: r.get(8)?,
        dlq_reason: r.get(9)?,
    })
}

fn load_approval_in_tx(conn: &Connection, approval_id: &str) -> Result<Approval, ApoError> {
    conn.query_row(
        "SELECT approval_id, message_id, mode, proposal_hash, proposal_json,
                decision, exec_state, version, decided_by, note, expires_at,
                created_at, decided_at
         FROM approvals WHERE approval_id = ?1",
        params![approval_id],
        row_to_approval,
    )
    .optional()?
    .ok_or_else(|| ApoError::NotFound(format!("approval not found: {}", approval_id)))
}

fn find_approval_for_message_in_tx(
    conn: &Connection,
    message_id: &str,
) -> Result<Option<Approval>, ApoError> {
    Ok(conn
        .query_row(
            "SELECT approval_id, message_id, mode, proposal_hash, proposal_json,
                    decision, exec_state, version, decided_by, note, expires_at,
                    created_at, decided_at
             FROM approvals WHERE message_id = ?1 ORDER BY created_at DESC LIMIT 1",
            params![message_id],
            row_to_approval,
        )
        .optional()?)
}

fn record_breaker_failure_in_tx(
    conn: &Connection,
    contact_id: &str,
    now_dt: chrono::DateTime<Utc>,
    threshold: i64,
    open_secs: i64,
) -> Result<(), ApoError> {
    let existing: Option<(String, i64)> = conn
        .query_row(
            "SELECT state, failures FROM circuit_breakers WHERE contact_id = ?1",
            params![contact_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let (prev_state, prev_failures) = existing.unwrap_or_else(|| ("closed".to_string(), 0));
    let new_failures = prev_failures + 1;
    let should_open = prev_state == "half_open" || new_failures >= threshold.max(1);
    let (new_state, next_probe) = if should_open {
        (
            "open",
            Some(format_utc_rfc3339(now_dt + Duration::seconds(open_secs.max(1)))),
        )
    } else {
        ("closed", None)
    };
    conn.execute(
        "INSERT INTO circuit_breakers (contact_id, state, failures, next_probe_at)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(contact_id) DO UPDATE
           SET state = excluded.state,
               failures = excluded.failures,
               next_probe_at = excluded.next_probe_at",
        params![contact_id, new_state, new_failures, next_probe],
    )?;
    Ok(())
}
