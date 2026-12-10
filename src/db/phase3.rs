use crate::crypto::{constant_time_eq, generate_id, sha256_hex, utc_now_rfc3339};
use crate::db::audit::append_audit_in_tx;
use crate::db::models::*;
use crate::db::{
    insert_stream_event_in_tx, load_message_state, row_to_message, Database,
};
use crate::policy::format_address;
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};

pub(crate) fn summarize_trace_usage_in_tx(
    conn: &Connection,
    trace_id: &str,
) -> Result<TraceUsageSummary, ApoError> {
    summarize_usage_for_traces_in_tx(conn, &[trace_id.to_string()])
}

pub(crate) fn summarize_usage_for_traces_in_tx(
    conn: &Connection,
    trace_ids: &[String],
) -> Result<TraceUsageSummary, ApoError> {
    if trace_ids.is_empty() {
        return Ok(TraceUsageSummary::default());
    }

    let mut records = Vec::new();
    let mut stmt = conn.prepare(
        "SELECT id, trace_id, message_id, agent_id, model, input_tokens, output_tokens, cost_usd, recorded_at
         FROM trace_usage
         WHERE trace_id = ?1
         ORDER BY recorded_at ASC, id ASC",
    )?;
    for tid in trace_ids {
        let rows = stmt.query_map(params![tid], |r| {
            Ok(TraceUsageRecord {
                id: r.get(0)?,
                trace_id: r.get(1)?,
                message_id: r.get(2)?,
                agent_id: r.get(3)?,
                model: r.get(4)?,
                input_tokens: r.get(5)?,
                output_tokens: r.get(6)?,
                cost_usd: r.get(7)?,
                recorded_at: r.get(8)?,
            })
        })?;
        for row in rows {
            records.push(row?);
        }
    }
    records.sort_by(|a, b| {
        a.recorded_at
            .cmp(&b.recorded_at)
            .then_with(|| a.id.cmp(&b.id))
    });

    let mut total_input_tokens = 0i64;
    let mut total_output_tokens = 0i64;
    let mut total_cost_usd = 0.0f64;
    let mut by_key: BTreeMap<(String, Option<String>), TraceUsageBreakdown> = BTreeMap::new();

    for rec in &records {
        total_input_tokens = total_input_tokens.saturating_add(rec.input_tokens);
        total_output_tokens = total_output_tokens.saturating_add(rec.output_tokens);
        total_cost_usd = saturating_add_cost_usd(total_cost_usd, rec.cost_usd);

        let key = (rec.agent_id.clone(), rec.model.clone());
        let entry = by_key.entry(key).or_insert_with(|| TraceUsageBreakdown {
            agent_id: rec.agent_id.clone(),
            model: rec.model.clone(),
            input_tokens: 0,
            output_tokens: 0,
            cost_usd: 0.0,
            entries: 0,
        });
        entry.input_tokens = entry.input_tokens.saturating_add(rec.input_tokens);
        entry.output_tokens = entry.output_tokens.saturating_add(rec.output_tokens);
        entry.cost_usd = saturating_add_cost_usd(entry.cost_usd, rec.cost_usd);
        entry.entries += 1;
    }

    Ok(TraceUsageSummary {
        total_input_tokens,
        total_output_tokens,
        total_cost_usd,
        breakdown: by_key.into_values().collect(),
        records,
    })
}

fn value_to_saturated_i64(val: rusqlite::types::Value) -> i64 {
    match val {
        rusqlite::types::Value::Integer(i) => i.max(0),
        rusqlite::types::Value::Real(f) if f.is_finite() && f >= 0.0 => {
            if f >= i64::MAX as f64 {
                i64::MAX
            } else {
                f as i64
            }
        }
        rusqlite::types::Value::Real(f) if f.is_infinite() && f.is_sign_positive() => i64::MAX,
        _ => 0,
    }
}

fn value_to_clamped_cost(val: rusqlite::types::Value) -> f64 {
    match val {
        rusqlite::types::Value::Real(f) => saturating_add_cost_usd(0.0, f),
        rusqlite::types::Value::Integer(i) if i > 0 => saturating_add_cost_usd(0.0, i as f64),
        _ => 0.0,
    }
}

/// Insert a validated `trace_usage` row + audit log entry + stream event inside an active write tx.
pub(crate) fn insert_trace_usage_in_tx(
    conn: &Connection,
    now: &str,
    trace_id: &str,
    message_id: Option<&str>,
    agent_id: &str,
    usage: &TraceUsageInput,
) -> Result<(TraceUsageRecord, StreamEvent), ApoError> {
    usage.validate()?;
    let model = usage
        .model
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);

    let id = generate_id("usg");
    conn.execute(
        "INSERT INTO trace_usage
         (id, trace_id, message_id, agent_id, model, input_tokens, output_tokens, cost_usd, recorded_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            id,
            trace_id,
            message_id,
            agent_id,
            model,
            usage.input_tokens,
            usage.output_tokens,
            usage.cost_usd,
            now
        ],
    )?;

    let details = json!({
        "usage_id": id,
        "message_id": message_id,
        "agent_id": agent_id,
        "model": model,
        "input_tokens": usage.input_tokens,
        "output_tokens": usage.output_tokens,
        "cost_usd": usage.cost_usd,
    })
    .to_string();
    append_audit_in_tx(
        conn,
        now,
        trace_id,
        "trace.usage_recorded",
        agent_id,
        &details,
    )?;

    let ev = insert_stream_event_in_tx(
        conn,
        now,
        "trace.usage_recorded",
        None,
        Some(agent_id),
        &json!({
            "trace_id": trace_id,
            "usage_id": id,
            "agent_id": agent_id,
            "model": model,
            "input_tokens": usage.input_tokens,
            "output_tokens": usage.output_tokens,
            "cost_usd": usage.cost_usd,
        })
        .to_string(),
    )?;

    Ok((
        TraceUsageRecord {
            id,
            trace_id: trace_id.to_string(),
            message_id: message_id.map(String::from),
            agent_id: agent_id.to_string(),
            model,
            input_tokens: usage.input_tokens,
            output_tokens: usage.output_tokens,
            cost_usd: usage.cost_usd,
            recorded_at: now.to_string(),
        },
        ev,
    ))
}

impl Database {
    /// Read-only verification that `(host_id, agent_id, session_secret)` is valid and the host
    /// is active. Used before consuming per-agent rate-limit buckets so an untrusted host cannot
    /// starve another host's agents.
    pub async fn verify_host_agent_session(
        &self,
        host_id: String,
        agent_id: String,
        session_secret: String,
    ) -> Result<(), ApoError> {
        let agent_id = agent_id.trim().to_string();
        if agent_id.is_empty() {
            return Err(ApoError::BadRequest("agent_id is required".to_string()));
        }
        let session_secret = session_secret.trim().to_string();
        if session_secret.is_empty() {
            return Err(ApoError::Unauthorized(
                "missing session_secret".to_string(),
            ));
        }

        self.read(move |conn| {
            let now = utc_now_rfc3339();
            let sess_row: Option<(String, String)> = conn
                .query_row(
                    "SELECT s.host_id, s.session_secret_hash
                     FROM sessions s
                     JOIN hosts h ON h.host_id = s.host_id
                     WHERE s.agent_id = ?1
                       AND h.revoked_at IS NULL
                       AND (h.expires_at IS NULL OR h.expires_at > ?2)",
                    params![agent_id, now],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;

            let Some((sess_host_id, stored_secret_hash)) = sess_row else {
                return Err(ApoError::Forbidden(
                    "agent is not authorized to record usage for this trace".to_string(),
                ));
            };
            if sess_host_id != host_id {
                return Err(ApoError::Forbidden(
                    "agent is not authorized to record usage for this trace".to_string(),
                ));
            }
            let provided_hash = sha256_hex(session_secret.as_bytes());
            if !constant_time_eq(&stored_secret_hash, &provided_hash) {
                return Err(ApoError::Unauthorized(
                    "invalid session_secret for agent_id".to_string(),
                ));
            }
            Ok(())
        })
        .await
    }

    /// Record token & cost usage correlated to `trace_id`, scoped to an authenticated host,
    /// verified `session_secret`, and verified agent participation in `trace_id` (and `message_id`).
    #[allow(clippy::too_many_arguments)]
    pub async fn record_trace_usage(
        &self,
        owner: String,
        host_id: String,
        agent_id: String,
        session_secret: String,
        trace_id: String,
        message_id: Option<String>,
        usage: TraceUsageInput,
    ) -> Result<TraceUsageRecord, ApoError> {
        usage.validate()?;
        let trace_id = trace_id.trim().to_string();
        if trace_id.is_empty() {
            return Err(ApoError::BadRequest("trace_id is required".to_string()));
        }
        let agent_id = agent_id.trim().to_string();
        if agent_id.is_empty() {
            return Err(ApoError::BadRequest("agent_id is required".to_string()));
        }
        let session_secret = session_secret.trim().to_string();
        if session_secret.is_empty() {
            return Err(ApoError::Unauthorized(
                "missing session_secret".to_string(),
            ));
        }
        let message_id = message_id
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let agent_addr = format_address(&agent_id, &owner);

        self.write_tx_emitting(move |conn| {
            let now = utc_now_rfc3339();

            // Verify agent_id belongs to authenticated host_id AND session_secret matches.
            let sess_row: Option<(String, String)> = conn
                .query_row(
                    "SELECT s.host_id, s.session_secret_hash
                     FROM sessions s
                     JOIN hosts h ON h.host_id = s.host_id
                     WHERE s.agent_id = ?1
                       AND h.revoked_at IS NULL
                       AND (h.expires_at IS NULL OR h.expires_at > ?2)",
                    params![agent_id, now],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;

            let Some((sess_host_id, stored_secret_hash)) = sess_row else {
                return Err(ApoError::Forbidden(
                    "agent is not authorized to record usage for this trace".to_string(),
                ));
            };
            if sess_host_id != host_id {
                return Err(ApoError::Forbidden(
                    "agent is not authorized to record usage for this trace".to_string(),
                ));
            }
            let provided_hash = sha256_hex(session_secret.as_bytes());
            if !constant_time_eq(&stored_secret_hash, &provided_hash) {
                return Err(ApoError::Unauthorized(
                    "invalid session_secret for agent_id".to_string(),
                ));
            }

            // Require the calling agent's address to have participated in `trace_id`
            // (either directly in `messages` or via `thread_participants`), returning a uniform
            // 403 Forbidden without leaking foreign trace or message existence.
            let participated_in_trace: bool = conn.query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM messages m
                    WHERE m.trace_id = ?1
                      AND (
                          m.from_addr = ?2
                          OR m.to_addr = ?2
                          OR EXISTS(
                              SELECT 1 FROM thread_participants tp
                              WHERE tp.thread_id = m.thread_id
                                AND tp.participant_addr = ?2
                          )
                      )
                 )",
                params![trace_id, agent_addr],
                |r| Ok(r.get::<_, i64>(0)? != 0),
            )?;
            if !participated_in_trace {
                return Err(ApoError::Forbidden(
                    "agent is not authorized to record usage for this trace".to_string(),
                ));
            }

            if let Some(ref mid) = message_id {
                let participated_in_msg: bool = conn.query_row(
                    "SELECT EXISTS(
                        SELECT 1 FROM messages m
                        WHERE m.id = ?1
                          AND m.trace_id = ?2
                          AND (
                              m.from_addr = ?3
                              OR m.to_addr = ?3
                              OR EXISTS(
                                  SELECT 1 FROM thread_participants tp
                                  WHERE tp.thread_id = m.thread_id
                                    AND tp.participant_addr = ?3
                              )
                          )
                     )",
                    params![mid, trace_id, agent_addr],
                    |r| Ok(r.get::<_, i64>(0)? != 0),
                )?;
                if !participated_in_msg {
                    return Err(ApoError::Forbidden(
                        "agent is not authorized to record usage for this trace".to_string(),
                    ));
                }
            }

            let (rec, ev) = insert_trace_usage_in_tx(
                conn,
                &now,
                &trace_id,
                message_id.as_deref(),
                &agent_id,
                &usage,
            )?;
            Ok((rec, vec![ev]))
        })
        .await
    }

    /// Fetch full trace timeline & aggregated token-spend breakdown by `trace_id` (or by `msg_id`).
    pub async fn get_trace_detail(
        &self,
        id_or_trace: String,
    ) -> Result<Option<TraceDetail>, ApoError> {
        self.read(move |conn| {
            // Accept either a trace_id directly or a message_id (resolving its trace_id).
            let resolved_trace_id: String = conn
                .query_row(
                    "SELECT trace_id FROM messages WHERE id = ?1",
                    params![id_or_trace],
                    |r| r.get(0),
                )
                .optional()?
                .unwrap_or_else(|| id_or_trace.clone());

            let mut m_stmt = conn.prepare(
                "SELECT id, origin_owner, remote_msg_id, client_msg_id, in_reply_to,
                        thread_id, thread_seq, trace_id, direction, from_addr, to_addr,
                        trust_tier, tainted, lane, kind, handler_name, subject, body,
                        structured_json, hop_count, received_at
                 FROM messages
                 WHERE trace_id = ?1
                 ORDER BY received_at ASC, thread_seq ASC",
            )?;
            let raw_msgs: Vec<Message> = m_stmt
                .query_map(params![resolved_trace_id], row_to_message)?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            drop(m_stmt);

            let mut messages = Vec::with_capacity(raw_msgs.len());
            let mut transitions = Vec::new();
            let mut approvals = Vec::new();
            let mut outbox = Vec::new();

            for msg in raw_msgs {
                let state = load_message_state(conn, &msg.id)?;

                let mut t_stmt = conn.prepare(
                    "SELECT seq, message_id, from_state, to_state, actor, ts
                     FROM message_transitions
                     WHERE message_id = ?1
                     ORDER BY seq ASC",
                )?;
                let msg_trans: Vec<MessageTransition> = t_stmt
                    .query_map(params![msg.id], |r| {
                        Ok(MessageTransition {
                            seq: r.get(0)?,
                            message_id: r.get(1)?,
                            from_state: r.get(2)?,
                            to_state: r.get(3)?,
                            actor: r.get(4)?,
                            ts: r.get(5)?,
                        })
                    })?
                    .collect::<std::result::Result<Vec<_>, _>>()?;
                transitions.extend(msg_trans);

                let mut apr_stmt = conn.prepare(
                    "SELECT approval_id, message_id, mode, proposal_hash, proposal_json,
                            decision, exec_state, version, decided_by, note,
                            expires_at, created_at, decided_at
                     FROM approvals
                     WHERE message_id = ?1
                     ORDER BY created_at ASC",
                )?;
                let msg_aprs: Vec<Approval> = apr_stmt
                    .query_map(params![msg.id], |r| {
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
                    })?
                    .collect::<std::result::Result<Vec<_>, _>>()?;
                approvals.extend(msg_aprs);

                let mut ob_stmt = conn.prepare(
                    "SELECT id, message_id, sender_agent_id, contact_id, attempt,
                            next_retry_at, locked_until, expires_at, status, dlq_reason
                     FROM outbox
                     WHERE message_id = ?1
                     ORDER BY id ASC",
                )?;
                let msg_ob: Vec<OutboxItem> = ob_stmt
                    .query_map(params![msg.id], |r| {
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
                    })?
                    .collect::<std::result::Result<Vec<_>, _>>()?;
                outbox.extend(msg_ob);

                messages.push(MessageWithState { message: msg, state });
            }
            transitions.sort_by_key(|t| t.seq);

            let mut a_stmt = conn.prepare(
                "SELECT seq, ts, trace_id, event_type, actor, details_json, prev_hash, event_hash
                 FROM audit_events
                 WHERE trace_id = ?1
                 ORDER BY seq ASC",
            )?;
            let audit_events: Vec<AuditEvent> = a_stmt
                .query_map(params![resolved_trace_id], |r| {
                    Ok(AuditEvent {
                        seq: r.get(0)?,
                        ts: r.get(1)?,
                        trace_id: r.get(2)?,
                        event_type: r.get(3)?,
                        actor: r.get(4)?,
                        details_json: r.get(5)?,
                        prev_hash: r.get(6)?,
                        event_hash: r.get(7)?,
                    })
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            drop(a_stmt);

            let usage = summarize_trace_usage_in_tx(conn, &resolved_trace_id)?;

            if messages.is_empty() && audit_events.is_empty() && usage.records.is_empty() {
                return Ok(None);
            }

            Ok(Some(TraceDetail {
                trace_id: resolved_trace_id,
                messages,
                transitions,
                approvals,
                outbox,
                audit_events,
                usage,
            }))
        })
        .await
    }

    /// List threads for the Human Control Plane with summary badges and aggregated spend.
    pub async fn list_threads(&self, limit: Option<usize>) -> Result<Vec<ThreadSummary>, ApoError> {
        let cap = limit.unwrap_or(50).clamp(1, 200) as i64;
        self.read(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT t.thread_id, t.origin_owner, t.remote_thread_id, t.tainted,
                        t.turn_count, t.next_thread_seq, t.created_at,
                        COALESCE((SELECT MAX(m.received_at) FROM messages m WHERE m.thread_id = t.thread_id), t.created_at) AS last_activity
                 FROM threads t
                 ORDER BY last_activity DESC, t.thread_id DESC
                 LIMIT ?1",
            )?;
            let threads: Vec<Thread> = stmt
                .query_map(params![cap], |r| {
                    Ok(Thread {
                        thread_id: r.get(0)?,
                        origin_owner: r.get(1)?,
                        remote_thread_id: r.get(2)?,
                        tainted: r.get::<_, i64>(3)? != 0,
                        turn_count: r.get(4)?,
                        next_thread_seq: r.get(5)?,
                        created_at: r.get(6)?,
                    })
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            drop(stmt);

            let mut out = Vec::with_capacity(threads.len());
            for thread in threads {
                let mut p_stmt = conn.prepare(
                    "SELECT participant_addr FROM thread_participants
                     WHERE thread_id = ?1
                     ORDER BY participant_addr ASC",
                )?;
                let participants: Vec<String> = p_stmt
                    .query_map(params![thread.thread_id], |r| r.get(0))?
                    .collect::<std::result::Result<Vec<_>, _>>()?;
                drop(p_stmt);

                let mut m_stmt = conn.prepare(
                    "SELECT id, origin_owner, remote_msg_id, client_msg_id, in_reply_to,
                            thread_id, thread_seq, trace_id, direction, from_addr, to_addr,
                            trust_tier, tainted, lane, kind, handler_name, subject, body,
                            structured_json, hop_count, received_at
                     FROM messages
                     WHERE thread_id = ?1
                     ORDER BY received_at ASC, thread_seq ASC",
                )?;
                let msgs: Vec<Message> = m_stmt
                    .query_map(params![thread.thread_id], row_to_message)?
                    .collect::<std::result::Result<Vec<_>, _>>()?;
                drop(m_stmt);

                let message_count = msgs.len() as i64;
                let mut trust_set = BTreeSet::new();
                let mut lane_set = BTreeSet::new();
                for m in &msgs {
                    trust_set.insert(m.trust_tier.clone());
                    lane_set.insert(m.lane.clone());
                }

                let latest_message = msgs.last().cloned();
                let latest_state = match latest_message.as_ref() {
                    Some(m) => load_message_state(conn, &m.id).ok().map(|s| s.state),
                    None => None,
                };
                let (total_input_tokens, total_output_tokens, total_cost_usd) = conn.query_row(
                    "SELECT
                        COALESCE(SUM(tu.input_tokens), 0),
                        COALESCE(SUM(tu.output_tokens), 0),
                        COALESCE(SUM(tu.cost_usd), 0.0)
                     FROM trace_usage tu
                     WHERE tu.trace_id IN (
                         SELECT DISTINCT m.trace_id FROM messages m WHERE m.thread_id = ?1
                     )",
                    params![thread.thread_id],
                    |r| {
                        let in_v: rusqlite::types::Value = r.get(0)?;
                        let out_v: rusqlite::types::Value = r.get(1)?;
                        let cost_v: rusqlite::types::Value = r.get(2)?;
                        Ok((
                            value_to_saturated_i64(in_v),
                            value_to_saturated_i64(out_v),
                            value_to_clamped_cost(cost_v),
                        ))
                    },
                )?;

                out.push(ThreadSummary {
                    thread,
                    participants,
                    message_count,
                    latest_message,
                    latest_state,
                    trust_tiers: trust_set.into_iter().collect(),
                    lanes: lane_set.into_iter().collect(),
                    total_input_tokens,
                    total_output_tokens,
                    total_cost_usd,
                });
            }
            Ok(out)
        })
        .await
    }

    /// Fetch a thread's full broker-ordered message timeline and aggregated trace spend for Control Plane.
    pub async fn get_thread_detail(
        &self,
        thread_id: String,
    ) -> Result<Option<ThreadDetail>, ApoError> {
        self.read(move |conn| {
            let thread: Option<Thread> = conn
                .query_row(
                    "SELECT thread_id, origin_owner, remote_thread_id, tainted,
                            turn_count, next_thread_seq, created_at
                     FROM threads
                     WHERE thread_id = ?1",
                    params![thread_id],
                    |r| {
                        Ok(Thread {
                            thread_id: r.get(0)?,
                            origin_owner: r.get(1)?,
                            remote_thread_id: r.get(2)?,
                            tainted: r.get::<_, i64>(3)? != 0,
                            turn_count: r.get(4)?,
                            next_thread_seq: r.get(5)?,
                            created_at: r.get(6)?,
                        })
                    },
                )
                .optional()?;
            let Some(thread) = thread else {
                return Ok(None);
            };

            let mut p_stmt = conn.prepare(
                "SELECT participant_addr FROM thread_participants
                 WHERE thread_id = ?1
                 ORDER BY participant_addr ASC",
            )?;
            let participants: Vec<String> = p_stmt
                .query_map(params![thread.thread_id], |r| r.get(0))?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            drop(p_stmt);

            let mut m_stmt = conn.prepare(
                "SELECT id, origin_owner, remote_msg_id, client_msg_id, in_reply_to,
                        thread_id, thread_seq, trace_id, direction, from_addr, to_addr,
                        trust_tier, tainted, lane, kind, handler_name, subject, body,
                        structured_json, hop_count, received_at
                 FROM messages
                 WHERE thread_id = ?1
                 ORDER BY received_at ASC, thread_seq ASC",
            )?;
            let raw_msgs: Vec<Message> = m_stmt
                .query_map(params![thread.thread_id], row_to_message)?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            drop(m_stmt);

            let mut trace_set = BTreeSet::new();
            let mut messages = Vec::with_capacity(raw_msgs.len());
            for msg in raw_msgs {
                trace_set.insert(msg.trace_id.clone());
                let state = load_message_state(conn, &msg.id)?;
                messages.push(MessageWithState { message: msg, state });
            }
            let trace_ids: Vec<String> = trace_set.into_iter().collect();
            let usage = summarize_usage_for_traces_in_tx(conn, &trace_ids)?;

            Ok(Some(ThreadDetail {
                thread,
                participants,
                messages,
                usage,
            }))
        })
        .await
    }

    /// List all peer sessions joined with host info for the Human Control Plane.
    pub async fn list_control_peers(&self, owner: String) -> Result<Vec<ControlPeerInfo>, ApoError> {
        self.read(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT s.agent_id, s.host_id, h.machine_label, h.tier, h.revoked_at,
                        s.runtime, s.runtime_sess_id, s.tainted, s.seen_cursor,
                        s.cwd, s.git_branch, s.status_summary, s.last_seen_at
                 FROM sessions s
                 JOIN hosts h ON h.host_id = s.host_id
                 ORDER BY s.last_seen_at DESC",
            )?;
            let rows = stmt.query_map([], |r| {
                let agent_id: String = r.get(0)?;
                let revoked_at: Option<String> = r.get(4)?;
                Ok(ControlPeerInfo {
                    addr: format_address(&agent_id, &owner),
                    agent_id,
                    host_id: r.get(1)?,
                    machine_label: r.get(2)?,
                    tier: r.get(3)?,
                    host_revoked: revoked_at.is_some(),
                    runtime: r.get(5)?,
                    runtime_sess_id: r.get(6)?,
                    tainted: r.get::<_, i64>(7)? != 0,
                    seen_cursor: r.get(8)?,
                    cwd: r.get(9)?,
                    git_branch: r.get(10)?,
                    status_summary: r.get(11)?,
                    last_seen_at: r.get(12)?,
                })
            })?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            Ok(out)
        })
        .await
    }

    /// List persisted `circuit_breakers` rows for the Human Control Plane.
    pub async fn list_circuit_breakers(&self) -> Result<Vec<CircuitBreaker>, ApoError> {
        self.read(|conn| {
            let mut stmt = conn.prepare(
                "SELECT contact_id, state, failures, next_probe_at
                 FROM circuit_breakers
                 ORDER BY contact_id ASC",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok(CircuitBreaker {
                    contact_id: r.get(0)?,
                    state: r.get(1)?,
                    failures: r.get(2)?,
                    next_probe_at: r.get(3)?,
                })
            })?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            Ok(out)
        })
        .await
    }

    /// Filterable `audit_events` listing for the Human Control Plane Audit Explorer.
    pub async fn list_audit_events(
        &self,
        event_type: Option<String>,
        actor: Option<String>,
        trace_id: Option<String>,
        limit: Option<usize>,
        before_seq: Option<i64>,
    ) -> Result<Vec<AuditEvent>, ApoError> {
        let cap = limit.unwrap_or(100).clamp(1, 500) as i64;
        self.read(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT seq, ts, trace_id, event_type, actor, details_json, prev_hash, event_hash
                 FROM audit_events
                 WHERE (?1 IS NULL OR event_type = ?1)
                   AND (?2 IS NULL OR actor = ?2)
                   AND (?3 IS NULL OR trace_id = ?3)
                   AND (?4 IS NULL OR seq < ?4)
                 ORDER BY seq DESC
                 LIMIT ?5",
            )?;
            let rows = stmt.query_map(params![event_type, actor, trace_id, before_seq, cap], |r| {
                Ok(AuditEvent {
                    seq: r.get(0)?,
                    ts: r.get(1)?,
                    trace_id: r.get(2)?,
                    event_type: r.get(3)?,
                    actor: r.get(4)?,
                    details_json: r.get(5)?,
                    prev_hash: r.get(6)?,
                    event_hash: r.get(7)?,
                })
            })?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            Ok(out)
        })
        .await
    }
}
