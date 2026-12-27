//! Optional execution tracking. The delivery lease is the single authority for a run.
use super::*;
use serde_json::Value;

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum WorkAction {
    Start,
    Renew,
}

pub(crate) struct WorkUpdate {
    pub id: String,
    pub action: WorkAction,
    pub fence: String,
    pub progress: Option<u8>,
}

impl Database {
    pub async fn work_status(
        &self,
        owner: String,
        session: Session,
        id: String,
    ) -> Result<Value, ApoError> {
        let addr = format_address(&session.agent_id, &owner);
        self.read(move |conn| {
            let tx = conn.unchecked_transaction()?;
            let participant: bool = tx
                .query_row(
                    "SELECT to_addr = ?1 OR from_addr = ?1 FROM messages WHERE id = ?2",
                    params![addr, id],
                    |row| row.get(0),
                )
                .optional()?
                .ok_or_else(|| ApoError::NotFound("unknown message".into()))?;
            if !participant {
                return Err(ApoError::Forbidden(
                    "not a participant in this delivery".into(),
                ));
            }
            status(&tx, &id, &utc_now_rfc3339())
        })
        .await
    }

    pub(crate) async fn update_work(
        &self,
        owner: String,
        session: Session,
        update: WorkUpdate,
        ttl: i64,
    ) -> Result<Value, ApoError> {
        let WorkUpdate {
            id,
            action,
            fence,
            progress,
        } = update;
        let addr = format_address(&session.agent_id, &owner);
        self.write_tx(move |conn| {
            let now_dt = Utc::now();
            let now = format_utc_rfc3339(now_dt);
            let msg = load_message(conn, &id)
                .map_err(|_| ApoError::NotFound("unknown message".into()))?;
            if msg.to_addr != addr {
                return Err(ApoError::Forbidden(
                    "not a participant in this delivery".into(),
                ));
            }
            if let Some(h) = check_halts_in_tx(
                conn,
                &[
                    "global".into(),
                    format!("agent:{}", session.agent_id),
                    format!("contact:{}", msg.origin_owner),
                ],
            )? {
                return Err(ApoError::Halted {
                    scope: h.scope,
                    reason: h.reason,
                });
            }
            let st = load_message_state(conn, &id)?;
            if st.state != "in_progress"
                || st.claimed_by.as_deref() != Some(&session.agent_id)
                || st.lease_until.as_ref().is_none_or(|s| s <= &now)
                || st.expires_at.as_ref().is_some_and(|s| s <= &now)
                || !st
                    .fence_token
                    .as_ref()
                    .is_some_and(|expected| constant_time_eq(expected, &fence))
            {
                return Err(ApoError::Conflict(
                    "a current delivery lease is required".into(),
                ));
            }
            let mut until = compute_expiry_rfc3339(now_dt, ttl);
            if let Some(exp) = st.expires_at {
                until = until.min(exp);
            }
            // Renewals do not transfer ownership. A reclaim always increments the version.
            if action == WorkAction::Start {
                conn.execute(
                    "INSERT INTO message_work(message_id,claim_version,attempt,progress,updated_at)
                    VALUES (?1,?2,1,0,?3) ON CONFLICT(message_id) DO UPDATE SET
                    claim_version=?2,attempt=attempt+1,progress=0,updated_at=?3,outcome=NULL
                    WHERE claim_version != ?2",
                    params![id, st.version, now],
                )?;
            }
            if conn.execute(
                "UPDATE message_work SET progress=COALESCE(?1,progress),updated_at=?2
                WHERE message_id=?3 AND claim_version=?4 AND outcome IS NULL",
                params![progress, now, id, st.version],
            )? != 1
            {
                return Err(ApoError::Conflict("start work on this lease first".into()));
            }
            conn.execute(
                "UPDATE message_state SET lease_until=?1,updated_at=?2 WHERE message_id=?3",
                params![until, now, id],
            )?;
            append_audit_in_tx(
                conn,
                &now,
                &msg.trace_id,
                if action == WorkAction::Start {
                    "work.started"
                } else {
                    "work.renewed"
                },
                &session.agent_id,
                &json!({"message_id":id,"progress":progress,"lease_until":until}).to_string(),
            )?;
            status(conn, &id, &now)
        })
        .await
    }
}

// A delivery may never have started work. Once tracked, only the claim that
// started the current attempt may complete it, even after a lease sweep.
pub(super) fn complete_delivery_in_tx(
    conn: &Connection,
    st: &MessageState,
    actor: &str,
    now: &str,
    outcome: Option<&str>,
) -> Result<(), ApoError> {
    let claim = conn
        .query_row(
            "SELECT claim_version FROM message_work WHERE message_id=?1 AND outcome IS NULL",
            [&st.message_id],
            |row| row.get::<_, i64>(0),
        )
        .optional()?;
    if let Some(version) = claim {
        if st.state != "in_progress" || version != st.version {
            return Err(ApoError::Conflict(
                "call start_work on the reclaimed lease before completing".into(),
            ));
        }
        conn.execute(
            "UPDATE message_work SET outcome=?1, updated_at=?2
             WHERE message_id=?3 AND claim_version=?4 AND outcome IS NULL",
            params![outcome.unwrap_or("completed"), now, st.message_id, version],
        )?;
    } else if outcome.is_some() {
        return Err(ApoError::Conflict(
            "no active execution on this lease".into(),
        ));
    }

    if !transition_state_cas_in_tx(
        conn,
        &st.message_id,
        &st.state,
        st.version,
        "completed",
        now,
        actor,
        Some((None, None, None)),
    )? {
        return Err(ApoError::Conflict(
            "CAS conflict acknowledging message".into(),
        ));
    }
    Ok(())
}

fn status(conn: &Connection, id: &str, now: &str) -> Result<Value, ApoError> {
    let st = load_message_state(conn, id)?;
    let run = conn
        .query_row(
            "SELECT claim_version, attempt, progress, outcome, updated_at
         FROM message_work WHERE message_id = ?1",
            [id],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, String>(4)?,
                ))
            },
        )
        .optional()?;
    let (version, attempt, progress, outcome, updated) = run.unwrap_or_default();
    let execution = if let Some(outcome) = outcome.as_deref() {
        outcome
    } else if attempt == 0 {
        "not_started"
    } else if st.state == "expired" || st.expires_at.as_deref().is_some_and(|exp| exp <= now) {
        "expired"
    } else if st.state == "in_progress"
        && st.version == version
        && st.lease_until.as_deref().is_some_and(|lu| lu > now)
    {
        "running"
    } else {
        "interrupted"
    };
    Ok(json!({
        "message_id": id,
        "delivery": st.state,
        "execution": execution,
        "attempt": attempt,
        "progress": if execution == "completed" { 100 } else { progress },
        "updated_at": (attempt > 0).then_some(updated),
        "lease_until": st.lease_until,
        "expires_at": st.expires_at,
    }))
}
