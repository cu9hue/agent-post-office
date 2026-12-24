use super::*;

pub fn grok_host_id(agent_id: &str) -> String {
    format!("hst_grok_{agent_id}")
}

impl Database {
    /// Only a local operator can create a permanent bot. No host credential is issued.
    pub fn enroll_grok_sync(
        &self,
        agent_id: String,
        actor: String,
        rotate: bool,
    ) -> Result<String, ApoError> {
        validate_agent_id(&agent_id)?;
        if matches!(agent_id.as_str(), "." | "..") {
            return Err(ApoError::BadRequest(
                "bot ID must be a URL path segment".into(),
            ));
        }
        self.write_tx_sync(move |conn| {
            let now = utc_now_rfc3339();
            let host_id = grok_host_id(&agent_id);
            let token = generate_token("apo_grok");
            let hash = sha256_hex(token.as_bytes());
            let event = if rotate {
                let n = conn.execute(
                    "UPDATE sessions SET session_secret_hash = ?1
                     WHERE agent_id = ?2 AND runtime = 'grok' AND host_id = ?3
                       AND EXISTS (SELECT 1 FROM hosts WHERE host_id = ?3 AND revoked_at IS NULL)",
                    params![hash, agent_id, host_id],
                )?;
                if n != 1 {
                    return Err(ApoError::NotFound("no active Grok bot with that ID".into()));
                }
                "grok.rotated"
            } else {
                let taken: bool = conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM sessions WHERE agent_id = ?1)",
                    params![agent_id], |row| row.get(0),
                )?;
                if taken {
                    return Err(ApoError::Conflict("agent ID already enrolled".into()));
                }
                // An empty token_hash cannot match a SHA-256 digest on the host plane.
                conn.execute(
                    "INSERT INTO hosts(host_id, machine_label, tier, token_hash)
                     VALUES (?1, ?2, 'untrusted_dev', '')",
                    params![host_id, format!("grok-{agent_id}")],
                )?;
                conn.execute(
                    "INSERT INTO sessions(agent_id, host_id, runtime, runtime_sess_id, session_secret_hash, tainted, last_seen_at)
                     VALUES (?1, ?2, 'grok', ?1, ?3, 1, ?4)",
                    params![agent_id, host_id, hash, now],
                )?;
                "grok.enrolled"
            };
            append_audit_in_tx(
                conn, &now, &generate_id("trc"), event, &actor,
                &json!({"host_id":host_id,"agent_id":agent_id}).to_string(),
            )?;
            Ok(token)
        })
    }
}

impl Database {
    /// Snapshot the latest delivery without acquiring the bot's inbox lease.
    pub(crate) async fn grok_wakeup_seq(
        &self,
        agent_id: String,
        owner: String,
    ) -> Result<Option<i64>, ApoError> {
        self.read(move |conn| {
            let tx = conn.unchecked_transaction()?;
            let now = utc_now_rfc3339();
            let scopes = ["global".to_owned(), format!("agent:{agent_id}")];
            if check_halts_in_tx(&tx, &scopes)?.is_some()
                || count_deliverable_for_addr(&tx, &format_address(&agent_id, &owner), &now)? == 0
            {
                return Ok(None);
            }
            Ok(tx.query_row(
                "SELECT MAX(e.event_seq) FROM stream_events e
                 JOIN hosts h ON h.host_id = e.target_host_id
                 WHERE e.target_host_id = ?1 AND e.target_agent_id = ?2
                   AND e.event_type = 'message.deliverable'
                   AND h.revoked_at IS NULL AND (h.expires_at IS NULL OR h.expires_at > ?3)",
                params![grok_host_id(&agent_id), agent_id, now],
                |row| row.get(0),
            )?)
        })
        .await
    }
}
