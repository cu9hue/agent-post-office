pub mod audit;
pub mod models;
pub mod schema;

use crate::crypto::{constant_time_eq, generate_id, generate_token, sha256_hex, KeyPair};
use crate::db::audit::{append_audit_in_tx, verify_audit_chain, write_signed_checkpoint};
use crate::db::models::*;
use crate::policy::{
    check_send_policy, compute_tainted_flag, format_address, halt_scopes_for_send, parse_address,
    should_taint_reader_session, Tier,
};
use anyhow::{anyhow, Context, Result};
use chrono::{Duration, Utc};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc};

type WriteJob = Box<dyn FnOnce(&mut Connection) + Send + 'static>;

/// Single-writer SQLite WAL database handle.
/// All mutations (including every `audit_events` insert) serialize through a single writer thread
/// executing inside `BEGIN IMMEDIATE` transactions.
#[derive(Clone)]
pub struct Database {
    path: PathBuf,
    writer_tx: mpsc::Sender<WriteJob>,
    _guard: Arc<WriterGuard>,
}

struct WriterGuard {
    // Dropped when last Database clone drops, closing writer_tx naturally.
    _marker: (),
}

impl Database {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        let mut writer_conn = Connection::open(path)
            .with_context(|| format!("open sqlite database {}", path.display()))?;
        schema::init_schema(&writer_conn)?;

        let (tx, rx) = mpsc::channel::<WriteJob>();
        std::thread::Builder::new()
            .name("apo-sqlite-writer".to_string())
            .spawn(move || {
                while let Ok(job) = rx.recv() {
                    job(&mut writer_conn);
                }
            })
            .context("spawn sqlite single-writer thread")?;

        Ok(Self {
            path: path.to_path_buf(),
            writer_tx: tx,
            _guard: Arc::new(WriterGuard { _marker: () }),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Execute a closure inside a serialized `BEGIN IMMEDIATE` transaction on the single-writer thread.
    pub fn write_tx_sync<F, T>(&self, f: F) -> Result<T, ApoError>
    where
        F: FnOnce(&Connection) -> Result<T, ApoError> + Send + 'static,
        T: Send + 'static,
    {
        let (resp_tx, resp_rx) = mpsc::sync_channel(1);
        let job: WriteJob = Box::new(move |conn: &mut Connection| {
            let res = (|| {
                conn.execute_batch("BEGIN IMMEDIATE;")?;
                match f(conn) {
                    Ok(val) => {
                        conn.execute_batch("COMMIT;")?;
                        Ok(val)
                    }
                    Err(err) => {
                        let _ = conn.execute_batch("ROLLBACK;");
                        Err(err)
                    }
                }
            })();
            let _ = resp_tx.send(res);
        });
        self.writer_tx
            .send(job)
            .map_err(|_| ApoError::Internal(anyhow!("sqlite writer actor stopped")))?;
        resp_rx
            .recv()
            .map_err(|_| ApoError::Internal(anyhow!("sqlite writer actor dropped response")))?
    }

    /// Async wrapper over `write_tx_sync` using a tokio oneshot channel so tokio workers never block.
    pub async fn write_tx<F, T>(&self, f: F) -> Result<T, ApoError>
    where
        F: FnOnce(&Connection) -> Result<T, ApoError> + Send + 'static,
        T: Send + 'static,
    {
        let (resp_tx, resp_rx) = tokio::sync::oneshot::channel();
        let job: WriteJob = Box::new(move |conn: &mut Connection| {
            let res = (|| {
                conn.execute_batch("BEGIN IMMEDIATE;")?;
                match f(conn) {
                    Ok(val) => {
                        conn.execute_batch("COMMIT;")?;
                        Ok(val)
                    }
                    Err(err) => {
                        let _ = conn.execute_batch("ROLLBACK;");
                        Err(err)
                    }
                }
            })();
            let _ = resp_tx.send(res);
        });
        self.writer_tx
            .send(job)
            .map_err(|_| ApoError::Internal(anyhow!("sqlite writer actor stopped")))?;
        resp_rx
            .await
            .map_err(|_| ApoError::Internal(anyhow!("sqlite writer actor dropped response")))?
    }

    /// Open a short-lived WAL read connection.
    pub fn read_sync<F, T>(&self, f: F) -> Result<T, ApoError>
    where
        F: FnOnce(&Connection) -> Result<T, ApoError>,
    {
        let conn = Connection::open(&self.path)
            .with_context(|| format!("open sqlite reader {}", self.path.display()))?;
        schema::configure_pragmas(&conn).map_err(ApoError::Internal)?;
        f(&conn)
    }

    pub async fn read<F, T>(&self, f: F) -> Result<T, ApoError>
    where
        F: FnOnce(&Connection) -> Result<T, ApoError> + Send + 'static,
        T: Send + 'static,
    {
        let path = self.path.clone();
        tokio::task::spawn_blocking(move || {
            let conn = Connection::open(&path)
                .with_context(|| format!("open sqlite reader {}", path.display()))?;
            schema::configure_pragmas(&conn).map_err(ApoError::Internal)?;
            f(&conn)
        })
        .await
        .map_err(|e| ApoError::Internal(anyhow!("join read task: {}", e)))?
    }

    // -------------------------------------------------------------------------
    // Hosts
    // -------------------------------------------------------------------------

    pub fn enroll_host_sync(
        &self,
        machine_label: &str,
        tier: Tier,
        expires_at: Option<String>,
        actor: &str,
    ) -> Result<(Host, String /* raw_host_token */), ApoError> {
        let host_id = generate_id("hst");
        let raw_token = generate_token("apo_host");
        let token_hash = sha256_hex(raw_token.as_bytes());
        let label = machine_label.to_string();
        let tier_str = tier.as_str().to_string();
        let actor = actor.to_string();

        let host = self.write_tx_sync(move |conn| {
            let now = Utc::now().to_rfc3339();
            conn.execute(
                "INSERT INTO hosts (host_id, machine_label, tier, token_hash, expires_at, revoked_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, NULL)",
                params![host_id, label, tier_str, token_hash, expires_at],
            )?;
            let details = json!({
                "host_id": host_id,
                "machine_label": label,
                "tier": tier_str,
                "expires_at": expires_at,
            })
            .to_string();
            append_audit_in_tx(
                conn,
                &now,
                &generate_id("trc"),
                "host.enrolled",
                &actor,
                &details,
            )?;
            Ok(Host {
                host_id,
                machine_label: label,
                tier: tier_str,
                expires_at,
                revoked_at: None,
            })
        })?;
        Ok((host, raw_token))
    }

    pub async fn authenticate_host(&self, raw_token: &str) -> Result<Option<Host>, ApoError> {
        let token_hash = sha256_hex(raw_token.as_bytes());
        let now = Utc::now().to_rfc3339();
        self.read(move |conn| {
            let row: Option<(Host, String)> = conn
                .query_row(
                    "SELECT host_id, machine_label, tier, token_hash, expires_at, revoked_at
                     FROM hosts
                     WHERE token_hash = ?1",
                    params![token_hash],
                    |r| {
                        Ok((
                            Host {
                                host_id: r.get(0)?,
                                machine_label: r.get(1)?,
                                tier: r.get(2)?,
                                expires_at: r.get(4)?,
                                revoked_at: r.get(5)?,
                            },
                            r.get(3)?,
                        ))
                    },
                )
                .optional()?;

            let Some((host, stored_hash)) = row else {
                return Ok(None);
            };
            if !constant_time_eq(&stored_hash, &token_hash) {
                return Ok(None);
            }
            if host.revoked_at.is_some() {
                return Ok(None);
            }
            if let Some(ref exp) = host.expires_at {
                if exp.as_str() <= now.as_str() {
                    return Ok(None);
                }
            }
            Ok(Some(host))
        })
        .await
    }

    pub async fn revoke_host(&self, host_id: String, actor: String) -> Result<bool, ApoError> {
        self.write_tx(move |conn| {
            let now = Utc::now().to_rfc3339();
            let updated = conn.execute(
                "UPDATE hosts SET revoked_at = ?1 WHERE host_id = ?2 AND revoked_at IS NULL",
                params![now, host_id],
            )?;
            if updated > 0 {
                let details = json!({ "host_id": host_id }).to_string();
                append_audit_in_tx(
                    conn,
                    &now,
                    &generate_id("trc"),
                    "host.revoked",
                    &actor,
                    &details,
                )?;
            }
            Ok(updated > 0)
        })
        .await
    }

    pub async fn list_hosts(&self) -> Result<Vec<Host>, ApoError> {
        self.read(|conn| {
            let mut stmt = conn.prepare(
                "SELECT host_id, machine_label, tier, expires_at, revoked_at
                 FROM hosts ORDER BY host_id ASC",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok(Host {
                    host_id: r.get(0)?,
                    machine_label: r.get(1)?,
                    tier: r.get(2)?,
                    expires_at: r.get(3)?,
                    revoked_at: r.get(4)?,
                })
            })?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r?);
            }
            Ok(out)
        })
        .await
    }

    // -------------------------------------------------------------------------
    // Sessions
    // -------------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    pub async fn upsert_session(
        &self,
        host: Host,
        runtime: String,
        runtime_sess_id: String,
        cwd: Option<String>,
        git_branch: Option<String>,
        preferred_agent_id: Option<String>,
        refresh_only: bool,
    ) -> Result<(Session, Option<String /* raw_session_secret */>), ApoError> {
        if runtime.trim().is_empty() || runtime_sess_id.trim().is_empty() {
            return Err(ApoError::BadRequest(
                "runtime and runtime_sess_id are required".to_string(),
            ));
        }
        self.write_tx(move |conn| {
            let now = Utc::now().to_rfc3339();
            let existing: Option<Session> = conn
                .query_row(
                    "SELECT agent_id, host_id, runtime, runtime_sess_id, tainted, seen_cursor,
                            cwd, git_branch, status_summary, last_seen_at
                     FROM sessions
                     WHERE host_id = ?1 AND runtime = ?2 AND runtime_sess_id = ?3",
                    params![host.host_id, runtime, runtime_sess_id],
                    row_to_session,
                )
                .optional()?;

            if let Some(mut sess) = existing {
                let raw_secret = if refresh_only {
                    conn.execute(
                        "UPDATE sessions
                         SET cwd = COALESCE(?1, cwd),
                             git_branch = COALESCE(?2, git_branch),
                             last_seen_at = ?3
                         WHERE agent_id = ?4",
                        params![cwd, git_branch, now, sess.agent_id],
                    )?;
                    None
                } else {
                    let fresh = generate_token("apo_sess");
                    let hash = sha256_hex(fresh.as_bytes());
                    conn.execute(
                        "UPDATE sessions
                         SET session_secret_hash = ?1,
                             cwd = COALESCE(?2, cwd),
                             git_branch = COALESCE(?3, git_branch),
                             last_seen_at = ?4
                         WHERE agent_id = ?5",
                        params![hash, cwd, git_branch, now, sess.agent_id],
                    )?;
                    Some(fresh)
                };
                if cwd.is_some() {
                    sess.cwd = cwd;
                }
                if git_branch.is_some() {
                    sess.git_branch = git_branch;
                }
                sess.last_seen_at = now;
                return Ok((sess, raw_secret));
            }

            let agent_id = if let Some(pref) = preferred_agent_id.filter(|s| !s.trim().is_empty()) {
                let taken: Option<String> = conn
                    .query_row(
                        "SELECT agent_id FROM sessions WHERE agent_id = ?1",
                        params![pref],
                        |r| r.get(0),
                    )
                    .optional()?;
                if taken.is_none() {
                    pref
                } else {
                    derive_agent_id(&host.machine_label, &runtime, &host.host_id, &runtime_sess_id)
                }
            } else {
                derive_agent_id(&host.machine_label, &runtime, &host.host_id, &runtime_sess_id)
            };

            let raw_secret = generate_token("apo_sess");
            let secret_hash = sha256_hex(raw_secret.as_bytes());
            let initial_tainted: i64 = if host.tier == Tier::UntrustedDev.as_str() {
                1
            } else {
                0
            };

            conn.execute(
                "INSERT INTO sessions
                 (agent_id, host_id, runtime, runtime_sess_id, session_secret_hash, tainted, seen_cursor, cwd, git_branch, status_summary, last_seen_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, ?7, ?8, NULL, ?9)",
                params![
                    agent_id,
                    host.host_id,
                    runtime,
                    runtime_sess_id,
                    secret_hash,
                    initial_tainted,
                    cwd,
                    git_branch,
                    now
                ],
            )?;

            let details = json!({
                "agent_id": agent_id,
                "host_id": host.host_id,
                "runtime": runtime,
                "tier": host.tier,
            })
            .to_string();
            append_audit_in_tx(
                conn,
                &now,
                &generate_id("trc"),
                "session.registered",
                &agent_id,
                &details,
            )?;

            Ok((
                Session {
                    agent_id,
                    host_id: host.host_id,
                    runtime,
                    runtime_sess_id,
                    tainted: initial_tainted != 0,
                    seen_cursor: 0,
                    cwd,
                    git_branch,
                    status_summary: None,
                    last_seen_at: now,
                },
                Some(raw_secret),
            ))
        })
        .await
    }

    pub async fn authenticate_session(
        &self,
        host_id: &str,
        agent_id: &str,
        raw_secret: &str,
    ) -> Result<Option<(Session, Host)>, ApoError> {
        let host_id = host_id.to_string();
        let agent_id = agent_id.to_string();
        let secret_hash = sha256_hex(raw_secret.as_bytes());
        self.read(move |conn| {
            let row: Option<(Session, String, Host)> = conn
                .query_row(
                    "SELECT s.agent_id, s.host_id, s.runtime, s.runtime_sess_id, s.tainted,
                            s.seen_cursor, s.cwd, s.git_branch, s.status_summary, s.last_seen_at,
                            s.session_secret_hash,
                            h.host_id, h.machine_label, h.tier, h.expires_at, h.revoked_at
                     FROM sessions s
                     JOIN hosts h ON h.host_id = s.host_id
                     WHERE s.agent_id = ?1 AND s.host_id = ?2",
                    params![agent_id, host_id],
                    |r| {
                        let sess = Session {
                            agent_id: r.get(0)?,
                            host_id: r.get(1)?,
                            runtime: r.get(2)?,
                            runtime_sess_id: r.get(3)?,
                            tainted: r.get::<_, i64>(4)? != 0,
                            seen_cursor: r.get(5)?,
                            cwd: r.get(6)?,
                            git_branch: r.get(7)?,
                            status_summary: r.get(8)?,
                            last_seen_at: r.get(9)?,
                        };
                        let stored_hash: String = r.get(10)?;
                        let host = Host {
                            host_id: r.get(11)?,
                            machine_label: r.get(12)?,
                            tier: r.get(13)?,
                            expires_at: r.get(14)?,
                            revoked_at: r.get(15)?,
                        };
                        Ok((sess, stored_hash, host))
                    },
                )
                .optional()?;

            let Some((sess, stored_hash, host)) = row else {
                return Ok(None);
            };
            if !constant_time_eq(&stored_hash, &secret_hash) {
                return Ok(None);
            }
            Ok(Some((sess, host)))
        })
        .await
    }

    pub async fn list_active_peers(
        &self,
        owner: String,
        active_window_mins: i64,
    ) -> Result<Vec<PeerInfo>, ApoError> {
        let cutoff = (Utc::now() - Duration::minutes(active_window_mins)).to_rfc3339();
        self.read(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT s.agent_id, s.host_id, h.machine_label, h.tier, s.runtime,
                        s.tainted, s.cwd, s.git_branch, s.status_summary, s.last_seen_at
                 FROM sessions s
                 JOIN hosts h ON h.host_id = s.host_id
                 WHERE s.last_seen_at >= ?1 AND h.revoked_at IS NULL
                 ORDER BY s.last_seen_at DESC",
            )?;
            let rows = stmt.query_map(params![cutoff], |r| {
                let agent_id: String = r.get(0)?;
                Ok(PeerInfo {
                    addr: format_address(&agent_id, &owner),
                    agent_id,
                    host_id: r.get(1)?,
                    machine_label: r.get(2)?,
                    tier: r.get(3)?,
                    runtime: r.get(4)?,
                    tainted: r.get::<_, i64>(5)? != 0,
                    cwd: r.get(6)?,
                    git_branch: r.get(7)?,
                    status_summary: r.get(8)?,
                    last_seen_at: r.get(9)?,
                })
            })?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r?);
            }
            Ok(out)
        })
        .await
    }

    pub async fn list_all_sessions(&self) -> Result<Vec<Session>, ApoError> {
        self.read(|conn| {
            let mut stmt = conn.prepare(
                "SELECT agent_id, host_id, runtime, runtime_sess_id, tainted, seen_cursor,
                        cwd, git_branch, status_summary, last_seen_at
                 FROM sessions ORDER BY last_seen_at DESC",
            )?;
            let rows = stmt.query_map([], row_to_session)?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r?);
            }
            Ok(out)
        })
        .await
    }

    pub async fn update_presence(
        &self,
        agent_id: String,
        cwd: Option<String>,
        git_branch: Option<String>,
        status_summary: Option<String>,
    ) -> Result<Session, ApoError> {
        self.write_tx(move |conn| {
            let now = Utc::now().to_rfc3339();
            let updated = conn.execute(
                "UPDATE sessions
                 SET cwd = COALESCE(?1, cwd),
                     git_branch = COALESCE(?2, git_branch),
                     status_summary = COALESCE(?3, status_summary),
                     last_seen_at = ?4
                 WHERE agent_id = ?5",
                params![cwd, git_branch, status_summary, now, agent_id],
            )?;
            if updated == 0 {
                return Err(ApoError::NotFound(format!("session not found: {}", agent_id)));
            }
            let sess = conn.query_row(
                "SELECT agent_id, host_id, runtime, runtime_sess_id, tainted, seen_cursor,
                        cwd, git_branch, status_summary, last_seen_at
                 FROM sessions WHERE agent_id = ?1",
                params![agent_id],
                row_to_session,
            )?;
            Ok(sess)
        })
        .await
    }

    // -------------------------------------------------------------------------
    // Messages, Threads, Dual-CAS, Leases, Taint
    // -------------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    pub async fn send_internal_message(
        &self,
        owner: String,
        sender_session: Session,
        sender_host: Host,
        to_raw: String,
        body: String,
        subject: Option<String>,
        kind: String,
        thread_id: Option<String>,
        client_msg_id: Option<String>,
        structured_json: Option<String>,
        ttl_secs: i64,
    ) -> Result<SendMessageResult, ApoError> {
        let sender_tier = Tier::parse(&sender_host.tier)?;
        let (to_agent_id, target_owner) = parse_address(&to_raw, &owner)?;
        let from_addr = format_address(&sender_session.agent_id, &owner);
        let to_addr = format_address(&to_agent_id, &target_owner);

        self.write_tx(move |conn| {
            let now_dt = Utc::now();
            let now = now_dt.to_rfc3339();

            // Refresh sender last_seen_at
            conn.execute(
                "UPDATE sessions SET last_seen_at = ?1 WHERE agent_id = ?2",
                params![now, sender_session.agent_id],
            )?;

            // Check halts first
            let halt_scopes = halt_scopes_for_send(
                &sender_session.agent_id,
                &to_agent_id,
                &target_owner,
                &owner,
            );
            if let Some(halt) = check_halts_in_tx(conn, &halt_scopes)? {
                return Err(ApoError::Halted {
                    scope: halt.scope,
                    reason: halt.reason,
                });
            }

            // Idempotency check on (origin_owner, from_addr, client_msg_id)
            if let Some(ref cid) = client_msg_id {
                if let Some(existing_msg) = find_message_by_client_id(conn, &owner, &from_addr, cid)? {
                    let state = load_message_state(conn, &existing_msg.id)?;
                    let latest_seq = current_max_stream_seq(conn)?;
                    return Ok(SendMessageResult {
                        message: existing_msg,
                        state,
                        committed_event_seq: latest_seq,
                        stream_events: Vec::new(),
                        was_duplicate: true,
                    });
                }
            }

            // Lookup recipient tier if internal
            let target_info: Option<(String /* host_id */, String /* tier */)> =
                if target_owner == owner {
                    conn.query_row(
                        "SELECT s.host_id, h.tier
                         FROM sessions s
                         JOIN hosts h ON h.host_id = s.host_id
                         WHERE s.agent_id = ?1 AND h.revoked_at IS NULL",
                        params![to_agent_id],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()?
                } else {
                    None
                };

            let target_tier = match &target_info {
                Some((_, t)) => Some(Tier::parse(t)?),
                None => None,
            };

            // Re-read sender's current sticky taint from DB inside tx
            let sender_tainted: bool = conn.query_row(
                "SELECT tainted FROM sessions WHERE agent_id = ?1",
                params![sender_session.agent_id],
                |r| Ok(r.get::<_, i64>(0)? != 0),
            )?;

            // Enforce tier ACL + external send policy
            check_send_policy(
                sender_tier,
                sender_tainted,
                &target_owner,
                &owner,
                target_tier,
                false,
            )?;

            let (target_host_id, _) = target_info.ok_or_else(|| {
                ApoError::NotFound(format!("recipient session not found: {}", to_addr))
            })?;

            // Resolve or create thread
            let (resolved_thread_id, thread_seq, thread_tainted) =
                resolve_and_advance_thread_in_tx(
                    conn,
                    &owner,
                    thread_id.as_deref(),
                    &from_addr,
                    &to_addr,
                    sender_tier,
                    sender_tainted,
                    target_tier,
                    &now,
                )?;

            let msg_tainted = compute_tainted_flag(
                sender_tier,
                sender_tainted,
                target_tier,
                thread_tainted,
            );

            let msg_id = generate_id("msg");
            let trace_id = generate_id("trc");
            let expires_at = (now_dt + Duration::seconds(ttl_secs)).to_rfc3339();

            conn.execute(
                "INSERT INTO messages (
                    id, origin_owner, remote_msg_id, client_msg_id, in_reply_to,
                    thread_id, thread_seq, trace_id, direction, from_addr, to_addr,
                    trust_tier, tainted, lane, kind, handler_name, subject, body,
                    structured_json, hop_count, received_at
                 ) VALUES (
                    ?1, ?2, NULL, ?3, NULL,
                    ?4, ?5, ?6, 'internal', ?7, ?8,
                    'self', ?9, 'internal', ?10, NULL, ?11, ?12,
                    ?13, 0, ?14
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
                    kind,
                    subject,
                    body,
                    structured_json,
                    now
                ],
            )?;

            // Initial state: queued -> delivered (via normal CAS)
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
                "delivered",
                &now,
                "broker",
                None,
            )?;
            if !cas_ok {
                return Err(ApoError::Conflict("failed initial queued->delivered CAS".to_string()));
            }

            let unread_count = count_deliverable_for_addr(conn, &to_addr, &now)?;
            let payload = json!({
                "message_id": msg_id,
                "thread_id": resolved_thread_id,
                "from_addr": from_addr,
                "to_agent_id": to_agent_id,
                "unread_count": unread_count,
            })
            .to_string();
            let stream_ev = insert_stream_event_in_tx(
                conn,
                &now,
                "message.deliverable",
                Some(&target_host_id),
                Some(&to_agent_id),
                &payload,
            )?;

            let audit_details = json!({
                "message_id": msg_id,
                "thread_id": resolved_thread_id,
                "thread_seq": thread_seq,
                "from_addr": from_addr,
                "to_addr": to_addr,
                "tainted": msg_tainted,
                "event_seq": stream_ev.event_seq,
            })
            .to_string();
            append_audit_in_tx(
                conn,
                &now,
                &trace_id,
                "message.sent",
                &sender_session.agent_id,
                &audit_details,
            )?;

            let message = load_message(conn, &msg_id)?;
            let state = load_message_state(conn, &msg_id)?;

            Ok(SendMessageResult {
                message,
                state,
                committed_event_seq: stream_ev.event_seq,
                stream_events: vec![stream_ev],
                was_duplicate: false,
            })
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn reply_message(
        &self,
        owner: String,
        sender_session: Session,
        sender_host: Host,
        in_reply_to: String,
        body: String,
        client_msg_id: Option<String>,
        fence_token: Option<String>,
        ttl_secs: i64,
    ) -> Result<SendMessageResult, ApoError> {
        let sender_tier = Tier::parse(&sender_host.tier)?;
        let from_addr = format_address(&sender_session.agent_id, &owner);

        self.write_tx(move |conn| {
            let now_dt = Utc::now();
            let now = now_dt.to_rfc3339();

            conn.execute(
                "UPDATE sessions SET last_seen_at = ?1 WHERE agent_id = ?2",
                params![now, sender_session.agent_id],
            )?;

            // Idempotency check
            if let Some(ref cid) = client_msg_id {
                if let Some(existing_msg) = find_message_by_client_id(conn, &owner, &from_addr, cid)? {
                    let state = load_message_state(conn, &existing_msg.id)?;
                    let latest_seq = current_max_stream_seq(conn)?;
                    return Ok(SendMessageResult {
                        message: existing_msg,
                        state,
                        committed_event_seq: latest_seq,
                        stream_events: Vec::new(),
                        was_duplicate: true,
                    });
                }
            }

            let parent = load_message(conn, &in_reply_to).map_err(|_| {
                ApoError::NotFound(format!("parent message not found: {}", in_reply_to))
            })?;

            // Caller must be participant (recipient or sender in thread)
            let is_participant: bool = conn.query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM thread_participants
                    WHERE thread_id = ?1 AND participant_addr = ?2
                 )",
                params![parent.thread_id, from_addr],
                |r| Ok(r.get::<_, i64>(0)? != 0),
            )?;
            if !is_participant {
                return Err(ApoError::Forbidden(
                    "caller is not a participant in the referenced thread".to_string(),
                ));
            }

            // Target is the sender of `in_reply_to` (unless replying to self, then parent.to_addr)
            let target_addr_raw = if parent.from_addr == from_addr {
                parent.to_addr.clone()
            } else {
                parent.from_addr.clone()
            };
            let (to_agent_id, target_owner) = parse_address(&target_addr_raw, &owner)?;
            let to_addr = format_address(&to_agent_id, &target_owner);

            // Check halts
            let halt_scopes = halt_scopes_for_send(
                &sender_session.agent_id,
                &to_agent_id,
                &target_owner,
                &owner,
            );
            if let Some(halt) = check_halts_in_tx(conn, &halt_scopes)? {
                return Err(ApoError::Halted {
                    scope: halt.scope,
                    reason: halt.reason,
                });
            }

            let target_info: Option<(String, String)> = if target_owner == owner {
                conn.query_row(
                    "SELECT s.host_id, h.tier
                     FROM sessions s
                     JOIN hosts h ON h.host_id = s.host_id
                     WHERE s.agent_id = ?1 AND h.revoked_at IS NULL",
                    params![to_agent_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?
            } else {
                None
            };
            let target_tier = match &target_info {
                Some((_, t)) => Some(Tier::parse(t)?),
                None => None,
            };

            let sender_tainted: bool = conn.query_row(
                "SELECT tainted FROM sessions WHERE agent_id = ?1",
                params![sender_session.agent_id],
                |r| Ok(r.get::<_, i64>(0)? != 0),
            )?;

            check_send_policy(
                sender_tier,
                sender_tainted,
                &target_owner,
                &owner,
                target_tier,
                true, // replying in participating thread
            )?;

            let (target_host_id, _) = target_info.ok_or_else(|| {
                ApoError::NotFound(format!("recipient session not found: {}", to_addr))
            })?;

            // Auto-ack parent message if caller is its recipient and it is leased / delivered
            let mut emitted_events = Vec::new();
            if parent.to_addr == from_addr {
                let parent_state = load_message_state(conn, &parent.id)?;
                if parent_state.state == "in_progress" {
                    if parent_state.claimed_by.as_deref() != Some(sender_session.agent_id.as_str()) {
                        return Err(ApoError::Conflict(
                            "lease held by a different agent".to_string(),
                        ));
                    }
                    if let Some(ref provided_fence) = fence_token {
                        if parent_state.fence_token.as_deref() != Some(provided_fence.as_str()) {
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
                } else if parent_state.state == "delivered" || parent_state.state == "queued" {
                    let _ = transition_state_cas_in_tx(
                        conn,
                        &parent.id,
                        &parent_state.state,
                        parent_state.version,
                        "completed",
                        &now,
                        &sender_session.agent_id,
                        Some((None, None, None)),
                    )?;
                }
            }

            let (resolved_thread_id, thread_seq, thread_tainted) =
                resolve_and_advance_thread_in_tx(
                    conn,
                    &owner,
                    Some(&parent.thread_id),
                    &from_addr,
                    &to_addr,
                    sender_tier,
                    sender_tainted,
                    target_tier,
                    &now,
                )?;

            let msg_tainted = compute_tainted_flag(
                sender_tier,
                sender_tainted,
                target_tier,
                thread_tainted || parent.tainted,
            );

            let msg_id = generate_id("msg");
            let trace_id = parent.trace_id.clone();
            let expires_at = (now_dt + Duration::seconds(ttl_secs)).to_rfc3339();
            let hop_count = parent.hop_count + 1;

            conn.execute(
                "INSERT INTO messages (
                    id, origin_owner, remote_msg_id, client_msg_id, in_reply_to,
                    thread_id, thread_seq, trace_id, direction, from_addr, to_addr,
                    trust_tier, tainted, lane, kind, handler_name, subject, body,
                    structured_json, hop_count, received_at
                 ) VALUES (
                    ?1, ?2, NULL, ?3, ?4,
                    ?5, ?6, ?7, 'internal', ?8, ?9,
                    'self', ?10, 'internal', 'reply', NULL, ?11, ?12,
                    NULL, ?13, ?14
                 )",
                params![
                    msg_id,
                    owner,
                    client_msg_id,
                    parent.id,
                    resolved_thread_id,
                    thread_seq,
                    trace_id,
                    from_addr,
                    to_addr,
                    if msg_tainted { 1i64 } else { 0i64 },
                    parent.subject,
                    body,
                    hop_count,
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

            // Stream event for recipient
            let recipient_unread = count_deliverable_for_addr(conn, &to_addr, &now)?;
            let ev_to = insert_stream_event_in_tx(
                conn,
                &now,
                "message.deliverable",
                Some(&target_host_id),
                Some(&to_agent_id),
                &json!({
                    "message_id": msg_id,
                    "in_reply_to": parent.id,
                    "thread_id": resolved_thread_id,
                    "from_addr": from_addr,
                    "to_agent_id": to_agent_id,
                    "unread_count": recipient_unread,
                })
                .to_string(),
            )?;
            emitted_events.push(ev_to);

            // Stream event for sender host so watch.sock sync barrier sees updated unread count
            let sender_unread = count_deliverable_for_addr(conn, &from_addr, &now)?;
            let ev_sender = insert_stream_event_in_tx(
                conn,
                &now,
                "message.replied",
                Some(&sender_session.host_id),
                Some(&sender_session.agent_id),
                &json!({
                    "message_id": msg_id,
                    "in_reply_to": parent.id,
                    "agent_id": sender_session.agent_id,
                    "unread_count": sender_unread,
                })
                .to_string(),
            )?;
            let committed_seq = ev_sender.event_seq;
            emitted_events.push(ev_sender);

            append_audit_in_tx(
                conn,
                &now,
                &trace_id,
                "message.replied",
                &sender_session.agent_id,
                &json!({
                    "message_id": msg_id,
                    "in_reply_to": parent.id,
                    "thread_id": resolved_thread_id,
                    "thread_seq": thread_seq,
                    "tainted": msg_tainted,
                })
                .to_string(),
            )?;

            let message = load_message(conn, &msg_id)?;
            let state = load_message_state(conn, &msg_id)?;
            Ok(SendMessageResult {
                message,
                state,
                committed_event_seq: committed_seq,
                stream_events: emitted_events,
                was_duplicate: false,
            })
        })
        .await
    }

    pub async fn claim_inbox_messages(
        &self,
        owner: String,
        session: Session,
        host: Host,
        lease_ttl_secs: i64,
        limit: usize,
    ) -> Result<CheckInboxResult, ApoError> {
        let reader_tier = Tier::parse(&host.tier)?;
        let my_addr = format_address(&session.agent_id, &owner);

        self.write_tx(move |conn| {
            let now_dt = Utc::now();
            let now = now_dt.to_rfc3339();
            let lease_until = (now_dt + Duration::seconds(lease_ttl_secs)).to_rfc3339();

            conn.execute(
                "UPDATE sessions SET last_seen_at = ?1 WHERE agent_id = ?2",
                params![now, session.agent_id],
            )?;

            // Expire any overdue messages first using dedicated expiry CAS
            expire_overdue_in_tx(conn, &now, "broker")?;

            // Select deliverable messages or messages with expired leases
            let mut stmt = conn.prepare(
                "SELECT m.id, ms.state, ms.version, m.tainted, t.tainted
                 FROM messages m
                 JOIN message_state ms ON ms.message_id = m.id
                 JOIN threads t ON t.thread_id = m.thread_id
                 WHERE m.to_addr = ?1
                   AND (
                        ms.state IN ('queued', 'delivered')
                        OR (ms.state = 'in_progress' AND ms.lease_until IS NOT NULL AND ms.lease_until <= ?2)
                   )
                   AND (ms.expires_at IS NULL OR ms.expires_at > ?2)
                 ORDER BY m.received_at ASC, m.thread_seq ASC
                 LIMIT ?3",
            )?;
            let candidates: Vec<(String, String, i64, bool, bool)> = stmt
                .query_map(params![my_addr, now, limit as i64], |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get::<_, i64>(3)? != 0,
                        r.get::<_, i64>(4)? != 0,
                    ))
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            drop(stmt);

            let mut claimed = Vec::new();
            let mut saw_tainted = false;

            for (msg_id, expected_state, expected_ver, msg_tainted, thread_tainted) in candidates {
                let fence_token = generate_id("fnc");
                let transitioned = transition_state_cas_in_tx(
                    conn,
                    &msg_id,
                    &expected_state,
                    expected_ver,
                    "in_progress",
                    &now,
                    &session.agent_id,
                    Some((
                        Some(session.agent_id.clone()),
                        Some(lease_until.clone()),
                        Some(fence_token),
                    )),
                )?;
                if transitioned {
                    if msg_tainted || thread_tainted {
                        saw_tainted = true;
                    }
                    let message = load_message(conn, &msg_id)?;
                    let state = load_message_state(conn, &msg_id)?;
                    claimed.push(ClaimedMessage { message, state });
                }
            }

            // Sticky taint propagation when privileged_ops reads tainted content
            if should_taint_reader_session(reader_tier, saw_tainted) {
                conn.execute(
                    "UPDATE sessions SET tainted = 1 WHERE agent_id = ?1",
                    params![session.agent_id],
                )?;
            }

            let session_tainted: bool = conn.query_row(
                "SELECT tainted FROM sessions WHERE agent_id = ?1",
                params![session.agent_id],
                |r| Ok(r.get::<_, i64>(0)? != 0),
            )?;

            let remaining_unread = count_deliverable_for_addr(conn, &my_addr, &now)?;
            let stream_ev = insert_stream_event_in_tx(
                conn,
                &now,
                "inbox.checked",
                Some(&session.host_id),
                Some(&session.agent_id),
                &json!({
                    "agent_id": session.agent_id,
                    "claimed_count": claimed.len(),
                    "unread_count": remaining_unread,
                })
                .to_string(),
            )?;

            conn.execute(
                "UPDATE sessions SET seen_cursor = MAX(seen_cursor, ?1) WHERE agent_id = ?2",
                params![stream_ev.event_seq, session.agent_id],
            )?;

            let claimed_ids: Vec<&str> = claimed.iter().map(|c| c.message.id.as_str()).collect();
            append_audit_in_tx(
                conn,
                &now,
                &generate_id("trc"),
                "inbox.checked",
                &session.agent_id,
                &json!({
                    "claimed_ids": claimed_ids,
                    "session_tainted": session_tainted,
                    "seen_cursor": stream_ev.event_seq,
                })
                .to_string(),
            )?;

            Ok(CheckInboxResult {
                messages: claimed,
                committed_event_seq: stream_ev.event_seq,
                stream_events: vec![stream_ev],
                session_tainted,
            })
        })
        .await
    }

    pub async fn ack_message_leased(
        &self,
        owner: String,
        session: Session,
        message_id: String,
        fence_token: String,
    ) -> Result<AckResult, ApoError> {
        let my_addr = format_address(&session.agent_id, &owner);
        self.write_tx(move |conn| {
            let now = Utc::now().to_rfc3339();
            let msg = load_message(conn, &message_id)
                .map_err(|_| ApoError::NotFound(format!("message not found: {}", message_id)))?;
            if msg.to_addr != my_addr {
                return Err(ApoError::Forbidden(
                    "cannot acknowledge message addressed to another agent".to_string(),
                ));
            }
            let st = load_message_state(conn, &message_id)?;
            if st.state != "in_progress" {
                return Err(ApoError::Conflict(format!(
                    "message {} is in state '{}', expected 'in_progress'",
                    message_id, st.state
                )));
            }
            if st.claimed_by.as_deref() != Some(session.agent_id.as_str()) {
                return Err(ApoError::Conflict(
                    "lease is held by another agent".to_string(),
                ));
            }
            if st.fence_token.as_deref() != Some(fence_token.as_str()) {
                return Err(ApoError::Conflict(
                    "stale fence_token: delivery lease was superseded".to_string(),
                ));
            }
            if let Some(ref lu) = st.lease_until {
                if lu.as_str() <= now.as_str() {
                    return Err(ApoError::Conflict(
                        "delivery lease has expired".to_string(),
                    ));
                }
            }
            if let Some(ref exp) = st.expires_at {
                if exp.as_str() <= now.as_str() {
                    expire_message_cas_in_tx(conn, &message_id, &now, "broker")?;
                    return Err(ApoError::Conflict("message has expired".to_string()));
                }
            }

            let ok = transition_state_cas_in_tx(
                conn,
                &message_id,
                "in_progress",
                st.version,
                "completed",
                &now,
                &session.agent_id,
                Some((None, None, None)),
            )?;
            if !ok {
                return Err(ApoError::Conflict("CAS conflict acknowledging message".to_string()));
            }

            let unread_count = count_deliverable_for_addr(conn, &my_addr, &now)?;
            let stream_ev = insert_stream_event_in_tx(
                conn,
                &now,
                "message.acked",
                Some(&session.host_id),
                Some(&session.agent_id),
                &json!({
                    "message_id": message_id,
                    "agent_id": session.agent_id,
                    "unread_count": unread_count,
                })
                .to_string(),
            )?;

            append_audit_in_tx(
                conn,
                &now,
                &msg.trace_id,
                "message.acked",
                &session.agent_id,
                &json!({
                    "message_id": message_id,
                    "fence_token": fence_token,
                })
                .to_string(),
            )?;

            let updated_state = load_message_state(conn, &message_id)?;
            Ok(AckResult {
                state: updated_state,
                committed_event_seq: stream_ev.event_seq,
                stream_events: vec![stream_ev],
            })
        })
        .await
    }

    pub async fn read_thread(
        &self,
        owner: String,
        session: Session,
        host: Host,
        thread_id: String,
    ) -> Result<(Thread, Vec<Message>, bool /* session_tainted */), ApoError> {
        let reader_tier = Tier::parse(&host.tier)?;
        let my_addr = format_address(&session.agent_id, &owner);

        self.write_tx(move |conn| {
            let now = Utc::now().to_rfc3339();
            let thread: Thread = conn
                .query_row(
                    "SELECT thread_id, origin_owner, remote_thread_id, tainted, turn_count, next_thread_seq, created_at
                     FROM threads WHERE thread_id = ?1",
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
                .optional()?
                .ok_or_else(|| ApoError::NotFound(format!("thread not found: {}", thread_id)))?;

            let is_participant: bool = conn.query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM thread_participants
                    WHERE thread_id = ?1 AND participant_addr = ?2
                 )",
                params![thread_id, my_addr],
                |r| Ok(r.get::<_, i64>(0)? != 0),
            )?;
            if !is_participant && reader_tier != Tier::PrivilegedOps {
                return Err(ApoError::Forbidden(
                    "not a participant in this thread".to_string(),
                ));
            }

            let mut stmt = conn.prepare(
                "SELECT id, origin_owner, remote_msg_id, client_msg_id, in_reply_to,
                        thread_id, thread_seq, trace_id, direction, from_addr, to_addr,
                        trust_tier, tainted, lane, kind, handler_name, subject, body,
                        structured_json, hop_count, received_at
                 FROM messages
                 WHERE thread_id = ?1
                 ORDER BY received_at ASC, thread_seq ASC",
            )?;
            let messages: Vec<Message> = stmt
                .query_map(params![thread_id], row_to_message)?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            drop(stmt);

            let any_tainted = thread.tainted || messages.iter().any(|m| m.tainted);
            if should_taint_reader_session(reader_tier, any_tainted) {
                conn.execute(
                    "UPDATE sessions SET tainted = 1 WHERE agent_id = ?1",
                    params![session.agent_id],
                )?;
            }

            let session_tainted: bool = conn.query_row(
                "SELECT tainted FROM sessions WHERE agent_id = ?1",
                params![session.agent_id],
                |r| Ok(r.get::<_, i64>(0)? != 0),
            )?;

            append_audit_in_tx(
                conn,
                &now,
                &generate_id("trc"),
                "thread.read",
                &session.agent_id,
                &json!({
                    "thread_id": thread.thread_id,
                    "message_count": messages.len(),
                    "session_tainted": session_tainted,
                })
                .to_string(),
            )?;

            Ok((thread, messages, session_tainted))
        })
        .await
    }

    /// Expose normal CAS transition directly (also useful for unit testing & internal ops).
    pub fn transition_message_state_cas_sync(
        &self,
        message_id: &str,
        expected_state: &str,
        expected_version: i64,
        next_state: &str,
        now_iso: &str,
        actor: &str,
    ) -> Result<bool, ApoError> {
        let message_id = message_id.to_string();
        let expected_state = expected_state.to_string();
        let next_state = next_state.to_string();
        let now_iso = now_iso.to_string();
        let actor = actor.to_string();
        self.write_tx_sync(move |conn| {
            transition_state_cas_in_tx(
                conn,
                &message_id,
                &expected_state,
                expected_version,
                &next_state,
                &now_iso,
                &actor,
                None,
            )
        })
    }

    /// Expose dedicated expiry CAS directly (Section 8.3).
    pub fn expire_message_cas_sync(
        &self,
        message_id: &str,
        now_iso: &str,
        actor: &str,
    ) -> Result<bool, ApoError> {
        let message_id = message_id.to_string();
        let now_iso = now_iso.to_string();
        let actor = actor.to_string();
        self.write_tx_sync(move |conn| expire_message_cas_in_tx(conn, &message_id, &now_iso, &actor))
    }

    pub async fn expire_overdue_messages(&self) -> Result<usize, ApoError> {
        self.write_tx(|conn| {
            let now = Utc::now().to_rfc3339();
            expire_overdue_in_tx(conn, &now, "broker")
        })
        .await
    }

    // -------------------------------------------------------------------------
    // Halts
    // -------------------------------------------------------------------------

    pub async fn set_halt(
        &self,
        scope: String,
        reason: String,
        actor: String,
    ) -> Result<(Halt, StreamEvent), ApoError> {
        self.write_tx(move |conn| {
            let now = Utc::now().to_rfc3339();
            conn.execute(
                "INSERT INTO halts (scope, reason, halted_at)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(scope) DO UPDATE SET reason = excluded.reason, halted_at = excluded.halted_at",
                params![scope, reason, now],
            )?;
            let details = json!({ "scope": scope, "reason": reason }).to_string();
            append_audit_in_tx(conn, &now, &generate_id("trc"), "halt.set", &actor, &details)?;
            let ev = insert_stream_event_in_tx(conn, &now, "halt.set", None, None, &details)?;
            Ok((
                Halt {
                    scope,
                    reason,
                    halted_at: now,
                },
                ev,
            ))
        })
        .await
    }

    pub async fn remove_halt(
        &self,
        scope: String,
        actor: String,
    ) -> Result<(bool, Option<StreamEvent>), ApoError> {
        self.write_tx(move |conn| {
            let now = Utc::now().to_rfc3339();
            let deleted = conn.execute("DELETE FROM halts WHERE scope = ?1", params![scope])?;
            if deleted > 0 {
                let details = json!({ "scope": scope }).to_string();
                append_audit_in_tx(
                    conn,
                    &now,
                    &generate_id("trc"),
                    "halt.resumed",
                    &actor,
                    &details,
                )?;
                let ev =
                    insert_stream_event_in_tx(conn, &now, "halt.resumed", None, None, &details)?;
                Ok((true, Some(ev)))
            } else {
                Ok((false, None))
            }
        })
        .await
    }

    pub async fn list_halts(&self) -> Result<Vec<Halt>, ApoError> {
        self.read(|conn| {
            let mut stmt =
                conn.prepare("SELECT scope, reason, halted_at FROM halts ORDER BY scope ASC")?;
            let rows = stmt.query_map([], |r| {
                Ok(Halt {
                    scope: r.get(0)?,
                    reason: r.get(1)?,
                    halted_at: r.get(2)?,
                })
            })?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r?);
            }
            Ok(out)
        })
        .await
    }

    // -------------------------------------------------------------------------
    // Stream Events & Retention
    // -------------------------------------------------------------------------

    pub async fn get_min_retained_event_seq(&self) -> Result<i64, ApoError> {
        self.read(|conn| {
            let val: Option<String> = conn
                .query_row(
                    "SELECT value FROM stream_meta WHERE key = 'min_retained_event_seq'",
                    [],
                    |r| r.get(0),
                )
                .optional()?;
            Ok(val.and_then(|s| s.parse::<i64>().ok()).unwrap_or(1))
        })
        .await
    }

    pub async fn set_min_retained_event_seq(&self, min_seq: i64) -> Result<(), ApoError> {
        self.write_tx(move |conn| {
            conn.execute(
                "INSERT INTO stream_meta (key, value) VALUES ('min_retained_event_seq', ?1)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![min_seq.to_string()],
            )?;
            Ok(())
        })
        .await
    }

    pub async fn query_host_stream_events(
        &self,
        host_id: String,
        after_seq: i64,
    ) -> Result<Vec<StreamEvent>, ApoError> {
        self.read(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT event_seq, ts, event_type, target_host_id, target_agent_id, payload_json
                 FROM stream_events
                 WHERE target_host_id = ?1 AND event_seq > ?2
                 ORDER BY event_seq ASC",
            )?;
            let rows = stmt.query_map(params![host_id, after_seq], row_to_stream_event)?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r?);
            }
            Ok(out)
        })
        .await
    }

    pub async fn query_control_stream_events(
        &self,
        after_seq: i64,
    ) -> Result<Vec<StreamEvent>, ApoError> {
        self.read(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT event_seq, ts, event_type, target_host_id, target_agent_id, payload_json
                 FROM stream_events
                 WHERE event_seq > ?1
                 ORDER BY event_seq ASC",
            )?;
            let rows = stmt.query_map(params![after_seq], row_to_stream_event)?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r?);
            }
            Ok(out)
        })
        .await
    }

    pub async fn get_host_inbox_summary(
        &self,
        host_id: String,
        owner: String,
    ) -> Result<(i64 /* current_event_seq */, Vec<AgentInboxSummary>), ApoError> {
        self.read(move |conn| {
            let now = Utc::now().to_rfc3339();
            let current_seq = current_max_stream_seq(conn)?;
            let mut stmt = conn.prepare(
                "SELECT agent_id, runtime, runtime_sess_id
                 FROM sessions
                 WHERE host_id = ?1",
            )?;
            let sessions: Vec<(String, String, String)> = stmt
                .query_map(params![host_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            drop(stmt);

            let mut out = Vec::new();
            for (agent_id, runtime, runtime_sess_id) in sessions {
                let addr = format_address(&agent_id, &owner);
                let unread_count = count_deliverable_for_addr(conn, &addr, &now)?;
                let latest_deliverable_seq: i64 = conn.query_row(
                    "SELECT COALESCE(MAX(event_seq), 0)
                     FROM stream_events
                     WHERE target_host_id = ?1 AND target_agent_id = ?2 AND event_type = 'message.deliverable'",
                    params![host_id, agent_id],
                    |r| r.get(0),
                )?;
                out.push(AgentInboxSummary {
                    agent_id,
                    runtime,
                    runtime_sess_id,
                    unread_count,
                    latest_deliverable_seq,
                });
            }
            Ok((current_seq, out))
        })
        .await
    }

    // -------------------------------------------------------------------------
    // Trace & Audit
    // -------------------------------------------------------------------------

    pub async fn get_trace(&self, msg_id: String) -> Result<Option<TraceBundle>, ApoError> {
        self.read(move |conn| {
            let msg = match load_message(conn, &msg_id) {
                Ok(m) => m,
                Err(_) => return Ok(None),
            };
            let state = load_message_state(conn, &msg_id)?;

            let mut t_stmt = conn.prepare(
                "SELECT seq, message_id, from_state, to_state, actor, ts
                 FROM message_transitions
                 WHERE message_id = ?1
                 ORDER BY seq ASC",
            )?;
            let transitions: Vec<MessageTransition> = t_stmt
                .query_map(params![msg_id], |r| {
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
            drop(t_stmt);

            let mut a_stmt = conn.prepare(
                "SELECT seq, ts, trace_id, event_type, actor, details_json, prev_hash, event_hash
                 FROM audit_events
                 WHERE trace_id = ?1
                 ORDER BY seq ASC",
            )?;
            let audit_events: Vec<AuditEvent> = a_stmt
                .query_map(params![msg.trace_id], |r| {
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

            Ok(Some(TraceBundle {
                message: msg,
                state,
                transitions,
                audit_events,
            }))
        })
        .await
    }

    pub fn append_audit_sync(
        &self,
        trace_id: &str,
        event_type: &str,
        actor: &str,
        details_json: &str,
    ) -> Result<AuditEvent, ApoError> {
        let trace_id = trace_id.to_string();
        let event_type = event_type.to_string();
        let actor = actor.to_string();
        let details_json = details_json.to_string();
        self.write_tx_sync(move |conn| {
            let now = Utc::now().to_rfc3339();
            append_audit_in_tx(conn, &now, &trace_id, &event_type, &actor, &details_json)
                .map_err(ApoError::Internal)
        })
    }

    pub fn verify_audit_sync(
        &self,
        checkpoint_path: Option<&Path>,
    ) -> Result<AuditVerifyReport, ApoError> {
        self.read_sync(|conn| {
            verify_audit_chain(conn, checkpoint_path).map_err(ApoError::Internal)
        })
    }

    pub async fn verify_audit(
        &self,
        checkpoint_path: Option<PathBuf>,
    ) -> Result<AuditVerifyReport, ApoError> {
        self.read(move |conn| {
            verify_audit_chain(conn, checkpoint_path.as_deref()).map_err(ApoError::Internal)
        })
        .await
    }

    pub fn write_checkpoint_sync(
        &self,
        key: &KeyPair,
        checkpoint_path: &Path,
    ) -> Result<Option<crate::crypto::AuditCheckpoint>, ApoError> {
        self.read_sync(|conn| {
            write_signed_checkpoint(conn, key, checkpoint_path).map_err(ApoError::Internal)
        })
    }
}

// -----------------------------------------------------------------------------
// Internal SQL Helpers (always invoked inside a transaction / read connection)
// -----------------------------------------------------------------------------

fn derive_agent_id(
    machine_label: &str,
    runtime: &str,
    host_id: &str,
    runtime_sess_id: &str,
) -> String {
    let clean_label: String = machine_label
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let digest = sha256_hex(format!("{}:{}:{}", host_id, runtime, runtime_sess_id).as_bytes());
    format!("{}-{}-{}", clean_label, runtime, &digest[..6])
}

fn row_to_session(r: &rusqlite::Row<'_>) -> rusqlite::Result<Session> {
    Ok(Session {
        agent_id: r.get(0)?,
        host_id: r.get(1)?,
        runtime: r.get(2)?,
        runtime_sess_id: r.get(3)?,
        tainted: r.get::<_, i64>(4)? != 0,
        seen_cursor: r.get(5)?,
        cwd: r.get(6)?,
        git_branch: r.get(7)?,
        status_summary: r.get(8)?,
        last_seen_at: r.get(9)?,
    })
}

fn row_to_message(r: &rusqlite::Row<'_>) -> rusqlite::Result<Message> {
    Ok(Message {
        id: r.get(0)?,
        origin_owner: r.get(1)?,
        remote_msg_id: r.get(2)?,
        client_msg_id: r.get(3)?,
        in_reply_to: r.get(4)?,
        thread_id: r.get(5)?,
        thread_seq: r.get(6)?,
        trace_id: r.get(7)?,
        direction: r.get(8)?,
        from_addr: r.get(9)?,
        to_addr: r.get(10)?,
        trust_tier: r.get(11)?,
        tainted: r.get::<_, i64>(12)? != 0,
        lane: r.get(13)?,
        kind: r.get(14)?,
        handler_name: r.get(15)?,
        subject: r.get(16)?,
        body: r.get(17)?,
        structured_json: r.get(18)?,
        hop_count: r.get(19)?,
        received_at: r.get(20)?,
    })
}

fn row_to_stream_event(r: &rusqlite::Row<'_>) -> rusqlite::Result<StreamEvent> {
    Ok(StreamEvent {
        event_seq: r.get(0)?,
        ts: r.get(1)?,
        event_type: r.get(2)?,
        target_host_id: r.get(3)?,
        target_agent_id: r.get(4)?,
        payload_json: r.get(5)?,
    })
}

fn load_message(conn: &Connection, msg_id: &str) -> Result<Message, ApoError> {
    conn.query_row(
        "SELECT id, origin_owner, remote_msg_id, client_msg_id, in_reply_to,
                thread_id, thread_seq, trace_id, direction, from_addr, to_addr,
                trust_tier, tainted, lane, kind, handler_name, subject, body,
                structured_json, hop_count, received_at
         FROM messages WHERE id = ?1",
        params![msg_id],
        row_to_message,
    )
    .optional()?
    .ok_or_else(|| ApoError::NotFound(format!("message not found: {}", msg_id)))
}

fn find_message_by_client_id(
    conn: &Connection,
    origin_owner: &str,
    from_addr: &str,
    client_msg_id: &str,
) -> Result<Option<Message>, ApoError> {
    Ok(conn
        .query_row(
            "SELECT id, origin_owner, remote_msg_id, client_msg_id, in_reply_to,
                    thread_id, thread_seq, trace_id, direction, from_addr, to_addr,
                    trust_tier, tainted, lane, kind, handler_name, subject, body,
                    structured_json, hop_count, received_at
             FROM messages
             WHERE origin_owner = ?1 AND from_addr = ?2 AND client_msg_id = ?3",
            params![origin_owner, from_addr, client_msg_id],
            row_to_message,
        )
        .optional()?)
}

fn load_message_state(conn: &Connection, msg_id: &str) -> Result<MessageState, ApoError> {
    conn.query_row(
        "SELECT message_id, state, version, expires_at, claimed_by, lease_until, fence_token, updated_at
         FROM message_state WHERE message_id = ?1",
        params![msg_id],
        |r| {
            Ok(MessageState {
                message_id: r.get(0)?,
                state: r.get(1)?,
                version: r.get(2)?,
                expires_at: r.get(3)?,
                claimed_by: r.get(4)?,
                lease_until: r.get(5)?,
                fence_token: r.get(6)?,
                updated_at: r.get(7)?,
            })
        },
    )
    .optional()?
    .ok_or_else(|| ApoError::NotFound(format!("message_state not found: {}", msg_id)))
}

fn check_halts_in_tx(conn: &Connection, scopes: &[String]) -> Result<Option<Halt>, ApoError> {
    for scope in scopes {
        let found: Option<Halt> = conn
            .query_row(
                "SELECT scope, reason, halted_at FROM halts WHERE scope = ?1",
                params![scope],
                |r| {
                    Ok(Halt {
                        scope: r.get(0)?,
                        reason: r.get(1)?,
                        halted_at: r.get(2)?,
                    })
                },
            )
            .optional()?;
        if found.is_some() {
            return Ok(found);
        }
    }
    Ok(None)
}

#[allow(clippy::too_many_arguments)]
fn resolve_and_advance_thread_in_tx(
    conn: &Connection,
    owner: &str,
    requested_thread_id: Option<&str>,
    from_addr: &str,
    to_addr: &str,
    sender_tier: Tier,
    sender_tainted: bool,
    target_tier: Option<Tier>,
    now: &str,
) -> Result<(String, i64, bool), ApoError> {
    if let Some(tid) = requested_thread_id {
        let existing: Option<(i64, bool)> = conn
            .query_row(
                "SELECT next_thread_seq, tainted FROM threads WHERE thread_id = ?1",
                params![tid],
                |r| Ok((r.get(0)?, r.get::<_, i64>(1)? != 0)),
            )
            .optional()?;
        let (seq, already_tainted) = existing
            .ok_or_else(|| ApoError::NotFound(format!("thread not found: {}", tid)))?;
        let new_tainted =
            compute_tainted_flag(sender_tier, sender_tainted, target_tier, already_tainted);
        conn.execute(
            "UPDATE threads
             SET next_thread_seq = next_thread_seq + 1,
                 turn_count = turn_count + 1,
                 tainted = CASE WHEN ?1 = 1 THEN 1 ELSE tainted END
             WHERE thread_id = ?2",
            params![if new_tainted { 1i64 } else { 0i64 }, tid],
        )?;
        ensure_thread_participant(conn, tid, owner, from_addr)?;
        ensure_thread_participant(conn, tid, owner, to_addr)?;
        Ok((tid.to_string(), seq, new_tainted))
    } else {
        let tid = generate_id("thr");
        let tainted = compute_tainted_flag(sender_tier, sender_tainted, target_tier, false);
        conn.execute(
            "INSERT INTO threads (thread_id, origin_owner, remote_thread_id, tainted, turn_count, next_thread_seq, created_at)
             VALUES (?1, ?2, NULL, ?3, 1, 2, ?4)",
            params![tid, owner, if tainted { 1i64 } else { 0i64 }, now],
        )?;
        ensure_thread_participant(conn, &tid, owner, from_addr)?;
        ensure_thread_participant(conn, &tid, owner, to_addr)?;
        Ok((tid, 1, tainted))
    }
}

fn ensure_thread_participant(
    conn: &Connection,
    thread_id: &str,
    owner: &str,
    addr: &str,
) -> Result<(), ApoError> {
    conn.execute(
        "INSERT OR IGNORE INTO thread_participants (thread_id, participant_owner, participant_addr)
         VALUES (?1, ?2, ?3)",
        params![thread_id, owner, addr],
    )?;
    Ok(())
}

/// Normal Transition CAS matching RFC-0001 Section 8.3.
#[allow(clippy::too_many_arguments)]
fn transition_state_cas_in_tx(
    conn: &Connection,
    message_id: &str,
    expected_state: &str,
    expected_version: i64,
    next_state: &str,
    now: &str,
    actor: &str,
    lease_update: Option<(Option<String>, Option<String>, Option<String>)>,
) -> Result<bool, ApoError> {
    let updated = if let Some((claimed_by, lease_until, fence_token)) = lease_update {
        conn.execute(
            "UPDATE message_state
             SET state = ?1, version = version + 1, updated_at = ?2,
                 claimed_by = ?3, lease_until = ?4, fence_token = ?5
             WHERE message_id = ?6 AND state = ?7 AND version = ?8
               AND (expires_at IS NULL OR expires_at > ?2)",
            params![
                next_state,
                now,
                claimed_by,
                lease_until,
                fence_token,
                message_id,
                expected_state,
                expected_version
            ],
        )?
    } else {
        conn.execute(
            "UPDATE message_state
             SET state = ?1, version = version + 1, updated_at = ?2
             WHERE message_id = ?3 AND state = ?4 AND version = ?5
               AND (expires_at IS NULL OR expires_at > ?2)",
            params![next_state, now, message_id, expected_state, expected_version],
        )?
    };

    if updated == 1 {
        conn.execute(
            "INSERT INTO message_transitions (message_id, from_state, to_state, actor, ts)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![message_id, expected_state, next_state, actor, now],
        )?;
        Ok(true)
    } else {
        Ok(false)
    }
}

/// Dedicated Expiry CAS matching RFC-0001 Section 8.3.
fn expire_message_cas_in_tx(
    conn: &Connection,
    message_id: &str,
    now: &str,
    actor: &str,
) -> Result<bool, ApoError> {
    let prev_state: Option<String> = conn
        .query_row(
            "SELECT state FROM message_state WHERE message_id = ?1",
            params![message_id],
            |r| r.get(0),
        )
        .optional()?;

    let updated = conn.execute(
        "UPDATE message_state
         SET state = 'expired', version = version + 1, updated_at = ?1,
             claimed_by = NULL, lease_until = NULL, fence_token = NULL
         WHERE message_id = ?2 AND expires_at <= ?1
           AND state NOT IN ('completed', 'rejected', 'expired')",
        params![now, message_id],
    )?;

    if updated == 1 {
        conn.execute(
            "INSERT INTO message_transitions (message_id, from_state, to_state, actor, ts)
             VALUES (?1, ?2, 'expired', ?3, ?4)",
            params![message_id, prev_state, actor, now],
        )?;
        let trace_id: String = conn
            .query_row(
                "SELECT trace_id FROM messages WHERE id = ?1",
                params![message_id],
                |r| r.get(0),
            )
            .unwrap_or_else(|_| generate_id("trc"));
        append_audit_in_tx(
            conn,
            now,
            &trace_id,
            "message.expired",
            actor,
            &json!({ "message_id": message_id }).to_string(),
        )?;
        Ok(true)
    } else {
        Ok(false)
    }
}

fn expire_overdue_in_tx(conn: &Connection, now: &str, actor: &str) -> Result<usize, ApoError> {
    let mut stmt = conn.prepare(
        "SELECT message_id FROM message_state
         WHERE expires_at IS NOT NULL AND expires_at <= ?1
           AND state NOT IN ('completed', 'rejected', 'expired')",
    )?;
    let ids: Vec<String> = stmt
        .query_map(params![now], |r| r.get(0))?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    drop(stmt);

    let mut expired_count = 0usize;
    for id in ids {
        if expire_message_cas_in_tx(conn, &id, now, actor)? {
            expired_count += 1;
        }
    }
    Ok(expired_count)
}

fn count_deliverable_for_addr(conn: &Connection, addr: &str, now: &str) -> Result<i64, ApoError> {
    let count: i64 = conn.query_row(
        "SELECT COUNT(*)
         FROM messages m
         JOIN message_state ms ON ms.message_id = m.id
         WHERE m.to_addr = ?1
           AND (
                ms.state IN ('queued', 'delivered')
                OR (ms.state = 'in_progress' AND ms.lease_until IS NOT NULL AND ms.lease_until <= ?2)
           )
           AND (ms.expires_at IS NULL OR ms.expires_at > ?2)",
        params![addr, now],
        |r| r.get(0),
    )?;
    Ok(count)
}

fn insert_stream_event_in_tx(
    conn: &Connection,
    ts: &str,
    event_type: &str,
    target_host_id: Option<&str>,
    target_agent_id: Option<&str>,
    payload_json: &str,
) -> Result<StreamEvent, ApoError> {
    conn.execute(
        "INSERT INTO stream_events (ts, event_type, target_host_id, target_agent_id, payload_json)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![ts, event_type, target_host_id, target_agent_id, payload_json],
    )?;
    let event_seq = conn.last_insert_rowid();
    Ok(StreamEvent {
        event_seq,
        ts: ts.to_string(),
        event_type: event_type.to_string(),
        target_host_id: target_host_id.map(|s| s.to_string()),
        target_agent_id: target_agent_id.map(|s| s.to_string()),
        payload_json: payload_json.to_string(),
    })
}

fn current_max_stream_seq(conn: &Connection) -> Result<i64, ApoError> {
    let seq: i64 = conn.query_row(
        "SELECT COALESCE(MAX(event_seq), 0) FROM stream_events",
        [],
        |r| r.get(0),
    )?;
    Ok(seq)
}
