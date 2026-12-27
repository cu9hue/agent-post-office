pub mod audit;
pub mod bot;
pub mod grok;
pub mod models;
pub mod phase2;
pub mod phase3;
pub mod schema;
pub(crate) mod work;

use crate::config::BrokerLimits;
use crate::crypto::{
    chmod_sqlite_sidecars_0600, compute_expiry_rfc3339, constant_time_eq, format_utc_rfc3339,
    generate_id, generate_token, normalize_rfc3339_utc, set_dir_mode_0700, set_file_mode_0600,
    sha256_hex, utc_now_rfc3339, KeyPair,
};
use crate::db::audit::{
    append_audit_in_tx, verify_audit_chain, verify_audit_chain_keyring, write_signed_checkpoint,
};
use crate::db::models::*;
use crate::policy::{
    check_send_policy, compute_tainted_flag, format_address, halt_scopes_for_send, parse_address,
    should_taint_reader_session, validate_agent_id, Tier,
};
use anyhow::{anyhow, Context, Result};
use chrono::{Duration, Utc};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc, RwLock};
use tokio::sync::broadcast;

pub(crate) const REPLAY_PAGE_SIZE: usize = 256;

type WriteJob = Box<dyn FnOnce(&mut Connection) + Send + 'static>;

/// Single-writer SQLite WAL database handle.
/// All mutations (including every `audit_events` insert) serialize through a single writer thread
/// executing inside `TransactionBehavior::Immediate` (`BEGIN IMMEDIATE`) transactions, and
/// committed `StreamEvent`s are broadcast in exact commit order immediately after `COMMIT`.
#[derive(Clone)]
pub struct Database {
    path: PathBuf,
    writer_tx: mpsc::Sender<WriteJob>,
    broadcaster: Arc<RwLock<Option<broadcast::Sender<StreamEvent>>>>,
}

impl Database {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
            let _ = set_dir_mode_0700(parent);
        }

        // Pre-create DB file with 0600 before SQLite opens it to prevent permission TOCTOU.
        if !path.exists() {
            let mut opts = std::fs::OpenOptions::new();
            opts.create_new(true).write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let _ = opts.open(path);
        }

        let mut writer_conn = Connection::open(path)
            .with_context(|| format!("open sqlite database {}", path.display()))?;
        let _ = set_file_mode_0600(path);
        schema::init_schema(&writer_conn)?;
        // Item 14: Enforce 0600 on `-wal` and `-shm` sidecar files if present.
        chmod_sqlite_sidecars_0600(path);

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
            broadcaster: Arc::new(RwLock::new(None)),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Attach the hub SSE broadcaster so the single-writer thread emits `StreamEvent`s
    /// immediately after `COMMIT` in exact commit order (preventing out-of-order drops).
    pub fn attach_broadcaster(&self, tx: broadcast::Sender<StreamEvent>) {
        if let Ok(mut guard) = self.broadcaster.write() {
            *guard = Some(tx);
        }
    }

    /// Execute a closure inside a serialized `BEGIN IMMEDIATE` auto-rollback transaction.
    pub fn write_tx_sync<F, T>(&self, f: F) -> Result<T, ApoError>
    where
        F: FnOnce(&Connection) -> Result<T, ApoError> + Send + 'static,
        T: Send + 'static,
    {
        let (resp_tx, resp_rx) = mpsc::sync_channel(1);
        let job: WriteJob = Box::new(move |conn: &mut Connection| {
            let res = (|| {
                let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                let val = f(&tx)?;
                tx.commit()?;
                Ok(val)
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

    /// Async wrapper over single-writer `BEGIN IMMEDIATE` auto-rollback transaction.
    pub async fn write_tx<F, T>(&self, f: F) -> Result<T, ApoError>
    where
        F: FnOnce(&Connection) -> Result<T, ApoError> + Send + 'static,
        T: Send + 'static,
    {
        let (resp_tx, resp_rx) = tokio::sync::oneshot::channel();
        let job: WriteJob = Box::new(move |conn: &mut Connection| {
            let res = (|| {
                let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                let val = f(&tx)?;
                tx.commit()?;
                Ok(val)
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

    /// Single-writer `BEGIN IMMEDIATE` transaction that broadcasts returned `StreamEvent`s
    /// immediately after `COMMIT` from inside the writer actor before the next transaction runs.
    pub(crate) async fn write_tx_emitting<F, T>(&self, f: F) -> Result<T, ApoError>
    where
        F: FnOnce(&Connection) -> Result<(T, Vec<StreamEvent>), ApoError> + Send + 'static,
        T: Send + 'static,
    {
        let (resp_tx, resp_rx) = tokio::sync::oneshot::channel();
        let broadcaster = self.broadcaster.clone();
        let job: WriteJob = Box::new(move |conn: &mut Connection| {
            let res = (|| {
                let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                let (val, events) = f(&tx)?;
                tx.commit()?;
                if !events.is_empty() {
                    if let Ok(guard) = broadcaster.read() {
                        if let Some(ref btx) = *guard {
                            for ev in &events {
                                let _ = btx.send(ev.clone());
                            }
                        }
                    }
                }
                Ok(val)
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
        let normalized_expires = match expires_at {
            Some(raw) => Some(
                normalize_rfc3339_utc(&raw)
                    .map_err(|e| ApoError::BadRequest(e.to_string()))?,
            ),
            None => None,
        };
        let host_id = generate_id("hst");
        let raw_token = generate_token("apo_host");
        let token_hash = sha256_hex(raw_token.as_bytes());
        let label = machine_label.to_string();
        let tier_str = tier.as_str().to_string();
        let actor = actor.to_string();

        let host = self.write_tx_sync(move |conn| {
            let now = utc_now_rfc3339();
            conn.execute(
                "INSERT INTO hosts (host_id, machine_label, tier, token_hash, expires_at, revoked_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, NULL)",
                params![host_id, label, tier_str, token_hash, normalized_expires],
            )?;
            let details = json!({
                "host_id": host_id,
                "machine_label": label,
                "tier": tier_str,
                "expires_at": normalized_expires,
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
                expires_at: normalized_expires,
                revoked_at: None,
            })
        })?;
        Ok((host, raw_token))
    }

    pub async fn authenticate_host(&self, raw_token: &str) -> Result<Option<Host>, ApoError> {
        let token_hash = sha256_hex(raw_token.as_bytes());
        let now = utc_now_rfc3339();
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
            let now = utc_now_rfc3339();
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
        self.upsert_session_with_summary(
            host,
            runtime,
            runtime_sess_id,
            cwd,
            git_branch,
            preferred_agent_id,
            refresh_only,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn upsert_session_with_summary(
        &self,
        host: Host,
        runtime: String,
        runtime_sess_id: String,
        cwd: Option<String>,
        git_branch: Option<String>,
        preferred_agent_id: Option<String>,
        refresh_only: bool,
        initial_summary: Option<String>,
    ) -> Result<(Session, Option<String /* raw_session_secret */>), ApoError> {
        if runtime_sess_id.trim().is_empty() {
            return Err(ApoError::BadRequest(
                "runtime_sess_id is required".to_string(),
            ));
        }
        // Bot sessions require separate operator enrollment.
        if !matches!(
            runtime.as_str(),
            "claude" | "antigravity" | "headless" | "paradev"
        ) {
            return Err(ApoError::BadRequest(format!(
                "invalid runtime '{}': must be 'claude', 'antigravity', 'headless', or 'paradev'",
                runtime
            )));
        }
        if let Some(ref pref) = preferred_agent_id {
            if !pref.is_empty() {
                crate::policy::validate_mailbox_id(pref)?;
            }
        }
        self.write_tx(move |conn| {
            let now = utc_now_rfc3339();
            // Ensure host is still active (not revoked or expired)
            let host_active: bool = conn.query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM hosts
                    WHERE host_id = ?1 AND revoked_at IS NULL
                      AND (expires_at IS NULL OR expires_at > ?2)
                 )",
                params![host.host_id, now],
                |r| Ok(r.get::<_, i64>(0)? != 0),
            )?;
            if !host_active {
                return Err(ApoError::Unauthorized(
                    "host is revoked or expired".to_string(),
                ));
            }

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
                crate::policy::validate_mailbox_id(&sess.agent_id)?;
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

            let agent_id = if let Some(pref) = preferred_agent_id.filter(|s| !s.is_empty()) {
                // Anti-squatting: reject if already claimed by any other session/host/tier.
                let taken: Option<String> = conn
                    .query_row(
                        "SELECT host_id FROM sessions WHERE agent_id = ?1",
                        params![pref],
                        |r| r.get(0),
                    )
                    .optional()?;
                if taken.is_some() {
                    return Err(ApoError::Conflict(format!(
                        "preferred_agent_id '{}' is already in use",
                        pref
                    )));
                }
                pref
            } else {
                let derived = derive_agent_id(
                    &host.machine_label,
                    cwd.as_deref(),
                    &runtime,
                    &host.host_id,
                    &runtime_sess_id,
                );
                validate_agent_id(&derived)?;
                derived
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
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, ?7, ?8, ?10, ?9)",
                params![
                    agent_id,
                    host.host_id,
                    runtime,
                    runtime_sess_id,
                    secret_hash,
                    initial_tainted,
                    cwd,
                    git_branch,
                    now,
                    initial_summary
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
                    status_summary: initial_summary,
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
        if crate::policy::is_reserved_agent_id(agent_id) {
            return Ok(None);
        }
        let host_id = host_id.to_string();
        let agent_id = agent_id.to_string();
        let secret_hash = sha256_hex(raw_secret.as_bytes());
        let now = utc_now_rfc3339();
        self.read(move |conn| {
            let row: Option<(Session, String, Host)> = conn
                .query_row(
                    "SELECT s.agent_id, s.host_id, s.runtime, s.runtime_sess_id, s.tainted,
                            s.seen_cursor, s.cwd, s.git_branch, s.status_summary, s.last_seen_at,
                            s.session_secret_hash,
                            h.host_id, h.machine_label, h.tier, h.expires_at, h.revoked_at
                     FROM sessions s
                     JOIN hosts h ON h.host_id = s.host_id
                     WHERE s.agent_id = ?1 AND s.host_id = ?2
                       AND h.revoked_at IS NULL
                       AND (h.expires_at IS NULL OR h.expires_at > ?3)",
                    params![agent_id, host_id, now],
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

    /// Refresh a session's `last_seen_at` timestamp (throttled by caller on authenticated MCP calls)
    /// so long-running sessions stay discoverable in `list_peers`.
    pub async fn touch_session_last_seen(&self, agent_id: String) -> Result<(), ApoError> {
        let now = utc_now_rfc3339();
        self.write_tx(move |conn| {
            conn.execute(
                "UPDATE sessions SET last_seen_at = ?1 WHERE agent_id = ?2",
                params![now, agent_id],
            )?;
            Ok(())
        })
        .await
    }

    /// List active peers with tier isolation and untrusted presence sanitization:
    /// - `untrusted_dev` callers ONLY see `untrusted_dev` peers (never `privileged_ops`).
    /// - `privileged_ops` callers see all tiers, with untrusted free-text fields (`cwd`,
    ///   `git_branch`, `status_summary`) omitted for `untrusted_dev` peers to prevent
    ///   unframed prompt-injection / taint-bypass channels via `update_presence`.
    pub async fn list_active_peers(
        &self,
        owner: String,
        caller_tier: Tier,
        active_window_mins: i64,
    ) -> Result<Vec<PeerInfo>, ApoError> {
        let now_dt = Utc::now();
        let now = format_utc_rfc3339(now_dt);
        let cutoff = format_utc_rfc3339(now_dt - Duration::minutes(active_window_mins));
        // Allow missed one-minute heartbeats before hiding a terminal from peers.
        let terminal_cutoff = format_utc_rfc3339(now_dt - Duration::minutes(3));
        self.read(move |conn| {
            let sql = "SELECT s.agent_id, s.host_id, h.machine_label, h.tier, s.runtime,
                              s.tainted, s.cwd, s.git_branch, s.status_summary, s.last_seen_at,
                              EXISTS (
                                  SELECT 1 FROM message_state ms
                                  JOIN message_work w ON w.message_id = ms.message_id
                                  WHERE ms.claimed_by = s.agent_id AND ms.state = 'in_progress'
                                    AND ms.lease_until > ?2 AND (ms.expires_at IS NULL OR ms.expires_at > ?2)
                                    AND w.claim_version = ms.version AND w.outcome IS NULL
                              )
                       FROM sessions s
                       JOIN hosts h ON h.host_id = s.host_id
                       WHERE (s.last_seen_at >= ?1 OR s.runtime IN ('bot', 'grok'))
                         AND (s.runtime != 'paradev' OR s.last_seen_at >= ?3)
                         AND h.revoked_at IS NULL
                         AND (h.expires_at IS NULL OR h.expires_at > ?2)
                         AND (?4 OR h.tier = 'untrusted_dev')
                       ORDER BY s.last_seen_at DESC";
            let mut stmt = conn.prepare(sql)?;
            let privileged = caller_tier == Tier::PrivilegedOps;
            let rows = stmt.query_map(params![cutoff, now, terminal_cutoff, privileged], |r| {
                let agent_id: String = r.get(0)?;
                let peer_tier: String = r.get(3)?;
                let peer_tainted = r.get::<_, i64>(5)? != 0;
                let mut cwd: Option<String> = r.get(6)?;
                let mut git_branch: Option<String> = r.get(7)?;
                let mut status_summary: Option<String> = r.get(8)?;

                // Item 2: Strip untrusted presence free-text for BOTH `untrusted_dev` peers
                // AND any sticky-tainted `privileged_ops` peer!
                if caller_tier == Tier::PrivilegedOps
                    && (peer_tier == Tier::UntrustedDev.as_str() || peer_tainted)
                {
                    cwd = None;
                    git_branch = None;
                    status_summary = None;
                }

                Ok(PeerInfo {
                    working: r.get(10)?,
                    addr: format_address(&agent_id, &owner),
                    agent_id,
                    host_id: r.get(1)?,
                    machine_label: r.get(2)?,
                    tier: peer_tier,
                    runtime: r.get(4)?,
                    tainted: peer_tainted,
                    cwd,
                    git_branch,
                    status_summary,
                    last_seen_at: r.get(9)?,
                })
            })?;
            let mut out = Vec::new();
            for r in rows {
                let peer = r?;
                if !crate::policy::is_reserved_agent_id(&peer.agent_id) {
                    out.push(peer);
                }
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
            let now = utc_now_rfc3339();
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
    // Messages, Threads, Dual-CAS, Leases, Taint, Ceilings, Bounded Queues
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
        limits: BrokerLimits,
    ) -> Result<SendMessageResult, ApoError> {
        self.send_internal_message_with_usage(
            owner,
            sender_session,
            sender_host,
            to_raw,
            body,
            subject,
            kind,
            thread_id,
            client_msg_id,
            structured_json,
            ttl_secs,
            limits,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn send_internal_message_with_usage(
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
        limits: BrokerLimits,
        usage: Option<TraceUsageInput>,
    ) -> Result<SendMessageResult, ApoError> {
        if ttl_secs <= 0 {
            return Err(ApoError::BadRequest(
                "ttl_secs must be positive".to_string(),
            ));
        }
        if let Some(ref u) = usage {
            u.validate()?;
        }
        let sender_tier = Tier::parse(&sender_host.tier)?;
        let (to_agent_id, target_owner) = parse_address(&to_raw, &owner)?;
        let from_addr = format_address(&sender_session.agent_id, &owner);
        let to_addr = format_address(&to_agent_id, &target_owner);
        let client_msg_id = client_msg_id.filter(|s| !s.is_empty());

        self.write_tx_emitting(move |conn| {
            let now_dt = Utc::now();
            let now = format_utc_rfc3339(now_dt);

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
                    return Ok((
                        SendMessageResult {
                            message: existing_msg,
                            state,
                            committed_event_seq: latest_seq,
                            stream_events: Vec::new(),
                            was_duplicate: true,
                        },
                        Vec::new(),
                    ));
                }
            }

            // Lookup recipient tier if internal (filtering revoked & expired hosts!)
            let target_info: Option<(String /* host_id */, String /* tier */)> =
                if target_owner == owner && !crate::policy::is_reserved_agent_id(&to_agent_id) {
                    conn.query_row(
                        "SELECT s.host_id, h.tier
                         FROM sessions s
                         JOIN hosts h ON h.host_id = s.host_id
                         WHERE s.agent_id = ?1
                           AND (s.runtime != 'paradev' OR s.last_seen_at >= ?3)
                           AND h.revoked_at IS NULL
                           AND (h.expires_at IS NULL OR h.expires_at > ?2)",
                        params![to_agent_id, now, format_utc_rfc3339(now_dt - Duration::minutes(3))],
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

            // Item 16b: Avoid missing vs privileged_ops recipient existence oracle for `untrusted_dev`.
            let (target_host_id, _) = match target_info {
                Some(pair) => pair,
                None if sender_tier == Tier::UntrustedDev => {
                    return Err(ApoError::Forbidden(
                        "tier_acl_denied: recipient is not reachable for untrusted_dev".to_string(),
                    ));
                }
                None => {
                    return Err(ApoError::NotFound(format!(
                        "recipient session not found: {}",
                        to_addr
                    )));
                }
            };

            // Enforce bounded per-mailbox pending queue depth
            let pending_depth = count_deliverable_for_addr(conn, &to_addr, &now)?;
            if pending_depth >= limits.max_mailbox_queue_depth {
                return Err(ApoError::ServiceUnavailable(format!(
                    "mailbox queue full for {} ({}/{})",
                    to_addr, pending_depth, limits.max_mailbox_queue_depth
                )));
            }

            // Item 16b + Item 3: Verify thread_participants ACL BEFORE querying `MAX(hop_count)`,
            // and increment `hop_count` ONLY when transferring to a NEW participant not yet in
            // `thread_participants` (preventing A -> B -> C -> D relay chains while allowing
            // two-agent threads up to `max_turn_count`).
            let hop_count = if let Some(ref tid) = thread_id {
                let sender_in_thread: bool = conn.query_row(
                    "SELECT EXISTS(
                        SELECT 1 FROM thread_participants
                        WHERE thread_id = ?1 AND participant_addr = ?2
                     )",
                    params![tid, from_addr],
                    |r| Ok(r.get::<_, i64>(0)? != 0),
                )?;
                if !sender_in_thread {
                    return Err(ApoError::Forbidden(
                        "thread_acl_denied: sender is not a participant in requested thread"
                            .to_string(),
                    ));
                }
                let target_already_in_thread: bool = conn.query_row(
                    "SELECT EXISTS(
                        SELECT 1 FROM thread_participants
                        WHERE thread_id = ?1 AND participant_addr = ?2
                     )",
                    params![tid, to_addr],
                    |r| Ok(r.get::<_, i64>(0)? != 0),
                )?;
                let max_hop: i64 = conn
                    .query_row(
                        "SELECT COALESCE(MAX(hop_count), 0) FROM messages WHERE thread_id = ?1",
                        params![tid],
                        |r| r.get(0),
                    )?;
                if target_already_in_thread {
                    max_hop
                } else {
                    max_hop + 1
                }
            } else {
                0
            };
            if hop_count > limits.max_hop_count {
                return Err(ApoError::Forbidden(format!(
                    "hop_count ceiling exceeded ({} > {})",
                    hop_count, limits.max_hop_count
                )));
            }

            // Resolve or create thread (enforcing thread_participants ACL + turn_count ceiling)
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
                    false,
                    limits.max_turn_count,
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
            let expires_at = compute_expiry_rfc3339(now_dt, ttl_secs);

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
                    ?13, ?14, ?15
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
                    hop_count,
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
                return Err(ApoError::Conflict(
                    "failed initial queued->delivered CAS".to_string(),
                ));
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
                "hop_count": hop_count,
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

            let mut emitted = vec![stream_ev];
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

            let committed_event_seq = emitted
                .last()
                .map(|e| e.event_seq)
                .unwrap_or(0);
            let message = load_message(conn, &msg_id)?;
            let state = load_message_state(conn, &msg_id)?;

            Ok((
                SendMessageResult {
                    message,
                    state,
                    committed_event_seq,
                    stream_events: emitted.clone(),
                    was_duplicate: false,
                },
                emitted,
            ))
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
        limits: BrokerLimits,
    ) -> Result<SendMessageResult, ApoError> {
        self.reply_message_with_usage(
            owner,
            sender_session,
            sender_host,
            in_reply_to,
            body,
            client_msg_id,
            fence_token,
            ttl_secs,
            limits,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn reply_message_with_usage(
        &self,
        owner: String,
        sender_session: Session,
        sender_host: Host,
        in_reply_to: String,
        body: String,
        client_msg_id: Option<String>,
        fence_token: Option<String>,
        ttl_secs: i64,
        limits: BrokerLimits,
        usage: Option<TraceUsageInput>,
    ) -> Result<SendMessageResult, ApoError> {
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
        let client_msg_id = client_msg_id.filter(|s| !s.is_empty());

        enum ReplyOutcome {
            Sent(Box<SendMessageResult>),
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

                // Idempotency check
                if let Some(ref cid) = client_msg_id {
                    if let Some(existing_msg) = find_message_by_client_id(conn, &owner, &from_addr, cid)? {
                        let state = load_message_state(conn, &existing_msg.id)?;
                        let latest_seq = current_max_stream_seq(conn)?;
                        return Ok((
                            ReplyOutcome::Sent(Box::new(SendMessageResult {
                                message: existing_msg,
                                state,
                                committed_event_seq: latest_seq,
                                stream_events: Vec::new(),
                                was_duplicate: true,
                            })),
                            Vec::new(),
                        ));
                    }
                }

                let parent = load_message(conn, &in_reply_to).map_err(|_| {
                    ApoError::NotFound(format!("parent message not found: {}", in_reply_to))
                })?;

                // Caller MUST be either parent.from_addr or parent.to_addr (Item 7)
                if parent.from_addr != from_addr && parent.to_addr != from_addr {
                    return Err(ApoError::Forbidden(
                        "caller must be sender or recipient of the referenced message".to_string(),
                    ));
                }

                // Caller must also be a recorded thread participant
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

                let target_info: Option<(String, String)> = if target_owner == owner && !crate::policy::is_reserved_agent_id(&to_agent_id) {
                    conn.query_row(
                        "SELECT s.host_id, h.tier
                         FROM sessions s
                         JOIN hosts h ON h.host_id = s.host_id
                         WHERE s.agent_id = ?1
                           AND (s.runtime != 'paradev' OR s.last_seen_at >= ?3)
                           AND h.revoked_at IS NULL
                           AND (h.expires_at IS NULL OR h.expires_at > ?2)",
                        params![to_agent_id, now, format_utc_rfc3339(now_dt - Duration::minutes(3))],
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
                    true, // replying directly to parent message in participating thread
                )?;

                let (target_host_id, _) = target_info.ok_or_else(|| {
                    ApoError::NotFound(format!("recipient session not found: {}", to_addr))
                })?;

                // Item 3: Replies stay between existing participants, so `hop_count` stays at
                // `parent.hop_count` (bounded by `max_turn_count` for back-and-forth turns).
                let hop_count = parent.hop_count;
                if hop_count > limits.max_hop_count {
                    return Err(ApoError::Forbidden(format!(
                        "hop_count ceiling exceeded ({} > {})",
                        hop_count, limits.max_hop_count
                    )));
                }
                let pending_depth = count_deliverable_for_addr(conn, &to_addr, &now)?;
                if pending_depth >= limits.max_mailbox_queue_depth {
                    return Err(ApoError::ServiceUnavailable(format!(
                        "mailbox queue full for {} ({}/{})",
                        to_addr, pending_depth, limits.max_mailbox_queue_depth
                    )));
                }

                // Auto-ack parent message if caller is its recipient
                let mut emitted_events = Vec::new();
                if parent.to_addr == from_addr {
                    let parent_state = load_message_state(conn, &parent.id)?;
                    // Item 10: Commit expiry on overdue parent before rejecting!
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
                                emitted_events.push(ev);
                            }
                            return Ok((ReplyOutcome::ParentExpired, emitted_events));
                        }
                    }

                    if fence_token.is_some() && parent_state.state != "in_progress" {
                        return Err(ApoError::Conflict("reply lease no longer active".into()));
                    }
                    if parent_state.state == "in_progress" {
                        if parent_state.claimed_by.as_deref() != Some(sender_session.agent_id.as_str()) {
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
                        true,
                        limits.max_turn_count,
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
                let expires_at = compute_expiry_rfc3339(now_dt, ttl_secs);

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
                    return Err(ApoError::Conflict(
                        "failed initial queued->delivered CAS on reply".to_string(),
                    ));
                }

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
                        "hop_count": hop_count,
                        "tainted": msg_tainted,
                    })
                    .to_string(),
                )?;

                let mut committed_seq = committed_seq;
                if let Some(ref u) = usage {
                    let (_, usage_ev) = crate::db::phase3::insert_trace_usage_in_tx(
                        conn,
                        &now,
                        &trace_id,
                        Some(&msg_id),
                        &sender_session.agent_id,
                        u,
                    )?;
                    committed_seq = usage_ev.event_seq;
                    emitted_events.push(usage_ev);
                }

                let message = load_message(conn, &msg_id)?;
                let state = load_message_state(conn, &msg_id)?;
                Ok((
                    ReplyOutcome::Sent(Box::new(SendMessageResult {
                        message,
                        state,
                        committed_event_seq: committed_seq,
                        stream_events: emitted_events.clone(),
                        was_duplicate: false,
                    })),
                    emitted_events,
                ))
            })
            .await?;

        match outcome {
            ReplyOutcome::Sent(res) => Ok(*res),
            ReplyOutcome::ParentExpired => Err(ApoError::Conflict(
                "parent message has expired".to_string(),
            )),
        }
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

        self.write_tx_emitting(move |conn| {
            let now_dt = Utc::now();
            let now = format_utc_rfc3339(now_dt);
            let lease_until = compute_expiry_rfc3339(now_dt, lease_ttl_secs);

            conn.execute(
                "UPDATE sessions SET last_seen_at = ?1 WHERE agent_id = ?2",
                params![now, session.agent_id],
            )?;

            // Expire any overdue messages first using dedicated expiry CAS (Item 9: emit stream events)
            let (_, mut emitted) = expire_overdue_in_tx(conn, &now, "broker", &owner)?;

            // Item 19: Restrict deliverable queries strictly to `state = 'delivered'`
            // (plus expired `in_progress` leases — NEVER `queued`!)
            let mut stmt = conn.prepare(
                "SELECT m.id, ms.state, ms.version, m.tainted, t.tainted
                 FROM messages m
                 JOIN message_state ms ON ms.message_id = m.id
                 JOIN threads t ON t.thread_id = m.thread_id
                 WHERE m.to_addr = ?1
                   AND (
                        ms.state = 'delivered'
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
                    claimed.push(MessageWithState { message, state });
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

            // Redeliveries keep their original position. Do not skip earlier unread mail.
            let new_cursor = if remaining_unread == 0 {
                stream_ev.event_seq
            } else {
                let mut first_event = conn.prepare(
                    "SELECT MIN(event_seq) FROM stream_events
                     WHERE target_host_id = ?1 AND target_agent_id = ?2
                       AND event_type = 'message.deliverable' AND json_valid(payload_json)
                       AND CAST(json_extract(payload_json, '$.message_id') AS TEXT) = ?3",
                )?;
                let mut claimed_cursor = session.seen_cursor;
                for c in &claimed {
                    let seq: Option<i64> = first_event.query_row(
                        params![session.host_id, session.agent_id, c.message.id],
                        |r| r.get(0),
                    )?;
                    if let Some(seq) = seq {
                        claimed_cursor = claimed_cursor.max(seq);
                    }
                }

                let earliest_unread: Option<i64> = conn.query_row(
                    "SELECT MIN((
                         SELECT MIN(event_seq) FROM stream_events
                         WHERE target_host_id = ?3 AND target_agent_id = ?4
                           AND event_type = 'message.deliverable' AND json_valid(payload_json)
                           AND CAST(json_extract(payload_json, '$.message_id') AS TEXT) = m.id
                     ))
                     FROM messages m
                     JOIN message_state ms ON ms.message_id = m.id
                     WHERE m.to_addr = ?1
                       AND (ms.state = 'delivered'
                            OR (ms.state = 'in_progress' AND ms.lease_until <= ?2))
                       AND (ms.expires_at IS NULL OR ms.expires_at > ?2)",
                    params![my_addr, now, session.host_id, session.agent_id],
                    |r| r.get(0),
                )?;
                match earliest_unread {
                    Some(seq) => claimed_cursor.min(seq.saturating_sub(1)),
                    None => claimed_cursor,
                }
            };

            conn.execute(
                "UPDATE sessions SET seen_cursor = MAX(seen_cursor, ?1) WHERE agent_id = ?2",
                params![new_cursor, session.agent_id],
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
                    "seen_cursor": new_cursor,
                    "remaining_unread": remaining_unread,
                })
                .to_string(),
            )?;

            emitted.push(stream_ev.clone());
            Ok((
                CheckInboxResult {
                    messages: claimed,
                    committed_event_seq: stream_ev.event_seq,
                    stream_events: emitted.clone(),
                    session_tainted,
                },
                emitted,
            ))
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
        self.ack_with_outcome(owner, session, message_id, fence_token, None)
            .await
    }

    pub(crate) async fn ack_with_outcome(
        &self,
        owner: String,
        session: Session,
        message_id: String,
        fence_token: String,
        outcome: Option<String>,
    ) -> Result<AckResult, ApoError> {
        if !matches!(
            outcome.as_deref(),
            None | Some("completed" | "failed" | "cancelled")
        ) {
            return Err(ApoError::BadRequest("invalid work outcome".into()));
        }
        enum AckOutcome {
            Completed(Box<AckResult>),
            Expired,
        }

        let my_addr = format_address(&session.agent_id, &owner);
        let outcome = self
            .write_tx_emitting(move |conn| {
                let now = utc_now_rfc3339();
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
                let fence_matches = st
                    .fence_token
                    .as_deref()
                    .is_some_and(|expected| constant_time_eq(expected, &fence_token));
                if !fence_matches {
                    return Err(ApoError::Conflict(
                        "stale fence_token: delivery lease was superseded".to_string(),
                    ));
                }
                // Item 10 + Item 9: Check `expires_at <= now` BEFORE `lease_until <= now`,
                // commit expiry + audit, and emit `message.expired` StreamEvent!
                if let Some(ref exp) = st.expires_at {
                    if exp.as_str() <= now.as_str() {
                        let (_, exp_ev) = expire_message_cas_in_tx(
                            conn,
                            &message_id,
                            &now,
                            "broker",
                            Some(&owner),
                        )?;
                        let emitted = exp_ev.into_iter().collect();
                        return Ok((AckOutcome::Expired, emitted));
                    }
                }
                if let Some(ref lu) = st.lease_until {
                    if lu.as_str() <= now.as_str() {
                        return Err(ApoError::Conflict(
                            "delivery lease has expired".to_string(),
                        ));
                    }
                }

                if let Some(ref result) = outcome {
                    if conn.execute(
                        "UPDATE message_work SET outcome=?1,updated_at=?2
                         WHERE message_id=?3 AND claim_version=?4 AND outcome IS NULL",
                        params![result, now, message_id, st.version],
                    )? != 1 {
                        return Err(ApoError::Conflict("no active execution on this lease".into()));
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
                    return Err(ApoError::Conflict(
                        "CAS conflict acknowledging message".to_string(),
                    ));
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
                        "outcome": outcome,
                    })
                    .to_string(),
                )?;

                let updated_state = load_message_state(conn, &message_id)?;
                let emitted = vec![stream_ev.clone()];
                Ok((
                    AckOutcome::Completed(Box::new(AckResult {
                        state: updated_state,
                        committed_event_seq: stream_ev.event_seq,
                        stream_events: emitted.clone(),
                    })),
                    emitted,
                ))
            })
            .await?;

        match outcome {
            AckOutcome::Completed(res) => Ok(*res),
            AckOutcome::Expired => Err(ApoError::Conflict("message has expired".to_string())),
        }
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
            let now = utc_now_rfc3339();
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

            // Item 2: Enforce `is_participant` strictly for ALL tiers (no privileged_ops bypass).
            let is_participant: bool = conn.query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM thread_participants
                    WHERE thread_id = ?1 AND participant_addr = ?2
                 )",
                params![thread_id, my_addr],
                |r| Ok(r.get::<_, i64>(0)? != 0),
            )?;
            if !is_participant {
                return Err(ApoError::Forbidden(
                    "thread_acl_denied: caller is not a participant in this thread".to_string(),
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
        self.write_tx_sync(move |conn| {
            let (expired, _) = expire_message_cas_in_tx(conn, &message_id, &now_iso, &actor, None)?;
            Ok(expired)
        })
    }

    /// Item 9: Run overdue message expiry via `write_tx_emitting` so `message.expired`
    /// `StreamEvent`s are broadcast immediately after COMMIT to keep `apo watch` unread counts accurate.
    pub async fn expire_overdue_messages(&self, owner: String) -> Result<usize, ApoError> {
        self.write_tx_emitting(move |conn| {
            let now = utc_now_rfc3339();
            expire_overdue_in_tx(conn, &now, "broker", &owner)
        })
        .await
    }

    /// Item 19: Sweep overdue `in_progress` delivery leases back to `'delivered'` and emit
    /// `message.deliverable` `StreamEvent`s so `apo watch` re-notifies / wakes workers.
    pub async fn sweep_expired_leases(&self, owner: String) -> Result<usize, ApoError> {
        self.write_tx_emitting(move |conn| {
            let now = utc_now_rfc3339();
            let mut stmt = conn.prepare(
                "SELECT m.id, m.thread_id, m.from_addr, m.to_addr, ms.version
                 FROM messages m
                 JOIN message_state ms ON ms.message_id = m.id
                 WHERE ms.state = 'in_progress'
                   AND ms.lease_until IS NOT NULL
                   AND ms.lease_until <= ?1
                   AND (ms.expires_at IS NULL OR ms.expires_at > ?1)",
            )?;
            let expired_leases: Vec<(String, String, String, String, i64)> = stmt
                .query_map(params![now], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            drop(stmt);

            let mut released = 0usize;
            let mut emitted = Vec::new();
            for (msg_id, thread_id, from_addr, to_addr, ver) in expired_leases {
                let ok = transition_state_cas_in_tx(
                    conn,
                    &msg_id,
                    "in_progress",
                    ver,
                    "delivered",
                    &now,
                    "broker",
                    Some((None, None, None)),
                )?;
                if !ok {
                    continue;
                }
                released += 1;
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
                                    "message_id": msg_id,
                                    "thread_id": thread_id,
                                    "from_addr": from_addr,
                                    "to_agent_id": to_agent_id,
                                    "unread_count": unread,
                                    "redelivered": true,
                                })
                                .to_string(),
                            )?;
                            emitted.push(ev);
                        }
                    }
                }
            }
            Ok((released, emitted))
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
        self.write_tx_emitting(move |conn| {
            let now = utc_now_rfc3339();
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
                (
                    Halt {
                        scope,
                        reason,
                        halted_at: now,
                    },
                    ev.clone(),
                ),
                vec![ev],
            ))
        })
        .await
    }

    pub async fn remove_halt(
        &self,
        scope: String,
        actor: String,
    ) -> Result<(bool, Option<StreamEvent>), ApoError> {
        self.write_tx_emitting(move |conn| {
            let now = utc_now_rfc3339();
            let deleted = conn.execute("DELETE FROM halts WHERE scope = ?1", params![scope])?;
            if deleted > 0 {
                // Immediately release only matching deferred pending outbox rows on `apo resume`.
                if scope == "global" {
                    conn.execute(
                        "UPDATE outbox SET next_retry_at = ?1 WHERE status = 'pending' AND locked_until IS NULL",
                        params![now],
                    )?;
                } else if let Some(cid) = scope.strip_prefix("contact:") {
                    conn.execute(
                        "UPDATE outbox SET next_retry_at = ?1 WHERE status = 'pending' AND locked_until IS NULL AND contact_id = ?2",
                        params![now, cid],
                    )?;
                } else if let Some(aid) = scope.strip_prefix("agent:") {
                    conn.execute(
                        "UPDATE outbox SET next_retry_at = ?1 WHERE status = 'pending' AND locked_until IS NULL AND sender_agent_id = ?2",
                        params![now, aid],
                    )?;
                }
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
                Ok(((true, Some(ev.clone())), vec![ev]))
            } else {
                Ok(((false, None), Vec::new()))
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
        self.read(read_min_retained_in_tx).await
    }

    pub async fn get_current_event_seq(&self) -> Result<i64, ApoError> {
        self.read(current_max_stream_seq).await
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

    pub async fn query_host_stream_replay_snapshot(
        &self,
        host_id: String,
        last_event_id: Option<i64>,
    ) -> Result<StreamReplaySnapshot, ApoError> {
        self.query_stream_replay_page(Some(host_id), last_event_id, None)
            .await
    }

    pub async fn query_control_stream_replay_snapshot(
        &self,
        last_event_id: Option<i64>,
    ) -> Result<StreamReplaySnapshot, ApoError> {
        self.query_stream_replay_page(None, last_event_id, None)
            .await
    }

    /// Read retention, cursor bounds and a page together. Subsequent pages
    /// stop at the original snapshot so live writes cannot prolong replay.
    pub(crate) async fn query_stream_replay_page(
        &self,
        host_id: Option<String>,
        last_event_id: Option<i64>,
        through: Option<i64>,
    ) -> Result<StreamReplaySnapshot, ApoError> {
        self.read(move |conn| {
            let tx = conn.unchecked_transaction()?;
            let min_retained = read_min_retained_in_tx(&tx)?;
            let current = current_max_stream_seq(&tx)?;
            let high_water_seq = through.unwrap_or(current);
            let last = last_event_id.unwrap_or(0).max(0);
            let behind = last_event_id.is_some() && last < min_retained.saturating_sub(1);
            let needs_resync = behind || last > current || high_water_seq > current;
            let after = if behind {
                min_retained.saturating_sub(1)
            } else {
                last
            };

            // Keep the host predicate indexable via idx_stream_host_seq.
            let sql = if host_id.is_some() {
                "SELECT event_seq, ts, event_type, target_host_id, target_agent_id, payload_json
                 FROM stream_events WHERE event_seq > ?1 AND event_seq <= ?2 AND target_host_id = ?4
                 ORDER BY event_seq LIMIT ?3"
            } else {
                "SELECT event_seq, ts, event_type, target_host_id, target_agent_id, payload_json
                 FROM stream_events WHERE event_seq > ?1 AND event_seq <= ?2
                 ORDER BY event_seq LIMIT ?3"
            };
            let mut stmt = tx.prepare(sql)?;
            let rows = if let Some(host) = host_id {
                stmt.query_map(
                    params![after, high_water_seq, REPLAY_PAGE_SIZE, host],
                    row_to_stream_event,
                )?
            } else {
                stmt.query_map(
                    params![after, high_water_seq, REPLAY_PAGE_SIZE],
                    row_to_stream_event,
                )?
            };
            let events = rows.collect::<std::result::Result<Vec<_>, _>>()?;
            drop(stmt);
            tx.commit()?;
            Ok(StreamReplaySnapshot {
                high_water_seq,
                min_retained_event_seq: min_retained,
                needs_resync,
                events,
            })
        })
        .await
    }

    pub async fn get_host_inbox_summary(
        &self,
        host_id: String,
        owner: String,
    ) -> Result<(i64 /* current_event_seq */, Vec<AgentInboxSummary>), ApoError> {
        self.read(move |conn| {
            let tx = conn.unchecked_transaction()?;
            let now = utc_now_rfc3339();
            let current_seq = current_max_stream_seq(&tx)?;
            let mut stmt = tx.prepare(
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
                let unread_count = count_deliverable_for_addr(&tx, &addr, &now)?;
                let latest_deliverable_seq: i64 = tx.query_row(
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
            tx.commit()?;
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
            drop(a_stmt);

            let usage = crate::db::phase3::summarize_trace_usage_in_tx(conn, &msg.trace_id)?;

            Ok(Some(TraceBundle {
                message: msg,
                state,
                transitions,
                audit_events,
                usage,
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
            let now = utc_now_rfc3339();
            append_audit_in_tx(conn, &now, &trace_id, &event_type, &actor, &details_json)
                .map_err(ApoError::Internal)
        })
    }

    pub fn verify_audit_sync(
        &self,
        checkpoint_path: Option<&Path>,
        trusted_public_hex: Option<&str>,
    ) -> Result<AuditVerifyReport, ApoError> {
        self.read_sync(|conn| {
            verify_audit_chain(conn, checkpoint_path, trusted_public_hex).map_err(ApoError::Internal)
        })
    }

    pub async fn verify_audit(
        &self,
        checkpoint_path: Option<PathBuf>,
        trusted_public_hex: Option<String>,
    ) -> Result<AuditVerifyReport, ApoError> {
        self.read(move |conn| {
            verify_audit_chain(
                conn,
                checkpoint_path.as_deref(),
                trusted_public_hex.as_deref(),
            )
            .map_err(ApoError::Internal)
        })
        .await
    }

    pub fn verify_audit_keyring_sync(
        &self,
        checkpoint_path: Option<&Path>,
        trusted_keys: &[(String, String)],
    ) -> Result<AuditVerifyReport, ApoError> {
        let ring = trusted_keys.to_vec();
        self.read_sync(|conn| {
            verify_audit_chain_keyring(conn, checkpoint_path, &ring).map_err(ApoError::Internal)
        })
    }

    pub async fn verify_audit_keyring(
        &self,
        checkpoint_path: Option<PathBuf>,
        trusted_keys: Vec<(String, String)>,
    ) -> Result<AuditVerifyReport, ApoError> {
        self.read(move |conn| {
            verify_audit_chain_keyring(conn, checkpoint_path.as_deref(), &trusted_keys)
                .map_err(ApoError::Internal)
        })
        .await
    }

    pub fn verify_audit_keyring_sources_sync(
        &self,
        sources: &[crate::db::audit::CheckpointSource],
        trusted_keys: &[(String, String)],
    ) -> Result<AuditVerifyReport, ApoError> {
        let srcs = sources.to_vec();
        let ring = trusted_keys.to_vec();
        self.read_sync(|conn| {
            crate::db::audit::verify_audit_chain_keyring_sources(conn, &srcs, &ring)
                .map_err(ApoError::Internal)
        })
    }

    pub async fn verify_audit_keyring_sources(
        &self,
        sources: Vec<crate::db::audit::CheckpointSource>,
        trusted_keys: Vec<(String, String)>,
    ) -> Result<AuditVerifyReport, ApoError> {
        self.read(move |conn| {
            crate::db::audit::verify_audit_chain_keyring_sources(conn, &sources, &trusted_keys)
                .map_err(ApoError::Internal)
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

    pub fn write_checkpoint_with_mirror_sync(
        &self,
        key: &KeyPair,
        checkpoint_path: &Path,
        mirror_path: Option<&Path>,
    ) -> Result<Option<crate::crypto::AuditCheckpoint>, ApoError> {
        self.read_sync(|conn| {
            crate::db::audit::write_signed_checkpoint_with_mirror(
                conn,
                key,
                checkpoint_path,
                mirror_path,
            )
            .map_err(ApoError::Internal)
        })
    }
}

// -----------------------------------------------------------------------------
// Internal SQL Helpers (always invoked inside a transaction / read connection)
// -----------------------------------------------------------------------------

fn sanitize_id_segment(raw: &str, max_len: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_len));
    let mut prev_dash = true;
    for c in raw.chars() {
        let mapped = if c.is_ascii_alphanumeric() {
            c.to_ascii_lowercase()
        } else {
            '-'
        };
        if mapped == '-' {
            if !prev_dash && out.len() < max_len {
                out.push('-');
                prev_dash = true;
            }
        } else {
            if out.len() >= max_len {
                break;
            }
            out.push(mapped);
            prev_dash = false;
        }
    }
    out.trim_matches('-').to_string()
}

fn derive_agent_id(
    machine_label: &str,
    cwd: Option<&str>,
    runtime: &str,
    host_id: &str,
    runtime_sess_id: &str,
) -> String {
    let mut clean_label = sanitize_id_segment(machine_label, 20);
    if clean_label.is_empty() {
        clean_label = "host".to_string();
    }
    let repo_seg = cwd
        .and_then(|p| Path::new(p).file_name())
        .and_then(|n| n.to_str())
        .map(|s| sanitize_id_segment(s, 16))
        .filter(|s| !s.is_empty());

    let digest = sha256_hex(format!("{}:{}:{}", host_id, runtime, runtime_sess_id).as_bytes());
    match repo_seg {
        Some(repo) => format!("{}-{}-{}-{}", clean_label, repo, runtime, &digest[..6]),
        None => format!("{}-{}-{}", clean_label, runtime, &digest[..6]),
    }
}

fn read_min_retained_in_tx(conn: &Connection) -> Result<i64, ApoError> {
    let val: Option<String> = conn
        .query_row(
            "SELECT value FROM stream_meta WHERE key = 'min_retained_event_seq'",
            [],
            |r| r.get(0),
        )
        .optional()?;
    Ok(val.and_then(|s| s.parse::<i64>().ok()).unwrap_or(1))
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

pub(crate) fn row_to_message(r: &rusqlite::Row<'_>) -> rusqlite::Result<Message> {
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

pub(crate) fn load_message(conn: &Connection, msg_id: &str) -> Result<Message, ApoError> {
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

pub(crate) fn find_message_by_client_id(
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

pub(crate) fn load_message_state(conn: &Connection, msg_id: &str) -> Result<MessageState, ApoError> {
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

pub(crate) fn check_halts_in_tx(conn: &Connection, scopes: &[String]) -> Result<Option<Halt>, ApoError> {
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
    is_reply: bool,
    max_turn_count: i64,
    now: &str,
) -> Result<(String, i64, bool), ApoError> {
    if let Some(tid) = requested_thread_id {
        let existing: Option<(i64, i64, bool)> = conn
            .query_row(
                "SELECT next_thread_seq, turn_count, tainted FROM threads WHERE thread_id = ?1",
                params![tid],
                |r| Ok((r.get(0)?, r.get(1)?, r.get::<_, i64>(2)? != 0)),
            )
            .optional()?;
        let (seq, turn_count, already_tainted) = existing
            .ok_or_else(|| ApoError::NotFound(format!("thread not found: {}", tid)))?;

        // Item 2: Require `from_addr` ALREADY in `thread_participants` (no self-enrollment).
        let sender_in_thread: bool = conn.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM thread_participants
                WHERE thread_id = ?1 AND participant_addr = ?2
             )",
            params![tid, from_addr],
            |r| Ok(r.get::<_, i64>(0)? != 0),
        )?;
        if !sender_in_thread {
            return Err(ApoError::Forbidden(
                "thread_acl_denied: sender is not a participant in requested thread".to_string(),
            ));
        }

        // Item 2: If adding a new participant to an existing thread, verify send policy without reply exemption.
        let target_in_thread: bool = conn.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM thread_participants
                WHERE thread_id = ?1 AND participant_addr = ?2
             )",
            params![tid, to_addr],
            |r| Ok(r.get::<_, i64>(0)? != 0),
        )?;
        if !target_in_thread {
            let (_, target_owner) = parse_address(to_addr, owner)?;
            check_send_policy(
                sender_tier,
                sender_tainted,
                &target_owner,
                owner,
                target_tier,
                false,
            )?;
        }

        // Item 9: Enforce turn_count ceiling
        if turn_count >= max_turn_count {
            return Err(ApoError::Forbidden(format!(
                "turn_count ceiling exceeded ({} >= {})",
                turn_count, max_turn_count
            )));
        }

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
        if !is_reply && !target_in_thread {
            ensure_thread_participant(conn, tid, owner, to_addr)?;
        }
        Ok((tid.to_string(), seq, new_tainted))
    } else {
        if max_turn_count <= 0 {
            return Err(ApoError::Forbidden(
                "turn_count ceiling exceeded".to_string(),
            ));
        }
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

pub(crate) fn ensure_thread_participant(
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

/// Valid forward state-machine edges for normal CAS; terminal states are strictly absorbing,
/// and `"expired"` is excluded so ONLY dedicated `expire_message_cas_in_tx` can expire a message (Item 10).
pub fn is_valid_state_transition(from: &str, to: &str) -> bool {
    match from {
        "queued" => matches!(to, "pending_approval" | "delivered" | "in_progress" | "rejected"),
        "pending_approval" => matches!(to, "queued" | "delivered" | "completed" | "rejected"),
        "delivered" => matches!(to, "in_progress" | "completed" | "rejected"),
        // `in_progress -> in_progress` allows expired-lease re-claim with fresh fence_token;
        // `in_progress -> delivered` allows lease sweeper redelivery.
        "in_progress" => matches!(to, "in_progress" | "delivered" | "completed" | "rejected"),
        _ => false,
    }
}

/// Normal Transition CAS matching RFC-0001 Section 8.3 with absorbing terminal states & edge check.
#[allow(clippy::too_many_arguments)]
pub(crate) fn transition_state_cas_in_tx(
    conn: &Connection,
    message_id: &str,
    expected_state: &str,
    expected_version: i64,
    next_state: &str,
    now: &str,
    actor: &str,
    lease_update: Option<(Option<String>, Option<String>, Option<String>)>,
) -> Result<bool, ApoError> {
    if !is_valid_state_transition(expected_state, next_state) {
        return Ok(false);
    }

    // A swept run must be reclaimed before either reply path can acknowledge it.
    if expected_state == "delivered" && next_state == "completed" && conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM message_work WHERE message_id = ?1 AND outcome IS NULL)",
        [message_id],
        |row| row.get::<_, bool>(0),
    )? {
        return Err(ApoError::Conflict("reclaim interrupted work before replying".into()));
    }

    let updated = if let Some((claimed_by, lease_until, fence_token)) = lease_update {
        conn.execute(
            "UPDATE message_state
             SET state = ?1, version = version + 1, updated_at = ?2,
                 claimed_by = ?3, lease_until = ?4, fence_token = ?5
             WHERE message_id = ?6 AND state = ?7 AND version = ?8
               AND state NOT IN ('completed', 'rejected', 'expired')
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
               AND state NOT IN ('completed', 'rejected', 'expired')
               AND (expires_at IS NULL OR expires_at > ?2)",
            params![next_state, now, message_id, expected_state, expected_version],
        )?
    };

    if updated == 1 {
        if expected_state == "in_progress" && next_state == "completed" {
            conn.execute(
                "UPDATE message_work SET outcome = 'completed', updated_at = ?1
                 WHERE message_id = ?2 AND claim_version = ?3 AND outcome IS NULL",
                params![now, message_id, expected_version],
            )?;
        }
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
/// When `owner` is provided, also emits a `message.expired` `StreamEvent` with refreshed `unread_count` (Item 9).
pub(crate) fn expire_message_cas_in_tx(
    conn: &Connection,
    message_id: &str,
    now: &str,
    actor: &str,
    owner: Option<&str>,
) -> Result<(bool, Option<StreamEvent>), ApoError> {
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
        let msg_meta: Option<(String, String)> = conn
            .query_row(
                "SELECT trace_id, to_addr FROM messages WHERE id = ?1",
                params![message_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let (trace_id, to_addr) = msg_meta.unwrap_or_else(|| (generate_id("trc"), String::new()));

        append_audit_in_tx(
            conn,
            now,
            &trace_id,
            "message.expired",
            actor,
            &json!({ "message_id": message_id }).to_string(),
        )?;

        let mut emitted = None;
        if let Some(local_owner) = owner {
            if !to_addr.is_empty() {
                if let Ok((to_agent_id, target_owner)) = parse_address(&to_addr, local_owner) {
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
                            let unread = count_deliverable_for_addr(conn, &to_addr, now)?;
                            let ev = insert_stream_event_in_tx(
                                conn,
                                now,
                                "message.expired",
                                Some(&host_id),
                                Some(&to_agent_id),
                                &json!({
                                    "message_id": message_id,
                                    "agent_id": to_agent_id,
                                    "unread_count": unread,
                                })
                                .to_string(),
                            )?;
                            emitted = Some(ev);
                        }
                    }
                }
            }
        }
        Ok((true, emitted))
    } else {
        Ok((false, None))
    }
}

fn expire_overdue_in_tx(
    conn: &Connection,
    now: &str,
    actor: &str,
    owner: &str,
) -> Result<(usize, Vec<StreamEvent>), ApoError> {
    let mut stmt = conn.prepare(
        "SELECT ms.message_id FROM message_state ms
         WHERE ms.expires_at IS NOT NULL AND ms.expires_at <= ?1
           AND ms.state NOT IN ('completed', 'rejected', 'expired')
           AND NOT EXISTS (
               SELECT 1 FROM outbox o
               WHERE o.message_id = ms.message_id
                 AND o.status = 'pending'
                 AND o.locked_until IS NOT NULL
                 AND o.locked_until > ?1
           )",
    )?;
    let ids: Vec<String> = stmt
        .query_map(params![now], |r| r.get(0))?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    drop(stmt);

    let mut expired_count = 0usize;
    let mut emitted = Vec::new();
    for id in ids {
        let (did_expire, maybe_ev) =
            expire_message_cas_in_tx(conn, &id, now, actor, Some(owner))?;
        if did_expire {
            expired_count += 1;
        }
        if let Some(ev) = maybe_ev {
            emitted.push(ev);
        }
    }
    Ok((expired_count, emitted))
}

/// Deliverable messages for an address: strictly `state = 'delivered'` or expired `in_progress` lease.
pub(crate) fn count_deliverable_for_addr(conn: &Connection, addr: &str, now: &str) -> Result<i64, ApoError> {
    let count: i64 = conn.query_row(
        "SELECT COUNT(*)
         FROM messages m
         JOIN message_state ms ON ms.message_id = m.id
         WHERE m.to_addr = ?1
           AND (
                ms.state = 'delivered'
                OR (ms.state = 'in_progress' AND ms.lease_until IS NOT NULL AND ms.lease_until <= ?2)
           )
           AND (ms.expires_at IS NULL OR ms.expires_at > ?2)",
        params![addr, now],
        |r| r.get(0),
    )?;
    Ok(count)
}

pub(crate) fn insert_stream_event_in_tx(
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

pub(crate) fn current_max_stream_seq(conn: &Connection) -> Result<i64, ApoError> {
    let seq: i64 = conn.query_row(
        "SELECT COALESCE(MAX(event_seq), 0) FROM stream_events",
        [],
        |r| r.get(0),
    )?;
    Ok(seq)
}
