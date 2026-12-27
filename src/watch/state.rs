use crate::crypto::{
    chmod_sqlite_sidecars_0600, set_dir_mode_0700, set_file_mode_0600, utc_now_rfc3339,
};
use anyhow::{Context, Result};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedSession {
    pub runtime: String,
    pub runtime_sess_id: String,
    pub agent_id: String,
    pub session_secret: String,
    pub last_upsert_epoch: i64,
    pub last_nudged_seq: i64,
    pub last_cwd: Option<String>,
    pub last_git_branch: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckAndLatchResult {
    pub found: bool,
    pub agent_id: Option<String>,
    pub unread_count: i64,
    pub latest_deliverable_seq: i64,
    pub last_nudged_seq: i64,
    pub should_nudge: bool,
}

/// Local persisted SQLite WAL watermark & session cache for `apo watch`.
#[derive(Clone)]
pub struct WatchState {
    conn: Arc<Mutex<Connection>>,
}

impl WatchState {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
            let _ = set_dir_mode_0700(parent);
        }
        // Item 13: Pre-create DB file with 0600 before SQLite opens it.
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

        let conn = Connection::open(path)
            .with_context(|| format!("open watch state db {}", path.display()))?;
        let _ = set_file_mode_0600(path);

        conn.execute_batch(
            "PRAGMA busy_timeout = 2000;
             PRAGMA synchronous = NORMAL;
             PRAGMA journal_mode = WAL;

             CREATE TABLE IF NOT EXISTS watch_meta (
                 key   TEXT PRIMARY KEY,
                 value TEXT NOT NULL
             );

             CREATE TABLE IF NOT EXISTS watch_sessions (
                 runtime           TEXT NOT NULL,
                 runtime_sess_id   TEXT NOT NULL,
                 agent_id          TEXT NOT NULL,
                 session_secret    TEXT NOT NULL,
                 last_upsert_epoch INTEGER NOT NULL DEFAULT 0,
                 last_nudged_seq   INTEGER NOT NULL DEFAULT 0,
                 last_cwd          TEXT,
                 last_git_branch   TEXT,
                 PRIMARY KEY(runtime, runtime_sess_id)
             );

             CREATE INDEX IF NOT EXISTS idx_watch_sessions_agent
                 ON watch_sessions(agent_id);

             CREATE TABLE IF NOT EXISTS paradev_terminals (
                 terminal TEXT PRIMARY KEY,
                 workspace TEXT NOT NULL,
                 engine TEXT NOT NULL,
                 session TEXT NOT NULL,
                 seen INTEGER NOT NULL
             );

             CREATE TABLE IF NOT EXISTS watch_inbox (
                 agent_id               TEXT PRIMARY KEY,
                 unread_count           INTEGER NOT NULL DEFAULT 0,
                 latest_deliverable_seq INTEGER NOT NULL DEFAULT 0,
                 last_applied_seq       INTEGER NOT NULL DEFAULT 0,
                 updated_at             TEXT NOT NULL
             );",
        )?;

        // Safe additive migrations for pre-existing watch-state.db files
        let _ = conn.execute("ALTER TABLE watch_sessions ADD COLUMN last_cwd TEXT", []);
        let _ = conn.execute(
            "ALTER TABLE watch_sessions ADD COLUMN last_git_branch TEXT",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE watch_inbox ADD COLUMN last_applied_seq INTEGER NOT NULL DEFAULT 0",
            [],
        );

        let _ = set_file_mode_0600(path);
        chmod_sqlite_sidecars_0600(path);
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub fn get_last_event_seq(&self) -> Result<i64> {
        let conn = self.conn.lock().unwrap();
        let v: Option<String> = conn
            .query_row(
                "SELECT value FROM watch_meta WHERE key = 'last_event_seq'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        Ok(v.and_then(|s| s.parse::<i64>().ok()).unwrap_or(0))
    }

    pub fn advance_last_event_seq(&self, seq: i64) -> Result<i64> {
        let conn = self.conn.lock().unwrap();
        let current: i64 = conn
            .query_row(
                "SELECT value FROM watch_meta WHERE key = 'last_event_seq'",
                [],
                |r| r.get::<_, String>(0),
            )
            .optional()?
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(0);
        let next = current.max(seq);
        conn.execute(
            "INSERT INTO watch_meta (key, value) VALUES ('last_event_seq', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![next.to_string()],
        )?;
        Ok(next)
    }

    /// A restored hub can reuse sequence numbers. Drop watermarks from the old
    /// timeline together so a crash during reconciliation replays from zero.
    pub(super) fn reset_event_watermarks(&self) -> Result<()> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM watch_meta WHERE key = 'last_event_seq'", [])?;
        tx.execute("DELETE FROM watch_inbox", [])?;
        tx.execute("UPDATE watch_sessions SET last_nudged_seq = 0", [])?;
        tx.commit()?;
        Ok(())
    }

    pub(super) fn has_unread(&self, agent_id: &str) -> Result<bool> {
        Ok(self.conn.lock().unwrap().query_row(
            "SELECT EXISTS(SELECT 1 FROM watch_inbox WHERE agent_id = ?1 AND unread_count > 0)",
            params![agent_id],
            |row| row.get(0),
        )?)
    }

    // Keep a mailbox across watcher restarts, but retire it when the terminal
    // disappears, changes workspace or switches to a different agent.
    pub(super) fn sync_paradev_terminals(&self, active: &[(&str, &str, &str)]) -> Result<()> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        let now = chrono::Utc::now().timestamp();
        tx.execute("UPDATE paradev_terminals SET seen = 0", [])?;
        for &(terminal, workspace, engine) in active {
            tx.execute(
                "INSERT INTO paradev_terminals (terminal, workspace, engine, session, seen)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(terminal) DO UPDATE SET seen = excluded.seen,
                    session = CASE WHEN workspace = excluded.workspace AND engine = excluded.engine
                                   THEN session ELSE excluded.session END,
                    workspace = excluded.workspace, engine = excluded.engine",
                params![
                    terminal,
                    workspace,
                    engine,
                    crate::crypto::generate_id("pd"),
                    now
                ],
            )?;
        }
        tx.execute("DELETE FROM paradev_terminals WHERE seen = 0", [])?;
        tx.commit()?;
        Ok(())
    }

    pub(super) fn paradev_session(
        &self,
        terminal: &str,
        engine: Option<&str>,
    ) -> Result<Option<String>> {
        let conn = self.conn.lock().unwrap();
        Ok(conn
            .query_row(
                "SELECT session FROM paradev_terminals WHERE terminal = ?1
             AND (?2 IS NULL OR engine = ?2) AND seen >= ?3",
                params![terminal, engine, chrono::Utc::now().timestamp() - 180],
                |r| r.get(0),
            )
            .optional()?)
    }

    pub fn get_cached_session(
        &self,
        runtime: &str,
        runtime_sess_id: &str,
    ) -> Result<Option<CachedSession>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT runtime, runtime_sess_id, agent_id, session_secret, last_upsert_epoch,
                    last_nudged_seq, last_cwd, last_git_branch
             FROM watch_sessions
             WHERE runtime = ?1 AND runtime_sess_id = ?2",
            params![runtime, runtime_sess_id],
            |r| {
                Ok(CachedSession {
                    runtime: r.get(0)?,
                    runtime_sess_id: r.get(1)?,
                    agent_id: r.get(2)?,
                    session_secret: r.get(3)?,
                    last_upsert_epoch: r.get(4)?,
                    last_nudged_seq: r.get(5)?,
                    last_cwd: r.get(6)?,
                    last_git_branch: r.get(7)?,
                })
            },
        )
        .optional()
        .map_err(Into::into)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn upsert_cached_session(
        &self,
        runtime: &str,
        runtime_sess_id: &str,
        agent_id: &str,
        session_secret: Option<&str>,
        now_epoch: i64,
        cwd: Option<&str>,
        git_branch: Option<&str>,
    ) -> Result<CachedSession> {
        let conn = self.conn.lock().unwrap();
        let existing: Option<(String, i64, Option<String>, Option<String>)> = conn
            .query_row(
                "SELECT session_secret, last_nudged_seq, last_cwd, last_git_branch
                 FROM watch_sessions
                 WHERE runtime = ?1 AND runtime_sess_id = ?2",
                params![runtime, runtime_sess_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;

        let (secret, last_nudged, prev_cwd, prev_branch) = match existing {
            Some((old_sec, nudged, old_cwd, old_br)) => (
                session_secret
                    .map(|s| s.to_string())
                    .unwrap_or(old_sec),
                nudged,
                old_cwd,
                old_br,
            ),
            None => (
                session_secret.unwrap_or("").to_string(),
                0,
                None,
                None,
            ),
        };
        let next_cwd = cwd.map(String::from).or(prev_cwd);
        let next_branch = git_branch.map(String::from).or(prev_branch);

        conn.execute(
            "INSERT INTO watch_sessions
             (runtime, runtime_sess_id, agent_id, session_secret, last_upsert_epoch, last_nudged_seq, last_cwd, last_git_branch)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(runtime, runtime_sess_id) DO UPDATE SET
                 agent_id = excluded.agent_id,
                 session_secret = excluded.session_secret,
                 last_upsert_epoch = excluded.last_upsert_epoch,
                 last_cwd = excluded.last_cwd,
                 last_git_branch = excluded.last_git_branch",
            params![
                runtime,
                runtime_sess_id,
                agent_id,
                secret,
                now_epoch,
                last_nudged,
                next_cwd,
                next_branch
            ],
        )?;

        Ok(CachedSession {
            runtime: runtime.to_string(),
            runtime_sess_id: runtime_sess_id.to_string(),
            agent_id: agent_id.to_string(),
            session_secret: secret,
            last_upsert_epoch: now_epoch,
            last_nudged_seq: last_nudged,
            last_cwd: next_cwd,
            last_git_branch: next_branch,
        })
    }

    /// Update inbox unread count and monotonic `latest_deliverable_seq` from authenticated SSE/summary.
    /// Item 4: Guarded by `last_applied_seq <= applied_seq` so stale replayed SSE frames can NEVER
    /// overwrite newer reconciled counts!
    pub fn record_inbox_update(
        &self,
        agent_id: &str,
        unread_count: i64,
        deliverable_seq: Option<i64>,
        applied_seq: i64,
    ) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        let now = utc_now_rfc3339();
        let deliv_seq = deliverable_seq.unwrap_or(0);
        conn.execute(
            "INSERT INTO watch_inbox (agent_id, unread_count, latest_deliverable_seq, last_applied_seq, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(agent_id) DO UPDATE SET
                 unread_count = excluded.unread_count,
                 latest_deliverable_seq = MAX(watch_inbox.latest_deliverable_seq, excluded.latest_deliverable_seq),
                 last_applied_seq = excluded.last_applied_seq,
                 updated_at = excluded.updated_at
             WHERE watch_inbox.last_applied_seq <= excluded.last_applied_seq",
            params![agent_id, unread_count.max(0), deliv_seq, applied_seq, now],
        )?;
        Ok(())
    }

    /// Mark only the sequence sent, and only if a restore hasn't rewound the inbox past it.
    pub(super) fn mark_paradev_notice(&self, terminal_id: &str, seq: i64) -> Result<()> {
        self.conn.lock().unwrap().execute(
            "UPDATE watch_sessions SET last_nudged_seq = MAX(last_nudged_seq, ?1)
             WHERE runtime = 'paradev' AND runtime_sess_id = ?2
               AND EXISTS (SELECT 1 FROM watch_inbox
                           WHERE agent_id = watch_sessions.agent_id AND latest_deliverable_seq >= ?1)",
            params![seq, terminal_id],
        )?;
        Ok(())
    }

    /// Atomic `check_and_latch` per `(runtime, runtime_sess_id)`.
    /// Returns ONLY static unread counts and watermark state (zero peer text).
    pub fn check_and_latch(
        &self,
        runtime: &str,
        runtime_sess_id: &str,
        latch: bool,
    ) -> Result<CheckAndLatchResult> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let sess: Option<(String, i64)> = tx
            .query_row(
                "SELECT agent_id, last_nudged_seq
                 FROM watch_sessions
                 WHERE runtime = ?1 AND runtime_sess_id = ?2",
                params![runtime, runtime_sess_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;

        let Some((agent_id, mut last_nudged_seq)) = sess else {
            tx.commit()?;
            return Ok(CheckAndLatchResult {
                found: false,
                agent_id: None,
                unread_count: 0,
                latest_deliverable_seq: 0,
                last_nudged_seq: 0,
                should_nudge: false,
            });
        };

        let (unread_count, latest_deliverable_seq): (i64, i64) = tx
            .query_row(
                "SELECT unread_count, latest_deliverable_seq
                 FROM watch_inbox
                 WHERE agent_id = ?1",
                params![agent_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .unwrap_or((0, 0));

        let has_new = unread_count > 0 && latest_deliverable_seq > last_nudged_seq;
        let should_nudge = has_new && latch;
        if should_nudge {
            tx.execute(
                "UPDATE watch_sessions
                 SET last_nudged_seq = ?1
                 WHERE runtime = ?2 AND runtime_sess_id = ?3",
                params![latest_deliverable_seq, runtime, runtime_sess_id],
            )?;
            last_nudged_seq = latest_deliverable_seq;
        }

        tx.commit()?;
        Ok(CheckAndLatchResult {
            found: true,
            agent_id: Some(agent_id),
            unread_count,
            latest_deliverable_seq,
            last_nudged_seq,
            should_nudge,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn late_paradev_notice_cannot_suppress_mail_after_restore() {
        let dir = TempDir::new().unwrap();
        let state = WatchState::open(&dir.path().join("watch.db")).unwrap();
        state
            .upsert_cached_session("paradev", "s", "a", Some("secret"), 0, None, None)
            .unwrap();
        state.record_inbox_update("a", 1, Some(5000), 5000).unwrap();
        let pending = state.check_and_latch("paradev", "s", false).unwrap();

        // Reconciliation completes while Paradev is sending the notice.
        state.reset_event_watermarks().unwrap();
        state.record_inbox_update("a", 1, Some(40), 40).unwrap();
        state
            .mark_paradev_notice("s", pending.latest_deliverable_seq)
            .unwrap();
        assert!(
            state
                .check_and_latch("paradev", "s", true)
                .unwrap()
                .should_nudge
        );
    }

    #[test]
    fn paradev_notice_marks_only_the_mail_seen_before_sending() {
        let dir = TempDir::new().unwrap();
        let state = WatchState::open(&dir.path().join("watch.db")).unwrap();
        state
            .upsert_cached_session("paradev", "s", "a", Some("secret"), 0, None, None)
            .unwrap();
        state.record_inbox_update("a", 1, Some(40), 40).unwrap();
        state.record_inbox_update("a", 2, Some(41), 41).unwrap();
        state.mark_paradev_notice("s", 40).unwrap();
        let next = state.check_and_latch("paradev", "s", false).unwrap();
        assert_eq!(next.last_nudged_seq, 40);
        assert_eq!(next.latest_deliverable_seq, 41);
    }

    #[test]
    fn persisted_monotonic_watermarks_and_stale_replay_guard() {
        let tmp = TempDir::new().unwrap();
        let db_path = tmp.path().join("watch-state.db");

        {
            let st = WatchState::open(&db_path).unwrap();
            assert_eq!(st.advance_last_event_seq(10).unwrap(), 10);
            assert_eq!(st.advance_last_event_seq(5).unwrap(), 10); // monotonic

            st.upsert_cached_session("antigravity", "c1", "ag-1", Some("sec"), 100, None, None)
                .unwrap();
            st.record_inbox_update("ag-1", 2, Some(10), 10).unwrap();

            // Stale replayed frame (applied_seq = 5 < 10) MUST NOT clobber newer reconciled count!
            st.record_inbox_update("ag-1", 0, None, 5).unwrap();
            let peek = st.check_and_latch("antigravity", "c1", false).unwrap();
            assert_eq!(peek.unread_count, 2);
            assert!(!peek.should_nudge);
            assert_eq!(peek.last_nudged_seq, 0);

            // Latched read advances last_nudged_seq atomically
            let latched = st.check_and_latch("antigravity", "c1", true).unwrap();
            assert!(latched.should_nudge);
            assert_eq!(latched.last_nudged_seq, 10);

            // Second latched read without newer event_seq does not re-nudge
            let again = st.check_and_latch("antigravity", "c1", true).unwrap();
            assert!(!again.should_nudge);
        }

        // Reopen DB: watermark & last_nudged_seq persisted across restart
        let st2 = WatchState::open(&db_path).unwrap();
        assert_eq!(st2.get_last_event_seq().unwrap(), 10);
        let after_restart = st2.check_and_latch("antigravity", "c1", true).unwrap();
        assert!(!after_restart.should_nudge);
        assert_eq!(after_restart.last_nudged_seq, 10);

        // New deliverable event_seq=12 surfaces once
        st2.record_inbox_update("ag-1", 3, Some(12), 12).unwrap();
        let next = st2.check_and_latch("antigravity", "c1", true).unwrap();
        assert!(next.should_nudge);
        assert_eq!(next.unread_count, 3);
        assert_eq!(next.last_nudged_seq, 12);
    }
}
