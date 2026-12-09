use anyhow::{Context, Result};
use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension};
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
        }
        let conn = Connection::open(path)
            .with_context(|| format!("open watch state db {}", path.display()))?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 2000;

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
                 PRIMARY KEY(runtime, runtime_sess_id)
             );

             CREATE INDEX IF NOT EXISTS idx_watch_sessions_agent
                 ON watch_sessions(agent_id);

             CREATE TABLE IF NOT EXISTS watch_inbox (
                 agent_id               TEXT PRIMARY KEY,
                 unread_count           INTEGER NOT NULL DEFAULT 0,
                 latest_deliverable_seq INTEGER NOT NULL DEFAULT 0,
                 updated_at             TEXT NOT NULL
             );",
        )?;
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

    pub fn get_cached_session(
        &self,
        runtime: &str,
        runtime_sess_id: &str,
    ) -> Result<Option<CachedSession>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT runtime, runtime_sess_id, agent_id, session_secret, last_upsert_epoch, last_nudged_seq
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
                })
            },
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn upsert_cached_session(
        &self,
        runtime: &str,
        runtime_sess_id: &str,
        agent_id: &str,
        session_secret: Option<&str>,
        now_epoch: i64,
    ) -> Result<CachedSession> {
        let conn = self.conn.lock().unwrap();
        let existing: Option<(String, i64)> = conn
            .query_row(
                "SELECT session_secret, last_nudged_seq FROM watch_sessions
                 WHERE runtime = ?1 AND runtime_sess_id = ?2",
                params![runtime, runtime_sess_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;

        let (secret, last_nudged) = match (existing, session_secret) {
            (Some((_, nudged)), Some(new_sec)) => (new_sec.to_string(), nudged),
            (Some((old_sec, nudged)), None) => (old_sec, nudged),
            (None, Some(new_sec)) => (new_sec.to_string(), 0),
            (None, None) => (String::new(), 0),
        };

        conn.execute(
            "INSERT INTO watch_sessions (runtime, runtime_sess_id, agent_id, session_secret, last_upsert_epoch, last_nudged_seq)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(runtime, runtime_sess_id) DO UPDATE SET
                 agent_id = excluded.agent_id,
                 session_secret = excluded.session_secret,
                 last_upsert_epoch = excluded.last_upsert_epoch",
            params![runtime, runtime_sess_id, agent_id, secret, now_epoch, last_nudged],
        )?;

        Ok(CachedSession {
            runtime: runtime.to_string(),
            runtime_sess_id: runtime_sess_id.to_string(),
            agent_id: agent_id.to_string(),
            session_secret: secret,
            last_upsert_epoch: now_epoch,
            last_nudged_seq: last_nudged,
        })
    }

    /// Update inbox unread count and monotonic `latest_deliverable_seq` from authenticated SSE.
    pub fn record_inbox_update(
        &self,
        agent_id: &str,
        unread_count: i64,
        deliverable_seq: Option<i64>,
    ) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        let now = Utc::now().to_rfc3339();
        let prev_seq: i64 = conn
            .query_row(
                "SELECT latest_deliverable_seq FROM watch_inbox WHERE agent_id = ?1",
                params![agent_id],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or(0);
        let next_seq = match deliverable_seq {
            Some(s) => prev_seq.max(s),
            None => prev_seq,
        };
        conn.execute(
            "INSERT INTO watch_inbox (agent_id, unread_count, latest_deliverable_seq, updated_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(agent_id) DO UPDATE SET
                 unread_count = excluded.unread_count,
                 latest_deliverable_seq = MAX(watch_inbox.latest_deliverable_seq, excluded.latest_deliverable_seq),
                 updated_at = excluded.updated_at",
            params![agent_id, unread_count.max(0), next_seq, now],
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
        let conn = self.conn.lock().unwrap();
        conn.execute_batch("BEGIN IMMEDIATE;")?;
        let res = (|| -> Result<CheckAndLatchResult> {
            let sess: Option<(String, i64)> = conn
                .query_row(
                    "SELECT agent_id, last_nudged_seq
                     FROM watch_sessions
                     WHERE runtime = ?1 AND runtime_sess_id = ?2",
                    params![runtime, runtime_sess_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;

            let Some((agent_id, mut last_nudged_seq)) = sess else {
                return Ok(CheckAndLatchResult {
                    found: false,
                    agent_id: None,
                    unread_count: 0,
                    latest_deliverable_seq: 0,
                    last_nudged_seq: 0,
                    should_nudge: false,
                });
            };

            let (unread_count, latest_deliverable_seq): (i64, i64) = conn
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
                conn.execute(
                    "UPDATE watch_sessions
                     SET last_nudged_seq = ?1
                     WHERE runtime = ?2 AND runtime_sess_id = ?3",
                    params![latest_deliverable_seq, runtime, runtime_sess_id],
                )?;
                last_nudged_seq = latest_deliverable_seq;
            }

            Ok(CheckAndLatchResult {
                found: true,
                agent_id: Some(agent_id),
                unread_count,
                latest_deliverable_seq,
                last_nudged_seq,
                should_nudge,
            })
        })();

        match res {
            Ok(val) => {
                conn.execute_batch("COMMIT;")?;
                Ok(val)
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK;");
                Err(e)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn persisted_monotonic_watermarks_and_atomic_check_and_latch() {
        let tmp = TempDir::new().unwrap();
        let db_path = tmp.path().join("watch-state.db");

        {
            let st = WatchState::open(&db_path).unwrap();
            assert_eq!(st.advance_last_event_seq(10).unwrap(), 10);
            assert_eq!(st.advance_last_event_seq(5).unwrap(), 10); // monotonic

            st.upsert_cached_session("antigravity", "c1", "ag-1", Some("sec"), 100)
                .unwrap();
            st.record_inbox_update("ag-1", 2, Some(10)).unwrap();

            // Unlatched read does NOT advance last_nudged_seq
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
        st2.record_inbox_update("ag-1", 3, Some(12)).unwrap();
        let next = st2.check_and_latch("antigravity", "c1", true).unwrap();
        assert!(next.should_nudge);
        assert_eq!(next.unread_count, 3);
        assert_eq!(next.last_nudged_seq, 12);
    }
}
