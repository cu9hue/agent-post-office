use crate::crypto::{length_prefixed_sha256, AuditCheckpoint, KeyPair};
use crate::db::models::{AuditEvent, AuditVerifyReport};
use anyhow::{Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;

pub const GENESIS_PREV_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Compute canonical length-prefixed SHA-256 over
/// `(prev_hash, seq, ts, trace_id, event_type, actor, details_json)`.
pub fn compute_audit_hash(
    prev_hash: &str,
    seq: i64,
    ts: &str,
    trace_id: &str,
    event_type: &str,
    actor: &str,
    details_json: &str,
) -> String {
    let seq_str = seq.to_string();
    length_prefixed_sha256(&[
        prev_hash.as_bytes(),
        seq_str.as_bytes(),
        ts.as_bytes(),
        trace_id.as_bytes(),
        event_type.as_bytes(),
        actor.as_bytes(),
        details_json.as_bytes(),
    ])
}

/// Append a serialized hash-chained row into `audit_events`.
/// MUST be invoked inside an active `BEGIN IMMEDIATE` transaction on the single-writer connection.
pub fn append_audit_in_tx(
    conn: &Connection,
    ts: &str,
    trace_id: &str,
    event_type: &str,
    actor: &str,
    details_json: &str,
) -> Result<AuditEvent> {
    let prev: Option<(i64, String)> = conn
        .query_row(
            "SELECT seq, event_hash FROM audit_events ORDER BY seq DESC LIMIT 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;

    let (seq, prev_hash) = match prev {
        Some((last_seq, last_hash)) => (last_seq + 1, last_hash),
        None => (1, GENESIS_PREV_HASH.to_string()),
    };

    let event_hash = compute_audit_hash(
        &prev_hash,
        seq,
        ts,
        trace_id,
        event_type,
        actor,
        details_json,
    );

    conn.execute(
        "INSERT INTO audit_events (seq, ts, trace_id, event_type, actor, details_json, prev_hash, event_hash)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![seq, ts, trace_id, event_type, actor, details_json, prev_hash, event_hash],
    )?;

    Ok(AuditEvent {
        seq,
        ts: ts.to_string(),
        trace_id: trace_id.to_string(),
        event_type: event_type.to_string(),
        actor: actor.to_string(),
        details_json: details_json.to_string(),
        prev_hash,
        event_hash,
    })
}

/// Append an Ed25519-signed checkpoint of the latest audit row to the drop-copy JSONL sink.
pub fn write_signed_checkpoint(
    conn: &Connection,
    key: &KeyPair,
    checkpoint_path: &Path,
) -> Result<Option<AuditCheckpoint>> {
    let latest: Option<(i64, String, String)> = conn
        .query_row(
            "SELECT seq, event_hash, ts FROM audit_events ORDER BY seq DESC LIMIT 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;

    let Some((seq, event_hash, ts)) = latest else {
        return Ok(None);
    };

    let cp = AuditCheckpoint::sign(key, seq, event_hash, ts);
    if let Some(parent) = checkpoint_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(checkpoint_path)
        .with_context(|| format!("open checkpoint sink {}", checkpoint_path.display()))?;
    writeln!(file, "{}", serde_json::to_string(&cp)?)?;
    Ok(Some(cp))
}

/// Verify the entire `audit_events` hash chain (and optional Ed25519-signed checkpoint JSONL file).
pub fn verify_audit_chain(
    conn: &Connection,
    checkpoint_path: Option<&Path>,
) -> Result<AuditVerifyReport> {
    let mut stmt = conn.prepare(
        "SELECT seq, ts, trace_id, event_type, actor, details_json, prev_hash, event_hash
         FROM audit_events
         ORDER BY seq ASC",
    )?;

    let rows = stmt.query_map([], |row| {
        Ok(AuditEvent {
            seq: row.get(0)?,
            ts: row.get(1)?,
            trace_id: row.get(2)?,
            event_type: row.get(3)?,
            actor: row.get(4)?,
            details_json: row.get(5)?,
            prev_hash: row.get(6)?,
            event_hash: row.get(7)?,
        })
    })?;

    let mut errors = Vec::new();
    let mut expected_seq: i64 = 1;
    let mut expected_prev = GENESIS_PREV_HASH.to_string();
    let mut seq_to_hash = std::collections::HashMap::<i64, String>::new();
    let mut count = 0usize;
    let mut last_seq = 0i64;
    let mut last_hash = GENESIS_PREV_HASH.to_string();

    for row in rows {
        let ev = row?;
        count += 1;

        if ev.seq != expected_seq {
            errors.push(format!(
                "sequence gap or out-of-order row: expected seq {}, found {}",
                expected_seq, ev.seq
            ));
        }

        if ev.prev_hash != expected_prev {
            errors.push(format!(
                "broken prev_hash link at seq {}: expected {}, found {}",
                ev.seq, expected_prev, ev.prev_hash
            ));
        }

        let recomputed = compute_audit_hash(
            &ev.prev_hash,
            ev.seq,
            &ev.ts,
            &ev.trace_id,
            &ev.event_type,
            &ev.actor,
            &ev.details_json,
        );
        if ev.event_hash != recomputed {
            errors.push(format!(
                "hash mismatch (tampered payload) at seq {}: stored {}, recomputed {}",
                ev.seq, ev.event_hash, recomputed
            ));
        }

        seq_to_hash.insert(ev.seq, ev.event_hash.clone());
        expected_prev = ev.event_hash.clone();
        expected_seq = ev.seq + 1;
        last_seq = ev.seq;
        last_hash = ev.event_hash;
    }

    let mut checkpoints_verified = 0usize;
    if let Some(path) = checkpoint_path {
        if path.exists() {
            let content = std::fs::read_to_string(path)?;
            for (idx, line) in content.lines().enumerate() {
                let line = line.trim();
                if line.is_empty() {
                    continue;
                }
                match serde_json::from_str::<AuditCheckpoint>(line) {
                    Ok(cp) => {
                        match cp.verify() {
                            Ok(true) => {}
                            Ok(false) => {
                                errors.push(format!(
                                    "checkpoint line {} (seq {}) failed Ed25519 signature verification",
                                    idx + 1,
                                    cp.seq
                                ));
                                continue;
                            }
                            Err(e) => {
                                errors.push(format!(
                                    "checkpoint line {} verification error: {}",
                                    idx + 1,
                                    e
                                ));
                                continue;
                            }
                        }
                        match seq_to_hash.get(&cp.seq) {
                            Some(db_hash) if db_hash == &cp.event_hash => {
                                checkpoints_verified += 1;
                            }
                            Some(db_hash) => {
                                errors.push(format!(
                                    "checkpoint line {} hash mismatch at seq {}: checkpoint {}, db {}",
                                    idx + 1,
                                    cp.seq,
                                    cp.event_hash,
                                    db_hash
                                ));
                            }
                            None => {
                                errors.push(format!(
                                    "checkpoint line {} references missing audit seq {}",
                                    idx + 1,
                                    cp.seq
                                ));
                            }
                        }
                    }
                    Err(e) => {
                        errors.push(format!("checkpoint line {} invalid JSON: {}", idx + 1, e));
                    }
                }
            }
        }
    }

    Ok(AuditVerifyReport {
        valid: errors.is_empty(),
        total_events: count,
        last_seq,
        last_hash,
        checkpoints_verified,
        errors,
    })
}
