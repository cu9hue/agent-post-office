use crate::crypto::{length_prefixed_sha256, set_file_mode_0600, AuditCheckpoint, KeyPair};
use crate::db::models::{AuditEvent, AuditVerifyReport};
use anyhow::{Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use std::collections::HashMap;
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

/// Atomically mirror an Ed25519-signed `AuditCheckpoint` into an append-only off-box JSONL file.
/// Deduplicates by `seq` so repeated calls never duplicate lines, and writes via sibling temp file
/// + `sync_all` + atomic `rename` with `0600` permissions so sync daemons/verifiers never read partial lines.
pub fn mirror_checkpoint_to_file(cp: &AuditCheckpoint, mirror_path: &Path) -> Result<bool> {
    let existing = if mirror_path.exists() {
        std::fs::read_to_string(mirror_path)
            .with_context(|| format!("read audit mirror file {}", mirror_path.display()))?
    } else {
        String::new()
    };

    // Deduplicate if this exact seq is already present in the mirror file.
    for line in existing.lines().rev() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(prev_cp) = serde_json::from_str::<AuditCheckpoint>(trimmed) {
            if prev_cp.seq == cp.seq && prev_cp.event_hash == cp.event_hash {
                return Ok(false);
            }
            if prev_cp.seq < cp.seq {
                break;
            }
        }
    }

    let mut combined = existing;
    if !combined.is_empty() && !combined.ends_with('\n') {
        combined.push('\n');
    }
    combined.push_str(&serde_json::to_string(cp)?);
    combined.push('\n');

    crate::crypto::write_secret_file_0600(mirror_path, combined.as_bytes())
        .with_context(|| format!("atomically mirror checkpoint to {}", mirror_path.display()))?;
    Ok(true)
}

/// Append an Ed25519-signed checkpoint of the latest audit row to the drop-copy JSONL sink.
/// Skips writing a duplicate checkpoint when the last checkpoint already covers `latest_seq`.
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

    // Deduplicate: skip if the last checkpoint already recorded this exact seq
    if checkpoint_path.exists() {
        if let Ok(existing) = std::fs::read_to_string(checkpoint_path) {
            if let Some(last_line) = existing.lines().rev().find(|l| !l.trim().is_empty()) {
                if let Ok(prev_cp) = serde_json::from_str::<AuditCheckpoint>(last_line.trim()) {
                    if prev_cp.seq == seq {
                        return Ok(Some(prev_cp));
                    }
                }
            }
        }
    }

    let cp = AuditCheckpoint::sign(key, seq, event_hash, ts);
    if let Some(parent) = checkpoint_path.parent() {
        std::fs::create_dir_all(parent)?;
    }

    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(checkpoint_path)
        .with_context(|| format!("open checkpoint sink {}", checkpoint_path.display()))?;
    writeln!(file, "{}", serde_json::to_string(&cp)?)?;
    file.sync_all()?;
    let _ = set_file_mode_0600(checkpoint_path);
    Ok(Some(cp))
}

/// Write signed checkpoint to local sink and, when configured, atomically mirror to `mirror_path`.
pub fn write_signed_checkpoint_with_mirror(
    conn: &Connection,
    key: &KeyPair,
    checkpoint_path: &Path,
    mirror_path: Option<&Path>,
) -> Result<Option<AuditCheckpoint>> {
    let maybe_cp = write_signed_checkpoint(conn, key, checkpoint_path)?;
    if let (Some(ref cp), Some(mp)) = (&maybe_cp, mirror_path) {
        mirror_checkpoint_to_file(cp, mp)?;
    }
    Ok(maybe_cp)
}

/// Verify the entire `audit_events` hash chain and optional Ed25519-signed drop-copy checkpoints.
/// When `checkpoint_path` is provided:
/// - `trusted_public_hex` MUST be pinned from the hub's trusted `ed25519.key.json` (never trusting
///   an attacker-supplied `public_hex` embedded in the JSONL file).
/// - If `total_events > 0`, a missing or empty/truncated checkpoint file fails verification.
/// - Every checkpoint's `(seq, event_hash, ts)` is verified against the corresponding DB row.
pub fn verify_audit_chain(
    conn: &Connection,
    checkpoint_path: Option<&Path>,
    trusted_public_hex: Option<&str>,
) -> Result<AuditVerifyReport> {
    verify_audit_chain_inner(conn, checkpoint_path, trusted_public_hex, None)
}

/// Verify the `audit_events` hash chain and drop-copy checkpoints against a multi-key `(kid, public_hex)`
/// hub keyring so checkpoints signed before a key rotation continue to verify cleanly.
pub fn verify_audit_chain_keyring(
    conn: &Connection,
    checkpoint_path: Option<&Path>,
    trusted_keys: &[(String, String)],
) -> Result<AuditVerifyReport> {
    verify_audit_chain_inner(conn, checkpoint_path, None, Some(trusted_keys))
}

fn verify_audit_chain_inner(
    conn: &Connection,
    checkpoint_path: Option<&Path>,
    trusted_public_hex: Option<&str>,
    trusted_keyring: Option<&[(String, String)]>,
) -> Result<AuditVerifyReport> {
    // Item 4: Snapshot checkpoint file into memory BEFORE querying `audit_events` so a concurrent
    // background checkpoint writer can never cause a false-positive `missing audit seq`.
    let checkpoint_snapshot: Option<Option<String>> = match checkpoint_path {
        Some(path) => {
            if path.exists() {
                Some(Some(std::fs::read_to_string(path)?))
            } else {
                Some(None)
            }
        }
        None => None,
    };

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
    let mut seq_to_row = HashMap::<i64, (String /* event_hash */, String /* ts */)>::new();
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

        seq_to_row.insert(ev.seq, (ev.event_hash.clone(), ev.ts.clone()));
        expected_prev = ev.event_hash.clone();
        expected_seq = ev.seq + 1;
        last_seq = ev.seq;
        last_hash = ev.event_hash;
    }

    let mut checkpoints_verified = 0usize;
    if let (Some(path), Some(maybe_content)) = (checkpoint_path, checkpoint_snapshot) {
        match maybe_content {
            None => {
                if count > 0 {
                    errors.push(format!(
                        "checkpoint sink missing at {} while audit log has {} events",
                        path.display(),
                        count
                    ));
                }
            }
            Some(content) => {
                let mut non_empty_lines = 0usize;
                for (idx, line) in content.lines().enumerate() {
                    let line = line.trim();
                    if line.is_empty() {
                        continue;
                    }
                    non_empty_lines += 1;
                    match serde_json::from_str::<AuditCheckpoint>(line) {
                        Ok(cp) => {
                            let sig_ok = match (trusted_keyring, trusted_public_hex) {
                                (Some(ring), _) if !ring.is_empty() => cp.verify_pinned_keyring(ring),
                                (_, Some(pinned)) => cp.verify_pinned(pinned),
                                _ => Err(anyhow::anyhow!(
                                    "no trusted hub public key pinned for checkpoint verification"
                                )),
                            };
                            match sig_ok {
                                Ok(true) => {}
                                Ok(false) => {
                                    errors.push(format!(
                                        "checkpoint line {} (seq {}) failed pinned Ed25519 signature verification",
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
                            match seq_to_row.get(&cp.seq) {
                                Some((db_hash, db_ts)) if db_hash == &cp.event_hash && db_ts == &cp.ts => {
                                    checkpoints_verified += 1;
                                }
                                Some((db_hash, _)) if db_hash != &cp.event_hash => {
                                    errors.push(format!(
                                        "checkpoint line {} hash mismatch at seq {}: checkpoint {}, db {}",
                                        idx + 1,
                                        cp.seq,
                                        cp.event_hash,
                                        db_hash
                                    ));
                                }
                                Some((_, db_ts)) => {
                                    errors.push(format!(
                                        "checkpoint line {} timestamp mismatch at seq {}: checkpoint {}, db {}",
                                        idx + 1,
                                        cp.seq,
                                        cp.ts,
                                        db_ts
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
                if count > 0 && non_empty_lines == 0 {
                    errors.push(format!(
                        "checkpoint sink {} is empty/truncated while audit log has {} events",
                        path.display(),
                        count
                    ));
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
