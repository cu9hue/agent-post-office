use crate::crypto::{
    length_prefixed_sha256, set_open_file_mode_0600, AuditCheckpoint, KeyPair,
};
use crate::db::models::{AuditEvent, AuditVerifyReport};
use anyhow::{anyhow, Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

pub const GENESIS_PREV_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

static CHECKPOINT_IO_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

fn checkpoint_io_lock() -> &'static Mutex<()> {
    CHECKPOINT_IO_LOCK.get_or_init(|| Mutex::new(()))
}

#[derive(Debug, Clone)]
pub struct CheckpointSource {
    pub label: Option<String>,
    pub path: PathBuf,
    pub require_non_empty: bool,
}

fn reject_if_symlink(path: &Path) -> Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(anyhow!(
                    "refusing to write checkpoint through symlink at {}",
                    path.display()
                ));
            }
            if !meta.file_type().is_file() {
                return Err(anyhow!(
                    "checkpoint path {} is not a regular file",
                    path.display()
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("inspect metadata for {}", path.display())),
    }
}

fn open_checkpoint_append_file(path: &Path) -> Result<File> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("create parent dir for {}", path.display()))?;
    }
    reject_if_symlink(path)?;

    let mut opts = OpenOptions::new();
    opts.read(true).create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        opts.custom_flags(libc::O_NOFOLLOW);
    }

    let file = opts
        .open(path)
        .with_context(|| format!("open checkpoint sink {}", path.display()))?;
    set_open_file_mode_0600(&file)
        .with_context(|| format!("fchmod(0600) checkpoint sink {}", path.display()))?;
    Ok(file)
}

/// Read the last non-empty line and trailing-newline state from an open checkpoint JSONL file
/// in O(1) by reading only the tail chunk (falling back to full read only if a line exceeds 64 KiB).
fn read_tail_last_line(file: &mut File) -> Result<(Option<String>, bool, u64)> {
    const TAIL_BYTES: u64 = 64 * 1024;
    let file_len = file.seek(SeekFrom::End(0))?;
    if file_len == 0 {
        return Ok((None, true, 0));
    }

    let start = file_len.saturating_sub(TAIL_BYTES);
    file.seek(SeekFrom::Start(start))?;
    let mut buf = Vec::with_capacity((file_len - start) as usize);
    file.read_to_end(&mut buf)?;

    let ends_with_newline = buf.last().copied() == Some(b'\n');

    // If we started mid-file, ensure we have a full line (at least one '\n' before the last non-empty line).
    let raw = if start > 0 && !buf.contains(&b'\n') {
        file.seek(SeekFrom::Start(0))?;
        let mut full = Vec::with_capacity(file_len as usize);
        file.read_to_end(&mut full)?;
        String::from_utf8_lossy(&full).into_owned()
    } else {
        let slice = if start > 0 {
            match buf.iter().position(|&b| b == b'\n') {
                Some(idx) => &buf[idx + 1..],
                None => &buf[..],
            }
        } else {
            &buf[..]
        };
        String::from_utf8_lossy(slice).into_owned()
    };

    let last_line = raw
        .lines()
        .rev()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .map(String::from);

    Ok((last_line, ends_with_newline, file_len))
}

fn append_checkpoint_line_locked(
    file: &mut File,
    cp: &AuditCheckpoint,
    file_len: u64,
    ends_with_newline: bool,
) -> Result<()> {
    let mut payload = String::new();
    if file_len > 0 && !ends_with_newline {
        payload.push('\n');
    }
    payload.push_str(&serde_json::to_string(cp)?);
    payload.push('\n');
    file.write_all(payload.as_bytes())?;
    file.sync_all()?;
    Ok(())
}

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

/// Append an Ed25519-signed `AuditCheckpoint` into an off-box JSONL mirror file under a
/// dedicated serialization mutex (O(1) append, symlink-safe, `fchmod(0600)` before write).
pub fn mirror_checkpoint_to_file(cp: &AuditCheckpoint, mirror_path: &Path) -> Result<bool> {
    let _guard = checkpoint_io_lock()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    mirror_checkpoint_to_file_locked(cp, mirror_path)
}

fn mirror_checkpoint_to_file_locked(cp: &AuditCheckpoint, mirror_path: &Path) -> Result<bool> {
    let mut file = open_checkpoint_append_file(mirror_path)?;
    let (last_line, ends_with_newline, file_len) = read_tail_last_line(&mut file)?;

    if let Some(line) = last_line {
        if let Ok(prev_cp) = serde_json::from_str::<AuditCheckpoint>(&line) {
            if prev_cp.seq > cp.seq {
                return Err(anyhow!(
                    "mirror checkpoint seq regression at {}: file has seq {}, attempted seq {}",
                    mirror_path.display(),
                    prev_cp.seq,
                    cp.seq
                ));
            }
            if prev_cp.seq == cp.seq
                && prev_cp.event_hash == cp.event_hash
                && prev_cp.ts == cp.ts
                && prev_cp.signature_hex == cp.signature_hex
            {
                return Ok(false);
            }
        }
    }

    append_checkpoint_line_locked(&mut file, cp, file_len, ends_with_newline)?;
    Ok(true)
}

/// Append an Ed25519-signed checkpoint of the latest audit row to the drop-copy JSONL sink.
/// Serialized under a dedicated lock; rejects symlinks, applies `fchmod(0600)` before write,
/// errors on local checkpoint seq regression (`prev_cp.seq > seq`), and only reuses an existing
/// checkpoint when `(seq, event_hash, ts)` AND pinned signature verification all match.
pub fn write_signed_checkpoint(
    conn: &Connection,
    key: &KeyPair,
    checkpoint_path: &Path,
) -> Result<Option<AuditCheckpoint>> {
    let _guard = checkpoint_io_lock()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    write_signed_checkpoint_locked(conn, key, checkpoint_path)
}

fn write_signed_checkpoint_locked(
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

    let mut file = open_checkpoint_append_file(checkpoint_path)?;
    let (last_line, ends_with_newline, file_len) = read_tail_last_line(&mut file)?;

    if let Some(line) = last_line {
        if let Ok(prev_cp) = serde_json::from_str::<AuditCheckpoint>(&line) {
            if prev_cp.seq > seq {
                return Err(anyhow!(
                    "local checkpoint seq {} exceeds latest audit_events seq {} (possible DB truncation)",
                    prev_cp.seq,
                    seq
                ));
            }
            if prev_cp.seq == seq
                && prev_cp.event_hash == event_hash
                && prev_cp.ts == ts
                && prev_cp.verify_pinned(&key.public_hex()).unwrap_or(false)
            {
                return Ok(Some(prev_cp));
            }
        }
    }

    let cp = AuditCheckpoint::sign(key, seq, event_hash, ts);
    append_checkpoint_line_locked(&mut file, &cp, file_len, ends_with_newline)?;
    Ok(Some(cp))
}

/// Write signed checkpoint to local sink and, when configured, mirror to `mirror_path` under one lock.
pub fn write_signed_checkpoint_with_mirror(
    conn: &Connection,
    key: &KeyPair,
    checkpoint_path: &Path,
    mirror_path: Option<&Path>,
) -> Result<Option<AuditCheckpoint>> {
    let _guard = checkpoint_io_lock()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let maybe_cp = write_signed_checkpoint_locked(conn, key, checkpoint_path)?;
    if let (Some(ref cp), Some(mp)) = (&maybe_cp, mirror_path) {
        mirror_checkpoint_to_file_locked(cp, mp)?;
    }
    Ok(maybe_cp)
}

/// Verify the entire `audit_events` hash chain and optional Ed25519-signed drop-copy checkpoints.
pub fn verify_audit_chain(
    conn: &Connection,
    checkpoint_path: Option<&Path>,
    trusted_public_hex: Option<&str>,
) -> Result<AuditVerifyReport> {
    let sources: Vec<CheckpointSource> = checkpoint_path
        .map(|p| {
            vec![CheckpointSource {
                label: None,
                path: p.to_path_buf(),
                require_non_empty: false,
            }]
        })
        .unwrap_or_default();
    verify_audit_chain_inner(conn, &sources, trusted_public_hex, None)
}

/// Verify the `audit_events` hash chain and drop-copy checkpoints against a multi-key `(kid, public_hex)`
/// hub keyring so checkpoints signed before a key rotation continue to verify cleanly.
pub fn verify_audit_chain_keyring(
    conn: &Connection,
    checkpoint_path: Option<&Path>,
    trusted_keys: &[(String, String)],
) -> Result<AuditVerifyReport> {
    let sources: Vec<CheckpointSource> = checkpoint_path
        .map(|p| {
            vec![CheckpointSource {
                label: None,
                path: p.to_path_buf(),
                require_non_empty: false,
            }]
        })
        .unwrap_or_default();
    verify_audit_chain_inner(conn, &sources, None, Some(trusted_keys))
}

/// Verify the `audit_events` hash chain ONCE and validate one or more checkpoint sources against
/// that single consistent snapshot. Sources marked `require_non_empty = true` fail if missing,
/// empty, or if zero checkpoints verify (catching wiped-DB + empty/missing mirror attacks).
pub fn verify_audit_chain_keyring_sources(
    conn: &Connection,
    sources: &[CheckpointSource],
    trusted_keys: &[(String, String)],
) -> Result<AuditVerifyReport> {
    verify_audit_chain_inner(conn, sources, None, Some(trusted_keys))
}

fn push_labeled_error(errors: &mut Vec<String>, label: Option<&str>, msg: String) {
    match label {
        Some(prefix) if !prefix.is_empty() => errors.push(format!("{}: {}", prefix, msg)),
        _ => errors.push(msg),
    }
}

fn verify_audit_chain_inner(
    conn: &Connection,
    sources: &[CheckpointSource],
    trusted_public_hex: Option<&str>,
    trusted_keyring: Option<&[(String, String)]>,
) -> Result<AuditVerifyReport> {
    // Snapshot ALL checkpoint files into memory BEFORE querying `audit_events` ONCE so concurrent
    // background checkpoint writers cannot cause false-positive `missing audit seq` errors and
    // multiple sinks (`source=all`) are verified against the exact same DB snapshot.
    let mut snapshots: Vec<(&CheckpointSource, Option<String>)> = Vec::with_capacity(sources.len());
    for src in sources {
        if src.path.exists() {
            snapshots.push((src, Some(std::fs::read_to_string(&src.path)?)));
        } else {
            snapshots.push((src, None));
        }
    }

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
    for (src, maybe_content) in snapshots {
        let label = src.label.as_deref();
        match maybe_content {
            None => {
                if src.require_non_empty || count > 0 {
                    push_labeled_error(
                        &mut errors,
                        label,
                        format!(
                            "checkpoint sink missing at {} (audit log has {} events)",
                            src.path.display(),
                            count
                        ),
                    );
                }
            }
            Some(content) => {
                let mut non_empty_lines = 0usize;
                let mut source_verified = 0usize;
                let errors_before = errors.len();
                for (idx, line) in content.lines().enumerate() {
                    let line = line.trim();
                    if line.is_empty() {
                        continue;
                    }
                    non_empty_lines += 1;
                    match serde_json::from_str::<AuditCheckpoint>(line) {
                        Ok(cp) => {
                            let sig_ok = match (trusted_keyring, trusted_public_hex) {
                                (Some(ring), _) if !ring.is_empty() => {
                                    cp.verify_pinned_keyring(ring)
                                }
                                (_, Some(pinned)) => cp.verify_pinned(pinned),
                                _ => Err(anyhow!(
                                    "no trusted hub public key pinned for checkpoint verification"
                                )),
                            };
                            match sig_ok {
                                Ok(true) => {}
                                Ok(false) => {
                                    push_labeled_error(
                                        &mut errors,
                                        label,
                                        format!(
                                            "checkpoint line {} (seq {}) failed pinned Ed25519 signature verification",
                                            idx + 1,
                                            cp.seq
                                        ),
                                    );
                                    continue;
                                }
                                Err(e) => {
                                    push_labeled_error(
                                        &mut errors,
                                        label,
                                        format!("checkpoint line {} verification error: {}", idx + 1, e),
                                    );
                                    continue;
                                }
                            }
                            match seq_to_row.get(&cp.seq) {
                                Some((db_hash, db_ts))
                                    if db_hash == &cp.event_hash && db_ts == &cp.ts =>
                                {
                                    checkpoints_verified += 1;
                                    source_verified += 1;
                                }
                                Some((db_hash, _)) if db_hash != &cp.event_hash => {
                                    push_labeled_error(
                                        &mut errors,
                                        label,
                                        format!(
                                            "checkpoint line {} hash mismatch at seq {}: checkpoint {}, db {}",
                                            idx + 1,
                                            cp.seq,
                                            cp.event_hash,
                                            db_hash
                                        ),
                                    );
                                }
                                Some((_, db_ts)) => {
                                    push_labeled_error(
                                        &mut errors,
                                        label,
                                        format!(
                                            "checkpoint line {} timestamp mismatch at seq {}: checkpoint {}, db {}",
                                            idx + 1,
                                            cp.seq,
                                            cp.ts,
                                            db_ts
                                        ),
                                    );
                                }
                                None => {
                                    push_labeled_error(
                                        &mut errors,
                                        label,
                                        format!(
                                            "checkpoint line {} references missing audit seq {}",
                                            idx + 1,
                                            cp.seq
                                        ),
                                    );
                                }
                            }
                        }
                        Err(e) => {
                            push_labeled_error(
                                &mut errors,
                                label,
                                format!("checkpoint line {} invalid JSON: {}", idx + 1, e),
                            );
                        }
                    }
                }
                if non_empty_lines == 0 && (src.require_non_empty || count > 0) {
                    push_labeled_error(
                        &mut errors,
                        label,
                        format!(
                            "checkpoint sink {} is empty/truncated (audit log has {} events)",
                            src.path.display(),
                            count
                        ),
                    );
                } else if src.require_non_empty
                    && source_verified == 0
                    && errors.len() == errors_before
                {
                    push_labeled_error(
                        &mut errors,
                        label,
                        format!(
                            "checkpoint sink {} verified 0 checkpoints",
                            src.path.display()
                        ),
                    );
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
