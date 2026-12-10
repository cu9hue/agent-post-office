use anyhow::{anyhow, Context, Result};
use chrono::{DateTime, SecondsFormat, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;
use subtle::ConstantTimeEq;
use ulid::Ulid;

/// Fixed-width UTC RFC-3339 timestamp with microsecond precision (`Z` suffix)
/// so SQLite text comparisons are strictly monotonic and timezone-consistent.
pub fn format_utc_rfc3339(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(SecondsFormat::Micros, true)
}

pub fn utc_now_rfc3339() -> String {
    format_utc_rfc3339(Utc::now())
}

/// Parse an external RFC-3339 timestamp and normalize it to fixed-width UTC micros (`Z`).
pub fn normalize_rfc3339_utc(raw: &str) -> Result<String> {
    let dt = DateTime::parse_from_rfc3339(raw.trim())
        .with_context(|| format!("invalid RFC-3339 timestamp: {}", raw))?;
    Ok(format_utc_rfc3339(dt.with_timezone(&Utc)))
}

/// Compute lowercase hex SHA-256 of raw bytes.
pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

/// Canonical length-prefixed SHA-256 (`<byte_len>:<bytes>\n` per field).
/// Matches RFC-0001 Sections 8.1 and 10.2.
pub fn length_prefixed_sha256(fields: &[&[u8]]) -> String {
    let mut hasher = Sha256::new();
    for field in fields {
        let len_prefix = format!("{}:", field.len());
        hasher.update(len_prefix.as_bytes());
        hasher.update(field);
        hasher.update(b"\n");
    }
    hex::encode(hasher.finalize())
}

/// Canonical length-prefixed preimage bytes (`<byte_len>:<bytes>\n` per field).
pub fn length_prefixed_bytes(fields: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for field in fields {
        out.extend_from_slice(format!("{}:", field.len()).as_bytes());
        out.extend_from_slice(field);
        out.push(b'\n');
    }
    out
}

/// Constant-time string comparison (for hex digests and secrets).
pub fn constant_time_eq(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

/// Generate a high-entropy 256-bit random token with a human-readable prefix.
pub fn generate_token(prefix: &str) -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    format!("{}_{}", prefix, hex::encode(bytes))
}

/// Generate a prefixed ULID identifier.
pub fn generate_id(prefix: &str) -> String {
    format!("{}_{}", prefix, Ulid::new())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredKeypair {
    pub kid: String,
    pub secret_hex: String,
    pub public_hex: String,
    pub created_at: String,
}

#[derive(Clone)]
pub struct KeyPair {
    pub kid: String,
    signing: SigningKey,
    verifying: VerifyingKey,
    pub created_at: String,
}

impl KeyPair {
    pub fn generate() -> Self {
        let signing = SigningKey::generate(&mut OsRng);
        let verifying = signing.verifying_key();
        let pub_fp = sha256_hex(verifying.as_bytes());
        let kid = format!("kid_{}", &pub_fp[..12]);
        let created_at = utc_now_rfc3339();
        Self {
            kid,
            signing,
            verifying,
            created_at,
        }
    }

    pub fn public_hex(&self) -> String {
        hex::encode(self.verifying.as_bytes())
    }

    /// `lowercase_hex(sha256(raw_32B_ed25519_pubkey))` per RFC-0001 §8.1.
    pub fn pubkey_fingerprint(&self) -> String {
        sha256_hex(self.verifying.as_bytes())
    }

    /// Derive a dedicated 32-byte CSRF MAC subkey (`SHA-256("apo-csrf-key-v1" || ed25519_seed)`)
    /// so raw Ed25519 signing key material is never reused directly in CSRF MAC calculations.
    pub fn csrf_subkey(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"apo-csrf-key-v1");
        hasher.update(self.signing.to_bytes());
        hasher.finalize().into()
    }

    pub fn to_stored(&self) -> StoredKeypair {
        StoredKeypair {
            kid: self.kid.clone(),
            secret_hex: hex::encode(self.signing.to_bytes()),
            public_hex: self.public_hex(),
            created_at: self.created_at.clone(),
        }
    }

    pub fn from_stored(stored: &StoredKeypair) -> Result<Self> {
        let raw = hex::decode(&stored.secret_hex).context("decode ed25519 secret hex")?;
        let arr: [u8; 32] = raw
            .try_into()
            .map_err(|_| anyhow!("invalid ed25519 secret key length"))?;
        let signing = SigningKey::from_bytes(&arr);
        let verifying = signing.verifying_key();
        Ok(Self {
            kid: stored.kid.clone(),
            signing,
            verifying,
            created_at: stored.created_at.clone(),
        })
    }

    pub fn save_to_path(&self, path: &Path) -> Result<()> {
        let json = serde_json::to_string_pretty(&self.to_stored())?;
        write_secret_file_0600(path, json.as_bytes())
    }

    pub fn load_from_path(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("read keypair from {}", path.display()))?;
        let stored: StoredKeypair = serde_json::from_str(&raw)?;
        Self::from_stored(&stored)
    }

    pub fn sign_bytes(&self, payload: &[u8]) -> String {
        let sig = self.signing.sign(payload);
        hex::encode(sig.to_bytes())
    }
}

pub fn verify_ed25519(public_hex: &str, payload: &[u8], signature_hex: &str) -> Result<bool> {
    let pub_bytes = hex::decode(public_hex).context("decode pubkey hex")?;
    let pub_arr: [u8; 32] = pub_bytes
        .try_into()
        .map_err(|_| anyhow!("invalid pubkey length"))?;
    let verifying = VerifyingKey::from_bytes(&pub_arr).context("parse verifying key")?;

    let sig_bytes = hex::decode(signature_hex).context("decode signature hex")?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| anyhow!("invalid signature length"))?;
    let sig = Signature::from_bytes(&sig_arr);

    Ok(verifying.verify_strict(payload, &sig).is_ok())
}

/// Maximum message/lease TTL allowed (365 days) to prevent `chrono::Duration` overflow panics
/// and 5-digit RFC-3339 years that break SQLite lexical timestamp comparisons.
pub const MAX_TTL_SECS: i64 = 31_536_000;

/// Safely compute `now_dt + clamp(ttl_secs, 1..=MAX_TTL_SECS)` as RFC-3339 UTC without panicking.
pub fn compute_expiry_rfc3339(now_dt: DateTime<Utc>, ttl_secs: i64) -> String {
    let clamped = ttl_secs.clamp(1, MAX_TTL_SECS);
    let expiry = now_dt
        .checked_add_signed(chrono::Duration::seconds(clamped))
        .unwrap_or(now_dt);
    format_utc_rfc3339(expiry)
}

/// Normalize a canonical `public_authority` per RFC-0001 §8.1:
/// lowercase hostname, default `:443` stripped.
pub fn normalize_public_authority(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    let without_scheme = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))
        .unwrap_or(&lower);
    let authority = without_scheme.split('/').next().unwrap_or("");
    authority
        .strip_suffix(":443")
        .unwrap_or(authority)
        .to_string()
}

/// Compute `lowercase_hex(sha256(raw_32B_ed25519_pubkey))` from a 64-char hex Ed25519 public key.
pub fn pubkey_fingerprint_from_hex(public_hex: &str) -> Result<String> {
    let pub_bytes = hex::decode(public_hex.trim()).context("decode pubkey hex")?;
    let pub_arr: [u8; 32] = pub_bytes
        .try_into()
        .map_err(|_| anyhow!("invalid ed25519 pubkey length (expected 32 bytes)"))?;
    Ok(sha256_hex(&pub_arr))
}

/// Canonical length-prefixed Ed25519 signing preimage per RFC-0001 §8.1:
/// `("apo-v1", method, public_authority, path_and_query, X-APO-Sender,
///   recipient_pubkey_fp, X-APO-Key-Id, X-APO-Timestamp, X-APO-Nonce,
///   Content-Type, lowercase_hex(sha256(raw_body)))`
#[allow(clippy::too_many_arguments)]
pub fn federation_signing_preimage(
    method: &str,
    public_authority: &str,
    path_and_query: &str,
    sender: &str,
    recipient_pubkey_fp: &str,
    key_id: &str,
    timestamp: &str,
    nonce: &str,
    content_type: &str,
    body_sha256_hex: &str,
) -> Vec<u8> {
    length_prefixed_bytes(&[
        b"apo-v1",
        method.as_bytes(),
        public_authority.as_bytes(),
        path_and_query.as_bytes(),
        sender.as_bytes(),
        recipient_pubkey_fp.as_bytes(),
        key_id.as_bytes(),
        timestamp.as_bytes(),
        nonce.as_bytes(),
        content_type.as_bytes(),
        body_sha256_hex.as_bytes(),
    ])
}

/// Parse `X-APO-Timestamp` header (accepts RFC-3339 UTC or integer Unix seconds).
pub fn parse_federation_timestamp(raw: &str) -> Result<DateTime<Utc>> {
    let trimmed = raw.trim();
    if let Ok(secs) = trimmed.parse::<i64>() {
        return DateTime::<Utc>::from_timestamp(secs, 0)
            .ok_or_else(|| anyhow!("out-of-range unix timestamp: {}", trimmed));
    }
    let dt = DateTime::parse_from_rfc3339(trimmed)
        .with_context(|| format!("invalid X-APO-Timestamp: {}", trimmed))?;
    Ok(dt.with_timezone(&Utc))
}

/// Canonical deterministic JSON serialization (recursively sorted object keys, no whitespace).
pub fn canonical_json(value: &serde_json::Value) -> String {
    fn write_canonical(val: &serde_json::Value, out: &mut String) {
        match val {
            serde_json::Value::Null => out.push_str("null"),
            serde_json::Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            serde_json::Value::Number(n) => out.push_str(&n.to_string()),
            serde_json::Value::String(s) => {
                out.push_str(&serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string()));
            }
            serde_json::Value::Array(arr) => {
                out.push('[');
                for (i, item) in arr.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_canonical(item, out);
                }
                out.push(']');
            }
            serde_json::Value::Object(map) => {
                out.push('{');
                let mut keys: Vec<&String> = map.keys().collect();
                keys.sort();
                for (i, k) in keys.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push_str(&serde_json::to_string(k).unwrap_or_else(|_| "\"\"".to_string()));
                    out.push(':');
                    if let Some(v) = map.get(*k) {
                        write_canonical(v, out);
                    }
                }
                out.push('}');
            }
        }
    }
    let mut out = String::new();
    write_canonical(value, &mut out);
    out
}

/// Proposal hash per RFC-0001 §7.2:
/// `SHA256_lp(approval_id, message_id, tool, canonical_json(args), expires_at)`
pub fn compute_proposal_hash(
    approval_id: &str,
    message_id: &str,
    tool: &str,
    args: &serde_json::Value,
    expires_at: &str,
) -> String {
    let canon_args = canonical_json(args);
    length_prefixed_sha256(&[
        approval_id.as_bytes(),
        message_id.as_bytes(),
        tool.as_bytes(),
        canon_args.as_bytes(),
        expires_at.as_bytes(),
    ])
}

/// Standard RFC 2104 HMAC-SHA256.
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut key_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let digest = Sha256::digest(key);
        key_block[..32].copy_from_slice(&digest);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

fn csrf_mac_hex(key: &KeyPair, scope: &str, binding: &str, nonce: &str, exp_str: &str) -> String {
    let subkey = key.csrf_subkey();
    let msg = length_prefixed_bytes(&[
        b"apo-csrf-v1",
        scope.as_bytes(),
        binding.as_bytes(),
        nonce.as_bytes(),
        exp_str.as_bytes(),
    ]);
    hex::encode(hmac_sha256(&subkey, &msg))
}

/// Derive a per-render stateless CSRF token bound to `(scope, binding)` using HMAC-SHA256
/// over a dedicated CSRF subkey derived from the hub's keypair.
/// Format: `<nonce>.<exp_unix>.<mac_hex>`
pub fn derive_csrf_token(key: &KeyPair, scope: &str, binding: &str, ttl_secs: i64) -> String {
    let mut nonce_bytes = [0u8; 16];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = hex::encode(nonce_bytes);
    let exp = (Utc::now() + chrono::Duration::seconds(ttl_secs)).timestamp();
    let exp_str = exp.to_string();
    let mac = csrf_mac_hex(key, scope, binding, &nonce, &exp_str);
    format!("{}.{}.{}", nonce, exp_str, mac)
}

/// Verify a per-render CSRF token bound to `(scope, binding)`.
pub fn verify_csrf_token(key: &KeyPair, scope: &str, binding: &str, token: &str) -> bool {
    let mut parts = token.trim().split('.');
    let Some(nonce) = parts.next() else {
        return false;
    };
    let Some(exp_str) = parts.next() else {
        return false;
    };
    let Some(provided_mac) = parts.next() else {
        return false;
    };
    if parts.next().is_some() || nonce.is_empty() || provided_mac.is_empty() {
        return false;
    }
    let Ok(exp) = exp_str.parse::<i64>() else {
        return false;
    };
    if Utc::now().timestamp() > exp {
        return false;
    }
    let expected_mac = csrf_mac_hex(key, scope, binding, nonce, exp_str);
    constant_time_eq(&expected_mac, provided_mac)
}

/// Strict HTML auto-escaping for zero-JS browser pages (`/reply/:token`, `/ui/approvals/:id`).
pub fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditCheckpoint {
    pub seq: i64,
    pub event_hash: String,
    pub ts: String,
    pub kid: String,
    pub public_hex: String,
    pub signature_hex: String,
}

impl AuditCheckpoint {
    pub fn preimage(seq: i64, event_hash: &str, ts: &str, kid: &str) -> Vec<u8> {
        let seq_str = seq.to_string();
        length_prefixed_bytes(&[
            b"apo-audit-checkpoint-v1",
            seq_str.as_bytes(),
            event_hash.as_bytes(),
            ts.as_bytes(),
            kid.as_bytes(),
        ])
    }

    pub fn sign(key: &KeyPair, seq: i64, event_hash: String, ts: String) -> Self {
        let preimage = Self::preimage(seq, &event_hash, &ts, &key.kid);
        let signature_hex = key.sign_bytes(&preimage);
        Self {
            seq,
            event_hash,
            ts,
            kid: key.kid.clone(),
            public_hex: key.public_hex(),
            signature_hex,
        }
    }

    /// Verify signature against a pinned trusted public key (rejecting attacker-supplied keys).
    pub fn verify_pinned(&self, trusted_public_hex: &str) -> Result<bool> {
        if !constant_time_eq(&self.public_hex, trusted_public_hex) {
            return Ok(false);
        }
        let preimage = Self::preimage(self.seq, &self.event_hash, &self.ts, &self.kid);
        verify_ed25519(trusted_public_hex, &preimage, &self.signature_hex)
    }

    /// Verify signature against a ring of pinned trusted hub keys `(kid, public_hex)` for dual-key rotation.
    pub fn verify_pinned_keyring(&self, trusted_keys: &[(String, String)]) -> Result<bool> {
        let matched = trusted_keys
            .iter()
            .find(|(kid, _)| kid == &self.kid);
        let Some((_, trusted_pub)) = matched else {
            return Ok(false);
        };
        self.verify_pinned(trusted_pub)
    }

    pub fn verify(&self) -> Result<bool> {
        let preimage = Self::preimage(self.seq, &self.event_hash, &self.ts, &self.kid);
        verify_ed25519(&self.public_hex, &preimage, &self.signature_hex)
    }
}

/// Create or atomically replace a secret file with `0600` permissions before any bytes are written,
/// using `fchmod` on the open descriptor to prevent permission TOCTOU windows.
pub fn write_secret_file_0600(path: &Path, contents: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }

    let tmp_path = path.with_extension(format!(
        "tmp.{}",
        generate_id("sec")
    ));

    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts
        .open(&tmp_path)
        .with_context(|| format!("create secret temp file {}", tmp_path.display()))?;
    set_open_file_mode_0600(&file)?;
    file.write_all(contents)?;
    file.sync_all()?;
    drop(file);

    std::fs::rename(&tmp_path, path)
        .with_context(|| format!("rename secret file into {}", path.display()))?;
    Ok(())
}

#[cfg(unix)]
pub fn set_open_file_mode_0600(file: &std::fs::File) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut perms = file.metadata()?.permissions();
    perms.set_mode(0o600);
    file.set_permissions(perms)?;
    Ok(())
}

#[cfg(not(unix))]
pub fn set_open_file_mode_0600(_file: &std::fs::File) -> Result<()> {
    Ok(())
}

#[cfg(unix)]
pub fn set_file_mode_0600(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut perms = std::fs::metadata(path)?.permissions();
    perms.set_mode(0o600);
    std::fs::set_permissions(path, perms)?;
    Ok(())
}

#[cfg(not(unix))]
pub fn set_file_mode_0600(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(unix)]
pub fn set_dir_mode_0700(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut perms = std::fs::metadata(path)?.permissions();
    perms.set_mode(0o700);
    std::fs::set_permissions(path, perms)?;
    Ok(())
}

#[cfg(not(unix))]
pub fn set_dir_mode_0700(_path: &Path) -> Result<()> {
    Ok(())
}

/// Enforce `0600` on SQLite `-wal` and `-shm` sidecar files if present (Item 14).
pub fn chmod_sqlite_sidecars_0600(db_path: &Path) {
    for suffix in ["-wal", "-shm"] {
        let mut os = db_path.as_os_str().to_os_string();
        os.push(suffix);
        let sidecar = std::path::PathBuf::from(os);
        if sidecar.exists() {
            let _ = set_file_mode_0600(&sidecar);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn length_prefixed_hash_prevents_boundary_ambiguity() {
        let h1 = length_prefixed_sha256(&[b"ab", b"c"]);
        let h2 = length_prefixed_sha256(&[b"a", b"bc"]);
        assert_ne!(h1, h2);
    }

    #[test]
    fn checkpoint_ed25519_sign_and_pinned_verify() {
        let kp = KeyPair::generate();
        let attacker = KeyPair::generate();
        let mut cp = AuditCheckpoint::sign(
            &kp,
            42,
            sha256_hex(b"event-42"),
            utc_now_rfc3339(),
        );
        assert!(cp.verify_pinned(&kp.public_hex()).unwrap());
        assert!(!cp.verify_pinned(&attacker.public_hex()).unwrap());

        let forged = AuditCheckpoint::sign(
            &attacker,
            42,
            sha256_hex(b"event-42"),
            cp.ts.clone(),
        );
        assert!(!forged.verify_pinned(&kp.public_hex()).unwrap());

        cp.seq = 43;
        assert!(!cp.verify_pinned(&kp.public_hex()).unwrap());
    }
}
