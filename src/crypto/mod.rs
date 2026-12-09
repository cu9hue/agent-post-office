use anyhow::{anyhow, Context, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::Path;
use subtle::ConstantTimeEq;
use ulid::Ulid;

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
        let created_at = chrono::Utc::now().to_rfc3339();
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
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(&self.to_stored())?;
        std::fs::write(path, json)?;
        set_file_mode_0600(path)?;
        Ok(())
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

    Ok(verifying.verify(payload, &sig).is_ok())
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

    pub fn verify(&self) -> Result<bool> {
        let preimage = Self::preimage(self.seq, &self.event_hash, &self.ts, &self.kid);
        verify_ed25519(&self.public_hex, &preimage, &self.signature_hex)
    }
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
    fn checkpoint_ed25519_sign_and_tamper_reject() {
        let kp = KeyPair::generate();
        let mut cp = AuditCheckpoint::sign(
            &kp,
            42,
            sha256_hex(b"event-42"),
            "2026-12-09T00:00:00Z".to_string(),
        );
        assert!(cp.verify().unwrap());
        cp.seq = 43;
        assert!(!cp.verify().unwrap());
    }
}
