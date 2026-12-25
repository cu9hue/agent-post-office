use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Expand a leading `~` or `~/` using `HOME` (or `dirs::home_dir`).
pub fn expand_tilde(path: &str) -> PathBuf {
    if let Some(rest) = path.strip_prefix("~/") {
        if let Some(home) = std::env::var_os("HOME")
            .map(PathBuf::from)
            .or_else(dirs::home_dir)
        {
            return home.join(rest);
        }
    } else if path == "~" {
        if let Some(home) = std::env::var_os("HOME")
            .map(PathBuf::from)
            .or_else(dirs::home_dir)
        {
            return home;
        }
    }
    PathBuf::from(path)
}

pub fn default_apo_home() -> PathBuf {
    if let Some(v) = std::env::var_os("APO_HOME") {
        return PathBuf::from(v);
    }
    expand_tilde("~/.apo")
}

pub fn default_hub_dir() -> PathBuf {
    if let Some(v) = std::env::var_os("APO_HUB_DIR") {
        return PathBuf::from(v);
    }
    default_apo_home().join("hub")
}

pub fn default_host_config_path() -> PathBuf {
    default_apo_home().join("config.toml")
}

/// Host-side configuration (`~/.apo/config.toml`), matching RFC-0001 Section 10.4.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostConfig {
    pub hub: HubEndpointConfig,
    #[serde(default)]
    pub notifications: NotificationsConfig,
    #[serde(default)]
    pub headless_workers: Vec<HeadlessWorkerConfig>,
    #[serde(default)]
    pub paradev: Option<ParadevConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParadevConfig {
    pub bin: String,
    #[serde(default)]
    pub notify_idle: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HubEndpointConfig {
    pub url: String,
    #[serde(default)]
    pub public_authority: String,
    pub host_token_file: String,
    pub watch_socket: String,
    pub state_db: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NotificationsConfig {
    #[serde(default = "default_notification_backend")]
    pub backend: String, // notifier_app | terminal_notifier | webhook | none
    #[serde(default)]
    pub webhook_url: String,
    /// Explicitly opt in to RFC1918 / ULA / CGNAT webhook IPs (cloud metadata & link-local remain blocked).
    #[serde(default)]
    pub allow_private_webhook_ips: bool,
}

fn default_notification_backend() -> String {
    if cfg!(target_os = "macos") {
        "notifier_app".to_string()
    } else {
        "none".to_string()
    }
}

impl Default for NotificationsConfig {
    fn default() -> Self {
        Self {
            backend: default_notification_backend(),
            webhook_url: String::new(),
            allow_private_webhook_ips: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeadlessWorkerConfig {
    pub agent_id: String,
    pub command: Vec<String>,
    pub cwd: String,
    #[serde(default = "default_debounce_ms")]
    pub debounce_ms: u64,
    pub lock_path: String,
}

fn default_debounce_ms() -> u64 {
    2000
}

impl HostConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("read host config {}", path.display()))?;
        let cfg: Self =
            toml::from_str(&raw).with_context(|| format!("parse host config {}", path.display()))?;
        Ok(cfg)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let body = toml::to_string_pretty(self)?;
        let tmp = path.with_extension("toml.tmp");
        std::fs::write(&tmp, body)?;
        std::fs::rename(&tmp, path)?;
        Ok(())
    }

    pub fn read_host_token(&self) -> Result<String> {
        let token_path = expand_tilde(&self.hub.host_token_file);
        let raw = std::fs::read_to_string(&token_path)
            .with_context(|| format!("read host token {}", token_path.display()))?;
        Ok(raw.trim().to_string())
    }

    pub fn watch_socket_path(&self) -> PathBuf {
        expand_tilde(&self.hub.watch_socket)
    }

    pub fn state_db_path(&self) -> PathBuf {
        expand_tilde(&self.hub.state_db)
    }
}

/// Broker safety limits (ceilings, queue depth, rate limit).
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct BrokerLimits {
    pub max_hop_count: i64,
    pub max_turn_count: i64,
    pub max_mailbox_queue_depth: i64,
    pub rate_limit_per_min: u32,
}

impl Default for BrokerLimits {
    fn default() -> Self {
        Self {
            max_hop_count: default_max_hop_count(),
            max_turn_count: default_max_turn_count(),
            max_mailbox_queue_depth: default_max_mailbox_queue_depth(),
            rate_limit_per_min: default_rate_limit_per_min(),
        }
    }
}

/// Discovery / A2A Agent Card settings (`[discovery]` in `hub.toml`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DiscoveryConfig {
    /// Default-deny: when `false`, `GET /.well-known/agent.json` requires canonical Ed25519
    /// authentication from an allowlisted contact and returns only handlers authorized for that contact.
    /// When `true`, unsigned callers receive only handlers explicitly marked `public: true`.
    #[serde(default)]
    pub public_agent_card: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// Off-box signed audit checkpoint mirroring settings (`[audit]` in `hub.toml`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AuditMirrorConfig {
    /// Optional append-only mirror file path (e.g. mounted volume / synced folder / git mirror).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mirror_file: Option<String>,
    /// Optional HTTPS endpoint (or loopback HTTP for local testing) receiving canonical Ed25519-signed POSTs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mirror_webhook_url: Option<String>,
    /// Optional explicit recipient public key fingerprint for mirror webhook canonical signing.
    /// Defaults to this hub's own active public key fingerprint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mirror_webhook_recipient_fp: Option<String>,
    /// Explicitly opt in to RFC1918 / ULA / CGNAT mirror webhook IPs (cloud metadata & link-local remain blocked).
    #[serde(default)]
    pub allow_private_webhook_ips: bool,
}

/// Explicit loopback-only CORS settings for local Control Plane UI development (`[control_cors]`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ControlCorsConfig {
    /// Disabled by default. When enabled, allows only explicit loopback origins
    /// (`http://127.0.0.1:<port>`, `http://localhost:<port>`, `http://[::1]:<port>`).
    /// Never emits wildcard `*` and never relaxes Control Plane auth.
    #[serde(default)]
    pub allow_loopback_dev: bool,
    /// Optional explicit allowlist of loopback origins; non-loopback entries and `*` are ignored/rejected.
    #[serde(default)]
    pub allowed_origins: Vec<String>,
}

/// Hub-side configuration (`<data_dir>/hub.toml`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HubConfig {
    pub owner: String,
    pub public_authority: String,
    #[serde(default = "default_bind")]
    pub bind: String,
    #[serde(default)]
    pub ui_bind: Option<String>,
    #[serde(default)]
    pub contacts_path: Option<String>,
    pub db_path: String,
    pub control_socket: String,
    pub key_path: String,
    #[serde(default)]
    pub extra_key_paths: Vec<String>,
    pub control_token_hash: String,
    pub checkpoint_path: String,
    #[serde(default = "default_lease_ttl_secs")]
    pub lease_ttl_secs: i64,
    #[serde(default = "default_msg_ttl_secs")]
    pub default_msg_ttl_secs: i64,
    #[serde(default = "default_peer_active_window_mins")]
    pub peer_active_window_mins: i64,
    #[serde(default = "default_max_hop_count")]
    pub max_hop_count: i64,
    #[serde(default = "default_max_turn_count")]
    pub max_turn_count: i64,
    #[serde(default = "default_max_mailbox_queue_depth")]
    pub max_mailbox_queue_depth: i64,
    #[serde(default = "default_rate_limit_per_min")]
    pub rate_limit_per_min: u32,
    #[serde(default = "default_breaker_threshold")]
    pub breaker_threshold: i64,
    #[serde(default = "default_breaker_open_secs")]
    pub breaker_open_secs: i64,
    #[serde(default = "default_outbox_backoff_base_ms")]
    pub outbox_backoff_base_ms: i64,
    #[serde(default = "default_outbox_max_attempts")]
    pub outbox_max_attempts: i64,
    #[serde(default)]
    pub trusted_proxy_ips: Vec<String>,
    /// Explicitly opt in to trusting `Tailscale-User-Login` headers from loopback (`127.0.0.1` / `::1`)
    /// reverse proxies (e.g. local `tailscale serve`). Default: `false` (fail-closed).
    #[serde(default)]
    pub trust_loopback_tailscale_proxy: bool,
    #[serde(default)]
    pub notifications: NotificationsConfig,
    #[serde(default)]
    pub discovery: DiscoveryConfig,
    #[serde(default)]
    pub audit: AuditMirrorConfig,
    #[serde(default)]
    pub control_cors: ControlCorsConfig,
}

fn default_bind() -> String {
    "127.0.0.1:8080".to_string()
}

fn default_lease_ttl_secs() -> i64 {
    300
}

fn default_msg_ttl_secs() -> i64 {
    86400
}

pub fn default_peer_active_window_mins() -> i64 {
    120
}

fn default_max_hop_count() -> i64 {
    3
}

fn default_max_turn_count() -> i64 {
    30
}

fn default_max_mailbox_queue_depth() -> i64 {
    100
}

fn default_rate_limit_per_min() -> u32 {
    60
}

fn default_breaker_threshold() -> i64 {
    3
}

fn default_breaker_open_secs() -> i64 {
    30
}

fn default_outbox_backoff_base_ms() -> i64 {
    1000
}

fn default_outbox_max_attempts() -> i64 {
    10
}

impl HubConfig {
    pub fn limits(&self) -> BrokerLimits {
        BrokerLimits {
            max_hop_count: self.max_hop_count,
            max_turn_count: self.max_turn_count,
            max_mailbox_queue_depth: self.max_mailbox_queue_depth,
            rate_limit_per_min: self.rate_limit_per_min,
        }
    }

    pub fn effective_peer_active_window_mins(&self) -> i64 {
        self.peer_active_window_mins.clamp(1, 10_080)
    }

    pub fn contacts_file_path(&self) -> PathBuf {
        if let Some(ref p) = self.contacts_path {
            if !p.trim().is_empty() {
                return expand_tilde(p);
            }
        }
        Path::new(&self.db_path)
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("contacts.yaml")
    }

    /// Load any configured rotation keys from `extra_key_paths`.
    pub fn load_extra_keypairs(&self) -> Result<Vec<crate::crypto::KeyPair>> {
        let mut keys = Vec::new();
        for raw_path in &self.extra_key_paths {
            let trimmed = raw_path.trim();
            if trimmed.is_empty() {
                continue;
            }
            let p = expand_tilde(trimmed);
            let kp = crate::crypto::KeyPair::load_from_path(&p)
                .with_context(|| format!("load extra keypair from {}", p.display()))?;
            keys.push(kp);
        }
        Ok(keys)
    }

    /// Resolve the dedicated loopback bind address for the embedded Approval UI (`/ui/*`).
    /// Strictly enforces an IPv4 loopback address (`127.0.0.0/8`).
    pub fn effective_ui_bind(&self) -> Result<String> {
        let raw = match &self.ui_bind {
            Some(b) if !b.trim().is_empty() => b.trim().to_string(),
            _ => {
                if self.bind.ends_with(":0") {
                    "127.0.0.1:0".to_string()
                } else {
                    "127.0.0.1:8081".to_string()
                }
            }
        };
        let addr: std::net::SocketAddr = raw
            .parse()
            .with_context(|| format!("invalid ui_bind socket address '{}'", raw))?;
        if !addr.ip().is_loopback() || !addr.is_ipv4() {
            return Err(anyhow!(
                "ui_bind must be a 127.0.0.0/8 IPv4 loopback address, got '{}'",
                raw
            ));
        }
        Ok(raw)
    }

    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("read hub config {}", path.display()))?;
        let cfg: Self =
            toml::from_str(&raw).with_context(|| format!("parse hub config {}", path.display()))?;
        Ok(cfg)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let body = toml::to_string_pretty(self)?;
        let tmp = path.with_extension("toml.tmp");
        std::fs::write(&tmp, body)?;
        std::fs::rename(&tmp, path)?;
        Ok(())
    }
}

// -----------------------------------------------------------------------------
// Contacts & Two-Lane Configuration (`contacts.yaml`)
// -----------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContactKind {
    ZeroInstall,
    Federated,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContactKey {
    pub kid: String,
    pub public_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_until: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ContactEntry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contact_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<ContactKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    // Tier 0 Zero-Install fields
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tailscale_login: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pin_hash: Option<String>,
    // Tier 1 Federated fields
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_authority: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_tier: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keys: Vec<ContactKey>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_limit: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_hops_ceiling: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_thread_turns_ceiling: Option<i64>,
    /// Local Fast Lane handlers this peer is authorized to invoke without approval.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_inbound_fast_lane_handlers: Vec<String>,
    /// Informational list of Fast Lane handlers advertised by this remote peer.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remote_fast_lane_handlers: Vec<String>,
}

impl ContactEntry {
    pub fn effective_kind(&self) -> ContactKind {
        if let Some(ref k) = self.kind {
            return k.clone();
        }
        if self
            .endpoint
            .as_deref()
            .is_some_and(|e| !e.trim().is_empty())
        {
            ContactKind::Federated
        } else {
            ContactKind::ZeroInstall
        }
    }

    pub fn is_zero_install(&self) -> bool {
        self.effective_kind() == ContactKind::ZeroInstall
    }

    pub fn is_federated(&self) -> bool {
        self.effective_kind() == ContactKind::Federated
    }

    pub fn effective_trust_tier(&self) -> &str {
        if let Some(ref t) = self.trust_tier {
            if !t.trim().is_empty() {
                return t.as_str();
            }
        }
        if self.is_zero_install() {
            "org_peer_human"
        } else {
            "org_peer"
        }
    }

    pub fn effective_public_authority(&self) -> Option<String> {
        if let Some(ref pa) = self.public_authority {
            if !pa.trim().is_empty() {
                return Some(crate::crypto::normalize_public_authority(pa));
            }
        }
        self.endpoint
            .as_deref()
            .filter(|e| !e.trim().is_empty())
            .map(crate::crypto::normalize_public_authority)
    }

    /// Resolve a non-expired verifying key by `kid` at `now_utc_rfc3339`.
    pub fn find_valid_key(&self, kid: &str, now_utc_rfc3339: &str) -> Option<&ContactKey> {
        self.keys.iter().find(|k| {
            if k.kid != kid {
                return false;
            }
            match k.valid_until.as_deref() {
                Some(raw) if !raw.trim().is_empty() => {
                    match crate::crypto::normalize_rfc3339_utc(raw) {
                        Ok(norm) => norm.as_str() > now_utc_rfc3339,
                        Err(_) => false,
                    }
                }
                _ => true,
            }
        })
    }

    /// Return the newest active non-expired key for outbound recipient fingerprint calculation.
    /// Prefers the latest key with no `valid_until` (current rotated key), otherwise the valid
    /// key with the furthest future `valid_until`.
    pub fn first_valid_key(&self, now_utc_rfc3339: &str) -> Option<&ContactKey> {
        let mut best_unbounded: Option<&ContactKey> = None;
        let mut best_expiring: Option<(&ContactKey, String)> = None;
        for k in &self.keys {
            match k.valid_until.as_deref() {
                Some(raw) if !raw.trim().is_empty() => {
                    if let Ok(norm) = crate::crypto::normalize_rfc3339_utc(raw) {
                        if norm.as_str() > now_utc_rfc3339 {
                            let replace = best_expiring
                                .as_ref()
                                .is_none_or(|(_, cur)| norm.as_str() >= cur.as_str());
                            if replace {
                                best_expiring = Some((k, norm));
                            }
                        }
                    }
                }
                _ => {
                    best_unbounded = Some(k);
                }
            }
        }
        best_unbounded.or_else(|| best_expiring.map(|(k, _)| k))
    }
}

fn default_fast_lane_timeout_secs() -> u64 {
    10
}

fn default_fast_lane_max_concurrency() -> usize {
    2
}

fn default_fast_lane_max_stdout_bytes() -> usize {
    16 * 1024
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FastLaneHandlerConfig {
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env_allowlist: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    pub input_schema: serde_json::Value,
    pub output_schema: serde_json::Value,
    #[serde(default = "default_fast_lane_timeout_secs")]
    pub timeout_seconds: u64,
    #[serde(default = "default_fast_lane_max_concurrency")]
    pub max_concurrency: usize,
    #[serde(default = "default_fast_lane_max_stdout_bytes")]
    pub max_stdout_bytes: usize,
    #[serde(default)]
    pub rlimit_as_bytes: Option<u64>,
    #[serde(default)]
    pub rlimit_nproc: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// When `true` AND `discovery.public_agent_card = true`, this handler is advertised on unsigned
    /// `GET /.well-known/agent.json` requests. Default: `false` (default-deny).
    #[serde(default)]
    pub public: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProposalToolConfig {
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env_allowlist: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default = "default_fast_lane_timeout_secs")]
    pub timeout_seconds: u64,
    #[serde(default = "default_fast_lane_max_stdout_bytes")]
    pub max_stdout_bytes: usize,
    #[serde(default)]
    pub rlimit_as_bytes: Option<u64>,
    #[serde(default)]
    pub rlimit_nproc: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ContactsConfig {
    #[serde(default)]
    pub contacts: BTreeMap<String, ContactEntry>,
    #[serde(default)]
    pub fast_lane_handlers: BTreeMap<String, FastLaneHandlerConfig>,
    #[serde(default)]
    pub proposal_tools: BTreeMap<String, ProposalToolConfig>,
}

impl ContactsConfig {
    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("read contacts config {}", path.display()))?;
        if raw.trim().is_empty() {
            return Ok(Self::default());
        }
        let mut cfg: Self = serde_yaml::from_str(&raw)
            .with_context(|| format!("parse contacts config {}", path.display()))?;
        for (id, entry) in cfg.contacts.iter_mut() {
            if entry.contact_id.is_none() {
                entry.contact_id = Some(id.clone());
            }
        }
        Ok(cfg)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let yaml = serde_yaml::to_string(self).context("serialize contacts.yaml")?;
        crate::crypto::write_secret_file_0600(path, yaml.as_bytes())
    }
}

/// Shareable Contact Card produced by `apo contact export` and consumed by `apo contact add`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContactCard {
    pub contact_id: String,
    pub display_name: String,
    pub public_authority: String,
    pub endpoint: String,
    pub keys: Vec<ContactKey>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fast_lane_handlers: Vec<String>,
}
