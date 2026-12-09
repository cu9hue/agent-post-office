use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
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
        std::fs::write(path, body)?;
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

/// Hub-side configuration (`<data_dir>/hub.toml`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HubConfig {
    pub owner: String,
    pub public_authority: String,
    #[serde(default = "default_bind")]
    pub bind: String,
    pub db_path: String,
    pub control_socket: String,
    pub key_path: String,
    pub control_token_hash: String,
    pub checkpoint_path: String,
    #[serde(default = "default_lease_ttl_secs")]
    pub lease_ttl_secs: i64,
    #[serde(default = "default_msg_ttl_secs")]
    pub default_msg_ttl_secs: i64,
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

impl HubConfig {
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
        std::fs::write(path, body)?;
        Ok(())
    }
}
