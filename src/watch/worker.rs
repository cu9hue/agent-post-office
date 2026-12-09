use crate::config::{expand_tilde, HeadlessWorkerConfig};
use anyhow::{anyhow, Context, Result};
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Exclusive non-blocking `flock` guard. Releases the lock on Drop.
pub struct FlockGuard {
    file: File,
}

impl FlockGuard {
    pub fn try_acquire(lock_path: &Path) -> Result<Option<Self>> {
        if let Some(parent) = lock_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(lock_path)
            .with_context(|| format!("open flock file {}", lock_path.display()))?;

        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            Ok(Some(Self { file }))
        } else {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EWOULDBLOCK)
                || err.raw_os_error() == Some(libc::EAGAIN)
            {
                Ok(None)
            } else {
                Err(anyhow!("flock({}) failed: {}", lock_path.display(), err))
            }
        }
    }
}

impl Drop for FlockGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

/// Try to wake a dedicated headless worker under an exclusive `flock`.
/// Returns `Ok(true)` if the worker was launched, `Ok(false)` if another run already holds the lock.
pub fn try_wake_worker_sync(worker: &HeadlessWorkerConfig) -> Result<bool> {
    if worker.command.is_empty() {
        return Err(anyhow!(
            "headless worker '{}' has empty command",
            worker.agent_id
        ));
    }
    let lock_path = expand_tilde(&worker.lock_path);
    let Some(guard) = FlockGuard::try_acquire(&lock_path)? else {
        tracing::info!(
            "headless worker '{}' already locked at {}; skipping concurrent wake",
            worker.agent_id,
            lock_path.display()
        );
        return Ok(false);
    };

    let cwd = expand_tilde(&worker.cwd);
    let mut child = Command::new(&worker.command[0])
        .args(&worker.command[1..])
        .current_dir(&cwd)
        .spawn()
        .with_context(|| format!("spawn headless worker '{}'", worker.agent_id))?;

    let agent_id = worker.agent_id.clone();
    std::thread::Builder::new()
        .name(format!("apo-worker-{}", agent_id))
        .spawn(move || {
            let _guard = guard; // hold flock until child exits
            match child.wait() {
                Ok(status) => tracing::info!("headless worker '{}' exited: {}", agent_id, status),
                Err(e) => tracing::warn!("headless worker '{}' wait error: {}", agent_id, e),
            }
        })?;

    Ok(true)
}

/// Debounced scheduler for headless workers configured in `~/.apo/config.toml`.
#[derive(Clone)]
pub struct WorkerScheduler {
    workers: Arc<HashMap<String, HeadlessWorkerConfig>>,
    pending: Arc<Mutex<HashMap<String, u64>>>,
}

impl WorkerScheduler {
    pub fn new(configs: Vec<HeadlessWorkerConfig>) -> Self {
        let mut map = HashMap::new();
        for w in configs {
            map.insert(w.agent_id.clone(), w);
        }
        Self {
            workers: Arc::new(map),
            pending: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn is_headless_worker(&self, agent_id: &str) -> bool {
        self.workers.contains_key(agent_id)
    }

    /// Schedule a debounced, flock-guarded wake for `agent_id`.
    pub fn schedule_wake(&self, agent_id: &str) {
        let Some(cfg) = self.workers.get(agent_id).cloned() else {
            return;
        };
        let gen_id = {
            let mut map = self.pending.lock().unwrap();
            let entry = map.entry(agent_id.to_string()).or_insert(0);
            *entry += 1;
            *entry
        };
        let pending = self.pending.clone();
        let id = agent_id.to_string();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(cfg.debounce_ms)).await;
            let should_run = {
                let map = pending.lock().unwrap();
                map.get(&id).copied() == Some(gen_id)
            };
            if should_run {
                let _ = tokio::task::spawn_blocking(move || {
                    if let Err(e) = try_wake_worker_sync(&cfg) {
                        tracing::warn!("failed waking headless worker '{}': {}", cfg.agent_id, e);
                    }
                })
                .await;
            }
        });
    }
}
