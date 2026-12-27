use super::state::WatchState;
use crate::config::{expand_tilde, HeadlessWorkerConfig};
use anyhow::{anyhow, Context, Result};
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::process::{Command, ExitStatus};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Notify;

/// Exclusive non-blocking `flock`. Closing the last copy releases the lock.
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

/// Environment variable set on spawned headless workers (and optionally by users) to request
/// a stable `preferred_agent_id` instead of a derived ID.
pub const APO_PREFERRED_AGENT_ID_ENV: &str = "APO_PREFERRED_AGENT_ID";

/// Environment variable set exclusively on spawned `[[headless_workers]]` children so runtime
/// hooks map onto the stable `("headless", "headless:<agent_id>")` session row across wakes
/// and heartbeats without colliding with anti-squatting checks.
pub const APO_HEADLESS_WORKER_ID_ENV: &str = "APO_HEADLESS_WORKER_ID";

/// Stable `runtime_sess_id` key shared by `apo watch` heartbeats and woken headless workers.
pub fn headless_session_id(agent_id: &str) -> String {
    format!("headless:{}", agent_id)
}

/// Attempt a non-blocking `flock`-guarded wake of a configured headless worker.
/// Returns `Ok(true)` when the supervisor starts, `Ok(false)` on lock contention.
/// `on_exit` is invoked after the child exits and the `flock` has been released.
pub fn try_wake_worker_with_hook<F>(worker: &HeadlessWorkerConfig, on_exit: F) -> Result<bool>
where
    F: FnOnce() + Send + 'static,
{
    wake_worker(worker, move |_| on_exit())
}

fn wake_worker<F>(worker: &HeadlessWorkerConfig, on_exit: F) -> Result<bool>
where
    F: FnOnce(std::io::Result<ExitStatus>) + Send + 'static,
{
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
    // The shell holds the lock on stdin even if the watcher dies. Keep it
    // waiting for the foreground process, whose descendants must never inherit it.
    let mut child = Command::new("/bin/sh")
        .args(["-c", r#"(exec "$@") </dev/null; exit $?"#, "apo-worker"])
        .args(&worker.command)
        .stdin(guard.file)
        .env(APO_HEADLESS_WORKER_ID_ENV, &worker.agent_id)
        .env(APO_PREFERRED_AGENT_ID_ENV, &worker.agent_id)
        .current_dir(&cwd)
        .spawn()
        .with_context(|| format!("spawn headless worker '{}'", worker.agent_id))?;

    let agent_id = worker.agent_id.clone();
    std::thread::Builder::new()
        .name(format!("apo-worker-{}", agent_id))
        .spawn(move || {
            let result = child.wait();
            match &result {
                Ok(status) if status.success() => {
                    tracing::info!("headless worker '{}' exited: {}", agent_id, status)
                }
                Ok(status) => tracing::debug!("headless worker '{}' exited: {}", agent_id, status),
                Err(e) => tracing::warn!("headless worker '{}' wait error: {}", agent_id, e),
            }
            on_exit(result);
        })?;

    Ok(true)
}

pub fn try_wake_worker_sync(worker: &HeadlessWorkerConfig) -> Result<bool> {
    try_wake_worker_with_hook(worker, || {})
}

#[derive(Debug, Default)]
struct WorkerSlot {
    running: bool,
    dirty: bool,
    slow_retry: Option<Arc<Notify>>,
    generation: u64,
    first_pending_at: Option<Instant>,
}

/// Debounced, starvation-free scheduler for headless workers configured in `~/.apo/config.toml` (Item 16).
/// - Arrivals while a worker is running set `dirty = true`, triggering a follow-up wake upon exit.
/// - Debounce is bounded by a max-wait deadline (`debounce_ms * 3`) so continuous traffic never starves execution.
#[derive(Clone)]
pub struct WorkerScheduler {
    state: Option<WatchState>,
    workers: Arc<HashMap<String, HeadlessWorkerConfig>>,
    slots: Arc<Mutex<HashMap<String, WorkerSlot>>>,
}

impl WorkerScheduler {
    pub fn new(configs: Vec<HeadlessWorkerConfig>) -> Self {
        let mut map = HashMap::new();
        for w in configs {
            map.insert(w.agent_id.clone(), w);
        }
        Self {
            state: None,
            workers: Arc::new(map),
            slots: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn with_state(mut self, state: WatchState) -> Self {
        self.state = Some(state);
        self
    }

    pub fn is_headless_worker(&self, agent_id: &str) -> bool {
        self.workers.contains_key(agent_id)
    }

    /// Schedule a debounced, flock-guarded wake for `agent_id`.
    pub fn schedule_wake(&self, agent_id: &str) {
        let Some(cfg) = self.workers.get(agent_id).cloned() else {
            return;
        };

        let now = Instant::now();
        let max_wait =
            Duration::from_millis(cfg.debounce_ms.saturating_mul(3).max(cfg.debounce_ms));
        let debounce = Duration::from_millis(cfg.debounce_ms);

        let (gen_id, sleep_dur, already_running) = {
            let mut map = self.slots.lock().unwrap();
            let slot = map.entry(agent_id.to_string()).or_default();
            if slot.running {
                slot.dirty = true;
                if let Some(retry) = &slot.slow_retry {
                    retry.notify_one();
                }
                (slot.generation, Duration::ZERO, true)
            } else {
                slot.generation += 1;
                let first = *slot.first_pending_at.get_or_insert(now);
                let deadline = first + max_wait;
                let desired = now + debounce;
                let target = desired.min(deadline);
                let dur = target.saturating_duration_since(now);
                (slot.generation, dur, false)
            }
        };

        if already_running {
            return;
        }

        let scheduler = self.clone();
        let id = agent_id.to_string();
        tokio::spawn(async move {
            if !sleep_dur.is_zero() {
                tokio::time::sleep(sleep_dur).await;
            }
            let should_launch = {
                let mut map = scheduler.slots.lock().unwrap();
                let slot = map.entry(id.clone()).or_default();
                let past_deadline = slot
                    .first_pending_at
                    .is_some_and(|first| Instant::now() >= first + max_wait);
                if !slot.running && (slot.generation == gen_id || past_deadline) {
                    slot.running = true;
                    slot.dirty = false;
                    slot.first_pending_at = None;
                    true
                } else {
                    false
                }
            };

            if should_launch {
                scheduler.launch_worker(cfg).await;
            }
        });
    }

    async fn launch_worker(&self, cfg: HeadlessWorkerConfig) {
        let id = &cfg.agent_id;
        let mut failures = 0u32;
        let initial_delay = Duration::from_millis(cfg.debounce_ms.clamp(500, 10_000));
        let mut delay = initial_delay;
        let mut retry = false;
        loop {
            match Self::run_once(cfg.clone(), if retry { self.state.clone() } else { None }).await {
                Ok(true) => break,
                // A surviving worker may legitimately hold the lock for a long time.
                Ok(false) => {}
                Err(e) => {
                    failures += 1;
                    if failures <= 3 || failures.is_power_of_two() {
                        tracing::warn!(
                            "headless worker '{}' attempt {} failed: {:#}",
                            id,
                            failures,
                            e
                        );
                    }
                    if failures >= 3 && self.state.is_none() {
                        break;
                    }
                }
            }

            // Keep the slot running through backoff so arrivals share one retry.
            if failures >= 3 {
                // New deliveries can interrupt the slow backoff. Check dirty
                // under the same lock so we don't miss an arrival during exit.
                let wake = Arc::new(Notify::new());
                {
                    let mut slots = self.slots.lock().unwrap();
                    let slot = slots.get_mut(id).unwrap();
                    if slot.dirty {
                        wake.notify_one();
                    }
                    slot.slow_retry = Some(wake.clone());
                }
                delay = delay.max(Duration::from_secs(30));
                let _ = tokio::time::timeout(delay, wake.notified()).await;
                delay = (delay * 2).min(Duration::from_secs(300));
            } else {
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(Duration::from_secs(10));
            }
            retry = true;
            let mut slots = self.slots.lock().unwrap();
            let slot = slots.get_mut(id).unwrap();
            slot.slow_retry = None;
            if std::mem::take(&mut slot.dirty) {
                failures = 0;
                delay = initial_delay;
            }
        }

        let dirty = {
            let mut slots = self.slots.lock().unwrap();
            let slot = slots.get_mut(id).unwrap();
            slot.running = false;
            std::mem::take(&mut slot.dirty)
        };
        if dirty {
            self.schedule_wake(id);
        }
    }

    /// Returns false only for lock contention. Wait asynchronously so a long
    /// worker cannot keep the watcher's blocking pool alive at shutdown.
    async fn run_once(cfg: HeadlessWorkerConfig, state: Option<WatchState>) -> Result<bool> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let launched = tokio::task::spawn_blocking(move || {
            if let Some(state) = state {
                if !state.has_unread(&cfg.agent_id)? {
                    return Ok(None);
                }
            }
            wake_worker(&cfg, move |result| {
                let _ = tx.send(result);
            })
            .map(Some)
        })
        .await??;
        match launched {
            None => Ok(true),
            Some(false) => Ok(false),
            Some(true) => {
                let status = rx.await??;
                anyhow::ensure!(status.success(), "{status}");
                Ok(true)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dropping_waiter_before_exit_keeps_inherited_lock() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("worker.lock");
        let guard = FlockGuard::try_acquire(&path).unwrap().unwrap();
        let child_copy = guard.file.try_clone().unwrap();
        drop(guard);
        assert!(FlockGuard::try_acquire(&path).unwrap().is_none());
        drop(child_copy);
        // A concurrent fork can hold a copy until exec closes its descriptors.
        let deadline = Instant::now() + Duration::from_secs(1);
        while FlockGuard::try_acquire(&path).unwrap().is_none() {
            assert!(Instant::now() < deadline, "worker lock stayed held");
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}
