use crate::config::{expand_tilde, HeadlessWorkerConfig};
use anyhow::{anyhow, Context, Result};
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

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
/// `on_exit` is invoked after the child exits and the `flock` has been released.
pub fn try_wake_worker_with_hook<F>(worker: &HeadlessWorkerConfig, on_exit: F) -> Result<bool>
where
    F: FnOnce() + Send + 'static,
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
    let mut child = Command::new(&worker.command[0])
        .args(&worker.command[1..])
        .env(APO_HEADLESS_WORKER_ID_ENV, &worker.agent_id)
        .env(APO_PREFERRED_AGENT_ID_ENV, &worker.agent_id)
        .current_dir(&cwd)
        .spawn()
        .with_context(|| format!("spawn headless worker '{}'", worker.agent_id))?;

    let agent_id = worker.agent_id.clone();
    std::thread::Builder::new()
        .name(format!("apo-worker-{}", agent_id))
        .spawn(move || {
            match child.wait() {
                Ok(status) => tracing::info!("headless worker '{}' exited: {}", agent_id, status),
                Err(e) => tracing::warn!("headless worker '{}' wait error: {}", agent_id, e),
            }
            drop(guard); // release flock BEFORE firing on_exit follow-up wake
            on_exit();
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
    generation: u64,
    first_pending_at: Option<Instant>,
}

/// Debounced, starvation-free scheduler for headless workers configured in `~/.apo/config.toml` (Item 16).
/// - Arrivals while a worker is running set `dirty = true`, triggering a follow-up wake upon exit.
/// - Debounce is bounded by a max-wait deadline (`debounce_ms * 3`) so continuous traffic never starves execution.
#[derive(Clone)]
pub struct WorkerScheduler {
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
            workers: Arc::new(map),
            slots: Arc::new(Mutex::new(HashMap::new())),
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

        let now = Instant::now();
        let max_wait = Duration::from_millis(cfg.debounce_ms.saturating_mul(3).max(cfg.debounce_ms));
        let debounce = Duration::from_millis(cfg.debounce_ms);

        let (gen_id, sleep_dur, already_running) = {
            let mut map = self.slots.lock().unwrap();
            let slot = map.entry(agent_id.to_string()).or_default();
            if slot.running {
                slot.dirty = true;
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
        let handle = tokio::runtime::Handle::current();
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
                scheduler.launch_worker(cfg, handle).await;
            }
        });
    }

    async fn launch_worker(&self, cfg: HeadlessWorkerConfig, handle: tokio::runtime::Handle) {
        let scheduler = self.clone();
        let id = cfg.agent_id.clone();
        let res = tokio::task::spawn_blocking(move || {
            let sched_exit = scheduler.clone();
            let id_exit = id.clone();
            let handle_exit = handle.clone();
            let retry_delay_ms = cfg.debounce_ms.max(500);
            let launched = try_wake_worker_with_hook(&cfg, move || {
                let needs_rewake = {
                    let mut map = sched_exit.slots.lock().unwrap();
                    let slot = map.entry(id_exit.clone()).or_default();
                    slot.running = false;
                    let dirty = slot.dirty;
                    slot.dirty = false;
                    dirty
                };
                if needs_rewake {
                    let sched_next = sched_exit.clone();
                    let id_next = id_exit.clone();
                    handle_exit.spawn(async move {
                        sched_next.schedule_wake(&id_next);
                    });
                }
            });
            match launched {
                Ok(true) => Ok(()),
                Ok(false) => {
                    // Item 5: External process held flock; clear flags, drop mutex, and spawn a delayed retry!
                    {
                        let mut map = scheduler.slots.lock().unwrap();
                        let slot = map.entry(id.clone()).or_default();
                        slot.running = false;
                        slot.dirty = false;
                    }
                    let sched_retry = scheduler.clone();
                    let id_retry = id.clone();
                    handle.spawn(async move {
                        tokio::time::sleep(Duration::from_millis(retry_delay_ms)).await;
                        sched_retry.schedule_wake(&id_retry);
                    });
                    Ok(())
                }
                Err(e) => {
                    // Item 5: Also re-schedule if `slot.dirty` became true while spawn failed.
                    let was_dirty = {
                        let mut map = scheduler.slots.lock().unwrap();
                        let slot = map.entry(id.clone()).or_default();
                        slot.running = false;
                        let dirty = slot.dirty;
                        slot.dirty = false;
                        dirty
                    };
                    if was_dirty {
                        let sched_retry = scheduler.clone();
                        let id_retry = id.clone();
                        handle.spawn(async move {
                            tokio::time::sleep(Duration::from_millis(retry_delay_ms)).await;
                            sched_retry.schedule_wake(&id_retry);
                        });
                    }
                    Err(e)
                }
            }
        })
        .await;

        if let Ok(Err(e)) = res {
            tracing::warn!("failed waking headless worker: {}", e);
        }
    }
}
