use apo::config::{HeadlessWorkerConfig, NotificationsConfig};
use apo::watch::notify::send_notification;
use apo::watch::state::WatchState;
use apo::watch::worker::{try_wake_worker_sync, FlockGuard, WorkerScheduler};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;
use std::time::Duration;
use tempfile::tempdir;

fn worker(dir: &Path, script: &str) -> HeadlessWorkerConfig {
    HeadlessWorkerConfig {
        agent_id: "worker".into(),
        command: vec!["/bin/sh".into(), "-c".into(), script.into()],
        cwd: dir.to_string_lossy().into(),
        debounce_ms: 0,
        lock_path: dir.join("worker.lock").to_string_lossy().into(),
    }
}

async fn wait_for(path: &Path) {
    tokio::time::timeout(Duration::from_secs(3), async {
        while !path.exists() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for {}", path.display()));
}

#[tokio::test]
async fn worker_keeps_only_its_lock_after_watcher_dies() {
    if let Some(path) = std::env::var_os("APO_TEST_WORKER") {
        let dir = Path::new(&path);
        let _daemon = FlockGuard::try_acquire(&dir.join("watch.lock"))
            .unwrap()
            .unwrap();
        let cfg = worker(
            dir,
            r#"
            (trap '' HUP; exec sleep 8) </dev/null >/dev/null 2>&1 &
            echo $! > descendant.pid
            touch ready
            for i in 1 2 3 4 5; do test -f done && exit 0; sleep 1; done
            "#,
        );
        assert!(try_wake_worker_sync(&cfg).unwrap());
        std::thread::sleep(Duration::from_secs(10));
        return;
    }

    let tmp = tempdir().unwrap();
    let dir = tmp.path();
    let mut watcher = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "worker_keeps_only_its_lock_after_watcher_dies"])
        .env("APO_TEST_WORKER", dir)
        .spawn()
        .unwrap();
    wait_for(&dir.join("ready")).await;
    watcher.kill().unwrap();
    watcher.wait().unwrap();
    let _daemon = FlockGuard::try_acquire(&dir.join("watch.lock"))
        .unwrap()
        .unwrap();
    let next = worker(dir, "touch restarted");
    assert!(!try_wake_worker_sync(&next).unwrap(), "overlapping worker");
    fs::write(dir.join("done"), "").unwrap();
    WorkerScheduler::new(vec![next]).schedule_wake("worker");
    wait_for(&dir.join("restarted")).await;
    let pid = fs::read_to_string(dir.join("descendant.pid"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert_eq!(
        unsafe { libc::kill(pid, libc::SIGTERM) },
        0,
        "background process already exited"
    );
}

#[tokio::test]
async fn retry_failed_spawn_without_another_delivery() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path();
    let mut cfg = worker(dir, "touch recovered");
    cfg.cwd = dir.join("workspace").to_string_lossy().into();
    WorkerScheduler::new(vec![cfg]).schedule_wake("worker");
    wait_for(&dir.join("worker.lock")).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    fs::create_dir(dir.join("workspace")).unwrap();
    wait_for(&dir.join("workspace/recovered")).await;
}

#[tokio::test]
async fn missing_executable_is_retried_with_literal_arguments() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path();
    let argument = "a b; $(touch injected)";
    let mut cfg = worker(dir, "");
    cfg.command = vec!["./my worker".into(), argument.into()];
    WorkerScheduler::new(vec![cfg]).schedule_wake("worker");
    wait_for(&dir.join("worker.lock")).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let bin = dir.join("my worker");
    fs::write(
        &bin,
        "#!/bin/sh\nprintf '%s' \"$1\" > received\ntouch done\n",
    )
    .unwrap();
    fs::set_permissions(bin, fs::Permissions::from_mode(0o700)).unwrap();
    wait_for(&dir.join("done")).await;
    assert_eq!(fs::read_to_string(dir.join("received")).unwrap(), argument);
    assert!(!dir.join("injected").exists());
}

async fn worker_in_slow_backoff(dir: &Path) -> (WorkerScheduler, WatchState) {
    let state = WatchState::open(&dir.join("watch.db")).unwrap();
    state.record_inbox_update("worker", 1, Some(1), 1).unwrap();
    let mut cfg = worker(dir, "touch recovered");
    let workspace = dir.join("workspace");
    cfg.cwd = workspace.to_string_lossy().into();
    let scheduler = WorkerScheduler::new(vec![cfg]).with_state(state.clone());
    scheduler.schedule_wake("worker");

    // Leave the workspace unavailable past all three fast attempts.
    tokio::time::sleep(Duration::from_secs(10)).await;
    fs::create_dir(&workspace).unwrap();
    (scheduler, state)
}

#[tokio::test(start_paused = true)]
async fn unread_mail_recovers_after_three_failed_attempts_without_new_delivery() {
    let tmp = tempdir().unwrap();
    worker_in_slow_backoff(tmp.path()).await;
    let recovered = tmp.path().join("workspace/recovered");
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert!(!recovered.exists());
    tokio::time::sleep(Duration::from_secs(20)).await;
    tokio::time::resume();
    wait_for(&recovered).await;
}

#[tokio::test(start_paused = true)]
async fn new_delivery_interrupts_slow_backoff() {
    let tmp = tempdir().unwrap();
    let (scheduler, state) = worker_in_slow_backoff(tmp.path()).await;
    state.record_inbox_update("worker", 2, Some(2), 2).unwrap();
    tokio::time::resume();
    scheduler.schedule_wake("worker");
    wait_for(&tmp.path().join("workspace/recovered")).await;
}

#[tokio::test(start_paused = true)]
async fn draining_inbox_cancels_slow_retry() {
    let tmp = tempdir().unwrap();
    let (_, state) = worker_in_slow_backoff(tmp.path()).await;
    state.record_inbox_update("worker", 0, None, 2).unwrap();
    tokio::time::sleep(Duration::from_secs(60)).await;
    tokio::time::resume();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!tmp.path().join("workspace/recovered").exists());
}

#[tokio::test]
async fn retry_nonzero_exit_without_another_delivery() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path();
    let cfg = worker(
        dir,
        "if test -f failed; then touch recovered; else touch failed; exit 1; fi",
    );
    let state = WatchState::open(&dir.join("watch.db")).unwrap();
    state.record_inbox_update("worker", 1, Some(1), 1).unwrap();
    WorkerScheduler::new(vec![cfg])
        .with_state(state)
        .schedule_wake("worker");
    wait_for(&dir.join("failed")).await;
    wait_for(&dir.join("recovered")).await;
}

#[tokio::test]
async fn hanging_notifier_is_killed() {
    if std::env::var_os("APO_TEST_NOTIFIER").is_some() {
        let cfg = NotificationsConfig {
            backend: "terminal_notifier".into(),
            ..Default::default()
        };
        let _ = send_notification(&cfg, "test", "test", None).await;
        return;
    }
    let tmp = tempdir().unwrap();
    let dir = tmp.path();
    let bin = dir.join("terminal-notifier");
    fs::write(&bin, "#!/bin/sh\necho $$ > pid\nexec /bin/sleep 9\n").unwrap();
    fs::set_permissions(bin, fs::Permissions::from_mode(0o700)).unwrap();
    let mut notifier = tokio::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "hanging_notifier_is_killed"])
        .current_dir(dir)
        .env("PATH", dir)
        .env("APO_TEST_NOTIFIER", "1")
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    wait_for(&dir.join("pid")).await;
    let status = tokio::time::timeout(Duration::from_secs(7), notifier.wait())
        .await
        .expect("notification blocked the watcher")
        .unwrap();
    assert!(status.success());
    let pid = fs::read_to_string(dir.join("pid"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert_eq!(unsafe { libc::kill(pid, 0) }, -1, "notifier survived");
}

#[tokio::test]
async fn external_worker_draining_inbox_cancels_pending_retry() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path();
    let state = WatchState::open(&dir.join("watch.db")).unwrap();
    state.record_inbox_update("worker", 1, Some(1), 1).unwrap();
    let guard = FlockGuard::try_acquire(&dir.join("worker.lock"))
        .unwrap()
        .unwrap();
    let cfg = worker(dir, "touch duplicate");
    let scheduler = WorkerScheduler::new(vec![cfg]).with_state(state.clone());
    scheduler.schedule_wake("worker");
    tokio::time::sleep(Duration::from_millis(100)).await;
    state.record_inbox_update("worker", 0, None, 2).unwrap();
    drop(guard);
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert!(!dir.join("duplicate").exists());
}

#[tokio::test]
async fn permanent_failures_stop_retrying_until_another_delivery() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path();
    let cfg = worker(
        dir,
        "if test -f fixed; then touch recovered; else echo failed >> runs; exit 1; fi",
    );
    let scheduler = WorkerScheduler::new(vec![cfg]);
    scheduler.schedule_wake("worker");
    wait_for(&dir.join("runs")).await;
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert_eq!(
        fs::read_to_string(dir.join("runs"))
            .unwrap()
            .lines()
            .count(),
        3
    );
    fs::write(dir.join("fixed"), "").unwrap();
    scheduler.schedule_wake("worker");
    wait_for(&dir.join("recovered")).await;
}
