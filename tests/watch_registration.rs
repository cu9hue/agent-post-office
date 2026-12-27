use apo::config::{HeadlessWorkerConfig, HostConfig, HubEndpointConfig, ParadevConfig};
use apo::watch::{client::watch_rpc_sync_with_timeout, start_watch, state::WatchState};
use axum::{
    routing::{get, post},
    Json, Router,
};
use serde_json::{json, Value};
use std::{path::Path, sync::Arc, time::Duration};
use tempfile::TempDir;
use tokio::{
    sync::{mpsc, Notify},
    time::timeout,
};

async fn serve(dir: &Path, router: Router) -> HostConfig {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let file = |name| dir.join(name).to_string_lossy().into_owned();
    std::fs::write(file("host.token"), "local-test-token").unwrap();
    HostConfig {
        hub: HubEndpointConfig {
            url: format!("http://{addr}"),
            public_authority: String::new(),
            host_token_file: file("host.token"),
            watch_socket: file("watch.sock"),
            state_db: file("watch.db"),
        },
        notifications: Default::default(),
        headless_workers: vec![],
        paradev: None,
    }
}

fn rpc(sock: &Path, req: Value) -> tokio::task::JoinHandle<Value> {
    let sock = sock.to_owned();
    tokio::task::spawn_blocking(move || {
        watch_rpc_sync_with_timeout(&sock, &req, Duration::from_secs(3)).unwrap()
    })
}

async fn overlapping_upserts(heartbeat: bool) {
    let dir = TempDir::new().unwrap();
    let (tx, mut requests) = mpsc::unbounded_channel();
    let release = Arc::new(Notify::new());
    let gate = release.clone();
    let router = Router::new().route("/v1/host/sessions/upsert", post(move |Json(req): Json<Value>| {
        let gate = gate.clone();
        let tx = tx.clone();
        async move {
            let id = req["runtime_sess_id"].clone();
            let secret = apo::crypto::generate_token("test");
            tx.send((id.clone(), secret.clone())).unwrap();
            if id == "headless:worker" && req["runtime"] != "antigravity" {
                gate.notified().await;
            }
            Json(json!({"agent_id":"worker","host_id":"host","tier":"untrusted_dev","tainted":true,"session_secret":secret}))
        }
    }));
    let mut cfg = serve(dir.path(), router).await;
    if heartbeat {
        cfg.headless_workers.push(HeadlessWorkerConfig {
            agent_id: "worker".into(),
            command: vec![],
            cwd: dir.path().to_string_lossy().into_owned(),
            debounce_ms: 1,
            lock_path: dir
                .path()
                .join("worker.lock")
                .to_string_lossy()
                .into_owned(),
        });
        cfg.paradev = Some(ParadevConfig {
            bin: "/usr/bin/false".into(),
            notify_idle: false,
        });
    }
    let watch = start_watch(cfg).await.unwrap();
    let request = json!({
        "op":"upsert_session", "runtime": if heartbeat {"headless"} else {"claude"},
        "session_id":"headless:worker","paradev_terminal":"terminal"
    });
    let first = (!heartbeat).then(|| rpc(&watch.sock_path, request.clone()));
    let (id, secret) = timeout(Duration::from_secs(2), requests.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(id, "headless:worker");
    let second = rpc(&watch.sock_path, request);
    let mail = heartbeat.then(|| {
        rpc(
            &watch.sock_path,
            json!({"op":"headless_session","worker_id":"worker"}),
        )
    });
    let unrelated = rpc(
        &watch.sock_path,
        json!({
            "op":"upsert_session","runtime":"antigravity","session_id":"headless:worker"
        }),
    );
    assert_eq!(
        timeout(Duration::from_secs(1), unrelated)
            .await
            .unwrap()
            .unwrap()["ok"],
        true
    );
    requests.recv().await.unwrap();
    assert!(
        timeout(Duration::from_millis(100), requests.recv())
            .await
            .is_err(),
        "cold registration was sent twice while the first request was pending"
    );
    release.notify_one();
    if let Some(first) = first {
        assert_eq!(first.await.unwrap()["session_secret"], secret);
    }
    if let Some(mail) = mail {
        assert_eq!(mail.await.unwrap()["session_secret"], secret);
    }
    let joined = second.await.unwrap();
    assert_eq!(joined["session_secret"], secret);
    assert_eq!(joined["cached"], true);
}

#[tokio::test]
async fn concurrent_hook_registrations_share_one_secret() {
    overlapping_upserts(false).await;
}

#[tokio::test]
async fn hook_joins_cold_headless_heartbeat_even_with_terminal_id() {
    overlapping_upserts(true).await;
}

#[tokio::test]
async fn undiscovered_paradev_hooks_do_not_use_native_mailboxes() {
    let dir = TempDir::new().unwrap();
    let router = Router::new().route("/v1/host/sessions/upsert", post(|| async {
        Json(json!({"agent_id":"native","host_id":"host","tier":"untrusted_dev","tainted":true,"session_secret":"secret"}))
    }));
    let mut cfg = serve(dir.path(), router).await;
    cfg.paradev = Some(ParadevConfig {
        bin: "/usr/bin/false".into(),
        notify_idle: false,
    });
    let watch = start_watch(cfg).await.unwrap();
    for runtime in ["claude", "antigravity"] {
        let mut req = json!({"op":"upsert_session","runtime":runtime,"session_id":"native","paradev_terminal":"new"});
        assert_eq!(
            rpc(&watch.sock_path, req.clone()).await.unwrap()["ok"],
            false
        );
        assert!(watch
            .state
            .get_cached_session(runtime, "native")
            .unwrap()
            .is_none());
        req["paradev_terminal"] = Value::Null;
        assert_eq!(
            rpc(&watch.sock_path, req.clone()).await.unwrap()["agent_id"],
            "native"
        );
        req["paradev_terminal"] = json!("new");
        req["op"] = json!("check_and_latch");
        assert_eq!(rpc(&watch.sock_path, req).await.unwrap()["ok"], false);
    }
}

#[tokio::test]
async fn lower_hub_summary_rewinds_cursor_inbox_and_nudge_after_restore() {
    let dir = TempDir::new().unwrap();
    let (tx, mut rx) = mpsc::unbounded_channel();
    let router = Router::new()
        .route(
            "/v1/host/inbox/summary",
            get(|| async {
                Json(json!({"current_event_seq":5,"agents":[{
                    "agent_id":"a","runtime":"claude","runtime_sess_id":"session",
                    "unread_count":1,"latest_deliverable_seq":4
                }]}))
            }),
        )
        .route(
            "/v1/host/events",
            get(move |headers: axum::http::HeaderMap| async move {
                let _ = tx.send(headers);
                std::future::pending::<()>().await
            }),
        );
    let cfg = serve(dir.path(), router).await;
    let state = WatchState::open(&cfg.state_db_path()).unwrap();
    state
        .upsert_cached_session("claude", "session", "a", Some("secret"), 100, None, None)
        .unwrap();
    state.advance_last_event_seq(80).unwrap();
    state.record_inbox_update("a", 2, Some(78), 80).unwrap();
    assert!(
        state
            .check_and_latch("claude", "session", true)
            .unwrap()
            .should_nudge
    );
    let watch = start_watch(cfg).await.unwrap();
    let headers = timeout(Duration::from_secs(2), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(headers["last-event-id"], "5");
    assert_eq!(watch.state.get_last_event_seq().unwrap(), 5);
    let next = watch
        .state
        .check_and_latch("claude", "session", true)
        .unwrap();
    assert_eq!(next.unread_count, 1);
    assert!(next.should_nudge);
    assert_eq!(next.last_nudged_seq, 4);
}

#[tokio::test]
async fn mail_registers_worker_before_its_first_heartbeat_then_reuses_cache() {
    let dir = TempDir::new().unwrap();
    let (started, mut requests) = mpsc::unbounded_channel();
    let router = Router::new()
        .route("/v1/host/sessions/upsert", post(move |Json(req): Json<Value>| {
            let started = started.clone();
            async move {
                started.send(req.clone()).unwrap();
                if req["preferred_agent_id"] == "busy" {
                    std::future::pending::<()>().await;
                } else {
                    // Cold registrations can exceed the 100ms local cache timeout.
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
                Json(json!({"agent_id":req["preferred_agent_id"],"host_id":"host","tier":"untrusted_dev","tainted":true,"session_secret":"cached"}))
            }
        }))
        .route("/mcp", post(|Json(req): Json<Value>| async move {
            let args = &req["params"]["arguments"];
            let authenticated = args["agent_id"] == "worker" && args["session_secret"] == "cached";
            Json(json!({"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"authenticated":authenticated}}}))
        }));
    let mut cfg = serve(dir.path(), router).await;
    cfg.headless_workers.push(HeadlessWorkerConfig {
        agent_id: "worker".into(),
        command: vec![],
        cwd: dir.path().to_string_lossy().into_owned(),
        debounce_ms: 1,
        lock_path: dir
            .path()
            .join("worker.lock")
            .to_string_lossy()
            .into_owned(),
    });
    cfg.headless_workers.insert(
        0,
        HeadlessWorkerConfig {
            agent_id: "busy".into(),
            ..cfg.headless_workers[0].clone()
        },
    );
    let path = dir.path().join("config.toml");
    cfg.save(&path).unwrap();
    let watch = start_watch(cfg).await.unwrap();
    let heartbeat = timeout(Duration::from_secs(2), requests.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(heartbeat["runtime_sess_id"], "headless:busy");
    assert!(watch
        .state
        .get_cached_session("headless", "headless:worker")
        .unwrap()
        .is_none());
    watch
        .state
        .upsert_cached_session(
            "headless",
            "headless:removed",
            "removed",
            Some("removed-secret"),
            100,
            None,
            None,
        )
        .unwrap();
    let command = |id: &str| {
        let mut cmd = tokio::process::Command::new(env!("CARGO_BIN_EXE_apo"));
        cmd.args(["mail", "list_peers", "--config"])
            .arg(&path)
            .env("APO_HEADLESS_WORKER_ID", id)
            .env("PARADEV_TERMINAL_ID", "inherited");
        cmd
    };
    for _ in 0..2 {
        let result = command("worker").output().await.unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&result.stdout).unwrap(),
            json!({"authenticated":true})
        );
    }
    let registration = requests.try_recv().unwrap();
    assert_eq!(registration["runtime"], "headless");
    assert_eq!(registration["runtime_sess_id"], "headless:worker");
    assert_eq!(registration["preferred_agent_id"], "worker");
    assert_eq!(registration["refresh_only"], false);
    let spoof = rpc(
        &watch.sock_path,
        json!({"op":"headless_session","worker_id":"worker","runtime":"headless",
               "session_id":"headless:removed","preferred_agent_id":"removed"}),
    )
    .await
    .unwrap();
    assert_eq!(spoof["agent_id"], "worker");
    assert_eq!(spoof["session_secret"], "cached");
    assert!(!command("removed").output().await.unwrap().status.success());
    assert!(!command("unknown").output().await.unwrap().status.success());
    assert!(
        requests.try_recv().is_err(),
        "unexpected worker registration"
    );
}
