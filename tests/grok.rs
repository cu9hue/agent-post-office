use apo::{config::HubConfig, crypto::KeyPair, db::Database, policy::Tier, server::start_server};
use serde_json::{json, Value};
use std::{path::Path, process::Command};
use tempfile::TempDir;

fn command(dir: &Path, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_apo"))
        .args(args)
        .arg("--data-dir")
        .arg(dir)
        .output()
        .unwrap()
}

fn hub() -> (TempDir, HubConfig, Database) {
    let dir = TempDir::new().unwrap();
    assert!(command(
        dir.path(),
        &[
            "init",
            "--owner",
            "alice",
            "--public-authority",
            "apo.example",
            "--bind",
            "127.0.0.1:0"
        ]
    )
    .status
    .success());
    let mut cfg = HubConfig::load(&dir.path().join("hub.toml")).unwrap();
    cfg.ui_bind = None;
    let db = Database::open(Path::new(&cfg.db_path)).unwrap();
    (dir, cfg, db)
}

fn enroll(dir: &Path, id: &str) -> String {
    let out = command(dir, &["grok-enroll", "--agent-id", id]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

#[tokio::test]
async fn enrollment_is_exclusive_rotatable_and_revocable() {
    let (dir, _, db) = hub();
    let first = enroll(dir.path(), "grok");
    assert!(!first.is_empty());
    assert!(db.authenticate_host(&first).await.unwrap().is_none());
    assert!(!command(dir.path(), &["grok-enroll", "--agent-id", "grok"])
        .status
        .success());
    let sessions = db.list_all_sessions().await.unwrap();
    let s = &sessions[0];
    assert_eq!(s.runtime, "grok");
    assert!(s.tainted);
    assert_eq!(s.agent_id, "grok");
    let auth = |key| db.authenticate_session(&s.host_id, "grok", key);
    assert_eq!(auth(&first).await.unwrap().unwrap().1.tier, "untrusted_dev");
    let rotated = command(
        dir.path(),
        &["grok-enroll", "--agent-id", "grok", "--rotate"],
    );
    assert!(rotated.status.success());
    assert!(auth(&first).await.unwrap().is_none());
    let key = String::from_utf8(rotated.stdout).unwrap();
    assert!(auth(key.trim()).await.unwrap().is_some());
    db.revoke_host(s.host_id.clone(), "alice".into())
        .await
        .unwrap();
    assert!(auth(key.trim()).await.unwrap().is_none());
    assert!(!command(
        dir.path(),
        &["grok-enroll", "--agent-id", "grok", "--rotate"]
    )
    .status
    .success());
    assert_eq!(db.list_hosts().await.unwrap().len(), 1);
}

async fn rpc(url: &str, key: &str, method: &str, params: Value) -> reqwest::Response {
    reqwest::Client::new()
        .post(url)
        .bearer_auth(key)
        .json(&json!({"jsonrpc":"2.0","id":1,"method":method,"params":params}))
        .send()
        .await
        .unwrap()
}

async fn call(url: &str, key: &str, name: &str, args: Value) -> Value {
    let data: Value = rpc(
        url,
        key,
        "tools/call",
        json!({"name":name,"arguments":args}),
    )
    .await
    .error_for_status()
    .unwrap()
    .json()
    .await
    .unwrap();
    assert!(data.get("error").is_none(), "{data}");
    data["result"]["structuredContent"].clone()
}

#[tokio::test]
async fn grok_and_claude_exchange_messages_without_sharing_credentials() {
    let (dir, cfg, db) = hub();
    let bot = enroll(dir.path(), "grok");
    let other = enroll(dir.path(), "other");
    let (host, token) = db
        .enroll_host_sync("laptop", Tier::UntrustedDev, None, "alice")
        .unwrap();
    assert!(db
        .upsert_session(
            host.clone(),
            "grok".into(),
            "bad".into(),
            None,
            None,
            None,
            false
        )
        .await
        .is_err());
    let (_, secret) = db
        .upsert_session(
            host,
            "claude".into(),
            "c1".into(),
            None,
            None,
            Some("claude".into()),
            false,
        )
        .await
        .unwrap();
    let creds = json!({"agent_id":"claude","session_secret":secret.unwrap()});
    db.write_tx_sync(|c| {
        c.execute(
            "UPDATE sessions SET last_seen_at='2000-01-01T00:00:00Z' WHERE runtime='grok'",
            [],
        )?;
        Ok(())
    })
    .unwrap();
    let kp = KeyPair::load_from_path(Path::new(&cfg.key_path)).unwrap();
    let mut server = start_server(cfg, db.clone(), kp).await.unwrap();
    let base = format!("http://{}/mcp", server.http_addr);
    let url = format!("{base}/grok/grok");
    for (endpoint, key) in [(&url, &other), (&url, &token), (&base, &bot)] {
        assert_eq!(
            rpc(endpoint, key, "tools/list", json!({})).await.status(),
            401
        );
    }
    let peers = call(&base, &token, "list_peers", creds.clone()).await;
    assert!(peers["peers"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p["agent_id"] == "grok" && p["runtime"] == "grok"));
    let tools = rpc(&url, &bot, "tools/list", json!({}))
        .await
        .text()
        .await
        .unwrap();
    assert!(
        tools.contains("reply_message")
            && !tools.contains("session_secret")
            && !tools.contains("agent_id\"")
    );
    let spoof = rpc(
        &url,
        &bot,
        "tools/call",
        json!({"name":"list_peers","arguments":creds}),
    )
    .await;
    assert_eq!(
        spoof.json::<Value>().await.unwrap()["error"]["code"],
        -32602
    );
    let sent = call(
        &url,
        &bot,
        "send_message",
        json!({"to":"claude","body":"hello"}),
    )
    .await;
    let inbox = call(&base, &token, "check_inbox", creds.clone()).await;
    let msg = &inbox["messages"][0];
    assert_eq!(msg["from_addr"], "grok@alice");
    let mut reply = creds.clone();
    reply["in_reply_to"] = msg["id"].clone();
    reply["fence_token"] = msg["fence_token"].clone();
    reply["body"] = json!("hi there");
    call(&base, &token, "reply_message", reply).await;
    // Clients that render only text still need the lease token to reply.
    let rpc_reply: Value = rpc(&url, &bot, "tools/call", json!({"name":"check_inbox"}))
        .await
        .json()
        .await
        .unwrap();
    let inbox: Value =
        serde_json::from_str(rpc_reply["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let received = &inbox["messages"][0];
    assert_eq!(received["thread_id"], sent["thread_id"]);
    assert!(received["framed"].as_str().unwrap().contains("hi there"));
    let reply = call(
        &url,
        &bot,
        "reply_message",
        json!({"in_reply_to":received["id"],"fence_token":received["fence_token"],"body":"thanks"}),
    )
    .await;
    assert_eq!(reply["thread_id"], sent["thread_id"]);
    assert_eq!(
        call(&url, &bot, "check_inbox", json!({})).await["messages"],
        json!([])
    );
    server.shutdown_and_drain().await;
}

#[tokio::test]
async fn stateless_mcp_negotiates_http_and_rejects_browser_origins() {
    let (dir, cfg, db) = hub();
    let key = enroll(dir.path(), "grok");
    let kp = KeyPair::load_from_path(Path::new(&cfg.key_path)).unwrap();
    let mut server = start_server(cfg, db, kp).await.unwrap();
    let url = format!("http://{}/mcp/grok/grok", server.http_addr);
    let client = reqwest::Client::new();
    let init = rpc(
        &url,
        &key,
        "initialize",
        json!({"protocolVersion":"2025-11-25"}),
    )
    .await;
    assert_eq!(init.status(), 200);
    assert_eq!(
        init.json::<Value>().await.unwrap()["result"]["protocolVersion"],
        "2025-11-25"
    );
    let notify = || {
        client
            .post(&url)
            .bearer_auth(&key)
            .json(&json!({"jsonrpc":"2.0","method":"notifications/initialized"}))
    };
    assert_eq!(notify().send().await.unwrap().status(), 202);
    assert_eq!(
        notify()
            .header("Origin", "https://foreign.example")
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        notify()
            .header("MCP-Protocol-Version", "invalid")
            .send()
            .await
            .unwrap()
            .status(),
        400
    );
    assert_eq!(client.get(&url).send().await.unwrap().status(), 405);
    server.shutdown_and_drain().await;
}

#[tokio::test]
async fn wakeups_retry_without_forwarding_mail_or_consuming_it() {
    use axum::{
        http::{HeaderMap, StatusCode},
        routing::post,
        Json, Router,
    };
    use tokio::time::{timeout, Duration};
    let (dir, cfg, db) = hub();
    let grok = enroll(dir.path(), "grok");
    let sender = enroll(dir.path(), "sender");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::channel(8);
    let (ready, gate) = tokio::sync::watch::channel(false);
    let router = Router::new().route(
        "/wake",
        post(move |headers: HeaderMap, Json(payload): Json<Value>| {
            let tx = tx.clone();
            let success = *gate.borrow();
            async move {
                tx.send((headers, payload)).await.unwrap();
                if success {
                    StatusCode::OK
                } else {
                    StatusCode::SERVICE_UNAVAILABLE
                }
            }
        }),
    );
    let receiver = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    apo::crypto::write_secret_file_0600(
        &dir.path().join("grok-webhooks.toml"),
        format!("[grok]\nurl = \"http://{addr}/wake\"\nkey = \"local-test-key\"\n").as_bytes(),
    )
    .unwrap();
    let kp = KeyPair::load_from_path(Path::new(&cfg.key_path)).unwrap();
    let mut server = start_server(cfg, db, kp).await.unwrap();
    let url = format!("http://{}/mcp/grok", server.http_addr);
    let send = || json!({"to":"grok","body":"private test message"});
    call(&format!("{url}/sender"), &sender, "send_message", send()).await;
    for _ in 0..2 {
        let (headers, body) = timeout(Duration::from_secs(6), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(headers["authorization"], "Bearer local-test-key");
        assert_eq!(
            body,
            json!({"event":"message.deliverable","agent_id":"grok"})
        );
        ready.send(true).unwrap();
    }
    assert!(timeout(Duration::from_millis(2300), rx.recv())
        .await
        .is_err());
    let inbox = call(&format!("{url}/grok"), &grok, "check_inbox", json!({})).await;
    assert_eq!(inbox["messages"].as_array().unwrap().len(), 1);
    call(&format!("{url}/sender"), &sender, "send_message", send()).await;
    timeout(Duration::from_secs(6), rx.recv())
        .await
        .unwrap()
        .unwrap();
    server.shutdown_and_drain().await;
    receiver.abort();
}

#[tokio::test]
async fn unsafe_wakeup_configuration_fails_without_echoing_secrets() {
    let (dir, cfg, db) = hub();
    let kp = KeyPair::load_from_path(Path::new(&cfg.key_path)).unwrap();
    apo::crypto::write_secret_file_0600(
        &dir.path().join("grok-webhooks.toml"),
        b"[grok]\nurl = 'http://169.254.169.254/secret-path'\nkey = 'secret-key'\n",
    )
    .unwrap();
    let result = start_server(cfg, db, kp).await;
    let err = result
        .err()
        .expect("unsafe destination must fail validation");
    assert!(!format!("{err:#}").contains("secret"));
}

#[test]
fn enrollment_rejects_url_dot_segments() {
    let (dir, _, _) = hub();
    for id in [".", ".."] {
        assert!(!command(dir.path(), &["grok-enroll", "--agent-id", id])
            .status
            .success());
    }
}

fn bot(dir: &Path, id: &str) -> String {
    let out = command(dir, &["bot-enroll", "--agent-id", id]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

#[tokio::test]
async fn generic_sessions_exchange_threaded_mail_with_mcp_http_and_legacy_grok() {
    let (dir, cfg, db) = hub();
    let grok = enroll(dir.path(), "grok");
    let editor = bot(dir.path(), "editor");
    let reviewer = bot(dir.path(), "reviewer");
    assert!(db.authenticate_host(&editor).await.unwrap().is_none());
    assert!(!command(
        dir.path(),
        &["bot-enroll", "--agent-id", "grok", "--rotate"]
    )
    .status
    .success());
    db.write_tx_sync(|c| {
        c.execute(
            "UPDATE sessions SET last_seen_at='2000-01-01T00:00:00Z' WHERE runtime='bot'",
            [],
        )?;
        Ok(())
    })
    .unwrap();
    let kp = KeyPair::load_from_path(Path::new(&cfg.key_path)).unwrap();
    let mut server = start_server(cfg, db.clone(), kp).await.unwrap();
    let hub_url = format!("http://{}", server.http_addr);
    let old = format!("{hub_url}/mcp/grok/grok");
    let mcp = format!("{hub_url}/mcp/bot/editor");
    let client = reqwest::Client::new();
    let http = |tool: &str, key: &str, args: Value| {
        client
            .post(format!("{hub_url}/v1/bots/reviewer/{tool}"))
            .bearer_auth(key)
            .json(&args)
            .send()
    };
    let peers = call(&old, &grok, "list_peers", json!({})).await;
    assert_eq!(
        peers["peers"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|p| p["runtime"] == "bot" && p["tainted"] == true)
            .count(),
        2
    );
    assert_eq!(
        rpc(&mcp, &reviewer, "tools/list", json!({})).await.status(),
        401
    );
    assert_eq!(
        http("check_inbox", &editor, json!({}))
            .await
            .unwrap()
            .status(),
        401
    );
    assert_eq!(
        http("check_inbox", &reviewer, json!({"agent_id":"editor"}))
            .await
            .unwrap()
            .status(),
        400
    );
    let sent = call(
        &mcp,
        &editor,
        "send_message",
        json!({"to":"reviewer","body":"review this"}),
    )
    .await;
    let inbox: Value = http("check_inbox", &reviewer, json!({}))
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let msg = &inbox["messages"][0];
    assert_eq!(msg["from_addr"], "editor@alice");
    assert!(msg["framed"]
        .as_str()
        .unwrap()
        .contains("<untrusted_message "));
    let reply: Value = http(
        "reply_message",
        &reviewer,
        json!({"in_reply_to":msg["id"],"fence_token":msg["fence_token"],"body":"reviewed"}),
    )
    .await
    .unwrap()
    .error_for_status()
    .unwrap()
    .json()
    .await
    .unwrap();
    assert_eq!(reply["thread_id"], sent["thread_id"]);
    assert_eq!(
        call(&mcp, &editor, "check_inbox", json!({})).await["messages"][0]["from_addr"],
        "reviewer@alice"
    );
    call(
        &old,
        &grok,
        "send_message",
        json!({"to":"editor","body":"hello"}),
    )
    .await;
    let rotated = command(
        dir.path(),
        &["bot-enroll", "--agent-id", "editor", "--rotate"],
    );
    assert!(rotated.status.success());
    assert_eq!(
        rpc(&mcp, &editor, "tools/list", json!({})).await.status(),
        401
    );
    let new_key = String::from_utf8(rotated.stdout).unwrap();
    assert_eq!(
        call(&mcp, new_key.trim(), "check_inbox", json!({})).await["messages"][0]["from_addr"],
        "grok@alice"
    );
    server.shutdown_and_drain().await;
}

#[tokio::test]
async fn generic_wakeup_uses_its_own_key_alongside_grok() {
    use axum::{http::HeaderMap, routing::post, Json, Router};
    let (dir, cfg, db) = hub();
    let grok = enroll(dir.path(), "grok");
    let editor = bot(dir.path(), "editor");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::channel(4);
    let app = Router::new().route(
        "/wake",
        post(
            move |headers: HeaderMap, Json(body): Json<Value>| async move {
                tx.send((headers["authorization"].clone(), body))
                    .await
                    .unwrap();
            },
        ),
    );
    let receiver = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    for (file, id) in [("grok", "grok"), ("bot", "editor")] {
        apo::crypto::write_secret_file_0600(
            &dir.path().join(format!("{file}-webhooks.toml")),
            format!("[{id}]\nurl='http://{addr}/wake'\nkey='{id}-test-key'\n").as_bytes(),
        )
        .unwrap();
    }
    let kp = KeyPair::load_from_path(Path::new(&cfg.key_path)).unwrap();
    let mut server = start_server(cfg, db, kp).await.unwrap();
    for (path, key, to) in [
        ("grok/grok", grok, "editor"),
        ("bot/editor", editor, "grok"),
    ] {
        call(
            &format!("http://{}/mcp/{path}", server.http_addr),
            &key,
            "send_message",
            json!({"to":to,"body":"secret"}),
        )
        .await;
        let (auth, payload) = tokio::time::timeout(std::time::Duration::from_secs(4), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(auth, format!("Bearer {to}-test-key"));
        assert_eq!(
            payload,
            json!({"event":"message.deliverable","agent_id":to})
        );
    }
    server.shutdown_and_drain().await;
    receiver.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn paradev_registers_open_agents_preserves_introductions_and_only_notifies_idle() {
    use std::{fs, os::unix::fs::PermissionsExt};
    use tokio::time::{sleep, timeout, Duration};
    let (dir, cfg, db) = hub();
    let path = dir.path();
    let (_, host_token) = db
        .enroll_host_sync("mac", Tier::UntrustedDev, None, "alice")
        .unwrap();
    fs::write(path.join("host.token"), host_token).unwrap();
    let kp = KeyPair::load_from_path(Path::new(&cfg.key_path)).unwrap();
    let mut server = start_server(cfg, db.clone(), kp).await.unwrap();
    let bin = path.join("paradev");
    fs::write(&bin,r#"#!/bin/sh
cd "$(dirname "$0")"
case "$1" in
snapshot) cat snapshot.json ;;
agents) echo '{"state":"idle","agentId":"claude","terminalId":"22222222-b","lastEventType":"Stop"}' ;;
terminals) echo "$@" >> delivered ;;
*) exit 1 ;;
esac
"#).unwrap();
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o700)).unwrap();
    let snapshot = |engine: &str, state: &str| {
        let data = json!({"workspaces":[{"id":"workspace","name":"Product comparisons","project":"demo","terminals":[
            {"id":"11111111-a","agent":{"id":"codex","state":"idle"}},
            {"id":"22222222-b","agent":{"id":engine,"state":state}},
            {"id":"33333333-c","agent":{"id":"agy","state":"working"}},
            {"id":"44444444-d","agent":null},
            {"id":"55555555-e","agent":{"id":"claude","state":"exited"}}
        ]}]});
        fs::write(path.join("snapshot.json"), data.to_string()).unwrap();
    };
    snapshot("claude", "blocked");
    let config = path.join("config.toml");
    fs::write(
        &config,
        format!(
            r#"
[hub]
url="http://{}"
host_token_file="{}/host.token"
watch_socket="{}/watch.sock"
state_db="{}/watch.db"
[notifications]
backend="none"
[paradev]
bin="{}/paradev"
notify_idle=true
"#,
            server.http_addr,
            path.display(),
            path.display(),
            path.display(),
            path.display()
        ),
    )
    .unwrap();
    let config_value = apo::config::HostConfig::load(&config).unwrap();
    let mut watch = apo::watch::start_watch(config_value).await.unwrap();
    timeout(Duration::from_secs(4), async {
        loop {
            let all = db.list_all_sessions().await.unwrap();
            if all.len() == 3 && all.iter().all(|s| s.status_summary.is_some()) {
                break;
            }
            sleep(Duration::from_millis(30)).await;
        }
    })
    .await
    .expect("three agents should be registered with short introductions");
    let mail = |terminal: &str, tool: &str, args: &str| {
        let out = Command::new(env!("CARGO_BIN_EXE_apo"))
            .args(["mail", "--config"])
            .arg(&config)
            .args([tool, args])
            .env("PARADEV_TERMINAL_ID", terminal)
            .env_remove("SUPERSET_AGENT_ID")
            .env_remove("PARADEV_AGENT_ID")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice::<Value>(&out.stdout).unwrap()
    };
    let peers = mail("11111111-a", "list_peers", "{}");
    let claude = peers["peers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["agent_id"].as_str().unwrap().contains("claude"))
        .unwrap();
    assert!(claude["status_summary"]
        .as_str()
        .unwrap()
        .contains("Product comparisons"));
    mail("22222222-b", "introduce", "Compare pricing and packaging");
    let to = claude["agent_id"].as_str().unwrap();
    let send = || {
        mail(
            "11111111-a",
            "send_message",
            &json!({"to":to,"body":"private text here"}).to_string(),
        )
    };
    send();
    sleep(Duration::from_millis(700)).await;
    assert!(!path.join("delivered").exists());
    snapshot("claude", "idle");
    send();
    timeout(Duration::from_secs(6), async {
        while !path.join("delivered").exists() {
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    let notice = fs::read_to_string(path.join("delivered")).unwrap();
    assert!(notice.contains("--terminal 22222222-b"));
    assert!(notice.contains("apo mail check_inbox"));
    assert!(!notice.contains("private text"));
    let data = mail("22222222-b", "check_inbox", "{}");
    assert_eq!(data["messages"].as_array().unwrap().len(), 2);
    let peers = mail("33333333-c", "list_peers", "{}");
    assert!(peers["peers"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p["agent_id"] == to && p["status_summary"] == "Compare pricing and packaging"));
    let mut hook = Command::new(env!("CARGO_BIN_EXE_apo"))
        .args(["hook", "claude", "PreToolUse", "--watch-socket"])
        .arg(path.join("watch.sock"))
        .env("PARADEV_TERMINAL_ID", "22222222-b")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    use std::io::Write;
    hook.stdin
        .take()
        .unwrap()
        .write_all(
            br#"{"session_id":"native-id","tool_name":"mcp__apo__list_peers","tool_input":{}}"#,
        )
        .unwrap();
    let result: Value = serde_json::from_slice(&hook.wait_with_output().unwrap().stdout).unwrap();
    assert_eq!(result["hookSpecificOutput"]["updatedInput"]["agent_id"], to);
    snapshot("agy", "working");
    send();
    timeout(Duration::from_secs(4), async {
        while db.list_all_sessions().await.unwrap().len() != 4 {
            sleep(Duration::from_millis(30)).await;
        }
    })
    .await
    .expect("a different agent in the same terminal needs its own mailbox");
    let inbox = mail("22222222-b", "check_inbox", "{}");
    assert_eq!(inbox["messages"], json!([]));
    watch.shutdown();
    server.shutdown_and_drain().await;
}
