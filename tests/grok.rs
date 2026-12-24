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
