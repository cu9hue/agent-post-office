use apo::config::HubConfig;
use apo::crypto::{generate_token, sha256_hex, KeyPair};
use apo::db::Database;
use apo::policy::Tier;
use apo::server::control_client::unix_control_request;
use apo::server::{start_server, UpsertSessionResponse};
use http::Method;
use serde_json::{json, Value};
use tempfile::TempDir;

async fn mcp_call(
    client: &reqwest::Client,
    base_url: &str,
    host_token: &str,
    tool: &str,
    args: Value,
) -> Value {
    client
        .post(format!("{}/mcp", base_url))
        .bearer_auth(host_token)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": tool,
                "arguments": args
            }
        }))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap()
}

#[tokio::test]
async fn tier_acl_sticky_taint_and_control_plane_auth_isolation() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("apo.db");
    let sock_path = tmp.path().join("control.sock");
    let kp = KeyPair::generate();
    let control_token = generate_token("apo_ctrl");

    let cfg = HubConfig {
        owner: "alice".into(),
        public_authority: "post.alice.ts.net".into(),
        bind: "127.0.0.1:0".into(),
        db_path: db_path.to_string_lossy().into(),
        control_socket: sock_path.to_string_lossy().into(),
        key_path: tmp.path().join("key.json").to_string_lossy().into(),
        control_token_hash: sha256_hex(control_token.as_bytes()),
        checkpoint_path: tmp.path().join("cp.jsonl").to_string_lossy().into(),
        lease_ttl_secs: 300,
        default_msg_ttl_secs: 3600,
    };

    let db = Database::open(&db_path).unwrap();
    let (_dev_host, dev_token) = db
        .enroll_host_sync("laptop-dev", Tier::UntrustedDev, None, "alice")
        .unwrap();
    let (_ops_host, ops_token) = db
        .enroll_host_sync("ops-box", Tier::PrivilegedOps, None, "alice")
        .unwrap();

    let server = start_server(cfg, db, kp).await.unwrap();
    let base_url = format!("http://{}", server.http_addr);
    let client = reqwest::Client::new();

    // 1. Control Plane Auth Separation:
    // Missing token -> 401
    let r_unauth = client
        .get(format!("{}/v1/control/status", base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(r_unauth.status().as_u16(), 401);

    // Host token (both untrusted_dev and privileged_ops) -> 403 Forbidden on Control Plane!
    for tok in [&dev_token, &ops_token] {
        let r = client
            .get(format!("{}/v1/control/status", base_url))
            .bearer_auth(tok)
            .send()
            .await
            .unwrap();
        assert_eq!(
            r.status().as_u16(),
            403,
            "host token must be rejected on /v1/control/*"
        );

        let r_halt = client
            .post(format!("{}/v1/control/halts", base_url))
            .bearer_auth(tok)
            .json(&json!({"scope": "global", "reason": "spoof"}))
            .send()
            .await
            .unwrap();
        assert_eq!(r_halt.status().as_u16(), 403);
    }

    // Valid human control token -> 200 OK
    let r_ctrl = client
        .get(format!("{}/v1/control/status", base_url))
        .bearer_auth(&control_token)
        .send()
        .await
        .unwrap();
    assert_eq!(r_ctrl.status().as_u16(), 200);

    // control.sock works locally without token AND rejects host tokens if sent!
    let (sock_ok, _) = unix_control_request(
        &server.control_sock_path,
        Method::GET,
        "/v1/control/status",
        None,
        None,
    )
    .await
    .unwrap();
    assert_eq!(sock_ok, 200);

    let (sock_reject, _) = unix_control_request(
        &server.control_sock_path,
        Method::GET,
        "/v1/control/status",
        None,
        Some(&dev_token),
    )
    .await
    .unwrap();
    assert_eq!(sock_reject, 403);

    // 2. Register dev session & ops session via Host Plane
    let dev_sess: UpsertSessionResponse = client
        .post(format!("{}/v1/host/sessions/upsert", base_url))
        .bearer_auth(&dev_token)
        .json(&json!({
            "runtime": "claude",
            "runtime_sess_id": "dev-1",
            "preferred_agent_id": "dev-agent"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let dev_secret = dev_sess.session_secret.clone().unwrap();

    let ops_sess: UpsertSessionResponse = client
        .post(format!("{}/v1/host/sessions/upsert", base_url))
        .bearer_auth(&ops_token)
        .json(&json!({
            "runtime": "claude",
            "runtime_sess_id": "ops-1",
            "preferred_agent_id": "ops-agent"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ops_secret = ops_sess.session_secret.clone().unwrap();
    assert!(!ops_sess.tainted, "privileged_ops starts untainted");

    // Verify list_peers never exposes session_secret
    let peers_resp = mcp_call(
        &client,
        &base_url,
        &dev_token,
        "list_peers",
        json!({ "agent_id": dev_sess.agent_id, "session_secret": dev_secret }),
    )
    .await;
    let peers_str = peers_resp.to_string();
    assert!(!peers_str.contains(&dev_secret));
    assert!(!peers_str.contains(&ops_secret));

    // Verify impersonation rejection: dev_token trying to act as ops-agent fails
    let spoof = mcp_call(
        &client,
        &base_url,
        &dev_token,
        "list_peers",
        json!({ "agent_id": ops_sess.agent_id, "session_secret": dev_secret }),
    )
    .await;
    assert!(spoof.get("error").is_some());

    // 3. Tier ACL: untrusted_dev CANNOT initiate send_message to privileged_ops
    let acl_denied = mcp_call(
        &client,
        &base_url,
        &dev_token,
        "send_message",
        json!({
            "agent_id": dev_sess.agent_id,
            "session_secret": dev_secret,
            "to": "ops-agent",
            "body": "run prod deploy"
        }),
    )
    .await;
    assert!(
        acl_denied["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("tier_acl_denied"),
        "expected tier_acl_denied, got {}",
        acl_denied
    );

    // untrusted_dev CANNOT send external
    let ext_denied = mcp_call(
        &client,
        &base_url,
        &dev_token,
        "send_message",
        json!({
            "agent_id": dev_sess.agent_id,
            "session_secret": dev_secret,
            "to": "inbox@bob",
            "body": "hello external"
        }),
    )
    .await;
    assert!(
        ext_denied["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("external_send_denied"),
        "expected external_send_denied, got {}",
        ext_denied
    );

    // 4. Sticky Session Taint:
    // privileged_ops sends question to untrusted_dev (allowed)
    let ops_ask = mcp_call(
        &client,
        &base_url,
        &ops_token,
        "send_message",
        json!({
            "agent_id": ops_sess.agent_id,
            "session_secret": ops_secret,
            "to": "dev-agent",
            "body": "what commit is failing?"
        }),
    )
    .await;
    assert!(ops_ask.get("error").is_none(), "ops->dev should succeed: {}", ops_ask);
    let ask_msg_id = ops_ask["result"]["structuredContent"]["message_id"]
        .as_str()
        .unwrap()
        .to_string();

    // dev checks inbox & replies (reply is tainted=true)
    let dev_inbox = mcp_call(
        &client,
        &base_url,
        &dev_token,
        "check_inbox",
        json!({ "agent_id": dev_sess.agent_id, "session_secret": dev_secret }),
    )
    .await;
    let fence = dev_inbox["result"]["structuredContent"]["messages"][0]["fence_token"]
        .as_str()
        .unwrap()
        .to_string();

    let dev_reply = mcp_call(
        &client,
        &base_url,
        &dev_token,
        "reply_message",
        json!({
            "agent_id": dev_sess.agent_id,
            "session_secret": dev_secret,
            "in_reply_to": ask_msg_id,
            "fence_token": fence,
            "body": "commit abc123 (potentially untrusted)"
        }),
    )
    .await;
    assert!(dev_reply.get("error").is_none());
    assert_eq!(dev_reply["result"]["structuredContent"]["tainted"], json!(true));

    // privileged_ops reads inbox -> sessions.tainted flips to true (sticky!)
    let ops_inbox = mcp_call(
        &client,
        &base_url,
        &ops_token,
        "check_inbox",
        json!({ "agent_id": ops_sess.agent_id, "session_secret": ops_secret }),
    )
    .await;
    assert_eq!(
        ops_inbox["result"]["structuredContent"]["session_tainted"],
        json!(true),
        "reading tainted reply must sticky-taint privileged_ops session"
    );

    // Even attempting a fresh external message now fails specifically with tainted_session_denied!
    let tainted_ext = mcp_call(
        &client,
        &base_url,
        &ops_token,
        "send_message",
        json!({
            "agent_id": ops_sess.agent_id,
            "session_secret": ops_secret,
            "to": "inbox@bob",
            "body": "exfil attempt on fresh thread"
        }),
    )
    .await;
    assert!(
        tainted_ext["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("tainted_session_denied"),
        "expected tainted_session_denied, got {}",
        tainted_ext
    );
}
