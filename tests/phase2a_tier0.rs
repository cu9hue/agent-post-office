use apo::config::{
    ContactEntry, ContactKey, ContactKind, ContactsConfig, HubConfig, NotificationsConfig,
};
use apo::crypto::{generate_token, sha256_hex, KeyPair};
use apo::db::Database;
use apo::policy::Tier;
use apo::server::{start_server, UpsertSessionResponse};
use rusqlite::Connection;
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

fn extract_hidden_input(html: &str, name: &str) -> Option<String> {
    let marker = format!("name=\"{}\" value=\"", name);
    let start = html.find(&marker)? + marker.len();
    let rest = &html[start..];
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

#[tokio::test]
async fn tier0_zero_install_mint_gate_prefetch_safe_get_atomic_post_pin_fallback_and_taint() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("apo.db");
    let sock_path = tmp.path().join("control.sock");
    let contacts_path = tmp.path().join("contacts.yaml");
    let kp = KeyPair::generate();
    let control_token = generate_token("apo_ctrl");

    // Configure 2 zero_install contacts (one Tailnet, one PIN-only) + 1 federated contact
    let mut contacts = ContactsConfig::default();
    contacts.contacts.insert(
        "bob".into(),
        ContactEntry {
            contact_id: Some("bob".into()),
            kind: Some(ContactKind::ZeroInstall),
            display_name: Some("Bob <Ops>".into()),
            tailscale_login: Some("bob@example.com".into()),
            pin_hash: None,
            ..Default::default()
        },
    );
    let carol_pin = "849201";
    contacts.contacts.insert(
        "carol".into(),
        ContactEntry {
            contact_id: Some("carol".into()),
            kind: Some(ContactKind::ZeroInstall),
            display_name: Some("Carol External".into()),
            tailscale_login: None,
            pin_hash: Some(sha256_hex(carol_pin.as_bytes())),
            ..Default::default()
        },
    );
    let fed_kp = KeyPair::generate();
    contacts.contacts.insert(
        "dave".into(),
        ContactEntry {
            contact_id: Some("dave".into()),
            kind: Some(ContactKind::Federated),
            display_name: Some("Dave Hub".into()),
            endpoint: Some("https://post.dave.ts.net".into()),
            trust_tier: Some("org_peer".into()),
            keys: vec![ContactKey {
                kid: fed_kp.kid.clone(),
                public_key: fed_kp.public_hex(),
                valid_until: None,
            }],
            remote_fast_lane_handlers: vec!["check_migration".into()],
            ..Default::default()
        },
    );
    contacts.save(&contacts_path).unwrap();

    let cfg = HubConfig {
        owner: "alice".into(),
        public_authority: "post.alice.ts.net".into(),
        bind: "127.0.0.1:0".into(),
        ui_bind: Some("127.0.0.1:0".into()),
        contacts_path: Some(contacts_path.to_string_lossy().into()),
        db_path: db_path.to_string_lossy().into(),
        control_socket: sock_path.to_string_lossy().into(),
        key_path: tmp.path().join("key.json").to_string_lossy().into(),
        extra_key_paths: Vec::new(),
        control_token_hash: sha256_hex(control_token.as_bytes()),
        checkpoint_path: tmp.path().join("cp.jsonl").to_string_lossy().into(),
        lease_ttl_secs: 300,
        default_msg_ttl_secs: 3600,
        peer_active_window_mins: 120,
        max_hop_count: 3,
        max_turn_count: 30,
        max_mailbox_queue_depth: 100,
        rate_limit_per_min: 60,
        breaker_threshold: 3,
        breaker_open_secs: 30,
        outbox_backoff_base_ms: 1000,
        outbox_max_attempts: 10,
        trusted_proxy_ips: Vec::new(),
        trust_loopback_tailscale_proxy: true,
        notifications: NotificationsConfig::default(),
        discovery: Default::default(),
        audit: Default::default(),
        control_cors: Default::default(),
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

    // Register untrusted_dev and privileged_ops sessions
    let dev_sess: UpsertSessionResponse = client
        .post(format!("{}/v1/host/sessions/upsert", base_url))
        .bearer_auth(&dev_token)
        .json(&json!({
            "runtime": "claude",
            "runtime_sess_id": "dev-t0",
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
            "runtime_sess_id": "ops-t0",
            "preferred_agent_id": "ops-agent"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ops_secret = ops_sess.session_secret.clone().unwrap();

    // 1. list_peers respects can_send_external:
    // untrusted_dev sees zero_install contacts (requires_approval=true) and NOT federated `dave`
    let dev_peers = mcp_call(
        &client,
        &base_url,
        &dev_token,
        "list_peers",
        json!({ "agent_id": dev_sess.agent_id, "session_secret": dev_secret }),
    )
    .await;
    let dev_contacts = dev_peers["result"]["structuredContent"]["contacts"]
        .as_array()
        .unwrap();
    assert!(dev_contacts.iter().any(|c| c["contact_id"] == json!("bob") && c["requires_approval"] == json!(true)));
    assert!(!dev_contacts.iter().any(|c| c["contact_id"] == json!("dave")));

    // untainted privileged_ops sees both zero_install AND federated `dave` with its fast_lane_handlers
    let ops_peers = mcp_call(
        &client,
        &base_url,
        &ops_token,
        "list_peers",
        json!({ "agent_id": ops_sess.agent_id, "session_secret": ops_secret }),
    )
    .await;
    let ops_contacts = ops_peers["result"]["structuredContent"]["contacts"]
        .as_array()
        .unwrap();
    let dave = ops_contacts
        .iter()
        .find(|c| c["contact_id"] == json!("dave"))
        .expect("privileged_ops should see federated contact dave");
    assert_eq!(dave["remote_fast_lane_handlers"], json!(["check_migration"]));

    // 2. Anti-phishing mint gate: untrusted_dev targeting `bob` creates pending_approval (tier0_mint)
    // and does NOT mint a reply token!
    let mut events_rx = server.state.events_tx.subscribe();
    let dev_send = mcp_call(
        &client,
        &base_url,
        &dev_token,
        "send_message",
        json!({
            "agent_id": dev_sess.agent_id,
            "session_secret": dev_secret,
            "to": "bob",
            "subject": "Prod check <script>alert(1)</script>",
            "body": "Did migration 0042 finish? <img src=x onerror=alert(1)>"
        }),
    )
    .await;
    assert!(dev_send.get("error").is_none(), "unexpected error: {}", dev_send);
    let sc = &dev_send["result"]["structuredContent"];
    assert_eq!(sc["state"], json!("pending_approval"));
    assert!(sc["reply_token"].is_null());
    let approval_id = sc["approval_id"].as_str().unwrap().to_string();
    let thread_id = sc["thread_id"].as_str().unwrap().to_string();

    // Verify zero rows in reply_tokens before approval
    {
        let conn = Connection::open(&db_path).unwrap();
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM reply_tokens", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 0, "untrusted_dev must not mint reply_tokens before approval");
    }

    // 3. Owner approves tier0_mint -> mints high-entropy token, stores ONLY SHA256(token)
    let approve_resp = client
        .post(format!("{}/v1/control/approvals/{}/approve", base_url, approval_id))
        .bearer_auth(&control_token)
        .json(&json!({ "note": "looks safe" }))
        .send()
        .await
        .unwrap();
    assert_eq!(approve_resp.status().as_u16(), 200);
    let approve_json: Value = approve_resp.json().await.unwrap();
    let raw_token = approve_json["reply_token"].as_str().unwrap().to_string();
    assert!(approve_json["reply_url"]
        .as_str()
        .unwrap()
        .ends_with(&format!("/reply/{}", raw_token)));

    // Verify raw token is NOT stored in SQLite, only SHA256(token)
    {
        let conn = Connection::open(&db_path).unwrap();
        let stored_hash: String = conn
            .query_row("SELECT token_hash FROM reply_tokens LIMIT 1", [], |r| r.get(0))
            .unwrap();
        assert_eq!(stored_hash, sha256_hex(raw_token.as_bytes()));
        assert_ne!(stored_hash, raw_token);
    }

    // 4. Prefetcher-safe GET /reply/:token (call twice -> strictly read-only, never consumes!)
    let missing_get = client
        .get(format!("{}/reply/does-not-exist", base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(missing_get.status().as_u16(), 404);

    let get1 = client
        .get(format!("{}/reply/{}", base_url, raw_token))
        .send()
        .await
        .unwrap();
    assert_eq!(get1.status().as_u16(), 200);
    assert_eq!(
        get1.headers().get("referrer-policy").unwrap().to_str().unwrap(),
        "no-referrer"
    );
    assert_eq!(
        get1.headers().get("content-security-policy").unwrap().to_str().unwrap(),
        "default-src 'none'; form-action 'self'; frame-ancestors 'none'"
    );
    let html1 = get1.text().await.unwrap();
    assert!(!html1.contains("<script>alert(1)</script>"));
    assert!(html1.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(!html1.contains("<img src=x"));
    assert!(html1.contains("&lt;img src=x onerror=alert(1)&gt;"));
    assert!(!html1.contains("name=\"pin\""), "Tailnet-only contact should not render PIN input");

    // Second GET (simulating link prefetcher + real user open) MUST still return 200!
    let get2 = client
        .get(format!("{}/reply/{}", base_url, raw_token))
        .send()
        .await
        .unwrap();
    assert_eq!(get2.status().as_u16(), 200);
    let html2 = get2.text().await.unwrap();
    let csrf_token = extract_hidden_input(&html2, "csrf_token").expect("csrf_token hidden input");

    // 5. POST /reply/:token guards: bad CSRF -> 403; wrong Tailscale-User-Login -> 403 (token unconsumed!)
    let bad_csrf = client
        .post(format!("{}/reply/{}", base_url, raw_token))
        .header("Tailscale-User-Login", "bob@example.com")
        .form(&[("csrf_token", "forged.0.deadbeef"), ("reply", "hi")])
        .send()
        .await
        .unwrap();
    assert_eq!(bad_csrf.status().as_u16(), 403);

    let wrong_user = client
        .post(format!("{}/reply/{}", base_url, raw_token))
        .header("Tailscale-User-Login", "mallory@example.com")
        .form(&[("csrf_token", csrf_token.as_str()), ("reply", "spoofed")])
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_user.status().as_u16(), 403);

    // 6. Valid POST /reply/:token -> 200, atomic consume, tainted=1 + org_peer_human, wakes Alice's agent!
    while events_rx.try_recv().is_ok() {}
    let good_post = client
        .post(format!("{}/reply/{}", base_url, raw_token))
        .header("Tailscale-User-Login", "bob@example.com")
        .form(&[
            ("csrf_token", csrf_token.as_str()),
            ("reply", "Yes, migration 0042 finished at 14:20 UTC with 0 errors."),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(good_post.status().as_u16(), 200);

    // Verify StreamEvent emitted to wake Alice's dev-agent
    let wake_ev = tokio::time::timeout(std::time::Duration::from_secs(2), events_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(wake_ev.event_type, "message.deliverable");
    assert_eq!(wake_ev.target_agent_id.as_deref(), Some("dev-agent"));

    // Second POST MUST fail with 410 Gone (atomic consume) and subsequent GET returns 410 Gone
    let second_post = client
        .post(format!("{}/reply/{}", base_url, raw_token))
        .header("Tailscale-User-Login", "bob@example.com")
        .form(&[("csrf_token", csrf_token.as_str()), ("reply", "duplicate")])
        .send()
        .await
        .unwrap();
    assert_eq!(second_post.status().as_u16(), 410);

    let get_after = client
        .get(format!("{}/reply/{}", base_url, raw_token))
        .send()
        .await
        .unwrap();
    assert_eq!(get_after.status().as_u16(), 410);

    // Verify Alice's agent receives the reply via check_inbox with trust_tier=org_peer_human, tainted=true
    let inbox = mcp_call(
        &client,
        &base_url,
        &dev_token,
        "check_inbox",
        json!({ "agent_id": dev_sess.agent_id, "session_secret": dev_secret }),
    )
    .await;
    let msgs = inbox["result"]["structuredContent"]["messages"]
        .as_array()
        .unwrap();
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0]["trust_tier"], json!("org_peer_human"));
    assert_eq!(msgs[0]["tainted"], json!(true));
    assert!(msgs[0]["framed"]
        .as_str()
        .unwrap()
        .contains("migration 0042 finished"));

    // Verify threads.tainted = 1 in SQLite
    {
        let conn = Connection::open(&db_path).unwrap();
        let t_tainted: i64 = conn
            .query_row(
                "SELECT tainted FROM threads WHERE thread_id = ?1",
                [&thread_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(t_tainted, 1);
    }

    // 7. Untainted privileged_ops mints immediately to PIN-only contact `carol` (non-Tailnet fallback)
    let ops_send = mcp_call(
        &client,
        &base_url,
        &ops_token,
        "send_message",
        json!({
            "agent_id": ops_sess.agent_id,
            "session_secret": ops_secret,
            "to": "carol",
            "body": "Confirm invoice #99?"
        }),
    )
    .await;
    assert_eq!(
        ops_send["result"]["structuredContent"]["state"],
        json!("delivered")
    );
    let carol_token = ops_send["result"]["structuredContent"]["reply_token"]
        .as_str()
        .unwrap()
        .to_string();

    let carol_html = client
        .get(format!("{}/reply/{}", base_url, carol_token))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(carol_html.contains("name=\"pin\""), "PIN-only contact must render PIN input");
    let carol_csrf = extract_hidden_input(&carol_html, "csrf_token").unwrap();

    // Wrong PIN rejected (403) without burning token
    let wrong_pin = client
        .post(format!("{}/reply/{}", base_url, carol_token))
        .form(&[
            ("csrf_token", carol_csrf.as_str()),
            ("pin", "000000"),
            ("reply", "no"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_pin.status().as_u16(), 403);

    // Correct PIN accepted (200) and reply taints privileged_ops when read!
    let ok_pin = client
        .post(format!("{}/reply/{}", base_url, carol_token))
        .form(&[
            ("csrf_token", carol_csrf.as_str()),
            ("pin", carol_pin),
            ("reply", "Confirmed invoice #99"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(ok_pin.status().as_u16(), 200);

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
        json!(true)
    );

    // Now that ops-agent is sticky-tainted, targeting `bob` MUST require tier0_mint approval!
    let tainted_ops_send = mcp_call(
        &client,
        &base_url,
        &ops_token,
        "send_message",
        json!({
            "agent_id": ops_sess.agent_id,
            "session_secret": ops_secret,
            "to": "bob",
            "body": "Second question from tainted ops"
        }),
    )
    .await;
    assert_eq!(
        tainted_ops_send["result"]["structuredContent"]["state"],
        json!("pending_approval")
    );
    assert!(tainted_ops_send["result"]["structuredContent"]["reply_token"].is_null());

    // Hash-chained audit log integrity check passes
    let report = server.state.db.verify_audit(None, None).await.unwrap();
    assert!(report.valid, "audit errors: {:?}", report.errors);
}
