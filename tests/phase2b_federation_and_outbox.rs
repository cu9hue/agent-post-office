use apo::config::{
    ContactEntry, ContactKey, ContactKind, ContactsConfig, HubConfig, NotificationsConfig,
};
use apo::crypto::{format_utc_rfc3339, generate_token, sha256_hex, KeyPair};
use apo::db::models::FederationEnvelope;
use apo::db::Database;
use apo::policy::Tier;
use apo::server::federation::{build_signed_federation_headers, FEDERATION_MEDIA_TYPE};
use apo::server::{start_server, RunningServer, UpsertSessionResponse};
use axum::http::header::DATE;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::IntoResponse;
use axum::routing::post;
use axum::{Json, Router};
use chrono::{Duration, Utc};
use rusqlite::Connection;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;
use tempfile::TempDir;
use tokio::net::TcpListener;

struct HubFixture {
    _tmp: TempDir,
    dir: PathBuf,
    db_path: PathBuf,
    contacts_path: PathBuf,
    control_token: String,
    keypair: KeyPair,
    cfg: HubConfig,
    server: RunningServer,
}

impl HubFixture {
    async fn start(owner: &str, public_authority: &str) -> Self {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().to_path_buf();
        let db_path = dir.join("apo.db");
        let sock_path = dir.join("control.sock");
        let contacts_path = dir.join("contacts.yaml");
        let key_path = dir.join("ed25519.key.json");
        let kp = KeyPair::generate();
        kp.save_to_path(&key_path).unwrap();
        let control_token = generate_token("apo_ctrl");

        let cfg = HubConfig {
            owner: owner.into(),
            public_authority: public_authority.into(),
            bind: "127.0.0.1:0".into(),
            ui_bind: Some("127.0.0.1:0".into()),
            contacts_path: Some(contacts_path.to_string_lossy().into()),
            db_path: db_path.to_string_lossy().into(),
            control_socket: sock_path.to_string_lossy().into(),
            key_path: key_path.to_string_lossy().into(),
            extra_key_paths: Vec::new(),
            control_token_hash: sha256_hex(control_token.as_bytes()),
            checkpoint_path: dir.join("cp.jsonl").to_string_lossy().into(),
            lease_ttl_secs: 300,
            default_msg_ttl_secs: 3600,
            peer_active_window_mins: 120,
            max_hop_count: 3,
            max_turn_count: 30,
            max_mailbox_queue_depth: 100,
            rate_limit_per_min: 100,
            breaker_threshold: 3,
            breaker_open_secs: 30,
            outbox_backoff_base_ms: 1000,
            outbox_max_attempts: 10,
            trusted_proxy_ips: Vec::new(),
            trust_loopback_tailscale_proxy: false,
            notifications: NotificationsConfig::default(),
            discovery: Default::default(),
            audit: Default::default(),
            control_cors: Default::default(),
        };
        cfg.save(&dir.join("hub.toml")).unwrap();
        let db = Database::open(&db_path).unwrap();
        let server = start_server(cfg.clone(), db, kp.clone()).await.unwrap();
        server.state.configure_outbox_tuning(3, 1, 50);

        Self {
            _tmp: tmp,
            dir,
            db_path,
            contacts_path,
            control_token,
            keypair: kp,
            cfg,
            server,
        }
    }

    fn base_url(&self) -> String {
        format!("http://{}", self.server.http_addr)
    }

    fn add_federated_contact(&self, contact_id: &str, endpoint: &str, authority: &str, kp: &KeyPair, valid_until: Option<String>) {
        let mut cfg = ContactsConfig::load(&self.contacts_path).unwrap_or_default();
        cfg.contacts.insert(
            contact_id.into(),
            ContactEntry {
                contact_id: Some(contact_id.into()),
                kind: Some(ContactKind::Federated),
                display_name: Some(contact_id.into()),
                endpoint: Some(endpoint.into()),
                public_authority: Some(authority.into()),
                trust_tier: Some("org_peer".into()),
                keys: vec![ContactKey {
                    kid: kp.kid.clone(),
                    public_key: kp.public_hex(),
                    valid_until,
                }],
                ..Default::default()
            },
        );
        cfg.save(&self.contacts_path).unwrap();
    }
}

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
async fn federation_ed25519_preauth_nonces_clock_skew_idempotency_and_reconciliation() {
    let alice = HubFixture::start("alice", "post.alice.ts.net:443").await;
    let bob = HubFixture::start("bob", "Post.Bob.TS.NET:443").await;
    let charlie_kp = KeyPair::generate();

    // Wire Alice <-> Bob using canonical public_authority (different from 127.0.0.1:<port> Host!)
    alice.add_federated_contact("bob", &bob.base_url(), "post.bob.ts.net", &bob.keypair, None);
    bob.add_federated_contact("alice", &alice.base_url(), "post.alice.ts.net", &alice.keypair, None);
    bob.add_federated_contact("charlie", "https://post.charlie.ts.net", "post.charlie.ts.net", &charlie_kp, None);

    let client = reqwest::Client::new();
    let bob_inbox_url = format!("{}/v1/federation/inbox", bob.base_url());

    // 1. Pre-auth 64 KiB body limit rejected BEFORE JSON parsing or crypto (413)
    let oversized = vec![b'x'; 65 * 1024];
    let r_big = client
        .post(&bob_inbox_url)
        .header("content-type", FEDERATION_MEDIA_TYPE)
        .body(oversized)
        .send()
        .await
        .unwrap();
    assert_eq!(r_big.status().as_u16(), 413);

    // 2. Invalid Ed25519 signature rejected with 401 BEFORE touching SQLite `nonces`!
    let env = FederationEnvelope {
        protocol_version: "1".into(),
        remote_msg_id: "rm_001".into(),
        remote_thread_id: None,
        in_reply_to_remote_id: None,
        trace_id: None,
        from_addr: "ops@alice".into(),
        to_addr: "inbox@bob".into(),
        kind: "message".into(),
        handler_name: None,
        subject: Some("Hello Bob".into()),
        body: Some("Can you check prod?".into()),
        structured_params: None,
        proposal: None,
        hop_count: 0,
        ttl_seconds: Some(3600),
    };
    let raw_body = serde_json::to_vec(&env).unwrap();

    let bad_sig_headers = build_signed_federation_headers(
        &alice.keypair,
        "alice",
        "POST",
        "post.bob.ts.net",
        "/v1/federation/inbox",
        &bob.keypair.pubkey_fingerprint(),
        FEDERATION_MEDIA_TYPE,
        &raw_body,
        None,
        Some("nonce-bad-sig-1".into()),
    );
    let mut req_bad = client
        .post(&bob_inbox_url)
        .header("content-type", FEDERATION_MEDIA_TYPE)
        .body(raw_body.clone());
    for (k, v) in bad_sig_headers {
        if k == "X-APO-Signature" {
            req_bad = req_bad.header(k, "00".repeat(64));
        } else {
            req_bad = req_bad.header(k, v);
        }
    }
    let r_bad = req_bad.send().await.unwrap();
    assert_eq!(r_bad.status().as_u16(), 401);

    // Verify SQLite `nonces` table was NOT touched by invalid signature!
    {
        let conn = Connection::open(&bob.db_path).unwrap();
        let n_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM nonces", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n_count, 0, "invalid signature must NEVER insert into SQLite nonces");
    }

    // 3. Clock skew (>60s) returns 401 with `error: "clock_skew"` AND authoritative RFC 7231 `Date` header
    let skewed_ts = format_utc_rfc3339(Utc::now() - Duration::seconds(180));
    let skew_headers = build_signed_federation_headers(
        &alice.keypair,
        "alice",
        "POST",
        "post.bob.ts.net",
        "/v1/federation/inbox",
        &bob.keypair.pubkey_fingerprint(),
        FEDERATION_MEDIA_TYPE,
        &raw_body,
        Some(skewed_ts),
        Some("nonce-skew-1".into()),
    );
    let mut req_skew = client
        .post(&bob_inbox_url)
        .header("content-type", FEDERATION_MEDIA_TYPE)
        .body(raw_body.clone());
    for (k, v) in skew_headers {
        req_skew = req_skew.header(k, v);
    }
    let r_skew = req_skew.send().await.unwrap();
    assert_eq!(r_skew.status().as_u16(), 401);
    let date_hdr = r_skew
        .headers()
        .get(DATE)
        .expect("401 clock_skew must include authoritative RFC 7231 Date header")
        .to_str()
        .unwrap()
        .to_string();
    assert!(httpdate::parse_http_date(&date_hdr).is_ok());
    let skew_body: Value = r_skew.json().await.unwrap();
    assert_eq!(skew_body["error"], json!("clock_skew"));

    // 4. Valid canonical Ed25519 POST succeeds even with proxy-rewritten Host (`127.0.0.1:<port>`)!
    let good_nonce = "nonce-valid-1".to_string();
    let good_ts = format_utc_rfc3339(Utc::now());
    let good_headers = build_signed_federation_headers(
        &alice.keypair,
        "alice",
        "POST",
        "post.bob.ts.net",
        "/v1/federation/inbox",
        &bob.keypair.pubkey_fingerprint(),
        FEDERATION_MEDIA_TYPE,
        &raw_body,
        Some(good_ts.clone()),
        Some(good_nonce.clone()),
    );
    let mut req_ok = client
        .post(&bob_inbox_url)
        .header("content-type", FEDERATION_MEDIA_TYPE)
        .body(raw_body.clone());
    for (k, v) in &good_headers {
        req_ok = req_ok.header(*k, v);
    }
    let r_ok = req_ok.send().await.unwrap();
    assert_eq!(r_ok.status().as_u16(), 200);
    let ok_json: Value = r_ok.json().await.unwrap();
    let bob_task_id = ok_json["task_id"].as_str().unwrap().to_string();
    assert_eq!(ok_json["state"], json!("pending_approval"));
    assert_eq!(ok_json["duplicate"], json!(false));

    // 5. Replay nonce rejected with 401 (`replay_nonce`)
    let mut req_replay = client
        .post(&bob_inbox_url)
        .header("content-type", FEDERATION_MEDIA_TYPE)
        .body(raw_body.clone());
    for (k, v) in &good_headers {
        req_replay = req_replay.header(*k, v);
    }
    let r_replay = req_replay.send().await.unwrap();
    assert_eq!(r_replay.status().as_u16(), 401);
    let replay_json: Value = r_replay.json().await.unwrap();
    assert_eq!(replay_json["error"], json!("replay_nonce"));

    // 6. Duplicate (origin_owner, remote_msg_id) with a FRESH nonce returns idempotent 200 without duplicating approvals!
    let dup_headers = build_signed_federation_headers(
        &alice.keypair,
        "alice",
        "POST",
        "post.bob.ts.net",
        "/v1/federation/inbox",
        &bob.keypair.pubkey_fingerprint(),
        FEDERATION_MEDIA_TYPE,
        &raw_body,
        None,
        None,
    );
    let mut req_dup = client
        .post(&bob_inbox_url)
        .header("content-type", FEDERATION_MEDIA_TYPE)
        .body(raw_body.clone());
    for (k, v) in dup_headers {
        req_dup = req_dup.header(k, v);
    }
    let r_dup = req_dup.send().await.unwrap();
    assert_eq!(r_dup.status().as_u16(), 200);
    let dup_json: Value = r_dup.json().await.unwrap();
    assert_eq!(dup_json["task_id"], json!(bob_task_id));
    assert_eq!(dup_json["duplicate"], json!(true));
    assert_eq!(bob.server.state.db.list_approvals(None, None, None).await.unwrap().len(), 1);

    // 7. Sender-scoped reconciliation `GET /v1/federation/tasks/:remote_msg_id`
    let task_path = "/v1/federation/tasks/rm_001";
    let alice_get_hdrs = build_signed_federation_headers(
        &alice.keypair,
        "alice",
        "GET",
        "post.bob.ts.net",
        task_path,
        &bob.keypair.pubkey_fingerprint(),
        "",
        b"",
        None,
        None,
    );
    let mut req_alice_get = client.get(format!("{}{}", bob.base_url(), task_path));
    for (k, v) in alice_get_hdrs {
        req_alice_get = req_alice_get.header(k, v);
    }
    let r_alice_get = req_alice_get.send().await.unwrap();
    assert_eq!(r_alice_get.status().as_u16(), 200);
    let task_json: Value = r_alice_get.json().await.unwrap();
    assert_eq!(task_json["task_id"], json!(bob_task_id));
    assert_eq!(task_json["state"], json!("pending_approval"));

    // Foreign contact Charlie querying Alice's `rm_001` gets uniform 404!
    let charlie_get_hdrs = build_signed_federation_headers(
        &charlie_kp,
        "charlie",
        "GET",
        "post.bob.ts.net",
        task_path,
        &bob.keypair.pubkey_fingerprint(),
        "",
        b"",
        None,
        None,
    );
    let mut req_charlie_get = client.get(format!("{}{}", bob.base_url(), task_path));
    for (k, v) in charlie_get_hdrs {
        req_charlie_get = req_charlie_get.header(k, v);
    }
    let r_charlie_get = req_charlie_get.send().await.unwrap();
    assert_eq!(r_charlie_get.status().as_u16(), 404);

    // Expired key `valid_until` rejected with 401
    let past_expiry = format_utc_rfc3339(Utc::now() - Duration::hours(1));
    bob.add_federated_contact(
        "expired_peer",
        "https://expired.ts.net",
        "expired.ts.net",
        &charlie_kp,
        Some(past_expiry),
    );
    let exp_hdrs = build_signed_federation_headers(
        &charlie_kp,
        "expired_peer",
        "GET",
        "post.bob.ts.net",
        task_path,
        &bob.keypair.pubkey_fingerprint(),
        "",
        b"",
        None,
        None,
    );
    let mut req_exp = client.get(format!("{}{}", bob.base_url(), task_path));
    for (k, v) in exp_hdrs {
        req_exp = req_exp.header(k, v);
    }
    assert_eq!(req_exp.send().await.unwrap().status().as_u16(), 401);
}

#[tokio::test]
async fn outbox_restart_recovery_clock_skew_retry_halt_deferral_expiry_and_circuit_breaker() {
    let alice = HubFixture::start("alice", "post.alice.ts.net").await;
    let mut bob = HubFixture::start("bob", "post.bob.ts.net").await;

    let (_ops_host, ops_token) = alice
        .server
        .state
        .db
        .enroll_host_sync("alice-ops", Tier::PrivilegedOps, None, "alice")
        .unwrap();

    let client = reqwest::Client::new();
    let ops_sess: UpsertSessionResponse = client
        .post(format!("{}/v1/host/sessions/upsert", alice.base_url()))
        .bearer_auth(&ops_token)
        .json(&json!({
            "runtime": "claude",
            "runtime_sess_id": "ops-fed",
            "preferred_agent_id": "alice-ops"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ops_secret = ops_sess.session_secret.clone().unwrap();

    // 1. Outbox retries on 401 clock_skew with a FRESH nonce and delivers on attempt 2!
    let mock_kp = KeyPair::generate();
    let attempts = Arc::new(AtomicUsize::new(0));
    let seen_nonces: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let att_clone = attempts.clone();
    let nonces_clone = seen_nonces.clone();

    let mock_router = Router::new().route(
        "/v1/federation/inbox",
        post(move |headers: HeaderMap| {
            let att = att_clone.clone();
            let sn = nonces_clone.clone();
            async move {
                if let Some(n) = headers.get("x-apo-nonce").and_then(|v| v.to_str().ok()) {
                    sn.lock().unwrap().push(n.to_string());
                }
                let n = att.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    let mut resp = (
                        StatusCode::UNAUTHORIZED,
                        Json(json!({ "error": "clock_skew" })),
                    )
                        .into_response();
                    let date_val = httpdate::fmt_http_date(SystemTime::now());
                    resp.headers_mut()
                        .insert(DATE, HeaderValue::from_str(&date_val).unwrap());
                    resp
                } else {
                    (
                        StatusCode::OK,
                        Json(json!({ "task_id": "mock_ok", "state": "pending_approval" })),
                    )
                        .into_response()
                }
            }
        }),
    );
    let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(mock_listener, mock_router).await;
    });

    alice.add_federated_contact(
        "skew_peer",
        &format!("http://{}", mock_addr),
        "post.skew.ts.net",
        &mock_kp,
        None,
    );

    let send_skew = mcp_call(
        &client,
        &alice.base_url(),
        &ops_token,
        "send_message",
        json!({
            "agent_id": ops_sess.agent_id,
            "session_secret": ops_secret,
            "to": "inbox@skew_peer",
            "body": "retry across clock skew"
        }),
    )
    .await;
    assert!(send_skew.get("error").is_none());
    let skew_obx_id = send_skew["result"]["structuredContent"]["outbox_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Poll until delivered
    let mut delivered = false;
    for _ in 0..40 {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let items = alice.server.state.db.list_outbox(None, None, None).await.unwrap();
        if let Some(it) = items.iter().find(|i| i.id == skew_obx_id) {
            if it.status == "delivered" {
                delivered = true;
                break;
            }
        }
    }
    assert!(delivered, "outbox should retry 401 clock_skew and deliver on attempt 2");
    let nonces = seen_nonces.lock().unwrap().clone();
    assert!(nonces.len() >= 2);
    assert_ne!(nonces[0], nonces[1], "every outbox retry MUST re-sign with a fresh X-APO-Nonce");

    // 2. Halt deferral (NEVER DLQ!) + Resume delivery + Bob restart recovery (dynamic contacts.yaml endpoint!)
    alice.add_federated_contact("bob", &bob.base_url(), "post.bob.ts.net", &bob.keypair, None);
    bob.add_federated_contact("alice", &alice.base_url(), "post.alice.ts.net", &alice.keypair, None);

    // Halt contact:bob BEFORE sending
    let halt_resp = client
        .post(format!("{}/v1/control/halts", alice.base_url()))
        .bearer_auth(&alice.control_token)
        .json(&json!({ "scope": "contact:bob", "reason": "maintenance" }))
        .send()
        .await
        .unwrap();
    assert_eq!(halt_resp.status().as_u16(), 200);

    // Direct send while halted is rejected at MCP layer; instead remove halt, test outbox deferral while Bob is down -> halt -> resume!
    let _ = client
        .delete(format!("{}/v1/control/halts/contact%3Abob", alice.base_url()))
        .bearer_auth(&alice.control_token)
        .send()
        .await
        .unwrap();

    // Shut Bob down BEFORE Alice sends!
    let bob_db_path = bob.db_path.clone();
    let bob_cfg = bob.cfg.clone();
    let bob_kp = bob.keypair.clone();
    bob.server.shutdown();
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    let send_bob = mcp_call(
        &client,
        &alice.base_url(),
        &ops_token,
        "send_message",
        json!({
            "agent_id": ops_sess.agent_id,
            "session_secret": ops_secret,
            "to": "inbox@bob",
            "body": "deliver after bob restarts"
        }),
    )
    .await;
    assert!(send_bob.get("error").is_none());
    let bob_obx_id = send_bob["result"]["structuredContent"]["outbox_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Wait for breaker to trip after consecutive connection failures to down Bob
    let mut breaker_opened = false;
    for _ in 0..40 {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        if let Some(cb) = alice
            .server
            .state
            .db
            .get_circuit_breaker("bob".into())
            .await
            .unwrap()
        {
            if cb.state == "open" {
                breaker_opened = true;
                break;
            }
        }
    }
    assert!(breaker_opened, "consecutive connection failures must trip persisted circuit_breakers to 'open'");

    // Set halt while row is pending -> MUST remain 'pending' (NEVER 'dlq')!
    let _ = client
        .post(format!("{}/v1/control/halts", alice.base_url()))
        .bearer_auth(&alice.control_token)
        .json(&json!({ "scope": "contact:bob", "reason": "pause" }))
        .send()
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let items_halted = alice.server.state.db.list_outbox(None, None, None).await.unwrap();
    let bob_item = items_halted.iter().find(|i| i.id == bob_obx_id).unwrap();
    assert_eq!(bob_item.status, "pending", "halted outbox row must be deferred, NEVER moved to dlq");

    // Restart Bob on a NEW ephemeral port and update Alice's contacts.yaml (testing dynamic endpoint resolution!)
    let bob_db_restarted = Database::open(&bob_db_path).unwrap();
    let bob_restarted = start_server(bob_cfg, bob_db_restarted, bob_kp.clone())
        .await
        .unwrap();
    alice.add_federated_contact(
        "bob",
        &format!("http://{}", bob_restarted.http_addr),
        "post.bob.ts.net",
        &bob_kp,
        None,
    );

    // Resume contact:bob -> breaker transitions open -> half_open -> closed and message delivers!
    let _ = client
        .delete(format!("{}/v1/control/halts/contact%3Abob", alice.base_url()))
        .bearer_auth(&alice.control_token)
        .send()
        .await
        .unwrap();

    let mut bob_delivered = false;
    for _ in 0..50 {
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        let items = alice.server.state.db.list_outbox(None, None, None).await.unwrap();
        if let Some(it) = items.iter().find(|i| i.id == bob_obx_id) {
            if it.status == "delivered" {
                bob_delivered = true;
                break;
            }
        }
    }
    assert!(bob_delivered, "outbox must deliver after Bob restarts and halt resumes");

    // Breaker MUST now be back to 'closed' with failures == 0!
    let cb_after = alice
        .server
        .state
        .db
        .get_circuit_breaker("bob".into())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(cb_after.state, "closed");
    assert_eq!(cb_after.failures, 0);

    // Bob must have received the message as a pending human_qa approval!
    let bob_approvals = bob_restarted
        .state
        .db
        .list_approvals(Some("pending".into()), None, None)
        .await
        .unwrap();
    assert_eq!(bob_approvals.len(), 1);
    assert_eq!(bob_approvals[0].message.body.as_deref(), Some("deliver after bob restarts"));

    // 3. Contact CLI commands (`apo contact export`, `apo contact add --from-card`, `apo contact list`)
    let bin = env!("CARGO_BIN_EXE_apo");
    let export_out = Command::new(bin)
        .args([
            "contact",
            "export",
            "--data-dir",
            alice.dir.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert!(export_out.status.success(), "stderr: {}", String::from_utf8_lossy(&export_out.stderr));
    let card_path = alice.dir.join("alice-card.json");
    std::fs::write(&card_path, &export_out.stdout).unwrap();

    let add_out = Command::new(bin)
        .args([
            "contact",
            "add",
            "alice_imported",
            "--data-dir",
            bob.dir.to_str().unwrap(),
            "--from-card",
            card_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(add_out.status.success(), "stderr: {}", String::from_utf8_lossy(&add_out.stderr));

    let list_out = Command::new(bin)
        .args([
            "contact",
            "list",
            "--data-dir",
            bob.dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(list_out.status.success());
    let list_val: Value = serde_json::from_slice(&list_out.stdout).unwrap();
    assert!(list_val.get("alice_imported").is_some());
}
