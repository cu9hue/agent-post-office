use apo::config::{
    AuditMirrorConfig, ContactEntry, ContactKey, ContactKind, ContactsConfig, ControlCorsConfig,
    DiscoveryConfig, FastLaneHandlerConfig, HubConfig, NotificationsConfig,
};
use apo::crypto::{
    federation_signing_preimage, generate_id, generate_token, normalize_public_authority,
    sha256_hex, verify_ed25519, AuditCheckpoint, KeyPair,
};
use apo::db::Database;
use apo::policy::Tier;
use apo::server::audit_mirror::validate_mirror_webhook_url;
use apo::server::federation::build_signed_federation_headers;
use apo::server::{start_server, UpsertSessionResponse};
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use axum::Router;
use rusqlite::Connection;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};
use tempfile::TempDir;
use tokio::net::TcpListener;

fn make_phase3_hub_config(
    dir: &Path,
    owner: &str,
    authority: &str,
    ctrl_token: &str,
    discovery: DiscoveryConfig,
    audit: AuditMirrorConfig,
    control_cors: ControlCorsConfig,
) -> HubConfig {
    HubConfig {
        owner: owner.into(),
        public_authority: authority.into(),
        bind: "127.0.0.1:0".into(),
        ui_bind: Some("127.0.0.1:0".into()),
        contacts_path: Some(dir.join("contacts.yaml").to_string_lossy().into()),
        db_path: dir.join("apo.db").to_string_lossy().into(),
        control_socket: dir.join("control.sock").to_string_lossy().into(),
        key_path: dir.join("ed25519.key.json").to_string_lossy().into(),
        extra_key_paths: Vec::new(),
        control_token_hash: sha256_hex(ctrl_token.as_bytes()),
        checkpoint_path: dir.join("audit-checkpoints.jsonl").to_string_lossy().into(),
        lease_ttl_secs: 300,
        default_msg_ttl_secs: 3600,
        peer_active_window_mins: 120,
        max_hop_count: 3,
        max_turn_count: 30,
        max_mailbox_queue_depth: 100,
        rate_limit_per_min: 120,
        breaker_threshold: 3,
        breaker_open_secs: 30,
        outbox_backoff_base_ms: 1000,
        outbox_max_attempts: 10,
        trusted_proxy_ips: Vec::new(),
        trust_loopback_tailscale_proxy: false,
        notifications: NotificationsConfig::default(),
        discovery,
        audit,
        control_cors,
    }
}

fn sample_handler(cmd: &str, name: &str, desc: &str, public: bool) -> FastLaneHandlerConfig {
    FastLaneHandlerConfig {
        command: cmd.into(),
        args: vec![],
        env_allowlist: vec!["PATH".into()],
        env: BTreeMap::new(),
        input_schema: json!({
            "type": "object",
            "required": ["id"],
            "additionalProperties": false,
            "properties": { "id": { "type": "string" } }
        }),
        output_schema: json!({
            "type": "object",
            "required": ["ok"],
            "additionalProperties": false,
            "properties": { "ok": { "type": "boolean" } }
        }),
        timeout_seconds: 5,
        max_concurrency: 2,
        max_stdout_bytes: 16 * 1024,
        rlimit_as_bytes: None,
        rlimit_nproc: None,
        name: Some(name.into()),
        description: Some(desc.into()),
        public,
    }
}

async fn mcp_call(
    client: &reqwest::Client,
    base_url: &str,
    host_token: &str,
    tool: &str,
    arguments: Value,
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
                "arguments": arguments
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap()
}

// =============================================================================
// 1. A2A Agent Card (`/.well-known/agent.json`) — Default-Deny & Contact-Scoped
// =============================================================================

#[tokio::test]
async fn a2a_agent_card_default_deny_contact_scoped_and_public_opt_in() {
    let tmp = TempDir::new().unwrap();
    let dir_private = tmp.path().join("hub_private");
    std::fs::create_dir_all(&dir_private).unwrap();

    let hub_kp = KeyPair::generate();
    let extra_kp = KeyPair::generate();
    let bob_kp = KeyPair::generate();
    let carol_kp = KeyPair::generate();
    let stranger_kp = KeyPair::generate();

    hub_kp.save_to_path(&dir_private.join("ed25519.key.json")).unwrap();
    let extra_key_path = dir_private.join("ed25519.rotated.key.json");
    extra_kp.save_to_path(&extra_key_path).unwrap();

    let ctrl_token = generate_token("apo_ctrl");
    let mut cfg = make_phase3_hub_config(
        &dir_private,
        "alice",
        "post.alice.ts.net",
        &ctrl_token,
        DiscoveryConfig {
            public_agent_card: false,
            name: Some("Alice Post Office".into()),
            description: Some("Scoped Fast Lane checks".into()),
        },
        AuditMirrorConfig::default(),
        ControlCorsConfig::default(),
    );
    cfg.extra_key_paths.push(extra_key_path.to_string_lossy().into());

    let mut contacts = ContactsConfig::default();
    contacts.contacts.insert(
        "bob".into(),
        ContactEntry {
            contact_id: Some("bob".into()),
            kind: Some(ContactKind::Federated),
            endpoint: Some("https://post.bob.ts.net".into()),
            public_authority: Some("post.bob.ts.net".into()),
            keys: vec![ContactKey {
                kid: bob_kp.kid.clone(),
                public_key: bob_kp.public_hex(),
                valid_until: None,
            }],
            allowed_inbound_fast_lane_handlers: vec!["check_migration".into()],
            ..Default::default()
        },
    );
    contacts.contacts.insert(
        "carol".into(),
        ContactEntry {
            contact_id: Some("carol".into()),
            kind: Some(ContactKind::Federated),
            endpoint: Some("https://post.carol.ts.net".into()),
            public_authority: Some("post.carol.ts.net".into()),
            keys: vec![ContactKey {
                kid: carol_kp.kid.clone(),
                public_key: carol_kp.public_hex(),
                valid_until: None,
            }],
            allowed_inbound_fast_lane_handlers: vec!["check_billing".into()],
            ..Default::default()
        },
    );
    contacts.fast_lane_handlers.insert(
        "check_migration".into(),
        sample_handler(
            "/opt/internal/secret_migration.sh",
            "Check Migration",
            "Verify DB migration status",
            false,
        ),
    );
    contacts.fast_lane_handlers.insert(
        "check_billing".into(),
        sample_handler(
            "/opt/internal/secret_billing.sh",
            "Check Billing",
            "Check invoice ledger",
            false,
        ),
    );
    contacts.fast_lane_handlers.insert(
        "public_ping".into(),
        sample_handler(
            "/opt/internal/ping.sh",
            "Public Ping",
            "Read-only liveness probe",
            true,
        ),
    );
    contacts.save(&dir_private.join("contacts.yaml")).unwrap();

    let db = Database::open(&dir_private.join("apo.db")).unwrap();
    // Register an internal session to verify internal agent_ids NEVER leak in Agent Cards!
    let (host, _) = db
        .enroll_host_sync("alice-mbp", Tier::UntrustedDev, None, "alice")
        .unwrap();
    let _ = db
        .upsert_session(
            host,
            "claude".into(),
            "sess-internal".into(),
            Some("/Users/alice/secret-repo".into()),
            Some("feat/top-secret".into()),
            Some("internal-secret-agent".into()),
            false,
        )
        .await
        .unwrap();

    let srv = start_server(cfg.clone(), db, hub_kp.clone()).await.unwrap();
    let client = reqwest::Client::new();
    let card_url = format!("http://{}/.well-known/agent.json", srv.http_addr);

    // 1. Default-deny: unsigned GET MUST be rejected (401/403)
    let r_unsigned = client.get(&card_url).send().await.unwrap();
    assert!(
        r_unsigned.status() == StatusCode::UNAUTHORIZED
            || r_unsigned.status() == StatusCode::FORBIDDEN,
        "default-deny agent card must reject unsigned caller, got {}",
        r_unsigned.status()
    );

    // 2. Unknown caller with valid signature format MUST be rejected
    let stranger_hdrs = build_signed_federation_headers(
        &stranger_kp,
        "stranger",
        "GET",
        "post.alice.ts.net",
        "/.well-known/agent.json",
        &hub_kp.pubkey_fingerprint(),
        "",
        b"",
        None,
        None,
    );
    let mut req = client.get(&card_url);
    for (k, v) in stranger_hdrs {
        req = req.header(k, v);
    }
    let r_stranger = req.send().await.unwrap();
    assert_eq!(r_stranger.status(), StatusCode::UNAUTHORIZED);

    // 3. Signed GET from allowlisted Bob returns ONLY `check_migration` (zero internal IDs/commands!)
    let bob_hdrs = build_signed_federation_headers(
        &bob_kp,
        "bob",
        "GET",
        "post.alice.ts.net",
        "/.well-known/agent.json",
        &hub_kp.pubkey_fingerprint(),
        "",
        b"",
        None,
        None,
    );
    let mut req = client.get(&card_url);
    for (k, v) in bob_hdrs {
        req = req.header(k, v);
    }
    let r_bob = req.send().await.unwrap();
    assert_eq!(r_bob.status(), StatusCode::OK);
    let bob_text = r_bob.text().await.unwrap();
    assert!(
        !bob_text.contains("internal-secret-agent"),
        "agent card must NEVER leak internal agent IDs: {}",
        bob_text
    );
    assert!(
        !bob_text.contains("secret_migration.sh"),
        "agent card must NEVER leak internal script paths: {}",
        bob_text
    );
    let bob_card: Value = serde_json::from_str(&bob_text).unwrap();
    assert_eq!(bob_card["name"], "Alice Post Office");
    assert_eq!(bob_card["url"], "https://post.alice.ts.net");
    assert_eq!(bob_card["authentication"]["scheme"], "apo-v1");
    let keys = bob_card["authentication"]["keys"].as_array().unwrap();
    assert_eq!(keys.len(), 2, "must expose both primary and rotated active keys");
    let bob_skills = bob_card["skills"].as_array().unwrap();
    assert_eq!(bob_skills.len(), 1);
    assert_eq!(bob_skills[0]["id"], "check_migration");
    assert_eq!(bob_skills[0]["name"], "Check Migration");
    assert!(bob_skills[0]["inputSchema"]["properties"]["id"].is_object());
    assert!(bob_skills[0]["outputSchema"]["properties"]["ok"].is_object());

    // 4. Signed GET from Carol returns ONLY `check_billing`
    let carol_hdrs = build_signed_federation_headers(
        &carol_kp,
        "carol",
        "GET",
        "post.alice.ts.net",
        "/.well-known/agent.json",
        &extra_kp.pubkey_fingerprint(),
        "",
        b"",
        None,
        None,
    );
    let mut req = client.get(&card_url);
    for (k, v) in carol_hdrs {
        req = req.header(k, v);
    }
    let r_carol = req.send().await.unwrap();
    assert_eq!(r_carol.status(), StatusCode::OK);
    let carol_card: Value = r_carol.json().await.unwrap();
    let carol_skills = carol_card["skills"].as_array().unwrap();
    assert_eq!(carol_skills.len(), 1);
    assert_eq!(carol_skills[0]["id"], "check_billing");

    // 5. Explicit opt-in `discovery.public_agent_card = true`:
    //    Unsigned caller gets ONLY `public: true` handler (`public_ping`), never private handlers!
    let dir_public = tmp.path().join("hub_public");
    std::fs::create_dir_all(&dir_public).unwrap();
    hub_kp.save_to_path(&dir_public.join("ed25519.key.json")).unwrap();
    contacts.save(&dir_public.join("contacts.yaml")).unwrap();
    let pub_cfg = make_phase3_hub_config(
        &dir_public,
        "alice",
        "post.alice.ts.net",
        &ctrl_token,
        DiscoveryConfig {
            public_agent_card: true,
            name: None,
            description: None,
        },
        AuditMirrorConfig::default(),
        ControlCorsConfig::default(),
    );
    let pub_db = Database::open(&dir_public.join("apo.db")).unwrap();
    let pub_srv = start_server(pub_cfg, pub_db, hub_kp.clone()).await.unwrap();
    let pub_url = format!("http://{}/.well-known/agent.json", pub_srv.http_addr);

    let r_pub = client.get(&pub_url).send().await.unwrap();
    assert_eq!(r_pub.status(), StatusCode::OK);
    let pub_card: Value = r_pub.json().await.unwrap();
    let pub_skills = pub_card["skills"].as_array().unwrap();
    assert_eq!(pub_skills.len(), 1, "unsigned public card must expose ONLY public: true handlers");
    assert_eq!(pub_skills[0]["id"], "public_ping");

    // Bad signature when auth headers are present must still fail closed (401), never downgrade!
    let r_bad_sig = client
        .get(&pub_url)
        .header("X-APO-Sender", "bob")
        .header("X-APO-Key-Id", &bob_kp.kid)
        .header("X-APO-Timestamp", chrono::Utc::now().to_rfc3339())
        .header("X-APO-Nonce", "bad-nonce-1")
        .header("X-APO-Signature", "00".repeat(64))
        .send()
        .await
        .unwrap();
    assert_eq!(r_bad_sig.status(), StatusCode::UNAUTHORIZED);
}

// =============================================================================
// 2. Off-Box Signed Audit Checkpoint Mirroring (File + SSRF-Safe Signed Webhook + Verify)
// =============================================================================

#[derive(Clone)]
struct ReceivedWebhook {
    headers: BTreeMap<String, String>,
    raw_body: Vec<u8>,
}

#[tokio::test]
async fn offbox_audit_checkpoint_mirror_file_webhook_ssrf_and_verify_cli() {
    // 1. SSRF validation for mirror_webhook_url
    assert!(validate_mirror_webhook_url("http://169.254.169.254/latest/meta-data").is_err());
    assert!(validate_mirror_webhook_url("https://169.254.169.254/checkpoints").is_err());
    assert!(validate_mirror_webhook_url("http://[::ffff:169.254.169.254]/checkpoints").is_err());
    assert!(validate_mirror_webhook_url("https://[fe80::1]/checkpoints").is_err());
    assert!(validate_mirror_webhook_url("https://[fd00:ec2::254]/checkpoints").is_err());
    assert!(validate_mirror_webhook_url("https://metadata.google.internal/checkpoints").is_err());
    assert!(validate_mirror_webhook_url("https://vault.internal/checkpoints").is_err());
    assert!(validate_mirror_webhook_url("file:///etc/passwd").is_err());
    assert!(validate_mirror_webhook_url("http://audit.example.com/checkpoints").is_err());
    assert!(validate_mirror_webhook_url("https://audit.example.com/checkpoints").is_ok());
    assert!(validate_mirror_webhook_url("http://127.0.0.1:18080/checkpoints").is_ok());

    // 2. Start local checkpoint mirror webhook receiver
    let received: Arc<Mutex<Vec<ReceivedWebhook>>> = Arc::new(Mutex::new(Vec::new()));
    let receiver_app = Router::new()
        .route(
            "/audit/checkpoints",
            post(
                |State(store): State<Arc<Mutex<Vec<ReceivedWebhook>>>>,
                 headers: HeaderMap,
                 body: Bytes| async move {
                    let mut map = BTreeMap::new();
                    for (k, v) in headers.iter() {
                        if let Ok(s) = v.to_str() {
                            map.insert(k.as_str().to_ascii_lowercase(), s.to_string());
                        }
                    }
                    store.lock().unwrap().push(ReceivedWebhook {
                        headers: map,
                        raw_body: body.to_vec(),
                    });
                    StatusCode::OK
                },
            ),
        )
        .with_state(received.clone());

    let wh_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let wh_addr = wh_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(wh_listener, receiver_app).await;
    });

    // 3. Stand up hub with both `mirror_file` and `mirror_webhook_url` configured
    let tmp = TempDir::new().unwrap();
    let hub_dir = tmp.path().join("hub");
    let offbox_dir = tmp.path().join("offbox-mirror");
    std::fs::create_dir_all(&hub_dir).unwrap();
    std::fs::create_dir_all(&offbox_dir).unwrap();
    let mirror_file = offbox_dir.join("mirror-checkpoints.jsonl");
    let webhook_url = format!("http://{}/audit/checkpoints", wh_addr);

    let kp = KeyPair::generate();
    kp.save_to_path(&hub_dir.join("ed25519.key.json")).unwrap();
    let ctrl_token = generate_token("apo_ctrl");
    let cfg = make_phase3_hub_config(
        &hub_dir,
        "alice",
        "post.alice.ts.net",
        &ctrl_token,
        DiscoveryConfig::default(),
        AuditMirrorConfig {
            mirror_file: Some(mirror_file.to_string_lossy().into()),
            mirror_webhook_url: Some(webhook_url),
            mirror_webhook_recipient_fp: None,
            allow_private_webhook_ips: false,
        },
        ControlCorsConfig::default(),
    );
    cfg.save(&hub_dir.join("hub.toml")).unwrap();

    let db = Database::open(&hub_dir.join("apo.db")).unwrap();
    for i in 1..=3 {
        db.append_audit_sync(
            &generate_id("trc"),
            "test.audit_mirror",
            "alice",
            &format!(r#"{{"n":{}}}"#, i),
        )
        .unwrap();
    }

    let srv = start_server(cfg.clone(), db.clone(), kp.clone()).await.unwrap();
    let cp = srv.state.sync_audit_checkpoint().await.unwrap().unwrap();
    assert_eq!(cp.seq, 3);
    assert!(mirror_file.exists(), "off-box mirror_file must be written atomically");

    // Wait briefly for non-blocking webhook mirror delivery
    let mut delivered = None;
    for _ in 0..40 {
        if let Some(first) = received.lock().unwrap().first().cloned() {
            delivered = Some(first);
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    let wh_msg = delivered.expect("mirror_webhook_url must receive signed checkpoint POST");
    assert_eq!(
        wh_msg.headers.get("x-apo-event").map(String::as_str),
        Some("audit.checkpoint")
    );
    assert_eq!(
        wh_msg.headers.get("x-apo-sender").map(String::as_str),
        Some("alice")
    );
    let wh_cp: AuditCheckpoint = serde_json::from_slice(&wh_msg.raw_body).unwrap();
    assert_eq!(wh_cp.seq, 3);
    assert!(
        wh_cp.verify_pinned(&kp.public_hex()).unwrap(),
        "checkpoint payload signature must verify against pinned hub key"
    );

    // Independently verify canonical `apo-v1` HTTP request signature on the mirror webhook POST!
    let expected_authority = normalize_public_authority(&wh_addr.to_string());
    let preimage = federation_signing_preimage(
        "POST",
        &expected_authority,
        "/audit/checkpoints",
        wh_msg.headers.get("x-apo-sender").unwrap(),
        &kp.pubkey_fingerprint(),
        wh_msg.headers.get("x-apo-key-id").unwrap(),
        wh_msg.headers.get("x-apo-timestamp").unwrap(),
        wh_msg.headers.get("x-apo-nonce").unwrap(),
        "application/json",
        &sha256_hex(&wh_msg.raw_body),
    );
    assert!(
        verify_ed25519(
            &kp.public_hex(),
            &preimage,
            wh_msg.headers.get("x-apo-signature").unwrap()
        )
        .unwrap(),
        "canonical Ed25519 HTTP signature on mirror webhook POST must verify"
    );

    // 4. Verify CLI `apo audit verify --checkpoints <mirror_file>` & Control Plane pass on clean DB
    let bin = env!("CARGO_BIN_EXE_apo");
    let clean_cli = Command::new(bin)
        .args([
            "audit",
            "verify",
            "--data-dir",
            hub_dir.to_str().unwrap(),
            "--checkpoints",
            mirror_file.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        clean_cli.status.success(),
        "apo audit verify --checkpoints must succeed on clean DB: {}",
        String::from_utf8_lossy(&clean_cli.stderr)
    );
    let clean_json: Value = serde_json::from_slice(&clean_cli.stdout).unwrap();
    assert_eq!(clean_json["valid"], true);
    assert_eq!(clean_json["checkpoints_verified"], 1);

    let client = reqwest::Client::new();
    let ctrl_clean: Value = client
        .get(format!("http://{}/v1/control/audit/verify?source=mirror", srv.http_addr))
        .bearer_auth(&ctrl_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ctrl_clean["valid"], true);

    // 5. Simulate DB truncation + local sink rewrite while off-box `mirror_file` stays intact!
    {
        let conn = Connection::open(hub_dir.join("apo.db")).unwrap();
        conn.execute_batch("DROP TRIGGER trg_audit_events_no_delete;")
            .unwrap();
        conn.execute("DELETE FROM audit_events WHERE seq = 3", [])
            .unwrap();
    }
    // Even if attacker rewrites local checkpoint file to cover only seq=2, off-box mirror catches it!
    let _ = std::fs::remove_file(hub_dir.join("audit-checkpoints.jsonl"));
    let _ = db
        .write_checkpoint_sync(&kp, &hub_dir.join("audit-checkpoints.jsonl"))
        .unwrap();

    let tampered_cli = Command::new(bin)
        .args([
            "audit",
            "verify",
            "--data-dir",
            hub_dir.to_str().unwrap(),
            "--checkpoints",
            mirror_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        !tampered_cli.status.success(),
        "apo audit verify --checkpoints MUST FAIL when DB is truncated relative to off-box mirror"
    );
    let stderr = String::from_utf8_lossy(&tampered_cli.stderr);
    assert!(
        stderr.contains("missing audit seq 3"),
        "expected missing audit seq 3 in stderr, got: {}",
        stderr
    );

    let ctrl_tampered: Value = client
        .get(format!("http://{}/v1/control/audit/verify", srv.http_addr))
        .bearer_auth(&ctrl_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        ctrl_tampered["valid"], false,
        "Control Plane /v1/control/audit/verify (default all) must catch truncation against mirror_file"
    );
}

// =============================================================================
// 3. Token-Spend Correlation per `trace_id` (MCP + Host API + Control Plane + CLI)
// =============================================================================

#[tokio::test]
async fn trace_usage_correlation_mcp_host_endpoint_control_api_and_cli_trace() {
    let tmp = TempDir::new().unwrap();
    let hub_dir = tmp.path().join("hub");
    std::fs::create_dir_all(&hub_dir).unwrap();

    let kp = KeyPair::generate();
    kp.save_to_path(&hub_dir.join("ed25519.key.json")).unwrap();
    let ctrl_token = generate_token("apo_ctrl");
    let cfg = make_phase3_hub_config(
        &hub_dir,
        "alice",
        "post.alice.ts.net",
        &ctrl_token,
        DiscoveryConfig::default(),
        AuditMirrorConfig::default(),
        ControlCorsConfig::default(),
    );
    cfg.save(&hub_dir.join("hub.toml")).unwrap();

    let db = Database::open(&hub_dir.join("apo.db")).unwrap();
    let (_host_a, token_a) = db
        .enroll_host_sync("laptop-a", Tier::UntrustedDev, None, "alice")
        .unwrap();
    let (_host_b, token_b) = db
        .enroll_host_sync("worker-b", Tier::UntrustedDev, None, "alice")
        .unwrap();

    let srv = start_server(cfg, db, kp).await.unwrap();
    let base_url = format!("http://{}", srv.http_addr);
    let client = reqwest::Client::new();

    // Upsert agent-a on host_a and agent-b on host_b
    let sess_a: UpsertSessionResponse = client
        .post(format!("{}/v1/host/sessions/upsert", base_url))
        .bearer_auth(&token_a)
        .json(&json!({
            "runtime": "claude",
            "runtime_sess_id": "s-a",
            "preferred_agent_id": "agent-a"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let sess_b: UpsertSessionResponse = client
        .post(format!("{}/v1/host/sessions/upsert", base_url))
        .bearer_auth(&token_b)
        .json(&json!({
            "runtime": "antigravity",
            "runtime_sess_id": "s-b",
            "preferred_agent_id": "agent-b"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // 1. Send message via MCP `send_message` with optional `usage`
    let send_resp = mcp_call(
        &client,
        &base_url,
        &token_a,
        "send_message",
        json!({
            "agent_id": "agent-a",
            "session_secret": sess_a.session_secret.as_ref().unwrap(),
            "to": "agent-b",
            "body": "Analyze API latency",
            "client_msg_id": "usage-idem-1",
            "usage": {
                "model": "claude-sonnet-4",
                "input_tokens": 1200,
                "output_tokens": 350,
                "cost_usd": 0.012
            }
        }),
    )
    .await;
    let sc = &send_resp["result"]["structuredContent"];
    let msg_id = sc["message_id"].as_str().unwrap().to_string();
    let trace_id = sc["trace_id"].as_str().unwrap().to_string();
    assert_eq!(sc["was_duplicate"], false);

    // Retrying with same client_msg_id must NOT double-count usage
    let dup_resp = mcp_call(
        &client,
        &base_url,
        &token_a,
        "send_message",
        json!({
            "agent_id": "agent-a",
            "session_secret": sess_a.session_secret.as_ref().unwrap(),
            "to": "agent-b",
            "body": "Analyze API latency",
            "client_msg_id": "usage-idem-1",
            "usage": {
                "model": "claude-sonnet-4",
                "input_tokens": 1200,
                "output_tokens": 350,
                "cost_usd": 0.012
            }
        }),
    )
    .await;
    assert_eq!(dup_resp["result"]["structuredContent"]["was_duplicate"], true);

    // 2. agent-b claims inbox & replies with optional `usage`
    let inbox_resp = mcp_call(
        &client,
        &base_url,
        &token_b,
        "check_inbox",
        json!({
            "agent_id": "agent-b",
            "session_secret": sess_b.session_secret.as_ref().unwrap()
        }),
    )
    .await;
    let fence = inbox_resp["result"]["structuredContent"]["messages"][0]["fence_token"]
        .as_str()
        .unwrap()
        .to_string();

    let reply_resp = mcp_call(
        &client,
        &base_url,
        &token_b,
        "reply_message",
        json!({
            "agent_id": "agent-b",
            "session_secret": sess_b.session_secret.as_ref().unwrap(),
            "in_reply_to": msg_id,
            "fence_token": fence,
            "body": "p99 is 42ms",
            "usage": {
                "model": "gemini-2.5-pro",
                "input_tokens": 800,
                "output_tokens": 200,
                "cost_usd": 0.008
            }
        }),
    )
    .await;
    assert_eq!(
        reply_resp["result"]["structuredContent"]["trace_id"]
            .as_str()
            .unwrap(),
        trace_id
    );

    // 3. Host endpoint `POST /v1/host/traces/:trace_id/usage` security & reporting
    let usage_url = format!("{}/v1/host/traces/{}/usage", base_url, trace_id);
    // Unauthenticated -> 401
    let r_unauth = client
        .post(&usage_url)
        .json(&json!({ "agent_id": "agent-a", "input_tokens": 10 }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_unauth.status(), StatusCode::UNAUTHORIZED);

    // Cross-host spoofing (host_b trying to report for host_a's agent-a) -> 403 Forbidden
    let r_spoof = client
        .post(&usage_url)
        .bearer_auth(&token_b)
        .json(&json!({
            "agent_id": "agent-a",
            "session_secret": sess_a.session_secret.as_ref().unwrap(),
            "model": "claude-sonnet-4",
            "input_tokens": 999,
            "output_tokens": 1,
            "cost_usd": 0.01
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_spoof.status(), StatusCode::FORBIDDEN);

    // Negative tokens -> 400 Bad Request
    let r_neg = client
        .post(&usage_url)
        .bearer_auth(&token_a)
        .json(&json!({
            "agent_id": "agent-a",
            "session_secret": sess_a.session_secret.as_ref().unwrap(),
            "input_tokens": -5,
            "output_tokens": 0,
            "cost_usd": 0.0
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_neg.status(), StatusCode::BAD_REQUEST);

    // Valid host_a report for agent-a -> 200 OK
    let r_ok = client
        .post(&usage_url)
        .bearer_auth(&token_a)
        .json(&json!({
            "agent_id": "agent-a",
            "session_secret": sess_a.session_secret.as_ref().unwrap(),
            "message_id": msg_id,
            "model": "claude-sonnet-4",
            "input_tokens": 300,
            "output_tokens": 100,
            "cost_usd": 0.003
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_ok.status(), StatusCode::OK);

    // 4. Verify aggregation in `GET /v1/control/traces/:trace_id`
    let trace_detail: Value = client
        .get(format!("{}/v1/control/traces/{}", base_url, trace_id))
        .bearer_auth(&ctrl_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(trace_detail["trace_id"], trace_id);
    assert_eq!(trace_detail["usage"]["total_input_tokens"], 2300);
    assert_eq!(trace_detail["usage"]["total_output_tokens"], 650);
    let total_cost = trace_detail["usage"]["total_cost_usd"].as_f64().unwrap();
    assert!(
        (total_cost - 0.023).abs() < 1e-9,
        "expected total_cost_usd 0.023, got {}",
        total_cost
    );
    let breakdown = trace_detail["usage"]["breakdown"].as_array().unwrap();
    assert_eq!(breakdown.len(), 2);
    assert_eq!(breakdown[0]["agent_id"], "agent-a");
    assert_eq!(breakdown[0]["model"], "claude-sonnet-4");
    assert_eq!(breakdown[0]["input_tokens"], 1500);
    assert_eq!(breakdown[0]["output_tokens"], 450);
    assert_eq!(breakdown[0]["entries"], 2);
    assert_eq!(breakdown[1]["agent_id"], "agent-b");
    assert_eq!(breakdown[1]["model"], "gemini-2.5-pro");
    assert_eq!(breakdown[1]["input_tokens"], 800);
    assert_eq!(breakdown[1]["output_tokens"], 200);

    // 5. Verify `apo trace <msg_id>` displays aggregated spend summary & breakdown (via live control.sock!)
    let bin = env!("CARGO_BIN_EXE_apo");
    let cli_out = tokio::process::Command::new(bin)
        .args([
            "trace",
            &msg_id,
            "--data-dir",
            hub_dir.to_str().unwrap(),
        ])
        .output()
        .await
        .unwrap();
    assert!(
        cli_out.status.success(),
        "apo trace failed: {}",
        String::from_utf8_lossy(&cli_out.stderr)
    );
    let stdout = String::from_utf8_lossy(&cli_out.stdout);
    assert!(
        stdout.contains("input_tokens=2300") && stdout.contains("output_tokens=650"),
        "apo trace output missing aggregated token counts:\n{}",
        stdout
    );
    assert!(
        stdout.contains("claude-sonnet-4") && stdout.contains("gemini-2.5-pro"),
        "apo trace output missing per-agent/model breakdown:\n{}",
        stdout
    );
}

// =============================================================================
// 4. OpenAPI 3.1 Spec, Control Plane Completeness & Loopback-Only Dev CORS
// =============================================================================

#[tokio::test]
async fn control_plane_openapi_endpoints_and_loopback_cors() {
    let tmp = TempDir::new().unwrap();
    let dir_nocors = tmp.path().join("hub_nocors");
    let dir_cors = tmp.path().join("hub_cors");
    std::fs::create_dir_all(&dir_nocors).unwrap();
    std::fs::create_dir_all(&dir_cors).unwrap();

    let kp = KeyPair::generate();
    let ctrl_token = generate_token("apo_ctrl");

    // Hub A: default CORS disabled
    let cfg_nocors = make_phase3_hub_config(
        &dir_nocors,
        "alice",
        "post.alice.ts.net",
        &ctrl_token,
        DiscoveryConfig::default(),
        AuditMirrorConfig::default(),
        ControlCorsConfig::default(),
    );
    let db_nocors = Database::open(&dir_nocors.join("apo.db")).unwrap();
    let srv_nocors = start_server(cfg_nocors, db_nocors, kp.clone()).await.unwrap();

    // Hub B: loopback dev CORS enabled
    let cfg_cors = make_phase3_hub_config(
        &dir_cors,
        "alice",
        "post.alice.ts.net",
        &ctrl_token,
        DiscoveryConfig::default(),
        AuditMirrorConfig::default(),
        ControlCorsConfig {
            allow_loopback_dev: true,
            allowed_origins: Vec::new(),
        },
    );
    let db_cors = Database::open(&dir_cors.join("apo.db")).unwrap();
    let (_host, host_token) = db_cors
        .enroll_host_sync("mbp-dev", Tier::UntrustedDev, None, "alice")
        .unwrap();
    let srv_cors = start_server(cfg_cors, db_cors, kp).await.unwrap();

    let client = reqwest::Client::new();
    let base_nocors = format!("http://{}", srv_nocors.http_addr);
    let base_cors = format!("http://{}", srv_cors.http_addr);

    // 1. OpenAPI 3.1 endpoint auth enforcement & YAML validity
    let r_unauth = client
        .get(format!("{}/v1/control/openapi.yaml", base_cors))
        .send()
        .await
        .unwrap();
    assert_eq!(r_unauth.status(), StatusCode::UNAUTHORIZED);

    let r_host = client
        .get(format!("{}/v1/control/openapi.yaml", base_cors))
        .bearer_auth(&host_token)
        .send()
        .await
        .unwrap();
    assert_eq!(
        r_host.status(),
        StatusCode::FORBIDDEN,
        "host token MUST be rejected on /v1/control/openapi.yaml"
    );

    let r_spec = client
        .get(format!("{}/v1/control/openapi.yaml", base_cors))
        .bearer_auth(&ctrl_token)
        .send()
        .await
        .unwrap();
    assert_eq!(r_spec.status(), StatusCode::OK);
    let yaml_text = r_spec.text().await.unwrap();
    let parsed_yaml: serde_yaml::Value =
        serde_yaml::from_str(&yaml_text).expect("openapi.yaml must be valid YAML");
    assert_eq!(parsed_yaml["openapi"].as_str(), Some("3.1.0"));
    let paths = parsed_yaml["paths"].as_mapping().unwrap();
    for expected_path in [
        "/v1/control/events",
        "/v1/control/threads",
        "/v1/control/threads/{id}",
        "/v1/control/approvals",
        "/v1/control/approvals/{id}/approve",
        "/v1/control/approvals/{id}/reject",
        "/v1/control/outbox",
        "/v1/control/peers",
        "/v1/control/contacts",
        "/v1/control/audit",
        "/v1/control/audit/verify",
        "/v1/control/traces/{trace_id}",
        "/v1/control/halt",
        "/v1/control/resume",
    ] {
        assert!(
            paths.contains_key(serde_yaml::Value::String(expected_path.into())),
            "OpenAPI spec missing required path: {}",
            expected_path
        );
    }

    // 2. Verify new Control Plane endpoints & halt/resume aliases
    for ep in [
        "/v1/control/threads",
        "/v1/control/peers",
        "/v1/control/contacts",
        "/v1/control/audit",
    ] {
        let r_host_ep = client
            .get(format!("{}{}", base_cors, ep))
            .bearer_auth(&host_token)
            .send()
            .await
            .unwrap();
        assert_eq!(r_host_ep.status(), StatusCode::FORBIDDEN, "host token must fail on {}", ep);

        let r_ok_ep = client
            .get(format!("{}{}", base_cors, ep))
            .bearer_auth(&ctrl_token)
            .send()
            .await
            .unwrap();
        assert_eq!(r_ok_ep.status(), StatusCode::OK, "control token must succeed on {}", ep);
    }

    let r_halt = client
        .post(format!("{}/v1/control/halt", base_cors))
        .bearer_auth(&ctrl_token)
        .json(&json!({ "scope": "global", "reason": "phase3 test" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_halt.status(), StatusCode::OK);

    let r_resume = client
        .post(format!("{}/v1/control/resume", base_cors))
        .bearer_auth(&ctrl_token)
        .json(&json!({ "scope": "global" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_resume.status(), StatusCode::OK);
    let resume_json: Value = r_resume.json().await.unwrap();
    assert_eq!(resume_json["removed"], true);

    // 3. Loopback-only CORS checks
    // Disabled by default on Hub A:
    let r_disabled_opt = client
        .request(reqwest::Method::OPTIONS, format!("{}/v1/control/status", base_nocors))
        .header("Origin", "http://127.0.0.1:5173")
        .send()
        .await
        .unwrap();
    assert_eq!(r_disabled_opt.status(), StatusCode::FORBIDDEN);
    assert!(r_disabled_opt.headers().get("access-control-allow-origin").is_none());

    // Enabled on Hub B: valid loopback origin gets exact reflection (never *)
    let r_loopback_opt = client
        .request(reqwest::Method::OPTIONS, format!("{}/v1/control/status", base_cors))
        .header("Origin", "http://127.0.0.1:5173")
        .send()
        .await
        .unwrap();
    assert_eq!(r_loopback_opt.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        r_loopback_opt
            .headers()
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok()),
        Some("http://127.0.0.1:5173")
    );

    // Non-loopback or spoofed localhost origin rejected
    for bad_origin in [
        "https://evil.example",
        "http://localhost.evil.com:5173",
        "*",
        "http://127.0.0.1:5173/extra",
    ] {
        let r_bad_opt = client
            .request(reqwest::Method::OPTIONS, format!("{}/v1/control/status", base_cors))
            .header("Origin", bad_origin)
            .send()
            .await
            .unwrap();
        assert_eq!(
            r_bad_opt.status(),
            StatusCode::FORBIDDEN,
            "origin '{}' must be denied",
            bad_origin
        );
        assert!(r_bad_opt.headers().get("access-control-allow-origin").is_none());
    }

    // Auth is NEVER relaxed even with valid loopback Origin!
    let r_noauth_cors = client
        .get(format!("{}/v1/control/status", base_cors))
        .header("Origin", "http://localhost:5173")
        .send()
        .await
        .unwrap();
    assert_eq!(r_noauth_cors.status(), StatusCode::UNAUTHORIZED);

    let r_authed_cors = client
        .get(format!("{}/v1/control/status", base_cors))
        .header("Origin", "http://localhost:5173")
        .bearer_auth(&ctrl_token)
        .send()
        .await
        .unwrap();
    assert_eq!(r_authed_cors.status(), StatusCode::OK);
    assert_eq!(
        r_authed_cors
            .headers()
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok()),
        Some("http://localhost:5173")
    );

    // Non-control endpoints never emit CORS headers
    let r_health = client
        .get(format!("{}/healthz", base_cors))
        .header("Origin", "http://localhost:5173")
        .send()
        .await
        .unwrap();
    assert!(r_health.headers().get("access-control-allow-origin").is_none());
}
