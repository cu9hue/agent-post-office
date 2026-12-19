use apo::config::{
    AuditMirrorConfig, ContactEntry, ContactKey, ContactKind, ContactsConfig, ControlCorsConfig,
    DiscoveryConfig, HubConfig, NotificationsConfig,
};
use apo::crypto::{generate_id, generate_token, sha256_hex, AuditCheckpoint, KeyPair};
use apo::db::audit::{mirror_checkpoint_to_file, CheckpointSource};
use apo::db::Database;
use apo::policy::Tier;
use apo::server::audit_mirror::{
    deliver_checkpoint_webhook_once, path_and_query_from_url, validate_mirror_webhook_url,
    validate_mirror_webhook_url_with_opts,
};
use apo::server::federation::{build_signed_federation_headers, FEDERATION_MEDIA_TYPE};
use apo::server::ui::{
    is_blocked_resolved_ip, validate_webhook_url, validate_webhook_url_with_opts,
};
use apo::server::{start_server, UpsertSessionResponse};
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use axum::Router;
use rusqlite::Connection;
use serde_json::{json, Value};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};
use tempfile::TempDir;
use tokio::net::TcpListener;

fn make_hub_config(
    dir: &Path,
    owner: &str,
    authority: &str,
    ctrl_token: &str,
    audit: AuditMirrorConfig,
    control_cors: ControlCorsConfig,
    rate_limit_per_min: u32,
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
        rate_limit_per_min,
        breaker_threshold: 3,
        breaker_open_secs: 30,
        outbox_backoff_base_ms: 1000,
        outbox_max_attempts: 10,
        trusted_proxy_ips: Vec::new(),
        trust_loopback_tailscale_proxy: false,
        notifications: NotificationsConfig::default(),
        discovery: DiscoveryConfig::default(),
        audit,
        control_cors,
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
// 1. SSRF Trailing-Dot, IPv6/NAT64, Alibaba IMDS, RFC1918/CGNAT, Userinfo, Empty Query & No-Proxy
// =============================================================================

#[test]
fn ssrf_trailing_dot_ipv6_nat64_metadata_private_userinfo_and_empty_query() {
    // Trailing-dot metadata & .internal bypasses must be rejected on both validators
    for url in [
        "https://metadata.google.internal./computeMetadata/v1/",
        "https://metadata.google.internal../computeMetadata/v1/",
        "https://vault.internal./checkpoints",
        "https://internal./checkpoints",
        // IPv4-compatible IPv6 (v6.to_ipv4()) & IPv4-mapped IPv6
        "https://[::169.254.169.254]/checkpoints",
        "https://[::ffff:169.254.169.254]/checkpoints",
        "https://[::ffff:127.0.0.1]/checkpoints",
        "https://[::127.0.0.1]/checkpoints",
        // NAT64 64:ff9b::/96 and 64:ff9b:1::/48
        "https://[64:ff9b::169.254.169.254]/checkpoints",
        "https://[64:ff9b::10.0.0.1]/checkpoints",
        "https://[64:ff9b:1::1]/checkpoints",
        // Deprecated IPv6 site-local fec0::/10
        "https://[fec0::1]/checkpoints",
        // Alibaba Cloud metadata 100.100.100.200
        "https://100.100.100.200/latest/meta-data",
        // 0.0.0.0/8
        "https://0.1.2.3/checkpoints",
        // Embedded URL userinfo (Low #16)
        "https://user:pass@hooks.example.com/apo",
        "https://user@hooks.example.com/apo",
    ] {
        assert!(
            validate_mirror_webhook_url(url).is_err(),
            "mirror webhook URL must reject: {}",
            url
        );
        assert!(
            validate_webhook_url(url).is_err(),
            "approval webhook URL must reject: {}",
            url
        );
    }

    // RFC1918, ULA, and CGNAT are blocked by default, and allowed only when explicitly opted in
    for private_url in [
        "https://10.0.0.1/hook",
        "https://172.16.0.5/hook",
        "https://192.168.1.10/hook",
        "https://100.64.0.10/hook",
        "https://[fc00::1]/hook",
        "https://[fd12:3456::1]/hook",
    ] {
        assert!(
            validate_mirror_webhook_url(private_url).is_err(),
            "private URL must be blocked by default: {}",
            private_url
        );
        assert!(
            validate_webhook_url(private_url).is_err(),
            "private approval URL must be blocked by default: {}",
            private_url
        );
        assert!(
            validate_mirror_webhook_url_with_opts(private_url, true).is_ok(),
            "private URL must succeed when allow_private=true: {}",
            private_url
        );
        assert!(
            validate_webhook_url_with_opts(private_url, true).is_ok(),
            "private approval URL must succeed when allow_private=true: {}",
            private_url
        );
    }

    // Cloud metadata IPs remain blocked even when allow_private=true!
    for always_blocked in [
        "https://100.100.100.200/latest",
        "https://169.254.169.254/latest",
        "https://[fd00:ec2::254]/latest",
        "https://[64:ff9b::169.254.169.254]/latest",
        "https://[fec0::1]/latest",
    ] {
        assert!(
            validate_mirror_webhook_url_with_opts(always_blocked, true).is_err(),
            "metadata/NAT64/site-local must stay blocked even with allow_private=true: {}",
            always_blocked
        );
    }

    // Literal loopback remains allowed (http://127.0.0.1, http://[::1], http://localhost)
    assert!(validate_mirror_webhook_url("http://127.0.0.1:18080/hook").is_ok());
    assert!(validate_mirror_webhook_url("http://[::1]:18080/hook").is_ok());
    assert!(validate_mirror_webhook_url("http://localhost:18080/hook").is_ok());

    // DNS-resolved loopback MUST be blocked for non-loopback hostnames, allowed for localhost
    assert!(is_blocked_resolved_ip(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        false,
        true
    ));
    assert!(is_blocked_resolved_ip(
        IpAddr::V6(Ipv6Addr::LOCALHOST),
        false,
        true
    ));
    assert!(!is_blocked_resolved_ip(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        true,
        false
    ));
    assert!(!is_blocked_resolved_ip(
        IpAddr::V6(Ipv6Addr::LOCALHOST),
        true,
        false
    ));

    // Empty query `?` must be preserved in signing preimage (Low #16)
    let u_empty_q = url::Url::parse("https://audit.example.com/checkpoints?").unwrap();
    assert_eq!(path_and_query_from_url(&u_empty_q), "/checkpoints?");
    let u_no_q = url::Url::parse("https://audit.example.com/checkpoints").unwrap();
    assert_eq!(path_and_query_from_url(&u_no_q), "/checkpoints");
    let u_with_q = url::Url::parse("https://audit.example.com/checkpoints?a=1").unwrap();
    assert_eq!(path_and_query_from_url(&u_with_q), "/checkpoints?a=1");
}

// =============================================================================
// 2. Uniform 401 on Federation Auth + Pre-Auth Rate Limit + Contacts Mtime Cache
// =============================================================================

#[tokio::test]
async fn federation_uniform_401_and_preauth_rate_limiting() {
    let tmp = TempDir::new().unwrap();
    let hub_dir = tmp.path().join("hub");
    std::fs::create_dir_all(&hub_dir).unwrap();

    let hub_kp = KeyPair::generate();
    let bob_kp = KeyPair::generate();
    let bob_expired_kp = KeyPair::generate();
    let stranger_kp = KeyPair::generate();
    hub_kp.save_to_path(&hub_dir.join("ed25519.key.json")).unwrap();

    let mut contacts = ContactsConfig::default();
    contacts.contacts.insert(
        "bob".into(),
        ContactEntry {
            contact_id: Some("bob".into()),
            kind: Some(ContactKind::Federated),
            endpoint: Some("https://post.bob.ts.net".into()),
            public_authority: Some("post.bob.ts.net".into()),
            keys: vec![
                ContactKey {
                    kid: bob_kp.kid.clone(),
                    public_key: bob_kp.public_hex(),
                    valid_until: None,
                },
                ContactKey {
                    kid: bob_expired_kp.kid.clone(),
                    public_key: bob_expired_kp.public_hex(),
                    valid_until: Some("2020-01-01T00:00:00Z".into()),
                },
            ],
            ..Default::default()
        },
    );
    contacts.contacts.insert(
        "tier0_coworker".into(),
        ContactEntry {
            contact_id: Some("tier0_coworker".into()),
            kind: Some(ContactKind::ZeroInstall),
            ..Default::default()
        },
    );
    contacts.save(&hub_dir.join("contacts.yaml")).unwrap();

    let ctrl_token = generate_token("apo_ctrl");
    // rate_limit_per_min = 4 -> preauth IP limiter = 8/min
    let cfg = make_hub_config(
        &hub_dir,
        "alice",
        "post.alice.ts.net",
        &ctrl_token,
        AuditMirrorConfig::default(),
        ControlCorsConfig::default(),
        4,
    );
    let db = Database::open(&hub_dir.join("apo.db")).unwrap();
    let srv = start_server(cfg, db, hub_kp.clone()).await.unwrap();
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let inbox_url = format!("http://{}/v1/federation/inbox", srv.http_addr);
    let raw_body = br#"{"protocol_version":"1","remote_msg_id":"m1","from_addr":"a@bob","to_addr":"inbox@alice","kind":"message"}"#;

    let send_signed = |sender: &str, kp: &KeyPair, tamper_sig: bool| {
        let client = client.clone();
        let url = inbox_url.clone();
        let fp = hub_kp.pubkey_fingerprint();
        let hdrs = build_signed_federation_headers(
            kp,
            sender,
            "POST",
            "post.alice.ts.net",
            "/v1/federation/inbox",
            &fp,
            FEDERATION_MEDIA_TYPE,
            raw_body,
            None,
            None,
        );
        async move {
            let mut req = client
                .post(&url)
                .header("content-type", FEDERATION_MEDIA_TYPE)
                .body(raw_body.to_vec());
            for (k, v) in hdrs {
                if tamper_sig && k == "X-APO-Signature" {
                    req = req.header(k, "00".repeat(64));
                } else {
                    req = req.header(k, v);
                }
            }
            let resp = req.send().await.unwrap();
            let status = resp.status();
            let body: Value = resp.json().await.unwrap();
            (status, body)
        }
    };

    // All four failure modes MUST return the exact same 401 {"error": "unauthorized"} body!
    let (s_unknown, b_unknown) = send_signed("nonexistent_peer", &stranger_kp, false).await;
    let (s_tier0, b_tier0) = send_signed("tier0_coworker", &stranger_kp, false).await;
    let (s_exp_key, b_exp_key) = send_signed("bob", &bob_expired_kp, false).await;
    let (s_bad_sig, b_bad_sig) = send_signed("bob", &bob_kp, true).await;

    let expected = json!({ "error": "unauthorized" });
    for (label, status, body) in [
        ("unknown_sender", s_unknown, b_unknown),
        ("contact_not_federated", s_tier0, b_tier0),
        ("expired_key", s_exp_key, b_exp_key),
        ("invalid_signature", s_bad_sig, b_bad_sig),
    ] {
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{} status", label);
        assert_eq!(body, expected, "{} body must be uniform", label);
    }

    // Subsequent unauthenticated burst trips pre-auth IP rate limiter (429 Too Many Requests)
    let mut hit_429 = false;
    for _ in 0..10 {
        let (st, _) = send_signed("nonexistent_peer", &stranger_kp, false).await;
        if st == StatusCode::TOO_MANY_REQUESTS {
            hit_429 = true;
            break;
        }
    }
    assert!(hit_429, "pre-auth IP rate limiter must return 429");
}

// =============================================================================
// 3. trace_usage Participation + Required session_secret + Cost/Model Caps + Finite Sums
// =============================================================================

#[tokio::test]
async fn trace_usage_requires_secret_participation_uniform_403_and_cost_caps() {
    let tmp = TempDir::new().unwrap();
    let hub_dir = tmp.path().join("hub");
    std::fs::create_dir_all(&hub_dir).unwrap();

    let kp = KeyPair::generate();
    let ctrl_token = generate_token("apo_ctrl");
    let cfg = make_hub_config(
        &hub_dir,
        "alice",
        "post.alice.ts.net",
        &ctrl_token,
        AuditMirrorConfig::default(),
        ControlCorsConfig::default(),
        120,
    );
    let db = Database::open(&hub_dir.join("apo.db")).unwrap();
    let (_h_priv, tok_priv) = db
        .enroll_host_sync("ops-host", Tier::PrivilegedOps, None, "alice")
        .unwrap();
    let (_h_dev, tok_dev) = db
        .enroll_host_sync("dev-host", Tier::UntrustedDev, None, "alice")
        .unwrap();

    let srv = start_server(cfg, db, kp).await.unwrap();
    let base_url = format!("http://{}", srv.http_addr);
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    let upsert = |tok: &str, id: &str| {
        let client = client.clone();
        let base_url = base_url.clone();
        let tok = tok.to_string();
        let id = id.to_string();
        async move {
            client
                .post(format!("{}/v1/host/sessions/upsert", base_url))
                .bearer_auth(&tok)
                .json(&json!({
                    "runtime": "claude",
                    "runtime_sess_id": format!("rs-{}", id),
                    "preferred_agent_id": id
                }))
                .send()
                .await
                .unwrap()
                .json::<UpsertSessionResponse>()
                .await
                .unwrap()
        }
    };

    let ops1 = upsert(&tok_priv, "ops-1").await;
    let ops2 = upsert(&tok_priv, "ops-2").await;
    let dev_bystander = upsert(&tok_dev, "dev-bystander").await;

    // ops-1 sends two separate traces to ops-2 (dev-bystander is NOT a participant in either)
    let send1 = mcp_call(
        &client,
        &base_url,
        &tok_priv,
        "send_message",
        json!({
            "agent_id": "ops-1",
            "session_secret": ops1.session_secret.as_ref().unwrap(),
            "to": "ops-2",
            "body": "Trace one"
        }),
    )
    .await;
    let trace1 = send1["result"]["structuredContent"]["trace_id"]
        .as_str()
        .unwrap()
        .to_string();
    let msg1 = send1["result"]["structuredContent"]["message_id"]
        .as_str()
        .unwrap()
        .to_string();

    let send2 = mcp_call(
        &client,
        &base_url,
        &tok_priv,
        "send_message",
        json!({
            "agent_id": "ops-1",
            "session_secret": ops1.session_secret.as_ref().unwrap(),
            "to": "ops-2",
            "body": "Trace two"
        }),
    )
    .await;
    let msg2 = send2["result"]["structuredContent"]["message_id"]
        .as_str()
        .unwrap()
        .to_string();
    let trace2 = send2["result"]["structuredContent"]["trace_id"]
        .as_str()
        .unwrap()
        .to_string();

    let usage_url_1 = format!("{}/v1/host/traces/{}/usage", base_url, trace1);

    // 1. Missing session_secret -> 401 Unauthorized
    let r_no_sec = client
        .post(&usage_url_1)
        .bearer_auth(&tok_priv)
        .json(&json!({
            "agent_id": "ops-1",
            "input_tokens": 10,
            "output_tokens": 5,
            "cost_usd": 0.001
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_no_sec.status(), StatusCode::UNAUTHORIZED);

    // 2. Wrong session_secret -> 401 Unauthorized
    let r_bad_sec = client
        .post(&usage_url_1)
        .bearer_auth(&tok_priv)
        .json(&json!({
            "agent_id": "ops-1",
            "session_secret": "wrong-secret",
            "input_tokens": 10,
            "output_tokens": 5,
            "cost_usd": 0.001
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_bad_sec.status(), StatusCode::UNAUTHORIZED);

    // 3. Cross-tier bystander (did NOT participate in trace1) -> 403 Forbidden
    let r_bystander = client
        .post(&usage_url_1)
        .bearer_auth(&tok_dev)
        .json(&json!({
            "agent_id": "dev-bystander",
            "session_secret": dev_bystander.session_secret.as_ref().unwrap(),
            "input_tokens": 100,
            "output_tokens": 100,
            "cost_usd": 1.0
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_bystander.status(), StatusCode::FORBIDDEN);

    // 4. message_id -> trace_id oracle prevention: mismatched msg2 on trace1 and nonexistent msg
    //    must BOTH return uniform 403 Forbidden without echoing trace2!
    let r_wrong_msg = client
        .post(&usage_url_1)
        .bearer_auth(&tok_priv)
        .json(&json!({
            "agent_id": "ops-1",
            "session_secret": ops1.session_secret.as_ref().unwrap(),
            "message_id": msg2,
            "input_tokens": 10,
            "output_tokens": 5,
            "cost_usd": 0.001
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_wrong_msg.status(), StatusCode::FORBIDDEN);
    let wrong_msg_body: Value = r_wrong_msg.json().await.unwrap();
    assert!(
        !wrong_msg_body.to_string().contains(&trace2),
        "403 body must never leak actual trace_id: {}",
        wrong_msg_body
    );

    let r_missing_msg = client
        .post(&usage_url_1)
        .bearer_auth(&tok_priv)
        .json(&json!({
            "agent_id": "ops-1",
            "session_secret": ops1.session_secret.as_ref().unwrap(),
            "message_id": "msg_does_not_exist",
            "input_tokens": 10,
            "output_tokens": 5,
            "cost_usd": 0.001
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_missing_msg.status(), StatusCode::FORBIDDEN);
    let missing_msg_body: Value = r_missing_msg.json().await.unwrap();
    assert_eq!(
        wrong_msg_body, missing_msg_body,
        "foreign vs nonexistent message_id must return identical uniform 403"
    );

    // 5. Cost cap > 1e9 and model length > 256 -> 400 Bad Request
    let r_huge_cost = client
        .post(&usage_url_1)
        .bearer_auth(&tok_priv)
        .json(&json!({
            "agent_id": "ops-1",
            "session_secret": ops1.session_secret.as_ref().unwrap(),
            "message_id": msg1,
            "input_tokens": 10,
            "output_tokens": 5,
            "cost_usd": 1e12
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_huge_cost.status(), StatusCode::BAD_REQUEST);

    let r_long_model = client
        .post(&usage_url_1)
        .bearer_auth(&tok_priv)
        .json(&json!({
            "agent_id": "ops-1",
            "session_secret": ops1.session_secret.as_ref().unwrap(),
            "message_id": msg1,
            "model": "m".repeat(257),
            "input_tokens": 10,
            "output_tokens": 5,
            "cost_usd": 0.5
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_long_model.status(), StatusCode::BAD_REQUEST);

    // 6. Valid participant (recipient ops-2) with valid session_secret and capped cost -> 200 OK
    let r_ok = client
        .post(&usage_url_1)
        .bearer_auth(&tok_priv)
        .json(&json!({
            "agent_id": "ops-2",
            "session_secret": ops2.session_secret.as_ref().unwrap(),
            "message_id": msg1,
            "model": "claude-sonnet-4",
            "input_tokens": 100,
            "output_tokens": 50,
            "cost_usd": 1e9
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_ok.status(), StatusCode::OK);

    // 7. Verify thread list SQL SUM and trace detail remain finite JSON numbers even with huge DB rows
    {
        let conn = Connection::open(hub_dir.join("apo.db")).unwrap();
        conn.execute(
            "INSERT INTO trace_usage (id, trace_id, message_id, agent_id, model, input_tokens, output_tokens, cost_usd, recorded_at)
             VALUES ('usg_inf_1', ?1, ?2, 'ops-1', 'huge', 10, 10, 1e308, '2026-01-01T00:00:00Z'),
                    ('usg_inf_2', ?1, ?2, 'ops-1', 'huge', 10, 10, 1e308, '2026-01-01T00:00:01Z')",
            rusqlite::params![trace1, msg1],
        )
        .unwrap();
    }

    let threads_json: Value = client
        .get(format!("{}/v1/control/threads", base_url))
        .bearer_auth(&ctrl_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let t_cost = threads_json["threads"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["latest_message"]["trace_id"].as_str() == Some(trace1.as_str()))
        .and_then(|t| t["total_cost_usd"].as_f64());
    assert!(
        t_cost.is_some_and(|c| c.is_finite() && c > 0.0),
        "list_threads total_cost_usd must be finite non-null number: {}",
        threads_json
    );

    let trace_json: Value = client
        .get(format!("{}/v1/control/traces/{}", base_url, trace1))
        .bearer_auth(&ctrl_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let tr_cost = trace_json["usage"]["total_cost_usd"].as_f64();
    assert!(
        tr_cost.is_some_and(|c| c.is_finite() && c > 0.0),
        "trace detail total_cost_usd must saturate to finite JSON number: {}",
        trace_json
    );
}

// =============================================================================
// 4. Independent mirror_file Failure vs Watch-Based Webhook Worker & Shutdown Flush
// =============================================================================

#[tokio::test]
async fn audit_mirror_file_failure_does_not_block_watch_webhook_worker_and_rejects_symlinks() {
    let received: Arc<Mutex<Vec<AuditCheckpoint>>> = Arc::new(Mutex::new(Vec::new()));
    let receiver_app = Router::new()
        .route(
            "/audit/checkpoints",
            post(
                |State(store): State<Arc<Mutex<Vec<AuditCheckpoint>>>>,
                 _headers: HeaderMap,
                 body: Bytes| async move {
                    if let Ok(cp) = serde_json::from_slice::<AuditCheckpoint>(&body) {
                        store.lock().unwrap().push(cp);
                    }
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

    let tmp = TempDir::new().unwrap();
    let hub_dir = tmp.path().join("hub");
    std::fs::create_dir_all(&hub_dir).unwrap();

    // Point mirror_file at a symlink -> mirror_checkpoint_to_file MUST reject symlinks!
    #[cfg(unix)]
    let broken_mirror_path = {
        let target = tmp.path().join("real-target.txt");
        std::fs::write(&target, "secret").unwrap();
        let sym = tmp.path().join("symlink-mirror.jsonl");
        std::os::unix::fs::symlink(&target, &sym).unwrap();
        sym
    };
    #[cfg(not(unix))]
    let broken_mirror_path = tmp.path().to_path_buf(); // directory path fails file write

    let kp = KeyPair::generate();
    let sample_cp = AuditCheckpoint::sign(&kp, 1, sha256_hex(b"ev1"), "2026-01-01T00:00:00Z".into());
    assert!(
        mirror_checkpoint_to_file(&sample_cp, &broken_mirror_path).is_err(),
        "mirror_checkpoint_to_file must reject symlink / non-regular file"
    );

    let ctrl_token = generate_token("apo_ctrl");
    let cfg = make_hub_config(
        &hub_dir,
        "alice",
        "post.alice.ts.net",
        &ctrl_token,
        AuditMirrorConfig {
            mirror_file: Some(broken_mirror_path.to_string_lossy().into()),
            mirror_webhook_url: Some(format!("http://{}/audit/checkpoints", wh_addr)),
            mirror_webhook_recipient_fp: None,
            allow_private_webhook_ips: false,
        },
        ControlCorsConfig::default(),
        120,
    );
    let db = Database::open(&hub_dir.join("apo.db")).unwrap();
    db.append_audit_sync(&generate_id("trc"), "test.one", "alice", "{}")
        .unwrap();

    let mut srv = start_server(cfg, db.clone(), kp.clone()).await.unwrap();

    // Even though mirror_file fails (symlink), sync_audit_checkpoint MUST still deliver to webhook!
    let cp1 = srv.state.sync_audit_checkpoint().await.unwrap().unwrap();
    assert_eq!(cp1.seq, 1);

    let mut saw_seq_1 = false;
    for _ in 0..40 {
        if received.lock().unwrap().iter().any(|c| c.seq == 1) {
            saw_seq_1 = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert!(
        saw_seq_1,
        "webhook mirror worker must still deliver checkpoint even when mirror_file fails"
    );

    // Append seq 2 WITHOUT calling sync_audit_checkpoint; shutdown_and_drain must flush it!
    db.append_audit_sync(&generate_id("trc"), "test.two", "alice", "{}")
        .unwrap();
    srv.shutdown_and_drain().await;

    assert!(
        received.lock().unwrap().iter().any(|c| c.seq == 2),
        "shutdown_and_drain must flush final audit checkpoint (seq=2) to webhook worker"
    );

    // Verify local checkpoint seq regression protection: if DB has seq < local checkpoint seq, error!
    {
        let conn = Connection::open(hub_dir.join("apo.db")).unwrap();
        conn.execute_batch("DROP TRIGGER trg_audit_events_no_delete;")
            .unwrap();
        conn.execute("DELETE FROM audit_events WHERE seq = 2", [])
            .unwrap();
    }
    assert!(
        db.write_checkpoint_sync(&kp, &hub_dir.join("audit-checkpoints.jsonl"))
            .is_err(),
        "write_checkpoint_sync must error when local checkpoint seq exceeds DB seq"
    );
}

// =============================================================================
// 5. Wiped DB + Empty/Missing Mirror Verify Failure & Single-Snapshot source=all
// =============================================================================

#[tokio::test]
async fn wiped_db_with_empty_or_missing_mirror_fails_verify_and_no_duplicate_errors() {
    let tmp = TempDir::new().unwrap();
    let hub_dir = tmp.path().join("hub");
    std::fs::create_dir_all(&hub_dir).unwrap();
    let mirror_file = tmp.path().join("mirror.jsonl");
    std::fs::write(&mirror_file, "").unwrap(); // empty mirror file!

    let kp = KeyPair::generate();
    kp.save_to_path(&hub_dir.join("ed25519.key.json")).unwrap();
    let ctrl_token = generate_token("apo_ctrl");
    let cfg = make_hub_config(
        &hub_dir,
        "alice",
        "post.alice.ts.net",
        &ctrl_token,
        AuditMirrorConfig {
            mirror_file: Some(mirror_file.to_string_lossy().into()),
            mirror_webhook_url: None,
            mirror_webhook_recipient_fp: None,
            allow_private_webhook_ips: false,
        },
        ControlCorsConfig::default(),
        120,
    );
    cfg.save(&hub_dir.join("hub.toml")).unwrap();

    // Wiped DB: 0 rows in audit_events + empty mirror_file
    let db = Database::open(&hub_dir.join("apo.db")).unwrap();
    let srv = start_server(cfg, db.clone(), kp.clone()).await.unwrap();
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let base_url = format!("http://{}", srv.http_addr);

    // 1. GET /v1/control/audit/verify?source=mirror MUST FAIL on wiped DB + empty mirror
    let r_mirror: Value = client
        .get(format!("{}/v1/control/audit/verify?source=mirror", base_url))
        .bearer_auth(&ctrl_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        r_mirror["valid"], false,
        "source=mirror must fail on wiped DB + empty mirror: {}",
        r_mirror
    );

    // 2. GET /v1/control/audit/verify?source=all MUST FAIL too when mirror is empty
    let r_all: Value = client
        .get(format!("{}/v1/control/audit/verify?source=all", base_url))
        .bearer_auth(&ctrl_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        r_all["valid"], false,
        "source=all must fail on wiped DB + empty mirror: {}",
        r_all
    );

    // 3. CLI `apo audit verify --checkpoints <empty_or_missing>` MUST FAIL on wiped DB
    let bin = env!("CARGO_BIN_EXE_apo");
    let cli_empty = Command::new(bin)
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
        !cli_empty.status.success(),
        "CLI --checkpoints must fail when checkpoint file is empty on wiped DB"
    );

    let missing_file = tmp.path().join("does-not-exist.jsonl");
    let cli_missing = Command::new(bin)
        .args([
            "audit",
            "verify",
            "--data-dir",
            hub_dir.to_str().unwrap(),
            "--checkpoints",
            missing_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        !cli_missing.status.success(),
        "CLI --checkpoints must fail when checkpoint file is missing on wiped DB"
    );

    // 4. Single-snapshot verify_audit_keyring_sources must report DB tamper ONCE (not twice!)
    db.append_audit_sync(&generate_id("trc"), "ev.one", "alice", "{}")
        .unwrap();
    srv.state.sync_audit_checkpoint().await.unwrap();
    {
        let conn = Connection::open(hub_dir.join("apo.db")).unwrap();
        conn.execute_batch("DROP TRIGGER trg_audit_events_no_update;")
            .unwrap();
        conn.execute(
            "UPDATE audit_events SET details_json = '{\"tampered\":true}' WHERE seq = 1",
            [],
        )
        .unwrap();
    }
    let keyring = vec![(kp.kid.clone(), kp.public_hex())];
    let report = db
        .verify_audit_keyring_sources(
            vec![
                CheckpointSource {
                    label: None,
                    path: hub_dir.join("audit-checkpoints.jsonl"),
                    require_non_empty: false,
                },
                CheckpointSource {
                    label: Some("mirror".into()),
                    path: mirror_file,
                    require_non_empty: true,
                },
            ],
            keyring,
        )
        .await
        .unwrap();
    assert!(!report.valid);
    let hash_mismatch_count = report
        .errors
        .iter()
        .filter(|e| e.contains("hash mismatch (tampered payload)"))
        .count();
    assert_eq!(
        hash_mismatch_count, 1,
        "DB chain tamper error must be reported once, not duplicated across sources: {:?}",
        report.errors
    );
}

// =============================================================================
// 6. OpenAPI Completeness, Version Alignment & CORS Vary Header Handling
// =============================================================================

#[tokio::test]
async fn openapi_completeness_version_alignment_status_seq_and_vary_header() {
    let tmp = TempDir::new().unwrap();
    let hub_dir = tmp.path().join("hub");
    std::fs::create_dir_all(&hub_dir).unwrap();

    let kp = KeyPair::generate();
    let ctrl_token = generate_token("apo_ctrl");
    let cfg = make_hub_config(
        &hub_dir,
        "alice",
        "post.alice.ts.net",
        &ctrl_token,
        AuditMirrorConfig::default(),
        ControlCorsConfig {
            allow_loopback_dev: true,
            allowed_origins: Vec::new(),
        },
        120,
    );
    let db = Database::open(&hub_dir.join("apo.db")).unwrap();
    let srv = start_server(cfg, db, kp).await.unwrap();
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let base_url = format!("http://{}", srv.http_addr);

    // 1. OpenAPI completeness & info.version matches Cargo.toml
    let spec_resp = client
        .get(format!("{}/v1/control/openapi.yaml", base_url))
        .bearer_auth(&ctrl_token)
        .send()
        .await
        .unwrap();
    assert_eq!(spec_resp.status(), StatusCode::OK);
    let yaml_text = spec_resp.text().await.unwrap();
    let parsed: serde_yaml::Value = serde_yaml::from_str(&yaml_text).unwrap();
    assert_eq!(
        parsed["info"]["version"].as_str(),
        Some(env!("CARGO_PKG_VERSION")),
        "OpenAPI info.version must match Cargo.toml package version"
    );

    let paths = parsed["paths"].as_mapping().unwrap();
    for expected in [
        "/v1/control/openapi.yaml",
        "/v1/control/events",
        "/v1/control/threads",
        "/v1/control/threads/{id}",
        "/v1/control/halts",
        "/v1/control/halts/{scope}",
        "/v1/control/halt",
        "/v1/control/resume",
        "/v1/control/trace/{msg_id}",
        "/v1/control/traces/{trace_id}",
        "/v1/control/hosts",
        "/v1/control/hosts/enroll",
        "/v1/control/hosts/{host_id}/revoke",
        "/v1/control/sessions",
        "/v1/control/peers",
        "/v1/control/contacts",
        "/v1/control/audit",
        "/v1/control/audit/verify",
        "/v1/control/status",
        "/v1/control/approvals",
        "/v1/control/approvals/{id}/bootstrap-nonce",
        "/v1/control/approvals/{id}/approve",
        "/v1/control/approvals/{id}/reject",
        "/v1/control/outbox",
    ] {
        assert!(
            paths.contains_key(serde_yaml::Value::String(expected.into())),
            "OpenAPI spec missing live Control Plane route: {}",
            expected
        );
    }

    // 2. /v1/control/status exposes current_event_seq AND includes Vary: Origin even without Origin header!
    let status_no_origin = client
        .get(format!("{}/v1/control/status", base_url))
        .bearer_auth(&ctrl_token)
        .send()
        .await
        .unwrap();
    assert_eq!(status_no_origin.status(), StatusCode::OK);
    let vary_get = status_no_origin
        .headers()
        .get("vary")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        vary_get
            .split(',')
            .any(|t| t.trim().eq_ignore_ascii_case("origin")),
        "GET /v1/control/* with allow_loopback_dev=true must include Vary: Origin even without Origin header, got '{}'",
        vary_get
    );
    let status_json: Value = status_no_origin.json().await.unwrap();
    assert!(
        status_json["current_event_seq"].is_i64(),
        "/v1/control/status must expose integer current_event_seq: {}",
        status_json
    );

    // 3. OPTIONS preflight includes Vary: Origin, Access-Control-Request-Method, Access-Control-Request-Headers
    let opt_resp = client
        .request(reqwest::Method::OPTIONS, format!("{}/v1/control/status", base_url))
        .header("Origin", "http://127.0.0.1:5173")
        .send()
        .await
        .unwrap();
    assert_eq!(opt_resp.status(), StatusCode::NO_CONTENT);
    let vary_opt = opt_resp
        .headers()
        .get("vary")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    for required_tok in [
        "origin",
        "access-control-request-method",
        "access-control-request-headers",
    ] {
        assert!(
            vary_opt
                .split(',')
                .any(|t| t.trim().eq_ignore_ascii_case(required_tok)),
            "OPTIONS Vary header '{}' missing '{}'",
            vary_opt,
            required_tok
        );
    }
}

// =============================================================================
// 7. Webhook Clients Ignore Proxy Environment Variables (.no_proxy())
// =============================================================================

#[tokio::test]
async fn webhook_delivery_bypasses_http_proxy_env_via_no_proxy() {
    // Point HTTP_PROXY / ALL_PROXY at a blackhole loopback port (1).
    // Both `app.webhook_http` (IP literal) and the DNS-pinned client (`localhost`) must ignore
    // proxy env vars via `.no_proxy()` and deliver directly to the local receiver.
    std::env::set_var("HTTP_PROXY", "http://127.0.0.1:1");
    std::env::set_var("ALL_PROXY", "http://127.0.0.1:1");
    std::env::remove_var("NO_PROXY");

    let hits: Arc<Mutex<usize>> = Arc::new(Mutex::new(0));
    let app = Router::new()
        .route(
            "/cp",
            post(|State(cnt): State<Arc<Mutex<usize>>>| async move {
                *cnt.lock().unwrap() += 1;
                StatusCode::OK
            }),
        )
        .with_state(hits.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let tmp = TempDir::new().unwrap();
    let hub_dir = tmp.path().join("hub");
    std::fs::create_dir_all(&hub_dir).unwrap();
    let kp = KeyPair::generate();
    let ctrl_token = generate_token("apo_ctrl");
    let cfg = make_hub_config(
        &hub_dir,
        "alice",
        "post.alice.ts.net",
        &ctrl_token,
        AuditMirrorConfig::default(),
        ControlCorsConfig::default(),
        120,
    );
    let db = Database::open(&hub_dir.join("apo.db")).unwrap();
    let srv = start_server(cfg, db, kp.clone()).await.unwrap();

    let cp = AuditCheckpoint::sign(&kp, 1, sha256_hex(b"ev"), "2026-01-01T00:00:00Z".into());

    // 1. IP literal URL -> uses AppState::webhook_http (.no_proxy())
    deliver_checkpoint_webhook_once(&srv.state, &format!("http://{}/cp", addr), &cp)
        .await
        .expect("IP literal webhook delivery must ignore HTTP_PROXY via .no_proxy()");

    // 2. Hostname URL (`localhost`) -> uses DNS-pinned reqwest::Client (.no_proxy() + .resolve_to_addrs())
    deliver_checkpoint_webhook_once(
        &srv.state,
        &format!("http://localhost:{}/cp", addr.port()),
        &cp,
    )
    .await
    .expect("DNS-pinned webhook delivery must ignore HTTP_PROXY via .no_proxy()");

    assert_eq!(*hits.lock().unwrap(), 2);
}
