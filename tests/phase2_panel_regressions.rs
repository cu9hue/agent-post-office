use apo::config::{
    BrokerLimits, ContactEntry, ContactKey, ContactKind, ContactsConfig, FastLaneHandlerConfig,
    HubConfig, NotificationsConfig,
};
use apo::crypto::{
    format_utc_rfc3339, generate_token, normalize_public_authority, sha256_hex, KeyPair,
};
use apo::db::models::{ApoError, FederationEnvelope};
use apo::db::phase2::BreakerDecision;
use apo::db::Database;
use apo::policy::sandbox::{
    enforce_strict_input_schema, run_sandboxed_process, validate_json_schema, FastLaneSemaphores,
};
use apo::policy::Tier;
use apo::server::federation::{build_signed_federation_headers, FEDERATION_MEDIA_TYPE};
use apo::server::ui::validate_webhook_url;
use apo::server::{start_server, UpsertSessionResponse};
use chrono::{Duration, Utc};
use rusqlite::Connection;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;
use tempfile::TempDir;

fn make_hub_config(dir: &Path, owner: &str, authority: &str, ctrl_token: &str) -> HubConfig {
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
        discovery: Default::default(),
        audit: Default::default(),
        control_cors: Default::default(),
    }
}

fn write_exec(dir: &Path, name: &str, content: &str) -> String {
    let p = dir.join(name);
    std::fs::write(&p, content).unwrap();
    let mut perms = std::fs::metadata(&p).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&p, perms).unwrap();
    p.to_string_lossy().to_string()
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
        .json()
        .await
        .unwrap()
}

#[tokio::test]
async fn panel_unit_regressions_schema_ssrf_url_semaphore_and_key_selection() {
    // Nit #3: uppercase scheme URL canonicalization
    assert_eq!(
        normalize_public_authority("HTTPS://Post.Alice.TS.Net:443/v1/federation"),
        "post.alice.ts.net"
    );

    // Should-fix #5: IPv4-mapped IPv6 metadata SSRF rejection
    assert!(validate_webhook_url("http://[::ffff:169.254.169.254]/latest/meta-data").is_err());

    // Should-fix #16: enforce_strict_input_schema hardens $defs, oneOf, and union types
    let raw_schema = json!({
        "$defs": {
            "Item": {
                "type": ["object", "null"],
                "properties": { "name": { "type": "string" } }
            }
        },
        "oneOf": [
            {
                "type": "object",
                "properties": { "a": { "type": "string" } },
                "required": ["a"]
            },
            {
                "type": "object",
                "properties": { "item": { "$ref": "#/$defs/Item" } },
                "required": ["item"]
            }
        ]
    });
    let strict = enforce_strict_input_schema(&raw_schema);
    assert!(validate_json_schema(&strict, &json!({ "a": "ok" }), "test").is_ok());
    assert!(validate_json_schema(&strict, &json!({ "a": "ok", "smuggled": 1 }), "test").is_err());
    assert!(
        validate_json_schema(&strict, &json!({ "item": { "name": "ok", "extra": true } }), "test")
            .is_err()
    );

    // Should-fix #14: reject external $ref (no HTTP/file fetches inside Tokio)
    let ext_ref_schema = json!({ "$ref": "http://127.0.0.1:9999/schema.json" });
    assert!(validate_json_schema(&ext_ref_schema, &json!({}), "test").is_err());

    // Blocker #10: FastLaneSemaphores never allows > cap when max_concurrency shrinks mid-flight
    let sems = FastLaneSemaphores::new();
    let p1 = sems.try_acquire("h1", 2).unwrap();
    let p2 = sems.try_acquire("h1", 2).unwrap();
    assert!(matches!(
        sems.try_acquire("h1", 1),
        Err(ApoError::TooManyRequests(_))
    ));
    drop(p1);
    // 1 still active, cap 1 -> still full
    assert!(matches!(
        sems.try_acquire("h1", 1),
        Err(ApoError::TooManyRequests(_))
    ));
    drop(p2);
    let _p3 = sems.try_acquire("h1", 1).unwrap();

    // Blocker #14: ContactEntry::first_valid_key selects newest non-expiring rotated key
    let now = format_utc_rfc3339(Utc::now());
    let contact = ContactEntry {
        keys: vec![
            ContactKey {
                kid: "old_expiring".into(),
                public_key: "aa".repeat(32),
                valid_until: Some(format_utc_rfc3339(Utc::now() + Duration::hours(2))),
            },
            ContactKey {
                kid: "new_active".into(),
                public_key: "bb".repeat(32),
                valid_until: None,
            },
        ],
        ..Default::default()
    };
    assert_eq!(
        contact.first_valid_key(&now).unwrap().kid,
        "new_active",
        "must prefer newest active rotated key over older expiring key at index 0"
    );

    // Should-fix #18: verbose stderr (>8 KiB) must NOT kill healthy subprocess with SIGPIPE
    let tmp = TempDir::new().unwrap();
    let verbose_script = write_exec(
        tmp.path(),
        "verbose_stderr.sh",
        "#!/bin/sh\nfor i in $(seq 1 400); do echo 'stderr diagnostic line 0123456789abcdef' >&2; done\necho '{\"ok\":true}'\n",
    );
    let out = run_sandboxed_process(
        &verbose_script,
        &[],
        &["PATH".into()],
        &BTreeMap::new(),
        b"{}",
        std::time::Duration::from_secs(5),
        4096,
        None,
        None,
    )
    .await
    .expect("verbose stderr must drain cleanly without SIGPIPE");
    assert_eq!(serde_json::from_slice::<Value>(&out).unwrap(), json!({ "ok": true }));
}

#[tokio::test]
async fn panel_db_regressions_ttl_clamp_expired_approval_breaker_outbox_fencing_and_empty_thread() {
    let tmp = TempDir::new().unwrap();
    let db = Database::open(&tmp.path().join("apo.db")).unwrap();

    // Blocker #1: extreme ttl_seconds must NOT panic the single-writer SQLite thread
    let contact = ContactEntry {
        contact_id: Some("bob".into()),
        kind: Some(ContactKind::Federated),
        ..Default::default()
    };
    let huge_ttl_env = FederationEnvelope {
        protocol_version: "1".into(),
        remote_msg_id: "huge_ttl_1".into(),
        remote_thread_id: Some("".into()), // Should-fix #19: empty remote_thread_id
        in_reply_to_remote_id: None,
        trace_id: None,
        from_addr: "ops@bob".into(),
        to_addr: "inbox@alice".into(),
        kind: "message".into(),
        handler_name: None,
        subject: None,
        body: Some("First msg".into()),
        structured_params: None,
        proposal: None,
        hop_count: 0,
        ttl_seconds: Some(i64::MAX),
    };
    let r1 = db
        .ingest_federation_inbound(
            "alice".into(),
            "bob".into(),
            contact.clone(),
            huge_ttl_env,
            false,
            None,
            BrokerLimits::default(),
            3600,
        )
        .await
        .expect("huge ttl_seconds must clamp safely without panicking writer thread");

    // Second message with empty remote_thread_id MUST get a separate thread (not collapse!)
    let empty_rtid_env2 = FederationEnvelope {
        protocol_version: "1".into(),
        remote_msg_id: "empty_rtid_2".into(),
        remote_thread_id: Some("   ".into()),
        in_reply_to_remote_id: None,
        trace_id: None,
        from_addr: "ops@bob".into(),
        to_addr: "inbox@alice".into(),
        kind: "message".into(),
        handler_name: None,
        subject: None,
        body: Some("Second unrelated msg".into()),
        structured_params: None,
        proposal: None,
        hop_count: 0,
        ttl_seconds: Some(3600),
    };
    let r2 = db
        .ingest_federation_inbound(
            "alice".into(),
            "bob".into(),
            contact.clone(),
            empty_rtid_env2,
            false,
            None,
            BrokerLimits::default(),
            3600,
        )
        .await
        .unwrap();
    assert_ne!(
        r1.message.thread_id, r2.message.thread_id,
        "empty remote_thread_id must not collapse unrelated messages into one thread"
    );

    // Blocker #5: expired newest approval commits `decision = 'expired'` and does NOT wedge latest lookup
    let apr1_id = r1.approval.unwrap().approval_id;
    let apr2_id = r2.approval.unwrap().approval_id;
    {
        let conn = Connection::open(tmp.path().join("apo.db")).unwrap();
        let past = format_utc_rfc3339(Utc::now() - Duration::minutes(5));
        conn.execute(
            "UPDATE approvals SET expires_at = ?1 WHERE approval_id = ?2",
            rusqlite::params![past, apr2_id],
        )
        .unwrap();
    }
    // get_latest_pending_approval must skip expired apr2 and return valid apr1!
    let latest = db.get_latest_pending_approval().await.unwrap().unwrap();
    assert_eq!(latest.approval.approval_id, apr1_id);

    // Explicitly approving expired apr2 must return Conflict AND commit decision = 'expired'!
    let exp_res = db
        .approve_pending_approval(
            "alice".into(),
            apr2_id.clone(),
            "human".into(),
            Some("too late".into()),
            None,
            3600,
        )
        .await;
    assert!(matches!(exp_res, Err(ApoError::Conflict(_))));
    let reloaded_apr2 = db.get_approval(apr2_id).await.unwrap().unwrap();
    assert_eq!(reloaded_apr2.approval.decision, "expired");

    // Blocker #7: Circuit breaker half_open reserves single probe
    let (host, _) = db
        .enroll_host_sync("ops", Tier::PrivilegedOps, None, "alice")
        .unwrap();
    let (sess, _) = db
        .upsert_session(
            host.clone(),
            "claude".into(),
            "s1".into(),
            None,
            None,
            Some("ops-1".into()),
            false,
        )
        .await
        .unwrap();
    let sent = db
        .send_outbound_federated(
            "alice".into(),
            sess,
            host,
            "bob".into(),
            "inbox".into(),
            contact,
            Some("hello".into()),
            None,
            "message".into(),
            None,
            None,
            None,
            None,
            3600,
            BrokerLimits::default(),
        )
        .await
        .unwrap();
    let claimed = db.claim_due_outbox_items(4, 30).await.unwrap();
    assert_eq!(claimed.len(), 1);
    let (obx_item, obx_msg, _, _) = &claimed[0];
    let real_lock = obx_item.locked_until.clone().unwrap();

    // Blocker #8: stale lock token must fail outbox mutation without mutating status or breaker
    let stale_ok = db
        .mark_outbox_delivered(
            obx_item.id.clone(),
            "1999-01-01T00:00:00Z".into(),
            obx_msg.id.clone(),
            "bob".into(),
        )
        .await
        .unwrap();
    assert!(!stale_ok, "stale locked_until must not commit delivery");

    // Blocker #9: active locked outbox row must be excluded from expire_overdue_messages
    {
        let conn = Connection::open(tmp.path().join("apo.db")).unwrap();
        let past = format_utc_rfc3339(Utc::now() - Duration::minutes(1));
        conn.execute(
            "UPDATE message_state SET expires_at = ?1 WHERE message_id = ?2",
            rusqlite::params![past, obx_msg.id],
        )
        .unwrap();
    }
    let expired_cnt = db.expire_overdue_messages("alice".into()).await.unwrap();
    assert_eq!(
        expired_cnt, 0,
        "actively locked outbox message must not expire while in flight"
    );

    // Should-fix #9: schedule_outbox_retry records the message's real trace_id
    let retry_ok = db
        .schedule_outbox_retry(
            obx_item.id.clone(),
            real_lock,
            obx_msg.id.clone(),
            "bob".into(),
            1,
            50,
            "http_503".into(),
            1, // threshold 1 -> opens circuit breaker!
            1,
        )
        .await
        .unwrap();
    assert!(retry_ok);
    let trace = db.get_trace(sent.message.id.clone()).await.unwrap().unwrap();
    assert!(
        trace
            .audit_events
            .iter()
            .any(|e| e.event_type == "outbox.retry_scheduled"),
        "outbox.retry_scheduled must appear under the message's trace_id"
    );

    // Force breaker next_probe_at into the past and verify single-probe half_open reservation!
    {
        let conn = Connection::open(tmp.path().join("apo.db")).unwrap();
        let past = format_utc_rfc3339(Utc::now() - Duration::seconds(5));
        conn.execute(
            "UPDATE circuit_breakers SET next_probe_at = ?1 WHERE contact_id = 'bob'",
            rusqlite::params![past],
        )
        .unwrap();
    }
    let d1 = db
        .check_and_prepare_circuit_breaker("bob".into(), 15)
        .await
        .unwrap();
    assert!(matches!(d1, BreakerDecision::HalfOpenProbe));
    let d2 = db
        .check_and_prepare_circuit_breaker("bob".into(), 15)
        .await
        .unwrap();
    assert!(
        matches!(d2, BreakerDecision::Open { .. }),
        "second concurrent caller during half_open probe must see Open, got {:?}",
        d2
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn panel_e2e_from_card_auth_fast_lane_retry_reply_release_synthetic_sender_and_key_rotation() {
    let tmp = TempDir::new().unwrap();
    let alice_dir = tmp.path().join("alice");
    let bob_dir = tmp.path().join("bob");
    let scripts_dir = tmp.path().join("scripts");
    std::fs::create_dir_all(&alice_dir).unwrap();
    std::fs::create_dir_all(&bob_dir).unwrap();
    std::fs::create_dir_all(&scripts_dir).unwrap();

    let alice_kp = KeyPair::generate();
    let bob_kp_old = KeyPair::generate();
    let bob_kp_new = KeyPair::generate();
    alice_kp.save_to_path(&alice_dir.join("ed25519.key.json")).unwrap();
    bob_kp_old
        .save_to_path(&bob_dir.join("ed25519.old.key.json"))
        .unwrap();
    bob_kp_new
        .save_to_path(&bob_dir.join("ed25519.key.json"))
        .unwrap();

    let alice_ctrl = generate_token("apo_ctrl");
    let bob_ctrl = generate_token("apo_ctrl");

    let alice_cfg = make_hub_config(&alice_dir, "alice", "post.alice.ts.net", &alice_ctrl);
    let mut bob_cfg = make_hub_config(&bob_dir, "bob", "post.bob.ts.net", &bob_ctrl);
    // Blocker #14: Configure rotated old key in hub.toml `extra_key_paths`
    bob_cfg
        .extra_key_paths
        .push(bob_dir.join("ed25519.old.key.json").to_string_lossy().into());
    alice_cfg.save(&alice_dir.join("hub.toml")).unwrap();
    bob_cfg.save(&bob_dir.join("hub.toml")).unwrap();

    // Write an audit event + checkpoint signed with bob_kp_old BEFORE starting server with bob_kp_new
    let bob_db = Database::open(&bob_dir.join("apo.db")).unwrap();
    bob_db
        .append_audit_sync("trc_pre_rot", "hub.pre_rotation", "bob", "{}")
        .unwrap();
    bob_db
        .write_checkpoint_sync(&bob_kp_old, &bob_dir.join("audit-checkpoints.jsonl"))
        .unwrap();

    // Also add an event + checkpoint signed with bob_kp_new
    bob_db
        .append_audit_sync("trc_post_rot", "hub.post_rotation", "bob", "{}")
        .unwrap();
    bob_db
        .write_checkpoint_sync(&bob_kp_new, &bob_dir.join("audit-checkpoints.jsonl"))
        .unwrap();

    let alice_db = Database::open(&alice_dir.join("apo.db")).unwrap();
    let (_alice_ops_h, alice_ops_tok) = alice_db
        .enroll_host_sync("alice-ops", Tier::PrivilegedOps, None, "alice")
        .unwrap();
    let (_alice_dev_h, alice_dev_tok) = alice_db
        .enroll_host_sync("alice-dev", Tier::UntrustedDev, None, "alice")
        .unwrap();

    let mut alice_srv = start_server(alice_cfg, alice_db, alice_kp.clone())
        .await
        .unwrap();
    let mut bob_srv = start_server(bob_cfg, bob_db, bob_kp_new.clone())
        .await
        .unwrap();
    alice_srv.state.configure_outbox_tuning(3, 1, 50);
    bob_srv.state.configure_outbox_tuning(3, 1, 50);

    let client = reqwest::Client::new();

    // Blocker #14: Control Plane `/v1/control/audit/verify` passes across rotated keys!
    let verify_resp: Value = client
        .get(format!("http://{}/v1/control/audit/verify", bob_srv.http_addr))
        .bearer_auth(&bob_ctrl)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(verify_resp["valid"], json!(true), "verify: {}", verify_resp);
    assert_eq!(verify_resp["checkpoints_verified"], json!(2));

    // Blocker #2: `apo contact export` from Alice advertises `check_prod_db`,
    // `apo contact add --from-card` on Bob MUST NOT grant Alice inbound execution of `check_prod_db`!
    let flaky_flag = tmp.path().join("flaky_once.flag");
    let flaky_script = write_exec(
        &scripts_dir,
        "flaky_once.sh",
        &format!(
            "#!/bin/sh\ncat >/dev/null\nif [ ! -f \"{}\" ]; then touch \"{}\"; echo 'transient failure' >&2; exit 1; fi\necho '{{\"ok\":true}}'\n",
            flaky_flag.display(),
            flaky_flag.display()
        ),
    );
    let mut alice_contacts = ContactsConfig::default();
    alice_contacts.fast_lane_handlers.insert(
        "check_prod_db".into(),
        FastLaneHandlerConfig {
            command: flaky_script.clone(),
            args: vec![],
            env_allowlist: vec!["PATH".into()],
            env: BTreeMap::new(),
            input_schema: json!({ "type": "object" }),
            output_schema: json!({ "type": "object" }),
            timeout_seconds: 5,
            max_concurrency: 1,
            max_stdout_bytes: 4096,
            rlimit_as_bytes: None,
            rlimit_nproc: None,
            name: None,
            description: None,
            public: false,
        },
    );
    alice_contacts.contacts.insert(
        "bob".into(),
        ContactEntry {
            contact_id: Some("bob".into()),
            kind: Some(ContactKind::Federated),
            endpoint: Some(format!("http://{}", bob_srv.http_addr)),
            public_authority: Some("post.bob.ts.net".into()),
            trust_tier: Some("org_peer".into()),
            keys: vec![ContactKey {
                kid: bob_kp_new.kid.clone(),
                public_key: bob_kp_new.public_hex(),
                valid_until: None,
            }],
            ..Default::default()
        },
    );
    alice_contacts
        .save(&alice_dir.join("contacts.yaml"))
        .unwrap();

    let bin = env!("CARGO_BIN_EXE_apo");
    let exported = Command::new(bin)
        .args([
            "contact",
            "export",
            "--data-dir",
            alice_dir.to_str().unwrap(),
            "--format",
            "json",
            "--endpoint",
            &format!("http://{}", alice_srv.http_addr),
        ])
        .output()
        .unwrap();
    assert!(exported.status.success());
    let card_path = tmp.path().join("alice_card.json");
    std::fs::write(&card_path, &exported.stdout).unwrap();

    let imported = Command::new(bin)
        .args([
            "contact",
            "add",
            "--data-dir",
            bob_dir.to_str().unwrap(),
            "--from-card",
            card_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        imported.status.success(),
        "import failed: {}",
        String::from_utf8_lossy(&imported.stderr)
    );

    // Configure local `check_prod_db` AND `flaky_once` handlers on Bob, but only authorize `flaky_once` for Alice.
    let mut bob_contacts = ContactsConfig::load(&bob_dir.join("contacts.yaml")).unwrap();
    let alice_entry = bob_contacts.contacts.get_mut("alice").unwrap();
    assert!(
        alice_entry.allowed_inbound_fast_lane_handlers.is_empty(),
        "--from-card MUST NOT auto-populate allowed_inbound_fast_lane_handlers"
    );
    assert_eq!(
        alice_entry.remote_fast_lane_handlers,
        vec!["check_prod_db".to_string()]
    );
    alice_entry
        .allowed_inbound_fast_lane_handlers
        .push("flaky_once".into());
    for hname in ["check_prod_db", "flaky_once"] {
        bob_contacts.fast_lane_handlers.insert(
            hname.into(),
            FastLaneHandlerConfig {
                command: flaky_script.clone(),
                args: vec![],
                env_allowlist: vec!["PATH".into()],
                env: BTreeMap::new(),
                input_schema: json!({ "type": "object" }),
                output_schema: json!({ "type": "object" }),
                timeout_seconds: 5,
                max_concurrency: 1,
                max_stdout_bytes: 4096,
                rlimit_as_bytes: None,
                rlimit_nproc: None,
                name: None,
                description: None,
                public: false,
            },
        );
    }
    bob_contacts.save(&bob_dir.join("contacts.yaml")).unwrap();

    let send_to_bob = |env: &FederationEnvelope, fp: &str| {
        let raw = serde_json::to_vec(env).unwrap();
        let hdrs = build_signed_federation_headers(
            &alice_kp,
            "alice",
            "POST",
            "post.bob.ts.net",
            "/v1/federation/inbox",
            fp,
            FEDERATION_MEDIA_TYPE,
            &raw,
            None,
            None,
        );
        let mut req = client
            .post(format!("http://{}/v1/federation/inbox", bob_srv.http_addr))
            .header("content-type", FEDERATION_MEDIA_TYPE)
            .body(raw);
        for (k, v) in hdrs {
            req = req.header(k, v);
        }
        req
    };

    // Unauthorized Fast Lane handler from Contact Card -> 403!
    let unauth_fl = FederationEnvelope {
        protocol_version: "1".into(),
        remote_msg_id: "unauth_fl_1".into(),
        remote_thread_id: None,
        in_reply_to_remote_id: None,
        trace_id: None,
        from_addr: "ops@alice".into(),
        to_addr: "inbox@bob".into(),
        kind: "fast_lane_request".into(),
        handler_name: Some("check_prod_db".into()),
        subject: None,
        body: None,
        structured_params: Some(json!({})),
        proposal: None,
        hop_count: 0,
        ttl_seconds: Some(300),
    };
    let r_unauth = send_to_bob(&unauth_fl, &bob_kp_new.pubkey_fingerprint())
        .send()
        .await
        .unwrap();
    assert_eq!(r_unauth.status().as_u16(), 403);

    // Blocker #4: Retryable Fast Lane failure (502) -> retrying SAME remote_msg_id re-executes and succeeds!
    // Also tests Blocker #14 by signing with `bob_kp_old` fingerprint (loaded from extra_key_paths)!
    let flaky_fl = FederationEnvelope {
        protocol_version: "1".into(),
        remote_msg_id: "flaky_fl_retry_1".into(),
        remote_thread_id: None,
        in_reply_to_remote_id: None,
        trace_id: None,
        from_addr: "ops@alice".into(),
        to_addr: "inbox@bob".into(),
        kind: "fast_lane_request".into(),
        handler_name: Some("flaky_once".into()),
        subject: None,
        body: None,
        structured_params: Some(json!({})),
        proposal: None,
        hop_count: 0,
        ttl_seconds: Some(300),
    };
    // A malformed revocation edit must not leave the cached allowlist active.
    std::fs::write(bob_dir.join("contacts.yaml"), "contacts: [").unwrap();
    let unavailable = send_to_bob(&flaky_fl, &bob_kp_old.pubkey_fingerprint())
        .send()
        .await
        .unwrap();
    assert_eq!(unavailable.status().as_u16(), 503);
    bob_contacts.save(&bob_dir.join("contacts.yaml")).unwrap();

    let r_fail = send_to_bob(&flaky_fl, &bob_kp_old.pubkey_fingerprint())
        .send()
        .await
        .unwrap();
    assert_eq!(r_fail.status().as_u16(), 502);

    let r_retry = send_to_bob(&flaky_fl, &bob_kp_new.pubkey_fingerprint())
        .send()
        .await
        .unwrap();
    assert_eq!(r_retry.status().as_u16(), 200);
    let r_retry_json: Value = r_retry.json().await.unwrap();
    assert_eq!(r_retry_json["state"], json!("completed"));
    assert_eq!(r_retry_json["structured_result"], json!({ "ok": true }));

    // Blocker #12: Reply to Bob's synthetic `human@bob` answer must go to pending_approval (NOT black-holed!)
    let qa_env = FederationEnvelope {
        protocol_version: "1".into(),
        remote_msg_id: "qa_synth_1".into(),
        remote_thread_id: None,
        in_reply_to_remote_id: None,
        trace_id: None,
        from_addr: "ops@alice".into(),
        to_addr: "inbox@bob".into(),
        kind: "message".into(),
        handler_name: None,
        subject: Some("Q".into()),
        body: Some("Initial Q".into()),
        structured_params: None,
        proposal: None,
        hop_count: 0,
        ttl_seconds: Some(3600),
    };
    let qa_resp: Value = send_to_bob(&qa_env, &bob_kp_new.pubkey_fingerprint())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let qa_apr_id = qa_resp["approval_id"].as_str().unwrap().to_string();
    let apr_out: Value = client
        .post(format!(
            "http://{}/v1/control/approvals/{}/approve",
            bob_srv.http_addr, qa_apr_id
        ))
        .bearer_auth(&bob_ctrl)
        .json(&json!({ "reply": "Bob human answer" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let human_reply_msg_id = apr_out["reply_message_id"].as_str().unwrap().to_string();

    // A legacy session can share the synthetic sender's name.
    let (legacy, _) = bob_srv
        .state
        .db
        .enroll_host_sync("legacy", Tier::UntrustedDev, None, "bob")
        .unwrap();
    Connection::open(bob_dir.join("apo.db")).unwrap().execute(
        "INSERT INTO sessions (agent_id, host_id, runtime, runtime_sess_id, session_secret_hash, last_seen_at)
         VALUES ('human', ?1, 'claude', 'legacy', 'unused', ?2)",
        [legacy.host_id, format_utc_rfc3339(Utc::now())],
    ).unwrap();

    // Alice sends a follow-up referencing Bob's `human@bob` outbound reply ID!
    let followup_env = FederationEnvelope {
        protocol_version: "1".into(),
        remote_msg_id: "qa_synth_followup_1".into(),
        remote_thread_id: None,
        in_reply_to_remote_id: Some(human_reply_msg_id),
        trace_id: None,
        from_addr: "ops@alice".into(),
        to_addr: "human@bob".into(),
        kind: "reply".into(),
        handler_name: None,
        subject: Some("Re: Q".into()),
        body: Some("Follow-up question for Bob".into()),
        structured_params: None,
        proposal: None,
        hop_count: 0,
        ttl_seconds: Some(3600),
    };
    let followup_resp: Value = send_to_bob(&followup_env, &bob_kp_new.pubkey_fingerprint())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        followup_resp["state"],
        json!("pending_approval"),
        "reply to synthetic human@bob must route to pending_approval instead of black-holing"
    );

    // Blocker #3: `queue_federated_reply_release` enforces participant ACL, halts, and parent fence_token!
    let alice_base = format!("http://{}", alice_srv.http_addr);
    let ops_sess: UpsertSessionResponse = client
        .post(format!("{}/v1/host/sessions/upsert", alice_base))
        .bearer_auth(&alice_ops_tok)
        .json(&json!({
            "runtime": "claude",
            "runtime_sess_id": "ops-rr",
            "preferred_agent_id": "ops-rr"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ops_secret = ops_sess.session_secret.clone().unwrap();

    let dev_sess: UpsertSessionResponse = client
        .post(format!("{}/v1/host/sessions/upsert", alice_base))
        .bearer_auth(&alice_dev_tok)
        .json(&json!({
            "runtime": "claude",
            "runtime_sess_id": "dev-rr",
            "preferred_agent_id": "dev-rr"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let dev_secret = dev_sess.session_secret.clone().unwrap();

    // Ops sends to Bob -> Bob answers via human_qa -> Alice's ops-rr receives inbound reply
    let send_out = mcp_call(
        &client,
        &alice_base,
        &alice_ops_tok,
        "send_message",
        json!({
            "agent_id": ops_sess.agent_id,
            "session_secret": ops_secret,
            "to": "inbox@bob",
            "body": "Need answer for reply_release test"
        }),
    )
    .await;
    let out_msg_id = send_out["result"]["structuredContent"]["message_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Wait for Bob to receive and approve
    let mut bob_apr_for_rr = String::new();
    for _ in 0..40 {
        let pending = bob_srv
            .state
            .db
            .list_approvals(Some("pending".into()), None, None)
            .await
            .unwrap();
        if let Some(found) = pending
            .iter()
            .find(|a| a.message.remote_msg_id.as_deref() == Some(out_msg_id.as_str()))
        {
            bob_apr_for_rr = found.approval.approval_id.clone();
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(!bob_apr_for_rr.is_empty());

    let _: Value = client
        .post(format!(
            "http://{}/v1/control/approvals/{}/approve",
            bob_srv.http_addr, bob_apr_for_rr
        ))
        .bearer_auth(&bob_ctrl)
        .json(&json!({ "reply": "Here is Bob's answer" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // Wait for ops-rr to claim Bob's reply with a lease + fence_token!
    let mut inbound_reply_id = String::new();
    let mut inbound_fence = String::new();
    for _ in 0..40 {
        let inbox = mcp_call(
            &client,
            &alice_base,
            &alice_ops_tok,
            "check_inbox",
            json!({
                "agent_id": ops_sess.agent_id,
                "session_secret": ops_secret,
                "limit": 5
            }),
        )
        .await;
        if let Some(arr) = inbox["result"]["structuredContent"]["messages"].as_array() {
            if let Some(m) = arr.first() {
                inbound_reply_id = m["id"].as_str().unwrap().to_string();
                inbound_fence = m["fence_token"].as_str().unwrap().to_string();
                break;
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(!inbound_reply_id.is_empty());

    // Non-participant untrusted_dev agent MUST be rejected on reply_message!
    let non_part_reply = mcp_call(
        &client,
        &alice_base,
        &alice_dev_tok,
        "reply_message",
        json!({
            "agent_id": dev_sess.agent_id,
            "session_secret": dev_secret,
            "in_reply_to": inbound_reply_id,
            "body": "Unauthorized injection"
        }),
    )
    .await;
    assert!(
        non_part_reply.get("error").is_some(),
        "non-participant must be rejected from reply_release: {}",
        non_part_reply
    );

    // Legitimate recipient WITHOUT fence_token on leased parent MUST be rejected!
    let no_fence_reply = mcp_call(
        &client,
        &alice_base,
        &alice_ops_tok,
        "reply_message",
        json!({
            "agent_id": ops_sess.agent_id,
            "session_secret": ops_secret,
            "in_reply_to": inbound_reply_id,
            "body": "Missing fence"
        }),
    )
    .await;
    assert!(
        no_fence_reply.get("error").is_some(),
        "missing fence_token on leased parent must fail: {}",
        no_fence_reply
    );

    // Active halt on contact:bob MUST block reply_release!
    alice_srv
        .state
        .db
        .set_halt("contact:bob".into(), "test halt".into(), "alice".into())
        .await
        .unwrap();
    let halted_reply = mcp_call(
        &client,
        &alice_base,
        &alice_ops_tok,
        "reply_message",
        json!({
            "agent_id": ops_sess.agent_id,
            "session_secret": ops_secret,
            "in_reply_to": inbound_reply_id,
            "fence_token": inbound_fence,
            "body": "Blocked by halt"
        }),
    )
    .await;
    assert!(
        halted_reply.get("error").is_some(),
        "halted contact must block reply_release: {}",
        halted_reply
    );
    alice_srv
        .state
        .db
        .remove_halt("contact:bob".into(), "alice".into())
        .await
        .unwrap();

    // Legitimate recipient WITH valid fence_token succeeds AND auto-acks leased parent to `completed`!
    let mut args = json!({
        "agent_id": ops_sess.agent_id,
        "session_secret": ops_secret,
        "in_reply_to": inbound_reply_id,
        "fence_token": inbound_fence,
        "client_msg_id": "reply1",
        "body": "Authorized drafted reply"
    });
    let reply = |args| mcp_call(&client, &alice_base, &alice_ops_tok, "reply_message", args);
    let ok_reply = reply(args.clone()).await;
    assert!(ok_reply.get("error").is_none(), "ok_reply: {}", ok_reply);
    assert_eq!(
        ok_reply["result"]["structuredContent"]["state"],
        json!("pending_approval")
    );
    let parent_trace = alice_srv
        .state
        .db
        .get_trace(inbound_reply_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        parent_trace.state.state, "completed",
        "leased parent must be auto-acked to completed on reply_release"
    );
    let replay = reply(args.clone()).await;
    assert_eq!(replay["result"]["structuredContent"]["was_duplicate"], true);
    args["client_msg_id"] = json!("reply2");
    assert!(reply(args.clone()).await.get("error").is_some());
    args.as_object_mut().unwrap().remove("fence_token");
    assert_eq!(
        reply(args).await["result"]["structuredContent"]["state"],
        "pending_approval"
    );

    // Blocker #13: graceful shutdown_and_drain completes cleanly
    alice_srv.shutdown_and_drain().await;
    bob_srv.shutdown_and_drain().await;
}

#[tokio::test]
async fn panel_tier0_halt_and_pin_lockout() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    let kp = KeyPair::generate();
    kp.save_to_path(&dir.join("ed25519.key.json")).unwrap();
    let ctrl_tok = generate_token("apo_ctrl");
    let cfg = make_hub_config(dir, "alice", "post.alice.ts.net", &ctrl_tok);

    let mut contacts = ContactsConfig::default();
    contacts.contacts.insert(
        "carol".into(),
        ContactEntry {
            contact_id: Some("carol".into()),
            kind: Some(ContactKind::ZeroInstall),
            display_name: Some("Carol".into()),
            pin_hash: Some(sha256_hex(b"654321")),
            ..Default::default()
        },
    );
    contacts.save(&dir.join("contacts.yaml")).unwrap();

    let db = Database::open(&dir.join("apo.db")).unwrap();
    let (_ops_h, ops_tok) = db
        .enroll_host_sync("ops", Tier::PrivilegedOps, None, "alice")
        .unwrap();
    let mut srv = start_server(cfg, db, kp).await.unwrap();
    let base = format!("http://{}", srv.http_addr);
    let client = reqwest::Client::new();

    let sess: UpsertSessionResponse = client
        .post(format!("{}/v1/host/sessions/upsert", base))
        .bearer_auth(&ops_tok)
        .json(&json!({
            "runtime": "claude",
            "runtime_sess_id": "t0-lock",
            "preferred_agent_id": "ops-t0"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let secret = sess.session_secret.clone().unwrap();

    let send = mcp_call(
        &client,
        &base,
        &ops_tok,
        "send_message",
        json!({
            "agent_id": sess.agent_id,
            "session_secret": secret,
            "to": "carol",
            "body": "Quick question"
        }),
    )
    .await;
    let raw_token = send["result"]["structuredContent"]["reply_token"]
        .as_str()
        .unwrap()
        .to_string();

    let get_html = client
        .get(format!("{}/reply/{}", base, raw_token))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let marker = "name=\"csrf_token\" value=\"";
    let start = get_html.find(marker).unwrap() + marker.len();
    let end = get_html[start..].find('"').unwrap() + start;
    let csrf = get_html[start..end].to_string();

    // Should-fix #3: active global halt rejects Tier 0 reply with 503 WITHOUT consuming token!
    srv.state
        .db
        .set_halt("global".into(), "emergency".into(), "alice".into())
        .await
        .unwrap();
    let halted_post = client
        .post(format!("{}/reply/{}", base, raw_token))
        .form(&[
            ("csrf_token", csrf.as_str()),
            ("pin", "654321"),
            ("reply", "Should wait until resumed"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(halted_post.status().as_u16(), 503);
    srv.state
        .db
        .remove_halt("global".into(), "alice".into())
        .await
        .unwrap();

    // Should-fix #4: 5 wrong PIN attempts lock the reply token (429)!
    for attempt in 1..=5 {
        let bad = client
            .post(format!("{}/reply/{}", base, raw_token))
            .form(&[
                ("csrf_token", csrf.as_str()),
                ("pin", "000000"),
                ("reply", "Wrong pin"),
            ])
            .send()
            .await
            .unwrap();
        if attempt < 5 {
            assert_eq!(bad.status().as_u16(), 403);
        } else {
            assert_eq!(bad.status().as_u16(), 429);
        }
    }

    // Even with the right PIN now, token remains locked (429)
    let locked = client
        .post(format!("{}/reply/{}", base, raw_token))
        .form(&[
            ("csrf_token", csrf.as_str()),
            ("pin", "654321"),
            ("reply", "Too late"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(locked.status().as_u16(), 429);

    srv.shutdown_and_drain().await;
}

fn fast_lane_request() -> FederationEnvelope {
    serde_json::from_value(json!({
        "protocol_version": "1", "remote_msg_id": "retry1",
        "from_addr": "ops@bob", "to_addr": "inbox@alice",
        "kind": "fast_lane_request", "handler_name": "check",
        "structured_params": {"target": "a"}
    }))
    .unwrap()
}

async fn claim_fast_lane(
    db: &Database,
    envelope: FederationEnvelope,
) -> Result<apo::db::models::FederationInboundResult, ApoError> {
    db.ingest_federation_inbound(
        "alice".into(),
        "bob".into(),
        ContactEntry::default(),
        envelope,
        true,
        Some(60),
        BrokerLimits::default(),
        3600,
    )
    .await
}

#[tokio::test]
async fn fast_lane_retry_respects_halts_and_original_request() {
    let tmp = TempDir::new().unwrap();
    let db = Database::open(&tmp.path().join("apo.db")).unwrap();
    let first = claim_fast_lane(&db, fast_lane_request()).await.unwrap();
    db.fail_fast_lane_execution(
        first.task_id.clone(),
        first.execution_fence.unwrap(),
        "retry".into(),
        true,
    )
    .await
    .unwrap();

    let mut changed = fast_lane_request();
    changed.structured_params = Some(json!({"target": "b"}));
    assert!(matches!(
        claim_fast_lane(&db, changed).await,
        Err(ApoError::Conflict(_))
    ));
    let mut changed = fast_lane_request();
    changed.handler_name = Some("other".into());
    assert!(matches!(
        claim_fast_lane(&db, changed).await,
        Err(ApoError::Conflict(_))
    ));

    for scope in ["global", "contact:bob"] {
        db.set_halt(scope.into(), "pause".into(), "alice".into())
            .await
            .unwrap();
        assert!(matches!(
            claim_fast_lane(&db, fast_lane_request()).await,
            Err(ApoError::Halted { .. })
        ));
        db.remove_halt(scope.into(), "alice".into()).await.unwrap();
    }

    let retry = claim_fast_lane(&db, fast_lane_request()).await.unwrap();
    assert_eq!(first.task_id, retry.task_id);
    assert!(!retry.duplicate);
}

#[tokio::test]
async fn fast_lane_stale_worker_cannot_finish_or_publish() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("apo.db");
    let db = Database::open(&path).unwrap();
    let first = claim_fast_lane(&db, fast_lane_request()).await.unwrap();
    let conn = Connection::open(&path).unwrap();
    let stale = first.execution_fence.unwrap();
    conn.execute(
        "UPDATE message_state SET lease_until = '2000-01-01T00:00:00Z' WHERE message_id = ?1",
        [&first.task_id],
    )
    .unwrap();
    let complete = |fence| {
        db.complete_fast_lane_execution(
            "alice".into(),
            first.task_id.clone(),
            fence,
            json!({}),
            3600,
        )
    };
    let fail =
        || db.fail_fast_lane_execution(first.task_id.clone(), stale.clone(), "error".into(), false);
    assert!(matches!(
        complete(stale.clone()).await,
        Err(ApoError::Conflict(_))
    ));
    assert!(matches!(fail().await, Err(ApoError::Conflict(_))));
    let retry = claim_fast_lane(&db, fast_lane_request()).await.unwrap();
    assert!(!retry.duplicate);
    assert!(matches!(
        complete(stale.clone()).await,
        Err(ApoError::Conflict(_))
    ));
    assert!(matches!(fail().await, Err(ApoError::Conflict(_))));
    let outbox_count = || {
        conn.query_row("SELECT count(*) FROM outbox", [], |r| r.get::<_, i64>(0))
            .unwrap()
    };
    assert_eq!(outbox_count(), 0);
    let current = retry.execution_fence.unwrap();
    complete(current.clone()).await.unwrap();
    assert!(matches!(
        complete(current).await,
        Err(ApoError::Conflict(_))
    ));
    assert_eq!(outbox_count(), 1);
}

#[tokio::test]
async fn fast_lane_message_expiry_prevents_publication_even_with_live_lease() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("apo.db");
    let db = Database::open(&path).unwrap();
    let claim = claim_fast_lane(&db, fast_lane_request()).await.unwrap();
    let conn = Connection::open(&path).unwrap();
    conn.execute(
        "UPDATE message_state SET expires_at = '2000-01-01T00:00:00Z' WHERE message_id = ?1",
        [&claim.task_id],
    )
    .unwrap();
    let result = db
        .complete_fast_lane_execution(
            "alice".into(),
            claim.task_id,
            claim.execution_fence.unwrap(),
            json!({}),
            3600,
        )
        .await;
    assert!(matches!(result, Err(ApoError::Conflict(_))));
    let count: i64 = conn
        .query_row("SELECT count(*) FROM outbox", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 0);
}

#[tokio::test]
async fn outbox_defers_unreadable_contacts_until_valid_removal() {
    use apo::server::{outbox::process_due_outbox_batch, AppState};

    let tmp = TempDir::new().unwrap();
    let config = make_hub_config(tmp.path(), "alice", "post.alice.ts.net", "token");
    let path = tmp.path().join("apo.db");
    let db = Database::open(&path).unwrap();
    let claim = claim_fast_lane(&db, fast_lane_request()).await.unwrap();
    db.complete_fast_lane_execution(
        "alice".into(),
        claim.task_id,
        claim.execution_fence.unwrap(),
        json!({}),
        3600,
    )
    .await
    .unwrap();
    let app = AppState::new(config, db, KeyPair::generate());
    let log = tmp.path().join("contacts.log");
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .with_writer(std::fs::File::create(&log).unwrap())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    let contacts = tmp.path().join("contacts.yaml");
    std::fs::write(&contacts, "contacts: [").unwrap();
    let conn = Connection::open(&path).unwrap();
    // Repeating the dispatch with unchanged metadata must not hit an empty cache entry.
    for _ in 0..2 {
        process_due_outbox_batch(&app).await;
        let rows = app.db.list_outbox(None, None, None).await.unwrap();
        assert_eq!(rows[0].status, "pending");
        assert_eq!(rows[0].attempt, 0);
        assert!(rows[0].locked_until.is_none());
        conn.execute(
            "UPDATE outbox SET next_retry_at = '2000-01-01T00:00:00Z'",
            [],
        )
        .unwrap();
    }
    let warnings = std::fs::read_to_string(log).unwrap();
    assert_eq!(warnings.matches("failed to load contacts config").count(), 1);
    std::fs::write(&contacts, "contacts: {}").unwrap();
    process_due_outbox_batch(&app).await;
    let rows = app.db.list_outbox(None, None, None).await.unwrap();
    assert_eq!(rows[0].dlq_reason.as_deref(), Some("contact_not_found"));
}
