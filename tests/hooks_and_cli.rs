use apo::config::{
    BrokerLimits, HeadlessWorkerConfig, HostConfig, HubConfig, HubEndpointConfig,
    NotificationsConfig,
};
use apo::crypto::{generate_token, sha256_hex, KeyPair};
use apo::db::Database;
use apo::hooks::antigravity::handle_antigravity_hook;
use apo::hooks::claude::handle_claude_hook;
use apo::policy::Tier;
use apo::server::start_server;
use apo::watch::client::watch_sync_barrier;
use apo::watch::start_watch;
use serde_json::{json, Value};
use std::io::Write;
use std::os::unix::net::UnixListener;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use tempfile::TempDir;

#[test]
fn hooks_fail_open_missing_and_hung_watch_sock_and_stop_guard_ordering() {
    let tmp = TempDir::new().unwrap();
    let missing_sock = tmp.path().join("does-not-exist.sock");

    // In-process fail-open checks (Item 26: <50ms in debug build, well below 100ms timeout)
    let start = Instant::now();
    assert_eq!(
        handle_claude_hook(&missing_sock, Some("Stop"), r#"{"session_id":"s1"}"#),
        json!({})
    );
    assert_eq!(
        handle_claude_hook(&missing_sock, Some("PreToolUse"), "not valid json"),
        json!({})
    );
    assert_eq!(
        handle_antigravity_hook(
            &missing_sock,
            Some("Stop"),
            r#"{"conversationId":"c1","terminationReason":"NO_TOOL_CALL","fullyIdle":true,"continuationActive":false}"#
        ),
        json!({})
    );
    assert!(
        start.elapsed() < Duration::from_millis(50),
        "in-process fail-open hooks should complete under 50ms, took {:?}",
        start.elapsed()
    );

    // Item 26 + Item 5: Hung watch.sock (accepts connection and never writes back!)
    let hung_sock = tmp.path().join("hung.sock");
    let listener = UnixListener::bind(&hung_sock).unwrap();
    let hung_thread = std::thread::spawn(move || {
        // Hold accepted sockets open without ever replying
        let mut held = Vec::new();
        for stream in listener.incoming().flatten() {
            held.push(stream);
            if held.len() >= 2 {
                std::thread::sleep(Duration::from_millis(300));
                break;
            }
        }
    });

    // Item 5: Antigravity USER_CANCELED Stop MUST NOT touch hung_sock at all (<10ms!)
    let t_cancel = Instant::now();
    let cancel_out = handle_antigravity_hook(
        &hung_sock,
        Some("Stop"),
        r#"{"conversationId":"c1","terminationReason":"USER_CANCELED","fullyIdle":true,"continuationActive":false}"#,
    );
    assert_eq!(cancel_out, json!({}));
    assert!(
        t_cancel.elapsed() < Duration::from_millis(20),
        "USER_CANCELED Stop must short-circuit BEFORE watch.sock IPC, took {:?}",
        t_cancel.elapsed()
    );

    // Item 5: Claude stop_hook_active=true MUST NOT touch hung_sock at all (<10ms!)
    let t_active = Instant::now();
    let active_out = handle_claude_hook(
        &hung_sock,
        Some("Stop"),
        r#"{"session_id":"s1","stop_hook_active":true}"#,
    );
    assert_eq!(active_out, json!({}));
    assert!(
        t_active.elapsed() < Duration::from_millis(20),
        "stop_hook_active=true must short-circuit BEFORE watch.sock IPC, took {:?}",
        t_active.elapsed()
    );

    // Normal Stop against hung watch.sock MUST time out bounded (~100ms per RPC) and fail open with `{}`!
    let t_hung = Instant::now();
    let hung_out = handle_claude_hook(
        &hung_sock,
        Some("Stop"),
        r#"{"session_id":"s1","stop_hook_active":false}"#,
    );
    assert_eq!(hung_out, json!({}));
    assert!(
        t_hung.elapsed() < Duration::from_millis(450),
        "hung watch.sock must fail open within bounded timeouts, took {:?}",
        t_hung.elapsed()
    );
    drop(hung_thread);

    // Binary subprocess fail-open checks for both claude & antigravity (must exit 0 with `{}`)
    let bin = env!("CARGO_BIN_EXE_apo");
    for (runtime, payload) in [
        ("claude", r#"{"session_id":"s1","stop_hook_active":false}"#),
        (
            "antigravity",
            r#"{"conversationId":"c1","terminationReason":"NO_TOOL_CALL","fullyIdle":true,"continuationActive":false}"#,
        ),
    ] {
        let mut child = Command::new(bin)
            .args([
                "hook",
                runtime,
                "Stop",
                "--watch-socket",
                missing_sock.to_str().unwrap(),
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(payload.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "fail-open {} hook MUST exit 0", runtime);
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "{}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn claude_and_antigravity_hook_contracts_live() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("apo.db");
    let ctrl_sock = tmp.path().join("control.sock");
    let watch_sock = tmp.path().join("watch.sock");
    let watch_db = tmp.path().join("watch-state.db");
    let host_token_file = tmp.path().join("host.token");

    let kp = KeyPair::generate();
    let ctrl_token = generate_token("apo_ctrl");
    let hub_cfg = HubConfig {
        owner: "alice".into(),
        public_authority: "post.alice.ts.net".into(),
        bind: "127.0.0.1:0".into(),
        ui_bind: None,
        contacts_path: None,
        db_path: db_path.to_string_lossy().into(),
        control_socket: ctrl_sock.to_string_lossy().into(),
        key_path: tmp.path().join("key.json").to_string_lossy().into(),
        extra_key_paths: Vec::new(),
        control_token_hash: sha256_hex(ctrl_token.as_bytes()),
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
        trust_loopback_tailscale_proxy: false,
        notifications: Default::default(),
        discovery: Default::default(),
        audit: Default::default(),
        control_cors: Default::default(),
    };

    let db = Database::open(&db_path).unwrap();
    let (host, host_token) = db
        .enroll_host_sync("mbp-hooks", Tier::UntrustedDev, None, "alice")
        .unwrap();
    std::fs::write(&host_token_file, &host_token).unwrap();

    let _server = start_server(hub_cfg, db.clone(), kp).await.unwrap();
    let base_url = format!("http://{}", _server.http_addr);
    let host_cfg = HostConfig {
        hub: HubEndpointConfig {
            url: base_url.clone(),
            public_authority: "post.alice.ts.net".into(),
            host_token_file: host_token_file.to_string_lossy().into(),
            watch_socket: watch_sock.to_string_lossy().into(),
            state_db: watch_db.to_string_lossy().into(),
        },
        notifications: NotificationsConfig {
            backend: "none".into(),
            webhook_url: String::new(),
            allow_private_webhook_ips: false,
        },
        paradev: None,
        headless_workers: Vec::new(),
    };
    let _watch = start_watch(host_cfg).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;

    // --- 1. Claude PreToolUse (lazy upsert + updatedInput stamping) ---
    let claude_non_apo = handle_claude_hook(
        &watch_sock,
        Some("PreToolUse"),
        &json!({
            "session_id": "claude-sess-1",
            "tool_name": "Bash",
            "tool_input": { "command": "ls" }
        })
        .to_string(),
    );
    assert_eq!(claude_non_apo, json!({}));

    let claude_pre = handle_claude_hook(
        &watch_sock,
        Some("PreToolUse"),
        &json!({
            "session_id": "claude-sess-1",
            "tool_name": "mcp__apo__send_message",
            "tool_input": { "to": "other", "body": "hi" }
        })
        .to_string(),
    );
    assert_eq!(
        claude_pre["hookSpecificOutput"]["permissionDecision"],
        json!("allow")
    );
    let claude_updated = &claude_pre["hookSpecificOutput"]["updatedInput"];
    let claude_agent_id = claude_updated["agent_id"].as_str().unwrap().to_string();
    let claude_secret = claude_updated["session_secret"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(claude_updated["to"], json!("other"));
    assert!(!claude_agent_id.is_empty());
    assert!(claude_secret.starts_with("apo_sess_"));

    // --- 2. Antigravity PreToolUse (real nested toolCall.{name,args} + legacy top-level fallback) ---
    let agy_direct = handle_antigravity_hook(
        &watch_sock,
        Some("PreToolUse"),
        &json!({
            "conversationId": "agy-conv-1",
            "hookEventName": "PreToolUse",
            "toolCall": {
                "id": "toolu_01",
                "name": "check_inbox",
                "args": {}
            }
        })
        .to_string(),
    );
    assert_eq!(agy_direct["decision"], json!("allow"));
    let agy_agent_id = agy_direct["overwrite"]["agent_id"]
        .as_str()
        .unwrap()
        .to_string();
    let agy_secret = agy_direct["overwrite"]["session_secret"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(!agy_agent_id.is_empty());

    let agy_lazy = handle_antigravity_hook(
        &watch_sock,
        Some("PreToolUse"),
        &json!({
            "conversationId": "agy-conv-1",
            "hookEventName": "PreToolUse",
            "toolCall": {
                "id": "toolu_02",
                "name": "call_mcp_tool",
                "args": {
                    "ServerName": "apo",
                    "ToolName": "send_message",
                    "Arguments": { "to": "peer-1", "body": "hello" }
                }
            }
        })
        .to_string(),
    );
    assert_eq!(agy_lazy["decision"], json!("allow"));
    assert_eq!(agy_lazy["overwrite"]["Arguments"]["to"], json!("peer-1"));
    assert_eq!(agy_lazy["overwrite"]["Arguments"]["body"], json!("hello"));
    assert_eq!(
        agy_lazy["overwrite"]["Arguments"]["agent_id"],
        json!(agy_agent_id)
    );
    assert_eq!(
        agy_lazy["overwrite"]["Arguments"]["session_secret"],
        json!(agy_secret)
    );

    // --- 3. Send messages (broadcaster attached to DB emits SSE automatically on COMMIT!) ---
    let (claude_sess, _) = db
        .authenticate_session(&host.host_id, &claude_agent_id, &claude_secret)
        .await
        .unwrap()
        .unwrap();
    let (agy_sess, _) = db
        .authenticate_session(&host.host_id, &agy_agent_id, &agy_secret)
        .await
        .unwrap()
        .unwrap();

    let _s1 = db
        .send_internal_message(
            "alice".into(),
            claude_sess.clone(),
            host.clone(),
            agy_agent_id.clone(),
            "SECRET_PEER_PAYLOAD_DO_NOT_LEAK_IN_HOOK".into(),
            None,
            "message".into(),
            None,
            None,
            None,
            3600,
            BrokerLimits::default(),
        )
        .await
        .unwrap();

    let s2 = db
        .send_internal_message(
            "alice".into(),
            agy_sess,
            host,
            claude_agent_id.clone(),
            "ANOTHER_SECRET_PEER_BODY".into(),
            None,
            "message".into(),
            None,
            None,
            None,
            3600,
            BrokerLimits::default(),
        )
        .await
        .unwrap();

    assert!(watch_sync_barrier(&watch_sock, s2.committed_event_seq).unwrap());

    // --- 4. Claude SessionStart & Stop contracts ---
    let claude_start = handle_claude_hook(
        &watch_sock,
        Some("SessionStart"),
        &json!({ "session_id": "claude-sess-1" }).to_string(),
    );
    let ctx = claude_start["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap();
    assert!(ctx.contains("APO: 1 unread message"));
    assert!(!ctx.contains("ANOTHER_SECRET_PEER_BODY"));

    let claude_stop_active = handle_claude_hook(
        &watch_sock,
        Some("Stop"),
        &json!({ "session_id": "claude-sess-1", "stop_hook_active": true }).to_string(),
    );
    assert_eq!(claude_stop_active, json!({}));

    let claude_stop = handle_claude_hook(
        &watch_sock,
        Some("Stop"),
        &json!({ "session_id": "claude-sess-1", "stop_hook_active": false }).to_string(),
    );
    assert_eq!(claude_stop["decision"], json!("block"));
    assert_eq!(
        claude_stop["reason"],
        json!("APO: 1 unread message. Call check_inbox.")
    );
    assert!(!claude_stop.to_string().contains("ANOTHER_SECRET_PEER_BODY"));

    let claude_stop_again = handle_claude_hook(
        &watch_sock,
        Some("Stop"),
        &json!({ "session_id": "claude-sess-1", "stop_hook_active": false }).to_string(),
    );
    assert_eq!(claude_stop_again, json!({}));

    // --- 5. Antigravity SessionStart & Stop guards ---
    let agy_start = handle_antigravity_hook(
        &watch_sock,
        Some("SessionStart"),
        &json!({ "conversationId": "agy-conv-1" }).to_string(),
    );
    let sys_msg = agy_start["injectSteps"][0]["systemMessage"]["systemMessage"]
        .as_str()
        .unwrap();
    assert_eq!(sys_msg, "APO: 1 unread message. Call check_inbox.");
    assert!(!sys_msg.contains("SECRET_PEER_PAYLOAD"));

    for bad_stop in [
        json!({"conversationId":"agy-conv-1","terminationReason":"USER_CANCELED","fullyIdle":true,"continuationActive":false}),
        json!({"conversationId":"agy-conv-1","terminationReason":"NO_TOOL_CALL","fullyIdle":false,"continuationActive":false}),
        json!({"conversationId":"agy-conv-1","terminationReason":"NO_TOOL_CALL","fullyIdle":true,"continuationActive":true}),
    ] {
        assert_eq!(
            handle_antigravity_hook(&watch_sock, Some("Stop"), &bad_stop.to_string()),
            json!({})
        );
    }

    // Because all guards left watermark unlatched, real idle Stop MUST nudge!
    let agy_stop = handle_antigravity_hook(
        &watch_sock,
        Some("Stop"),
        &json!({
            "conversationId": "agy-conv-1",
            "terminationReason": "NO_TOOL_CALL",
            "fullyIdle": true,
            "continuationActive": false
        })
        .to_string(),
    );
    assert_eq!(agy_stop["decision"], json!("continue"));
    assert_eq!(
        agy_stop["reason"],
        json!("APO: 1 unread message. Call check_inbox.")
    );
    assert!(!agy_stop.to_string().contains("SECRET_PEER_PAYLOAD"));

    let agy_stop_2 = handle_antigravity_hook(
        &watch_sock,
        Some("Stop"),
        &json!({
            "conversationId": "agy-conv-1",
            "terminationReason": "NO_TOOL_CALL",
            "fullyIdle": true,
            "continuationActive": false
        })
        .to_string(),
    );
    assert_eq!(agy_stop_2, json!({}));
}

#[test]
fn cli_init_enroll_install_merge_idempotency_halt_resume_audit_verify_and_doctor_exit() {
    let tmp = TempDir::new().unwrap();
    let bin = env!("CARGO_BIN_EXE_apo");
    let hub_dir = tmp.path().join("hub");
    let fake_home = tmp.path().join("home");
    let apo_home = fake_home.join(".apo");
    std::fs::create_dir_all(&fake_home).unwrap();

    // 1. apo init
    let out = Command::new(bin)
        .args([
            "init",
            "--owner",
            "alice",
            "--public-authority",
            "post.alice.ts.net",
            "--data-dir",
            hub_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "apo init failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(hub_dir.join("hub.toml").exists());
    assert!(hub_dir.join("apo.db").exists());
    assert!(hub_dir.join("ed25519.key.json").exists());
    assert!(hub_dir.join("control.token").exists());

    // 2. apo enroll
    let out = Command::new(bin)
        .args([
            "enroll",
            "--machine",
            "mbp-alice",
            "--tier",
            "untrusted_dev",
            "--data-dir",
            hub_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let enroll_stdout = String::from_utf8_lossy(&out.stdout);
    let token = enroll_stdout
        .lines()
        .find_map(|l| l.trim().strip_prefix("token:"))
        .unwrap()
        .trim()
        .to_string();
    assert!(token.starts_with("apo_host_"));

    // Seed a stale `mcpServers.apo` in `~/.claude/settings.json` to verify `apo install` migrates it out
    std::fs::create_dir_all(fake_home.join(".claude")).unwrap();
    std::fs::write(
        fake_home.join(".claude/settings.json"),
        r#"{"mcpServers":{"apo":{"command":"old-apo"}}}"#,
    )
    .unwrap();

    // 3. apo install (first run)
    let out = Command::new(bin)
        .env("HOME", &fake_home)
        .args([
            "install",
            "--hub",
            "https://post.alice.ts.net",
            "--token",
            &token,
            "--config-dir",
            apo_home.to_str().unwrap(),
            "--no-start",
            "--skip-doctor",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "apo install failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let install_stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        install_stdout.contains("start:"),
        "apo install --no-start should print manual service start hint: {}",
        install_stdout
    );
    let cfg_path = apo_home.join("config.toml");
    assert!(cfg_path.exists());
    assert!(apo_home.join("host.token").exists());

    // Item 14: Add custom [[headless_workers]] and [notifications], then RE-RUN `apo install`!
    // Must preserve custom sections and update hook entries in place without duplicating!
    let mut custom_cfg = HostConfig::load(&cfg_path).unwrap();
    custom_cfg.notifications.backend = "webhook".into();
    custom_cfg.notifications.webhook_url = "https://hooks.example.test/apo".into();
    custom_cfg.headless_workers.push(HeadlessWorkerConfig {
        agent_id: "gpu-worker-1".into(),
        command: vec!["claude".into(), "-p".into(), "check inbox".into()],
        cwd: "/srv/repo".into(),
        debounce_ms: 1500,
        lock_path: "/tmp/gpu.lock".into(),
    });
    custom_cfg.save(&cfg_path).unwrap();

    let reinstall = Command::new(bin)
        .env("HOME", &fake_home)
        .args([
            "install",
            "--hub",
            "https://post2.alice.ts.net",
            "--token",
            &token,
            "--config-dir",
            apo_home.to_str().unwrap(),
            "--no-start",
            "--skip-doctor",
        ])
        .output()
        .unwrap();
    assert!(reinstall.status.success());

    let merged_cfg = HostConfig::load(&cfg_path).unwrap();
    assert_eq!(merged_cfg.hub.url, "https://post2.alice.ts.net");
    assert_eq!(merged_cfg.notifications.backend, "webhook");
    assert_eq!(
        merged_cfg.notifications.webhook_url,
        "https://hooks.example.test/apo"
    );
    assert_eq!(merged_cfg.headless_workers.len(), 1);
    assert_eq!(merged_cfg.headless_workers[0].agent_id, "gpu-worker-1");

    // Verify Claude & Antigravity hook/MCP files have single-quoted `--config`, 0600 mode (Item 7),
    // and ZERO duplicates on reinstall, plus systemd_quote escaping (Item 16c)
    assert_eq!(
        apo::watch::install::systemd_quote("/opt/a%b/$HOME/apo"),
        "\"/opt/a%%b/$$HOME/apo\""
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for p in [
            fake_home.join(".claude.json"),
            fake_home.join(".gemini/config/hooks.json"),
            fake_home.join(".gemini/config/mcp_config.json"),
        ] {
            let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
            assert_eq!(
                mode,
                0o600,
                "install must preserve/set 0600 on {}",
                p.display()
            );
        }
    }

    let claude_settings: Value = serde_json::from_str(
        &std::fs::read_to_string(fake_home.join(".claude/settings.json")).unwrap(),
    )
    .unwrap();
    assert!(
        claude_settings.get("mcpServers").is_none(),
        "stale mcpServers.apo must be removed from ~/.claude/settings.json"
    );
    let claude_pre_arr = claude_settings["hooks"]["PreToolUse"].as_array().unwrap();
    assert_eq!(
        claude_pre_arr.len(),
        1,
        "reinstall must update hook in place, not duplicate"
    );
    assert_eq!(
        claude_pre_arr[0]["matcher"],
        json!("mcp__apo__.*"),
        "Claude PreToolUse hook matcher must target mcp__apo__.*"
    );
    assert!(claude_pre_arr[0].to_string().contains("--config"));

    let claude_mcp_json: Value = serde_json::from_str(
        &std::fs::read_to_string(fake_home.join(".claude.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(claude_mcp_json["mcpServers"]["apo"]["type"], json!("stdio"));
    assert!(claude_mcp_json["mcpServers"]["apo"]["command"].is_string());

    let agy_hooks: Value = serde_json::from_str(
        &std::fs::read_to_string(fake_home.join(".gemini/config/hooks.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(agy_hooks["SessionStart"][0]["timeoutMs"], json!(2500));
    assert_eq!(agy_hooks["PreToolUse"][0]["timeoutMs"], json!(2500));
    let agy_stop_arr = agy_hooks["Stop"].as_array().unwrap();
    assert_eq!(
        agy_stop_arr.len(),
        1,
        "reinstall must update Antigravity hook in place"
    );
    assert_eq!(agy_stop_arr[0]["timeoutMs"], json!(500));
    assert!(agy_stop_arr[0]["command"]
        .as_str()
        .unwrap()
        .contains("--config"));
    assert!(agy_hooks.get("PreInvocation").is_none());

    if cfg!(target_os = "macos") {
        let app_dir = fake_home.join("Library/Application Support/apo/APO Notifier.app");
        assert!(app_dir.exists());
        let cs = Command::new("codesign")
            .args(["--verify", "--deep"])
            .arg(&app_dir)
            .status()
            .unwrap();
        assert!(cs.success());
    }

    // 4. apo halt & apo resume
    assert!(Command::new(bin)
        .args([
            "halt",
            "--scope",
            "global",
            "--reason",
            "maintenance",
            "--data-dir",
            hub_dir.to_str().unwrap(),
        ])
        .status()
        .unwrap()
        .success());
    assert!(Command::new(bin)
        .args([
            "resume",
            "--scope",
            "global",
            "--data-dir",
            hub_dir.to_str().unwrap(),
        ])
        .status()
        .unwrap()
        .success());

    // 5. apo audit verify
    let verify_out = Command::new(bin)
        .args([
            "audit",
            "verify",
            "--data-dir",
            hub_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(verify_out.status.success());
    let report: Value = serde_json::from_slice(&verify_out.stdout).unwrap();
    assert_eq!(report["valid"], json!(true));
    assert!(report["checkpoints_verified"].as_u64().unwrap() >= 1);

    // 6. apo doctor passes cleanly when everything is valid
    let doc_ok = Command::new(bin)
        .env("HOME", &fake_home)
        .args([
            "doctor",
            "--config",
            cfg_path.to_str().unwrap(),
            "--data-dir",
            hub_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        doc_ok.status.success(),
        "apo doctor should pass: stdout={} stderr={}",
        String::from_utf8_lossy(&doc_ok.stdout),
        String::from_utf8_lossy(&doc_ok.stderr)
    );

    // Item 23 + Item 26: apo doctor MUST exit non-zero on `[FAIL]` (e.g., loose permissions on host.token)
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            apo_home.join("host.token"),
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        let doc_fail = Command::new(bin)
            .env("HOME", &fake_home)
            .args([
                "doctor",
                "--config",
                cfg_path.to_str().unwrap(),
                "--data-dir",
                hub_dir.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            !doc_fail.status.success(),
            "apo doctor MUST exit non-zero when [FAIL] occurs"
        );
        assert!(String::from_utf8_lossy(&doc_fail.stdout).contains("[FAIL]"));
    }
}

#[test]
fn cold_upsert_succeeds_above_100ms_while_stop_stays_fast() {
    use std::io::{BufRead, BufReader};

    let tmp = TempDir::new().unwrap();
    let slow_sock = tmp.path().join("slow-watch.sock");
    let listener = UnixListener::bind(&slow_sock).unwrap();

    // Mock watch.sock that takes 250ms to reply to a cold upsert (simulating cold remote TLS)
    let srv = std::thread::spawn(move || {
        for stream in listener.incoming().take(1).flatten() {
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            let _ = reader.read_line(&mut line);
            std::thread::sleep(Duration::from_millis(250));
            let mut writer = stream;
            let reply = json!({
                "ok": true,
                "agent_id": "cold-agent-1",
                "session_secret": "apo_sess_cold_123",
                "cached": false,
            });
            let _ = writer.write_all(format!("{}\n", reply).as_bytes());
            let _ = writer.flush();
        }
    });

    let out = handle_claude_hook(
        &slow_sock,
        Some("PreToolUse"),
        &json!({
            "session_id": "cold-sess-1",
            "tool_name": "mcp__apo__check_inbox",
            "tool_input": {}
        })
        .to_string(),
    );
    srv.join().unwrap();

    assert_eq!(
        out["hookSpecificOutput"]["permissionDecision"],
        json!("allow")
    );
    assert_eq!(
        out["hookSpecificOutput"]["updatedInput"]["agent_id"],
        json!("cold-agent-1")
    );
    assert_eq!(
        out["hookSpecificOutput"]["updatedInput"]["session_secret"],
        json!("apo_sess_cold_123")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn headless_worker_env_registers_configured_agent_id() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("apo.db");
    let ctrl_sock = tmp.path().join("control.sock");
    let watch_sock = tmp.path().join("watch.sock");
    let watch_db = tmp.path().join("watch-state.db");
    let host_token_file = tmp.path().join("host.token");
    let marker_file = tmp.path().join("worker-out.json");
    let lock_file = tmp.path().join("worker.lock");

    let kp = KeyPair::generate();
    let ctrl_token = generate_token("apo_ctrl");
    let hub_cfg = HubConfig {
        owner: "alice".into(),
        public_authority: "post.alice.ts.net".into(),
        bind: "127.0.0.1:0".into(),
        ui_bind: None,
        contacts_path: None,
        db_path: db_path.to_string_lossy().into(),
        control_socket: ctrl_sock.to_string_lossy().into(),
        key_path: tmp.path().join("key.json").to_string_lossy().into(),
        extra_key_paths: Vec::new(),
        control_token_hash: sha256_hex(ctrl_token.as_bytes()),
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
        trust_loopback_tailscale_proxy: false,
        notifications: Default::default(),
        discovery: Default::default(),
        audit: Default::default(),
        control_cors: Default::default(),
    };

    let db = Database::open(&db_path).unwrap();
    let (_host, host_token) = db
        .enroll_host_sync("gpu-box", Tier::UntrustedDev, None, "alice")
        .unwrap();
    std::fs::write(&host_token_file, &host_token).unwrap();

    let _server = start_server(hub_cfg, db.clone(), kp).await.unwrap();
    let host_cfg = HostConfig {
        hub: HubEndpointConfig {
            url: format!("http://{}", _server.http_addr),
            public_authority: "post.alice.ts.net".into(),
            host_token_file: host_token_file.to_string_lossy().into(),
            watch_socket: watch_sock.to_string_lossy().into(),
            state_db: watch_db.to_string_lossy().into(),
        },
        notifications: NotificationsConfig {
            backend: "none".into(),
            webhook_url: String::new(),
            allow_private_webhook_ips: false,
        },
        paradev: None,
        headless_workers: Vec::new(),
    };
    let _watch = start_watch(host_cfg).await.unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;

    let bin = env!("CARGO_BIN_EXE_apo");
    let script = format!(
        "printf '%s' '{{\"session_id\":\"worker-sess-1\",\"tool_name\":\"mcp__apo__check_inbox\",\"tool_input\":{{}}}}' | \"{bin}\" hook claude PreToolUse --watch-socket \"{sock}\" > \"{out}\"",
        bin = bin,
        sock = watch_sock.display(),
        out = marker_file.display()
    );
    let worker_cfg = HeadlessWorkerConfig {
        agent_id: "gpu-worker-alpha".into(),
        command: vec!["/bin/sh".into(), "-c".into(), script],
        cwd: tmp.path().to_string_lossy().into(),
        debounce_ms: 50,
        lock_path: lock_file.to_string_lossy().into(),
    };

    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
    let woken = apo::watch::worker::try_wake_worker_with_hook(&worker_cfg, move || {
        let _ = done_tx.send(());
    })
    .unwrap();
    assert!(woken);
    tokio::time::timeout(Duration::from_secs(5), done_rx)
        .await
        .expect("worker should exit promptly")
        .unwrap();

    let hook_out: Value =
        serde_json::from_str(&std::fs::read_to_string(&marker_file).unwrap()).unwrap();
    assert_eq!(
        hook_out["hookSpecificOutput"]["updatedInput"]["agent_id"],
        json!("gpu-worker-alpha")
    );
    assert!(hook_out["hookSpecificOutput"]["updatedInput"]["session_secret"]
        .as_str()
        .unwrap()
        .starts_with("apo_sess_"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn watch_sse_idle_timeout_reconnects_after_stalled_stream() {
    use axum::response::sse::{Event, Sse};
    use axum::{routing::get, Json, Router};
    use std::convert::Infallible;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    let attempts = Arc::new(AtomicUsize::new(0));
    let attempts_sse = attempts.clone();

    let app = Router::new()
        .route(
            "/v1/host/inbox-summary",
            get(|| async {
                Json(json!({
                    "current_event_seq": 0,
                    "agents": []
                }))
            }),
        )
        .route(
            "/v1/host/events",
            get(move || {
                let n = attempts_sse.fetch_add(1, Ordering::SeqCst);
                async move {
                    use futures_util::stream::{self, StreamExt};
                    let items: Vec<Result<Event, Infallible>> = if n == 0 {
                        // First connection: send nothing and stall indefinitely (simulating laptop sleep)
                        Vec::new()
                    } else {
                        let ev = apo::db::models::StreamEvent {
                            event_seq: 1,
                            ts: "2026-01-01T00:00:00Z".into(),
                            event_type: "message.deliverable".into(),
                            target_host_id: Some("h1".into()),
                            target_agent_id: Some("agent-after-sleep".into()),
                            payload_json: json!({"unread_count": 1}).to_string(),
                        };
                        vec![Ok(Event::default()
                            .id("1")
                            .event("message.deliverable")
                            .data(serde_json::to_string(&ev).unwrap()))]
                    };
                    Sse::new(stream::iter(items).chain(stream::pending()))
                }
            }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let tmp = TempDir::new().unwrap();
    let host_token_file = tmp.path().join("host.token");
    let watch_sock = tmp.path().join("watch.sock");
    let watch_db = tmp.path().join("watch-state.db");
    std::fs::write(&host_token_file, "apo_host_test_token").unwrap();

    let host_cfg = HostConfig {
        hub: HubEndpointConfig {
            url: format!("http://{}", addr),
            public_authority: "post.alice.ts.net".into(),
            host_token_file: host_token_file.to_string_lossy().into(),
            watch_socket: watch_sock.to_string_lossy().into(),
            state_db: watch_db.to_string_lossy().into(),
        },
        notifications: NotificationsConfig {
            backend: "none".into(),
            webhook_url: String::new(),
            allow_private_webhook_ips: false,
        },
        paradev: None,
        headless_workers: Vec::new(),
    };

    let _watch = apo::watch::start_watch_with_sse_idle_timeout(
        host_cfg,
        Duration::from_millis(250),
    )
    .await
    .unwrap();

    // Poll until watch drops stalled connection #1, reconnects on #2, and advances event_seq to 1
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut synced = false;
    while Instant::now() < deadline {
        if let Ok(true) = watch_sync_barrier(&watch_sock, 1) {
            synced = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    server_task.abort();

    assert!(
        synced,
        "watch must detect stalled SSE stream via idle timeout and reconnect to receive seq 1"
    );
    assert!(
        attempts.load(Ordering::SeqCst) >= 2,
        "expected >=2 SSE connection attempts after idle timeout"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn headless_worker_startup_heartbeat_and_repeat_wake_reuse() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("apo.db");
    let ctrl_sock = tmp.path().join("control.sock");
    let watch_sock = tmp.path().join("watch.sock");
    let watch_db = tmp.path().join("watch-state.db");
    let host_token_file = tmp.path().join("host.token");
    let lock_file = tmp.path().join("worker.lock");
    let repo_dir = tmp.path().join("gpu-service");
    std::fs::create_dir_all(&repo_dir).unwrap();

    let kp = KeyPair::generate();
    let ctrl_token = generate_token("apo_ctrl");
    let hub_cfg = HubConfig {
        owner: "alice".into(),
        public_authority: "post.alice.ts.net".into(),
        bind: "127.0.0.1:0".into(),
        ui_bind: None,
        contacts_path: None,
        db_path: db_path.to_string_lossy().into(),
        control_socket: ctrl_sock.to_string_lossy().into(),
        key_path: tmp.path().join("key.json").to_string_lossy().into(),
        extra_key_paths: Vec::new(),
        control_token_hash: sha256_hex(ctrl_token.as_bytes()),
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
        trust_loopback_tailscale_proxy: false,
        notifications: Default::default(),
        discovery: Default::default(),
        audit: Default::default(),
        control_cors: Default::default(),
    };

    let db = Database::open(&db_path).unwrap();
    let (_host, host_token) = db
        .enroll_host_sync("gpu-box", Tier::UntrustedDev, None, "alice")
        .unwrap();
    std::fs::write(&host_token_file, &host_token).unwrap();

    let _server = start_server(hub_cfg, db.clone(), kp).await.unwrap();
    let worker_cfg = HeadlessWorkerConfig {
        agent_id: "gpu-worker-hb".into(),
        command: vec!["/bin/true".into()],
        cwd: repo_dir.to_string_lossy().into(),
        debounce_ms: 50,
        lock_path: lock_file.to_string_lossy().into(),
    };
    let host_cfg = HostConfig {
        hub: HubEndpointConfig {
            url: format!("http://{}", _server.http_addr),
            public_authority: "post.alice.ts.net".into(),
            host_token_file: host_token_file.to_string_lossy().into(),
            watch_socket: watch_sock.to_string_lossy().into(),
            state_db: watch_db.to_string_lossy().into(),
        },
        notifications: NotificationsConfig {
            backend: "none".into(),
            webhook_url: String::new(),
            allow_private_webhook_ips: false,
        },
        paradev: None,
        headless_workers: vec![worker_cfg.clone()],
    };
    let _watch = start_watch(host_cfg).await.unwrap();

    // 1. Sleeping headless worker MUST auto-register via startup heartbeat and appear in list_peers
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut found = false;
    while Instant::now() < deadline {
        let peers = db
            .list_active_peers("alice".into(), Tier::UntrustedDev, 120)
            .await
            .unwrap();
        if peers
            .iter()
            .any(|p| p.agent_id == "gpu-worker-hb" && p.runtime == "headless")
        {
            found = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        found,
        "sleeping headless worker must be discoverable in list_peers after apo watch startup"
    );

    // 2. Wake #1 and Wake #2 with DIFFERENT Claude session UUIDs MUST both reuse `gpu-worker-hb` (zero 409 Conflict)
    let bin = env!("CARGO_BIN_EXE_apo");
    let mut secrets = Vec::new();
    for wake_sess in ["claude-wake-uuid-1", "claude-wake-uuid-2"] {
        let out_file = tmp.path().join(format!("{}.json", wake_sess));
        let script = format!(
            "printf '%s' '{{\"session_id\":\"{sess}\",\"tool_name\":\"mcp__apo__check_inbox\",\"tool_input\":{{}}}}' | \"{bin}\" hook claude PreToolUse --watch-socket \"{sock}\" > \"{out}\"",
            sess = wake_sess,
            bin = bin,
            sock = watch_sock.display(),
            out = out_file.display()
        );
        let run_cfg = HeadlessWorkerConfig {
            command: vec!["/bin/sh".into(), "-c".into(), script],
            ..worker_cfg.clone()
        };
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
        assert!(apo::watch::worker::try_wake_worker_with_hook(&run_cfg, move || {
            let _ = done_tx.send(());
        })
        .unwrap());
        tokio::time::timeout(Duration::from_secs(5), done_rx)
            .await
            .unwrap()
            .unwrap();

        let hook_out: Value =
            serde_json::from_str(&std::fs::read_to_string(&out_file).unwrap()).unwrap();
        assert_eq!(
            hook_out["hookSpecificOutput"]["updatedInput"]["agent_id"],
            json!("gpu-worker-hb")
        );
        let secret = hook_out["hookSpecificOutput"]["updatedInput"]["session_secret"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(secret.starts_with("apo_sess_"));
        secrets.push(secret);
    }
    assert_eq!(
        secrets[0], secrets[1],
        "repeat headless wakes should hit the cached headless session cleanly"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn readable_repo_agent_ids_dot_apo_agent_pinning_and_conflict_fallback() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("apo.db");
    let ctrl_sock = tmp.path().join("control.sock");
    let watch_sock = tmp.path().join("watch.sock");
    let watch_db = tmp.path().join("watch-state.db");
    let host_token_file = tmp.path().join("host.token");

    let kp = KeyPair::generate();
    let ctrl_token = generate_token("apo_ctrl");
    let hub_cfg = HubConfig {
        owner: "alice".into(),
        public_authority: "post.alice.ts.net".into(),
        bind: "127.0.0.1:0".into(),
        ui_bind: None,
        contacts_path: None,
        db_path: db_path.to_string_lossy().into(),
        control_socket: ctrl_sock.to_string_lossy().into(),
        key_path: tmp.path().join("key.json").to_string_lossy().into(),
        extra_key_paths: Vec::new(),
        control_token_hash: sha256_hex(ctrl_token.as_bytes()),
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
        trust_loopback_tailscale_proxy: false,
        notifications: Default::default(),
        discovery: Default::default(),
        audit: Default::default(),
        control_cors: Default::default(),
    };

    let db = Database::open(&db_path).unwrap();
    let (_host, host_token) = db
        .enroll_host_sync("mbp", Tier::UntrustedDev, None, "alice")
        .unwrap();
    std::fs::write(&host_token_file, &host_token).unwrap();

    let _server = start_server(hub_cfg, db.clone(), kp).await.unwrap();
    let host_cfg = HostConfig {
        hub: HubEndpointConfig {
            url: format!("http://{}", _server.http_addr),
            public_authority: "post.alice.ts.net".into(),
            host_token_file: host_token_file.to_string_lossy().into(),
            watch_socket: watch_sock.to_string_lossy().into(),
            state_db: watch_db.to_string_lossy().into(),
        },
        notifications: NotificationsConfig {
            backend: "none".into(),
            webhook_url: String::new(),
            allow_private_webhook_ips: false,
        },
        paradev: None,
        headless_workers: Vec::new(),
    };
    let _watch = start_watch(host_cfg).await.unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;

    // 1. Derived ID includes repo basename when cwd is present
    let unpinned_repo = tmp.path().join("Billing_API");
    std::fs::create_dir_all(&unpinned_repo).unwrap();
    let derived_out = handle_claude_hook(
        &watch_sock,
        Some("PreToolUse"),
        &json!({
            "session_id": "sess-billing-1",
            "cwd": unpinned_repo.to_string_lossy(),
            "tool_name": "mcp__apo__check_inbox",
            "tool_input": {}
        })
        .to_string(),
    );
    let derived_id = derived_out["hookSpecificOutput"]["updatedInput"]["agent_id"]
        .as_str()
        .unwrap();
    assert!(
        derived_id.starts_with("mbp-billing-api-claude-"),
        "expected repo basename in derived agent_id, got '{}'",
        derived_id
    );

    // 2. Safe `.apo-agent` (mode 0600, owned by current UID) pins the repo agent_id,
    //    and a second concurrent session in the same repo falls back cleanly to a derived ID
    let pinned_repo = tmp.path().join("web-app");
    let sub_dir = pinned_repo.join("src");
    std::fs::create_dir_all(&sub_dir).unwrap();
    let pin_file = pinned_repo.join(".apo-agent");
    std::fs::write(&pin_file, "# repo pin\nweb-app-main\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&pin_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    let first_pinned = handle_claude_hook(
        &watch_sock,
        Some("PreToolUse"),
        &json!({
            "session_id": "sess-web-1",
            "cwd": sub_dir.to_string_lossy(),
            "tool_name": "mcp__apo__check_inbox",
            "tool_input": {}
        })
        .to_string(),
    );
    assert_eq!(
        first_pinned["hookSpecificOutput"]["updatedInput"]["agent_id"],
        json!("web-app-main")
    );

    let second_concurrent = handle_claude_hook(
        &watch_sock,
        Some("PreToolUse"),
        &json!({
            "session_id": "sess-web-2",
            "cwd": sub_dir.to_string_lossy(),
            "tool_name": "mcp__apo__check_inbox",
            "tool_input": {}
        })
        .to_string(),
    );
    let fallback_id = second_concurrent["hookSpecificOutput"]["updatedInput"]["agent_id"]
        .as_str()
        .unwrap();
    assert!(
        fallback_id.starts_with("mbp-src-claude-"),
        "second concurrent session should fall back to derived ID instead of failing on 409, got '{}'",
        fallback_id
    );

    // 3. World-writable `.apo-agent` is safely ignored
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let unsafe_repo = tmp.path().join("untrusted-checkout");
        std::fs::create_dir_all(&unsafe_repo).unwrap();
        let bad_pin = unsafe_repo.join(".apo-agent");
        std::fs::write(&bad_pin, "spoofed-agent\n").unwrap();
        std::fs::set_permissions(&bad_pin, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert_eq!(
            apo::hooks::resolve_pinned_agent_id(Some(unsafe_repo.to_str().unwrap())),
            None,
            "world-writable .apo-agent must be ignored"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mcp_calls_refresh_last_seen_and_respect_configured_peer_window() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("apo.db");
    let ctrl_sock = tmp.path().join("control.sock");

    let kp = KeyPair::generate();
    let ctrl_token = generate_token("apo_ctrl");
    let hub_cfg = HubConfig {
        owner: "alice".into(),
        public_authority: "post.alice.ts.net".into(),
        bind: "127.0.0.1:0".into(),
        ui_bind: None,
        contacts_path: None,
        db_path: db_path.to_string_lossy().into(),
        control_socket: ctrl_sock.to_string_lossy().into(),
        key_path: tmp.path().join("key.json").to_string_lossy().into(),
        extra_key_paths: Vec::new(),
        control_token_hash: sha256_hex(ctrl_token.as_bytes()),
        checkpoint_path: tmp.path().join("cp.jsonl").to_string_lossy().into(),
        lease_ttl_secs: 300,
        default_msg_ttl_secs: 3600,
        peer_active_window_mins: 10,
        max_hop_count: 3,
        max_turn_count: 30,
        max_mailbox_queue_depth: 100,
        rate_limit_per_min: 60,
        breaker_threshold: 3,
        breaker_open_secs: 30,
        outbox_backoff_base_ms: 1000,
        outbox_max_attempts: 10,
        trusted_proxy_ips: Vec::new(),
        trust_loopback_tailscale_proxy: false,
        notifications: Default::default(),
        discovery: Default::default(),
        audit: Default::default(),
        control_cors: Default::default(),
    };

    let db = Database::open(&db_path).unwrap();
    let (host, host_token) = db
        .enroll_host_sync("box-1", Tier::UntrustedDev, None, "alice")
        .unwrap();
    let (sess_a, secret_a) = db
        .upsert_session(
            host.clone(),
            "claude".into(),
            "sa".into(),
            None,
            None,
            Some("long-runner".into()),
            false,
        )
        .await
        .unwrap();
    let secret_a = secret_a.unwrap();
    let (sess_b, secret_b) = db
        .upsert_session(
            host.clone(),
            "claude".into(),
            "sb".into(),
            None,
            None,
            Some("observer".into()),
            false,
        )
        .await
        .unwrap();
    let secret_b = secret_b.unwrap();

    let server = start_server(hub_cfg, db.clone(), kp).await.unwrap();
    let mcp_url = format!("http://{}/mcp", server.http_addr);
    let http = reqwest::Client::new();

    // Backdate `long-runner` to 20 minutes ago (outside configured 10m window)
    let stale_ts = apo::crypto::format_utc_rfc3339(chrono::Utc::now() - chrono::Duration::minutes(20));
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute(
            "UPDATE sessions SET last_seen_at = ?1 WHERE agent_id = ?2",
            rusqlite::params![stale_ts, sess_a.agent_id],
        )
        .unwrap();
    }

    // Observer calls list_peers -> `long-runner` should be filtered out by the 10m window
    let r1: Value = http
        .post(&mcp_url)
        .bearer_auth(&host_token)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "list_peers",
                "arguments": { "agent_id": sess_b.agent_id, "session_secret": secret_b }
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let text1 = r1["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        !text1.contains("long-runner"),
        "stale agent should be outside configured 10m peer_active_window_mins"
    );

    // `long-runner` calls an authenticated MCP tool (`check_inbox`) -> refreshes `last_seen_at`!
    let _r_touch: Value = http
        .post(&mcp_url)
        .bearer_auth(&host_token)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "check_inbox",
                "arguments": { "agent_id": sess_a.agent_id, "session_secret": secret_a }
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // Observer calls list_peers again -> `long-runner` is visible again!
    let r2: Value = http
        .post(&mcp_url)
        .bearer_auth(&host_token)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "list_peers",
                "arguments": { "agent_id": sess_b.agent_id, "session_secret": secret_b }
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let text2 = r2["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        text2.contains("long-runner"),
        "MCP call must refresh last_seen_at so long-running agent reappears in list_peers"
    );
}

#[test]
fn init_tailscale_serve_systemd_unit_and_doctor_same_uid_warning() {
    let tmp = TempDir::new().unwrap();
    let bin = env!("CARGO_BIN_EXE_apo");
    let hub_dir = tmp.path().join("hub");
    let fake_home = tmp.path().join("home");
    let apo_home = fake_home.join(".apo");
    std::fs::create_dir_all(&fake_home).unwrap();

    // PrivateTmp hides the test directory from the service. Render the unit for its real path.
    let init_out = Command::new(bin)
        .args([
            "init",
            "--owner",
            "alice",
            "--public-authority",
            "post.alice.ts.net",
            "--data-dir",
            hub_dir.to_str().unwrap(),
            "--trust-tailscale-serve",
        ])
        .output()
        .unwrap();
    assert!(
        init_out.status.success(),
        "apo init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    let cfg = HubConfig::load(&hub_dir.join("hub.toml")).unwrap();
    assert!(cfg.trust_loopback_tailscale_proxy);
    assert_eq!(cfg.peer_active_window_mins, 120);

    apo::watch::install::write_hub_systemd_unit(
        "/usr/local/bin/apo",
        std::path::Path::new("/var/lib/apo"),
        "_apo",
        &hub_dir.join("apo-hub.service"),
    )
    .unwrap();
    let unit = std::fs::read_to_string(hub_dir.join("apo-hub.service")).unwrap();
    assert!(unit.contains("User=_apo"));
    assert!(unit.contains("Group=_apo"));
    assert!(unit.contains("NoNewPrivileges=true"));
    assert!(unit.contains("ProtectSystem=strict"));
    assert!(unit.contains("ReadWritePaths="));
    assert!(unit.contains("serve --data-dir"));

    // 2. Enroll + install under the same UID -> `apo doctor` warns about shared UID but still exits 0
    let enroll_out = Command::new(bin)
        .args([
            "enroll",
            "--machine",
            "shared-box",
            "--tier",
            "untrusted_dev",
            "--data-dir",
            hub_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(enroll_out.status.success());
    let enroll_json: Value = serde_json::from_slice(&enroll_out.stdout).unwrap();
    let token = enroll_json["token"].as_str().unwrap();

    let inst = Command::new(bin)
        .env("HOME", &fake_home)
        .args([
            "install",
            "--hub",
            "https://post.alice.ts.net",
            "--token",
            token,
            "--config-dir",
            apo_home.to_str().unwrap(),
            "--no-start",
            "--skip-doctor",
        ])
        .output()
        .unwrap();
    assert!(inst.status.success());

    let doc = Command::new(bin)
        .env("HOME", &fake_home)
        .args([
            "doctor",
            "--config",
            apo_home.join("config.toml").to_str().unwrap(),
            "--data-dir",
            hub_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        doc.status.success(),
        "shared UID warning should not fail doctor: stdout={}",
        String::from_utf8_lossy(&doc.stdout)
    );
    let doc_stdout = String::from_utf8_lossy(&doc.stdout);
    assert!(
        doc_stdout.contains("[WARN]") && doc_stdout.contains("share UID"),
        "expected same-UID isolation warning in doctor output, got:\n{}",
        doc_stdout
    );
}
