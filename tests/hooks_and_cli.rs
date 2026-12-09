use apo::config::{HostConfig, HubConfig, HubEndpointConfig, NotificationsConfig};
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
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use tempfile::TempDir;

#[test]
fn hooks_fail_open_when_watch_is_down_and_invalid_json() {
    let tmp = TempDir::new().unwrap();
    let missing_sock = tmp.path().join("does-not-exist.sock");

    // In-process fail-open checks (strictly sub-5ms)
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
        start.elapsed() < Duration::from_millis(5),
        "in-process fail-open hooks should complete under 5ms, took {:?}",
        start.elapsed()
    );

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
        db_path: db_path.to_string_lossy().into(),
        control_socket: ctrl_sock.to_string_lossy().into(),
        key_path: tmp.path().join("key.json").to_string_lossy().into(),
        control_token_hash: sha256_hex(ctrl_token.as_bytes()),
        checkpoint_path: tmp.path().join("cp.jsonl").to_string_lossy().into(),
        lease_ttl_secs: 300,
        default_msg_ttl_secs: 3600,
    };

    let db = Database::open(&db_path).unwrap();
    let (host, host_token) = db
        .enroll_host_sync("mbp-hooks", Tier::UntrustedDev, None, "alice")
        .unwrap();
    std::fs::write(&host_token_file, &host_token).unwrap();

    let server = start_server(hub_cfg, db.clone(), kp).await.unwrap();
    let base_url = format!("http://{}", server.http_addr);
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
        },
        headless_workers: Vec::new(),
    };
    let _watch = start_watch(host_cfg).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;

    // --- 1. Claude PreToolUse (lazy upsert + updatedInput stamping) ---
    // Non-APO tool -> `{}`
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

    // Direct APO tool -> stamps agent_id + session_secret preserving existing input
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
    let claude_updated = &claude_pre["hookSpecificOutput"]["updatedInput"];
    let claude_agent_id = claude_updated["agent_id"].as_str().unwrap().to_string();
    let claude_secret = claude_updated["session_secret"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(claude_updated["to"], json!("other"));
    assert!(!claude_agent_id.is_empty());
    assert!(claude_secret.starts_with("apo_sess_"));

    // --- 2. Antigravity PreToolUse (direct overwrite + shallow call_mcp_tool Arguments replace) ---
    let agy_direct = handle_antigravity_hook(
        &watch_sock,
        Some("PreToolUse"),
        &json!({
            "conversationId": "agy-conv-1",
            "toolName": "check_inbox",
            "toolInput": {}
        })
        .to_string(),
    );
    let agy_agent_id = agy_direct["overwrite"]["agent_id"]
        .as_str()
        .unwrap()
        .to_string();
    let agy_secret = agy_direct["overwrite"]["session_secret"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(!agy_agent_id.is_empty());

    // Lazy call_mcp_tool must replace full `Arguments` object (shallow overwrite contract)
    let agy_lazy = handle_antigravity_hook(
        &watch_sock,
        Some("PreToolUse"),
        &json!({
            "conversationId": "agy-conv-1",
            "toolName": "call_mcp_tool",
            "toolInput": {
                "ServerName": "apo",
                "ToolName": "send_message",
                "Arguments": { "to": "peer-1", "body": "hello" }
            }
        })
        .to_string(),
    );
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

    // --- 3. Send a message with secret/sensitive peer text from Claude -> Antigravity and vice versa ---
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

    let s1 = db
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
        )
        .await
        .unwrap();
    for ev in &s1.stream_events {
        let _ = server.state.events_tx.send(ev.clone());
    }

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
        )
        .await
        .unwrap();
    for ev in &s2.stream_events {
        let _ = server.state.events_tx.send(ev.clone());
    }

    assert!(watch_sync_barrier(&watch_sock, s2.committed_event_seq).unwrap());

    // --- 4. Claude SessionStart & Stop contracts ---
    // SessionStart returns static unread count only (zero peer text) and does NOT latch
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

    // Stop with stop_hook_active=true returns `{}` and does NOT latch
    let claude_stop_active = handle_claude_hook(
        &watch_sock,
        Some("Stop"),
        &json!({ "session_id": "claude-sess-1", "stop_hook_active": true }).to_string(),
    );
    assert_eq!(claude_stop_active, json!({}));

    // Normal Stop returns block + static reason and latches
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

    // Second Stop without new message -> `{}` (latched!)
    let claude_stop_again = handle_claude_hook(
        &watch_sock,
        Some("Stop"),
        &json!({ "session_id": "claude-sess-1", "stop_hook_active": false }).to_string(),
    );
    assert_eq!(claude_stop_again, json!({}));

    // --- 5. Antigravity SessionStart & Stop guards ---
    // SessionStart returns nested injectSteps[0].systemMessage.systemMessage (static count only)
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

    // Stop guard 1: USER_CANCELED -> `{}` and leaves watermark UNLATCHED
    assert_eq!(
        handle_antigravity_hook(
            &watch_sock,
            Some("Stop"),
            &json!({
                "conversationId": "agy-conv-1",
                "terminationReason": "USER_CANCELED",
                "fullyIdle": true,
                "continuationActive": false
            })
            .to_string()
        ),
        json!({})
    );

    // Stop guard 2: fullyIdle == false -> `{}` and leaves watermark UNLATCHED
    assert_eq!(
        handle_antigravity_hook(
            &watch_sock,
            Some("Stop"),
            &json!({
                "conversationId": "agy-conv-1",
                "terminationReason": "NO_TOOL_CALL",
                "fullyIdle": false,
                "continuationActive": false
            })
            .to_string()
        ),
        json!({})
    );

    // Stop guard 3: continuationActive == true -> `{}` and leaves watermark UNLATCHED!
    assert_eq!(
        handle_antigravity_hook(
            &watch_sock,
            Some("Stop"),
            &json!({
                "conversationId": "agy-conv-1",
                "terminationReason": "NO_TOOL_CALL",
                "fullyIdle": true,
                "continuationActive": true
            })
            .to_string()
        ),
        json!({})
    );

    // Now the real idle NO_TOOL_CALL && fullyIdle && !continuationActive Stop fires:
    // Because the guards above left the watermark UNLATCHED, this MUST surface the unread message!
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

    // Repeated Stop after latch returns `{}`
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
fn cli_init_enroll_install_halt_resume_audit_verify_and_doctor() {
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
    assert!(
        out.status.success(),
        "apo enroll failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let enroll_stdout = String::from_utf8_lossy(&out.stdout);
    let token = enroll_stdout
        .lines()
        .find_map(|l| l.trim().strip_prefix("token:"))
        .unwrap()
        .trim()
        .to_string();
    assert!(token.starts_with("apo_host_"));

    // 3. apo install (pointing HOME to tempdir so user home is untouched!)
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
            "--skip-doctor",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "apo install failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(apo_home.join("config.toml").exists());
    assert!(apo_home.join("host.token").exists());

    // Verify Claude & Antigravity hook files were wired cleanly
    let claude_json: Value = serde_json::from_str(
        &std::fs::read_to_string(fake_home.join(".claude/settings.json")).unwrap(),
    )
    .unwrap();
    assert!(claude_json["mcpServers"]["apo"].is_object());
    assert!(claude_json["hooks"]["PreToolUse"].is_array());
    assert!(claude_json["hooks"]["Stop"].is_array());

    let agy_hooks: Value = serde_json::from_str(
        &std::fs::read_to_string(fake_home.join(".gemini/config/hooks.json")).unwrap(),
    )
    .unwrap();
    assert!(agy_hooks["SessionStart"].is_array());
    assert!(agy_hooks["PreToolUse"].is_array());
    assert!(agy_hooks["Stop"].is_array());
    assert!(
        agy_hooks.get("PreInvocation").is_none(),
        "Antigravity PreInvocation must be skipped by default"
    );

    let agy_mcp: Value = serde_json::from_str(
        &std::fs::read_to_string(fake_home.join(".gemini/config/mcp_config.json")).unwrap(),
    )
    .unwrap();
    assert!(agy_mcp["mcpServers"]["apo"].is_object());

    if cfg!(target_os = "macos") {
        assert!(fake_home
            .join("Library/LaunchAgents/dev.apo.watch.plist")
            .exists());
        let app_dir = fake_home.join("Library/Application Support/apo/APO Notifier.app");
        assert!(app_dir.exists());
        let cs = Command::new("codesign")
            .args(["--verify", "--deep"])
            .arg(&app_dir)
            .status()
            .unwrap();
        assert!(cs.success(), "APO Notifier.app must pass codesign --verify");
    }

    // 4. apo halt & apo resume (offline DB fallback)
    let halt_out = Command::new(bin)
        .args([
            "halt",
            "--scope",
            "global",
            "--reason",
            "maintenance",
            "--data-dir",
            hub_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(halt_out.status.success());

    let resume_out = Command::new(bin)
        .args([
            "resume",
            "--scope",
            "global",
            "--data-dir",
            hub_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(resume_out.status.success());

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

    // 6. apo doctor
    let doc_out = Command::new(bin)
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
    assert!(doc_out.status.success());
}
