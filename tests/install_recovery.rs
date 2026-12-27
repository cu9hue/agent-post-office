use apo::watch::install::configure_claude_code;
use axum::{
    http::{HeaderMap, StatusCode},
    routing::get,
    Json, Router,
};
use serde_json::{json, Value};
use std::fs;
use tempfile::tempdir;

#[test]
fn reinstall_updates_only_the_apo_hook_in_a_group() {
    let tmp = tempdir().unwrap();
    let home = tmp.path();
    let config = home.join("config.toml");
    let (settings, _) = configure_claude_code(home, "/old path/apo", &config).unwrap();
    let mut root: Value = serde_json::from_slice(&fs::read(&settings).unwrap()).unwrap();
    let group = &mut root["hooks"]["SessionStart"][0];
    let unrelated = json!({"type":"command","command":"echo hook claude SessionStart"});
    group["hooks"]
        .as_array_mut()
        .unwrap()
        .insert(0, unrelated.clone());
    group["hooks"][1]["timeout"] = json!(7);
    fs::write(&settings, root.to_string()).unwrap();

    configure_claude_code(home, "/new path/apo", &config).unwrap();
    let updated: Value = serde_json::from_slice(&fs::read(settings).unwrap()).unwrap();
    let hooks = &updated["hooks"]["SessionStart"][0]["hooks"];
    assert_eq!(hooks[0], unrelated);
    assert_eq!(hooks[1]["timeout"], 7);
    assert!(hooks[1]["command"]
        .as_str()
        .unwrap()
        .starts_with("'/new path/apo' hook claude SessionStart "));
}

#[test]
fn unrelated_group_that_mentions_apo_hooks_is_unchanged() {
    let tmp = tempdir().unwrap();
    let home = tmp.path();
    let settings = home.join(".claude/settings.json");
    fs::create_dir(home.join(".claude")).unwrap();
    let unrelated = json!({"matcher":"*","hooks":[
        {"type":"command","command":"echo hook claude Stop"},
        {"type":"command","command":"other hook claude Stop --config 'foo'"}
    ]});
    fs::write(&settings, json!({"hooks":{"Stop":[unrelated]}}).to_string()).unwrap();
    configure_claude_code(home, "apo", &home.join("config.toml")).unwrap();
    let updated: Value = serde_json::from_slice(&fs::read(settings).unwrap()).unwrap();
    assert_eq!(updated["hooks"]["Stop"][0], unrelated);
    assert_eq!(updated["hooks"]["Stop"].as_array().unwrap().len(), 2);
}

#[tokio::test]
async fn first_install_checks_the_host_token_even_when_healthz_passes() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hub = format!("http://{}", listener.local_addr().unwrap());
    let app = Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route(
            "/v1/host/inbox/summary",
            get(|headers: HeaderMap| async move {
                if headers
                    .get("authorization")
                    .is_some_and(|v| v == "Bearer valid_fixture_token")
                {
                    Ok(Json(json!({"current_event_seq":0, "agents":[]})))
                } else {
                    Err((StatusCode::UNAUTHORIZED, "private server details"))
                }
            }),
        );
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    for (token, accepted) in [
        ("rejected_fixture_token", false),
        ("valid_fixture_token", true),
    ] {
        let tmp = tempdir().unwrap();
        let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_apo"))
            .env("HOME", tmp.path())
            .env("APO_HOST_TOKEN", token)
            .args([
                "install",
                "--hub",
                &hub,
                "--skip-hooks",
                "--skip-service",
                "--skip-notifier",
            ])
            .output()
            .await
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.success(), accepted, "{stdout} {stderr}");
        let expected = if accepted {
            "[PASS] host authentication"
        } else {
            "[FAIL] host authentication"
        };
        assert!(stdout.contains(expected), "{stdout}");
        for stream in [stdout, stderr] {
            assert!(!stream.contains(token));
            assert!(!stream.contains("private server details"));
        }
    }
}

#[test]
fn systemd_init_guides_private_homes_to_a_service_data_directory() {
    let tmp = tempdir().unwrap();
    let home = tmp.path().join("home");
    fs::create_dir_all(home.join(".apo")).unwrap();
    let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_apo"));
    cmd.env("HOME", &home)
        .env_remove("APO_HOME")
        .env_remove("APO_HUB_DIR")
        .args([
            "init",
            "--owner",
            "alice",
            "--public-authority",
            "localhost",
            "--write-systemd",
        ]);
    let private = cmd.output().unwrap();
    assert!(private.status.success());
    assert!(String::from_utf8_lossy(&private.stderr).contains("--data-dir /var/lib/apo"));
    assert!(home.join(".apo/hub/apo-hub.service").exists());
    assert!(!String::from_utf8_lossy(&private.stdout).contains("sudo chown"));

    let dir = tmp.path().join("service");
    let service = cmd.arg("--data-dir").arg(&dir).output().unwrap();
    assert!(
        service.status.success(),
        "{}",
        String::from_utf8_lossy(&service.stderr)
    );
    let unit = fs::read_to_string(dir.join("apo-hub.service")).unwrap();
    assert!(unit.contains("ExecStart=\"/usr/local/bin/apo\" serve"));
    assert!(unit.contains("ProtectHome=true"));
    assert!(String::from_utf8_lossy(&service.stdout).contains("/usr/local/bin/apo"));
}
