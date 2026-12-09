use anyhow::{anyhow, Context, Result};
use apo::config::{
    default_apo_home, default_host_config_path, default_hub_dir, expand_tilde, BrokerLimits,
    HostConfig, HubConfig,
};
use apo::crypto::{
    format_utc_rfc3339, generate_token, set_dir_mode_0700, sha256_hex, write_secret_file_0600,
    KeyPair,
};
use apo::db::Database;
use apo::hooks::antigravity::handle_antigravity_hook;
use apo::hooks::claude::handle_claude_hook;
use apo::policy::Tier;
use apo::server::control_client::{unix_control_request, unix_control_sse};
use apo::server::start_server;
use apo::watch::client::watch_ping;
use apo::watch::install::{run_install, InstallOptions};
use apo::watch::notify::notifier_app_dir;
use apo::watch::start_watch;
use chrono::{Duration, Utc};
use clap::{Parser, Subcommand, ValueEnum};
use futures_util::StreamExt;
use http::Method;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Parser)]
#[command(
    name = "apo",
    version,
    about = "Agent Post Office (APO) - Phase 1 Intra-User Hub & Host Runtime"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Initialize a new APO hub (SQLite WAL DB, Ed25519 keypair, Control Plane token)
    Init {
        #[arg(long)]
        owner: String,
        #[arg(long)]
        public_authority: String,
        #[arg(long, default_value = "127.0.0.1:8080")]
        bind: String,
        #[arg(long)]
        data_dir: Option<PathBuf>,
    },

    /// Mint a host-scoped enrollment token for a machine
    Enroll {
        #[arg(long)]
        machine: String,
        #[arg(long, default_value = "untrusted_dev")]
        tier: String,
        #[arg(long)]
        expires_days: Option<i64>,
        #[arg(long)]
        data_dir: Option<PathBuf>,
    },

    /// Install host config, watch service, Claude/Antigravity hooks, and macOS notifier
    Install {
        #[arg(long)]
        hub: String,
        #[arg(long)]
        token: String,
        #[arg(long)]
        public_authority: Option<String>,
        #[arg(long)]
        config_dir: Option<PathBuf>,
        #[arg(long)]
        skip_service: bool,
        #[arg(long)]
        skip_hooks: bool,
        #[arg(long)]
        skip_notifier: bool,
        #[arg(long)]
        skip_doctor: bool,
    },

    /// Diagnose hub, host config, watch.sock, permissions, hooks, and notifier
    Doctor {
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        data_dir: Option<PathBuf>,
    },

    /// Run the APO Hub HTTP + control.sock daemon
    Serve {
        #[arg(long)]
        data_dir: Option<PathBuf>,
        #[arg(long)]
        bind: Option<String>,
    },

    /// Stateless stdio JSON-RPC 2.0 MCP proxy forwarding to POST /mcp
    Mcp {
        #[arg(long)]
        config: Option<PathBuf>,
    },

    /// Run the local host watch daemon (/v1/host/events SSE + NDJSON watch.sock)
    Watch {
        #[arg(long)]
        config: Option<PathBuf>,
    },

    /// Fail-open sub-5ms runtime hook adapter for Claude Code or Antigravity
    Hook {
        #[arg(value_enum)]
        runtime: HookRuntime,
        /// Optional explicit hook event (SessionStart | PreToolUse | Stop)
        event: Option<String>,
        #[arg(long)]
        watch_socket: Option<PathBuf>,
        #[arg(long)]
        config: Option<PathBuf>,
    },

    /// Persist a kill-switch halt (global | contact:<id> | agent:<id>)
    Halt {
        #[arg(long, default_value = "global")]
        scope: String,
        #[arg(long, default_value = "operator halt")]
        reason: String,
        #[arg(long)]
        data_dir: Option<PathBuf>,
        #[arg(long)]
        hub_url: Option<String>,
        #[arg(long)]
        control_token: Option<String>,
    },

    /// Remove a persisted kill-switch halt
    Resume {
        #[arg(long, default_value = "global")]
        scope: String,
        #[arg(long)]
        data_dir: Option<PathBuf>,
        #[arg(long)]
        hub_url: Option<String>,
        #[arg(long)]
        control_token: Option<String>,
    },

    /// Print full end-to-end timeline for a message ID
    Trace {
        msg_id: String,
        #[arg(long)]
        data_dir: Option<PathBuf>,
        #[arg(long)]
        hub_url: Option<String>,
        #[arg(long)]
        control_token: Option<String>,
        #[arg(long)]
        json: bool,
    },

    /// Tail live SSE events from the Control Plane or Host Plane
    Tail {
        #[arg(long)]
        host: bool,
        #[arg(long)]
        last_event_id: Option<i64>,
        #[arg(long)]
        data_dir: Option<PathBuf>,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        hub_url: Option<String>,
        #[arg(long)]
        control_token: Option<String>,
    },

    /// Audit log commands
    Audit {
        #[command(subcommand)]
        action: AuditCommands,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum HookRuntime {
    Claude,
    Antigravity,
}

#[derive(Subcommand)]
enum AuditCommands {
    /// Verify the serialized SHA-256 hash chain and signed drop-copy checkpoints
    Verify {
        #[arg(long)]
        data_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

fn main() {
    let cli = Cli::parse();

    // Fast synchronous path for `apo hook`: zero tokio startup overhead, strictly fail-open.
    if let Commands::Hook {
        runtime,
        event,
        watch_socket,
        config,
    } = cli.command
    {
        run_hook_fast(runtime, event.as_deref(), watch_socket, config);
        return;
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("apo=info")),
        )
        .with_writer(std::io::stderr)
        .init();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("build tokio runtime");

    if let Err(err) = rt.block_on(run_async(cli.command)) {
        eprintln!("error: {:#}", err);
        std::process::exit(1);
    }
}

fn run_hook_fast(
    runtime: HookRuntime,
    event: Option<&str>,
    watch_socket: Option<PathBuf>,
    config: Option<PathBuf>,
) {
    let mut stdin_buf = String::new();
    let _ = std::io::stdin().read_to_string(&mut stdin_buf);

    let sock_path = watch_socket.unwrap_or_else(|| {
        let cfg_path = config.unwrap_or_else(default_host_config_path);
        HostConfig::load(&cfg_path)
            .map(|c| c.watch_socket_path())
            .unwrap_or_else(|_| default_apo_home().join("watch.sock"))
    });

    let output = match runtime {
        HookRuntime::Claude => handle_claude_hook(&sock_path, event, &stdin_buf),
        HookRuntime::Antigravity => handle_antigravity_hook(&sock_path, event, &stdin_buf),
    };

    // Always exit 0 with valid JSON (fail-open invariant).
    println!("{}", output);
}

async fn run_async(cmd: Commands) -> Result<()> {
    match cmd {
        Commands::Init {
            owner,
            public_authority,
            bind,
            data_dir,
        } => cmd_init(owner, public_authority, bind, data_dir),

        Commands::Enroll {
            machine,
            tier,
            expires_days,
            data_dir,
        } => cmd_enroll(machine, tier, expires_days, data_dir),

        Commands::Install {
            hub,
            token,
            public_authority,
            config_dir,
            skip_service,
            skip_hooks,
            skip_notifier,
            skip_doctor,
        } => cmd_install(
            hub,
            token,
            public_authority,
            config_dir,
            skip_service,
            skip_hooks,
            skip_notifier,
            skip_doctor,
        )
        .await,

        Commands::Doctor { config, data_dir } => cmd_doctor(config, data_dir).await,

        Commands::Serve { data_dir, bind } => cmd_serve(data_dir, bind).await,

        Commands::Mcp { config } => {
            let cfg_path = config.unwrap_or_else(default_host_config_path);
            let cfg = HostConfig::load(&cfg_path)?;
            apo::mcp::run_stdio_proxy(&cfg, tokio::io::stdin(), tokio::io::stdout()).await
        }

        Commands::Watch { config } => {
            let cfg_path = config.unwrap_or_else(default_host_config_path);
            let cfg = HostConfig::load(&cfg_path)?;
            let mut running = start_watch(cfg).await?;
            tracing::info!("apo watch listening on {}", running.sock_path.display());
            tokio::signal::ctrl_c().await?;
            running.shutdown();
            Ok(())
        }

        Commands::Halt {
            scope,
            reason,
            data_dir,
            hub_url,
            control_token,
        } => cmd_halt(scope, reason, data_dir, hub_url, control_token).await,

        Commands::Resume {
            scope,
            data_dir,
            hub_url,
            control_token,
        } => cmd_resume(scope, data_dir, hub_url, control_token).await,

        Commands::Trace {
            msg_id,
            data_dir,
            hub_url,
            control_token,
            json,
        } => cmd_trace(msg_id, data_dir, hub_url, control_token, json).await,

        Commands::Tail {
            host,
            last_event_id,
            data_dir,
            config,
            hub_url,
            control_token,
        } => cmd_tail(host, last_event_id, data_dir, config, hub_url, control_token).await,

        Commands::Audit { action } => match action {
            AuditCommands::Verify { data_dir, json } => cmd_audit_verify(data_dir, json),
        },

        Commands::Hook { .. } => unreachable!("handled in sync fast path"),
    }
}

/// Percent-encode a single URL path segment (RFC 3986 unreserved characters kept raw).
fn percent_encode_segment(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn cmd_init(
    owner: String,
    public_authority: String,
    bind: String,
    data_dir: Option<PathBuf>,
) -> Result<()> {
    let dir = data_dir.unwrap_or_else(default_hub_dir);
    std::fs::create_dir_all(&dir)?;
    set_dir_mode_0700(&dir)?;

    let db_path = dir.join("apo.db");
    let key_path = dir.join("ed25519.key.json");
    let control_token_path = dir.join("control.token");
    let control_socket = dir.join("control.sock");
    let checkpoint_path = dir.join("audit-checkpoints.jsonl");
    let hub_config_path = dir.join("hub.toml");

    let keypair = if key_path.exists() {
        KeyPair::load_from_path(&key_path)?
    } else {
        let kp = KeyPair::generate();
        kp.save_to_path(&key_path)?;
        kp
    };

    let raw_control_token = if control_token_path.exists() {
        std::fs::read_to_string(&control_token_path)?.trim().to_string()
    } else {
        let tok = generate_token("apo_ctrl");
        write_secret_file_0600(&control_token_path, format!("{}\n", tok).as_bytes())?;
        tok
    };

    let defaults = BrokerLimits::default();
    let config = HubConfig {
        owner: owner.clone(),
        public_authority: public_authority.to_ascii_lowercase(),
        bind,
        db_path: db_path.to_string_lossy().to_string(),
        control_socket: control_socket.to_string_lossy().to_string(),
        key_path: key_path.to_string_lossy().to_string(),
        control_token_hash: sha256_hex(raw_control_token.as_bytes()),
        checkpoint_path: checkpoint_path.to_string_lossy().to_string(),
        lease_ttl_secs: 300,
        default_msg_ttl_secs: 86400,
        max_hop_count: defaults.max_hop_count,
        max_turn_count: defaults.max_turn_count,
        max_mailbox_queue_depth: defaults.max_mailbox_queue_depth,
        rate_limit_per_min: defaults.rate_limit_per_min,
    };
    config.save(&hub_config_path)?;

    let db = Database::open(&db_path)?;
    let _ = db.append_audit_sync(
        &apo::crypto::generate_id("trc"),
        "hub.initialized",
        &owner,
        &json!({
            "owner": owner,
            "public_authority": config.public_authority,
            "kid": keypair.kid,
        })
        .to_string(),
    )?;
    let _ = db.write_checkpoint_sync(&keypair, &checkpoint_path)?;

    println!("Initialized APO hub in {}", dir.display());
    println!("  owner:            {}", config.owner);
    println!("  public_authority: {}", config.public_authority);
    println!("  key kid:          {}", keypair.kid);
    println!("  control socket:   {}", control_socket.display());
    println!("  control token:    {} (mode 0600)", control_token_path.display());
    Ok(())
}

fn cmd_enroll(
    machine: String,
    tier: String,
    expires_days: Option<i64>,
    data_dir: Option<PathBuf>,
) -> Result<()> {
    let dir = data_dir.unwrap_or_else(default_hub_dir);
    let cfg = HubConfig::load(&dir.join("hub.toml"))?;
    let parsed_tier = Tier::parse(&tier).map_err(|e| anyhow!("{}", e))?;
    let expires_at = expires_days.map(|d| format_utc_rfc3339(Utc::now() + Duration::days(d)));

    let db = Database::open(Path::new(&cfg.db_path))?;
    let (host, raw_token) = db
        .enroll_host_sync(&machine, parsed_tier, expires_at, &cfg.owner)
        .map_err(|e| anyhow!("{}", e))?;

    println!("Enrolled host {} ({})", host.host_id, host.machine_label);
    println!("  tier:  {}", host.tier);
    println!("  token: {}", raw_token);
    println!(
        "\nRun on {}:\n  apo install --hub https://{} --token {}",
        host.machine_label, cfg.public_authority, raw_token
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn cmd_install(
    hub: String,
    token: String,
    public_authority: Option<String>,
    config_dir: Option<PathBuf>,
    skip_service: bool,
    skip_hooks: bool,
    skip_notifier: bool,
    skip_doctor: bool,
) -> Result<()> {
    let apo_home = config_dir.unwrap_or_else(default_apo_home);
    let user_home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .or_else(dirs::home_dir)
        .ok_or_else(|| anyhow!("cannot determine HOME directory"))?;

    let authority = public_authority.unwrap_or_else(|| {
        hub.trim_start_matches("https://")
            .trim_start_matches("http://")
            .split('/')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase()
    });

    let apo_bin = std::env::current_exe()
        .ok()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|| "apo".to_string());

    let summary = run_install(&InstallOptions {
        hub_url: hub,
        public_authority: authority,
        token,
        apo_home: apo_home.clone(),
        user_home,
        apo_bin,
        skip_service,
        skip_hooks,
        skip_notifier,
    })?;

    println!("Installed APO host configuration:");
    println!("  config: {}", summary.config_path.display());
    println!("  token:  {} (mode 0600)", summary.token_path.display());
    if let Some(ref p) = summary.service_path {
        println!("  service: {}", p.display());
    }
    if let Some(ref p) = summary.claude_settings_path {
        println!("  claude hooks+mcp: {}", p.display());
    }
    if let Some(ref p) = summary.agy_hooks_path {
        println!("  antigravity hooks: {}", p.display());
    }
    if let Some(ref p) = summary.agy_mcp_path {
        println!("  antigravity mcp:   {}", p.display());
    }
    if let Some(ref p) = summary.notifier_app_path {
        println!("  macOS notifier:    {}", p.display());
    }

    if !skip_doctor {
        println!();
        let _ = cmd_doctor(Some(summary.config_path), None).await;
    }
    Ok(())
}

#[cfg(unix)]
fn check_file_mode_0600(label: &str, path: &Path, failures: &mut usize) {
    use std::os::unix::fs::PermissionsExt;
    match std::fs::metadata(path) {
        Ok(meta) => {
            let mode = meta.permissions().mode() & 0o777;
            if mode == 0o600 {
                println!("  [PASS] {} mode 0600: {}", label, path.display());
            } else {
                println!(
                    "  [FAIL] {} mode is {:o} (expected 0600): {}",
                    label,
                    mode,
                    path.display()
                );
                *failures += 1;
            }
        }
        Err(_) => {
            println!("  [FAIL] {} missing: {}", label, path.display());
            *failures += 1;
        }
    }
}

#[cfg(not(unix))]
fn check_file_mode_0600(label: &str, path: &Path, failures: &mut usize) {
    if path.exists() {
        println!("  [PASS] {} exists: {}", label, path.display());
    } else {
        println!("  [FAIL] {} missing: {}", label, path.display());
        *failures += 1;
    }
}

async fn cmd_doctor(config: Option<PathBuf>, data_dir: Option<PathBuf>) -> Result<()> {
    println!("APO Doctor:");
    let mut failures = 0usize;

    let cfg_path = config.unwrap_or_else(default_host_config_path);
    if cfg_path.exists() {
        match HostConfig::load(&cfg_path) {
            Ok(cfg) => {
                println!("  [PASS] host config loaded: {}", cfg_path.display());
                let token_path = expand_tilde(&cfg.hub.host_token_file);
                check_file_mode_0600("host token", &token_path, &mut failures);

                // Check hub healthz
                let health_url = format!("{}/healthz", cfg.hub.url.trim_end_matches('/'));
                let http = reqwest::Client::builder()
                    .timeout(std::time::Duration::from_secs(3))
                    .build()?;
                match http.get(&health_url).send().await {
                    Ok(r) if r.status().is_success() => {
                        println!("  [PASS] hub reachable: {}", cfg.hub.url);
                    }
                    Ok(r) => {
                        println!("  [WARN] hub returned {}: {}", r.status(), cfg.hub.url);
                    }
                    Err(e) => {
                        println!("  [WARN] hub unreachable ({}): {}", cfg.hub.url, e);
                    }
                }

                // Check watch.sock
                let sock = cfg.watch_socket_path();
                match watch_ping(&sock) {
                    Ok(resp) => {
                        let seq = resp.get("event_seq").and_then(|v| v.as_i64()).unwrap_or(0);
                        println!(
                            "  [PASS] watch.sock responsive: {} (event_seq={})",
                            sock.display(),
                            seq
                        );
                    }
                    Err(_) => {
                        println!(
                            "  [WARN] watch.sock not running at {} (start `apo watch`)",
                            sock.display()
                        );
                    }
                }
            }
            Err(e) => {
                println!("  [FAIL] host config invalid: {}", e);
                failures += 1;
            }
        }
    } else {
        println!("  [WARN] host config not found at {}", cfg_path.display());
    }

    // Check hook wiring files in HOME
    let user_home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .or_else(dirs::home_dir);
    if let Some(home) = user_home {
        for (label, rel) in [
            ("Claude settings", ".claude/settings.json"),
            ("Antigravity hooks", ".gemini/config/hooks.json"),
            ("Antigravity MCP config", ".gemini/config/mcp_config.json"),
        ] {
            let p = home.join(rel);
            if p.exists() {
                match std::fs::read_to_string(&p)
                    .ok()
                    .and_then(|s| serde_json::from_str::<Value>(&s).ok())
                {
                    Some(_) => println!("  [PASS] {} valid JSON: {}", label, p.display()),
                    None => {
                        println!("  [FAIL] {} invalid JSON: {}", label, p.display());
                        failures += 1;
                    }
                }
            } else {
                println!("  [WARN] {} not found: {}", label, p.display());
            }
        }
    }

    // Check hub directory if present
    let hub_dir = data_dir.unwrap_or_else(default_hub_dir);
    let hub_toml = hub_dir.join("hub.toml");
    if hub_toml.exists() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(meta) = std::fs::metadata(&hub_dir) {
                let mode = meta.permissions().mode() & 0o777;
                if mode == 0o700 {
                    println!("  [PASS] hub data dir mode 0700: {}", hub_dir.display());
                } else {
                    println!(
                        "  [FAIL] hub data dir mode is {:o} (expected 0700): {}",
                        mode,
                        hub_dir.display()
                    );
                    failures += 1;
                }
            }
        }
        if let Ok(hub_cfg) = HubConfig::load(&hub_toml) {
            check_file_mode_0600("hub key", Path::new(&hub_cfg.key_path), &mut failures);
            check_file_mode_0600("hub db", Path::new(&hub_cfg.db_path), &mut failures);
            let ctrl_tok = hub_dir.join("control.token");
            if ctrl_tok.exists() {
                check_file_mode_0600("control token", &ctrl_tok, &mut failures);
            }

            match (
                Database::open(Path::new(&hub_cfg.db_path)),
                KeyPair::load_from_path(Path::new(&hub_cfg.key_path)),
            ) {
                (Ok(db), Ok(kp)) => {
                    let cp = PathBuf::from(&hub_cfg.checkpoint_path);
                    let pinned_pub = kp.public_hex();
                    match db.verify_audit_sync(Some(&cp), Some(&pinned_pub)) {
                        Ok(report) if report.valid => {
                            println!(
                                "  [PASS] audit chain valid ({} events, {} checkpoints)",
                                report.total_events, report.checkpoints_verified
                            );
                        }
                        Ok(report) => {
                            println!("  [FAIL] audit chain errors: {:?}", report.errors);
                            failures += 1;
                        }
                        Err(e) => {
                            println!("  [FAIL] audit verification error: {}", e);
                            failures += 1;
                        }
                    }
                }
                _ => {
                    println!("  [FAIL] could not open hub DB or Ed25519 key");
                    failures += 1;
                }
            }
        } else {
            println!("  [FAIL] hub.toml invalid: {}", hub_toml.display());
            failures += 1;
        }
    }

    // Check macOS notifier bundle if macOS
    if cfg!(target_os = "macos") {
        let app = notifier_app_dir();
        if app.exists() {
            let status = Command::new("codesign")
                .args(["--verify", "--deep"])
                .arg(&app)
                .status();
            match status {
                Ok(s) if s.success() => {
                    println!("  [PASS] APO Notifier.app signed: {}", app.display());
                }
                _ => {
                    println!(
                        "  [FAIL] APO Notifier.app signature check failed: {}",
                        app.display()
                    );
                    failures += 1;
                }
            }
        } else {
            println!("  [WARN] APO Notifier.app not installed at {}", app.display());
        }
    }

    if failures > 0 {
        return Err(anyhow!("apo doctor detected {} failure(s)", failures));
    }
    Ok(())
}

async fn cmd_serve(data_dir: Option<PathBuf>, bind_override: Option<String>) -> Result<()> {
    let dir = data_dir.unwrap_or_else(default_hub_dir);
    let mut cfg = HubConfig::load(&dir.join("hub.toml"))
        .with_context(|| format!("load hub.toml from {} (run `apo init` first)", dir.display()))?;
    if let Some(b) = bind_override {
        cfg.bind = b;
    }
    let keypair = KeyPair::load_from_path(Path::new(&cfg.key_path))?;
    let db = Database::open(Path::new(&cfg.db_path))?;

    let mut running = start_server(cfg.clone(), db, keypair).await?;
    tracing::info!(
        "apo serve listening on http://{} (control.sock: {})",
        running.http_addr,
        running.control_sock_path.display()
    );
    tokio::signal::ctrl_c().await?;
    running.shutdown();
    Ok(())
}

async fn call_control_plane(
    method: Method,
    path: &str,
    body: Option<Value>,
    data_dir: Option<PathBuf>,
    hub_url: Option<String>,
    control_token: Option<String>,
) -> Result<(u16, Value)> {
    if let Some(url) = hub_url {
        let tok = control_token
            .or_else(|| std::env::var("APO_CONTROL_TOKEN").ok())
            .ok_or_else(|| anyhow!("--control-token or APO_CONTROL_TOKEN required with --hub-url"))?;
        let client = reqwest::Client::new();
        let full = format!("{}{}", url.trim_end_matches('/'), path);
        let mut req = client.request(method, &full).bearer_auth(tok);
        if let Some(b) = body {
            req = req.json(&b);
        }
        let resp = req.send().await?;
        let status = resp.status().as_u16();
        let val: Value = resp.json().await.unwrap_or_else(|_| json!({}));
        return Ok((status, val));
    }

    let dir = data_dir.unwrap_or_else(default_hub_dir);
    let sock = dir.join("control.sock");
    unix_control_request(&sock, method, path, body, control_token.as_deref()).await
}

async fn cmd_halt(
    scope: String,
    reason: String,
    data_dir: Option<PathBuf>,
    hub_url: Option<String>,
    control_token: Option<String>,
) -> Result<()> {
    let res = call_control_plane(
        Method::POST,
        "/v1/control/halts",
        Some(json!({ "scope": scope, "reason": reason })),
        data_dir.clone(),
        hub_url.clone(),
        control_token.clone(),
    )
    .await;

    match res {
        Ok((code, body)) if (200..300).contains(&code) => {
            println!("Halted scope '{}': {}", scope, body);
            Ok(())
        }
        Ok((code, body)) => Err(anyhow!("halt failed ({}): {}", code, body)),
        Err(_) if hub_url.is_none() => {
            // Offline fallback: write directly to hub SQLite when hub daemon isn't running
            let dir = data_dir.unwrap_or_else(default_hub_dir);
            let cfg = HubConfig::load(&dir.join("hub.toml"))?;
            let db = Database::open(Path::new(&cfg.db_path))?;
            let (halt, _) = db
                .set_halt(scope.clone(), reason, "human_operator".to_string())
                .await
                .map_err(|e| anyhow!("{}", e))?;
            println!("Halted scope '{}' (offline DB): {}", halt.scope, halt.reason);
            Ok(())
        }
        Err(e) => Err(e),
    }
}

async fn cmd_resume(
    scope: String,
    data_dir: Option<PathBuf>,
    hub_url: Option<String>,
    control_token: Option<String>,
) -> Result<()> {
    let path = format!("/v1/control/halts/{}", percent_encode_segment(&scope));
    let res = call_control_plane(
        Method::DELETE,
        &path,
        None,
        data_dir.clone(),
        hub_url.clone(),
        control_token.clone(),
    )
    .await;

    match res {
        Ok((code, body)) if (200..300).contains(&code) => {
            println!("Resumed scope '{}': {}", scope, body);
            Ok(())
        }
        Ok((code, body)) => Err(anyhow!("resume failed ({}): {}", code, body)),
        Err(_) if hub_url.is_none() => {
            let dir = data_dir.unwrap_or_else(default_hub_dir);
            let cfg = HubConfig::load(&dir.join("hub.toml"))?;
            let db = Database::open(Path::new(&cfg.db_path))?;
            let (removed, _) = db
                .remove_halt(scope.clone(), "human_operator".to_string())
                .await
                .map_err(|e| anyhow!("{}", e))?;
            println!("Resumed scope '{}' (offline DB, removed={})", scope, removed);
            Ok(())
        }
        Err(e) => Err(e),
    }
}

async fn cmd_trace(
    msg_id: String,
    data_dir: Option<PathBuf>,
    hub_url: Option<String>,
    control_token: Option<String>,
    as_json: bool,
) -> Result<()> {
    let path = format!("/v1/control/trace/{}", percent_encode_segment(&msg_id));
    let bundle_val = match call_control_plane(
        Method::GET,
        &path,
        None,
        data_dir.clone(),
        hub_url.clone(),
        control_token,
    )
    .await
    {
        Ok((200, val)) => val,
        Ok((code, val)) => return Err(anyhow!("trace failed ({}): {}", code, val)),
        Err(_) if hub_url.is_none() => {
            let dir = data_dir.unwrap_or_else(default_hub_dir);
            let cfg = HubConfig::load(&dir.join("hub.toml"))?;
            let db = Database::open(Path::new(&cfg.db_path))?;
            let bundle = db
                .get_trace(msg_id.clone())
                .await
                .map_err(|e| anyhow!("{}", e))?
                .ok_or_else(|| anyhow!("message not found: {}", msg_id))?;
            serde_json::to_value(&bundle)?
        }
        Err(e) => return Err(e),
    };

    if as_json {
        println!("{}", serde_json::to_string_pretty(&bundle_val)?);
        return Ok(());
    }

    let msg = &bundle_val["message"];
    let state = &bundle_val["state"];
    println!(
        "Trace {} (trace_id={})",
        msg["id"].as_str().unwrap_or(""),
        msg["trace_id"].as_str().unwrap_or("")
    );
    println!(
        "  from: {} -> to: {}  (thread: {}, seq: {}, tainted: {})",
        msg["from_addr"].as_str().unwrap_or(""),
        msg["to_addr"].as_str().unwrap_or(""),
        msg["thread_id"].as_str().unwrap_or(""),
        msg["thread_seq"],
        msg["tainted"]
    );
    println!(
        "  state: {} (version={}, claimed_by={:?})",
        state["state"].as_str().unwrap_or(""),
        state["version"],
        state["claimed_by"].as_str()
    );
    println!("  transitions:");
    if let Some(arr) = bundle_val["transitions"].as_array() {
        for t in arr {
            println!(
                "    [{}] {} -> {} by {} @ {}",
                t["seq"],
                t["from_state"].as_str().unwrap_or("NONE"),
                t["to_state"].as_str().unwrap_or(""),
                t["actor"].as_str().unwrap_or(""),
                t["ts"].as_str().unwrap_or("")
            );
        }
    }
    println!("  audit_events:");
    if let Some(arr) = bundle_val["audit_events"].as_array() {
        for a in arr {
            let hash_s = a["event_hash"].as_str().unwrap_or("");
            let hash_prefix: String = hash_s.chars().take(12).collect();
            println!(
                "    [seq={}] {} by {} hash={}.. @ {}",
                a["seq"],
                a["event_type"].as_str().unwrap_or(""),
                a["actor"].as_str().unwrap_or(""),
                hash_prefix,
                a["ts"].as_str().unwrap_or("")
            );
        }
    }
    Ok(())
}

/// Stream HTTP SSE response buffering raw bytes until `\n` (bounded to 1 MiB/line)
/// before UTF-8 decoding and flushing stdout (Items 12 & 16e).
async fn stream_http_sse_to_stdout(resp: reqwest::Response) -> Result<()> {
    const MAX_SSE_LINE_BYTES: usize = 1024 * 1024;
    let mut stream = resp.bytes_stream();
    let mut raw_buf: Vec<u8> = Vec::new();
    let mut stdout = std::io::stdout();
    while let Some(chunk) = stream.next().await {
        let bytes = chunk?;
        raw_buf.extend_from_slice(&bytes);
        if raw_buf.len() > MAX_SSE_LINE_BYTES && !raw_buf.contains(&b'\n') {
            return Err(anyhow!("SSE line exceeds 1 MiB limit"));
        }
        while let Some(pos) = raw_buf.iter().position(|&b| b == b'\n') {
            if pos > MAX_SSE_LINE_BYTES {
                return Err(anyhow!("SSE line exceeds 1 MiB limit"));
            }
            let mut line_bytes: Vec<u8> = raw_buf.drain(..=pos).collect();
            if line_bytes.ends_with(b"\n") {
                line_bytes.pop();
            }
            if line_bytes.ends_with(b"\r") {
                line_bytes.pop();
            }
            if writeln!(stdout, "{}", String::from_utf8_lossy(&line_bytes)).is_err()
                || stdout.flush().is_err()
            {
                return Ok(());
            }
        }
    }
    Ok(())
}

async fn cmd_tail(
    host_plane: bool,
    last_event_id: Option<i64>,
    data_dir: Option<PathBuf>,
    config: Option<PathBuf>,
    hub_url: Option<String>,
    control_token: Option<String>,
) -> Result<()> {
    if host_plane {
        let cfg_path = config.unwrap_or_else(default_host_config_path);
        let cfg = HostConfig::load(&cfg_path)?;
        let token = cfg.read_host_token()?;
        let url = format!("{}/v1/host/events", cfg.hub.url.trim_end_matches('/'));
        let client = reqwest::Client::new();
        let mut req = client
            .get(&url)
            .bearer_auth(token)
            .header("accept", "text/event-stream");
        if let Some(id) = last_event_id {
            req = req.header("last-event-id", id.to_string());
        }
        let resp = req.send().await?;
        if !resp.status().is_success() {
            return Err(anyhow!("tail /v1/host/events failed: {}", resp.status()));
        }
        return stream_http_sse_to_stdout(resp).await;
    }

    if let Some(url) = hub_url {
        let tok = control_token
            .or_else(|| std::env::var("APO_CONTROL_TOKEN").ok())
            .ok_or_else(|| anyhow!("--control-token or APO_CONTROL_TOKEN required with --hub-url"))?;
        let full = format!("{}/v1/control/events", url.trim_end_matches('/'));
        let client = reqwest::Client::new();
        let mut req = client
            .get(&full)
            .bearer_auth(tok)
            .header("accept", "text/event-stream");
        if let Some(id) = last_event_id {
            req = req.header("last-event-id", id.to_string());
        }
        let resp = req.send().await?;
        if !resp.status().is_success() {
            return Err(anyhow!("tail /v1/control/events failed: {}", resp.status()));
        }
        return stream_http_sse_to_stdout(resp).await;
    }

    let dir = data_dir.unwrap_or_else(default_hub_dir);
    let sock = dir.join("control.sock");
    let mut stdout = std::io::stdout();
    unix_control_sse(&sock, "/v1/control/events", last_event_id, |line| {
        writeln!(stdout, "{}", line).is_ok() && stdout.flush().is_ok()
    })
    .await
}

fn cmd_audit_verify(data_dir: Option<PathBuf>, as_json: bool) -> Result<()> {
    let dir = data_dir.unwrap_or_else(default_hub_dir);
    let cfg = HubConfig::load(&dir.join("hub.toml"))?;
    let keypair = KeyPair::load_from_path(Path::new(&cfg.key_path))?;
    let pinned_pub = keypair.public_hex();
    let db = Database::open(Path::new(&cfg.db_path))?;
    let cp_path = PathBuf::from(&cfg.checkpoint_path);
    let report = db
        .verify_audit_sync(Some(&cp_path), Some(&pinned_pub))
        .map_err(|e| anyhow!("{}", e))?;

    if as_json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else if report.valid {
        println!(
            "OK: verified {} audit events (last_seq={}, checkpoints_verified={})",
            report.total_events, report.last_seq, report.checkpoints_verified
        );
    } else {
        eprintln!("FAILED: audit chain integrity check failed:");
        for err in &report.errors {
            eprintln!("  - {}", err);
        }
    }

    if !report.valid {
        std::process::exit(1);
    }
    Ok(())
}
