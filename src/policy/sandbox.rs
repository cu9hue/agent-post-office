use crate::config::{FastLaneHandlerConfig, ProposalToolConfig};
use crate::db::models::ApoError;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;

pub const MAX_FAST_LANE_STDOUT_BYTES: usize = 16 * 1024;
const MAX_STDERR_CAPTURE_BYTES: usize = 4096;

/// Per-handler concurrency limiter registry backed by active-count tracking so runtime
/// `max_concurrency` changes never allow in-flight executions to exceed the active cap.
#[derive(Default, Clone)]
pub struct FastLaneSemaphores {
    active: Arc<Mutex<HashMap<String, usize>>>,
}

/// RAII concurrency permit released automatically when dropped.
pub struct FastLanePermit {
    active: Arc<Mutex<HashMap<String, usize>>>,
    handler_name: String,
}

impl Drop for FastLanePermit {
    fn drop(&mut self) {
        if let Ok(mut map) = self.active.lock() {
            if let Some(count) = map.get_mut(&self.handler_name) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    map.remove(&self.handler_name);
                }
            }
        }
    }
}

impl FastLaneSemaphores {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn try_acquire(
        &self,
        handler_name: &str,
        max_concurrency: usize,
    ) -> Result<FastLanePermit, ApoError> {
        let cap = max_concurrency.max(1);
        let mut map = self.active.lock().unwrap();
        let count = map.entry(handler_name.to_string()).or_insert(0);
        if *count >= cap {
            return Err(ApoError::TooManyRequests(format!(
                "fast_lane handler '{}' concurrency limit ({}) reached",
                handler_name, cap
            )));
        }
        *count += 1;
        Ok(FastLanePermit {
            active: self.active.clone(),
            handler_name: handler_name.to_string(),
        })
    }
}

/// Recursively enforce `additionalProperties: false` on all object JSON Schemas (including
/// `$defs`, `definitions`, combinators, `prefixItems`, and union `"type"` arrays) so Fast Lane
/// inputs can never smuggle unexpected freeform fields.
pub fn enforce_strict_input_schema(schema: &Value) -> Value {
    match schema {
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (k, v) in map {
                if matches!(
                    k.as_str(),
                    "properties" | "patternProperties" | "$defs" | "definitions"
                ) {
                    if let Value::Object(submap) = v {
                        let mut new_sub = serde_json::Map::new();
                        for (sk, sv) in submap {
                            new_sub.insert(sk.clone(), enforce_strict_input_schema(sv));
                        }
                        out.insert(k.clone(), Value::Object(new_sub));
                        continue;
                    }
                }
                if matches!(k.as_str(), "items" | "additionalItems" | "not" | "if" | "then" | "else")
                {
                    out.insert(k.clone(), enforce_strict_input_schema(v));
                    continue;
                }
                if matches!(k.as_str(), "oneOf" | "anyOf" | "allOf" | "prefixItems") {
                    if let Value::Array(arr) = v {
                        let new_arr: Vec<Value> =
                            arr.iter().map(enforce_strict_input_schema).collect();
                        out.insert(k.clone(), Value::Array(new_arr));
                        continue;
                    }
                }
                if k == "additionalProperties" {
                    // Always harden to false regardless of what was supplied.
                    out.insert(k.clone(), Value::Bool(false));
                    continue;
                }
                out.insert(k.clone(), v.clone());
            }
            let type_is_object = match out.get("type") {
                Some(Value::String(s)) => s == "object",
                Some(Value::Array(arr)) => arr.iter().any(|item| item.as_str() == Some("object")),
                _ => false,
            };
            let is_object_schema = type_is_object
                || out.contains_key("properties")
                || out.contains_key("patternProperties");
            if is_object_schema {
                out.insert("additionalProperties".to_string(), Value::Bool(false));
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(enforce_strict_input_schema).collect()),
        other => other.clone(),
    }
}

fn reject_external_refs(schema: &Value, label: &str) -> Result<(), ApoError> {
    match schema {
        Value::Object(map) => {
            if let Some(Value::String(ref_str)) = map.get("$ref") {
                if ref_str != "#" && !ref_str.starts_with("#/") {
                    return Err(ApoError::BadRequest(format!(
                        "invalid {} schema: external $ref '{}' is not allowed",
                        label, ref_str
                    )));
                }
            }
            for v in map.values() {
                reject_external_refs(v, label)?;
            }
            Ok(())
        }
        Value::Array(arr) => {
            for v in arr {
                reject_external_refs(v, label)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Validate `instance` against a JSON Schema (returning `ApoError::BadRequest` on failure).
pub fn validate_json_schema(schema: &Value, instance: &Value, label: &str) -> Result<(), ApoError> {
    reject_external_refs(schema, label)?;
    let validator = jsonschema::validator_for(schema)
        .map_err(|e| ApoError::BadRequest(format!("invalid {} schema: {}", label, e)))?;
    let errors: Vec<String> = validator
        .iter_errors(instance)
        .map(|e| e.to_string())
        .collect();
    if !errors.is_empty() {
        return Err(ApoError::BadRequest(format!(
            "{} schema validation failed: {}",
            label,
            errors.join("; ")
        )));
    }
    Ok(())
}

/// Validate Fast Lane input parameters against the handler's hardened input schema.
pub fn validate_fast_lane_input(
    handler: &FastLaneHandlerConfig,
    params: &Value,
) -> Result<(), ApoError> {
    let strict_input_schema = enforce_strict_input_schema(&handler.input_schema);
    validate_json_schema(&strict_input_schema, params, "fast_lane input")
}

/// Execute a sandboxed Fast Lane handler after the caller has already validated input and
/// acquired a concurrency permit.
pub async fn run_fast_lane_handler_with_permit(
    handler_name: &str,
    handler: &FastLaneHandlerConfig,
    params: &Value,
    _permit: FastLanePermit,
) -> Result<Value, ApoError> {
    validate_fast_lane_input(handler, params)?;

    let stdin_bytes = serde_json::to_vec(params)
        .map_err(|e| ApoError::BadRequest(format!("serialize fast_lane params: {}", e)))?;

    let stdout_cap = handler.max_stdout_bytes.clamp(1, MAX_FAST_LANE_STDOUT_BYTES);
    let raw_stdout = run_sandboxed_process(
        &handler.command,
        &handler.args,
        &handler.env_allowlist,
        &handler.env,
        &stdin_bytes,
        Duration::from_secs(handler.timeout_seconds.max(1)),
        stdout_cap,
        handler.rlimit_as_bytes,
        handler.rlimit_nproc,
    )
    .await?;

    let output_val: Value = serde_json::from_slice(&raw_stdout).map_err(|e| {
        ApoError::Internal(anyhow::anyhow!(
            "fast_lane handler '{}' returned non-JSON stdout: {}",
            handler_name,
            e
        ))
    })?;

    validate_json_schema(&handler.output_schema, &output_val, "fast_lane output").map_err(|e| {
        ApoError::Internal(anyhow::anyhow!(
            "fast_lane handler '{}' output schema violation: {}",
            handler_name,
            e
        ))
    })?;

    Ok(output_val)
}

/// Execute a sandboxed Fast Lane handler (convenience wrapper that acquires a permit internally).
pub async fn run_fast_lane_handler(
    handler_name: &str,
    handler: &FastLaneHandlerConfig,
    params: &Value,
    semaphores: &FastLaneSemaphores,
) -> Result<Value, ApoError> {
    validate_fast_lane_input(handler, params)?;
    let permit = semaphores.try_acquire(handler_name, handler.max_concurrency)?;
    run_fast_lane_handler_with_permit(handler_name, handler, params, permit).await
}

/// Execute a deterministic registered proposal tool inside the same non-shell sandbox.
pub async fn run_proposal_tool(
    tool_name: &str,
    tool: &ProposalToolConfig,
    args: &Value,
) -> Result<Value, ApoError> {
    let stdin_bytes = serde_json::to_vec(args)
        .map_err(|e| ApoError::BadRequest(format!("serialize proposal args: {}", e)))?;
    let stdout_cap = tool.max_stdout_bytes.clamp(1, MAX_FAST_LANE_STDOUT_BYTES);
    let raw_stdout = run_sandboxed_process(
        &tool.command,
        &tool.args,
        &tool.env_allowlist,
        &tool.env,
        &stdin_bytes,
        Duration::from_secs(tool.timeout_seconds.max(1)),
        stdout_cap,
        tool.rlimit_as_bytes,
        tool.rlimit_nproc,
    )
    .await?;

    match serde_json::from_slice::<Value>(&raw_stdout) {
        Ok(val) => Ok(val),
        Err(_) => Ok(serde_json::json!({
            "tool": tool_name,
            "stdout": String::from_utf8_lossy(&raw_stdout).trim().to_string(),
        })),
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn run_sandboxed_process(
    command: &str,
    static_args: &[String],
    env_allowlist: &[String],
    static_env: &BTreeMap<String, String>,
    stdin_payload: &[u8],
    timeout: Duration,
    max_stdout_bytes: usize,
    rlimit_as_bytes: Option<u64>,
    rlimit_nproc: Option<u64>,
) -> Result<Vec<u8>, ApoError> {
    if command.trim().is_empty() {
        return Err(ApoError::BadRequest("sandbox command is empty".to_string()));
    }

    let mut cmd = Command::new(command);
    cmd.args(static_args);
    cmd.env_clear();
    for key in env_allowlist {
        if let Ok(val) = std::env::var(key) {
            cmd.env(key, val);
        }
    }
    for (k, v) in static_env {
        cmd.env(k, v);
    }
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    #[cfg(unix)]
    unsafe {
        let effective_as = rlimit_as_bytes.unwrap_or(if cfg!(target_os = "macos") {
            8 * 1024 * 1024 * 1024
        } else {
            512 * 1024 * 1024
        });
        let effective_nproc = rlimit_nproc.unwrap_or(1024);
        cmd.pre_exec(move || {
            // Put child in its own process group so timeout/overflow/drop kills the full subtree.
            if libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            // XNU (macOS) rejects lowering RLIMIT_AS below the parent binary's virtual mapping
            // (dyld shared cache) with EINVAL; enforce strictly on Linux and best-effort on macOS.
            #[cfg(target_os = "macos")]
            {
                if let Err(err) = apply_rlimit_clamped(libc::RLIMIT_AS, effective_as) {
                    if err.raw_os_error() != Some(libc::EINVAL) {
                        return Err(err);
                    }
                }
            }
            #[cfg(not(target_os = "macos"))]
            {
                apply_rlimit_clamped(libc::RLIMIT_AS, effective_as)?;
            }
            apply_rlimit_clamped(libc::RLIMIT_NPROC, effective_nproc)?;
            Ok(())
        });
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| ApoError::Internal(anyhow::anyhow!("spawn '{}': {}", command, e)))?;

    let child_pid = child.id();
    let mut pg_guard = ProcessGroupGuard::new(child_pid);

    if let Some(mut stdin) = child.stdin.take() {
        let payload = stdin_payload.to_vec();
        // Write stdin concurrently so large inputs never deadlock against stdout.
        tokio::spawn(async move {
            let _ = stdin.write_all(&payload).await;
            let _ = stdin.shutdown().await;
        });
    }

    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| ApoError::Internal(anyhow::anyhow!("missing child stdout")))?;
    let mut stderr = child
        .stderr
        .take()
        .ok_or_else(|| ApoError::Internal(anyhow::anyhow!("missing child stderr")))?;

    let run_fut = async {
        let stdout_task = tokio::spawn(async move {
            let mut buf = Vec::with_capacity(max_stdout_bytes.min(4096));
            let mut limited = (&mut stdout).take((max_stdout_bytes as u64).saturating_add(1));
            limited.read_to_end(&mut buf).await.map(|_| buf)
        });
        // Drain stderr to EOF so verbose scripts never die on SIGPIPE, retaining only first 4 KiB.
        let stderr_task = tokio::spawn(async move {
            let mut captured = Vec::new();
            let mut chunk = [0u8; 1024];
            loop {
                match stderr.read(&mut chunk).await {
                    Ok(0) => break,
                    Ok(n) => {
                        let remaining = MAX_STDERR_CAPTURE_BYTES.saturating_sub(captured.len());
                        if remaining > 0 {
                            captured.extend_from_slice(&chunk[..n.min(remaining)]);
                        }
                    }
                    Err(_) => break,
                }
            }
            captured
        });

        let stdout_res = stdout_task
            .await
            .map_err(|e| ApoError::Internal(anyhow::anyhow!("join stdout reader: {}", e)))?
            .map_err(|e| ApoError::Internal(anyhow::anyhow!("read child stdout: {}", e)))?;

        if stdout_res.len() > max_stdout_bytes {
            // Kill the process group BEFORE reaping so the PID cannot be recycled first,
            // then reap and keep pg_guard disarmed.
            pg_guard.kill_now();
            let _ = child.wait().await;
            stderr_task.abort();
            return Err(ApoError::Internal(anyhow::anyhow!(
                "stdout_limit_exceeded: output exceeded {} bytes cap",
                max_stdout_bytes
            )));
        }

        let status = child
            .wait()
            .await
            .map_err(|e| ApoError::Internal(anyhow::anyhow!("wait child: {}", e)))?;
        // Child PID is now reaped; disarm immediately so no post-reap SIGKILL can hit a reused PID.
        pg_guard.disarm();
        let stderr_bytes = stderr_task.await.unwrap_or_default();

        if !status.success() {
            let err_text = String::from_utf8_lossy(&stderr_bytes);
            return Err(ApoError::Internal(anyhow::anyhow!(
                "sandboxed command '{}' exited with {}: {}",
                command,
                status,
                err_text.trim()
            )));
        }

        Ok(stdout_res)
    };

    match tokio::time::timeout(timeout, run_fut).await {
        Ok(Ok(stdout_res)) => {
            pg_guard.disarm();
            Ok(stdout_res)
        }
        Ok(Err(e)) => {
            if pg_guard.is_armed() {
                pg_guard.kill_now();
                let _ = child.wait().await;
            }
            Err(e)
        }
        Err(_) => {
            if pg_guard.is_armed() {
                pg_guard.kill_now();
                let _ = child.wait().await;
            }
            Err(ApoError::ServiceUnavailable(format!(
                "sandbox_timeout: command '{}' exceeded {}ms",
                command,
                timeout.as_millis()
            )))
        }
    }
}

struct ProcessGroupGuard {
    pid: Option<u32>,
    armed: bool,
}

impl ProcessGroupGuard {
    fn new(pid: Option<u32>) -> Self {
        Self { pid, armed: true }
    }

    fn is_armed(&self) -> bool {
        self.armed
    }

    fn disarm(&mut self) {
        self.armed = false;
    }

    fn kill_now(&mut self) {
        if self.armed {
            kill_process_group(self.pid);
            self.armed = false;
        }
    }
}

impl Drop for ProcessGroupGuard {
    fn drop(&mut self) {
        if self.armed {
            kill_process_group(self.pid);
            self.armed = false;
        }
    }
}

#[cfg(all(unix, target_env = "gnu"))]
type RlimitResource = libc::__rlimit_resource_t;

#[cfg(all(unix, not(target_env = "gnu")))]
type RlimitResource = libc::c_int;

#[cfg(unix)]
unsafe fn apply_rlimit_clamped(resource: RlimitResource, desired: u64) -> std::io::Result<()> {
    let mut cur = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if libc::getrlimit(resource, &mut cur) != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let desired_rlim = libc::rlim_t::try_from(desired).unwrap_or(libc::RLIM_INFINITY);
    let clamped = desired_rlim.min(cur.rlim_max);
    let new_lim = libc::rlimit {
        rlim_cur: clamped,
        rlim_max: clamped,
    };
    if libc::setrlimit(resource, &new_lim) != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(unix)]
fn kill_process_group(pid: Option<u32>) {
    if let Some(p) = pid {
        let pgid = p as libc::pid_t;
        if pgid > 0 {
            unsafe {
                // Kill the entire dedicated process group created via setpgid(0, 0).
                libc::killpg(pgid, libc::SIGKILL);
                libc::kill(pgid, libc::SIGKILL);
            }
        }
    }
}

#[cfg(not(unix))]
fn kill_process_group(_pid: Option<u32>) {}
