//! Generic TOCTOU `Decide -> Execute -> Inspect` arg-digest binding primitives.
//!
//! Computes a bounded canonical `(tool | normalized_target_or_cmd)` SHA256-16 digest over
//! final effective args (after `PreToolUse` `overwrite` transforms) for file/exec tools,
//! tracks `(call_id -> digest)` in a bounded FIFO (`<= 64`, fail-open when `call_id` absent),
//! and detects post-execution argument/target drift in `PostToolUse` (`Inspect`).

use crate::canonical_path_shield::resolve_canonical_path_with_tail;
use crate::file_lease::normalize_lease_path;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, SystemTime};

static TOCTOU_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

pub const TOCTOU_DRIFT_KIND: &str = "toctou_drift";
pub const MAX_TOCTOU_BINDINGS: usize = 64;
pub const MAX_TOCTOU_CALL_ID_BYTES: usize = 128;
pub const MAX_TOCTOU_CANON_INPUT_BYTES: usize = 8_192;

const WIRE_PATH_KEYS: [&str; 9] = [
    "Path",
    "path",
    "AbsolutePath",
    "TargetFile",
    "file_path",
    "directory_path",
    "output_path",
    "script_path",
    "ScriptPath",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToctouDrift {
    pub decide_digest: String,
    pub inspect_digest: String,
    pub advisory: String,
}

fn sha256_hex_lower(input: &str) -> String {
    let digest = Sha256::digest(input.as_bytes());
    let mut hex = String::with_capacity(64);
    for b in digest.as_slice() {
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

fn sanitize_tool_label(raw: &str) -> String {
    let s: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .take(32)
        .collect();
    if s.is_empty() {
        "UNKNOWN".to_string()
    } else {
        s
    }
}

/// Canonical digest input with domain separation: `raw|tool|text` for inputs within the bound,
/// `sha256|tool|len=N|full=<hex>` (full-content hash, never prefix-only) beyond it, so a small
/// literal can never collide with a large-input digest string.
pub fn toctou_canon_string(tool_norm: &str, target_or_cmd: &str) -> String {
    let len = target_or_cmd.len();
    if len > MAX_TOCTOU_CANON_INPUT_BYTES {
        let hex = sha256_hex_lower(target_or_cmd);
        format!("sha256|{tool_norm}|len={len}|full={hex}")
    } else {
        format!("raw|{tool_norm}|{target_or_cmd}")
    }
}

/// Streams normalized command bytes without collapsing whitespace inside `'...'` or `"..."` quotes.
fn for_each_norm_command_chunk(raw: &str, mut f: impl FnMut(&[u8])) -> usize {
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut pending_space = false;
    let mut started = false;
    let mut total = 0usize;
    let mut buf = [0u8; 4];

    for ch in raw.chars() {
        if quote == Some('\'') {
            let s = ch.encode_utf8(&mut buf);
            f(s.as_bytes());
            total += s.len();
            started = true;
            if ch == '\'' {
                quote = None;
            }
            continue;
        }
        if quote == Some('"') {
            let s = ch.encode_utf8(&mut buf);
            f(s.as_bytes());
            total += s.len();
            started = true;
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                quote = None;
            }
            continue;
        }
        if escaped {
            if pending_space && started {
                f(b" ");
                total += 1;
                pending_space = false;
            }
            let s = ch.encode_utf8(&mut buf);
            f(s.as_bytes());
            total += s.len();
            escaped = false;
            started = true;
            continue;
        }
        if ch == '\r' || ch == '\n' {
            pending_space = false;
            if started {
                let s = ch.encode_utf8(&mut buf);
                f(s.as_bytes());
                total += s.len();
            }
            continue;
        }
        if ch.is_whitespace() {
            if started {
                pending_space = true;
            }
            continue;
        }
        if pending_space && started {
            f(b" ");
            total += 1;
            pending_space = false;
        }
        let s = ch.encode_utf8(&mut buf);
        f(s.as_bytes());
        total += s.len();
        started = true;
        if ch == '\\' {
            escaped = true;
        } else if ch == '\'' || ch == '"' {
            quote = Some(ch);
        }
    }
    total
}

fn canon_command_string(tool_norm: &str, cwd_norm: Option<&str>, raw_cmd: &str) -> Option<String> {
    let cmd_len = for_each_norm_command_chunk(raw_cmd, |_| {});
    if cmd_len == 0 {
        return None;
    }
    let header = match cwd_norm {
        Some(c) if !c.is_empty() => format!("cwd={}:{c}|cmd=", c.len()),
        _ => "nocwd|cmd=".to_string(),
    };
    let total_len = header.len() + cmd_len;
    if total_len > MAX_TOCTOU_CANON_INPUT_BYTES {
        let mut h = Sha256::new();
        h.update(header.as_bytes());
        for_each_norm_command_chunk(raw_cmd, |b| h.update(b));
        let mut hex = String::with_capacity(64);
        for b in h.finalize() {
            let _ = write!(hex, "{b:02x}");
        }
        Some(format!("sha256|{tool_norm}|len={total_len}|full={hex}"))
    } else {
        let mut s = String::with_capacity(5 + tool_norm.len() + total_len);
        s.push_str("raw|");
        s.push_str(tool_norm);
        s.push('|');
        s.push_str(&header);
        for_each_norm_command_chunk(raw_cmd, |b| {
            if let Ok(chunk) = std::str::from_utf8(b) {
                s.push_str(chunk);
            }
        });
        Some(s)
    }
}

fn extract_tool_path(args: &Value) -> &str {
    for k in WIRE_PATH_KEYS {
        if let Some(s) = args.get(k).and_then(Value::as_str) {
            if !s.trim().is_empty() {
                return s;
            }
        }
    }
    ""
}

fn extract_payload_base_dir(payload: &Value) -> Option<&str> {
    payload
        .get("cwd")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            payload
                .get("workspacePaths")
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
}

fn extract_base_dir<'a>(payload: &'a Value, args: &'a Value) -> Option<&'a str> {
    args.get("Cwd")
        .or_else(|| args.get("cwd"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| extract_payload_base_dir(payload))
}

fn normalized_command_cwd(payload: &Value, args: &Value) -> Option<String> {
    let arg_cwd = args
        .get("Cwd")
        .or_else(|| args.get("cwd"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let payload_base = extract_payload_base_dir(payload);
    let (raw_cwd, base) = match (arg_cwd, payload_base) {
        (Some(c), b) => (c, b),
        (None, Some(b)) => (b, None),
        (None, None) => return None,
    };
    let initial_norm = normalize_lease_path(raw_cwd, base);
    let final_norm = resolve_canonical_path_with_tail(&initial_norm)
        .map(|c| normalize_lease_path(&c, None))
        .filter(|c| !c.is_empty())
        .unwrap_or(initial_norm);
    if final_norm.is_empty() {
        None
    } else {
        Some(final_norm)
    }
}

/// Returns `true` for file-mutation and command-execution tools bound by TOCTOU arg-digest checks.
pub fn is_toctou_bound_tool(tool_name: &str) -> bool {
    matches!(
        tool_name.trim(),
        "write_file"
            | "write_to_file"
            | "replace_file_content"
            | "multi_replace_file_content"
            | "edit_file"
            | "run_command"
    )
}

/// Extract a bounded `call_id` from a hook payload (`toolCall.{id,callId,call_id,toolCallId}`
/// or top-level `{toolCallId,callId,call_id}`). Returns `None` (fail-open) when absent/blank.
pub fn extract_tool_call_id(payload: &Value) -> Option<String> {
    let tc = &payload["toolCall"];
    let raw = tc
        .get("id")
        .or_else(|| tc.get("callId"))
        .or_else(|| tc.get("call_id"))
        .or_else(|| tc.get("toolCallId"))
        .or_else(|| payload.get("toolCallId"))
        .or_else(|| payload.get("callId"))
        .or_else(|| payload.get("call_id"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    if raw.len() <= MAX_TOCTOU_CALL_ID_BYTES {
        Some(raw.to_string())
    } else {
        Some(format!("cid_{}", &sha256_hex_lower(raw)[..24]))
    }
}

/// Merge an optional `PreToolUse` `overwrite` JSON object onto `args` so digests bind to the
/// final effective arguments executed by the harness.
pub fn effective_args_with_overwrite<'a>(
    args: &'a Value,
    overwrite: Option<&Value>,
) -> Cow<'a, Value> {
    let Some(Value::Object(ow_map)) = overwrite else {
        return Cow::Borrowed(args);
    };
    if ow_map.is_empty() {
        return Cow::Borrowed(args);
    }
    let mut merged = match args.as_object() {
        Some(orig) => orig.clone(),
        None => serde_json::Map::new(),
    };
    for (k, v) in ow_map {
        merged.insert(k.clone(), v.clone());
    }
    Cow::Owned(Value::Object(merged))
}

/// Compute a bounded canonical `(tool | normalized_target_or_cmd)` SHA256-16 digest.
/// Returns `None` for non-bound tools or when target/command is absent/empty (fail-open).
pub fn compute_toctou_arg_digest(payload: &Value, tool_name: &str, args: &Value) -> Option<String> {
    if !is_toctou_bound_tool(tool_name) {
        return None;
    }
    let tool_norm = tool_name.trim().to_ascii_lowercase();
    let canon = if tool_norm == "run_command" {
        let raw_cmd = args
            .get("CommandLine")
            .or_else(|| args.get("commandLine"))
            .or_else(|| args.get("command"))
            .or_else(|| args.get("cmd"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let cwd_norm = normalized_command_cwd(payload, args);
        canon_command_string(&tool_norm, cwd_norm.as_deref(), raw_cmd)?
    } else {
        let raw_path = extract_tool_path(args);
        if raw_path.trim().is_empty() {
            return None;
        }
        let base_dir = extract_base_dir(payload, args);
        let initial_norm = normalize_lease_path(raw_path, base_dir);
        let final_norm = resolve_canonical_path_with_tail(&initial_norm)
            .map(|c| normalize_lease_path(&c, None))
            .filter(|c| !c.is_empty())
            .unwrap_or(initial_norm);
        if final_norm.is_empty() {
            return None;
        }
        toctou_canon_string(&tool_norm, &final_norm)
    };

    Some(sha256_hex_lower(&canon)[..16].to_string())
}

/// Upsert `(call_id, digest)` into a bounded FIFO (`<= max_entries`), evicting oldest first.
pub fn upsert_fifo_binding(
    entries: &mut Vec<(String, String)>,
    call_id: String,
    digest: String,
    max_entries: usize,
) {
    if max_entries == 0 {
        return;
    }
    entries.retain(|(k, _)| k != &call_id);
    while entries.len() >= max_entries {
        entries.remove(0);
    }
    entries.push((call_id, digest));
}

/// Record a `PreToolUse` (`Decide`) arg-digest binding (bounded FIFO `<= 64`, fail-open when
/// `call_id` or target/cmd is absent).
pub fn record_toctou_binding(
    entries: &mut Vec<(String, String)>,
    payload: &Value,
    tool_name: &str,
    effective_args: &Value,
) -> Option<String> {
    if !is_toctou_bound_tool(tool_name) {
        return None;
    }
    let call_id = extract_tool_call_id(payload)?;
    let digest = compute_toctou_arg_digest(payload, tool_name, effective_args)?;
    upsert_fifo_binding(entries, call_id, digest.clone(), MAX_TOCTOU_BINDINGS);
    Some(digest)
}

/// Verify a `PostToolUse` (`Inspect`) call against any stored `Decide` digest for `call_id`.
/// Consumes the stored binding on lookup; returns `Some(ToctouDrift)` only when both digests
/// exist and differ. Non-blocking and fail-open when `call_id` or args are absent.
pub fn inspect_toctou_binding(
    entries: &mut Vec<(String, String)>,
    payload: &Value,
    tool_name: &str,
    args: &Value,
) -> Option<ToctouDrift> {
    let call_id = extract_tool_call_id(payload)?;
    let pos = entries.iter().position(|(k, _)| k == &call_id)?;
    if !is_toctou_bound_tool(tool_name) {
        let (_, decide_digest) = entries.remove(pos);
        let inspect_digest = format!("unbound-tool:{}", tool_name.trim().to_ascii_lowercase());
        let tool_label = sanitize_tool_label(tool_name);
        let advisory = format!(
            "[ap-hook toctou-drift] PostToolUse({tool_label}) tool identity drifted ({decide_digest} -> {inspect_digest}); verify executed tool matches Decide intent."
        );
        return Some(ToctouDrift {
            decide_digest,
            inspect_digest,
            advisory,
        });
    }
    let (_, decide_digest) = entries.remove(pos);
    let inspect_digest = compute_toctou_arg_digest(payload, tool_name, args)?;
    if inspect_digest == decide_digest {
        return None;
    }
    let tool_label = sanitize_tool_label(tool_name);
    let advisory = format!(
        "[ap-hook toctou-drift] PostToolUse({tool_label}) arg digest drifted ({decide_digest} -> {inspect_digest}); verify executed target/cmd matches Decide intent."
    );
    Some(ToctouDrift {
        decide_digest,
        inspect_digest,
        advisory,
    })
}

/// Atomically writes bytes to `dest` via a unique sibling temp file and `fs::rename`,
/// creating parent directories as needed and returning explicit errors without swallowing.
pub fn atomic_write_bytes(dest: &Path, data: &[u8]) -> Result<(), String> {
    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create state dir '{}': {e}", parent.display()))?;
        }
    }
    let seq = TOCTOU_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let base_name = dest
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("state.json");
    let tmp = dest.with_file_name(format!(".{base_name}.tmp.{}.{seq}", std::process::id()));
    fs::write(&tmp, data).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("failed to write temp state '{}': {e}", tmp.display())
    })?;
    fs::rename(&tmp, dest).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("failed to commit state '{}': {e}", dest.display())
    })
}

pub struct StateFileLockGuard {
    path: PathBuf,
}

impl Drop for StateFileLockGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// Acquires an exclusive sidecar `.lock` file around read-modify-write state transitions.
pub fn acquire_state_lock(state_path: &Path) -> Result<StateFileLockGuard, String> {
    acquire_state_lock_with(state_path, |path| {
        OpenOptions::new().write(true).create_new(true).open(path)
    })
}

fn acquire_state_lock_with(
    state_path: &Path,
    mut create: impl FnMut(&Path) -> std::io::Result<fs::File>,
) -> Result<StateFileLockGuard, String> {
    if let Some(parent) = state_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create state dir '{}': {e}", parent.display()))?;
        }
    }
    let base_name = state_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("state.json");
    let lock_path = state_path.with_file_name(format!(".{base_name}.lock"));

    #[cfg(windows)]
    let mut access_retries = 2;
    for attempt in 0..200 {
        match create(&lock_path) {
            Ok(_) => return Ok(StateFileLockGuard { path: lock_path }),
            // Windows can briefly return ERROR_ACCESS_DENIED as another writer
            // removes the lock. Only a successful exclusive create grants the lock.
            #[cfg(windows)]
            Err(e) if e.raw_os_error() == Some(5) && access_retries > 0 && attempt < 199 => {
                access_retries -= 1;
                thread::sleep(Duration::from_millis(2));
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                let stale = fs::metadata(&lock_path)
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .and_then(|t| SystemTime::now().duration_since(t).ok())
                    .is_some_and(|age| age.as_secs() >= 10);
                if stale {
                    let _ = fs::remove_file(&lock_path);
                    continue;
                }
                if attempt < 199 {
                    thread::sleep(Duration::from_millis(2));
                }
            }
            Err(e) => {
                return Err(format!(
                    "failed to acquire state lock '{}': {e}",
                    lock_path.display()
                ));
            }
        }
    }
    Err(format!(
        "timed out waiting for state lock '{}'",
        lock_path.display()
    ))
}

/// Loads persisted TOCTOU `(call_id, digest)` bindings with explicit error propagation.
/// When `allow_missing` is `true` (used by `Decide`), a missing file yields `Ok(Vec::new())`;
/// when `false` (used by `Inspect`), a missing file returns `Err(...)`.
pub fn load_toctou_bindings(
    path: &Path,
    allow_missing: bool,
) -> Result<Vec<(String, String)>, String> {
    let raw = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) if e.kind() == ErrorKind::NotFound && allow_missing => return Ok(Vec::new()),
        Err(e) => {
            return Err(format!(
                "failed to read TOCTOU state '{}': {e}",
                path.display()
            ));
        }
    };
    serde_json::from_str::<Vec<(String, String)>>(&raw)
        .map_err(|e| format!("failed to parse TOCTOU state '{}': {e}", path.display()))
}

/// Atomically persists TOCTOU `(call_id, digest)` bindings with explicit error propagation.
pub fn save_toctou_bindings(path: &Path, bindings: &[(String, String)]) -> Result<(), String> {
    let text = serde_json::to_string(bindings)
        .map_err(|e| format!("failed to serialize TOCTOU state: {e}"))?;
    atomic_write_bytes(path, text.as_bytes())
}

/// Fail-closed `PostToolUse` (`Inspect`) verification: rejects missing tool names, missing
/// `call_id`, missing stored `Decide` binding, or missing bound tool arguments.
pub fn inspect_toctou_binding_strict(
    entries: &mut Vec<(String, String)>,
    payload: &Value,
    tool_name: &str,
    args: &Value,
) -> Result<Option<ToctouDrift>, String> {
    if tool_name.trim().is_empty() {
        return Err("missing tool name for TOCTOU inspect".to_string());
    }
    if let Some(call_id) = extract_tool_call_id(payload) {
        if let Some(pos) = entries.iter().position(|(k, _)| k == &call_id) {
            if !is_toctou_bound_tool(tool_name) {
                let (_, decide_digest) = entries.remove(pos);
                let inspect_digest =
                    format!("unbound-tool:{}", tool_name.trim().to_ascii_lowercase());
                let tool_label = sanitize_tool_label(tool_name);
                let advisory = format!(
                    "[ap-hook toctou-drift] PostToolUse({tool_label}) tool identity drifted ({decide_digest} -> {inspect_digest}); verify executed tool matches Decide intent."
                );
                return Ok(Some(ToctouDrift {
                    decide_digest,
                    inspect_digest,
                    advisory,
                }));
            }
            let inspect_digest = compute_toctou_arg_digest(payload, tool_name, args)
                .ok_or_else(|| "missing target/command arguments for TOCTOU inspect".to_string())?;
            let (_, decide_digest) = entries.remove(pos);
            if inspect_digest == decide_digest {
                return Ok(None);
            }
            let tool_label = sanitize_tool_label(tool_name);
            let advisory = format!(
                "[ap-hook toctou-drift] PostToolUse({tool_label}) arg digest drifted ({decide_digest} -> {inspect_digest}); verify executed target/cmd matches Decide intent."
            );
            return Ok(Some(ToctouDrift {
                decide_digest,
                inspect_digest,
                advisory,
            }));
        }
    }
    if !is_toctou_bound_tool(tool_name) {
        return Ok(None);
    }
    let call_id = extract_tool_call_id(payload)
        .ok_or_else(|| "missing tool call_id for TOCTOU inspect".to_string())?;
    Err(format!(
        "missing TOCTOU Decide binding for call_id '{call_id}'"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[cfg(windows)]
    #[test]
    fn windows_lock_retries_transient_create_errors_but_reports_persistent_failures() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("counter");
        let lock = dir.path().join(".counter.lock");
        let mut calls = 0;
        let owner = acquire_state_lock_with(&state, |path| {
            calls += 1;
            if calls == 1 {
                return Err(std::io::Error::from_raw_os_error(5));
            }
            OpenOptions::new().write(true).create_new(true).open(path)
        })
        .expect("a later exclusive create succeeded");
        assert_eq!(calls, 2);
        assert!(lock.is_file());

        for (code, expected_calls) in [(5, 3), (3, 1)] {
            let mut calls = 0;
            let result = acquire_state_lock_with(&state, |_| {
                calls += 1;
                Err(std::io::Error::from_raw_os_error(code))
            });
            assert_eq!(calls, expected_calls);
            assert!(result.err().unwrap().contains(&format!("os error {code}")));
            assert!(lock.is_file());
        }
        drop(owner);
        assert!(!lock.exists());
    }

    #[test]
    fn decide_execute_inspect_binding_and_fifo_eviction() {
        let mut bindings = Vec::new();
        let pre_payload = json!({
            "workspacePaths": ["/tmp/demo"],
            "toolCall": {
                "id": "call-1",
                "name": "run_command",
                "args": { "CommandLine": "cargo test" }
            }
        });
        let ow = json!({ "CommandLine": "ap sieve run -- cargo test" });
        let eff = effective_args_with_overwrite(&pre_payload["toolCall"]["args"], Some(&ow));
        let d1 = record_toctou_binding(&mut bindings, &pre_payload, "run_command", &eff)
            .expect("must record digest");
        assert_eq!(d1.len(), 16);
        assert_eq!(bindings.len(), 1);

        let post_ok = json!({
            "workspacePaths": ["/tmp/demo"],
            "toolCall": {
                "id": "call-1",
                "name": "run_command",
                "args": { "CommandLine": "ap   sieve  run -- cargo test" }
            }
        });
        assert!(
            inspect_toctou_binding(
                &mut bindings,
                &post_ok,
                "run_command",
                &post_ok["toolCall"]["args"]
            )
            .is_none(),
            "whitespace-equivalent effective command must produce 0 drift"
        );
        assert!(bindings.is_empty(), "binding consumed on inspect");

        // Mutated PostToolUse target => ToctouDrift emitted
        let pre_file = json!({
            "workspacePaths": ["/tmp/demo"],
            "toolCall": {
                "id": "call-2",
                "name": "write_to_file",
                "args": { "TargetFile": "/tmp/demo/src/a.rs" }
            }
        });
        record_toctou_binding(
            &mut bindings,
            &pre_file,
            "write_to_file",
            &pre_file["toolCall"]["args"],
        )
        .expect("must record file digest");

        let post_mut = json!({
            "workspacePaths": ["/tmp/demo"],
            "toolCall": {
                "id": "call-2",
                "name": "write_to_file",
                "args": { "TargetFile": "/tmp/demo/src/other.rs" }
            }
        });
        let drift = inspect_toctou_binding(
            &mut bindings,
            &post_mut,
            "write_to_file",
            &post_mut["toolCall"]["args"],
        )
        .expect("mutated target must trigger drift");
        assert_ne!(drift.decide_digest, drift.inspect_digest);
        assert!(drift.advisory.contains("[ap-hook toctou-drift]"));

        // Missing call_id fails open; bounded FIFO caps at 64
        let no_cid = json!({
            "toolCall": { "name": "edit_file", "args": { "Path": "/tmp/demo/x.rs" } }
        });
        assert!(record_toctou_binding(
            &mut bindings,
            &no_cid,
            "edit_file",
            &no_cid["toolCall"]["args"]
        )
        .is_none());

        for i in 0..70 {
            upsert_fifo_binding(
                &mut bindings,
                format!("k{i}"),
                format!("{i:016x}"),
                MAX_TOCTOU_BINDINGS,
            );
        }
        assert_eq!(bindings.len(), 64);
        assert_eq!(bindings.first().unwrap().0, "k6");
        assert_eq!(bindings.last().unwrap().0, "k69");
    }

    #[test]
    fn large_arg_streaming_sha256_and_domain_separation_prevent_collisions() {
        let payload = json!({});
        let base = "a".repeat(MAX_TOCTOU_CANON_INPUT_BYTES + 4_000);
        let mut tail_mut = base.clone();
        tail_mut.push('b');
        let mut mid_mut = base.clone();
        mid_mut.replace_range(10_000..10_001, "z");

        let d = |c: &str| {
            compute_toctou_arg_digest(&payload, "run_command", &json!({ "CommandLine": c }))
                .unwrap()
        };
        assert_eq!(d(&base), d(&base));
        assert_ne!(d(&base), d(&tail_mut));
        assert_ne!(d(&base), d(&mid_mut));

        // Whitespace-collapse equivalence still holds for large inputs
        let spaced = base.replace("aaaa", "aaaa  \t");
        let collapsed: String = spaced.split_whitespace().collect::<Vec<_>>().join(" ");
        assert_eq!(d(&spaced), d(&collapsed));

        // Domain separation: `raw|` vs `sha256|` can never collide
        let big = "q".repeat(MAX_TOCTOU_CANON_INPUT_BYTES + 1);
        let big_canon = toctou_canon_string("run_command", &big);
        assert!(big_canon.starts_with("sha256|run_command|len="));
        let tail = big_canon.strip_prefix("sha256|run_command|").unwrap();
        let small = toctou_canon_string("run_command", tail);
        assert!(small.starts_with("raw|run_command|"));
        assert_ne!(big_canon, small);
        let small2 = toctou_canon_string("run_command", &big_canon);
        assert_ne!(big_canon, small2);
    }

    #[test]
    fn command_digest_preserves_quoted_whitespace_and_binds_normalized_cwd() {
        let p_a = json!({ "cwd": "/tmp/work/a" });
        let p_a_slash = json!({ "cwd": "/tmp/work/a/" });
        let p_b = json!({ "cwd": "/tmp/work/b" });

        // Quoted whitespace differences MUST NOT collide
        let d_single_space = compute_toctou_arg_digest(
            &p_a,
            "run_command",
            &json!({ "CommandLine": r#"echo "a b""# }),
        )
        .unwrap();
        let d_double_space = compute_toctou_arg_digest(
            &p_a,
            "run_command",
            &json!({ "CommandLine": r#"echo "a  b""# }),
        )
        .unwrap();
        assert_ne!(
            d_single_space, d_double_space,
            "quoted whitespace differences must produce distinct digests"
        );

        let d_sq1 =
            compute_toctou_arg_digest(&p_a, "run_command", &json!({ "command": "echo 'x y'" }))
                .unwrap();
        let d_sq2 =
            compute_toctou_arg_digest(&p_a, "run_command", &json!({ "cmd": "echo 'x  y'" }))
                .unwrap();
        assert_ne!(d_sq1, d_sq2);

        // Unquoted whitespace still normalizes cleanly
        let d_unquoted_spaced = compute_toctou_arg_digest(
            &p_a,
            "run_command",
            &json!({ "command": "echo   \"a  b\"" }),
        )
        .unwrap();
        assert_eq!(d_double_space, d_unquoted_spaced);

        // Normalized cwd is part of digest; distinct cwd produces distinct digest
        let d_cwd_a =
            compute_toctou_arg_digest(&p_a, "run_command", &json!({ "CommandLine": "cargo test" }))
                .unwrap();
        let d_cwd_a_slash = compute_toctou_arg_digest(
            &p_a_slash,
            "run_command",
            &json!({ "CommandLine": "cargo test" }),
        )
        .unwrap();
        let d_cwd_b =
            compute_toctou_arg_digest(&p_b, "run_command", &json!({ "CommandLine": "cargo test" }))
                .unwrap();
        assert_eq!(d_cwd_a, d_cwd_a_slash);
        assert_ne!(d_cwd_a, d_cwd_b);
    }

    #[test]
    fn toctou_state_io_propagates_errors_and_strict_inspect_fails_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let missing = tmp.path().join("missing.json");
        assert!(load_toctou_bindings(&missing, false).is_err());
        assert!(load_toctou_bindings(&missing, true).unwrap().is_empty());

        let corrupt = tmp.path().join("corrupt.json");
        fs::write(&corrupt, "{not-valid-json").unwrap();
        assert!(load_toctou_bindings(&corrupt, true).is_err());
        assert!(load_toctou_bindings(&corrupt, false).is_err());

        // Atomic write succeeds and roundtrips
        let valid = tmp.path().join("nested").join("toctou.json");
        let data = vec![("cid-1".to_string(), "0123456789abcdef".to_string())];
        save_toctou_bindings(&valid, &data).unwrap();
        assert_eq!(load_toctou_bindings(&valid, false).unwrap(), data);

        // Strict inspect fails closed on missing call_id, missing binding, or missing args
        let mut entries = data;
        assert!(inspect_toctou_binding_strict(
            &mut entries,
            &json!({}),
            "write_file",
            &json!({ "Path": "/tmp/a.rs" })
        )
        .is_err());
        assert!(inspect_toctou_binding_strict(
            &mut entries,
            &json!({ "toolCall": { "id": "unknown-cid" } }),
            "write_file",
            &json!({ "Path": "/tmp/a.rs" })
        )
        .is_err());
        assert!(inspect_toctou_binding_strict(
            &mut entries,
            &json!({ "toolCall": { "id": "cid-1" } }),
            "write_file",
            &json!({})
        )
        .is_err());
        // Binding was NOT consumed when inspect_digest computation failed
        assert_eq!(entries.len(), 1);

        // Unquoted newlines must never collapse to spaces
        let p_cmd = json!({ "cwd": "/tmp/demo" });
        let d_nl = compute_toctou_arg_digest(
            &p_cmd,
            "run_command",
            &json!({ "CommandLine": "echo hi\nrm -rf /tmp/x" }),
        )
        .unwrap();
        let d_sp = compute_toctou_arg_digest(
            &p_cmd,
            "run_command",
            &json!({ "CommandLine": "echo hi rm -rf /tmp/x" }),
        )
        .unwrap();
        assert_ne!(d_nl, d_sp, "unquoted newline must not collide with space");

        // Strict inspect must detect tool identity drift even when target tool is unbound
        let mut tool_drift_entries =
            vec![("cid-drift".to_string(), "0123456789abcdef".to_string())];
        let drift = inspect_toctou_binding_strict(
            &mut tool_drift_entries,
            &json!({ "toolCall": { "id": "cid-drift" } }),
            "read_file",
            &json!({ "Path": "/tmp/a.rs" }),
        )
        .expect("should report drift rather than Err")
        .expect("switching bound call_id to unbound tool must trigger drift");
        assert!(drift.inspect_digest.starts_with("unbound-tool:read_file"));
        assert!(tool_drift_entries.is_empty());

        // Concurrent locked read-modify-write preserves every binding
        let lock_state = tmp.path().join("concurrent_toctou.json");
        std::thread::scope(|s| {
            for idx in 0..8 {
                let st = &lock_state;
                s.spawn(move || {
                    let _guard = acquire_state_lock(st).expect("lock");
                    let mut list = load_toctou_bindings(st, true).expect("load");
                    upsert_fifo_binding(
                        &mut list,
                        format!("cid-{idx}"),
                        format!("{idx:016x}"),
                        MAX_TOCTOU_BINDINGS,
                    );
                    save_toctou_bindings(st, &list).expect("save");
                });
            }
        });
        let final_list = load_toctou_bindings(&lock_state, false).unwrap();
        assert_eq!(final_list.len(), 8);
    }
}
