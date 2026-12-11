//! Clean-room `run_batch` DAG scheduler with pre-flight redline gating,
//! zero-shell read-only built-ins, and proportional `<8.8 KB` inline cap.
//!
//! Pipeline (strictly ordered, fail-closed):
//! 1. Parse + validate the DAG (non-empty, unique ids, known deps, acyclic) — nothing runs yet.
//! 2. Pre-flight redline gate over EVERY step `cmd` + `cwd` (+ built-in target paths):
//!    `ap_guard::inspect_text_safety`, generic device/UNC/pseudo-fs path redlines, and optional
//!    local policy `denied_path_patterns` (`AGENT_OS_POLICY` / `$XDG_CONFIG_HOME` / `~/.config/agent-os/policy.json`).
//!    ANY finding blocks the whole batch before step #1 launches.
//! 3. Bounded-concurrency dependency scheduler on `std::thread::scope`. Single read-only commands
//!    (`ls`/`dir`/`Get-ChildItem`, `rg`/`grep`/`Select-String`, `cat`/`head`/`tail`/`Get-Content`,
//!    `wc`, `stat`, `sha256sum`/`Get-FileHash`, and their `ap ls|search|read` forms) execute in-process
//!    with zero subprocesses; everything else runs through `ap exec --json` (Job Object protected).
//! 4. Combined inline output is water-filled across steps and hard-capped at `inline_budget`
//!    (default 8800 bytes); oversized step output is archived losslessly via `ap_sieve` and replaced
//!    by a head/tail excerpt plus a `[sieve:<id>]` drill-down reference.

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant, UNIX_EPOCH};

pub const DEFAULT_INLINE_BUDGET: usize = 8800;
pub const DEFAULT_MAX_CONCURRENCY: usize = 4;
pub const MAX_CONCURRENCY_CAP: usize = 16;
pub const DEFAULT_STEP_TIMEOUT_SEC: u64 = 120;
const MAX_STEPS: usize = 64;
const MAX_CMD_BYTES: usize = 16 * 1024;
const MIN_INLINE_BUDGET: usize = 256;
const MAX_INLINE_BUDGET: usize = 1_000_000;
const RAW_CAPTURE_CAP: usize = 8 * 1024 * 1024;
const READ_FILE_CAP: u64 = 64 * 1024 * 1024;
const SEARCH_FILE_CAP: u64 = 16 * 1024 * 1024;
const SEARCH_MAX_LINES: usize = 2000;
const LS_MAX_ENTRIES: usize = 5000;

/// Total `ap exec` subprocesses spawned by the batch engine (built-ins never increment this).
static SUBPROCESS_SPAWNS: AtomicUsize = AtomicUsize::new(0);

pub fn subprocess_spawn_count() -> usize {
    SUBPROCESS_SPAWNS.load(Ordering::SeqCst)
}

// ───────────────────────────── spec ─────────────────────────────

#[derive(Debug, Clone)]
pub struct BatchStep {
    pub id: String,
    pub cmd: String,
    pub cwd: Option<String>,
    pub depends_on: Vec<String>,
    pub timeout_sec: u64,
    pub allow_fail: bool,
}

#[derive(Debug, Clone)]
pub struct BatchSpec {
    pub steps: Vec<BatchStep>,
    pub max_concurrency: usize,
    pub fail_fast: bool,
    pub inline_budget: usize,
    pub cwd: PathBuf,
    /// Extra denied path/content patterns (merged with local policy file patterns).
    pub extra_denied: Vec<String>,
    /// Override for the lossless archive directory (default `$SIEVE_HOME` or `<cwd>/.sieve`).
    pub sieve_store: Option<PathBuf>,
    /// Merge local policy-file `denied_path_patterns` into the gate (default true).
    pub use_local_policy: bool,
}

fn str_field<'a>(v: &'a Value, keys: &[&str]) -> Option<&'a str> {
    keys.iter()
        .find_map(|k| v.get(*k).and_then(Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn u64_field(v: &Value, key: &str) -> Option<u64> {
    let f = v.get(key)?;
    f.as_u64()
        .or_else(|| f.as_f64().filter(|x| *x >= 0.0).map(|x| x as u64))
        .or_else(|| f.as_str().and_then(|s| s.trim().parse().ok()))
}

fn bool_field(v: &Value, key: &str) -> Option<bool> {
    let f = v.get(key)?;
    f.as_bool().or_else(|| match f.as_str()?.trim() {
        "true" | "1" | "yes" => Some(true),
        "false" | "0" | "no" => Some(false),
        _ => None,
    })
}

fn string_list(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(Value::as_str)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        Some(Value::String(s)) => s
            .split(',')
            .map(|x| x.trim().to_string())
            .filter(|x| !x.is_empty())
            .collect(),
        _ => Vec::new(),
    }
}

/// Parse a flat JSON spec (`steps`, `max_concurrency`, `fail_fast`, `inline_budget`, `cwd`).
pub fn parse_spec(v: &Value) -> Result<BatchSpec, String> {
    let steps_v = v
        .get("steps")
        .and_then(Value::as_array)
        .ok_or_else(|| "`steps` must be a non-empty array".to_string())?;
    if steps_v.is_empty() {
        return Err("`steps` must be a non-empty array".to_string());
    }
    if steps_v.len() > MAX_STEPS {
        return Err(format!(
            "too many steps: {} (max {MAX_STEPS})",
            steps_v.len()
        ));
    }
    let mut steps = Vec::with_capacity(steps_v.len());
    for (i, sv) in steps_v.iter().enumerate() {
        let auto_id = format!("s{}", i + 1);
        let step = if let Some(cmd) = sv.as_str() {
            BatchStep {
                id: auto_id,
                cmd: cmd.trim().to_string(),
                cwd: None,
                depends_on: Vec::new(),
                timeout_sec: DEFAULT_STEP_TIMEOUT_SEC,
                allow_fail: false,
            }
        } else if sv.is_object() {
            BatchStep {
                id: str_field(sv, &["id"])
                    .map(str::to_string)
                    .unwrap_or(auto_id),
                cmd: str_field(sv, &["cmd", "command"])
                    .map(str::to_string)
                    .unwrap_or_default(),
                cwd: str_field(sv, &["cwd"]).map(str::to_string),
                depends_on: string_list(sv.get("depends_on")),
                timeout_sec: u64_field(sv, "timeout_sec")
                    .unwrap_or(DEFAULT_STEP_TIMEOUT_SEC)
                    .clamp(1, 3600),
                allow_fail: bool_field(sv, "allow_fail").unwrap_or(false),
            }
        } else {
            return Err(format!(
                "step #{} must be an object or a command string",
                i + 1
            ));
        };
        steps.push(step);
    }
    Ok(BatchSpec {
        steps,
        max_concurrency: u64_field(v, "max_concurrency")
            .map(|n| n.clamp(1, MAX_CONCURRENCY_CAP as u64) as usize)
            .unwrap_or(DEFAULT_MAX_CONCURRENCY)
            .clamp(1, MAX_CONCURRENCY_CAP),
        fail_fast: bool_field(v, "fail_fast").unwrap_or(false),
        inline_budget: u64_field(v, "inline_budget")
            .map(|n| n.clamp(MIN_INLINE_BUDGET as u64, MAX_INLINE_BUDGET as u64) as usize)
            .unwrap_or(DEFAULT_INLINE_BUDGET)
            .clamp(MIN_INLINE_BUDGET, MAX_INLINE_BUDGET),
        cwd: PathBuf::from(str_field(v, &["cwd"]).unwrap_or(".")),
        extra_denied: Vec::new(),
        sieve_store: None,
        use_local_policy: true,
    })
}

// ─────────────────────────── DAG validation ───────────────────────────

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':'))
}

/// Validate the DAG and return a deterministic topological order (step indices).
pub fn validate_dag(steps: &[BatchStep]) -> Result<Vec<usize>, String> {
    if steps.is_empty() {
        return Err("`steps` must be a non-empty array".to_string());
    }
    let mut index: HashMap<&str, usize> = HashMap::new();
    for (i, s) in steps.iter().enumerate() {
        if !valid_id(&s.id) {
            return Err(format!(
                "invalid step id `{}` (use 1-64 chars of [A-Za-z0-9_.:-])",
                s.id
            ));
        }
        if index.insert(s.id.as_str(), i).is_some() {
            return Err(format!("duplicate step id `{}`", s.id));
        }
        if s.cmd.trim().is_empty() {
            return Err(format!("step `{}` has an empty `cmd`", s.id));
        }
    }
    let mut indeg = vec![0usize; steps.len()];
    let mut children: Vec<Vec<usize>> = vec![Vec::new(); steps.len()];
    for (i, s) in steps.iter().enumerate() {
        let mut seen: HashSet<&str> = HashSet::new();
        for d in &s.depends_on {
            let Some(&j) = index.get(d.as_str()) else {
                return Err(format!("step `{}` depends on unknown step `{d}`", s.id));
            };
            if j == i {
                return Err(format!("cycle detected: step `{}` depends on itself", s.id));
            }
            if seen.insert(d.as_str()) {
                indeg[i] += 1;
                children[j].push(i);
            }
        }
    }
    let mut order = Vec::with_capacity(steps.len());
    let mut ready: Vec<usize> = (0..steps.len()).filter(|&i| indeg[i] == 0).collect();
    while !ready.is_empty() {
        ready.sort_unstable();
        let cur = ready.remove(0);
        order.push(cur);
        for &c in &children[cur] {
            indeg[c] -= 1;
            if indeg[c] == 0 {
                ready.push(c);
            }
        }
    }
    if order.len() != steps.len() {
        let stuck: Vec<&str> = (0..steps.len())
            .filter(|i| indeg[*i] > 0)
            .map(|i| steps[i].id.as_str())
            .collect();
        return Err(format!("cycle detected among steps: {}", stuck.join(", ")));
    }
    Ok(order)
}

// ─────────────────────────── redline gate ───────────────────────────

fn normalize_pattern(text: &str) -> String {
    let lower = text.trim().to_lowercase();
    let mut out = String::with_capacity(lower.len());
    let mut prev_sep = false;
    for ch in lower.chars() {
        if ch == '/' || ch == '\\' {
            if !prev_sep {
                out.push('/');
            }
            prev_sep = true;
        } else {
            out.push(ch);
            prev_sep = false;
        }
    }
    out.trim_end_matches('/').to_string()
}

fn policy_file_path() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("AGENT_OS_POLICY").filter(|s| !s.is_empty()) {
        return Some(PathBuf::from(p));
    }
    if let Some(x) = std::env::var_os("XDG_CONFIG_HOME").filter(|s| !s.is_empty()) {
        let p = PathBuf::from(x).join("agent-os").join("policy.json");
        if p.is_file() {
            return Some(p);
        }
    }
    let home = std::env::var_os("HOME")
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var_os("USERPROFILE").filter(|s| !s.is_empty()))?;
    Some(
        PathBuf::from(home)
            .join(".config")
            .join("agent-os")
            .join("policy.json"),
    )
}

/// Load local `denied_path_patterns` (nested `isolation.` + flat alias). Missing/malformed -> empty.
fn load_policy_denied_patterns() -> Vec<String> {
    let Some(p) = policy_file_path() else {
        return Vec::new();
    };
    let Ok(txt) = std::fs::read_to_string(&p) else {
        return Vec::new();
    };
    let Ok(v) = serde_json::from_str::<Value>(txt.trim_start_matches('\u{feff}')) else {
        return Vec::new();
    };
    let mut out: Vec<String> = Vec::new();
    for src in [
        v.pointer("/isolation/denied_path_patterns"),
        v.get("denied_path_patterns"),
    ] {
        for s in string_list(src) {
            let n = normalize_pattern(&s);
            if !n.is_empty() && !out.contains(&n) {
                out.push(n);
            }
        }
    }
    out
}

fn strip_win_verbatim_display(p: &Path) -> String {
    let s = p.to_string_lossy().to_string();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        return format!(r"\\{rest}");
    }
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        if rest.len() >= 2 && rest.as_bytes()[0].is_ascii_alphabetic() && rest.as_bytes()[1] == b':'
        {
            return rest.to_string();
        }
    }
    s
}

fn canonicalize_existing_or_ancestor(p: &Path) -> Option<PathBuf> {
    let abs = std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf());
    if let Ok(c) = std::fs::canonicalize(&abs) {
        return Some(c);
    }
    let mut cur = abs.as_path();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    while let Some(name) = cur.file_name() {
        tail.push(name.to_os_string());
        let Some(parent) = cur.parent() else {
            break;
        };
        if let Ok(mut c) = std::fs::canonicalize(parent) {
            for seg in tail.into_iter().rev() {
                c.push(seg);
            }
            return Some(c);
        }
        cur = parent;
    }
    None
}

fn is_symlink_or_reparse_point(path: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return true;
    };
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

fn contains_device_namespace(cmd: &str) -> bool {
    let b = cmd.as_bytes();
    for i in 0..b.len() {
        if matches!(b[i], b'\\' | b'/') {
            if i + 3 < b.len()
                && matches!(b[i + 1], b'\\' | b'/')
                && b[i + 2] == b'.'
                && matches!(b[i + 3], b'\\' | b'/')
            {
                return true;
            }
            if i + 3 < b.len()
                && b[i + 1] == b'?'
                && b[i + 2] == b'?'
                && matches!(b[i + 3], b'\\' | b'/')
            {
                return true;
            }
        }
    }
    false
}

/// Generic, policy-free path redlines (device namespace, UNC/network, pseudo filesystems, NUL).
pub fn generic_path_redline(raw: &str) -> Option<String> {
    if raw.contains('\0') {
        return Some("NUL byte in path".to_string());
    }
    let n = normalize_pattern(raw);
    let t = raw.trim_start();
    let chars: Vec<char> = t.chars().take(6).collect();
    if chars.len() >= 2 && matches!(chars[0], '\\' | '/') && matches!(chars[1], '\\' | '/') {
        let rest = &chars[2..];
        // `\\?\C:\...` / `//?/C:/...` is the Win32 verbatim local-drive prefix: strip it and keep validating the remainder!
        let long_local = chars[0] == chars[1]
            && rest.len() >= 4
            && rest[0] == '?'
            && matches!(rest[1], '\\' | '/')
            && rest[2].is_ascii_alphabetic()
            && rest[3] == ':'
            && matches!(t.chars().nth(6), None | Some('\\' | '/'));
        if long_local {
            // First 4 chars are ASCII (`\\?\` or `//?/`), so byte slice at 4 is always a UTF-8 boundary.
            let remainder = &t[4..];
            for seg in remainder.split(['\\', '/']) {
                if seg == ".." {
                    return Some("parent traversal (`..`) in verbatim path".to_string());
                }
                if seg.eq_ignore_ascii_case("GLOBALROOT") {
                    return Some("device-namespace component in verbatim path".to_string());
                }
            }
            if contains_device_namespace(remainder) {
                return Some("device-namespace path".to_string());
            }
            return generic_path_redline(remainder);
        }
        if rest.first().is_some_and(|c| *c == '.' || *c == '?') {
            return Some("device-namespace path".to_string());
        }
        return Some("UNC/network path".to_string());
    }
    if chars.len() >= 3
        && matches!(chars[0], '\\' | '/')
        && chars[1] == '?'
        && chars[2] == '?'
        && matches!(chars.get(3), None | Some('\\' | '/'))
    {
        return Some("device-namespace path".to_string());
    }
    for p in ["/dev", "/proc", "/sys"] {
        if n == p || n.starts_with(&format!("{p}/")) {
            return Some(format!("pseudo-filesystem path `{p}`"));
        }
    }
    None
}

fn denied_hit<'a>(candidate: &str, denied: &'a [String]) -> Option<&'a str> {
    let n = normalize_pattern(candidate);
    denied
        .iter()
        .find(|p| !p.is_empty() && n.contains(p.as_str()))
        .map(String::as_str)
}

fn resolve_step_cwd(base: &Path, step: &BatchStep) -> PathBuf {
    match step.cwd.as_deref() {
        Some(c) => {
            let p = Path::new(c);
            if p.is_absolute() {
                p.to_path_buf()
            } else {
                base.join(p)
            }
        }
        None => base.to_path_buf(),
    }
}

fn abs_display(p: &Path) -> String {
    std::path::absolute(p)
        .unwrap_or_else(|_| p.to_path_buf())
        .to_string_lossy()
        .to_string()
}

/// Validate EVERY step before anything executes. Returns all findings (empty = pass).
pub fn preflight_redline(spec: &BatchSpec, denied: &[String]) -> Vec<String> {
    let mut findings = Vec::new();
    let check_path = |id: &str, what: &str, raw: &str, resolved: &Path, out: &mut Vec<String>| {
        if let Some(r) = generic_path_redline(raw) {
            out.push(format!("step `{id}` {what}: {r} (`{raw}`)"));
            return;
        }
        let abs = abs_display(resolved);
        if let Some(pat) = denied_hit(raw, denied).or_else(|| denied_hit(&abs, denied)) {
            out.push(format!("step `{id}` {what}: denied path pattern `{pat}`"));
            return;
        }
        if let Some(canon) = canonicalize_existing_or_ancestor(resolved) {
            let canon_raw = canon.to_string_lossy().to_string();
            let canon_disp = strip_win_verbatim_display(&canon);
            if let Some(r) = generic_path_redline(&canon_raw) {
                out.push(format!("step `{id}` {what}: resolved {r} (`{canon_disp}`)"));
                return;
            }
            if let Some(pat) =
                denied_hit(&canon_raw, denied).or_else(|| denied_hit(&canon_disp, denied))
            {
                out.push(format!(
                    "step `{id}` {what}: canonicalized path matches denied pattern `{pat}`"
                ));
                return;
            }
        }
        if std::fs::symlink_metadata(resolved).is_ok_and(|m| m.file_type().is_symlink()) {
            if let Ok(target) = std::fs::read_link(resolved) {
                let ts = target.to_string_lossy().to_string();
                if let Some(r) = generic_path_redline(&ts) {
                    out.push(format!("step `{id}` {what}: symlink target {r} (`{ts}`)"));
                    return;
                }
                if let Some(pat) = denied_hit(&ts, denied) {
                    out.push(format!(
                        "step `{id}` {what}: symlink target matches denied pattern `{pat}`"
                    ));
                }
            }
        }
    };
    let base_raw = spec.cwd.to_string_lossy().to_string();
    check_path("*", "batch cwd", &base_raw, &spec.cwd, &mut findings);
    for s in &spec.steps {
        let id = s.id.as_str();
        if s.cmd.len() > MAX_CMD_BYTES {
            findings.push(format!("step `{id}` cmd: exceeds {MAX_CMD_BYTES} bytes"));
        }
        if s.cmd.contains('\0') {
            findings.push(format!("step `{id}` cmd: NUL byte"));
        }
        // Same canonical validator `ap exec` applies (raw + de-obfuscated + healed exec forms).
        for f in crate::exec::validate_exec_command(&s.cmd) {
            findings.push(format!("step `{id}` cmd: {f}"));
        }
        if contains_device_namespace(&s.cmd) {
            findings.push(format!("step `{id}` cmd: raw device-namespace access"));
        }
        for tok in s
            .cmd
            .split(|c: char| {
                c.is_whitespace()
                    || matches!(
                        c,
                        '\'' | '"' | ';' | '|' | '&' | '<' | '>' | '(' | ')' | '='
                    )
            })
            .filter(|t| !t.is_empty())
        {
            if tok.eq_ignore_ascii_case("/dev/null") {
                continue;
            }
            if let Some(r) = generic_path_redline(tok) {
                findings.push(format!("step `{id}` cmd: {r} (`{tok}`)"));
            }
        }
        if let Some(pat) = denied_hit(&s.cmd, denied) {
            findings.push(format!("step `{id}` cmd: denied path pattern `{pat}`"));
        }
        let cwd = resolve_step_cwd(&spec.cwd, s);
        if let Some(c) = s.cwd.as_deref() {
            for f in ap_guard::inspect_text_safety(c) {
                findings.push(format!("step `{id}` cwd: {f}"));
            }
            check_path(id, "cwd", c, &cwd, &mut findings);
        }
        if !cwd.is_dir() {
            findings.push(format!(
                "step `{id}` cwd: directory not found (`{}`)",
                cwd.to_string_lossy()
            ));
        }
        if let Some(b) = classify_builtin(&s.cmd) {
            for t in b.targets() {
                let resolved = resolve_target(&cwd, t);
                check_path(id, "target", t, &resolved, &mut findings);
            }
        }
    }
    findings
}

// ─────────────────────────── built-ins ───────────────────────────

/// Everything after the first *character* (never byte-index slicing: panic-safe on non-ASCII).
fn after_first(t: &str) -> &str {
    let mut it = t.chars();
    it.next();
    it.as_str()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadMode {
    All,
    Head(usize),
    Tail(usize),
    Lines(usize, usize),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Builtin {
    Ls {
        paths: Vec<String>,
        all: bool,
        long: bool,
        recursive: bool,
    },
    Search {
        pattern: String,
        paths: Vec<String>,
        ignore_case: bool,
        fixed: bool,
        word: bool,
        files_only: bool,
        count: bool,
        max_per_file: Option<usize>,
        exit_on_none: bool,
    },
    Read {
        paths: Vec<String>,
        mode: ReadMode,
    },
    Wc {
        paths: Vec<String>,
        lines: bool,
        words: bool,
        bytes: bool,
    },
    Stat {
        paths: Vec<String>,
    },
    Sha256 {
        paths: Vec<String>,
        ps_style: bool,
    },
    /// `<builtin> | <filter> | ...`: zero-shell single-chain read-only pipeline.
    Pipeline {
        base: Box<Builtin>,
        filters: Vec<PostFilter>,
    },
}

/// In-process post-filter stage of a [`Builtin::Pipeline`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PostFilter {
    Head(usize),
    Tail(usize),
    Wc {
        lines: bool,
        words: bool,
        bytes: bool,
    },
    Grep {
        pattern: String,
        ignore_case: bool,
        fixed: bool,
        invert: bool,
        word: bool,
        count: bool,
    },
}

const MAX_PIPELINE_FILTERS: usize = 8;

impl Builtin {
    pub fn name(&self) -> &'static str {
        match self {
            Builtin::Ls { .. } => "ls",
            Builtin::Search { .. } => "search",
            Builtin::Read { .. } => "read",
            Builtin::Wc { .. } => "wc",
            Builtin::Stat { .. } => "stat",
            Builtin::Sha256 { .. } => "sha256",
            Builtin::Pipeline { .. } => "pipeline",
        }
    }

    fn targets(&self) -> Vec<&str> {
        let v: &Vec<String> = match self {
            Builtin::Pipeline { base, .. } => return base.targets(),
            Builtin::Ls { paths, .. }
            | Builtin::Search { paths, .. }
            | Builtin::Read { paths, .. }
            | Builtin::Wc { paths, .. }
            | Builtin::Stat { paths }
            | Builtin::Sha256 { paths, .. } => paths,
        };
        if v.is_empty() {
            vec!["."]
        } else {
            v.iter().map(String::as_str).collect()
        }
    }
}

/// Quote-aware detection of any shell feature a pure in-process built-in cannot honour
/// (pipes, chaining, redirection, substitution, variables, globs, grouping, home expansion).
pub fn has_unsafe_shell_meta(cmd: &str) -> bool {
    let mut quote: Option<char> = None;
    let mut prev_ws = true;
    let mut dq_backslash = false;
    for c in cmd.chars() {
        match quote {
            Some('\'') => {
                if c == '\'' {
                    quote = None;
                }
            }
            Some(_) => {
                if dq_backslash {
                    if matches!(c, '"' | '\'' | '$' | '`') {
                        return true;
                    }
                    dq_backslash = false;
                } else if c == '\\' {
                    dq_backslash = true;
                } else if c == '"' {
                    quote = None;
                } else if c == '$' || c == '`' {
                    return true;
                }
            }
            None => match c {
                '\'' | '"' => {
                    quote = Some(c);
                    dq_backslash = false;
                }
                '|' | ';' | '&' | '>' | '<' | '`' | '$' | '{' | '}' | '(' | ')' | '*' | '?'
                | '[' | ']' | '%' | '!' | '\n' | '\r' => return true,
                '~' | '@' if prev_ws => return true,
                _ => {}
            },
        }
        prev_ws = c.is_whitespace();
    }
    quote.is_some()
}

fn tokenize(cmd: &str) -> Option<Vec<String>> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_tok = false;
    let mut quote: Option<char> = None;
    for c in cmd.chars() {
        match quote {
            Some(q) => {
                if c == q {
                    quote = None;
                } else {
                    cur.push(c);
                }
            }
            None => {
                if c.is_whitespace() {
                    if in_tok {
                        out.push(std::mem::take(&mut cur));
                        in_tok = false;
                    }
                } else if c == '\'' || c == '"' {
                    quote = Some(c);
                    in_tok = true;
                } else {
                    cur.push(c);
                    in_tok = true;
                }
            }
        }
    }
    if quote.is_some() {
        return None;
    }
    if in_tok {
        out.push(cur);
    }
    Some(out)
}

fn parse_count(s: &str) -> Option<usize> {
    s.trim().parse::<usize>().ok().filter(|n| *n > 0)
}

fn parse_ls(rest: &[String]) -> Option<Builtin> {
    let (mut all, mut long, mut recursive) = (false, false, false);
    let mut paths = Vec::new();
    let mut i = 0;
    while i < rest.len() {
        let t = &rest[i];
        let low = t.to_ascii_lowercase();
        match low.as_str() {
            "-force" | "/a" => all = true,
            "-recurse" | "/s" => recursive = true,
            "-name" | "/b" | "-1" | "--" => {}
            "-path" | "-literalpath" => {
                paths.push(rest.get(i + 1)?.clone());
                i += 1;
            }
            "--all" => all = true,
            "--recursive" => recursive = true,
            _ if t.starts_with("--") => return None,
            _ if t.starts_with('-') && t.len() > 1 => {
                for ch in after_first(t).chars() {
                    match ch {
                        'l' => long = true,
                        'a' | 'A' => all = true,
                        'R' => recursive = true,
                        '1' | 'h' => {}
                        _ => return None,
                    }
                }
            }
            _ if t.starts_with('/')
                && t.len() <= 3
                && !after_first(t).contains('/')
                && t.len() > 1 =>
            {
                // other MS-DOS `dir` switches (`/o`, `/on`, `/w`) are cosmetic
                if !after_first(t).chars().all(|c| c.is_ascii_alphabetic()) {
                    return None;
                }
            }
            _ => paths.push(t.clone()),
        }
        i += 1;
    }
    Some(Builtin::Ls {
        paths,
        all,
        long,
        recursive,
    })
}

fn parse_grep_like(rest: &[String], is_ap: bool) -> Option<Builtin> {
    let (mut ic, mut fixed, mut word, mut files, mut count) = (false, false, false, false, false);
    let mut max_per_file: Option<usize> = None;
    let mut pattern: Option<String> = None;
    let mut positionals: Vec<String> = Vec::new();
    let mut i = 0;
    let mut no_more_flags = false;
    while i < rest.len() {
        let t = &rest[i];
        if no_more_flags || !t.starts_with('-') || t == "-" {
            positionals.push(t.clone());
            i += 1;
            continue;
        }
        match t.as_str() {
            "--" => no_more_flags = true,
            "-e" | "--regexp" => {
                pattern = Some(rest.get(i + 1)?.clone());
                i += 1;
            }
            "-m" | "--max-count" | "--max" => {
                max_per_file = Some(parse_count(rest.get(i + 1)?)?);
                i += 1;
            }
            "--ignore-case" => ic = true,
            "--fixed-strings" => fixed = true,
            "--word-regexp" => word = true,
            "--files-with-matches" | "--files-only" => files = true,
            "--count" => count = true,
            "--line-number" | "--recursive" | "--no-heading" | "--with-filename" => {}
            _ if t.starts_with("--") => return None,
            _ if !is_ap => {
                for ch in after_first(t).chars() {
                    match ch {
                        'i' => ic = true,
                        'F' => fixed = true,
                        'w' => word = true,
                        'l' => files = true,
                        'c' => count = true,
                        'r' | 'R' | 'n' | 'H' | 's' | 'E' | 'I' => {}
                        _ => return None,
                    }
                }
            }
            "-i" => ic = true,
            _ => return None,
        }
        i += 1;
    }
    let pattern = match pattern {
        Some(p) => p,
        None => {
            if positionals.is_empty() {
                return None;
            }
            positionals.remove(0)
        }
    };
    if pattern.is_empty() {
        return None;
    }
    Some(Builtin::Search {
        pattern,
        paths: positionals,
        ignore_case: ic,
        fixed,
        word,
        files_only: files,
        count,
        max_per_file,
        exit_on_none: !is_ap,
    })
}

fn parse_select_string(rest: &[String]) -> Option<Builtin> {
    let (mut fixed, mut cs, mut list) = (false, false, false);
    let mut pattern: Option<String> = None;
    let mut paths = Vec::new();
    let mut i = 0;
    while i < rest.len() {
        let t = &rest[i];
        let low = t.to_ascii_lowercase();
        match low.as_str() {
            "-pattern" => {
                pattern = Some(rest.get(i + 1)?.clone());
                i += 1;
            }
            "-path" | "-literalpath" => {
                let v = rest.get(i + 1)?;
                if v.contains(',') {
                    return None;
                }
                paths.push(v.clone());
                i += 1;
            }
            "-simplematch" => fixed = true,
            "-casesensitive" => cs = true,
            "-list" => list = true,
            _ if t.starts_with('-') => return None,
            _ if pattern.is_none() => pattern = Some(t.clone()),
            _ => paths.push(t.clone()),
        }
        i += 1;
    }
    let pattern = pattern.filter(|p| !p.is_empty())?;
    if paths.is_empty() {
        return None; // Select-String without -Path reads the pipeline
    }
    Some(Builtin::Search {
        pattern,
        paths,
        ignore_case: !cs,
        fixed,
        word: false,
        files_only: false,
        count: false,
        max_per_file: list.then_some(1),
        exit_on_none: false,
    })
}

fn parse_head_tail(rest: &[String], tail: bool) -> Option<Builtin> {
    let mut n = 10usize;
    let mut paths = Vec::new();
    let mut i = 0;
    while i < rest.len() {
        let t = &rest[i];
        if t == "-n" || t == "--lines" {
            n = parse_count(rest.get(i + 1)?)?;
            i += 1;
        } else if let Some(v) = t.strip_prefix("--lines=") {
            n = parse_count(v)?;
        } else if let Some(v) = t.strip_prefix("-n") {
            n = parse_count(v)?;
        } else if t.starts_with('-') && t.len() > 1 {
            n = parse_count(after_first(t))?;
        } else {
            paths.push(t.clone());
        }
        i += 1;
    }
    if paths.is_empty() {
        return None;
    }
    Some(Builtin::Read {
        paths,
        mode: if tail {
            ReadMode::Tail(n)
        } else {
            ReadMode::Head(n)
        },
    })
}

fn parse_get_content(rest: &[String]) -> Option<Builtin> {
    let mut mode = ReadMode::All;
    let mut paths = Vec::new();
    let mut i = 0;
    while i < rest.len() {
        let t = &rest[i];
        let low = t.to_ascii_lowercase();
        match low.as_str() {
            "-path" | "-literalpath" => {
                let v = rest.get(i + 1)?;
                if v.contains(',') {
                    return None;
                }
                paths.push(v.clone());
                i += 1;
            }
            "-totalcount" | "-head" | "-first" => {
                mode = ReadMode::Head(parse_count(rest.get(i + 1)?)?);
                i += 1;
            }
            "-tail" | "-last" => {
                mode = ReadMode::Tail(parse_count(rest.get(i + 1)?)?);
                i += 1;
            }
            "-raw" => {}
            "-encoding" => {
                let enc = rest.get(i + 1)?.to_ascii_lowercase();
                if enc != "utf8" && enc != "utf8nobom" && enc != "utf-8" {
                    return None;
                }
                i += 1;
            }
            _ if t.starts_with('-') => return None,
            _ => {
                if t.contains(',') {
                    return None;
                }
                paths.push(t.clone());
            }
        }
        i += 1;
    }
    if paths.is_empty() {
        return None;
    }
    Some(Builtin::Read { paths, mode })
}

fn parse_line_range(s: &str) -> Option<(usize, usize)> {
    let (a, b) = s.split_once('-').or_else(|| s.split_once(':'))?;
    let a = parse_count(a)?;
    let b = parse_count(b)?;
    (b >= a).then_some((a, b))
}

fn parse_ap_read(rest: &[String]) -> Option<Builtin> {
    let mut mode = ReadMode::All;
    let mut paths = Vec::new();
    let mut i = 0;
    while i < rest.len() {
        let t = &rest[i];
        if t == "--lines" {
            let (a, b) = parse_line_range(rest.get(i + 1)?)?;
            mode = ReadMode::Lines(a, b);
            i += 1;
        } else if let Some(v) = t.strip_prefix("--lines=") {
            let (a, b) = parse_line_range(v)?;
            mode = ReadMode::Lines(a, b);
        } else if t.starts_with('-') {
            return None;
        } else {
            paths.push(t.clone());
        }
        i += 1;
    }
    if paths.is_empty() {
        return None;
    }
    Some(Builtin::Read { paths, mode })
}

fn parse_plain_paths(rest: &[String]) -> Option<Vec<String>> {
    let mut out = Vec::new();
    for t in rest {
        if t.starts_with('-') && t != "-" {
            return None;
        }
        if t == "-" {
            return None; // stdin
        }
        out.push(t.clone());
    }
    (!out.is_empty()).then_some(out)
}

fn parse_wc(rest: &[String]) -> Option<Builtin> {
    let (mut l, mut w, mut c) = (false, false, false);
    let mut paths = Vec::new();
    for t in rest {
        match t.as_str() {
            "--lines" => l = true,
            "--words" => w = true,
            "--bytes" => c = true,
            "-" => return None,
            _ if t.starts_with("--") => return None,
            _ if t.starts_with('-') => {
                for ch in after_first(t).chars() {
                    match ch {
                        'l' => l = true,
                        'w' => w = true,
                        'c' => c = true,
                        _ => return None,
                    }
                }
            }
            _ => paths.push(t.clone()),
        }
    }
    if paths.is_empty() {
        return None;
    }
    if !l && !w && !c {
        (l, w, c) = (true, true, true);
    }
    Some(Builtin::Wc {
        paths,
        lines: l,
        words: w,
        bytes: c,
    })
}

fn parse_get_filehash(rest: &[String]) -> Option<Builtin> {
    let mut paths = Vec::new();
    let mut i = 0;
    while i < rest.len() {
        let low = rest[i].to_ascii_lowercase();
        match low.as_str() {
            "-algorithm" => {
                if !rest.get(i + 1)?.eq_ignore_ascii_case("sha256") {
                    return None;
                }
                i += 1;
            }
            "-path" | "-literalpath" => {
                paths.push(rest.get(i + 1)?.clone());
                i += 1;
            }
            _ if low.starts_with('-') => return None,
            _ => paths.push(rest[i].clone()),
        }
        i += 1;
    }
    (!paths.is_empty()).then_some(Builtin::Sha256 {
        paths,
        ps_style: true,
    })
}

/// Split on unquoted `|` (outside `'`/`"`). `None` when there is no unquoted pipe, a quote is
/// unbalanced, a segment is empty, or `||` appears.
fn split_pipeline_segments(cmd: &str) -> Option<Vec<&str>> {
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut cuts = Vec::new();
    let bytes = cmd.as_bytes();
    for (i, c) in cmd.char_indices() {
        match quote {
            Some('"') if escaped => escaped = false,
            Some('"') if c == '\\' => escaped = true,
            Some(q) if c == q => quote = None,
            Some(_) => {}
            None => match c {
                '\'' | '"' => quote = Some(c),
                '|' => {
                    if bytes.get(i + 1) == Some(&b'|') {
                        return None;
                    }
                    cuts.push(i);
                }
                _ => {}
            },
        }
    }
    if quote.is_some() || cuts.is_empty() {
        return None;
    }
    let mut segs = Vec::with_capacity(cuts.len() + 1);
    let mut start = 0;
    for c in cuts {
        segs.push(cmd[start..c].trim());
        start = c + 1;
    }
    segs.push(cmd[start..].trim());
    if segs.iter().any(|s| s.is_empty()) {
        return None;
    }
    Some(segs)
}

fn parse_filter_count(rest: &[String]) -> Option<usize> {
    match rest {
        [] => Some(10),
        [one] => {
            if let Some(n) = one.strip_prefix("--lines=") {
                parse_count(n)
            } else if let Some(n) = one.strip_prefix("-n") {
                parse_count(n)
            } else {
                parse_count(one.strip_prefix('-')?)
            }
        }
        [flag, n] if flag == "-n" || flag == "--lines" => parse_count(n),
        _ => None,
    }
}

fn parse_post_filter(seg: &str) -> Option<PostFilter> {
    if has_unsafe_shell_meta(seg) {
        return None;
    }
    let toks = tokenize(seg)?;
    let (head, rest) = toks.split_first()?;
    match head.to_ascii_lowercase().as_str() {
        "head" => parse_filter_count(rest).map(PostFilter::Head),
        "tail" => parse_filter_count(rest).map(PostFilter::Tail),
        "select-object" | "select" => match rest {
            [flag, n] if flag.eq_ignore_ascii_case("-first") => {
                parse_count(n).map(PostFilter::Head)
            }
            [flag, n] if flag.eq_ignore_ascii_case("-last") => parse_count(n).map(PostFilter::Tail),
            _ => None,
        },
        "wc" => {
            let (mut lines, mut words, mut bytes) = (false, false, false);
            for t in rest {
                let flags = t
                    .strip_prefix('-')
                    .filter(|f| !f.is_empty() && !f.starts_with('-'))?;
                for f in flags.chars() {
                    match f {
                        'l' => lines = true,
                        'w' => words = true,
                        'c' | 'm' => bytes = true,
                        _ => return None,
                    }
                }
            }
            if !(lines || words || bytes) {
                (lines, words, bytes) = (true, true, true);
            }
            Some(PostFilter::Wc {
                lines,
                words,
                bytes,
            })
        }
        h @ ("rg" | "grep" | "egrep" | "fgrep") => {
            let (mut ignore_case, mut fixed, mut invert, mut word, mut count) =
                (false, h == "fgrep", false, false, false);
            let mut pattern: Option<String> = None;
            let mut i = 0;
            while i < rest.len() {
                let t = &rest[i];
                if pattern.is_none() && (t == "-e" || t == "--regexp") {
                    pattern = Some(rest.get(i + 1)?.clone());
                    i += 2;
                    continue;
                }
                if pattern.is_none() && t.starts_with('-') && t.len() > 1 {
                    match t.as_str() {
                        "--ignore-case" => ignore_case = true,
                        "--fixed-strings" => fixed = true,
                        "--invert-match" => invert = true,
                        "--word-regexp" => word = true,
                        "--count" => count = true,
                        _ if t.starts_with("--") => return None,
                        _ => {
                            for f in t[1..].chars() {
                                match f {
                                    'i' => ignore_case = true,
                                    'F' => fixed = true,
                                    'v' => invert = true,
                                    'w' => word = true,
                                    'c' => count = true,
                                    'E' | 'n' => {}
                                    _ => return None,
                                }
                            }
                        }
                    }
                } else if pattern.is_none() {
                    pattern = Some(t.clone());
                } else {
                    return None; // file operands would not read stdin
                }
                i += 1;
            }
            Some(PostFilter::Grep {
                pattern: pattern.filter(|p| !p.is_empty())?,
                ignore_case,
                fixed,
                invert,
                word,
                count,
            })
        }
        "select-string" | "sls" => {
            let (mut pattern, mut fixed, mut invert, mut case_sensitive) =
                (None, false, false, false);
            let mut i = 0;
            while i < rest.len() {
                let low = rest[i].to_ascii_lowercase();
                match low.as_str() {
                    "-pattern" => {
                        pattern = Some(rest.get(i + 1)?.clone());
                        i += 1;
                    }
                    "-simplematch" => fixed = true,
                    "-notmatch" => invert = true,
                    "-casesensitive" => case_sensitive = true,
                    _ if low.starts_with('-') => return None,
                    _ if pattern.is_none() => pattern = Some(rest[i].clone()),
                    _ => return None,
                }
                i += 1;
            }
            Some(PostFilter::Grep {
                pattern: pattern.filter(|p| !p.is_empty())?,
                ignore_case: !case_sensitive,
                fixed,
                invert,
                word: false,
                count: false,
            })
        }
        _ => None,
    }
}

fn classify_pipeline(cmd: &str) -> Option<Builtin> {
    if cmd.contains(['\n', '\r']) {
        return None;
    }
    let segs = split_pipeline_segments(cmd)?;
    let (first, rest) = segs.split_first()?;
    if rest.len() > MAX_PIPELINE_FILTERS {
        return None;
    }
    let base = classify_single(first)?;
    let filters = rest
        .iter()
        .map(|s| parse_post_filter(s))
        .collect::<Option<Vec<_>>>()?;
    Some(Builtin::Pipeline {
        base: Box::new(base),
        filters,
    })
}

/// Classify a step command as an in-process read-only built-in, or `None` for `ap exec`.
pub fn classify_builtin(cmd: &str) -> Option<Builtin> {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(p) = classify_pipeline(trimmed) {
        return Some(p);
    }
    classify_single(trimmed)
}

fn classify_single(trimmed: &str) -> Option<Builtin> {
    if trimmed.is_empty() || has_unsafe_shell_meta(trimmed) {
        return None;
    }
    let toks = tokenize(trimmed)?;
    let (head, rest) = toks.split_first()?;
    let head_low = head.to_ascii_lowercase();
    if head_low == "ap" || head_low == "ap.exe" {
        let (sub, sub_rest) = rest.split_first()?;
        return match sub.as_str() {
            "ls" | "files" => parse_ls(sub_rest),
            "search" => parse_grep_like(sub_rest, true),
            "read" => parse_ap_read(sub_rest),
            _ => None,
        };
    }
    match head_low.as_str() {
        "ls" | "dir" | "get-childitem" | "gci" => parse_ls(rest),
        "rg" | "grep" | "egrep" => parse_grep_like(rest, false),
        "fgrep" => match parse_grep_like(rest, false)? {
            Builtin::Search {
                pattern,
                paths,
                ignore_case,
                word,
                files_only,
                count,
                max_per_file,
                exit_on_none,
                ..
            } => Some(Builtin::Search {
                pattern,
                paths,
                ignore_case,
                fixed: true,
                word,
                files_only,
                count,
                max_per_file,
                exit_on_none,
            }),
            _ => None,
        },
        "select-string" | "sls" => parse_select_string(rest),
        "cat" | "type" => Some(Builtin::Read {
            paths: parse_plain_paths(rest)?,
            mode: ReadMode::All,
        }),
        "head" => parse_head_tail(rest, false),
        "tail" => parse_head_tail(rest, true),
        "get-content" | "gc" => parse_get_content(rest),
        "wc" => parse_wc(rest),
        "stat" => Some(Builtin::Stat {
            paths: parse_plain_paths(rest)?,
        }),
        "sha256sum" => Some(Builtin::Sha256 {
            paths: parse_plain_paths(rest)?,
            ps_style: false,
        }),
        "get-filehash" => parse_get_filehash(rest),
        _ => None,
    }
}

fn resolve_target(cwd: &Path, t: &str) -> PathBuf {
    let p = Path::new(t);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        cwd.join(p)
    }
}

fn display_rel(cwd: &Path, p: &Path) -> String {
    let shown = p.strip_prefix(cwd).unwrap_or(p);
    let s = shown.to_string_lossy().replace('\\', "/");
    if s.is_empty() {
        ".".to_string()
    } else {
        s
    }
}

struct Sink {
    buf: String,
    truncated: bool,
}

impl Sink {
    fn new() -> Self {
        Self {
            buf: String::new(),
            truncated: false,
        }
    }
    fn line(&mut self, s: &str) {
        if self.buf.len() + s.len() + 1 > RAW_CAPTURE_CAP {
            self.truncated = true;
            return;
        }
        self.buf.push_str(s);
        self.buf.push('\n');
    }
    fn finish(mut self) -> String {
        if self.truncated {
            self.buf.push_str(&format!(
                "[ap batch] raw capture capped at {RAW_CAPTURE_CAP}B\n"
            ));
        }
        self.buf
    }
}

fn read_text_file(p: &Path) -> Result<String, String> {
    if let Ok(cached) = crate::workspace_cache::read_cached_bytes(p) {
        let (txt, _, _) = crate::read::decode_any_bytes(&cached);
        return Ok(txt);
    }
    let meta = std::fs::metadata(p).map_err(|e| format!("{}: {e}", p.display()))?;
    if meta.is_dir() {
        return Err(format!("{}: Is a directory", p.display()));
    }
    if meta.len() > READ_FILE_CAP {
        return Err(format!(
            "{}: {}B exceeds in-process read cap",
            p.display(),
            meta.len()
        ));
    }
    let bytes = std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()))?;
    let (txt, _, _) = crate::read::decode_any_bytes(&bytes);
    Ok(txt)
}

fn is_walk_entry_blocked(p: &Path, denied: &[String]) -> bool {
    if is_symlink_or_reparse_point(p) {
        return true;
    }
    let abs = abs_display(p);
    generic_path_redline(&abs).is_some() || denied_hit(&abs, denied).is_some()
}

fn run_ls(
    cwd: &Path,
    paths: &[String],
    all: bool,
    long: bool,
    recursive: bool,
    denied: &[String],
) -> (i32, String) {
    let mut sink = Sink::new();
    let mut code = 0;
    let targets: Vec<String> = if paths.is_empty() {
        vec![".".to_string()]
    } else {
        paths.to_vec()
    };
    let multi = targets.len() > 1;
    for t in &targets {
        let p = resolve_target(cwd, t);
        if is_walk_entry_blocked(&p, denied) {
            sink.line(&format!("ls: blocked path '{t}'"));
            code = 2;
            continue;
        }
        let meta = match std::fs::symlink_metadata(&p) {
            Ok(m) => m,
            Err(e) => {
                sink.line(&format!("ls: cannot access '{t}': {e}"));
                code = 2;
                continue;
            }
        };
        if !meta.is_dir() {
            if long {
                sink.line(&format!("{:>12} {t}", meta.len()));
            } else {
                sink.line(t);
            }
            continue;
        }
        if multi {
            sink.line(&format!("{t}:"));
        }
        let mut rows: Vec<(String, bool, u64)> = Vec::new();
        if recursive {
            let denied_owned = denied.to_vec();
            let walker = ignore::WalkBuilder::new(&p)
                .follow_links(false)
                .hidden(!all)
                .max_depth(Some(8))
                .sort_by_file_name(|a, b| a.cmp(b))
                .filter_entry(move |ent| !is_walk_entry_blocked(ent.path(), &denied_owned))
                .build();
            for ent in walker.flatten().skip(1) {
                if rows.len() >= LS_MAX_ENTRIES {
                    break;
                }
                if is_walk_entry_blocked(ent.path(), denied) {
                    continue;
                }
                let is_dir = ent.file_type().map(|f| f.is_dir()).unwrap_or(false);
                let size = if long && !is_dir {
                    std::fs::symlink_metadata(ent.path())
                        .map(|m| m.len())
                        .unwrap_or(0)
                } else {
                    0
                };
                rows.push((display_rel(&p, ent.path()), is_dir, size));
            }
        } else if let Ok(rd) = std::fs::read_dir(&p) {
            for ent in rd.flatten() {
                let ep = ent.path();
                if is_walk_entry_blocked(&ep, denied) {
                    continue;
                }
                let name = ent.file_name().to_string_lossy().to_string();
                if !all && name.starts_with('.') {
                    continue;
                }
                let md = std::fs::symlink_metadata(&ep).ok();
                let is_dir = md.as_ref().map(|m| m.is_dir()).unwrap_or(false);
                rows.push((name, is_dir, md.map(|m| m.len()).unwrap_or(0)));
            }
            rows.sort_by_key(|a| a.0.to_lowercase());
            rows.truncate(LS_MAX_ENTRIES);
        }
        let capped = rows.len() >= LS_MAX_ENTRIES;
        for (name, is_dir, size) in rows {
            let shown = if is_dir { format!("{name}/") } else { name };
            if long {
                if is_dir {
                    sink.line(&format!("{:>12} {shown}", "-"));
                } else {
                    sink.line(&format!("{size:>12} {shown}"));
                }
            } else {
                sink.line(&shown);
            }
        }
        if capped {
            sink.line(&format!("[ap batch] ls capped at {LS_MAX_ENTRIES} entries"));
        }
    }
    (code, sink.finish())
}

#[allow(clippy::too_many_arguments)]
fn run_search(
    cwd: &Path,
    pattern: &str,
    paths: &[String],
    ignore_case: bool,
    fixed: bool,
    word: bool,
    files_only: bool,
    count: bool,
    max_per_file: Option<usize>,
    exit_on_none: bool,
    deadline: Instant,
    denied: &[String],
) -> (i32, String) {
    let core = if fixed {
        regex::escape(pattern)
    } else {
        pattern.to_string()
    };
    let src = if word {
        format!(r"\b(?:{core})\b")
    } else {
        core
    };
    let re = match regex::RegexBuilder::new(&src)
        .case_insensitive(ignore_case)
        .size_limit(8 * 1024 * 1024)
        .build()
    {
        Ok(r) => r,
        Err(e) => return (2, format!("search: invalid pattern: {e}\n")),
    };
    let targets: Vec<String> = if paths.is_empty() {
        vec![".".to_string()]
    } else {
        paths.to_vec()
    };
    let single_file = targets.len() == 1 && resolve_target(cwd, &targets[0]).is_file();
    let mut sink = Sink::new();
    let mut total_lines = 0usize;
    let mut matched_any = false;
    let mut had_error = false;
    let mut timed_out = false;
    let mut scan_file = |p: &Path, sink: &mut Sink| -> bool {
        if Instant::now() > deadline {
            timed_out = true;
            return false;
        }
        if total_lines >= SEARCH_MAX_LINES {
            return false;
        }
        if is_walk_entry_blocked(p, denied) {
            return true;
        }
        let Ok(md) = std::fs::symlink_metadata(p) else {
            return true;
        };
        if md.len() > SEARCH_FILE_CAP {
            return true;
        }
        let Ok(bytes) = std::fs::read(p) else {
            return true;
        };
        if bytes[..bytes.len().min(8192)].contains(&0) {
            return true; // binary
        }
        let (txt, _, _) = crate::read::decode_any_bytes(&bytes);
        let disp = display_rel(cwd, p);
        let mut hits = 0usize;
        for (ln, line) in txt.lines().enumerate() {
            if !re.is_match(line) {
                continue;
            }
            hits += 1;
            matched_any = true;
            if files_only {
                break;
            }
            if !count {
                let snippet: String = line.chars().take(400).collect();
                if single_file {
                    sink.line(&format!("{}:{snippet}", ln + 1));
                } else {
                    sink.line(&format!("{disp}:{}:{snippet}", ln + 1));
                }
                total_lines += 1;
                if total_lines >= SEARCH_MAX_LINES {
                    break;
                }
            }
            if max_per_file.is_some_and(|m| hits >= m) {
                break;
            }
        }
        if hits > 0 {
            if files_only {
                sink.line(&disp);
                total_lines += 1;
            } else if count {
                if single_file {
                    sink.line(&hits.to_string());
                } else {
                    sink.line(&format!("{disp}:{hits}"));
                }
                total_lines += 1;
            }
        }
        true
    };
    'outer: for t in &targets {
        let p = resolve_target(cwd, t);
        if is_walk_entry_blocked(&p, denied) {
            sink.line(&format!("search: {t}: blocked path"));
            had_error = true;
            continue;
        }
        if p.is_file() {
            if !scan_file(&p, &mut sink) {
                break;
            }
            continue;
        }
        if !p.is_dir() {
            sink.line(&format!("search: {t}: No such file or directory"));
            had_error = true;
            continue;
        }
        let denied_owned = denied.to_vec();
        let walker = ignore::WalkBuilder::new(&p)
            .follow_links(false)
            .sort_by_file_name(|a, b| a.cmp(b))
            .filter_entry(move |ent| !is_walk_entry_blocked(ent.path(), &denied_owned))
            .build();
        for ent in walker.flatten() {
            if !is_walk_entry_blocked(ent.path(), denied)
                && ent.file_type().map(|f| f.is_file()).unwrap_or(false)
                && !scan_file(ent.path(), &mut sink)
            {
                break 'outer;
            }
        }
    }
    if total_lines >= SEARCH_MAX_LINES {
        sink.line(&format!(
            "[ap batch] search capped at {SEARCH_MAX_LINES} lines"
        ));
    }
    if timed_out {
        sink.line("[ap batch] search deadline reached (partial results)");
        return (124, sink.finish());
    }
    let code = if matched_any {
        0
    } else if had_error {
        2
    } else if exit_on_none {
        1
    } else {
        0
    };
    (code, sink.finish())
}

fn run_read(cwd: &Path, paths: &[String], mode: &ReadMode) -> (i32, String) {
    let mut sink = Sink::new();
    let mut code = 0;
    let multi = paths.len() > 1;
    for t in paths {
        let p = resolve_target(cwd, t);
        let txt = match read_text_file(&p) {
            Ok(s) => s,
            Err(e) => {
                sink.line(&format!("read: {e}"));
                code = 1;
                continue;
            }
        };
        if multi && !matches!(mode, ReadMode::All) {
            sink.line(&format!("==> {t} <=="));
        }
        match mode {
            ReadMode::All => {
                sink.buf.push_str(&txt);
                if !txt.ends_with('\n') && !txt.is_empty() {
                    sink.buf.push('\n');
                }
                if sink.buf.len() > RAW_CAPTURE_CAP {
                    let cut = floor_char_boundary(&sink.buf, RAW_CAPTURE_CAP);
                    sink.buf.truncate(cut);
                    sink.truncated = true;
                }
            }
            ReadMode::Head(n) => txt.lines().take(*n).for_each(|l| sink.line(l)),
            ReadMode::Tail(n) => {
                let lines: Vec<&str> = txt.lines().collect();
                let start = lines.len().saturating_sub(*n);
                lines[start..].iter().for_each(|l| sink.line(l));
            }
            ReadMode::Lines(a, b) => txt
                .lines()
                .enumerate()
                .skip(a - 1)
                .take(b - a + 1)
                .for_each(|(_, l)| sink.line(l)),
        }
    }
    (code, sink.finish())
}

fn count_words_chunk(
    chunk: &[u8],
    carry: &mut [u8; 4],
    carry_len: &mut usize,
    in_word: &mut bool,
    words: &mut usize,
) {
    let mut combined = Vec::new();
    let slice: &[u8] = if *carry_len > 0 {
        combined.extend_from_slice(&carry[..*carry_len]);
        combined.extend_from_slice(chunk);
        *carry_len = 0;
        &combined
    } else {
        chunk
    };
    let mut pos = 0usize;
    while pos < slice.len() {
        match std::str::from_utf8(&slice[pos..]) {
            Ok(valid) => {
                for ch in valid.chars() {
                    if ch.is_whitespace() {
                        *in_word = false;
                    } else if !*in_word {
                        *words += 1;
                        *in_word = true;
                    }
                }
                break;
            }
            Err(e) => {
                let valid_end = pos + e.valid_up_to();
                if valid_end > pos {
                    let valid = std::str::from_utf8(&slice[pos..valid_end]).unwrap();
                    for ch in valid.chars() {
                        if ch.is_whitespace() {
                            *in_word = false;
                        } else if !*in_word {
                            *words += 1;
                            *in_word = true;
                        }
                    }
                }
                match e.error_len() {
                    Some(bad_len) => {
                        // Invalid UTF-8 becomes U+FFFD (non-whitespace).
                        if !*in_word {
                            *words += 1;
                            *in_word = true;
                        }
                        pos = valid_end + bad_len;
                    }
                    None => {
                        let rem = slice.len() - valid_end;
                        carry[..rem].copy_from_slice(&slice[valid_end..]);
                        *carry_len = rem;
                        break;
                    }
                }
            }
        }
    }
}

fn wc_file_stream(
    p: &Path,
    count_words: bool,
    deadline: Instant,
) -> Result<(usize, usize, usize), (String, bool)> {
    let meta = std::fs::metadata(p).map_err(|e| (e.to_string(), false))?;
    if meta.is_dir() {
        return Err(("Is a directory".to_string(), false));
    }
    if meta.len() > READ_FILE_CAP {
        return Err((
            format!(
                "{}B exceeds in-process read cap ({READ_FILE_CAP}B)",
                meta.len()
            ),
            false,
        ));
    }
    let mut f = std::fs::File::open(p).map_err(|e| (e.to_string(), false))?;
    let mut buf = vec![0u8; 64 * 1024];
    let mut nl = 0usize;
    let mut nw = 0usize;
    let mut nc = 0usize;
    let mut total_bytes = 0u64;
    let mut carry = [0u8; 4];
    let mut carry_len = 0usize;
    let mut in_word = false;
    loop {
        if Instant::now() > deadline {
            return Err(("deadline reached".to_string(), true));
        }
        let n = f.read(&mut buf).map_err(|e| (e.to_string(), false))?;
        if n == 0 {
            break;
        }
        total_bytes = total_bytes.saturating_add(n as u64);
        if total_bytes > READ_FILE_CAP {
            return Err((
                format!("{total_bytes}B exceeds in-process read cap ({READ_FILE_CAP}B)"),
                false,
            ));
        }
        nc += n;
        nl += buf[..n].iter().filter(|&&b| b == b'\n').count();
        if count_words {
            count_words_chunk(&buf[..n], &mut carry, &mut carry_len, &mut in_word, &mut nw);
        }
    }
    if count_words && carry_len > 0 && !in_word {
        nw += 1;
    }
    Ok((nl, nw, nc))
}

fn run_wc(
    cwd: &Path,
    paths: &[String],
    l: bool,
    w: bool,
    c: bool,
    deadline: Instant,
) -> (i32, String) {
    let mut sink = Sink::new();
    let mut code = 0;
    let (mut tl, mut tw, mut tc) = (0usize, 0usize, 0usize);
    let fmt = |nl: usize, nw: usize, nc: usize, name: &str| {
        let mut cols = Vec::new();
        if l {
            cols.push(nl.to_string());
        }
        if w {
            cols.push(nw.to_string());
        }
        if c {
            cols.push(nc.to_string());
        }
        format!("{} {name}", cols.join(" "))
    };
    for t in paths {
        let p = resolve_target(cwd, t);
        match wc_file_stream(&p, w, deadline) {
            Ok((nl, nw, nc)) => {
                tl += nl;
                tw += nw;
                tc += nc;
                sink.line(&fmt(nl, nw, nc, t));
            }
            Err((e, true)) => {
                sink.line(&format!("wc: {t}: {e}"));
                sink.line("[ap batch] wc deadline reached");
                return (124, sink.finish());
            }
            Err((e, false)) => {
                sink.line(&format!("wc: {t}: {e}"));
                code = 1;
            }
        }
    }
    if paths.len() > 1 {
        sink.line(&fmt(tl, tw, tc, "total"));
    }
    (code, sink.finish())
}

fn run_stat(cwd: &Path, paths: &[String]) -> (i32, String) {
    let mut sink = Sink::new();
    let mut code = 0;
    for t in paths {
        let p = resolve_target(cwd, t);
        match std::fs::symlink_metadata(&p) {
            Ok(m) => {
                let kind = if m.file_type().is_symlink() {
                    "symlink"
                } else if m.is_dir() {
                    "directory"
                } else {
                    "file"
                };
                let mtime = m
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                sink.line(&format!(
                    "{t}: type={kind} size={} mtime_unix={mtime} readonly={}",
                    m.len(),
                    m.permissions().readonly()
                ));
            }
            Err(e) => {
                sink.line(&format!("stat: cannot stat '{t}': {e}"));
                code = 1;
            }
        }
    }
    (code, sink.finish())
}

fn sha256_file(p: &Path, deadline: Instant) -> Result<String, (String, bool)> {
    let meta = std::fs::metadata(p).map_err(|e| (e.to_string(), false))?;
    if meta.is_dir() {
        return Err(("Is a directory".to_string(), false));
    }
    if meta.len() > READ_FILE_CAP {
        return Err((
            format!(
                "{}B exceeds in-process read cap ({READ_FILE_CAP}B)",
                meta.len()
            ),
            false,
        ));
    }
    let mut f = std::fs::File::open(p).map_err(|e| (e.to_string(), false))?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total_bytes = 0u64;
    loop {
        if Instant::now() > deadline {
            return Err(("deadline reached".to_string(), true));
        }
        let n = f.read(&mut buf).map_err(|e| (e.to_string(), false))?;
        if n == 0 {
            break;
        }
        total_bytes = total_bytes.saturating_add(n as u64);
        if total_bytes > READ_FILE_CAP {
            return Err((
                format!("{total_bytes}B exceeds in-process read cap ({READ_FILE_CAP}B)"),
                false,
            ));
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

fn run_sha256(cwd: &Path, paths: &[String], ps_style: bool, deadline: Instant) -> (i32, String) {
    let mut sink = Sink::new();
    let mut code = 0;
    for t in paths {
        let p = resolve_target(cwd, t);
        if p.is_dir() {
            sink.line(&format!("sha256sum: {t}: Is a directory"));
            code = 1;
            continue;
        }
        match sha256_file(&p, deadline) {
            Ok(hex) if ps_style => sink.line(&format!("SHA256 {} {t}", hex.to_uppercase())),
            Ok(hex) => sink.line(&format!("{hex}  {t}")),
            Err((e, true)) => {
                sink.line(&format!("sha256sum: {t}: {e}"));
                sink.line("[ap batch] sha256 deadline reached");
                return (124, sink.finish());
            }
            Err((e, false)) => {
                sink.line(&format!("sha256sum: {t}: {e}"));
                code = 1;
            }
        }
    }
    (code, sink.finish())
}

/// Execute a classified built-in fully in-process (zero subprocesses).
pub fn run_builtin(b: &Builtin, cwd: &Path, deadline: Instant) -> (i32, String) {
    run_builtin_with_denied(b, cwd, deadline, &[])
}

fn run_builtin_with_denied(
    b: &Builtin,
    cwd: &Path,
    deadline: Instant,
    denied: &[String],
) -> (i32, String) {
    match b {
        Builtin::Ls {
            paths,
            all,
            long,
            recursive,
        } => run_ls(cwd, paths, *all, *long, *recursive, denied),
        Builtin::Search {
            pattern,
            paths,
            ignore_case,
            fixed,
            word,
            files_only,
            count,
            max_per_file,
            exit_on_none,
        } => run_search(
            cwd,
            pattern,
            paths,
            *ignore_case,
            *fixed,
            *word,
            *files_only,
            *count,
            *max_per_file,
            *exit_on_none,
            deadline,
            denied,
        ),
        Builtin::Read { paths, mode } => run_read(cwd, paths, mode),
        Builtin::Wc {
            paths,
            lines,
            words,
            bytes,
        } => run_wc(cwd, paths, *lines, *words, *bytes, deadline),
        Builtin::Stat { paths } => run_stat(cwd, paths),
        Builtin::Sha256 { paths, ps_style } => run_sha256(cwd, paths, *ps_style, deadline),
        Builtin::Pipeline { base, filters } => {
            let (code, out) = run_builtin_with_denied(base, cwd, deadline, denied);
            let search_none = code == 1 && matches!(**base, Builtin::Search { .. });
            if code != 0 && !search_none {
                return (code, out);
            }
            apply_post_filters(if search_none { String::new() } else { out }, filters)
        }
    }
}

fn grep_regex(
    pattern: &str,
    ignore_case: bool,
    fixed: bool,
    word: bool,
) -> Result<regex::Regex, String> {
    let core = if fixed {
        regex::escape(pattern)
    } else {
        pattern.to_string()
    };
    let src = if word {
        format!(r"\b(?:{core})\b")
    } else {
        core
    };
    regex::RegexBuilder::new(&src)
        .case_insensitive(ignore_case)
        .size_limit(1 << 20)
        .build()
        .map_err(|e| format!("regex parse error: {e}"))
}

/// Apply in-process post-filters (no subprocess). Exit code follows the last stage
/// (`grep`-like: 1 when nothing selected; 2 on a bad pattern).
fn apply_post_filters(mut text: String, filters: &[PostFilter]) -> (i32, String) {
    let mut code = 0;
    for f in filters {
        code = 0;
        let join = |ls: &[&str]| -> String {
            let mut s = ls.join("\n");
            if !s.is_empty() {
                s.push('\n');
            }
            s
        };
        text = match f {
            PostFilter::Head(n) => join(&text.lines().take(*n).collect::<Vec<_>>()),
            PostFilter::Tail(n) => {
                let all: Vec<&str> = text.lines().collect();
                join(&all[all.len().saturating_sub(*n)..])
            }
            PostFilter::Wc {
                lines,
                words,
                bytes,
            } => {
                let mut parts = Vec::new();
                if *lines {
                    parts.push(text.matches('\n').count().to_string());
                }
                if *words {
                    parts.push(text.split_whitespace().count().to_string());
                }
                if *bytes {
                    parts.push(text.len().to_string());
                }
                format!("{}\n", parts.join(" "))
            }
            PostFilter::Grep {
                pattern,
                ignore_case,
                fixed,
                invert,
                word,
                count,
            } => {
                let re = match grep_regex(pattern, *ignore_case, *fixed, *word) {
                    Ok(r) => r,
                    Err(e) => return (2, format!("{e}\n")),
                };
                let hits: Vec<&str> = text.lines().filter(|l| re.is_match(l) != *invert).collect();
                if hits.is_empty() {
                    code = 1;
                }
                if *count {
                    format!("{}\n", hits.len())
                } else {
                    join(&hits)
                }
            }
        };
    }
    (code, text)
}

/// Hydration cap for a failed batch step (bytes), applied before budgeting / sieve.
const STEP_HYDRATE_BUDGET: usize = 1200;

/// Append `±2` line source context for error loci in a failed step's output (once).
fn hydrate_failed_output(raw: &mut RawOutcome, cwd: &Path) {
    if raw.exit_code == 0 || raw.output.contains(ap_sieve::error_hydrate::HYDRATE_HEADER) {
        return;
    }
    let cache_reader = |p: &Path| crate::workspace_cache::read_cached_bytes(p).ok();
    if let Some(h) = ap_sieve::error_hydrate::hydrate_errors(
        &raw.output,
        cwd,
        STEP_HYDRATE_BUDGET,
        Some(&cache_reader),
    ) {
        if !raw.output.is_empty() && !raw.output.ends_with('\n') {
            raw.output.push('\n');
        }
        raw.output.push_str(&h);
    }
}

// ─────────────────────────── subprocess path ───────────────────────────

fn ap_exe() -> PathBuf {
    if let Ok(p) = std::env::current_exe() {
        let is_ap = p
            .file_stem()
            .and_then(|s| s.to_str())
            .map(|s| s.eq_ignore_ascii_case("ap"))
            .unwrap_or(false);
        if is_ap {
            return p;
        }
    }
    PathBuf::from("ap")
}

struct RawOutcome {
    exit_code: i32,
    timed_out: bool,
    output: String,
}

/// Parent-side grace beyond the child's own `--timeout` before the batch kills `ap exec`.
const EXEC_PARENT_GRACE_SEC: u64 = 15;

fn spawn_capped_reader<R: Read + Send + 'static>(
    pipe: Option<R>,
) -> Option<std::thread::JoinHandle<Vec<u8>>> {
    let mut r = pipe?;
    Some(std::thread::spawn(move || {
        let mut out = Vec::new();
        let mut buf = [0u8; 16 * 1024];
        loop {
            match r.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let room = RAW_CAPTURE_CAP.saturating_sub(out.len());
                    out.extend_from_slice(&buf[..n.min(room)]);
                }
            }
        }
        out
    }))
}

fn run_exec_step(cmd: &str, cwd: &Path, timeout_sec: u64) -> RawOutcome {
    // Defense in depth: re-run the canonical exec validator at the spawn site so no code path
    // can reach `ap exec` with an unvalidated command (preflight already blocked the batch).
    let blocked = crate::exec::validate_exec_command(cmd);
    if !blocked.is_empty() {
        return RawOutcome {
            exit_code: 2,
            timed_out: false,
            output: format!(
                "[ap batch] BLOCKED by exec validator: {}\n",
                blocked.join("; ")
            ),
        };
    }
    run_exec_step_with_deadline(
        cmd,
        cwd,
        timeout_sec,
        Duration::from_secs(timeout_sec.saturating_add(EXEC_PARENT_GRACE_SEC)),
    )
}

fn run_exec_step_with_deadline(
    cmd: &str,
    cwd: &Path,
    timeout_sec: u64,
    parent_deadline: Duration,
) -> RawOutcome {
    SUBPROCESS_SPAWNS.fetch_add(1, Ordering::SeqCst);
    let mut c = Command::new(ap_exe());
    c.arg("exec")
        .arg("--json")
        .arg("--raw")
        .arg("--timeout")
        .arg(timeout_sec.to_string())
        .arg("--cwd")
        .arg(cwd)
        .arg(format!("--cmd={cmd}"))
        .current_dir(cwd)
        .env("AP_BATCH_CHILD", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let child = match c.spawn() {
        Ok(ch) => ch,
        Err(e) => {
            return RawOutcome {
                exit_code: 127,
                timed_out: false,
                output: format!("[ap batch] failed to spawn `ap exec`: {e}\n"),
            }
        }
    };
    let mut child = child;
    let job = crate::win_job::WinJobGuard::attach(&child);
    let out_h = spawn_capped_reader(child.stdout.take());
    let err_h = spawn_capped_reader(child.stderr.take());
    let t0 = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) if t0.elapsed() >= parent_deadline => break None,
            Ok(None) => std::thread::sleep(Duration::from_millis(10)),
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return RawOutcome {
                    exit_code: 1,
                    timed_out: false,
                    output: format!("[ap batch] wait error: {e}\n"),
                };
            }
        }
    };
    let Some(status) = status else {
        // Parent-side deadline: terminate the whole tree, never block the batch worker.
        if let Some(j) = job.as_ref() {
            j.terminate();
        }
        let _ = child.kill();
        let _ = child.wait();
        drop(job);
        return RawOutcome {
            exit_code: 124,
            timed_out: true,
            output: format!(
                "[ap batch] parent deadline {}ms exceeded; `ap exec` tree terminated\n",
                parent_deadline.as_millis()
            ),
        };
    };
    drop(job);
    let out = std::process::Output {
        status,
        stdout: out_h.and_then(|h| h.join().ok()).unwrap_or_default(),
        stderr: err_h.and_then(|h| h.join().ok()).unwrap_or_default(),
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    if let Ok(v) = serde_json::from_str::<Value>(stdout.trim()) {
        if let Some(obj) = v.as_object() {
            return RawOutcome {
                exit_code: obj
                    .get("exit_code")
                    .and_then(Value::as_i64)
                    .map(|x| x as i32)
                    .unwrap_or_else(|| out.status.code().unwrap_or(1)),
                timed_out: obj
                    .get("timed_out")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                output: obj
                    .get("output")
                    .and_then(Value::as_str)
                    .or_else(|| obj.get("error").and_then(Value::as_str))
                    .unwrap_or("")
                    .to_string(),
            };
        }
    }
    let mut txt = stdout.to_string();
    let err = String::from_utf8_lossy(&out.stderr);
    if !err.trim().is_empty() {
        if !txt.is_empty() && !txt.ends_with('\n') {
            txt.push('\n');
        }
        txt.push_str(&err);
    }
    RawOutcome {
        exit_code: out.status.code().unwrap_or(1),
        timed_out: false,
        output: txt,
    }
}

// ─────────────────────────── scheduler ───────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepStatus {
    Ok,
    Failed,
    TimedOut,
    Skipped,
}

impl StepStatus {
    fn as_str(self) -> &'static str {
        match self {
            StepStatus::Ok => "ok",
            StepStatus::Failed => "failed",
            StepStatus::TimedOut => "timeout",
            StepStatus::Skipped => "skipped",
        }
    }
}

#[derive(Debug, Clone)]
pub struct StepResult {
    pub id: String,
    pub status: StepStatus,
    pub exit_code: Option<i32>,
    pub elapsed_ms: u64,
    pub mode: &'static str,
    pub builtin: Option<&'static str>,
    pub allow_fail: bool,
    pub note: Option<String>,
    pub raw: String,
    pub inline_bytes: usize,
    pub sieve_id: Option<String>,
    /// Completion sequence number (0-based), `None` when skipped.
    pub finished_seq: Option<usize>,
}

impl StepResult {
    fn satisfied(&self) -> bool {
        self.status == StepStatus::Ok
            || (self.allow_fail && matches!(self.status, StepStatus::Failed | StepStatus::TimedOut))
    }
}

#[derive(Debug, Clone)]
pub struct BatchReport {
    pub ok: bool,
    pub blocked: bool,
    pub error: Option<String>,
    pub findings: Vec<String>,
    pub steps: Vec<StepResult>,
    pub elapsed_ms: u64,
    pub inline_budget: usize,
    pub rendered: String,
}

impl BatchReport {
    pub fn to_json(&self) -> Value {
        json!({
            "ok": self.ok,
            "blocked": self.blocked,
            "error": self.error,
            "findings": self.findings,
            "elapsed_ms": self.elapsed_ms,
            "inline_budget": self.inline_budget,
            "rendered_bytes": self.rendered.len(),
            "steps": self.steps.iter().map(|s| json!({
                "id": s.id,
                "status": s.status.as_str(),
                "exit_code": s.exit_code,
                "elapsed_ms": s.elapsed_ms,
                "mode": s.mode,
                "builtin": s.builtin,
                "raw_bytes": s.raw.len(),
                "inline_bytes": s.inline_bytes,
                "sieve_id": s.sieve_id,
                "note": s.note,
            })).collect::<Vec<_>>(),
            "text": self.rendered,
        })
    }
}

fn execute_step(step: &BatchStep, cwd: &Path, denied: &[String]) -> (StepResult, RawOutcome) {
    let t0 = Instant::now();
    let deadline = t0 + Duration::from_secs(step.timeout_sec);
    let (mode, builtin, mut raw) = match classify_builtin(&step.cmd) {
        Some(b) => {
            let (code, out) = run_builtin_with_denied(&b, cwd, deadline, denied);
            (
                "builtin",
                Some(b.name()),
                RawOutcome {
                    exit_code: code,
                    timed_out: code == 124,
                    output: out,
                },
            )
        }
        None => (
            "exec",
            None,
            run_exec_step(&step.cmd, cwd, step.timeout_sec),
        ),
    };
    hydrate_failed_output(&mut raw, cwd);
    let status = if raw.timed_out {
        StepStatus::TimedOut
    } else if raw.exit_code == 0 {
        StepStatus::Ok
    } else {
        StepStatus::Failed
    };
    (
        StepResult {
            id: step.id.clone(),
            status,
            exit_code: Some(raw.exit_code),
            elapsed_ms: t0.elapsed().as_millis() as u64,
            mode,
            builtin,
            allow_fail: step.allow_fail,
            note: None,
            raw: String::new(),
            inline_bytes: 0,
            sieve_id: None,
            finished_seq: None,
        },
        raw,
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Slot {
    Pending,
    Running,
    Done,
}

fn schedule(spec: &BatchSpec, order: &[usize], denied: &[String]) -> Vec<StepResult> {
    let n = spec.steps.len();
    let index: HashMap<&str, usize> = spec
        .steps
        .iter()
        .enumerate()
        .map(|(i, s)| (s.id.as_str(), i))
        .collect();
    let deps: Vec<Vec<usize>> = spec
        .steps
        .iter()
        .map(|s| {
            s.depends_on
                .iter()
                .filter_map(|d| index.get(d.as_str()).copied())
                .collect()
        })
        .collect();
    let cwds: Vec<PathBuf> = spec
        .steps
        .iter()
        .map(|s| resolve_step_cwd(&spec.cwd, s))
        .collect();
    let mut results: Vec<Option<StepResult>> = vec![None; n];
    let mut slots = vec![Slot::Pending; n];
    let mut halted = false;
    let mut seq = 0usize;
    let (tx, rx) = mpsc::channel::<(usize, StepResult, RawOutcome)>();
    std::thread::scope(|scope| {
        let mut running = 0usize;
        loop {
            // propagate skips in topological order
            for &i in order {
                if slots[i] != Slot::Pending {
                    continue;
                }
                let blocker = deps[i].iter().find(|&&d| {
                    slots[d] == Slot::Done
                        && results[d].as_ref().map(|r| !r.satisfied()).unwrap_or(false)
                });
                if let Some(&d) = blocker {
                    let s = &spec.steps[i];
                    results[i] = Some(StepResult {
                        id: s.id.clone(),
                        status: StepStatus::Skipped,
                        exit_code: None,
                        elapsed_ms: 0,
                        mode: "none",
                        builtin: None,
                        allow_fail: s.allow_fail,
                        note: Some(format!("dependency `{}` did not succeed", spec.steps[d].id)),
                        raw: String::new(),
                        inline_bytes: 0,
                        sieve_id: None,
                        finished_seq: None,
                    });
                    slots[i] = Slot::Done;
                }
            }
            if !halted {
                for &i in order {
                    if running >= spec.max_concurrency {
                        break;
                    }
                    if slots[i] != Slot::Pending || !deps[i].iter().all(|&d| slots[d] == Slot::Done)
                    {
                        continue;
                    }
                    slots[i] = Slot::Running;
                    running += 1;
                    let tx = tx.clone();
                    let step = &spec.steps[i];
                    let cwd = &cwds[i];
                    scope.spawn(move || {
                        let (r, raw) = execute_step(step, cwd, denied);
                        let _ = tx.send((i, r, raw));
                    });
                }
            }
            if running == 0 {
                break;
            }
            let Ok((i, mut r, raw)) = rx.recv() else {
                break;
            };
            running -= 1;
            r.raw = raw.output;
            r.finished_seq = Some(seq);
            seq += 1;
            if spec.fail_fast && !r.satisfied() {
                halted = true;
            }
            results[i] = Some(r);
            slots[i] = Slot::Done;
        }
    });
    results
        .into_iter()
        .enumerate()
        .map(|(i, r)| {
            r.unwrap_or_else(|| {
                let s = &spec.steps[i];
                StepResult {
                    id: s.id.clone(),
                    status: StepStatus::Skipped,
                    exit_code: None,
                    elapsed_ms: 0,
                    mode: "none",
                    builtin: None,
                    allow_fail: s.allow_fail,
                    note: Some("fail_fast halted the batch".to_string()),
                    raw: String::new(),
                    inline_bytes: 0,
                    sieve_id: None,
                    finished_seq: None,
                }
            })
        })
        .collect()
}

// ─────────────────────────── inline budget ───────────────────────────

fn floor_char_boundary(s: &str, idx: usize) -> usize {
    if idx >= s.len() {
        return s.len();
    }
    let mut i = idx;
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn ceil_char_boundary(s: &str, idx: usize) -> usize {
    let mut i = idx.min(s.len());
    while i < s.len() && !s.is_char_boundary(i) {
        i += 1;
    }
    i
}

/// Hard-cap `text` to at most `budget` bytes (UTF-8 safe) with an explicit marker.
pub fn cap_inline_text(text: &str, budget: usize) -> String {
    if text.len() <= budget {
        return text.to_string();
    }
    let marker = format!("\n…[inline cap {budget}B: {}B total]", text.len());
    if marker.len() >= budget {
        let cut = floor_char_boundary(text, budget);
        return text[..cut].to_string();
    }
    let cut = floor_char_boundary(text, budget - marker.len());
    format!("{}{marker}", &text[..cut])
}

/// Max-min fair ("water-filling") split of `avail` bytes across item lengths.
pub fn water_fill(lens: &[usize], avail: usize) -> Vec<usize> {
    let mut shares = vec![0usize; lens.len()];
    let mut idx: Vec<usize> = (0..lens.len()).filter(|&i| lens[i] > 0).collect();
    idx.sort_by_key(|&i| (lens[i], i));
    let mut remaining = avail;
    let mut left = idx.len();
    for i in idx {
        let fair = remaining / left.max(1);
        let give = lens[i].min(fair);
        shares[i] = give;
        remaining -= give;
        left -= 1;
    }
    shares
}

fn excerpt(raw: &str, share: usize) -> String {
    if raw.len() <= share {
        return raw.to_string();
    }
    let marker = "\n…\n";
    if share <= marker.len() + 8 {
        let cut = floor_char_boundary(raw, share);
        return raw[..cut].to_string();
    }
    let body = share - marker.len();
    let head_len = body * 7 / 10;
    let tail_len = body - head_len;
    let h = floor_char_boundary(raw, head_len);
    let t = ceil_char_boundary(raw, raw.len() - tail_len);
    format!("{}{marker}{}", &raw[..h], &raw[t..])
}

fn sieve_store_for(spec: &BatchSpec) -> PathBuf {
    if let Some(s) = &spec.sieve_store {
        return s.clone();
    }
    std::env::var("SIEVE_HOME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| spec.cwd.join(".sieve"))
}

fn step_header(r: &StepResult) -> String {
    let code = r
        .exit_code
        .map(|c| c.to_string())
        .unwrap_or_else(|| "-".to_string());
    let mode = match r.builtin {
        Some(b) => format!("builtin:{b}"),
        None => r.mode.to_string(),
    };
    let af = if r.allow_fail && !matches!(r.status, StepStatus::Ok | StepStatus::Skipped) {
        " (allow_fail)"
    } else {
        ""
    };
    let note = r
        .note
        .as_deref()
        .map(|n| format!(" — {n}"))
        .unwrap_or_default();
    format!(
        "## {} {}{af} exit={code} {}ms {mode} raw={}B{note}\n",
        r.id,
        r.status.as_str(),
        r.elapsed_ms,
        r.raw.len()
    )
}

fn render_report(
    spec: &BatchSpec,
    steps: &mut [StepResult],
    summary: &str,
    commands: &HashMap<String, String>,
) -> String {
    let budget = spec.inline_budget;
    let heads: Vec<String> = steps.iter().map(step_header).collect();
    let base_overhead = summary.len() + heads.iter().map(String::len).sum::<usize>();
    // body needs: raw text + trailing newline
    let lens: Vec<usize> = steps
        .iter()
        .map(|s| {
            let t = s.raw.trim_end();
            if t.is_empty() {
                0
            } else {
                t.len() + 1
            }
        })
        .collect();
    let store = sieve_store_for(spec);
    let mut refs: Vec<Option<String>> = vec![None; steps.len()];
    let mut shares;
    loop {
        let ref_bytes: usize = refs.iter().flatten().map(String::len).sum();
        let avail = budget.saturating_sub(base_overhead + ref_bytes);
        shares = water_fill(&lens, avail);
        let mut changed = false;
        for i in 0..steps.len() {
            if lens[i] > shares[i] && refs[i].is_none() {
                let raw = steps[i].raw.trim_end();
                let cmd = commands.get(&steps[i].id).map(String::as_str).unwrap_or("");
                let label: String = format!("batch:{}:{cmd}", steps[i].id)
                    .chars()
                    .take(96)
                    .collect();
                let sr = ap_sieve::compress_stream_in(
                    &store,
                    raw,
                    &label,
                    steps[i].exit_code.unwrap_or(0),
                    steps[i].elapsed_ms as f64,
                );
                steps[i].sieve_id = Some(sr.id.clone());
                refs[i] = Some(format!(
                    "[sieve:{}] {}B archived · peek: ap sieve peek {} --lines A:B | --grep RE\n",
                    sr.id,
                    raw.len(),
                    sr.id
                ));
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    let ref_bytes: usize = refs.iter().flatten().map(String::len).sum();
    let mut w = BudgetWriter::new(budget);
    if base_overhead + ref_bytes > budget {
        // Metadata alone exceeds the budget: compact mode. Keep the summary, then whole
        // `header + [sieve:<id>]` records while they fit (never a torn drill-down ref), and end
        // with an explicit omission marker. Step bodies are archived losslessly in the sieve.
        w.push_prefix(summary);
        let mut omitted = 0usize;
        for (i, s) in steps.iter_mut().enumerate() {
            s.inline_bytes = 0;
            let rec = format!("{}{}", heads[i], refs[i].as_deref().unwrap_or(""));
            if omitted > 0 || !w.push_whole(&rec, OMIT_MARKER_RESERVE) {
                omitted += 1;
            }
        }
        if omitted > 0 {
            let m = format!(
                "…[inline cap {budget}B: {omitted} step record(s) omitted; use --json for the full report]\n"
            );
            if !w.push_whole(&m, 0) {
                w.push_prefix(&m);
            }
        }
        return w.finish();
    }
    w.push_prefix(summary);
    for (i, s) in steps.iter_mut().enumerate() {
        w.push_prefix(&heads[i]);
        let raw = s.raw.trim_end();
        if lens[i] > 0 {
            let body = if refs[i].is_some() {
                excerpt(raw, shares[i].saturating_sub(1))
            } else {
                raw.to_string()
            };
            if !body.is_empty() {
                // Reserve this step's drill-down ref so it can never be torn by its own body.
                let reserve = refs[i].as_ref().map_or(0, String::len);
                let fit = w.room().saturating_sub(reserve);
                let body_cut = floor_char_boundary(&body, fit.saturating_sub(1));
                let wrote = w.push_prefix(&body[..body_cut]);
                if wrote > 0 && w.push_whole("\n", reserve) {
                    s.inline_bytes = wrote + 1;
                } else {
                    s.inline_bytes = wrote;
                }
            }
        }
        if let Some(r) = &refs[i] {
            w.push_prefix(r);
        }
    }
    w.finish()
}

/// Bytes reserved for the compact-mode omission marker.
const OMIT_MARKER_RESERVE: usize = 112;

/// Byte-counted, UTF-8-safe writer that can never exceed its capacity (hard inline cap).
struct BudgetWriter {
    buf: String,
    cap: usize,
}

impl BudgetWriter {
    fn new(cap: usize) -> Self {
        Self {
            buf: String::with_capacity(cap.min(64 * 1024)),
            cap,
        }
    }

    fn room(&self) -> usize {
        self.cap.saturating_sub(self.buf.len())
    }

    /// Append `s` only if it fits whole while leaving `reserve` bytes free.
    fn push_whole(&mut self, s: &str, reserve: usize) -> bool {
        if s.len().saturating_add(reserve) <= self.room() {
            self.buf.push_str(s);
            true
        } else {
            false
        }
    }

    /// Append the largest UTF-8-safe prefix of `s` that fits; returns bytes written.
    fn push_prefix(&mut self, s: &str) -> usize {
        let cut = floor_char_boundary(s, self.room());
        self.buf.push_str(&s[..cut]);
        cut
    }

    fn finish(self) -> String {
        assert!(
            self.buf.len() <= self.cap,
            "inline budget invariant violated"
        );
        self.buf
    }
}

// ─────────────────────────── entry points ───────────────────────────

fn finish_error(spec_budget: usize, t0: Instant, msg: String) -> BatchReport {
    let rendered = cap_inline_text(&format!("[ap batch] invalid batch: {msg}\n"), spec_budget);
    BatchReport {
        ok: false,
        blocked: false,
        error: Some(msg),
        findings: Vec::new(),
        steps: Vec::new(),
        elapsed_ms: t0.elapsed().as_millis() as u64,
        inline_budget: spec_budget,
        rendered,
    }
}

/// Validate, redline-gate, schedule and render a batch.
pub fn run_batch(spec: &BatchSpec) -> BatchReport {
    let t0 = Instant::now();
    let budget = spec
        .inline_budget
        .clamp(MIN_INLINE_BUDGET, MAX_INLINE_BUDGET);
    let order = match validate_dag(&spec.steps) {
        Ok(o) => o,
        Err(e) => return finish_error(budget, t0, e),
    };
    let mut denied = if spec.use_local_policy {
        load_policy_denied_patterns()
    } else {
        Vec::new()
    };
    for p in &spec.extra_denied {
        let n = normalize_pattern(p);
        if !n.is_empty() && !denied.contains(&n) {
            denied.push(n);
        }
    }
    let findings = preflight_redline(spec, &denied);
    if !findings.is_empty() {
        let mut txt = format!(
            "[ap batch] BLOCKED by pre-flight redline gate: {} finding(s), 0/{} steps executed\n",
            findings.len(),
            spec.steps.len()
        );
        for f in &findings {
            txt.push_str("- ");
            txt.push_str(f);
            txt.push('\n');
        }
        return BatchReport {
            ok: false,
            blocked: true,
            error: None,
            findings,
            steps: Vec::new(),
            elapsed_ms: t0.elapsed().as_millis() as u64,
            inline_budget: budget,
            rendered: cap_inline_text(&txt, budget),
        };
    }
    let mut eff = spec.clone();
    eff.inline_budget = budget;
    eff.max_concurrency = spec.max_concurrency.clamp(1, MAX_CONCURRENCY_CAP);
    let mut steps = schedule(&eff, &order, &denied);
    let elapsed_ms = t0.elapsed().as_millis() as u64;
    let count = |st: StepStatus| steps.iter().filter(|s| s.status == st).count();
    let failed = count(StepStatus::Failed) + count(StepStatus::TimedOut);
    let skipped = count(StepStatus::Skipped);
    let ok = steps.iter().all(StepResult::satisfied);
    let builtin_n = steps.iter().filter(|s| s.mode == "builtin").count();
    let exec_n = steps.iter().filter(|s| s.mode == "exec").count();
    let summary = format!(
        "[ap batch] ok={ok} steps={} passed={} failed={failed} skipped={skipped} builtin={builtin_n} exec={exec_n} concurrency={} budget={budget}B elapsed={elapsed_ms}ms\n",
        steps.len(),
        count(StepStatus::Ok),
        eff.max_concurrency
    );
    let commands: HashMap<String, String> = eff
        .steps
        .iter()
        .map(|s| (s.id.clone(), s.cmd.clone()))
        .collect();
    let rendered = render_report(&eff, &mut steps, &summary, &commands);
    BatchReport {
        ok,
        blocked: false,
        error: None,
        findings: Vec::new(),
        steps,
        elapsed_ms,
        inline_budget: budget,
        rendered,
    }
}

/// MCP entry point (`ap_run_batch`). Returns `(ok, text)` with `text.len() <= inline_budget`.
pub fn run_batch_mcp(args: &Value) -> (bool, String) {
    let spec = match parse_spec(args) {
        Ok(s) => s,
        Err(e) => {
            return (
                false,
                format!("[ap batch] invalid batch: {e}\nExpected: {{\"steps\":[{{\"id\":\"a\",\"cmd\":\"rg TODO src\"}},{{\"id\":\"b\",\"cmd\":\"cargo test\",\"depends_on\":[\"a\"]}}]}}"),
            )
        }
    };
    let rep = run_batch(&spec);
    (rep.ok, rep.rendered)
}

const HELP: &str = "ap batch — redline-gated DAG runner with zero-shell read-only built-ins

USAGE:
  ap batch --file spec.json [--json]
  ap batch --stdin < spec.json
  ap batch --spec '{\"steps\":[{\"id\":\"a\",\"cmd\":\"rg TODO src\"}]}'
  ap batch --step \"ls src\" --step \"wc -l src/main.rs\" [--chain]

SPEC (flat JSON):
  steps[]: { id, cmd, cwd?, depends_on?: [ids], timeout_sec? (120), allow_fail? }
  max_concurrency (4, 1..=16) · fail_fast (false) · inline_budget (8800 bytes) · cwd ('.')

FLAGS:
  --cwd DIR  --max-concurrency N  --fail-fast  --inline-budget BYTES  --chain  --json

Every step cmd/cwd is redline-checked BEFORE step #1 runs (fail-closed). Exit: 0 ok · 1 step failure · 2 invalid/blocked.
";

/// CLI entry point (`ap batch` / `ap run-batch`). `args[0]` is the subcommand name.
pub fn run_cli(args: &[String]) -> i32 {
    let rest = if args.is_empty() { args } else { &args[1..] };
    let mut spec_v: Option<Value> = None;
    let mut cli_steps: Vec<String> = Vec::new();
    let (mut chain, mut as_json, mut fail_fast) = (false, false, false);
    let mut cwd: Option<String> = None;
    let mut maxc: Option<u64> = None;
    let mut budget: Option<u64> = None;
    let mut i = 0;
    let need = |i: usize| -> Result<&String, i32> {
        rest.get(i + 1).ok_or_else(|| {
            eprintln!("ap batch: missing value for `{}`", rest[i]);
            2
        })
    };
    while i < rest.len() {
        let a = rest[i].as_str();
        match a {
            "-h" | "--help" => {
                print!("{HELP}");
                return 0;
            }
            "--file" | "-f" => {
                let p = match need(i) {
                    Ok(v) => v,
                    Err(c) => return c,
                };
                let txt = match std::fs::read_to_string(p) {
                    Ok(t) => t,
                    Err(e) => {
                        eprintln!("ap batch: cannot read `{p}`: {e}");
                        return 2;
                    }
                };
                match serde_json::from_str::<Value>(txt.trim_start_matches('\u{feff}')) {
                    Ok(v) => spec_v = Some(v),
                    Err(e) => {
                        eprintln!("ap batch: invalid JSON in `{p}`: {e}");
                        return 2;
                    }
                }
                i += 1;
            }
            "--spec" => {
                let s = match need(i) {
                    Ok(v) => v,
                    Err(c) => return c,
                };
                match serde_json::from_str::<Value>(s) {
                    Ok(v) => spec_v = Some(v),
                    Err(e) => {
                        eprintln!("ap batch: invalid --spec JSON: {e}");
                        return 2;
                    }
                }
                i += 1;
            }
            "--stdin" => {
                let mut buf = String::new();
                if let Err(e) = std::io::stdin().read_to_string(&mut buf) {
                    eprintln!("ap batch: stdin read error: {e}");
                    return 2;
                }
                match serde_json::from_str::<Value>(buf.trim_start_matches('\u{feff}')) {
                    Ok(v) => spec_v = Some(v),
                    Err(e) => {
                        eprintln!("ap batch: invalid stdin JSON: {e}");
                        return 2;
                    }
                }
            }
            "--step" => {
                match need(i) {
                    Ok(v) => cli_steps.push(v.clone()),
                    Err(c) => return c,
                }
                i += 1;
            }
            "--cwd" => {
                match need(i) {
                    Ok(v) => cwd = Some(v.clone()),
                    Err(c) => return c,
                }
                i += 1;
            }
            "--max-concurrency" | "-j" => {
                match need(i).map(|v| v.parse::<u64>()) {
                    Ok(Ok(n)) => maxc = Some(n),
                    Ok(Err(_)) => {
                        eprintln!("ap batch: --max-concurrency expects an integer");
                        return 2;
                    }
                    Err(c) => return c,
                }
                i += 1;
            }
            "--inline-budget" => {
                match need(i).map(|v| v.parse::<u64>()) {
                    Ok(Ok(n)) => budget = Some(n),
                    Ok(Err(_)) => {
                        eprintln!("ap batch: --inline-budget expects an integer");
                        return 2;
                    }
                    Err(c) => return c,
                }
                i += 1;
            }
            "--fail-fast" => fail_fast = true,
            "--chain" => chain = true,
            "--json" => as_json = true,
            other => {
                eprintln!("ap batch: unknown argument `{other}` (see --help)");
                return 2;
            }
        }
        i += 1;
    }
    let mut v = spec_v.unwrap_or_else(|| json!({}));
    if !cli_steps.is_empty() {
        let steps: Vec<Value> = cli_steps
            .iter()
            .enumerate()
            .map(|(k, c)| {
                let mut s = json!({ "id": format!("s{}", k + 1), "cmd": c });
                if chain && k > 0 {
                    s["depends_on"] = json!([format!("s{k}")]);
                }
                s
            })
            .collect();
        v["steps"] = Value::Array(steps);
    }
    if let Some(c) = cwd {
        v["cwd"] = json!(c);
    }
    if let Some(n) = maxc {
        v["max_concurrency"] = json!(n);
    }
    if let Some(n) = budget {
        v["inline_budget"] = json!(n);
    }
    if fail_fast {
        v["fail_fast"] = json!(true);
    }
    let spec = match parse_spec(&v) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("ap batch: {e} (see --help)");
            return 2;
        }
    };
    let rep = run_batch(&spec);
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&rep.to_json()).unwrap_or_default()
        );
    } else {
        print!("{}", rep.rendered);
        if !rep.rendered.ends_with('\n') {
            println!();
        }
    }
    if rep.blocked || rep.error.is_some() {
        2
    } else if rep.ok {
        0
    } else {
        1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec_in(dir: &Path, steps: Value) -> BatchSpec {
        let mut s = parse_spec(&json!({
            "steps": steps,
            "cwd": dir.to_string_lossy(),
        }))
        .unwrap();
        s.sieve_store = Some(dir.join(".sieve"));
        s.use_local_policy = false;
        s
    }

    fn fixture() -> tempfile::TempDir {
        let td = tempfile::tempdir().unwrap();
        let d = td.path();
        std::fs::create_dir_all(d.join("src/nested")).unwrap();
        std::fs::write(
            d.join("src/a.rs"),
            "fn alpha() {}\n// TODO: one\nfn beta() {}\n",
        )
        .unwrap();
        std::fs::write(d.join("src/nested/b.rs"), "// todo two\nlet x = 1;\n").unwrap();
        std::fs::write(d.join("notes.txt"), "l1\nl2\nl3\nl4\nl5\n").unwrap();
        td
    }

    #[test]
    fn dag_validation_rejects_empty_duplicate_unknown_and_cycles_before_running() {
        assert!(parse_spec(&json!({"steps": []})).is_err());
        let td = fixture();
        let d = td.path();
        let dup = spec_in(d, json!([{"id":"a","cmd":"ls"},{"id":"a","cmd":"ls"}]));
        assert!(validate_dag(&dup.steps).unwrap_err().contains("duplicate"));
        let unk = spec_in(d, json!([{"id":"a","cmd":"ls","depends_on":["zz"]}]));
        assert!(validate_dag(&unk.steps).unwrap_err().contains("unknown"));
        let cyc = spec_in(
            d,
            json!([
                {"id":"a","cmd":"ls","depends_on":["c"]},
                {"id":"b","cmd":"ls","depends_on":["a"]},
                {"id":"c","cmd":"ls","depends_on":["b"]},
                {"id":"d","cmd":"ls"}
            ]),
        );
        let before = subprocess_spawn_count();
        let rep = run_batch(&cyc);
        assert!(!rep.ok);
        assert!(
            rep.error.as_deref().unwrap().contains("cycle"),
            "{:?}",
            rep.error
        );
        assert!(
            rep.steps.is_empty(),
            "nothing may run when the DAG is invalid"
        );
        assert_eq!(subprocess_spawn_count(), before);
        let selfdep = spec_in(d, json!([{"id":"a","cmd":"ls","depends_on":["a"]}]));
        assert!(validate_dag(&selfdep.steps).unwrap_err().contains("cycle"));
    }

    #[test]
    fn dag_ordering_respects_dependencies_under_concurrency() {
        let td = fixture();
        let d = td.path();
        let mut spec = spec_in(
            d,
            json!([
                {"id":"final","cmd":"wc -l notes.txt","depends_on":["mid1","mid2"]},
                {"id":"mid1","cmd":"cat notes.txt","depends_on":["root"]},
                {"id":"mid2","cmd":"head -n 2 notes.txt","depends_on":["root"]},
                {"id":"root","cmd":"ls src"}
            ]),
        );
        spec.max_concurrency = 4;
        let order = validate_dag(&spec.steps).unwrap();
        let pos = |id: &str| order.iter().position(|&i| spec.steps[i].id == id).unwrap();
        assert!(pos("root") < pos("mid1") && pos("root") < pos("mid2"));
        assert!(pos("mid1") < pos("final") && pos("mid2") < pos("final"));
        let rep = run_batch(&spec);
        assert!(rep.ok, "{}", rep.rendered);
        let seq = |id: &str| {
            rep.steps
                .iter()
                .find(|s| s.id == id)
                .unwrap()
                .finished_seq
                .unwrap()
        };
        assert_eq!(seq("root"), 0);
        assert!(seq("mid1") < seq("final") && seq("mid2") < seq("final"));
        assert!(rep.rendered.contains("## final ok"));
        assert!(rep.rendered.contains("5 notes.txt"));
    }

    #[test]
    fn failed_dependency_skips_dependents_and_fail_fast_halts() {
        let td = fixture();
        let d = td.path();
        let rep = run_batch(&spec_in(
            d,
            json!([
                {"id":"miss","cmd":"cat does-not-exist.txt"},
                {"id":"after","cmd":"ls","depends_on":["miss"]},
                {"id":"soft","cmd":"cat nope.txt","allow_fail":true},
                {"id":"after_soft","cmd":"ls","depends_on":["soft"]}
            ]),
        ));
        assert!(!rep.ok);
        let st = |id: &str| rep.steps.iter().find(|s| s.id == id).unwrap().status;
        assert_eq!(st("miss"), StepStatus::Failed);
        assert_eq!(st("after"), StepStatus::Skipped);
        assert_eq!(st("soft"), StepStatus::Failed);
        assert_eq!(
            st("after_soft"),
            StepStatus::Ok,
            "allow_fail must not block dependents"
        );

        let mut ff = spec_in(
            d,
            json!([{"id":"x","cmd":"cat nope.txt"},{"id":"y","cmd":"ls","depends_on":["x"]},{"id":"z","cmd":"ls","depends_on":["y"]}]),
        );
        ff.fail_fast = true;
        ff.max_concurrency = 1;
        let rep2 = run_batch(&ff);
        assert!(!rep2.ok);
        assert!(
            rep2.steps
                .iter()
                .filter(|s| s.status == StepStatus::Skipped)
                .count()
                == 2
        );
    }

    #[test]
    fn redline_gate_fails_closed_before_any_step_runs() {
        let td = fixture();
        let d = td.path();
        let marker = d.join("ran.txt");
        // step #1 is benign, step #3 is destructive: nothing at all may execute.
        let spec = spec_in(
            d,
            json!([
                {"id":"benign","cmd":"ls"},
                {"id":"writer","cmd":format!("echo x > {}", marker.display())},
                {"id":"evil","cmd":"rm -rf / --no-preserve-root"}
            ]),
        );
        let before = subprocess_spawn_count();
        let rep = run_batch(&spec);
        assert!(rep.blocked && !rep.ok);
        assert!(rep.steps.is_empty());
        assert!(rep.rendered.contains("BLOCKED"), "{}", rep.rendered);
        assert!(rep.rendered.contains("0/3 steps executed"));
        assert!(rep.findings.iter().any(|f| f.contains("`evil`")));
        assert_eq!(
            subprocess_spawn_count(),
            before,
            "zero subprocesses when blocked"
        );
        assert!(!marker.exists());

        // cwd redlines: UNC / device / pseudo-fs / missing / policy-denied.
        assert!(generic_path_redline(r"\\server\share").is_some());
        assert!(generic_path_redline(r"\\.\PhysicalDrive0").is_some());
        assert!(generic_path_redline("/proc/self").is_some());
        assert!(generic_path_redline("src/nested").is_none());
        let bad_cwd = spec_in(d, json!([{"id":"a","cmd":"ls","cwd":"no-such-dir"}]));
        assert!(run_batch(&bad_cwd).blocked);
        let mut denied = spec_in(
            d,
            json!([{"id":"ok","cmd":"ls"},{"id":"d","cmd":"cat restricted-zone/x.txt"}]),
        );
        denied.extra_denied = vec!["restricted-zone".into()];
        let r3 = run_batch(&denied);
        assert!(r3.blocked && r3.findings.iter().any(|f| f.contains("restricted-zone")));
        assert!(generic_path_redline(r"\\?\C:\work\repo").is_none());
        assert!(generic_path_redline(r"\\?\GLOBALROOT\Device").is_some());
        let syn_a = ["AKIA", "0000111122223333"].concat();
        let syn_b = ["ghp", "abcdefghijklmnopqrstuvwxyz012345"].join("_");
        let leak = spec_in(
            d,
            json!([{"id":"k","cmd": format!("echo {syn_a} {syn_b}")}]),
        );
        assert!(run_batch(&leak).blocked);
        let proc_pipe = spec_in(d, json!([{"id":"p","cmd":"cat /proc/self/environ | head"}]));
        assert!(run_batch(&proc_pipe).blocked);
    }

    #[test]
    fn v2117_pipeline_classify_accepts_safe_chains_and_rejects_shell_ops() {
        let p = classify_builtin("cat notes.txt | head -n 2 | wc -l").unwrap();
        match &p {
            Builtin::Pipeline { base, filters } => {
                assert_eq!(base.name(), "read");
                assert_eq!(
                    filters,
                    &vec![
                        PostFilter::Head(2),
                        PostFilter::Wc {
                            lines: true,
                            words: false,
                            bytes: false
                        }
                    ]
                );
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(p.name(), "pipeline");
        assert_eq!(p.targets(), vec!["notes.txt"]);
        assert!(classify_builtin("rg -i todo src | grep -v nested | tail -1").is_some());
        assert!(classify_builtin("Get-Content notes.txt | Select-String -Pattern 'a|b'").is_some());
        assert!(classify_builtin("gc notes.txt | Select-Object -First 3").is_some());
        for bad in [
            "cat notes.txt || head",
            "cat notes.txt | head; rm x",
            "cat notes.txt | head > out",
            "cat notes.txt | head & x",
            "cat notes.txt | grep $(id)",
            "cat notes.txt | head <in",
            "cat notes.txt |\nhead",
            "cat notes.txt | ",
            "| head",
            "cat notes.txt | sort",
            "cat notes.txt | grep x other.txt",
            "cat notes.txt | head -n 0",
            "echo hi | head",
            "cat 'notes.txt | head",
        ] {
            assert!(classify_builtin(bad).is_none(), "must reject: {bad}");
        }
        // Quoted pipes are not split.
        assert!(split_pipeline_segments("rg 'a|b' src").is_none());
        assert_eq!(
            split_pipeline_segments("rg \"x|y\" src | head").unwrap(),
            vec!["rg \"x|y\" src", "head"]
        );
    }

    #[test]
    fn v2117_pipeline_runs_in_process_with_zero_spawns() {
        let td = fixture();
        let d = td.path();
        let spec = spec_in(
            d,
            json!([
                {"id":"hw","cmd":"cat notes.txt | head -n 3 | wc -l"},
                {"id":"tl","cmd":"cat notes.txt | tail -n 2"},
                {"id":"gv","cmd":"cat notes.txt | grep -v l3 | grep -c l"},
                {"id":"sls","cmd":"Get-Content notes.txt | Select-String -Pattern 'L4|l5'"},
                {"id":"rg","cmd":"rg -i todo src | grep -F nested"},
                {"id":"none","cmd":"cat notes.txt | grep zzz","allow_fail":true},
                {"id":"nos","cmd":"rg qqq src | wc -l"}
            ]),
        );
        let before = subprocess_spawn_count();
        let rep = run_batch(&spec);
        assert_eq!(subprocess_spawn_count(), before, "pipelines must not spawn");
        let raw = |id: &str| rep.steps.iter().find(|s| s.id == id).unwrap().raw.clone();
        assert_eq!(raw("hw").trim(), "3");
        assert_eq!(raw("tl"), "l4\nl5\n");
        assert_eq!(raw("gv").trim(), "4");
        assert_eq!(raw("sls"), "l4\nl5\n");
        assert!(
            raw("rg").contains("nested") && raw("rg").lines().count() == 1,
            "{}",
            raw("rg")
        );
        assert_eq!(raw("nos").trim(), "0");
        let none = rep.steps.iter().find(|s| s.id == "none").unwrap();
        assert_eq!(none.exit_code, Some(1));
        assert!(rep.rendered.len() <= spec.inline_budget);
        assert!(rep.rendered.contains("builtin:pipeline"));
    }

    #[test]
    fn v2117_failed_step_hydrates_source_context_within_budget() {
        let td = fixture();
        let d = td.path();
        let mut raw = RawOutcome {
            exit_code: 101,
            timed_out: false,
            output: "error: boom\n  --> src/a.rs:2:1\n".to_string(),
        };
        hydrate_failed_output(&mut raw, d);
        assert!(raw.output.contains(ap_sieve::error_hydrate::HYDRATE_HEADER));
        assert!(
            raw.output.contains(">    2 | // TODO: one"),
            "{}",
            raw.output
        );
        let once = raw.output.clone();
        hydrate_failed_output(&mut raw, d);
        assert_eq!(raw.output, once, "never double-hydrates");
        let added = once.len() - "error: boom\n  --> src/a.rs:2:1\n".len();
        assert!(added <= STEP_HYDRATE_BUDGET);
        let mut ok = RawOutcome {
            exit_code: 0,
            timed_out: false,
            output: "  --> src/a.rs:2:1\n".to_string(),
        };
        hydrate_failed_output(&mut ok, d);
        assert!(!ok.output.contains("[ap hydrate]"));
        // A failing in-process step (missing file) still renders within budget.
        let mut spec = spec_in(
            d,
            json!([{"id":"m","cmd":"cat missing.rs | head","allow_fail":true}]),
        );
        spec.inline_budget = 300;
        let rep = run_batch(&spec);
        assert!(rep.rendered.len() <= 300);
    }

    #[test]
    fn builtins_execute_in_process_with_zero_subprocesses() {
        let td = fixture();
        let d = td.path();
        let spec = spec_in(
            d,
            json!([
                {"id":"ls","cmd":"ls src"},
                {"id":"gci","cmd":"Get-ChildItem -Recurse src"},
                {"id":"rg","cmd":"rg -i todo src"},
                {"id":"sls","cmd":"Select-String -Pattern alpha -Path src/a.rs"},
                {"id":"apsearch","cmd":"ap search beta src"},
                {"id":"cat","cmd":"cat notes.txt"},
                {"id":"tail","cmd":"tail -n 2 notes.txt"},
                {"id":"gc","cmd":"Get-Content notes.txt -TotalCount 1"},
                {"id":"apread","cmd":"ap read notes.txt --lines 2-3"},
                {"id":"wc","cmd":"wc -l notes.txt"},
                {"id":"stat","cmd":"stat notes.txt"},
                {"id":"sha","cmd":"sha256sum notes.txt"}
            ]),
        );
        let before = subprocess_spawn_count();
        let rep = run_batch(&spec);
        assert!(rep.ok, "{}", rep.rendered);
        assert_eq!(subprocess_spawn_count(), before, "built-ins must not spawn");
        assert!(rep.steps.iter().all(|s| s.mode == "builtin"));
        let raw = |id: &str| rep.steps.iter().find(|s| s.id == id).unwrap().raw.clone();
        assert!(raw("ls").contains("a.rs") && raw("ls").contains("nested/"));
        assert!(raw("gci").contains("nested/b.rs"));
        assert!(raw("rg").contains("a.rs:2:") && raw("rg").contains("nested/b.rs:1:"));
        assert!(raw("sls").contains("1:fn alpha"));
        assert!(raw("apsearch").contains("a.rs:3:"));
        assert_eq!(raw("tail"), "l4\nl5\n");
        assert_eq!(raw("gc"), "l1\n");
        assert_eq!(raw("apread"), "l2\nl3\n");
        assert_eq!(raw("wc"), "5 notes.txt\n");
        assert!(raw("stat").contains("size=15"));
        let expect: String = Sha256::digest(b"l1\nl2\nl3\nl4\nl5\n")
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(raw("sha"), format!("{expect}  notes.txt\n"));
    }

    #[test]
    fn unsafe_metachars_and_unknown_commands_route_to_exec() {
        for c in [
            "ls | sort",
            "cat a.txt; rm b",
            "rg foo && echo hi",
            "rg foo || true",
            "cat a > b",
            "cat < a",
            "echo `id`",
            "cat $(pwd)/x",
            "cat $HOME/x",
            "ls *.rs",
            "cargo test",
            "ap verify",
            "Select-String foo",
            "grep -P foo .",
            "head -c 5 a.txt",
        ] {
            assert!(
                classify_builtin(c).is_none(),
                "`{c}` must not be a built-in"
            );
        }
        for c in [
            "ls",
            "dir /b",
            "rg 'a|b' src",
            "grep -rn \"x;y\" .",
            "wc -l a b",
            "Get-FileHash -Algorithm SHA256 a",
        ] {
            assert!(classify_builtin(c).is_some(), "`{c}` should be a built-in");
        }
        assert_eq!(classify_builtin("rg TODO").unwrap().name(), "search");
    }

    #[test]
    fn combined_inline_output_is_capped_at_8800_bytes_with_sieve_drilldown() {
        let td = fixture();
        let d = td.path();
        let big: String = (0..4000)
            .map(|i| format!("line {i:05} payload xxxxxxxxxxxxxxxx\n"))
            .collect();
        std::fs::write(d.join("big1.log"), &big).unwrap();
        std::fs::write(d.join("big2.log"), &big).unwrap();
        let spec = spec_in(
            d,
            json!([
                {"id":"b1","cmd":"cat big1.log"},
                {"id":"b2","cmd":"cat big2.log"},
                {"id":"small","cmd":"head -n 1 notes.txt"}
            ]),
        );
        assert_eq!(spec.inline_budget, DEFAULT_INLINE_BUDGET);
        let rep = run_batch(&spec);
        assert!(rep.ok);
        assert!(
            rep.rendered.len() <= 8800,
            "combined inline output {}B exceeds 8800B",
            rep.rendered.len()
        );
        assert!(
            rep.rendered.len() > 6000,
            "budget should be used proportionally"
        );
        // small step survives intact; big steps are archived with drill-down refs
        assert!(rep.rendered.contains("## small ok"));
        assert!(rep.rendered.contains("\nl1\n"));
        for id in ["b1", "b2"] {
            let s = rep.steps.iter().find(|s| s.id == id).unwrap();
            let sid = s.sieve_id.as_ref().expect("oversized step archived");
            assert!(rep.rendered.contains(&format!("[sieve:{sid}]")));
            assert!(
                s.inline_bytes > 1500,
                "fair share for {id}: {}",
                s.inline_bytes
            );
        }
        let b1 = rep
            .steps
            .iter()
            .find(|s| s.id == "b1")
            .unwrap()
            .inline_bytes;
        let b2 = rep
            .steps
            .iter()
            .find(|s| s.id == "b2")
            .unwrap()
            .inline_bytes;
        assert!(
            b1.abs_diff(b2) <= 2,
            "equal raw sizes => equal shares ({b1} vs {b2})"
        );
        assert!(rep.rendered.contains("line 00000") && rep.rendered.contains("line 03999"));
        // a tiny custom budget is still honoured strictly
        let mut tiny = spec.clone();
        tiny.inline_budget = 600;
        let rep2 = run_batch(&tiny);
        assert!(rep2.rendered.len() <= 600, "{}", rep2.rendered.len());
        // MCP path enforces the same cap
        let (ok, text) = run_batch_mcp(&json!({
            "cwd": d.to_string_lossy(),
            "steps": [{"id":"b1","cmd":"cat big1.log"},{"id":"b2","cmd":"cat big2.log"}]
        }));
        assert!(ok && text.len() <= DEFAULT_INLINE_BUDGET && text.contains("[sieve:"));
    }

    #[test]
    fn water_fill_and_cap_helpers_are_exact_and_utf8_safe() {
        assert_eq!(
            water_fill(&[100, 10_000, 10_000], 3000),
            vec![100, 1450, 1450]
        );
        assert_eq!(water_fill(&[0, 5], 100), vec![0, 5]);
        let s = "汉字".repeat(5000);
        let c = cap_inline_text(&s, 8800);
        assert!(c.len() <= 8800 && c.contains("inline cap"));
        assert_eq!(cap_inline_text("short", 8800), "short");
        let spec =
            parse_spec(&json!({"steps":["ls"],"max_concurrency":99,"inline_budget":5})).unwrap();
        assert_eq!(spec.max_concurrency, MAX_CONCURRENCY_CAP);
        assert_eq!(spec.inline_budget, MIN_INLINE_BUDGET);
        assert_eq!(spec.steps[0].id, "s1");
    }

    #[test]
    fn p1_batch_01_mixed_slash_unc_device_nt_and_equals_flag_redline() {
        assert!(generic_path_redline(r"/\attacker\share\x").is_some());
        assert!(generic_path_redline(r"\/attacker/share/x").is_some());
        assert!(generic_path_redline(r"\/.\PhysicalDrive0").is_some());
        assert!(generic_path_redline(r"/\.\PhysicalDrive0").is_some());
        assert!(generic_path_redline(r"\??\C:\Windows\System32").is_some());
        assert!(generic_path_redline(r"/??/GLOBALROOT/Device").is_some());
        assert!(generic_path_redline(r"\\.\PhysicalDrive0").is_some());
        assert!(generic_path_redline(r"//./PhysicalDrive0").is_some());
        assert!(generic_path_redline(r"\\?\C:\work\repo").is_none());
        assert!(generic_path_redline(r"//?/C:/work/repo").is_none());

        let td = fixture();
        let d = td.path();
        for cmd in [
            "tool --out=//attacker/share/leak",
            "dd if=/proc/self/mem",
            r"tool --dev=\??\PhysicalDrive0",
            r"echo \/.\PhysicalDrive0",
        ] {
            let spec = spec_in(d, json!([{"id":"s1","cmd": cmd}]));
            let rep = run_batch(&spec);
            assert!(rep.blocked, "command `{cmd}` must be blocked");
        }
    }

    #[test]
    fn p1_batch_02_canonicalize_walk_filter_and_reparse_guard() {
        let td = tempfile::tempdir().unwrap();
        let root = td.path();
        let allowed = root.join("allowed");
        let secret = root.join("secret_zone");
        std::fs::create_dir_all(&allowed).unwrap();
        std::fs::create_dir_all(allowed.join("secret_sub")).unwrap();
        std::fs::create_dir_all(&secret).unwrap();
        std::fs::write(allowed.join("ok.txt"), "BENIGN_OK\n").unwrap();
        std::fs::write(allowed.join("secret_sub/inner.txt"), "SECRET_INNER\n").unwrap();
        std::fs::write(secret.join("leak.txt"), "SECRET_JUNCTION\n").unwrap();

        let link_path = allowed.join("link_out");
        let mut created_link = false;
        #[cfg(windows)]
        {
            let status = Command::new("cmd.exe")
                .args(["/d", "/c", "mklink", "/J"])
                .arg(&link_path)
                .arg(&secret)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            if status.is_ok_and(|s| s.success()) {
                created_link = true;
            }
        }
        #[cfg(unix)]
        {
            if std::os::unix::fs::symlink(&secret, &link_path).is_ok() {
                created_link = true;
            }
        }

        // Denied direct subdirectory inside allowed workspace must be filtered in ls, ls -R, and rg.
        let mut walk_spec = spec_in(
            &allowed,
            json!([
                {"id":"ls1","cmd":"ls"},
                {"id":"lsr","cmd":"ls -R"},
                {"id":"rg","cmd":"rg '(BENIGN_OK|SECRET)' ."}
            ]),
        );
        walk_spec.extra_denied = vec!["secret_sub".into(), "secret_zone".into()];
        let rep = run_batch(&walk_spec);
        assert!(rep.ok, "{}", rep.rendered);
        let raw = |id: &str| rep.steps.iter().find(|s| s.id == id).unwrap().raw.clone();
        assert!(raw("ls1").contains("ok.txt"));
        assert!(raw("lsr").contains("ok.txt"));
        assert!(raw("rg").contains("BENIGN_OK"));
        assert!(!raw("ls1").contains("secret_sub"));
        assert!(!raw("lsr").contains("secret_sub"));
        assert!(!raw("rg").contains("SECRET_INNER"));
        assert!(!raw("ls1").contains("link_out"));
        assert!(!raw("lsr").contains("link_out"));
        assert!(!raw("rg").contains("SECRET_JUNCTION"));

        if created_link {
            let mut escape_spec = spec_in(
                &allowed,
                json!([{"id":"esc","cmd":"cat link_out/leak.txt"}]),
            );
            escape_spec.extra_denied = vec!["secret_zone".into()];
            let esc_rep = run_batch(&escape_spec);
            assert!(
                esc_rep.blocked,
                "canonicalized junction target must be blocked in preflight"
            );
        }
    }

    #[test]
    fn p1_batch_03_wc_and_sha256_stream_and_respect_deadline() {
        let td = tempfile::tempdir().unwrap();
        let d = td.path();
        let big_p = d.join("multi_chunk.txt");
        // Crosses the 64 KiB chunk boundary with multi-byte UTF-8 words.
        let line = "alpha 汉字 beta\n";
        let payload: String = line.repeat(6000);
        std::fs::write(&big_p, payload.as_bytes()).unwrap();
        let expected_words = payload.split_whitespace().count();
        let expected_lines = payload.bytes().filter(|&b| b == b'\n').count();
        let expected_bytes = payload.len();

        let (code, out) = run_wc(
            d,
            &["multi_chunk.txt".to_string()],
            true,
            true,
            true,
            Instant::now() + Duration::from_secs(10),
        );
        assert_eq!(code, 0);
        assert_eq!(
            out.trim(),
            format!("{expected_lines} {expected_words} {expected_bytes} multi_chunk.txt")
        );

        let expired = Instant::now() - Duration::from_secs(1);
        let (wc_to, wc_msg) = run_wc(
            d,
            &["multi_chunk.txt".to_string()],
            true,
            false,
            false,
            expired,
        );
        assert_eq!(wc_to, 124);
        assert!(wc_msg.contains("deadline reached"), "{wc_msg}");

        let (sha_to, sha_msg) = run_sha256(d, &["multi_chunk.txt".to_string()], false, expired);
        assert_eq!(sha_to, 124);
        assert!(sha_msg.contains("deadline reached"), "{sha_msg}");
    }

    #[test]
    fn p2_batch_04_escaped_quote_in_double_quotes_routes_to_exec() {
        for cmd in [
            r#"rg "a\"b" src"#,
            r#"rg "a\'b" src"#,
            r#"rg "a\$b" src"#,
            r#"rg "a\`b" src"#,
        ] {
            assert!(
                has_unsafe_shell_meta(cmd),
                "must detect escaped meta in `{cmd}`"
            );
            assert!(
                classify_builtin(cmd).is_none(),
                "`{cmd}` must route to ap exec"
            );
        }
        assert!(!has_unsafe_shell_meta(r#"cat "C:\work\notes.txt""#));
        assert!(classify_builtin(r#"cat "C:\work\notes.txt""#).is_some());
    }

    #[test]
    fn c85_p1_unclassified_commands_pass_canonical_exec_validator_before_any_spawn() {
        let td = fixture();
        let d = td.path();
        // Obfuscated spellings the shell would de-escape at execution time.
        for bad in [
            "git re^set --hard HEAD~3",
            "git re`set --hard",
            r#"g"it" push --force origin main"#,
            "git\u{200B} reset --hard",
            "echo ok \u{202E} && git clean -fdx",
        ] {
            let spawns_before = subprocess_spawn_count();
            let spec = spec_in(
                d,
                json!([{"id":"safe","cmd":"ls src"},{"id":"bad","cmd":bad}]),
            );
            let rep = run_batch(&spec);
            assert!(rep.blocked, "`{bad}` must be blocked by the exec validator");
            assert!(rep.steps.is_empty(), "nothing may run for `{bad}`");
            assert_eq!(subprocess_spawn_count(), spawns_before);
            assert!(!crate::exec::validate_exec_command(bad).is_empty());
        }
        // Benign unclassified command still passes the validator.
        assert!(crate::exec::validate_exec_command("cargo --version").is_empty());
        // Spawn-site defense in depth: run_exec_step refuses without spawning.
        let before = subprocess_spawn_count();
        let out = run_exec_step("git re^set --hard", d, 5);
        assert_eq!(out.exit_code, 2);
        assert!(out.output.contains("BLOCKED"));
        assert_eq!(subprocess_spawn_count(), before);
    }

    #[test]
    fn c85_p1_render_never_exceeds_budget_even_when_metadata_overflows() {
        let td = fixture();
        let d = td.path();
        let big: String = (0..300).map(|i| format!("row {i:04} ééé\n")).collect();
        std::fs::write(d.join("big.log"), &big).unwrap();
        let steps: Vec<Value> = (0..40)
            .map(|i| json!({"id": format!("step_with_a_long_identifier_{i:02}"), "cmd": "cat big.log"}))
            .collect();
        let mut spec = spec_in(d, Value::Array(steps));
        spec.inline_budget = MIN_INLINE_BUDGET;
        let rep = run_batch(&spec);
        assert!(rep.ok);
        assert!(
            rep.rendered.len() <= MIN_INLINE_BUDGET,
            "rendered {}B > budget {}B",
            rep.rendered.len(),
            MIN_INLINE_BUDGET
        );
        assert!(rep.rendered.contains("omitted"), "{}", rep.rendered);
        // Any emitted drill-down ref is whole (never torn).
        for line in rep.rendered.lines().filter(|l| l.contains("[sieve:")) {
            assert!(line.contains("--grep RE"), "torn ref: {line}");
        }
        // Normal mode at several budgets: hard cap holds byte-exactly.
        for budget in [300usize, 700, 1500, 4096] {
            let steps: Vec<Value> = (0..3)
                .map(|i| json!({"id": format!("b{i}"), "cmd": "cat big.log"}))
                .collect();
            let mut spec = spec_in(d, Value::Array(steps));
            spec.inline_budget = budget;
            let rep = run_batch(&spec);
            assert!(
                rep.rendered.len() <= budget,
                "{} > {budget}",
                rep.rendered.len()
            );
        }
        // u64 values are clamped before usize conversion.
        let s = parse_spec(
            &json!({"steps":["ls"],"inline_budget": u64::MAX, "max_concurrency": u64::MAX}),
        )
        .unwrap();
        assert_eq!(s.inline_budget, MAX_INLINE_BUDGET);
        assert_eq!(s.max_concurrency, MAX_CONCURRENCY_CAP);
    }

    #[test]
    fn c85_p2_non_ascii_option_flags_never_panic_parsers() {
        for cmd in [
            "ls -é src",
            "ls -€ .",
            "rg -é foo src",
            "grep -ñ foo src",
            "head -é notes.txt",
            "tail -日 notes.txt",
            "wc -ü notes.txt",
            "dir /é",
        ] {
            let _ = classify_builtin(cmd);
        }
        assert_eq!(after_first("-éx"), "éx");
        assert_eq!(after_first("é"), "");
        assert_eq!(after_first(""), "");
    }

    #[test]
    fn c85_r2_p1_verbatim_prefix_checks_traversal_and_device_namespace() {
        for bad in [
            r"\\?\C:\..\..\Windows\System32",
            r"\\?\C:\work\..\secret",
            r"\\?\C:\work\GLOBALROOT\Device\HarddiskVolume1",
            "//?/C:/../etc/passwd",
            r"\\?\C:relative\path.txt",
        ] {
            assert!(
                generic_path_redline(bad).is_some(),
                "expected verbatim path redline for `{bad}`"
            );
        }
        assert!(generic_path_redline(r"\\?\C:\work\repo\src\main.rs").is_none());
        assert!(generic_path_redline("//?/E:/repo/src/lib.rs").is_none());
    }
}
