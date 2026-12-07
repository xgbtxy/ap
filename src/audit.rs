use clap::Parser;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Instant, UNIX_EPOCH};

const MAX_LINE_PARSE_BYTES: usize = 128 * 1024;
const MAX_FILE_TAIL_BYTES: u64 = 16 * 1024 * 1024;
const AUDIT_CACHE_SCHEMA_VERSION: u32 = 2;
const AUDIT_CACHE_MAX_ENTRIES: usize = 2048;
const CACHE_LEAK_THRESHOLD_PCT: f64 = 95.0;
const MODEL_FAMILIES: [&str; 7] = [
    "deepseek", "claude", "openai", "gemini", "grok", "qwen", "other",
];

#[derive(Parser, Debug)]
#[command(
    name = "audit",
    about = "Local zero-cloud telemetry auditor across Codex, Pi, Antigravity, Claude, Grok & Gemini CLI (strictly anonymized process friction only), plus optional --cross-contract DeFi callgraph & inter-procedural CEI audit"
)]
struct AuditCli {
    /// Optional target directory or contract file when `--cross-contract` is set (default: `.`)
    #[arg(default_value = "")]
    target: String,
    /// Optional explicit workspace path for `--cross-contract`
    #[arg(long, default_value = "")]
    path: String,
    #[arg(long, default_value = "")]
    home: String,
    #[arg(long, default_value_t = 50)]
    max_sessions: usize,
    #[arg(long)]
    compare: bool,
    /// Emit a strictly anonymized, zero-PII Maintainer Brief mapping top observed process bottlenecks directly to `ap` source modules
    #[arg(long)]
    maintainer: bool,
    /// Emit a 100% local, zero-telemetry token usage, prompt-cache hit-rate & estimated API-equivalent cost report across harnesses
    #[arg(long)]
    usage: bool,
    /// Bypass the memoized transcript cursor cache (`audit-cache.json`) and force a full cold rescan
    #[arg(long)]
    no_cache: bool,
    /// Run zero-dependency cross-contract callgraph & inter-procedural CEI reentrancy audit (Solidity/Vyper/Move/Anchor)
    #[arg(long)]
    cross_contract: bool,
    /// Optional contract/module/program filter when `--cross-contract` is set
    #[arg(long, default_value = "")]
    contract: String,
    /// Optional function/method symbol filter when `--cross-contract` is set
    #[arg(long, default_value = "")]
    symbol: String,
    /// Subgraph traversal depth when `--cross-contract` is filtered by `--contract`/`--symbol` (default: 4)
    #[arg(short = 'd', long, default_value_t = 4)]
    depth: usize,
    /// Only emit unguarded high-severity CEI findings in `--cross-contract` mode
    #[arg(long)]
    unguarded_only: bool,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct Counters {
    pub tool_calls: usize,
    pub file_reads: usize,
    pub redundant_same_file_rereads: usize,
    pub adhoc_inline_python: usize,
    pub shell_line_slice_read: usize,
    pub shell_broad_search: usize,
    pub shell_quoting_collision: usize,
    pub patch_target_mismatch: usize,
    pub encoding_utf8_crash: usize,
    pub import_syspath_error: usize,
    pub outputs_over_8kb: usize,
    pub output_truncation_spill: usize,
    pub identical_retry_loops: usize,
    pub heavy_thinking_turns: usize,
    pub dsml_tool_leaks: usize,
    pub serial_single_tool_turns: usize,
    pub shell_timeouts: usize,
    pub path_translation_errors: usize,
    pub kv_cache_cold_drops: usize,
    pub prompt_input_tokens: u64,
    pub prompt_cache_read_tokens: u64,
    #[serde(default)]
    pub prompt_cache_create_tokens: u64,
    #[serde(default)]
    pub prompt_output_tokens: u64,
    #[serde(default)]
    pub turns_with_usage: usize,
}

impl Counters {
    fn add(&mut self, o: &Counters) {
        self.tool_calls += o.tool_calls;
        self.file_reads += o.file_reads;
        self.redundant_same_file_rereads += o.redundant_same_file_rereads;
        self.adhoc_inline_python += o.adhoc_inline_python;
        self.shell_line_slice_read += o.shell_line_slice_read;
        self.shell_broad_search += o.shell_broad_search;
        self.shell_quoting_collision += o.shell_quoting_collision;
        self.patch_target_mismatch += o.patch_target_mismatch;
        self.encoding_utf8_crash += o.encoding_utf8_crash;
        self.import_syspath_error += o.import_syspath_error;
        self.outputs_over_8kb += o.outputs_over_8kb;
        self.output_truncation_spill += o.output_truncation_spill;
        self.identical_retry_loops += o.identical_retry_loops;
        self.heavy_thinking_turns += o.heavy_thinking_turns;
        self.dsml_tool_leaks += o.dsml_tool_leaks;
        self.serial_single_tool_turns += o.serial_single_tool_turns;
        self.shell_timeouts += o.shell_timeouts;
        self.path_translation_errors += o.path_translation_errors;
        self.kv_cache_cold_drops += o.kv_cache_cold_drops;
        self.prompt_input_tokens += o.prompt_input_tokens;
        self.prompt_cache_read_tokens += o.prompt_cache_read_tokens;
        self.prompt_cache_create_tokens += o.prompt_cache_create_tokens;
        self.prompt_output_tokens += o.prompt_output_tokens;
        self.turns_with_usage += o.turns_with_usage;
    }
}

#[derive(Debug, Default, Clone)]
struct SessionScan {
    counters: Counters,
    model_family: Option<&'static str>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AuditCacheEntry {
    size_bytes: u64,
    mtime_unix_secs: u64,
    mtime_subsec_nanos: u32,
    counters: Counters,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    model_family: Option<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct AuditCacheFile {
    schema_version: u32,
    #[serde(default)]
    entries: HashMap<String, AuditCacheEntry>,
}

fn canonical_allowlisted_family(raw: Option<&str>) -> Option<&'static str> {
    let s = raw?;
    MODEL_FAMILIES.iter().copied().find(|&f| f == s)
}

fn normalize_cache_path(path: &Path) -> String {
    let s = path.to_string_lossy().replace('\\', "/");
    if cfg!(windows) {
        s.to_ascii_lowercase()
    } else {
        s
    }
}

type FileStamp = (u64, u64, u32);

fn stamp_from_meta(meta: &fs::Metadata) -> FileStamp {
    let size = meta.len();
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .unwrap_or_default();
    (size, mtime.as_secs(), mtime.subsec_nanos())
}

fn audit_cache_path(home: &Path, explicit_home: bool) -> PathBuf {
    if !explicit_home {
        if let Some(ap_home) = std::env::var_os("AP_HOME") {
            let trimmed = ap_home.to_string_lossy();
            if !trimmed.trim().is_empty() {
                return PathBuf::from(trimmed.trim()).join("audit-cache.json");
            }
        }
    }
    home.join(".ap").join("audit-cache.json")
}

fn load_audit_cache(path: &Path) -> AuditCacheFile {
    let Ok(raw) = fs::read_to_string(path) else {
        return AuditCacheFile {
            schema_version: AUDIT_CACHE_SCHEMA_VERSION,
            entries: HashMap::new(),
        };
    };
    let Ok(parsed) = serde_json::from_str::<AuditCacheFile>(&raw) else {
        return AuditCacheFile {
            schema_version: AUDIT_CACHE_SCHEMA_VERSION,
            entries: HashMap::new(),
        };
    };
    if parsed.schema_version != AUDIT_CACHE_SCHEMA_VERSION {
        return AuditCacheFile {
            schema_version: AUDIT_CACHE_SCHEMA_VERSION,
            entries: HashMap::new(),
        };
    }
    parsed
}

fn save_audit_cache_atomic(path: &Path, cache: &AuditCacheFile) {
    if let Some(parent) = path.parent() {
        if fs::create_dir_all(parent).is_err() {
            return;
        }
    }
    let Ok(bytes) = serde_json::to_vec(cache) else {
        return;
    };
    let tmp = path.with_extension(format!("json.tmp.{}", std::process::id()));
    if fs::write(&tmp, bytes).is_err() {
        return;
    }
    if fs::rename(&tmp, path).is_err() {
        let _ = fs::remove_file(path);
        if fs::rename(&tmp, path).is_err() {
            let _ = fs::remove_file(&tmp);
        }
    }
}

/// Strictly map arbitrary raw model strings to an allowlisted public family name (never leaks custom/private endpoints).
pub fn classify_model_family(raw: &str) -> &'static str {
    let low = raw.trim().to_ascii_lowercase();
    if low.is_empty() {
        return "other";
    }
    if low.contains("deepseek") || low.contains("flash-auto") {
        return "deepseek";
    }
    if low.contains("claude")
        || low.contains("sonnet")
        || low.contains("opus")
        || low.contains("haiku")
    {
        return "claude";
    }
    if low.contains("gpt-")
        || low.starts_with("gpt")
        || low.contains("openai")
        || low.contains("codex")
        || low.starts_with("o1")
        || low.starts_with("o3")
        || low.starts_with("o4")
        || low.contains("/o1")
        || low.contains("/o3")
        || low.contains("/o4")
    {
        return "openai";
    }
    if low.contains("gemini") {
        return "gemini";
    }
    if low.contains("grok") {
        return "grok";
    }
    if low.contains("qwen") {
        return "qwen";
    }
    "other"
}

fn family_index(fam: &'static str) -> usize {
    MODEL_FAMILIES
        .iter()
        .position(|&x| x == fam)
        .unwrap_or(MODEL_FAMILIES.len() - 1)
}

fn record_model_hint(hist: &mut [usize; 7], raw: &str) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return;
    }
    let fam = classify_model_family(trimmed);
    hist[family_index(fam)] += 1;
}

fn pick_dominant_family(hist: &[usize; 7]) -> Option<&'static str> {
    let mut best_idx = None;
    let mut best_cnt = 0usize;
    for (idx, &cnt) in hist[..MODEL_FAMILIES.len() - 1].iter().enumerate() {
        if cnt > best_cnt {
            best_cnt = cnt;
            best_idx = Some(idx);
        }
    }
    if let Some(i) = best_idx {
        return Some(MODEL_FAMILIES[i]);
    }
    let other_idx = MODEL_FAMILIES.len() - 1;
    if hist[other_idx] > 0 {
        return Some("other");
    }
    None
}

fn cmd_regexes() -> &'static (Regex, Regex, Regex) {
    static RE: OnceLock<(Regex, Regex, Regex)> = OnceLock::new();
    RE.get_or_init(|| {
        let inline = Regex::new(r"(?s)\b(?:python(?:\.exe|3)?\s+-c|node(?:\.exe)?\s+-(?:e|-eval))\b|@['\x22]\s*\n.*import\s+").unwrap();
        let slice = Regex::new(r"\b(?:Get-Content|cat|head|tail|Select-Object\s+-(?:First|Last|Skip)|sed\s+-n)\b").unwrap();
        let search = Regex::new(r"\b(?:rg|grep|Select-String|Get-ChildItem|find\s+|findstr)\b").unwrap();
        (inline, slice, search)
    })
}

fn classify_cmd(cmd: &str, st: &mut Counters) {
    let (inline_re, slice_re, search_re) = cmd_regexes();
    if inline_re.is_match(cmd) {
        st.adhoc_inline_python += 1;
    }
    if slice_re.is_match(cmd) {
        st.shell_line_slice_read += 1;
    }
    if search_re.is_match(cmd) {
        st.shell_broad_search += 1;
    }
}

#[inline]
fn contains_ascii_ci(hay: &str, needle: &str) -> bool {
    let hb = hay.as_bytes();
    let nb = needle.as_bytes();
    if nb.is_empty() {
        return true;
    }
    if hb.len() < nb.len() {
        return false;
    }
    hb.windows(nb.len()).any(|w| w.eq_ignore_ascii_case(nb))
}

#[inline]
fn safe_head_slice(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

#[inline]
fn safe_tail_slice(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut start = s.len() - max_bytes;
    while start < s.len() && !s.is_char_boundary(start) {
        start += 1;
    }
    &s[start..]
}

fn classify_err(txt: &str, st: &mut Counters) {
    let (head, tail) = if txt.len() <= 8192 {
        (txt, "")
    } else {
        (safe_head_slice(txt, 4096), safe_tail_slice(txt, 4096))
    };
    let has = |k: &str| head.contains(k) || (!tail.is_empty() && tail.contains(k));
    let has_ci =
        |k: &str| contains_ascii_ci(head, k) || (!tail.is_empty() && contains_ascii_ci(tail, k));

    if [
        "ParserError",
        "Unexpected token",
        "The '&&' operator",
        "The '<' operator",
        "unterminated triple-quoted",
        "Script sandbox failed",
        "more: command not found",
        "dir: cannot access '/b'",
        "Get-NetTCPConnection: command not found",
    ]
    .iter()
    .any(|k| has(k))
    {
        st.shell_quoting_collision += 1;
    }
    if (has("Target") && (has("not found") || has("match")))
        || has("Failed to find expected lines")
        || (has_ci("apply_patch") && has_ci("error"))
    {
        st.patch_target_mismatch += 1;
    }
    if [
        "UnicodeDecodeError",
        "UnicodeEncodeError",
        "'gbk' codec",
        "'charmap' codec",
    ]
    .iter()
    .any(|k| has(k))
    {
        st.encoding_utf8_crash += 1;
    }
    if has("ModuleNotFoundError") || has("ImportError") || has("No module named pytest") {
        st.import_syspath_error += 1;
    }
    if [
        "truncated due to being too long",
        "output was truncated",
        "chars truncated",
    ]
    .iter()
    .any(|k| has(k))
    {
        st.output_truncation_spill += 1;
    }
    if has_ci("timed out") || has_ci("etimedout") || has_ci("deadline exceeded") {
        st.shell_timeouts += 1;
    }
    if ((has_ci("no such file") || has_ci("cannot find the path") || has_ci("filenotfounderror"))
        && (has_ci("/mnt/") || has_ci("unicodeescape")))
        || has("Program Files/Git/")
        || has("Program Files\\Git\\")
    {
        st.path_translation_errors += 1;
    }
}

fn for_each_bounded_line(file: File, max_parse_bytes: usize, cb: impl FnMut(&str, usize)) {
    for_each_bounded_line_with_cap(file, max_parse_bytes, MAX_FILE_TAIL_BYTES, cb);
}

fn for_each_bounded_line_with_cap(
    mut file: File,
    max_parse_bytes: usize,
    max_file_tail_bytes: u64,
    mut cb: impl FnMut(&str, usize),
) {
    let mut skipped_partial_head = false;
    if max_file_tail_bytes > 0 {
        if let Ok(meta) = file.metadata() {
            let len = meta.len();
            if len > max_file_tail_bytes {
                let offset = len - max_file_tail_bytes;
                if file.seek(SeekFrom::Start(offset)).is_ok() {
                    skipped_partial_head = true;
                }
            }
        }
    }
    let mut reader = BufReader::with_capacity(256 * 1024, file);
    let mut buf = Vec::with_capacity(16 * 1024);
    if skipped_partial_head {
        let _ = reader.read_until(b'\n', &mut buf);
    }
    loop {
        buf.clear();
        let Ok(n) = reader.read_until(b'\n', &mut buf) else {
            break;
        };
        if n == 0 {
            break;
        }
        while matches!(buf.last(), Some(b'\n' | b'\r')) {
            buf.pop();
        }
        let raw_len = buf.len();
        if raw_len <= max_parse_bytes {
            let s = String::from_utf8_lossy(&buf);
            cb(&s, raw_len);
        } else {
            let head_len = max_parse_bytes.min(raw_len);
            let head = String::from_utf8_lossy(&buf[..head_len]);
            let tail_start = raw_len.saturating_sub(16 * 1024).max(head_len);
            if tail_start < raw_len {
                let tail = String::from_utf8_lossy(&buf[tail_start..]);
                let mut bounded = String::with_capacity(head.len() + tail.len() + 1);
                bounded.push_str(&head);
                bounded.push('\n');
                bounded.push_str(&tail);
                cb(&bounded, raw_len);
            } else {
                cb(&head, raw_len);
            }
        }
    }
}

fn norm_cmd_key(s: &str) -> String {
    s.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(160)
        .collect()
}

fn track_sliding_loop(win: &mut VecDeque<String>, nk: String) -> bool {
    if nk.is_empty() {
        return false;
    }
    win.push_back(nk.clone());
    if win.len() > 6 {
        win.pop_front();
    }
    win.iter().filter(|x| x.as_str() == nk.as_str()).count() >= 3
}

fn scan_codex(f: &Path) -> SessionScan {
    let mut st = Counters::default();
    let mut hist = [0usize; 7];
    let Ok(file) = File::open(f) else {
        return SessionScan::default();
    };
    let mut recent: VecDeque<String> = VecDeque::with_capacity(7);
    let mut prev_prompt_tokens = 0u64;
    let mut saw_delta_usage = false;
    let mut best_total_snapshot: Option<(u64, u64, u64)> = None;
    let mut total_usage_events = 0usize;
    for_each_bounded_line(file, MAX_LINE_PARSE_BYTES, |line, raw_len| {
        if raw_len > MAX_LINE_PARSE_BYTES {
            if line.contains("_call_output\"") && raw_len >= 8192 {
                st.outputs_over_8kb += 1;
            }
            classify_err(line, &mut st);
            return;
        }
        if !line.contains("call")
            && !line.contains("\"model")
            && !line.contains("token_count")
            && !line.contains("\"usage\"")
        {
            return;
        }
        if line.contains("_call_output\"") {
            if raw_len >= 8192 {
                st.outputs_over_8kb += 1;
            }
            classify_err(line, &mut st);
            return;
        }
        let Ok(o) = serde_json::from_str::<Value>(line) else {
            return;
        };
        for m in [
            o["payload"]["model"].as_str(),
            o["model"].as_str(),
            o["payload"]["model_provider"].as_str(),
        ]
        .into_iter()
        .flatten()
        {
            record_model_hint(&mut hist, m);
        }
        let pt = o["payload"]["type"].as_str().unwrap_or("");
        if pt == "token_count" {
            let info = &o["payload"]["info"];
            if let Some(u) = info["last_token_usage"].as_object() {
                let raw_in = u.get("input_tokens").and_then(Value::as_u64).unwrap_or(0);
                let u_cr = u
                    .get("cached_input_tokens")
                    .and_then(Value::as_u64)
                    .unwrap_or(0)
                    .min(raw_in);
                let u_in = raw_in.saturating_sub(u_cr);
                let u_out = u.get("output_tokens").and_then(Value::as_u64).unwrap_or(0);
                if raw_in > 0 || u_out > 0 {
                    saw_delta_usage = true;
                    st.prompt_input_tokens = st.prompt_input_tokens.saturating_add(u_in);
                    st.prompt_cache_read_tokens = st.prompt_cache_read_tokens.saturating_add(u_cr);
                    st.prompt_output_tokens = st.prompt_output_tokens.saturating_add(u_out);
                    st.turns_with_usage += 1;
                    if raw_in >= 10_000
                        && prev_prompt_tokens >= 10_000
                        && (u_cr as f64 / raw_in as f64) < 0.45
                    {
                        st.kv_cache_cold_drops += 1;
                    }
                    if raw_in > 0 {
                        prev_prompt_tokens = raw_in;
                    }
                }
            } else if let Some(u) = info["total_token_usage"].as_object() {
                let raw_in = u.get("input_tokens").and_then(Value::as_u64).unwrap_or(0);
                let u_cr = u
                    .get("cached_input_tokens")
                    .and_then(Value::as_u64)
                    .unwrap_or(0)
                    .min(raw_in);
                let u_out = u.get("output_tokens").and_then(Value::as_u64).unwrap_or(0);
                let cand = (raw_in, u_out, u_cr);
                if raw_in > 0 || u_out > 0 {
                    let is_newer = best_total_snapshot.map(|prev| cand >= prev).unwrap_or(true);
                    if is_newer {
                        best_total_snapshot = Some(cand);
                        total_usage_events += 1;
                    }
                }
            }
        } else if let Some(u) = o["usage"].as_object() {
            let raw_in = u.get("input_tokens").and_then(Value::as_u64).unwrap_or(0);
            let u_cr = u
                .get("cached_input_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0)
                .min(raw_in);
            let u_in = raw_in.saturating_sub(u_cr);
            let u_out = u.get("output_tokens").and_then(Value::as_u64).unwrap_or(0);
            if raw_in > 0 || u_out > 0 {
                saw_delta_usage = true;
                st.prompt_input_tokens = st.prompt_input_tokens.saturating_add(u_in);
                st.prompt_cache_read_tokens = st.prompt_cache_read_tokens.saturating_add(u_cr);
                st.prompt_output_tokens = st.prompt_output_tokens.saturating_add(u_out);
                st.turns_with_usage += 1;
            }
        }
        if pt == "function_call" || pt == "custom_tool_call" {
            st.tool_calls += 1;
            let inp = o["payload"]["arguments"]
                .as_str()
                .or_else(|| o["payload"]["input"].as_str())
                .unwrap_or("");
            if track_sliding_loop(&mut recent, norm_cmd_key(inp)) {
                st.identical_retry_loops += 1;
            }
            classify_cmd(inp, &mut st);
        } else if pt == "function_call_output" || pt == "custom_tool_call_output" {
            let out_s = o["payload"]["output"].as_str().unwrap_or("");
            if out_s.len() >= 8192 {
                st.outputs_over_8kb += 1;
            }
            classify_err(out_s, &mut st);
        }
    });
    if !saw_delta_usage {
        if let Some((raw_in, u_out, u_cr)) = best_total_snapshot {
            let clamped_cr = u_cr.min(raw_in);
            st.prompt_input_tokens = st
                .prompt_input_tokens
                .saturating_add(raw_in.saturating_sub(clamped_cr));
            st.prompt_cache_read_tokens = st.prompt_cache_read_tokens.saturating_add(clamped_cr);
            st.prompt_output_tokens = st.prompt_output_tokens.saturating_add(u_out);
            st.turns_with_usage += total_usage_events;
        }
    }
    SessionScan {
        counters: st,
        model_family: pick_dominant_family(&hist),
    }
}

fn scan_agy(f: &Path) -> SessionScan {
    let mut st = Counters::default();
    let mut hist = [0usize; 7];
    let Ok(file) = File::open(f) else {
        return SessionScan::default();
    };
    let mut seen_reads: HashMap<String, usize> = HashMap::new();
    let mut recent: VecDeque<String> = VecDeque::with_capacity(7);
    let mut prev_prompt_tokens = 0u64;
    let mut serial_1tool_run = 0usize;
    let flush_serial = |run: &mut usize, out: &mut Counters| {
        if *run >= 3 {
            out.serial_single_tool_turns += *run;
        }
        *run = 0;
    };
    for_each_bounded_line(file, MAX_LINE_PARSE_BYTES, |line, raw_len| {
        if raw_len > MAX_LINE_PARSE_BYTES {
            if !line.contains("\"PLANNER_RESPONSE\"") {
                st.outputs_over_8kb += 1;
            }
            classify_err(line, &mut st);
            return;
        }
        if !line.contains("\"tool_calls\"")
            && !line.contains("\"model\"")
            && !line.contains("\"content\"")
            && !line.contains("\"input_tokens\"")
            && !line.contains("\"output_tokens\"")
            && !line.contains("\"USER_INPUT\"")
        {
            return;
        }
        let Ok(o) = serde_json::from_str::<Value>(line) else {
            return;
        };
        let step_type = o["type"].as_str().unwrap_or("");
        if step_type == "USER_INPUT" {
            flush_serial(&mut serial_1tool_run, &mut st);
            return;
        }
        if let Some(m) = o["model"].as_str() {
            record_model_hint(&mut hist, m);
        }
        let u_in = o["input_tokens"].as_u64().unwrap_or(0);
        let u_cr = o["cache_read_tokens"].as_u64().unwrap_or(0);
        let u_cw = o["cache_creation_tokens"]
            .as_u64()
            .or_else(|| o["cache_write_tokens"].as_u64())
            .unwrap_or(0);
        let u_out = o["output_tokens"].as_u64().unwrap_or(0);
        if u_in > 0 || u_cr > 0 || u_cw > 0 || u_out > 0 {
            st.prompt_input_tokens += u_in;
            st.prompt_cache_read_tokens += u_cr;
            st.prompt_cache_create_tokens += u_cw;
            st.prompt_output_tokens += u_out;
            st.turns_with_usage += 1;
            let prompt_tok = u_in + u_cr + u_cw;
            let status = o["status"].as_str().unwrap_or("");
            if step_type != "ERROR_MESSAGE" && !status.eq_ignore_ascii_case("error") {
                if prompt_tok >= 10_000
                    && prev_prompt_tokens >= 10_000
                    && (u_cr as f64 / prompt_tok as f64) < 0.45
                {
                    st.kv_cache_cold_drops += 1;
                }
                if prompt_tok > 0 {
                    prev_prompt_tokens = prompt_tok;
                }
            }
        }
        if let Some(th) = o["thinking"].as_str() {
            if th.len() >= 8000 {
                st.heavy_thinking_turns += 1;
            }
        }
        if let Some(c) = o["content"].as_str() {
            if step_type != "PLANNER_RESPONSE" && c.len() >= 8192 {
                st.outputs_over_8kb += 1;
            }
            classify_err(c, &mut st);
        }
        if let Some(tcs) = o["tool_calls"].as_array() {
            let mut turn_tool_calls = 0usize;
            for tc in tcs {
                turn_tool_calls += 1;
                st.tool_calls += 1;
                let nm = tc["name"]
                    .as_str()
                    .or_else(|| tc["tool_name"].as_str())
                    .unwrap_or("");
                let args = if let Some(s) = tc["args"].as_str().or_else(|| tc["arguments"].as_str())
                {
                    serde_json::from_str::<Value>(s).unwrap_or(Value::Null)
                } else if tc["args"].is_object() {
                    tc["args"].clone()
                } else {
                    tc["arguments"].clone()
                };
                if nm == "read_file" {
                    st.file_reads += 1;
                    if let Some(pk) = args["Path"].as_str().filter(|s| !s.is_empty()) {
                        let cnt = seen_reads.entry(pk.to_string()).or_insert(0);
                        *cnt += 1;
                        if *cnt >= 2 {
                            st.redundant_same_file_rereads += 1;
                        }
                    }
                } else if nm == "run_command" {
                    if let Some(cl) = args["CommandLine"].as_str() {
                        if track_sliding_loop(&mut recent, norm_cmd_key(cl)) {
                            st.identical_retry_loops += 1;
                        }
                        classify_cmd(cl, &mut st);
                    }
                }
            }
            if turn_tool_calls == 1 {
                serial_1tool_run += 1;
            } else {
                flush_serial(&mut serial_1tool_run, &mut st);
            }
        } else if step_type == "PLANNER_RESPONSE" {
            flush_serial(&mut serial_1tool_run, &mut st);
        }
    });
    flush_serial(&mut serial_1tool_run, &mut st);
    SessionScan {
        counters: st,
        model_family: pick_dominant_family(&hist),
    }
}

fn scan_claude(f: &Path) -> SessionScan {
    let mut st = Counters::default();
    let mut hist = [0usize; 7];
    let Ok(file) = File::open(f) else {
        return SessionScan::default();
    };
    let mut seen_reads: HashMap<String, usize> = HashMap::new();
    // Deduplicate streaming Claude assistant chunks that repeat the same `message.id`
    let mut msg_usage_order: Vec<String> = Vec::new();
    let mut msg_usage_by_id: HashMap<String, (u64, u64, u64, u64)> = HashMap::new();
    let mut unkeyed_turns: Vec<(u64, u64, u64, u64)> = Vec::new();
    for_each_bounded_line(file, MAX_LINE_PARSE_BYTES, |line, raw_len| {
        if raw_len > MAX_LINE_PARSE_BYTES {
            if line.contains("tool_result") && raw_len >= 8192 {
                st.outputs_over_8kb += 1;
            }
            classify_err(line, &mut st);
            return;
        }
        if !line.contains("tool_") && !line.contains("\"model\"") && !line.contains("\"usage\"") {
            return;
        }
        let Ok(o) = serde_json::from_str::<Value>(line) else {
            return;
        };
        if let Some(m) = o["message"]["model"]
            .as_str()
            .or_else(|| o["model"].as_str())
        {
            record_model_hint(&mut hist, m);
        }
        if let Some(u) = o["message"]["usage"]
            .as_object()
            .or_else(|| o["usage"].as_object())
        {
            let u_in = u.get("input_tokens").and_then(Value::as_u64).unwrap_or(0);
            let u_cr = u
                .get("cache_read_input_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let u_cw = u
                .get("cache_creation_input_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let u_out = u.get("output_tokens").and_then(Value::as_u64).unwrap_or(0);
            if u_in > 0 || u_cr > 0 || u_cw > 0 || u_out > 0 {
                if let Some(mid) = o["message"]["id"].as_str().filter(|s| !s.is_empty()) {
                    if let Some(prev) = msg_usage_by_id.get_mut(mid) {
                        prev.0 = prev.0.max(u_in);
                        prev.1 = prev.1.max(u_cr);
                        prev.2 = prev.2.max(u_cw);
                        prev.3 = prev.3.max(u_out);
                    } else {
                        msg_usage_order.push(mid.to_string());
                        msg_usage_by_id.insert(mid.to_string(), (u_in, u_cr, u_cw, u_out));
                    }
                } else {
                    unkeyed_turns.push((u_in, u_cr, u_cw, u_out));
                }
            }
        }
        if let Some(arr) = o["message"]["content"].as_array() {
            for blk in arr {
                match blk["type"].as_str().unwrap_or("") {
                    "tool_use" => {
                        st.tool_calls += 1;
                        let nm = blk["name"].as_str().unwrap_or("");
                        if nm == "Read" {
                            st.file_reads += 1;
                            if let Some(fp) =
                                blk["input"]["file_path"].as_str().filter(|s| !s.is_empty())
                            {
                                let cnt = seen_reads.entry(fp.to_string()).or_insert(0);
                                *cnt += 1;
                                if *cnt >= 2 {
                                    st.redundant_same_file_rereads += 1;
                                }
                            }
                        } else if nm == "Bash" {
                            if let Some(c) = blk["input"]["command"].as_str() {
                                classify_cmd(c, &mut st);
                            }
                        }
                    }
                    "tool_result" => {
                        let rc = serde_json::to_string(&blk["content"]).unwrap_or_default();
                        if rc.len() >= 8192 {
                            st.outputs_over_8kb += 1;
                        }
                        classify_err(&rc, &mut st);
                    }
                    _ => {}
                }
            }
        }
    });
    let mut prev_prompt_tokens = 0u64;
    for (u_in, u_cr, u_cw, u_out) in msg_usage_order
        .iter()
        .filter_map(|id| msg_usage_by_id.get(id).copied())
        .chain(unkeyed_turns)
    {
        st.prompt_input_tokens = st.prompt_input_tokens.saturating_add(u_in);
        st.prompt_cache_read_tokens = st.prompt_cache_read_tokens.saturating_add(u_cr);
        st.prompt_cache_create_tokens = st.prompt_cache_create_tokens.saturating_add(u_cw);
        st.prompt_output_tokens = st.prompt_output_tokens.saturating_add(u_out);
        st.turns_with_usage += 1;
        let prompt_tok = u_in.saturating_add(u_cr).saturating_add(u_cw);
        if prompt_tok >= 10_000
            && prev_prompt_tokens >= 10_000
            && (u_cr as f64 / prompt_tok as f64) < 0.45
        {
            st.kv_cache_cold_drops += 1;
        }
        if prompt_tok > 0 {
            prev_prompt_tokens = prompt_tok;
        }
    }
    SessionScan {
        counters: st,
        model_family: pick_dominant_family(&hist),
    }
}

fn scan_grok(f: &Path) -> SessionScan {
    let mut st = Counters::default();
    let mut hist = [0usize; 7];
    let Ok(file) = File::open(f) else {
        return SessionScan::default();
    };
    let mut seen_reads: HashMap<String, usize> = HashMap::new();
    for_each_bounded_line(file, MAX_LINE_PARSE_BYTES, |line, raw_len| {
        if raw_len > MAX_LINE_PARSE_BYTES {
            if line.contains("\"tool_call_update\"") && raw_len >= 8192 {
                st.outputs_over_8kb += 1;
            }
            classify_err(line, &mut st);
            return;
        }
        if !line.contains("tool_call") && !line.contains("\"model\"") {
            return;
        }
        if line.contains("\"tool_call_update\"") {
            if line.contains("\"completed\"") || line.contains("\"failed\"") {
                if raw_len >= 8192 {
                    st.outputs_over_8kb += 1;
                }
                classify_err(line, &mut st);
            }
            return;
        }
        let Ok(o) = serde_json::from_str::<Value>(line) else {
            return;
        };
        if let Some(m) = o["model"]
            .as_str()
            .or_else(|| o["params"]["model"].as_str())
        {
            record_model_hint(&mut hist, m);
        }
        let upd = &o["params"]["update"];
        match upd["sessionUpdate"].as_str().unwrap_or("") {
            "tool_call" => {
                st.tool_calls += 1;
                let nm = upd["title"].as_str().unwrap_or("");
                if nm == "read_file" {
                    st.file_reads += 1;
                    let fp = upd["rawInput"]["file_path"]
                        .as_str()
                        .or_else(|| upd["rawInput"]["path"].as_str())
                        .unwrap_or("");
                    if !fp.is_empty() {
                        let cnt = seen_reads.entry(fp.to_string()).or_insert(0);
                        *cnt += 1;
                        if *cnt >= 2 {
                            st.redundant_same_file_rereads += 1;
                        }
                    }
                } else if nm == "run_terminal_command" {
                    if let Some(c) = upd["rawInput"]["command"].as_str() {
                        classify_cmd(c, &mut st);
                    }
                }
            }
            "tool_call_update" => {
                let status = upd["status"].as_str().unwrap_or("");
                if status == "completed" || status == "failed" {
                    let raw_out = serde_json::to_string(&upd["rawOutput"]).unwrap_or_default();
                    if raw_out.len() >= 8192 {
                        st.outputs_over_8kb += 1;
                    }
                    classify_err(&raw_out, &mut st);
                }
            }
            _ => {}
        }
    });
    SessionScan {
        counters: st,
        model_family: pick_dominant_family(&hist),
    }
}

fn scan_pi(f: &Path) -> SessionScan {
    let mut st = Counters::default();
    let mut hist = [0usize; 7];
    let Ok(file) = File::open(f) else {
        return SessionScan::default();
    };
    let mut seen_reads: HashMap<String, usize> = HashMap::new();
    let mut recent: VecDeque<String> = VecDeque::with_capacity(7);
    let mut prev_prompt_tokens = 0u64;
    let mut serial_1tool_run = 0usize;
    let flush_serial = |run: &mut usize, out: &mut Counters| {
        if *run >= 3 {
            out.serial_single_tool_turns += *run;
        }
        *run = 0;
    };
    for_each_bounded_line(file, MAX_LINE_PARSE_BYTES, |line, raw_len| {
        if raw_len > MAX_LINE_PARSE_BYTES {
            if line.contains("\"toolResult\"") && raw_len >= 8192 {
                st.outputs_over_8kb += 1;
            }
            classify_err(line, &mut st);
            return;
        }
        if !line.contains("\"message\"") && !line.contains("\"model_change\"") {
            return;
        }
        if line.contains("\"toolResult\"") && raw_len <= MAX_LINE_PARSE_BYTES {
            if raw_len >= 8192 {
                st.outputs_over_8kb += 1;
            }
            classify_err(line, &mut st);
            return;
        }
        let Ok(o) = serde_json::from_str::<Value>(line) else {
            return;
        };
        let top_type = o["type"].as_str().unwrap_or("");
        if top_type == "model_change" {
            for m in [
                o["modelId"].as_str(),
                o["provider"].as_str(),
                o["model"].as_str(),
            ]
            .into_iter()
            .flatten()
            {
                record_model_hint(&mut hist, m);
            }
            return;
        }
        if top_type != "message" {
            return;
        }
        let msg = &o["message"];
        match msg["role"].as_str().unwrap_or("") {
            "user" => {
                flush_serial(&mut serial_1tool_run, &mut st);
            }
            "assistant" => {
                for m in [msg["model"].as_str(), msg["provider"].as_str()]
                    .into_iter()
                    .flatten()
                {
                    record_model_hint(&mut hist, m);
                }
                let stop_reason = msg["stopReason"].as_str().unwrap_or("");
                if let Some(u) = msg["usage"].as_object() {
                    let u_in = u.get("input").and_then(Value::as_u64).unwrap_or(0);
                    let u_cr = u.get("cacheRead").and_then(Value::as_u64).unwrap_or(0);
                    let u_cw = u.get("cacheWrite").and_then(Value::as_u64).unwrap_or(0);
                    let u_out = u.get("output").and_then(Value::as_u64).unwrap_or(0);
                    if u_in > 0 || u_cr > 0 || u_cw > 0 || u_out > 0 {
                        st.prompt_input_tokens = st.prompt_input_tokens.saturating_add(u_in);
                        st.prompt_cache_read_tokens =
                            st.prompt_cache_read_tokens.saturating_add(u_cr);
                        st.prompt_cache_create_tokens =
                            st.prompt_cache_create_tokens.saturating_add(u_cw);
                        st.prompt_output_tokens = st.prompt_output_tokens.saturating_add(u_out);
                        st.turns_with_usage += 1;
                        let prompt_tok = u_in.saturating_add(u_cr).saturating_add(u_cw);
                        if stop_reason != "error" && stop_reason != "aborted" {
                            if prompt_tok >= 10_000
                                && prev_prompt_tokens >= 10_000
                                && (u_cr as f64 / prompt_tok as f64) < 0.45
                            {
                                st.kv_cache_cold_drops += 1;
                            }
                            if prompt_tok > 0 {
                                prev_prompt_tokens = prompt_tok;
                            }
                        }
                    }
                }
                if let Some(arr) = msg["content"].as_array() {
                    let mut turn_thinking_chars = 0usize;
                    let mut has_dsml_leak = false;
                    let mut turn_tool_calls = 0usize;
                    for blk in arr {
                        let bt = blk["type"].as_str().unwrap_or("");
                        if bt == "thinking" {
                            turn_thinking_chars +=
                                blk["thinking"].as_str().map(str::len).unwrap_or(0);
                            continue;
                        }
                        if bt == "text" {
                            let tx = blk["text"].as_str().unwrap_or("");
                            if tx.contains("DSML") && tx.contains("invoke") {
                                has_dsml_leak = true;
                            }
                            continue;
                        }
                        if bt != "toolCall" && bt != "tool_use" {
                            continue;
                        }
                        turn_tool_calls += 1;
                        st.tool_calls += 1;
                        let nm = blk["name"].as_str().unwrap_or("");
                        let args = &blk["arguments"];
                        if nm == "read" {
                            st.file_reads += 1;
                            let fp = args["path"]
                                .as_str()
                                .or_else(|| args["file_path"].as_str())
                                .unwrap_or("");
                            if !fp.is_empty() {
                                let cnt = seen_reads.entry(fp.to_string()).or_insert(0);
                                *cnt += 1;
                                if *cnt >= 2 {
                                    st.redundant_same_file_rereads += 1;
                                }
                            }
                        } else if nm == "bash" || nm == "powershell" {
                            let cmd_s = args["command"].as_str().unwrap_or("");
                            if track_sliding_loop(&mut recent, norm_cmd_key(cmd_s)) {
                                st.identical_retry_loops += 1;
                            }
                            classify_cmd(cmd_s, &mut st);
                        }
                    }
                    if turn_tool_calls == 1 {
                        serial_1tool_run += 1;
                    } else {
                        flush_serial(&mut serial_1tool_run, &mut st);
                    }
                    if turn_thinking_chars >= 8000 {
                        st.heavy_thinking_turns += 1;
                    }
                    if has_dsml_leak {
                        st.dsml_tool_leaks += 1;
                    }
                }
            }
            "toolResult" => {
                let joined = serde_json::to_string(&msg["content"]).unwrap_or_default();
                if joined.len() >= 8192 {
                    st.outputs_over_8kb += 1;
                }
                classify_err(&joined, &mut st);
            }
            _ => {}
        }
    });
    flush_serial(&mut serial_1tool_run, &mut st);
    SessionScan {
        counters: st,
        model_family: pick_dominant_family(&hist),
    }
}

fn collect_matching_files(
    root: &Path,
    suffix_or_name: &str,
    prefix_opt: Option<&str>,
) -> Vec<(PathBuf, FileStamp)> {
    let mut found: Vec<(u64, u32, u64, PathBuf)> = Vec::new();
    if !root.is_dir() {
        return Vec::new();
    }

    // Fast-path for Antigravity CLI brain layout: `<brain>/<conv>/.system_generated/logs/transcript.jsonl`
    // Avoids walking tens of thousands of media/browser_sandbox/step artifacts.
    if suffix_or_name == "transcript.jsonl" && prefix_opt.is_none() {
        if let Ok(rd) = fs::read_dir(root) {
            for entry in rd.flatten() {
                let Ok(ft) = entry.file_type() else {
                    continue;
                };
                if ft.is_symlink() || !ft.is_dir() {
                    continue;
                }
                let conv_dir = entry.path();
                for cand in [
                    conv_dir
                        .join(".system_generated")
                        .join("logs")
                        .join("transcript.jsonl"),
                    conv_dir.join("transcript.jsonl"),
                ] {
                    if let Ok(meta) = fs::metadata(&cand) {
                        if meta.is_file() {
                            let (sz, secs, nanos) = stamp_from_meta(&meta);
                            found.push((secs, nanos, sz, cand));
                            break;
                        }
                    }
                }
            }
        }
        found.sort_by_key(|a| std::cmp::Reverse((a.0, a.1)));
        return found
            .into_iter()
            .map(|(secs, nanos, sz, p)| (p, (sz, secs, nanos)))
            .collect();
    }

    fn walk(
        d: &Path,
        depth: usize,
        suf: &str,
        pref: Option<&str>,
        out: &mut Vec<(u64, u32, u64, PathBuf)>,
    ) {
        if depth > 4 {
            return;
        }
        let Ok(rd) = fs::read_dir(d) else { return };
        let mut subdirs: Vec<PathBuf> = Vec::new();
        let mut matched_exact_here = false;
        for entry in rd.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                let os_nm = entry.file_name();
                let dname = os_nm.to_string_lossy();
                if matches!(
                    dname.as_ref(),
                    "scratch"
                        | "node_modules"
                        | ".git"
                        | "target"
                        | "tasks"
                        | "steps"
                        | ".user_uploaded"
                        | "browser"
                        | "browser_sandbox"
                        | "media"
                        | "blobs"
                        | "cache"
                        | "tool-results"
                        | "file-history"
                        | "checkpoints"
                        | "artifacts"
                        | "subagents"
                ) {
                    continue;
                }
                subdirs.push(entry.path());
            } else if ft.is_file() {
                let os_nm = entry.file_name();
                let nm = os_nm.to_string_lossy();
                let ok_name = if suf.starts_with('.') {
                    nm.ends_with(suf)
                } else {
                    nm == suf
                };
                let ok_pref = pref.map(|pr| nm.starts_with(pr)).unwrap_or(true);
                if ok_name && ok_pref {
                    if !suf.starts_with('.') {
                        matched_exact_here = true;
                    }
                    let (sz, secs, nanos) = entry
                        .metadata()
                        .map(|m| stamp_from_meta(&m))
                        .unwrap_or((0, 0, 0));
                    out.push((secs, nanos, sz, entry.path()));
                }
            }
        }
        // When looking for a per-session exact filename (e.g. `updates.jsonl`) and found in `d`,
        // skip descending into `d`'s nested tool-output/cache child directories.
        if !matched_exact_here {
            for sub in subdirs {
                walk(&sub, depth + 1, suf, pref, out);
            }
        }
    }

    walk(root, 0, suffix_or_name, prefix_opt, &mut found);
    found.sort_by_key(|a| std::cmp::Reverse((a.0, a.1)));
    found
        .into_iter()
        .map(|(secs, nanos, sz, p)| (p, (sz, secs, nanos)))
        .collect()
}

fn compute_half_comparison(per_session: &[Counters]) -> Option<Value> {
    if per_session.len() < 2 {
        return None;
    }
    let mid = per_session.len() / 2;
    let recent = &per_session[..mid];
    let older = &per_session[mid..];

    let rates = |bucket: &[Counters]| -> [f64; 5] {
        let cnt = bucket.len().max(1) as f64;
        let mut agg = Counters::default();
        for c in bucket {
            agg.add(c);
        }
        let crashes = agg.shell_quoting_collision
            + agg.patch_target_mismatch
            + agg.encoding_utf8_crash
            + agg.import_syspath_error;
        let r2 = |v: usize| ((v as f64 / cnt) * 100.0).round() / 100.0;
        [
            r2(agg.tool_calls),
            r2(agg.redundant_same_file_rereads),
            r2(agg.adhoc_inline_python),
            r2(crashes),
            r2(agg.outputs_over_8kb + agg.output_truncation_spill),
        ]
    };

    let ov = rates(older);
    let nv = rates(recent);
    let keys = [
        "calls_per_session",
        "rereads_per_session",
        "inline_py_per_session",
        "crashes_per_session",
        "spills_over_8kb_per_session",
    ];
    let mut old_obj = serde_json::Map::new();
    let mut new_obj = serde_json::Map::new();
    let mut delta_obj = serde_json::Map::new();
    old_obj.insert("sessions".into(), json!(older.len()));
    new_obj.insert("sessions".into(), json!(recent.len()));
    for (i, k) in keys.iter().enumerate() {
        old_obj.insert((*k).into(), json!(ov[i]));
        new_obj.insert((*k).into(), json!(nv[i]));
        let d_str = if ov[i] > 0.0 {
            let pct = ((nv[i] - ov[i]) / ov[i]) * 100.0;
            format!("{} -> {} ({:+.1}%)", ov[i], nv[i], pct)
        } else {
            format!("{} -> {}", ov[i], nv[i])
        };
        delta_obj.insert((*k).into(), json!(d_str));
    }
    Some(json!({
        "older_half": old_obj,
        "recent_half": new_obj,
        "delta": delta_obj,
    }))
}

pub fn default_home_dir() -> PathBuf {
    std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("."))
}

fn scan_gemini(f: &Path) -> SessionScan {
    let mut st = Counters::default();
    let mut hist = [0usize; 7];
    let Ok(raw) = fs::read_to_string(f) else {
        return SessionScan::default();
    };
    if raw.len() > 25_000_000 {
        return SessionScan::default();
    }
    let Ok(v) = serde_json::from_str::<Value>(&raw) else {
        return SessionScan::default();
    };
    if let Some(m) = v["model"].as_str() {
        record_model_hint(&mut hist, m);
    }
    let Some(msgs) = v.get("messages").and_then(Value::as_array) else {
        return SessionScan {
            counters: st,
            model_family: pick_dominant_family(&hist),
        };
    };
    let mut seen_reads: HashMap<String, usize> = HashMap::new();
    let mut prev_prompt_tokens = 0u64;
    for m in msgs {
        if let Some(mm) = m.get("model").and_then(Value::as_str) {
            record_model_hint(&mut hist, mm);
        }
        if let Some(tok) = m.get("tokens").and_then(Value::as_object) {
            let raw_in = tok.get("input").and_then(Value::as_u64).unwrap_or(0);
            let u_cr = tok
                .get("cached")
                .and_then(Value::as_u64)
                .unwrap_or(0)
                .min(raw_in);
            let u_in = raw_in.saturating_sub(u_cr);
            let u_out = tok.get("output").and_then(Value::as_u64).unwrap_or(0);
            if raw_in > 0 || u_out > 0 {
                st.prompt_input_tokens += u_in;
                st.prompt_cache_read_tokens += u_cr;
                st.prompt_output_tokens += u_out;
                st.turns_with_usage += 1;
                if raw_in >= 10_000
                    && prev_prompt_tokens >= 10_000
                    && (u_cr as f64 / raw_in as f64) < 0.45
                {
                    st.kv_cache_cold_drops += 1;
                }
                if raw_in > 0 {
                    prev_prompt_tokens = raw_in;
                }
            }
        }
        if let Some(tcs) = m.get("toolCalls").and_then(Value::as_array) {
            for tc in tcs {
                st.tool_calls += 1;
                let nm = tc.get("name").and_then(Value::as_str).unwrap_or("");
                let args = &tc["args"];
                if nm == "read_file" || nm == "read_many_files" {
                    st.file_reads += 1;
                    if let Some(fp) = args["absolute_path"]
                        .as_str()
                        .or_else(|| args["path"].as_str())
                        .filter(|s| !s.is_empty())
                    {
                        let cnt = seen_reads.entry(fp.to_string()).or_insert(0);
                        *cnt += 1;
                        if *cnt >= 2 {
                            st.redundant_same_file_rereads += 1;
                        }
                    }
                } else if nm == "run_shell_command" {
                    if let Some(c) = args["command"].as_str() {
                        classify_cmd(c, &mut st);
                    }
                }
                if let Some(res) = tc.get("result") {
                    let rs = serde_json::to_string(res).unwrap_or_default();
                    if rs.len() >= 8192 {
                        st.outputs_over_8kb += 1;
                    }
                    classify_err(&rs, &mut st);
                }
            }
        }
    }
    SessionScan {
        counters: st,
        model_family: pick_dominant_family(&hist),
    }
}

pub fn build_maintainer_targets(totals: &Counters) -> Vec<Value> {
    let mut items: Vec<(usize, Value)> = Vec::new();
    let mut push_if = |count: usize, id: &str, summary: &str, files: &[&str], focus: &str| {
        if count > 0 {
            items.push((
                count,
                json!({
                    "bottleneck_id": id,
                    "count": count,
                    "summary": summary,
                    "target_files": files,
                    "optimization_focus": focus,
                }),
            ));
        }
    };
    push_if(
        totals.shell_quoting_collision + totals.encoding_utf8_crash + totals.path_translation_errors,
        "shell_os_friction",
        "Shell quoting collisions, UTF-8/GBK crashes, or cross-OS path translation failures",
        &["src/exec.rs", "assets/zz-ap-accelerator.ts"],
        "Expand pre-execution command auto-healing, quote/backslash normalization, and UTF-8 locking without breaking destructive-command boundaries",
    );
    push_if(
        totals.adhoc_inline_python + totals.import_syspath_error,
        "adhoc_inline_scripts",
        "Ad-hoc inline python -c / node -e scripts or missing-package ImportErrors",
        &["src/read.rs", "src/query.rs", "crates/ap-probe/src/"],
        "Identify recurring one-off script patterns (file formats, HTTP/JSON/binary/log parsing) and promote them into zero-dependency native Rust subcommands",
    );
    push_if(
        totals.redundant_same_file_rereads + totals.shell_line_slice_read,
        "blind_reading_and_rereads",
        "Redundant same-file re-reads or manual head/tail/sed line-slice paging",
        &["src/read.rs", "crates/ap-atlas/src/lib.rs", "crates/ap-splice/src/lib.rs"],
        "Improve AST symbol outlines, batch read ergonomics, and truncated-file structural TOC hints",
    );
    push_if(
        totals.patch_target_mismatch,
        "edit_patch_mismatch",
        "Edit/patch target mismatches causing retry round-trips",
        &["crates/ap-splice/src/lib.rs", "assets/zz-ap-accelerator.ts"],
        "Tighten fuzzy anchor recovery (indentation/blank-line/hashline tolerance) and closest-window diagnostics",
    );
    push_if(
        totals.outputs_over_8kb + totals.output_truncation_spill,
        "context_log_bloat",
        "Oversized (>8 KB) tool outputs or truncation spills flooding working memory",
        &["crates/ap-sieve/src/lib.rs", "src/exec.rs"],
        "Improve deterministic semantic digesting for noisy CLI/compiler/test/JSON logs while preserving lossless FTS5 peek",
    );
    push_if(
        totals.shell_broad_search + totals.shell_timeouts,
        "slow_search_and_timeouts",
        "Broad shell searches or command timeouts stalling agent loops",
        &["src/search.rs", "src/exec.rs", "crates/ap-atlas/src/lib.rs"],
        "Accelerate multi-pattern/archive search, prune noisy vendor/cache dirs, and cap unbounded read-only probes",
    );
    push_if(
        totals.identical_retry_loops,
        "retry_doom_loops",
        "Identical failing command retry loops without strategy change",
        &["crates/ap-guard/src/lib.rs", "crates/ap-baton/src/lib.rs"],
        "Strengthen deterministic loop-breakers and cross-turn dead-end recording",
    );
    push_if(
        totals.heavy_thinking_turns
            + totals.dsml_tool_leaks
            + totals.serial_single_tool_turns
            + totals.kv_cache_cold_drops,
        "reasoning_and_cache_friction",
        "Heavy-thinking churn, DSML tool leaks, serial 1-tool loops, or KV-cache cold drops",
        &["src/pi_patch.rs", "assets/zz-ap-accelerator.ts", "src/profile.rs"],
        "Refine Pi runtime patches, KV-cache prefix stability, model-tier profiles, parallel tool batching hints, and tool-name self-healing",
    );
    items.sort_by_key(|a| std::cmp::Reverse(a.0));
    items.into_iter().map(|(_, v)| v).collect()
}

pub fn build_adapter_recommendations(
    harnesses: &serde_json::Map<String, Value>,
    model_families: &serde_json::Map<String, Value>,
    totals: &Counters,
) -> Vec<Value> {
    let mut recs = Vec::new();
    let core_friction = totals.adhoc_inline_python
        + totals.shell_quoting_collision
        + totals.redundant_same_file_rereads
        + totals.outputs_over_8kb;
    if core_friction > 0 || !harnesses.is_empty() {
        recs.push(json!({
            "layer": "Layer 1: Universal Core",
            "target": "all_harnesses",
            "command": "ap init",
            "reason": format!(
                "{} ad-hoc scripts, {} shell/quoting crashes, {} redundant re-reads, {} >8KB log spills benefit across all hosts via `ap read/search/query/splice/exec`",
                totals.adhoc_inline_python,
                totals.shell_quoting_collision,
                totals.redundant_same_file_rereads,
                totals.outputs_over_8kb
            ),
        }));
    }
    if harnesses.contains_key("pi_cli")
        && (totals.heavy_thinking_turns
            + totals.dsml_tool_leaks
            + totals.kv_cache_cold_drops
            + totals.outputs_over_8kb
            > 0)
    {
        recs.push(json!({
            "layer": "Layer 3: Pi x DeepSeek/Long-Ctx Adapter",
            "target": "pi_cli",
            "command": "ap init -a pi --with-hooks && ap pi patch && ap profile set --model deepseek",
            "reason": format!(
                "Pi runtime patches (incl. template-literal-safe codemode shim), KV-cache warming, DSML recovery ({} leaks) & 12KB fast auto-sieve",
                totals.dsml_tool_leaks
            ),
        }));
    } else if model_families.contains_key("deepseek") {
        recs.push(json!({
            "layer": "Layer 3: DeepSeek Model Profile",
            "target": "deepseek",
            "command": "ap profile set --model deepseek --apply",
            "reason": "Configures 45s KV-cache-safe sleep clamp, 12KB auto-sieve threshold, 210k masking high-water, and DSML recovery",
        }));
    }
    let has_non_codemode_cli = [
        "codex_cli",
        "claude_code",
        "gemini_cli",
        "grok_cli",
        "antigravity_cli",
    ]
    .iter()
    .any(|k| {
        harnesses
            .get(*k)
            .and_then(|v| v.get("tool_calls"))
            .and_then(Value::as_u64)
            .unwrap_or(0)
            > 0
    });
    if has_non_codemode_cli {
        recs.push(json!({
            "layer": "Layer 3: Non-Codemode CLI MCP Profile",
            "target": "cli_harnesses",
            "command": "ap profile set --mcp-profile core --apply",
            "reason": "Wires native TOML/JSON MCP (`--mcp-profile core`: 8 everyday tools + `ap_discover`/`ap_call`, or `deferred` for ~94% fewer schema tokens) + <5ms PostToolUse AST checks across Codex, Claude Code, Grok, Gemini CLI & Antigravity",
        }));
    }
    recs
}

#[derive(Default)]
struct ModelFamilyAgg {
    sessions: usize,
    tool_calls: usize,
    kv_cache_cold_drops: usize,
    dsml_tool_leaks: usize,
    outputs_over_8kb: usize,
    adhoc_inline_python: usize,
    shell_quoting_collision: usize,
    prompt_input_tokens: u64,
    prompt_cache_read_tokens: u64,
    prompt_cache_create_tokens: u64,
    prompt_output_tokens: u64,
    turns_with_usage: usize,
    est_api_equiv_usd: f64,
    cache_savings_usd: f64,
}

/// Reference API-equivalent USD rates per 1M tokens `(input, cache_read, cache_create, output)`
/// keyed strictly by allowlisted model family (zero vendor lock-in, offline approximation only).
fn reference_family_rates_per_mtok(family: &str) -> (f64, f64, f64, f64) {
    match family {
        "claude" => (3.0, 0.30, 3.75, 15.0),
        "openai" => (2.5, 0.25, 2.50, 10.0),
        "gemini" => (1.25, 0.125, 1.25, 10.0),
        "deepseek" => (0.28, 0.028, 0.28, 0.42),
        "grok" => (3.0, 0.75, 3.0, 15.0),
        "qwen" => (0.80, 0.08, 0.80, 2.40),
        _ => (2.0, 0.20, 2.0, 8.0),
    }
}

fn estimate_session_usage_usd(family: &str, c: &Counters) -> (f64, f64) {
    let (r_in, r_cr, r_cw, r_out) = reference_family_rates_per_mtok(family);
    let m = 1_000_000.0;
    let est = (c.prompt_input_tokens as f64 * r_in
        + c.prompt_cache_read_tokens as f64 * r_cr
        + c.prompt_cache_create_tokens as f64 * r_cw
        + c.prompt_output_tokens as f64 * r_out)
        / m;
    let saved = (c.prompt_cache_read_tokens as f64 * (r_in - r_cr).max(0.0)) / m;
    (est, saved)
}

fn round_usd(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

fn calc_cache_hit_pct(uncached_in: u64, cache_read: u64, cache_create: u64) -> f64 {
    let denom = uncached_in
        .saturating_add(cache_read)
        .saturating_add(cache_create);
    if denom == 0 {
        0.0
    } else {
        let clamped = cache_read.min(denom);
        (((clamped as f64 / denom as f64) * 1000.0).round() / 10.0).clamp(0.0, 100.0)
    }
}

pub fn audit_home(home: &Path, max_per_harness: usize, compare: bool) -> Value {
    audit_home_ex(home, max_per_harness, compare, false, true)
}

pub fn audit_home_ex(
    home: &Path,
    max_per_harness: usize,
    compare: bool,
    no_cache: bool,
    explicit_home: bool,
) -> Value {
    let t0 = Instant::now();
    type AuditSpec<'a> = (
        &'a str,
        PathBuf,
        &'a str,
        Option<&'a str>,
        fn(&Path) -> SessionScan,
    );
    let specs: [AuditSpec; 7] = [
        (
            "codex_cli",
            home.join(".codex").join("sessions"),
            ".jsonl",
            Some("rollout-"),
            scan_codex,
        ),
        (
            "pi_cli",
            home.join(".pi").join("agent").join("sessions"),
            ".jsonl",
            None,
            scan_pi,
        ),
        (
            "antigravity_cli",
            home.join(".gemini").join("antigravity-cli").join("brain"),
            "transcript.jsonl",
            None,
            scan_agy,
        ),
        (
            "antigravity_desktop",
            home.join(".gemini").join("antigravity").join("brain"),
            "transcript.jsonl",
            None,
            scan_agy,
        ),
        (
            "claude_code",
            home.join(".claude").join("projects"),
            ".jsonl",
            None,
            scan_claude,
        ),
        (
            "grok_cli",
            home.join(".grok").join("sessions"),
            "updates.jsonl",
            None,
            scan_grok,
        ),
        (
            "gemini_cli",
            home.join(".gemini").join("tmp"),
            ".json",
            Some("session-"),
            scan_gemini,
        ),
    ];

    struct ScanJob {
        harness_idx: usize,
        file_idx: usize,
        path: PathBuf,
        cache_key: String,
        stamp: Option<(u64, u64, u32)>,
        scanner: fn(&Path) -> SessionScan,
    }

    let cache_path = audit_cache_path(home, explicit_home);
    let mut cache = if no_cache {
        AuditCacheFile {
            schema_version: AUDIT_CACHE_SCHEMA_VERSION,
            entries: HashMap::new(),
        }
    } else {
        load_audit_cache(&cache_path)
    };

    let mut per_harness_files: [Vec<(PathBuf, FileStamp)>; 7] = Default::default();
    let mut per_harness_counts = [0usize; 7];
    std::thread::scope(|s| {
        let handles: Vec<_> = specs
            .iter()
            .map(|(_, hdir, suf, pref, _)| {
                s.spawn(move || {
                    let mut files = collect_matching_files(hdir, suf, *pref);
                    files.truncate(max_per_harness);
                    files
                })
            })
            .collect();
        for (h_idx, handle) in handles.into_iter().enumerate() {
            let files = handle.join().unwrap_or_default();
            per_harness_counts[h_idx] = files.len();
            per_harness_files[h_idx] = files;
        }
    });

    let mut per_harness_scans: [Vec<Option<SessionScan>>; 7] =
        std::array::from_fn(|i| vec![None; per_harness_counts[i]]);
    let mut jobs: Vec<ScanJob> = Vec::new();
    let mut cache_hits = 0usize;
    let mut cache_misses = 0usize;

    for (h_idx, (_, _, _, _, scanner)) in specs.iter().enumerate() {
        for (f_idx, (path, stamp_val)) in per_harness_files[h_idx].iter().enumerate() {
            let cache_key = format!("{h_idx}:{}", normalize_cache_path(path));
            let stamp = Some(*stamp_val);
            if !no_cache {
                if let Some(entry) = cache.entries.get(&cache_key) {
                    if entry.size_bytes == stamp_val.0
                        && entry.mtime_unix_secs == stamp_val.1
                        && entry.mtime_subsec_nanos == stamp_val.2
                    {
                        per_harness_scans[h_idx][f_idx] = Some(SessionScan {
                            counters: entry.counters.clone(),
                            model_family: canonical_allowlisted_family(
                                entry.model_family.as_deref(),
                            ),
                        });
                        cache_hits += 1;
                        continue;
                    }
                }
            }
            cache_misses += 1;
            jobs.push(ScanJob {
                harness_idx: h_idx,
                file_idx: f_idx,
                path: path.clone(),
                cache_key,
                stamp,
                scanner: *scanner,
            });
        }
    }

    let new_cache_entries: Mutex<Vec<(String, AuditCacheEntry)>> = Mutex::new(Vec::new());
    if !jobs.is_empty() {
        let next_idx = AtomicUsize::new(0);
        let workers = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .clamp(1, 8)
            .min(jobs.len());
        let results_lock = Mutex::new(&mut per_harness_scans);
        std::thread::scope(|s| {
            for _ in 0..workers {
                s.spawn(|| loop {
                    let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                    if idx >= jobs.len() {
                        break;
                    }
                    let job = &jobs[idx];
                    let scan = (job.scanner)(&job.path);
                    if !no_cache {
                        if let Some((size_bytes, mtime_unix_secs, mtime_subsec_nanos)) = job.stamp {
                            let entry = AuditCacheEntry {
                                size_bytes,
                                mtime_unix_secs,
                                mtime_subsec_nanos,
                                counters: scan.counters.clone(),
                                model_family: scan.model_family.map(str::to_string),
                            };
                            new_cache_entries
                                .lock()
                                .unwrap()
                                .push((job.cache_key.clone(), entry));
                        }
                    }
                    let mut guard = results_lock.lock().unwrap();
                    guard[job.harness_idx][job.file_idx] = Some(scan);
                });
            }
        });
    }

    if !no_cache {
        let freshly_scanned = new_cache_entries.into_inner().unwrap_or_default();
        if !freshly_scanned.is_empty() || cache.entries.len() > AUDIT_CACHE_MAX_ENTRIES {
            for (k, entry) in freshly_scanned {
                cache.entries.insert(k, entry);
            }
            cache.entries.retain(|k, _| {
                k.split_once(':')
                    .map(|(_, p)| Path::new(p).exists())
                    .unwrap_or(false)
            });
            if cache.entries.len() > AUDIT_CACHE_MAX_ENTRIES {
                let mut ranked: Vec<(String, u64, u32)> = cache
                    .entries
                    .iter()
                    .map(|(k, v)| (k.clone(), v.mtime_unix_secs, v.mtime_subsec_nanos))
                    .collect();
                ranked.sort_by_key(|a| std::cmp::Reverse((a.1, a.2)));
                for (drop_k, _, _) in ranked.into_iter().skip(AUDIT_CACHE_MAX_ENTRIES) {
                    cache.entries.remove(&drop_k);
                }
            }
            cache.schema_version = AUDIT_CACHE_SCHEMA_VERSION;
            save_audit_cache_atomic(&cache_path, &cache);
        }
    }

    let mut harnesses = serde_json::Map::new();
    let mut comparisons = serde_json::Map::new();
    let mut totals = Counters::default();
    let mut family_aggs: BTreeMap<&'static str, ModelFamilyAgg> = BTreeMap::new();
    let mut usage_per_harness = serde_json::Map::new();
    let mut cache_leak_harnesses: Vec<String> = Vec::new();
    let mut total_est_usd = 0.0f64;
    let mut total_saved_usd = 0.0f64;

    for (h_idx, (hname, _, _, _, _)) in specs.iter().enumerate() {
        let scans = &per_harness_scans[h_idx];
        if scans.is_empty() {
            continue;
        }
        let mut h_agg = Counters::default();
        let mut per_session = Vec::with_capacity(scans.len());
        let mut h_est_usd = 0.0f64;
        let mut h_saved_usd = 0.0f64;
        for scan in scans.iter().flatten() {
            h_agg.add(&scan.counters);
            let fam_key = scan.model_family.unwrap_or("other");
            let (s_usd, s_saved) = estimate_session_usage_usd(fam_key, &scan.counters);
            h_est_usd += s_usd;
            h_saved_usd += s_saved;
            if let Some(fam) = scan.model_family {
                let agg = family_aggs.entry(fam).or_default();
                agg.sessions += 1;
                agg.tool_calls += scan.counters.tool_calls;
                agg.kv_cache_cold_drops += scan.counters.kv_cache_cold_drops;
                agg.dsml_tool_leaks += scan.counters.dsml_tool_leaks;
                agg.outputs_over_8kb += scan.counters.outputs_over_8kb;
                agg.adhoc_inline_python += scan.counters.adhoc_inline_python;
                agg.shell_quoting_collision += scan.counters.shell_quoting_collision;
                agg.prompt_input_tokens += scan.counters.prompt_input_tokens;
                agg.prompt_cache_read_tokens += scan.counters.prompt_cache_read_tokens;
                agg.prompt_cache_create_tokens += scan.counters.prompt_cache_create_tokens;
                agg.prompt_output_tokens += scan.counters.prompt_output_tokens;
                agg.turns_with_usage += scan.counters.turns_with_usage;
                agg.est_api_equiv_usd += s_usd;
                agg.cache_savings_usd += s_saved;
            }
            per_session.push(scan.counters.clone());
        }
        totals.add(&h_agg);
        total_est_usd += h_est_usd;
        total_saved_usd += h_saved_usd;
        let mut hv = serde_json::to_value(&h_agg).unwrap_or_default();
        hv["sessions"] = json!(scans.len());
        harnesses.insert((*hname).to_string(), hv);

        let h_prompt_total = h_agg.prompt_input_tokens
            + h_agg.prompt_cache_read_tokens
            + h_agg.prompt_cache_create_tokens;
        let h_hit_pct = calc_cache_hit_pct(
            h_agg.prompt_input_tokens,
            h_agg.prompt_cache_read_tokens,
            h_agg.prompt_cache_create_tokens,
        );
        let h_leak_warn = h_prompt_total >= 50_000 && h_hit_pct < CACHE_LEAK_THRESHOLD_PCT;
        if h_leak_warn {
            cache_leak_harnesses.push((*hname).to_string());
        }
        usage_per_harness.insert(
            (*hname).to_string(),
            json!({
                "sessions": scans.len(),
                "turns_with_usage": h_agg.turns_with_usage,
                "input_tokens": h_agg.prompt_input_tokens,
                "cache_read_tokens": h_agg.prompt_cache_read_tokens,
                "cache_create_tokens": h_agg.prompt_cache_create_tokens,
                "output_tokens": h_agg.prompt_output_tokens,
                "total_tokens": h_prompt_total + h_agg.prompt_output_tokens,
                "cache_hit_pct": h_hit_pct,
                "cache_leak_warning": h_leak_warn,
                "kv_cache_cold_drops": h_agg.kv_cache_cold_drops,
                "est_api_equiv_usd": round_usd(h_est_usd),
                "cache_savings_usd": round_usd(h_saved_usd),
            }),
        );
        if compare {
            if let Some(cmp) = compute_half_comparison(&per_session) {
                comparisons.insert((*hname).to_string(), cmp);
            }
        }
    }

    let mut model_families_detected = serde_json::Map::new();
    let mut usage_per_family = serde_json::Map::new();
    for (fam, agg) in family_aggs {
        model_families_detected.insert(
            fam.to_string(),
            json!({
                "sessions": agg.sessions,
                "tool_calls": agg.tool_calls,
                "kv_cache_cold_drops": agg.kv_cache_cold_drops,
                "dsml_tool_leaks": agg.dsml_tool_leaks,
                "outputs_over_8kb": agg.outputs_over_8kb,
                "adhoc_inline_python": agg.adhoc_inline_python,
                "shell_quoting_collision": agg.shell_quoting_collision,
            }),
        );
        let f_prompt =
            agg.prompt_input_tokens + agg.prompt_cache_read_tokens + agg.prompt_cache_create_tokens;
        usage_per_family.insert(
            fam.to_string(),
            json!({
                "sessions": agg.sessions,
                "turns_with_usage": agg.turns_with_usage,
                "input_tokens": agg.prompt_input_tokens,
                "cache_read_tokens": agg.prompt_cache_read_tokens,
                "cache_create_tokens": agg.prompt_cache_create_tokens,
                "output_tokens": agg.prompt_output_tokens,
                "total_tokens": f_prompt + agg.prompt_output_tokens,
                "cache_hit_pct": calc_cache_hit_pct(
                    agg.prompt_input_tokens,
                    agg.prompt_cache_read_tokens,
                    agg.prompt_cache_create_tokens,
                ),
                "est_api_equiv_usd": round_usd(agg.est_api_equiv_usd),
                "cache_savings_usd": round_usd(agg.cache_savings_usd),
            }),
        );
    }

    let mut recs = Vec::new();
    if totals.adhoc_inline_python + totals.import_syspath_error + totals.shell_quoting_collision > 0
    {
        recs.push(json!({
            "primitive": "probe",
            "evidence": format!("{} inline `python -c`/`node -e` probes, {} ImportError/sys.path failures, {} shell-quoting crashes", totals.adhoc_inline_python, totals.import_syspath_error, totals.shell_quoting_collision),
            "why": "Replaces brittle inline probes & prose mental execution with Tree-sitter reachability slicing (`ap probe slice --bundle`), heap/mutation tracing (`run`), and differential testing (`diff`)."
        }));
    }
    if totals.redundant_same_file_rereads
        + totals.shell_line_slice_read
        + totals.patch_target_mismatch
        + totals.encoding_utf8_crash
        > 0
    {
        recs.push(json!({
            "primitive": "splice",
            "evidence": format!("{} redundant file re-reads, {} shell line-slice reads, {} patch mismatches, {} UTF-8/encoding crashes", totals.redundant_same_file_rereads, totals.shell_line_slice_read, totals.patch_target_mismatch, totals.encoding_utf8_crash),
            "why": "Extracts exact 10-language Tree-sitter/native AST symbols & Markdown sections (`ap splice view`) and applies zero-escaping atomic edits + auto-tests (`ap splice apply --stdin --test`)."
        }));
    }
    if totals.outputs_over_8kb + totals.output_truncation_spill > 0 {
        recs.push(json!({
            "primitive": "sieve",
            "evidence": format!("{} tool outputs >8 KB, {} truncation spills", totals.outputs_over_8kb, totals.output_truncation_spill),
            "why": "Compresses noisy CI/JSON/JSONL/HTML outputs by ~98% into structured failure/schema digests while indexing raw streams in bundled SQLite FTS5."
        }));
    }
    if totals.shell_broad_search > 5 {
        recs.push(json!({
            "primitive": "atlas",
            "evidence": format!("{} broad shell search/listing calls", totals.shell_broad_search),
            "why": "Generates a deterministic <800-token Tree-sitter structural codebase/vault map + stale-TODO trap warning in <50ms."
        }));
    }
    if totals.identical_retry_loops > 0 || totals.tool_calls > 50 {
        recs.push(json!({
            "primitive": "guard + baton",
            "evidence": format!("{} identical retry loops across {} tool calls", totals.identical_retry_loops, totals.tool_calls),
            "why": "Hard-stops identical failing retries (`exit 2` in <2ms) and preserves verified facts/dead-ends across compaction."
        }));
    }
    if totals.heavy_thinking_turns > 0
        || totals.dsml_tool_leaks > 0
        || totals.serial_single_tool_turns >= 20
        || totals.shell_timeouts >= 3
    {
        recs.push(json!({
            "primitive": "pi accelerator (`ap init -a pi --with-hooks`)",
            "evidence": format!("{} heavy-thinking turns (>8k chars), {} DSML text tool leaks, {} serial 1-tool turns, {} shell timeouts, {} cold KV-cache drops", totals.heavy_thinking_turns, totals.dsml_tool_leaks, totals.serial_single_tool_turns, totals.shell_timeouts, totals.kv_cache_cold_drops),
            "why": "Enables zero-token Pi v1.5+ batch observation masking, cold-cache free cleanup, dual-tier auto-sieve, heredoc backslash auto-heal, serial-batch nudges & dynamic deepseek/flash-auto effort routing."
        }));
    }

    let elapsed_ms = (t0.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
    let prompt_cache_hit_pct = calc_cache_hit_pct(
        totals.prompt_input_tokens,
        totals.prompt_cache_read_tokens,
        totals.prompt_cache_create_tokens,
    );
    let total_tokens_all = totals.prompt_input_tokens
        + totals.prompt_cache_read_tokens
        + totals.prompt_cache_create_tokens
        + totals.prompt_output_tokens;
    let usage_summary = json!({
        "total_input_tokens": totals.prompt_input_tokens,
        "total_cache_read_tokens": totals.prompt_cache_read_tokens,
        "total_cache_create_tokens": totals.prompt_cache_create_tokens,
        "total_output_tokens": totals.prompt_output_tokens,
        "total_tokens": total_tokens_all,
        "turns_with_usage": totals.turns_with_usage,
        "prompt_cache_hit_pct": prompt_cache_hit_pct,
        "est_api_equiv_usd": round_usd(total_est_usd),
        "cache_savings_usd": round_usd(total_saved_usd),
        "cache_leak_threshold_pct": CACHE_LEAK_THRESHOLD_PCT,
        "pricing_note": "Approximate API-equivalent USD using 2026 reference per-family $/1M rates (for relative trend tracking only).",
        "cache_leak_harnesses": cache_leak_harnesses,
        "per_harness": usage_per_harness,
        "per_model_family": usage_per_family,
    });
    let maintainer_targets = build_maintainer_targets(&totals);
    let recommended_adapters =
        build_adapter_recommendations(&harnesses, &model_families_detected, &totals);
    let mut out = json!({
        "privacy_guarantee": "100% local & strictly anonymized: zero prompts, zero code snippets, zero file paths, and zero raw model IDs/credentials emitted.",
        "elapsed_ms": elapsed_ms,
        "cache_hits": cache_hits,
        "cache_misses": cache_misses,
        "prompt_cache_hit_pct": prompt_cache_hit_pct,
        "usage_summary": usage_summary,
        "harnesses_detected": harnesses,
        "model_families_detected": model_families_detected,
        "aggregate_friction_counts": totals,
        "recommended_primitives": recs,
        "recommended_adapters": recommended_adapters,
        "maintainer_targets": maintainer_targets,
    });
    if compare {
        out["period_comparison"] = Value::Object(comparisons);
    }
    out
}

pub fn audit_cross_contract(
    root: &Path,
    symbol_filter: Option<&str>,
    contract_filter: Option<&str>,
    depth: usize,
    unguarded_only: bool,
) -> Value {
    let rep = ap_atlas::cross_contract::analyze_cross_contract(
        root,
        symbol_filter,
        contract_filter,
        depth,
    );

    let mut ranked_hazards: Vec<&ap_atlas::cross_contract::CeiHazard> = rep
        .cei_hazards
        .iter()
        .filter(|h| !unguarded_only || !h.reentrancy_guarded)
        .collect();

    // Audit priority: (1) unguarded inter-procedural CEI, (2) unguarded intra-procedural CEI, (3) guarded CEI
    ranked_hazards.sort_by(|a, b| {
        a.reentrancy_guarded
            .cmp(&b.reentrancy_guarded)
            .then(b.inter_procedural.cmp(&a.inter_procedural))
            .then(a.file.cmp(&b.file))
            .then(a.interaction_line.cmp(&b.interaction_line))
            .then(a.state_write_line.cmp(&b.state_write_line))
            .then(a.contract.cmp(&b.contract))
            .then(a.fn_name.cmp(&b.fn_name))
            .then(a.state_var.cmp(&b.state_var))
            .then(a.interaction_expr.cmp(&b.interaction_expr))
    });

    let findings: Vec<Value> = ranked_hazards
        .iter()
        .enumerate()
        .map(|(idx, h)| {
            let int_file = if h.interaction_file.is_empty() {
                h.file.as_str()
            } else {
                h.interaction_file.as_str()
            };
            let wr_file = if h.state_write_file.is_empty() {
                h.file.as_str()
            } else {
                h.state_write_file.as_str()
            };
            json!({
                "id": format!("CEI-{:03}", idx + 1),
                "rank": idx + 1,
                "kind": if h.inter_procedural {
                    "inter_procedural_cei"
                } else {
                    "intra_procedural_cei"
                },
                "severity": h.severity,
                "reentrancy_guarded": h.reentrancy_guarded,
                "guard_modifiers": h.guard_modifiers,
                "inter_procedural": h.inter_procedural,
                "ecosystem": h.ecosystem,
                "contract": h.contract,
                "fn": h.fn_name,
                "file": h.file,
                "interaction_file": int_file,
                "interaction_line": h.interaction_line,
                "interaction_expr": h.interaction_expr,
                "state_write_file": wr_file,
                "state_write_line": h.state_write_line,
                "state_var": h.state_var,
                "interaction_chain": h.interaction_chain,
                "state_write_chain": h.state_write_chain,
                "witness_path": h.witness_path,
            })
        })
        .collect();

    let unguarded_callbacks: Vec<Value> = rep
        .callbacks
        .iter()
        .filter(|cb| !cb.has_reentrancy_guard)
        .map(|cb| {
            json!({
                "contract": cb.contract,
                "fn": cb.fn_name,
                "kind": cb.kind,
                "file": cb.file,
                "line": cb.line,
                "reentrancy_guarded": false,
            })
        })
        .collect();

    let top_shared_storage: Vec<Value> = rep
        .shared_storage
        .iter()
        .filter(|s| !s.writers.is_empty() && (s.writers.len() + s.readers.len() >= 2))
        .take(15)
        .map(|s| {
            json!({
                "contract": s.contract,
                "state_var": s.state_var,
                "var_type": s.var_type,
                "file": s.file,
                "line": s.line,
                "writers": s.writers,
                "readers": s.readers,
            })
        })
        .collect();

    let s = &rep.summary;
    json!({
        "ok": true,
        "mode": "cross_contract",
        "root": rep.root,
        "elapsed_ms": rep.elapsed_ms,
        "scanned_files": rep.scanned_files,
        "smart_contracts_detected": !rep.ecosystems.is_empty(),
        "ecosystems": rep.ecosystems,
        "filter_contract": rep.filter_contract,
        "filter_symbol": rep.filter_symbol,
        "depth": rep.depth,
        "unguarded_only": unguarded_only,
        "summary": {
            "total_contracts": s.total_contracts,
            "total_interfaces": s.total_interfaces,
            "total_libraries": s.total_libraries,
            "total_functions": s.total_functions,
            "total_state_vars": s.total_state_vars,
            "total_cross_calls": s.total_cross_calls,
            "total_cei_hazards": s.total_cei_hazards,
            "unguarded_cei_hazards": s.unguarded_cei_hazards,
            "guarded_cei_hazards": s.guarded_cei_hazards,
            "inter_procedural_cei_hazards": s.inter_procedural_cei_hazards,
            "unguarded_inter_procedural_cei_hazards": s.unguarded_inter_procedural_cei_hazards,
            "total_callbacks": s.total_callbacks,
            "unguarded_callbacks": unguarded_callbacks.len(),
            "total_shared_storage": s.total_shared_storage,
            "emitted_findings": findings.len(),
        },
        "findings": findings,
        "unguarded_callbacks": unguarded_callbacks,
        "interface_impls": rep.interface_impls,
        "top_shared_storage": top_shared_storage,
    })
}

pub fn render_cross_contract_audit_md(report: &Value) -> String {
    let mut out = String::new();
    let root = report["root"].as_str().unwrap_or(".");
    let ms = report["elapsed_ms"].as_f64().unwrap_or(0.0);
    let scanned = report["scanned_files"].as_u64().unwrap_or(0);
    let ecos: Vec<&str> = report["ecosystems"]
        .as_array()
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let eco_str = if ecos.is_empty() {
        "none".to_string()
    } else {
        ecos.join(", ")
    };

    out.push_str(&format!(
        "# Cross-Contract & Inter-Procedural CEI Audit `{root}` ({eco_str} | {scanned} files | {ms:.1}ms)\n"
    ));

    if !report["smart_contracts_detected"]
        .as_bool()
        .unwrap_or(false)
    {
        out.push_str(
            "No smart-contract modules detected (.sol / .vy / .move / Anchor .rs) — 0 CEI findings.\n",
        );
        return out;
    }

    let s = &report["summary"];
    out.push_str(&format!(
        "Summary: {} contracts, {} interfaces, {} libraries, {} functions, {} mutable state vars | {} cross-calls | {} CEI hazards ({} unguarded, {} inter-procedural, {} unguarded inter-procedural) | {} callbacks ({} unguarded)\n",
        s["total_contracts"].as_u64().unwrap_or(0),
        s["total_interfaces"].as_u64().unwrap_or(0),
        s["total_libraries"].as_u64().unwrap_or(0),
        s["total_functions"].as_u64().unwrap_or(0),
        s["total_state_vars"].as_u64().unwrap_or(0),
        s["total_cross_calls"].as_u64().unwrap_or(0),
        s["total_cei_hazards"].as_u64().unwrap_or(0),
        s["unguarded_cei_hazards"].as_u64().unwrap_or(0),
        s["inter_procedural_cei_hazards"].as_u64().unwrap_or(0),
        s["unguarded_inter_procedural_cei_hazards"]
            .as_u64()
            .unwrap_or(0),
        s["total_callbacks"].as_u64().unwrap_or(0),
        s["unguarded_callbacks"].as_u64().unwrap_or(0),
    ));

    if let Some(findings) = report["findings"].as_array() {
        if findings.is_empty() {
            out.push_str("\n## Prioritized CEI Reentrancy Findings\n- Zero matching CEI reentrancy findings.\n");
        } else {
            out.push_str("\n## Prioritized CEI Reentrancy Findings\n");
            for f in findings.iter().take(50) {
                let id = f["id"].as_str().unwrap_or("CEI");
                let guarded = f["reentrancy_guarded"].as_bool().unwrap_or(false);
                let inter = f["inter_procedural"].as_bool().unwrap_or(false);
                let badge = match (guarded, inter) {
                    (false, true) => "HIGH/UNGUARDED · INTER-PROC",
                    (false, false) => "HIGH/UNGUARDED · INTRA-PROC",
                    (true, true) => "GUARDED · INTER-PROC",
                    (true, false) => "GUARDED · INTRA-PROC",
                };
                let guard_str = f["guard_modifiers"]
                    .as_array()
                    .filter(|a| !a.is_empty())
                    .map(|a| {
                        let mods: Vec<&str> = a.iter().filter_map(Value::as_str).collect();
                        format!(" [guard: `{}`]", mods.join(", "))
                    })
                    .unwrap_or_default();
                let base_file = f["file"].as_str().unwrap_or("");
                let int_file = f["interaction_file"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .unwrap_or(base_file);
                let wr_file = f["state_write_file"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .unwrap_or(base_file);
                out.push_str(&format!(
                    "- **[{id}] [{badge}]** `{}.{}` (`{}`){guard_str}\n  - Witness: `{}`\n  - External call (`{}:L{}`): `{}` -> Post-call write (`{}:L{}`): `{}`\n",
                    f["contract"].as_str().unwrap_or(""),
                    f["fn"].as_str().unwrap_or(""),
                    base_file,
                    f["witness_path"].as_str().unwrap_or(""),
                    int_file,
                    f["interaction_line"].as_u64().unwrap_or(0),
                    f["interaction_expr"].as_str().unwrap_or(""),
                    wr_file,
                    f["state_write_line"].as_u64().unwrap_or(0),
                    f["state_var"].as_str().unwrap_or(""),
                ));
            }
            if findings.len() > 50 {
                out.push_str(&format!(
                    "... +{} more CEI findings (pass `--json` for full list)\n",
                    findings.len() - 50
                ));
            }
        }
    }

    if let Some(cbs) = report["unguarded_callbacks"]
        .as_array()
        .filter(|a| !a.is_empty())
    {
        out.push_str("\n## Unguarded Callback & Hook Entrypoints\n");
        for cb in cbs.iter().take(20) {
            out.push_str(&format!(
                "- `{}.{}` ({}) @ {}:{}\n",
                cb["contract"].as_str().unwrap_or(""),
                cb["fn"].as_str().unwrap_or(""),
                cb["kind"].as_str().unwrap_or(""),
                cb["file"].as_str().unwrap_or(""),
                cb["line"].as_u64().unwrap_or(0),
            ));
        }
        if cbs.len() > 20 {
            out.push_str(&format!("... +{} more callbacks\n", cbs.len() - 20));
        }
    }

    out
}

pub fn run_cli(args: &[String]) -> i32 {
    let cli = match AuditCli::try_parse_from(args) {
        Ok(c) => c,
        Err(e) => {
            let code = if e.use_stderr() { 2 } else { 0 };
            let _ = e.print();
            return code;
        }
    };

    if !cli.cross_contract && (!cli.target.trim().is_empty() || !cli.path.trim().is_empty()) {
        let msg = "[audit] unexpected target path without `--cross-contract` (pass `--cross-contract <path>` for smart-contract CEI audit, or `--home <dir>` for session telemetry)";
        if cli.json {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({ "ok": false, "error": msg }))
                    .unwrap_or_default()
            );
        } else {
            eprintln!("{msg}");
        }
        return 2;
    }

    if cli.cross_contract {
        let root_str = if !cli.path.trim().is_empty() {
            cli.path.trim()
        } else if !cli.target.trim().is_empty() {
            cli.target.trim()
        } else {
            "."
        };
        let root_p = Path::new(root_str);
        if !root_p.exists() {
            let msg = format!("[audit] path not found: {root_str}");
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({ "ok": false, "error": msg }))
                        .unwrap_or_default()
                );
            } else {
                eprintln!("{msg}");
            }
            return 1;
        }
        let sym_opt = (!cli.symbol.trim().is_empty()).then_some(cli.symbol.trim());
        let con_opt = (!cli.contract.trim().is_empty()).then_some(cli.contract.trim());
        let rep = audit_cross_contract(root_p, sym_opt, con_opt, cli.depth, cli.unguarded_only);
        if cli.json {
            println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
        } else {
            print!("{}", render_cross_contract_audit_md(&rep));
        }
        return 0;
    }

    let explicit_home = !cli.home.trim().is_empty();
    let home = if !explicit_home {
        default_home_dir()
    } else {
        PathBuf::from(&cli.home)
    };
    let report = audit_home_ex(
        &home,
        cli.max_sessions,
        cli.compare,
        cli.no_cache,
        explicit_home,
    );
    if cli.json {
        if cli.usage {
            let compact = json!({
                "privacy_guarantee": report["privacy_guarantee"],
                "elapsed_ms": report["elapsed_ms"],
                "cache_hits": report["cache_hits"],
                "cache_misses": report["cache_misses"],
                "usage_summary": report["usage_summary"],
            });
            println!(
                "{}",
                serde_json::to_string_pretty(&compact).unwrap_or_default()
            );
        } else {
            println!(
                "{}",
                serde_json::to_string_pretty(&report).unwrap_or_default()
            );
        }
        return 0;
    }

    if cli.usage {
        print!("{}", render_usage_report(&report));
        return 0;
    }

    if cli.maintainer {
        println!(
            "# ap Maintainer Friction-to-Source Brief (scanned in {} ms — 100% local, zero-PII)",
            report["elapsed_ms"]
        );
        println!("> Privacy Guarantee: numeric process-friction counters ONLY — zero prompts, zero user paths, zero code, zero raw model endpoints, zero secrets.\n");
        let Some(hmap) = report["harnesses_detected"].as_object() else {
            return 0;
        };
        if hmap.is_empty() {
            println!("No local session logs found under ~/.codex, ~/.pi, ~/.claude, ~/.grok, ~/.gemini/tmp, or ~/.gemini/antigravity-cli.");
            return 0;
        }
        println!("## Harnesses Sampled");
        for (h, st) in hmap {
            println!(
                "- **{h}**: {} sessions, {} tool calls",
                st["sessions"], st["tool_calls"]
            );
        }
        if let Some(fmap) = report["model_families_detected"]
            .as_object()
            .filter(|m| !m.is_empty())
        {
            println!("\n## Allowlisted Model Families Sampled");
            for (fam, st) in fmap {
                println!(
                    "- **{fam}**: {} sessions, {} calls, {} cold KV drops, {} >8KB spills",
                    st["sessions"],
                    st["tool_calls"],
                    st["kv_cache_cold_drops"],
                    st["outputs_over_8kb"]
                );
            }
        }
        println!("\n## Ranked Optimization Targets Mapped to `ap` Source Modules");
        if let Some(targets) = report["maintainer_targets"].as_array() {
            if targets.is_empty() {
                println!("- No significant process friction detected in sampled sessions.");
            } else {
                for (idx, t) in targets.iter().enumerate() {
                    let files = t["target_files"]
                        .as_array()
                        .map(|a| {
                            a.iter()
                                .filter_map(Value::as_str)
                                .collect::<Vec<_>>()
                                .join(", ")
                        })
                        .unwrap_or_default();
                    println!(
                        "{}. **[{}] count={}** — {}\n   - `ap` source: `{}`\n   - Focus: {}",
                        idx + 1,
                        t["bottleneck_id"].as_str().unwrap_or(""),
                        t["count"],
                        t["summary"].as_str().unwrap_or(""),
                        files,
                        t["optimization_focus"].as_str().unwrap_or(""),
                    );
                }
            }
        }
        if let Some(adapters) = report["recommended_adapters"]
            .as_array()
            .filter(|a| !a.is_empty())
        {
            println!("\n## Recommended On-Demand Adapters (Core + Harness x Model)");
            for (i, a) in adapters.iter().enumerate() {
                println!(
                    "{}. **[{}]** `{}`\n   - {}",
                    i + 1,
                    a["layer"].as_str().unwrap_or(""),
                    a["command"].as_str().unwrap_or(""),
                    a["reason"].as_str().unwrap_or(""),
                );
            }
        }
        println!("\n## Required Verification Before Opening a PR");
        println!("```bash\ncargo fmt --all -- --check\ncargo clippy --workspace --all-targets -- -D warnings\ncargo test --workspace\n```");
        return 0;
    }

    println!(
        "# Local Agent Process Telemetry Audit (scanned in {} ms — 100% local, zero cloud)",
        report["elapsed_ms"]
    );
    let Some(hmap) = report["harnesses_detected"].as_object() else {
        return 0;
    };
    if hmap.is_empty() {
        println!("No local session logs found under ~/.codex, ~/.pi, ~/.claude, ~/.grok, or ~/.gemini/antigravity-cli.");
        return 0;
    }
    println!("\n## Harnesses Scanned");
    for (h, st) in hmap {
        println!(
            "- **{h}**: {} recent sessions, {} tool calls",
            st["sessions"], st["tool_calls"]
        );
    }
    if let Some(fmap) = report["model_families_detected"]
        .as_object()
        .filter(|m| !m.is_empty())
    {
        println!("\n## Model Families Scanned (Allowlisted)");
        for (fam, st) in fmap {
            println!(
                "- **{fam}**: {} sessions, {} calls, {} cold drops",
                st["sessions"], st["tool_calls"], st["kv_cache_cold_drops"]
            );
        }
    }
    let c = &report["aggregate_friction_counts"];
    println!("\n## Measured Process Bottlenecks Across Your Sessions");
    println!(
        "- Inline `python -c` / `node -e` probes: **{}** (`ImportError`: **{}**, shell-quoting crashes: **{}**)",
        c["adhoc_inline_python"], c["import_syspath_error"], c["shell_quoting_collision"]
    );
    println!(
        "- Redundant same-file re-reads: **{}** | Manual shell line-slice reads: **{}**",
        c["redundant_same_file_rereads"], c["shell_line_slice_read"]
    );
    println!(
        "- Patch target mismatches: **{}** | UTF-8/encoding crashes: **{}**",
        c["patch_target_mismatch"], c["encoding_utf8_crash"]
    );
    println!(
        "- Tool outputs >8 KB: **{}** (truncation spills: **{}**)",
        c["outputs_over_8kb"], c["output_truncation_spill"]
    );
    println!(
        "- Broad shell searches: **{}** | Identical retry loops: **{}**",
        c["shell_broad_search"], c["identical_retry_loops"]
    );
    let heavy_t = c["heavy_thinking_turns"].as_u64().unwrap_or(0);
    let dsml_l = c["dsml_tool_leaks"].as_u64().unwrap_or(0);
    let serial_t = c["serial_single_tool_turns"].as_u64().unwrap_or(0);
    let timeouts = c["shell_timeouts"].as_u64().unwrap_or(0);
    let cold_drops = c["kv_cache_cold_drops"].as_u64().unwrap_or(0);
    let in_tok = c["prompt_input_tokens"].as_u64().unwrap_or(0);
    let cache_tok = c["prompt_cache_read_tokens"].as_u64().unwrap_or(0);
    if heavy_t > 0 || dsml_l > 0 || cache_tok > 0 || serial_t > 0 || timeouts > 0 {
        let cache_pct = if in_tok + cache_tok > 0 {
            ((cache_tok as f64 / (in_tok + cache_tok) as f64) * 1000.0).round() / 10.0
        } else {
            0.0
        };
        println!(
            "- Heavy-thinking turns (>8k chars): **{heavy_t}** | DSML leaks: **{dsml_l}** | Serial 1-tool turns (runs>=3): **{serial_t}** | Timeouts: **{timeouts}** | Prompt KV-cache hit rate: **{cache_pct:.1}%** (cold drops: **{cold_drops}**)"
        );
    }

    if let Some(cmp_map) = report["period_comparison"]
        .as_object()
        .filter(|m| !m.is_empty())
    {
        println!("\n## Period Trend (Older Half -> Recent Half of Scanned Sessions)");
        for (h, cmp) in cmp_map {
            let d = &cmp["delta"];
            println!(
                "- **{h}** ({} older vs {} recent): calls/sess `{}`, re-reads/sess `{}`, crashes/sess `{}`, >8KB spills/sess `{}`",
                cmp["older_half"]["sessions"],
                cmp["recent_half"]["sessions"],
                d["calls_per_session"].as_str().unwrap_or(""),
                d["rereads_per_session"].as_str().unwrap_or(""),
                d["crashes_per_session"].as_str().unwrap_or(""),
                d["spills_over_8kb_per_session"].as_str().unwrap_or(""),
            );
        }
    }

    if let Some(recs) = report["recommended_primitives"]
        .as_array()
        .filter(|a| !a.is_empty())
    {
        println!("\n## Recommended Primitives (`ap init` or `ap init --only <list>`)");
        for r in recs {
            println!(
                "- **`{}`** — {}\n  _{}_",
                r["primitive"].as_str().unwrap_or(""),
                r["evidence"].as_str().unwrap_or(""),
                r["why"].as_str().unwrap_or("")
            );
        }
    }
    if let Some(adapters) = report["recommended_adapters"]
        .as_array()
        .filter(|a| !a.is_empty())
    {
        println!("\n## Recommended On-Demand Adapters (Core + Harness x Model)");
        for a in adapters {
            println!(
                "- **[{}]** `{}` — {}",
                a["layer"].as_str().unwrap_or(""),
                a["command"].as_str().unwrap_or(""),
                a["reason"].as_str().unwrap_or("")
            );
        }
    }
    0
}

fn fmt_tok(n: u64) -> String {
    if n >= 1_000_000_000 {
        format!("{:.2}B", n as f64 / 1_000_000_000.0)
    } else if n >= 1_000_000 {
        format!("{:.2}M", n as f64 / 1_000_000.0)
    } else if n >= 1_000 {
        format!("{:.1}K", n as f64 / 1_000.0)
    } else {
        n.to_string()
    }
}

pub fn render_usage_report(report: &Value) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let u = &report["usage_summary"];
    let _ = writeln!(
        out,
        "# ap usage — 100% Local Zero-Telemetry Token & Prompt-Cache Ledger ({} ms)",
        report["elapsed_ms"]
    );
    let _ = writeln!(
        out,
        "> Zero upload · Zero PII · Scanned across Codex, Pi, Antigravity (CLI + Desktop), Claude Code, Grok & Gemini CLI\n"
    );
    let total_tok = u["total_tokens"].as_u64().unwrap_or(0);
    let hit_pct = u["prompt_cache_hit_pct"].as_f64().unwrap_or(0.0);
    let est_usd = u["est_api_equiv_usd"].as_f64().unwrap_or(0.0);
    let saved_usd = u["cache_savings_usd"].as_f64().unwrap_or(0.0);
    let _ = writeln!(
        out,
        "- Total Tokens: **{}** (uncached in: **{}**, cache read: **{}**, cache write: **{}**, output: **{}**)",
        fmt_tok(total_tok),
        fmt_tok(u["total_input_tokens"].as_u64().unwrap_or(0)),
        fmt_tok(u["total_cache_read_tokens"].as_u64().unwrap_or(0)),
        fmt_tok(u["total_cache_create_tokens"].as_u64().unwrap_or(0)),
        fmt_tok(u["total_output_tokens"].as_u64().unwrap_or(0)),
    );
    let _ = writeln!(
        out,
        "- Prompt Cache Hit Rate: **{hit_pct:.1}%** | Approx. API-Equiv Spend (2026 ref rates): **${est_usd:.2}** (est. cache savings: **${saved_usd:.2}**)\n"
    );
    if let Some(hmap) = u["per_harness"].as_object().filter(|m| !m.is_empty()) {
        let _ = writeln!(
            out,
            "| Harness | Sessions | Total Tok | Cache Hit% | Output | Est. API$ | Cache Health |"
        );
        let _ = writeln!(out, "|---|---:|---:|---:|---:|---:|---|");
        for (h, v) in hmap {
            let leak = v["cache_leak_warning"].as_bool().unwrap_or(false);
            let status = if leak {
                format!(
                    "WARN (<{CACHE_LEAK_THRESHOLD_PCT:.0}% prefix leak; pin `--profile scoped`)"
                )
            } else if v["total_tokens"].as_u64().unwrap_or(0) == 0 {
                "no token telemetry".to_string()
            } else {
                "OK".to_string()
            };
            let _ = writeln!(
                out,
                "| `{h}` | {} | {} | {:.1}% | {} | ${:.2} | {status} |",
                v["sessions"].as_u64().unwrap_or(0),
                fmt_tok(v["total_tokens"].as_u64().unwrap_or(0)),
                v["cache_hit_pct"].as_f64().unwrap_or(0.0),
                fmt_tok(v["output_tokens"].as_u64().unwrap_or(0)),
                v["est_api_equiv_usd"].as_f64().unwrap_or(0.0),
            );
        }
    } else {
        let _ = writeln!(
            out,
            "No local session logs found under ~/.codex, ~/.pi, ~/.claude, ~/.grok, ~/.gemini/tmp, or ~/.gemini/antigravity*."
        );
    }
    if let Some(fmap) = u["per_model_family"].as_object().filter(|m| !m.is_empty()) {
        let _ = writeln!(out, "\n## By Allowlisted Model Family");
        for (fam, v) in fmap {
            let _ = writeln!(
                out,
                "- **{fam}**: {} sessions · {} tok · cache **{:.1}%** · est. **${:.2}** (saved ${:.2})",
                v["sessions"].as_u64().unwrap_or(0),
                fmt_tok(v["total_tokens"].as_u64().unwrap_or(0)),
                v["cache_hit_pct"].as_f64().unwrap_or(0.0),
                v["est_api_equiv_usd"].as_f64().unwrap_or(0.0),
                v["cache_savings_usd"].as_f64().unwrap_or(0.0),
            );
        }
    }
    if let Some(leaks) = u["cache_leak_harnesses"]
        .as_array()
        .filter(|a| !a.is_empty())
    {
        let names: Vec<&str> = leaks.iter().filter_map(Value::as_str).collect();
        let _ = writeln!(
            out,
            "\n> Prompt-Cache Advisory: `{}` fell below {CACHE_LEAK_THRESHOLD_PCT:.1}% cache hit rate. Reduce MCP schema drift with `ap mcp --profile scoped` (6 sorted tools) or `--tools <csv>`.",
            names.join(", ")
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_home_emits_zero_private_paths_or_prompt_text_and_maps_models() {
        assert_eq!(classify_model_family("deepseek-flash"), "deepseek");
        assert_eq!(classify_model_family("claude-sonnet-4"), "claude");
        assert_eq!(classify_model_family("gpt-5-codex"), "openai");
        assert_eq!(classify_model_family("gemini-2.5-pro"), "gemini");
        assert_eq!(classify_model_family("corp-secret-endpoint-999"), "other");

        let tmp = std::env::temp_dir().join(format!("ap_audit_privacy_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let codex_dir = tmp.join(".codex").join("sessions");
        let pi_dir = tmp.join(".pi").join("agent").join("sessions");
        fs::create_dir_all(&codex_dir).unwrap();
        fs::create_dir_all(&pi_dir).unwrap();

        let codex_lines = [
            json!({
                "payload": {
                    "type": "function_call",
                    "model": "corp-secret-endpoint-999",
                    "arguments": "python -c \"open('C:/PrivateCorp/payroll_2026.csv')\" # SECRET_TOKEN_XYZ_999"
                }
            })
            .to_string(),
            json!({
                "payload": {
                    "type": "function_call_output",
                    "output": "ParserError: Unexpected token && UnicodeDecodeError: 'gbk' codec in C:/PrivateCorp/payroll_2026.csv SECRET_TOKEN_XYZ_999"
                }
            })
            .to_string(),
        ]
        .join("\n");
        fs::write(codex_dir.join("rollout-sample.jsonl"), codex_lines).unwrap();

        let pi_lines = [
            json!({ "type": "model_change", "provider": "deepseek", "modelId": "deepseek-flash" })
                .to_string(),
            json!({
                "type": "message",
                "message": {
                    "role": "assistant",
                    "model": "deepseek-flash",
                    "usage": { "input": 5000, "cacheRead": 50000 },
                    "content": [{ "type": "toolCall", "name": "bash", "arguments": { "command": "python -c 'print(1)'" } }]
                }
            })
            .to_string(),
        ]
        .join("\n");
        fs::write(pi_dir.join("pi-sample.jsonl"), pi_lines).unwrap();

        let report = audit_home(&tmp, 10, false);
        let _ = fs::remove_dir_all(&tmp);
        let serialized = serde_json::to_string(&report).unwrap();
        assert!(
            report["aggregate_friction_counts"]["adhoc_inline_python"]
                .as_u64()
                .unwrap_or(0)
                >= 2
        );
        assert!(
            report["aggregate_friction_counts"]["shell_quoting_collision"]
                .as_u64()
                .unwrap_or(0)
                >= 1
        );
        assert!(
            report["aggregate_friction_counts"]["encoding_utf8_crash"]
                .as_u64()
                .unwrap_or(0)
                >= 1
        );
        assert_eq!(report["model_families_detected"]["deepseek"]["sessions"], 1);
        assert_eq!(report["model_families_detected"]["other"]["sessions"], 1);
        assert!(!report["maintainer_targets"].as_array().unwrap().is_empty());
        assert!(!report["recommended_adapters"]
            .as_array()
            .unwrap()
            .is_empty());
        assert!(!serialized.contains("PrivateCorp"));
        assert!(!serialized.contains("payroll_2026"));
        assert!(!serialized.contains("SECRET_TOKEN_XYZ_999"));
        assert!(!serialized.contains("corp-secret-endpoint-999"));
    }

    #[test]
    fn contains_ascii_ci_and_tail_seeking_skip_old_prefix_cleanly() {
        assert!(contains_ascii_ci("Error: TIMED OUT waiting", "timed out"));
        assert!(contains_ascii_ci("Apply_Patch failed ERROR", "error"));
        assert!(!contains_ascii_ci("short", "longer needle"));
        assert!(contains_ascii_ci("abc", ""));

        let tmp = std::env::temp_dir().join(format!("ap_audit_tail_{}.jsonl", std::process::id()));
        let old_line = format!("{{\"old\":\"{}\"}}\n", "x".repeat(400));
        let new_line = "{\"tail_marker\":\"hit\"}\n";
        let payload = format!("{old_line}{old_line}{new_line}");
        fs::write(&tmp, &payload).unwrap();

        let f = File::open(&tmp).unwrap();
        let mut seen = Vec::new();
        for_each_bounded_line_with_cap(f, MAX_LINE_PARSE_BYTES, 128, |line, _| {
            seen.push(line.to_string());
        });
        let _ = fs::remove_file(&tmp);
        assert!(
            seen.iter().any(|l| l.contains("tail_marker")),
            "expected tail line preserved: {seen:?}"
        );
        assert!(
            seen.len() <= 2,
            "expected early lines before tail cap skipped: {seen:?}"
        );
    }

    #[test]
    fn audit_antigravity_tracks_tokens_cache_serial_thinking_and_loops() {
        let tmp = std::env::temp_dir().join(format!("ap_audit_agy_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let logs_dir = tmp
            .join(".gemini")
            .join("antigravity-cli")
            .join("brain")
            .join("conv-001")
            .join(".system_generated")
            .join("logs");
        fs::create_dir_all(&logs_dir).unwrap();

        let big_out = "x".repeat(9000);
        let big_think = "t".repeat(8500);
        let lines = [
            json!({
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "model": "gemini-2.5-pro",
                "input_tokens": 2000,
                "cache_read_tokens": 20000,
                "thinking": big_think,
                "tool_calls": [{"name": "read_file", "args": {"Path": "/tmp/app/main.rs"}}]
            })
            .to_string(),
            json!({
                "type": "GENERIC",
                "content": big_out
            })
            .to_string(),
            json!({
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "model": "gemini-2.5-pro",
                "input_tokens": 18000,
                "cache_read_tokens": 2000,
                "tool_calls": [{"name": "run_command", "args": {"CommandLine": "cargo test --lib foo"}}]
            })
            .to_string(),
            json!({
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "model": "gemini-2.5-pro",
                "input_tokens": 1000,
                "cache_read_tokens": 25000,
                "tool_calls": [{"name": "run_command", "args": {"CommandLine": "cargo test --lib foo"}}]
            })
            .to_string(),
            json!({
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "model": "gemini-2.5-pro",
                "input_tokens": 500,
                "cache_read_tokens": 26000,
                "tool_calls": [{"name": "run_command", "args": {"CommandLine": "cargo test --lib foo"}}]
            })
            .to_string(),
            json!({
                "type": "USER_INPUT",
                "content": "next"
            })
            .to_string(),
            json!({
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "model": "gemini-2.5-pro",
                "input_tokens": 400,
                "cache_read_tokens": 27000,
                "tool_calls": [
                    {"name": "read_file", "args": {"Path": "/tmp/app/main.rs"}},
                    {"name": "run_command", "args": {"CommandLine": "echo done"}}
                ]
            })
            .to_string(),
        ]
        .join("\n");
        fs::write(logs_dir.join("transcript.jsonl"), lines).unwrap();

        let report = audit_home(&tmp, 10, false);
        let _ = fs::remove_dir_all(&tmp);
        let agy = &report["harnesses_detected"]["antigravity_cli"];
        assert_eq!(agy["prompt_input_tokens"], 21900);
        assert_eq!(agy["prompt_cache_read_tokens"], 100000);
        assert_eq!(agy["kv_cache_cold_drops"], 1);
        assert_eq!(agy["heavy_thinking_turns"], 1);
        assert_eq!(agy["serial_single_tool_turns"], 4);
        assert_eq!(agy["identical_retry_loops"], 1);
        assert_eq!(agy["outputs_over_8kb"], 1);
        assert_eq!(agy["redundant_same_file_rereads"], 1);
        assert_eq!(report["model_families_detected"]["gemini"]["sessions"], 1);
    }

    #[test]
    fn audit_memoized_cache_hits_partial_invalidation_and_corrupt_fallback() {
        let tmp = std::env::temp_dir().join(format!("ap_audit_cache_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let pi_dir = tmp.join(".pi").join("agent").join("sessions");
        fs::create_dir_all(&pi_dir).unwrap();
        let s1 = pi_dir.join("s1.jsonl");
        let s2 = pi_dir.join("s2.jsonl");
        let mk_session = |cmd: &str| {
            [
                json!({
                    "type": "message",
                    "message": {
                        "role": "assistant",
                        "model": "deepseek-chat",
                        "content": [{"type": "toolCall", "name": "bash", "arguments": {"command": cmd}}]
                    }
                })
                .to_string(),
                json!({
                    "type": "message",
                    "message": {
                        "role": "toolResult",
                        "isError": true,
                        "content": [{"type": "text", "text": "Failed to find expected lines"}]
                    }
                })
                .to_string(),
            ]
            .join("\n")
        };
        fs::write(&s1, mk_session("python -c 'print(1)'")).unwrap();
        fs::write(&s2, mk_session("grep -rn foo src")).unwrap();

        // 1. Cold scan populates cache (0 hits, 2 misses)
        let cold = audit_home_ex(&tmp, 10, false, false, true);
        assert_eq!(cold["cache_hits"], 0);
        assert_eq!(cold["cache_misses"], 2);
        assert!(tmp.join(".ap").join("audit-cache.json").is_file());

        // 2. Warm repeat scan hits 2/2 with bit-identical counters
        let warm = audit_home_ex(&tmp, 10, false, false, true);
        assert_eq!(warm["cache_hits"], 2);
        assert_eq!(warm["cache_misses"], 0);
        assert_eq!(
            warm["aggregate_friction_counts"],
            cold["aggregate_friction_counts"]
        );
        assert_eq!(warm["harnesses_detected"], cold["harnesses_detected"]);
        assert_eq!(
            warm["model_families_detected"],
            cold["model_families_detected"]
        );

        // 3. Mutating only s1 invalidates ONLY s1 (1 hit, 1 miss)
        fs::write(
            &s1,
            format!(
                "{}\n{}",
                mk_session("python -c 'print(1)'"),
                mk_session("python -c 'print(2)'")
            ),
        )
        .unwrap();
        let partial = audit_home_ex(&tmp, 10, false, false, true);
        assert_eq!(partial["cache_hits"], 1);
        assert_eq!(partial["cache_misses"], 1);
        assert_eq!(
            partial["aggregate_friction_counts"]["adhoc_inline_python"],
            2
        );

        // 4. --no-cache forces cold scan (0 hits, 2 misses)
        let forced = audit_home_ex(&tmp, 10, false, true, true);
        assert_eq!(forced["cache_hits"], 0);
        assert_eq!(forced["cache_misses"], 2);

        // 5. Corrupt cache JSON fails open cleanly and rebuilds cache
        fs::write(tmp.join(".ap").join("audit-cache.json"), "{not-valid-json").unwrap();
        let recovered = audit_home_ex(&tmp, 10, false, false, true);
        assert_eq!(recovered["cache_hits"], 0);
        assert_eq!(recovered["cache_misses"], 2);
        assert_eq!(
            recovered["aggregate_friction_counts"],
            partial["aggregate_friction_counts"]
        );
        let warm_again = audit_home_ex(&tmp, 10, false, false, true);
        assert_eq!(warm_again["cache_hits"], 2);
        assert_eq!(warm_again["cache_misses"], 0);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn audit_cross_contract_prioritizes_inter_procedural_cei_and_zero_fp_on_plain_repos() {
        let plain_dir = std::env::temp_dir().join(format!("ap_audit_plain_{}", std::process::id()));
        let _ = fs::remove_dir_all(&plain_dir);
        fs::create_dir_all(&plain_dir).unwrap();
        fs::write(
            plain_dir.join("app.rs"),
            "pub fn compute(x: u64) -> u64 { x + 1 }\n",
        )
        .unwrap();
        let plain_rep = audit_cross_contract(&plain_dir, None, None, 4, false);
        assert_eq!(plain_rep["smart_contracts_detected"], false);
        assert_eq!(plain_rep["findings"].as_array().unwrap().len(), 0);
        let _ = fs::remove_dir_all(&plain_dir);

        let defi_dir =
            std::env::temp_dir().join(format!("ap_audit_xcontract_{}", std::process::id()));
        let _ = fs::remove_dir_all(&defi_dir);
        fs::create_dir_all(&defi_dir).unwrap();
        fs::write(
            defi_dir.join("Pool.sol"),
            r#"pragma solidity ^0.8.20;
contract Pool {
    mapping(address => uint256) public shares;
    uint256 public reserves;
    modifier nonReentrant() { _; }

    function _sendOut(address to, uint256 a) internal {
        (bool ok, ) = to.call{value: a}("");
        require(ok);
    }
    function _debit(address u, uint256 a) internal {
        shares[u] -= a;
    }

    function intraUnsafe(uint256 a) external {
        (bool ok, ) = msg.sender.call{value: a}("");
        require(ok);
        reserves -= a;
    }

    function interUnsafe(uint256 a) external {
        _sendOut(msg.sender, a);
        _debit(msg.sender, a);
    }

    function interGuarded(uint256 a) external nonReentrant {
        _sendOut(msg.sender, a);
        _debit(msg.sender, a);
    }
}
"#,
        )
        .unwrap();

        let rep = audit_cross_contract(&defi_dir, None, None, 4, false);
        assert_eq!(rep["smart_contracts_detected"], true);
        let findings = rep["findings"].as_array().unwrap();
        assert_eq!(findings.len(), 3);
        // Priority 1: unguarded inter-procedural (`interUnsafe`)
        assert_eq!(findings[0]["fn"], "interUnsafe");
        assert_eq!(findings[0]["inter_procedural"], true);
        assert_eq!(findings[0]["reentrancy_guarded"], false);
        // Priority 2: unguarded intra-procedural (`intraUnsafe`)
        assert_eq!(findings[1]["fn"], "intraUnsafe");
        assert_eq!(findings[1]["inter_procedural"], false);
        assert_eq!(findings[1]["reentrancy_guarded"], false);
        // Priority 3: guarded (`interGuarded`)
        assert_eq!(findings[2]["fn"], "interGuarded");
        assert_eq!(findings[2]["reentrancy_guarded"], true);
        assert_eq!(findings[2]["severity"], "guarded");

        // `--unguarded-only` omits guarded findings
        let unguarded_rep = audit_cross_contract(&defi_dir, None, None, 4, true);
        assert_eq!(unguarded_rep["findings"].as_array().unwrap().len(), 2);

        let md = render_cross_contract_audit_md(&rep);
        assert!(md.contains("HIGH/UNGUARDED · INTER-PROC"));
        assert!(md.contains("_sendOut"));
        assert!(md.contains("_debit"));

        // CLI integration checks
        assert_eq!(
            run_cli(&[
                "audit".to_string(),
                "--cross-contract".to_string(),
                defi_dir.to_string_lossy().into_owned(),
                "--unguarded-only".to_string(),
                "--json".to_string(),
            ]),
            0
        );
        assert_eq!(
            run_cli(&["audit".to_string(), defi_dir.to_string_lossy().into_owned(),]),
            2
        );
        assert_eq!(
            run_cli(&[
                "audit".to_string(),
                "--cross-contract".to_string(),
                defi_dir
                    .join("missing_subdir_xyz")
                    .to_string_lossy()
                    .into_owned(),
            ]),
            1
        );

        let _ = fs::remove_dir_all(&defi_dir);
    }

    #[test]
    fn audit_usage_extracts_tokens_cache_hit_and_leak_warnings_across_harnesses_zero_pii() {
        let tmp = std::env::temp_dir().join(format!(
            "ap_audit_usage_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&tmp);

        // 1. Antigravity Desktop transcript (92% cache hit -> triggers <95% leak warning!)
        let agy_dir = tmp
            .join(".gemini")
            .join("antigravity")
            .join("brain")
            .join("conv-demo-01")
            .join(".system_generated")
            .join("logs");
        fs::create_dir_all(&agy_dir).unwrap();
        let agy_log = "{\"type\":\"PLANNER_RESPONSE\",\"model\":\"gemini-4-neon\",\"input_tokens\":8000,\"cache_read_tokens\":92000,\"output_tokens\":1500,\"content\":\"SECRET_PROMPT_SHOULD_NEVER_APPEAR\"}\n";
        fs::write(agy_dir.join("transcript.jsonl"), agy_log).unwrap();

        // 2. Claude Code session (duplicate streaming chunks with same message.id must NOT double-count!)
        let claude_dir = tmp.join(".claude").join("projects").join("demo-proj");
        fs::create_dir_all(&claude_dir).unwrap();
        let claude_log = concat!(
            "{\"message\":{\"id\":\"msg_01\",\"model\":\"claude-sonnet-4-5\",\"usage\":{\"input_tokens\":1500,\"cache_read_input_tokens\":98000,\"cache_creation_input_tokens\":500,\"output_tokens\":400},\"content\":[]}}\n",
            "{\"message\":{\"id\":\"msg_01\",\"model\":\"claude-sonnet-4-5\",\"usage\":{\"input_tokens\":1500,\"cache_read_input_tokens\":98000,\"cache_creation_input_tokens\":500,\"output_tokens\":2000},\"content\":[]}}\n"
        );
        fs::write(claude_dir.join("s1.jsonl"), claude_log).unwrap();

        // 3. Codex CLI rollout (cached_input_tokens is subset of input_tokens -> no >100% double-count!)
        let codex_dir = tmp.join(".codex").join("sessions");
        fs::create_dir_all(&codex_dir).unwrap();
        let codex_log = "{\"payload\":{\"model\":\"gpt-5-codex\",\"type\":\"token_count\",\"info\":{\"last_token_usage\":{\"input_tokens\":100000,\"cached_input_tokens\":97000,\"output_tokens\":1200}}}}\n";
        fs::write(codex_dir.join("rollout-demo.jsonl"), codex_log).unwrap();

        // 4. Gemini CLI session
        let gem_dir = tmp.join(".gemini").join("tmp").join("proj-a");
        fs::create_dir_all(&gem_dir).unwrap();
        let gem_log = r#"{"model":"gemini-2.5-pro","messages":[{"tokens":{"input":60000,"cached":58800,"output":900}}]}"#;
        fs::write(gem_dir.join("session-demo.json"), gem_log).unwrap();

        let rep = audit_home(&tmp, 20, false);
        let u = &rep["usage_summary"];
        assert_eq!(
            u["per_harness"]["antigravity_desktop"]["cache_hit_pct"],
            92.0
        );
        assert_eq!(
            u["per_harness"]["antigravity_desktop"]["cache_leak_warning"],
            true
        );
        assert_eq!(
            u["per_harness"]["antigravity_desktop"]["output_tokens"],
            1500
        );

        assert_eq!(u["per_harness"]["claude_code"]["cache_hit_pct"], 98.0);
        assert_eq!(u["per_harness"]["claude_code"]["cache_leak_warning"], false);
        assert_eq!(u["per_harness"]["claude_code"]["cache_create_tokens"], 500);

        // Codex: input_tokens(uncached) = 100000 - 97000 = 3000, cache_read = 97000 -> 97.0%
        assert_eq!(u["per_harness"]["codex_cli"]["input_tokens"], 3000);
        assert_eq!(u["per_harness"]["codex_cli"]["cache_read_tokens"], 97000);
        assert_eq!(u["per_harness"]["codex_cli"]["cache_hit_pct"], 97.0);
        assert_eq!(u["per_harness"]["codex_cli"]["cache_leak_warning"], false);

        assert_eq!(u["per_harness"]["gemini_cli"]["cache_hit_pct"], 98.0);
        assert_eq!(u["total_output_tokens"], 1500 + 2000 + 1200 + 900);
        let leaks: Vec<&str> = u["cache_leak_harnesses"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(leaks, vec!["antigravity_desktop"]);

        // Zero-PII invariant: neither secret prompt text nor temp path leaks into JSON or Markdown
        let dumped = serde_json::to_string(&rep).unwrap();
        let md = render_usage_report(&rep);
        assert!(!dumped.contains("SECRET_PROMPT_SHOULD_NEVER_APPEAR"));
        assert!(!md.contains("SECRET_PROMPT_SHOULD_NEVER_APPEAR"));
        assert!(!dumped.contains("ap_audit_usage_test_"));
        assert!(!md.contains("ap_audit_usage_test_"));
        assert!(md.contains("antigravity_desktop"));
        assert!(md.contains("WARN (<95% prefix leak"));

        assert_eq!(
            run_cli(&[
                "audit".to_string(),
                "--usage".to_string(),
                "--home".to_string(),
                tmp.to_string_lossy().into_owned(),
                "--json".to_string(),
            ]),
            0
        );
        let _ = fs::remove_dir_all(&tmp);
    }
}
