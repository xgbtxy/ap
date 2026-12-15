use crate::audit::{audit_home_ex, default_home_dir};
use clap::Parser;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(test)]
pub(crate) static AP_HOME_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
pub(crate) struct ApHomeTestGuard {
    _guard: std::sync::MutexGuard<'static, ()>,
    prev: Option<std::ffi::OsString>,
}

#[cfg(test)]
impl ApHomeTestGuard {
    pub(crate) fn set(path: &std::path::Path) -> Self {
        let guard = AP_HOME_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let prev = std::env::var_os("AP_HOME");
        std::env::set_var("AP_HOME", path);
        Self {
            _guard: guard,
            prev,
        }
    }
}

#[cfg(test)]
impl Drop for ApHomeTestGuard {
    fn drop(&mut self) {
        match &self.prev {
            Some(v) => std::env::set_var("AP_HOME", v),
            None => std::env::remove_var("AP_HOME"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "lowercase")]
pub enum SieveTiming {
    Run { capture_ms: u64 },
    Pipe,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatEvent {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sieve_timing: Option<SieveTiming>,
    /// Standard digest size from the same input, only for explicit comparisons.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_family: Option<String>,
    pub ts: u64,
    pub kind: String,
    pub raw_bytes: u64,
    pub out_bytes: u64,
    pub win_heals: u32,
    pub guards: u32,
    #[serde(default)]
    pub note: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ok: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub err: Option<String>,
}

#[derive(Parser, Debug)]
#[command(
    name = "stats",
    about = "See observed output sizes or estimates from local activity"
)]
struct StatsCli {
    /// Emit machine-readable JSON summary
    #[arg(long)]
    json: bool,
    /// Inspect local timings, exec/sieve bytes and MCP calls without reading agent sessions
    #[arg(long, conflicts_with = "reset")]
    observed: bool,
    /// Reset local stats ledger
    #[arg(long)]
    reset: bool,
    /// Only include events from the last N hours (e.g. `--since-hours 24`)
    #[arg(long)]
    since_hours: Option<u64>,
    /// Override home directory
    #[arg(long)]
    home: Option<String>,
}

pub fn stats_file_path(home_override: Option<&str>) -> PathBuf {
    if let Some(h) = home_override.filter(|s| !s.trim().is_empty()) {
        return PathBuf::from(h)
            .join(".agent-primitives")
            .join("stats.jsonl");
    }
    if let Ok(ap_home) = std::env::var("AP_HOME") {
        if !ap_home.trim().is_empty() {
            return PathBuf::from(ap_home).join("stats.jsonl");
        }
    }
    default_home_dir()
        .join(".agent-primitives")
        .join("stats.jsonl")
}

pub fn record_event(
    kind: &str,
    raw_bytes: u64,
    out_bytes: u64,
    win_heals: u32,
    guards: u32,
    note: &str,
) {
    record_event_inner(
        kind, raw_bytes, out_bytes, win_heals, guards, note, None, None, None, None, None, None,
    );
}

#[allow(clippy::too_many_arguments)]
pub fn record_event_ex(
    kind: &str,
    raw_bytes: u64,
    out_bytes: u64,
    win_heals: u32,
    guards: u32,
    note: &str,
    ok: bool,
    ms: u64,
    err: Option<&str>,
) {
    let clipped_err = err
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(180).collect::<String>());
    record_event_inner(
        kind,
        raw_bytes,
        out_bytes,
        win_heals,
        guards,
        note,
        Some(ok),
        Some(ms),
        clipped_err,
        None,
        None,
        None,
    );
}

/// A client declaration is a local grouping hint, never a trusted identity.
/// Match the raw name exactly. Do not derive a label from paths or substrings.
pub(crate) fn declared_mcp_harness(name: &str) -> Option<&'static str> {
    if name.len() > 48 {
        return None;
    }
    match name.to_ascii_lowercase().as_str() {
        "antigravity" | "antigravity-ide" | "antigravity-cli" => Some("antigravity"),
        "codex" | "codex-mcp-client" | "codex-cli" => Some("codex"),
        "pi" | "pi-coding-agent" => Some("pi"),
        "claude-code" => Some("claude-code"),
        "opencode" => Some("opencode"),
        _ => None,
    }
}

pub(crate) fn record_mcp(tool: &str, out_bytes: u64, ok: bool, ms: u64, client: Option<&str>) {
    record_event_inner(
        "mcp",
        0,
        out_bytes,
        0,
        0,
        tool,
        Some(ok),
        Some(ms),
        (!ok).then(|| "tool error".to_string()),
        None,
        None,
        client,
    );
}

pub fn record_sieve(result: &ap_sieve::SieveResult, ms: u64, capture: Option<std::time::Duration>) {
    record_event_inner(
        "sieve",
        result.raw_bytes as u64,
        result.digest_bytes as u64,
        0,
        0,
        &result.mode,
        Some(result.exit_code == 0),
        Some(ms),
        None,
        result
            .comparison
            .as_ref()
            .map(|pair| pair.baseline_bytes as u64),
        Some(match capture {
            Some(duration) => SieveTiming::Run {
                capture_ms: duration.as_millis() as u64,
            },
            None => SieveTiming::Pipe,
        }),
        None,
    );
}

#[allow(clippy::too_many_arguments)]
fn record_event_inner(
    kind: &str,
    raw_bytes: u64,
    out_bytes: u64,
    win_heals: u32,
    guards: u32,
    note: &str,
    ok: Option<bool>,
    ms: Option<u64>,
    err: Option<String>,
    baseline_bytes: Option<u64>,
    sieve_timing: Option<SieveTiming>,
    client: Option<&str>,
) {
    let path = stats_file_path(None);
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let ev = StatEvent {
        sieve_timing,
        baseline_bytes,
        harness: match std::env::var_os("AP_HARNESS") {
            Some(value) => label(value.to_str(), HARNESSES),
            None => label(client, HARNESSES),
        }
        .map(str::to_owned),
        model_family: label(std::env::var("AP_MODEL_FAMILY").ok().as_deref(), FAMILIES)
            .map(str::to_owned),
        ts,
        kind: kind.to_string(),
        raw_bytes,
        out_bytes,
        win_heals,
        guards,
        note: note.to_string(),
        ok,
        ms,
        err,
    };
    if let Ok(mut line) = serde_json::to_string(&ev) {
        line.push('\n');
        if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&path) {
            let _ = f.write_all(line.as_bytes());
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ModelTierUsdSavings {
    pub gemini_usd: f64,
    pub claude_usd: f64,
    pub gpt_usd: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SavingsSummary {
    pub total_calls: u64,
    pub raw_bytes: u64,
    pub emitted_bytes: u64,
    pub saved_bytes: u64,
    pub compression_pct: f64,
    pub windows_heals: u64,
    pub quality_gates: u64,
    pub direct_tokens_saved: u64,
    pub retry_tokens_avoided: u64,
    pub estimated_total_tokens_saved: u64,
    pub estimated_wall_time_saved_secs: f64,
    pub estimated_usd_saved: ModelTierUsdSavings,
    pub by_kind: BTreeMap<String, u64>,
    pub error_count: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub p95_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub since_hours: Option<u64>,
}

const GEMINI_INPUT_USD_PER_MTOK: f64 = 1.25;
const CLAUDE_INPUT_USD_PER_MTOK: f64 = 3.00;
const GPT_INPUT_USD_PER_MTOK: f64 = 2.50;

fn round_1dp(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

fn round_usd4(v: f64) -> f64 {
    (v * 10_000.0).round() / 10_000.0
}

fn sanitize_primitive_kind(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 24
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return "other".to_string();
    }
    trimmed.to_ascii_lowercase()
}

/// Deterministic, 100% local ROI aggregation from raw `StatEvent` slices.
/// Strictly exposes numeric aggregates & allowlisted primitive names only:
/// zero raw commands, file paths, notes, errors, or secrets ever enter `SavingsSummary`.
pub fn compute_savings_summary_from_events(
    events: &[StatEvent],
    since_hours: Option<u64>,
) -> SavingsSummary {
    let total_calls = events.len() as u64;
    let raw_bytes: u64 = events
        .iter()
        .fold(0u64, |acc, e| acc.saturating_add(e.raw_bytes));
    let emitted_bytes: u64 = events
        .iter()
        .fold(0u64, |acc, e| acc.saturating_add(e.out_bytes));
    let windows_heals: u64 = events
        .iter()
        .fold(0u64, |acc, e| acc.saturating_add(e.win_heals as u64));
    let quality_gates: u64 = events
        .iter()
        .fold(0u64, |acc, e| acc.saturating_add(e.guards as u64));

    let mut by_kind: BTreeMap<String, u64> = BTreeMap::new();
    let mut error_count: u64 = 0;
    let mut latencies_ms: Vec<u64> = Vec::new();
    for ev in events {
        let count = by_kind
            .entry(sanitize_primitive_kind(&ev.kind))
            .or_insert(0);
        *count = count.saturating_add(1);
        if ev.ok == Some(false) {
            error_count = error_count.saturating_add(1);
        }
        if let Some(m) = ev.ms {
            latencies_ms.push(m);
        }
    }
    latencies_ms.sort_unstable();
    let p95_ms = if latencies_ms.is_empty() {
        None
    } else {
        let idx = ((latencies_ms.len() as f64) * 0.95).ceil() as usize;
        latencies_ms.get(idx.saturating_sub(1)).copied()
    };

    let saved_bytes = raw_bytes.saturating_sub(emitted_bytes);
    let direct_tokens_saved = saved_bytes / 4;
    let retry_tokens_avoided = windows_heals.saturating_mul(3_500);
    let estimated_total_tokens_saved = direct_tokens_saved.saturating_add(retry_tokens_avoided);
    let compression_pct = if raw_bytes > 0 {
        round_1dp((saved_bytes as f64 / raw_bytes as f64) * 100.0)
    } else {
        0.0
    };

    // Conservative local wall-time model:
    // - Each prevented Windows/shell crash avoids ~12.0s of broken-turn debugging/retry
    // - Each verified quality gate avoids ~3.0s of edit/verify rework
    // - Each accelerated step avoids ~0.25s of subprocess/blind-read overhead
    // - Each 4,000 direct tokens trimmed avoids ~1.0s of prompt ingestion/scroll friction
    let wall_secs = if total_calls == 0 {
        0.0
    } else {
        round_1dp(
            (windows_heals as f64 * 12.0)
                + (quality_gates as f64 * 3.0)
                + (total_calls as f64 * 0.25)
                + (direct_tokens_saved as f64 / 4_000.0),
        )
    };

    let mtok = estimated_total_tokens_saved as f64 / 1_000_000.0;
    let estimated_usd_saved = ModelTierUsdSavings {
        gemini_usd: round_usd4(mtok * GEMINI_INPUT_USD_PER_MTOK),
        claude_usd: round_usd4(mtok * CLAUDE_INPUT_USD_PER_MTOK),
        gpt_usd: round_usd4(mtok * GPT_INPUT_USD_PER_MTOK),
    };

    SavingsSummary {
        total_calls,
        raw_bytes,
        emitted_bytes,
        saved_bytes,
        compression_pct,
        windows_heals,
        quality_gates,
        direct_tokens_saved,
        retry_tokens_avoided,
        estimated_total_tokens_saved,
        estimated_wall_time_saved_secs: wall_secs,
        estimated_usd_saved,
        by_kind,
        error_count,
        p95_ms,
        since_hours,
    }
}

const MAX_STATS_READ_BYTES: u64 = 32 * 1024 * 1024;
const MAX_STATS_EVENTS: usize = 250_000;
pub const MAX_CONTEXT_RAW_BYTES_PER_EVENT: u64 = 64 * 1024;

pub(crate) fn read_recent_stats_events(
    home_override: Option<&str>,
    max_bytes: u64,
    max_events: usize,
    since_hours: Option<u64>,
) -> Vec<StatEvent> {
    let path = stats_file_path(home_override);
    let now_s = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let cutoff = since_hours.map(|h| now_s.saturating_sub(h.saturating_mul(3600)));

    let mut events: Vec<StatEvent> = Vec::new();
    if let Ok(sm) = fs::symlink_metadata(&path) {
        if !sm.file_type().is_symlink() && sm.is_file() {
            if let Ok(mut file) = fs::File::open(&path) {
                let file_len = sm.len();
                let mut skipped_partial = false;
                if file_len > max_bytes {
                    let seek_pos = file_len.saturating_sub(max_bytes);
                    if file.seek(SeekFrom::Start(seek_pos)).is_ok() && seek_pos > 0 {
                        skipped_partial = true;
                    }
                }
                let mut reader = BufReader::new(file.take(max_bytes));
                let mut line = String::new();
                if skipped_partial {
                    let _ = reader.read_line(&mut line);
                }
                while events.len() < max_events {
                    line.clear();
                    match reader.read_line(&mut line) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {
                            if let Ok(ev) = serde_json::from_str::<StatEvent>(line.trim_end()) {
                                if cutoff.map(|c| ev.ts >= c).unwrap_or(true) {
                                    events.push(ev);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    events
}

/// Read local `stats.jsonl` and compute an anonymized `SavingsSummary` (100% offline).
pub fn compute_savings_summary(
    home_override: Option<&str>,
    since_hours: Option<u64>,
) -> SavingsSummary {
    let events = read_recent_stats_events(
        home_override,
        MAX_STATS_READ_BYTES,
        MAX_STATS_EVENTS,
        since_hours,
    );
    compute_savings_summary_from_events(&events, since_hours)
}

pub fn compute_context_capped_summary_from_events(
    events: &[StatEvent],
    since_hours: Option<u64>,
) -> SavingsSummary {
    let capped: Vec<StatEvent> = events
        .iter()
        .map(|ev| {
            let mut copy = ev.clone();
            copy.raw_bytes = ev.raw_bytes.min(MAX_CONTEXT_RAW_BYTES_PER_EVENT);
            copy
        })
        .collect();
    compute_savings_summary_from_events(&capped, since_hours)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CrossHarnessGain {
    pub harnesses_detected: Vec<String>,
    pub prompt_cache_hit_pct: f64,
    pub cache_savings_usd: f64,
    pub total_tokens: u64,
    pub turns_with_usage: u64,
    pub kv_cache_cold_drops: u64,
    pub prevented_derailments: u64,
    pub context_raw_bytes: u64,
    pub context_direct_tokens_saved: u64,
    pub context_tokens_saved: u64,
    pub context_compression_pct: f64,
    pub context_wall_time_saved_secs: f64,
    pub context_usd_saved: ModelTierUsdSavings,
}

#[derive(Debug, Clone, Serialize)]
struct GainSummaryJson {
    #[serde(flatten)]
    summary: SavingsSummary,
    cross_harness: CrossHarnessGain,
}

pub fn compute_cross_harness_gain(
    home_override: Option<&str>,
    summary: &SavingsSummary,
) -> CrossHarnessGain {
    let explicit_home = home_override.is_some_and(|s| !s.trim().is_empty());
    let home_dir = home_override
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(default_home_dir);
    let report = audit_home_ex(&home_dir, 50, false, false, explicit_home);
    let harnesses_detected: Vec<String> =
        if let Some(obj) = report["harnesses_detected"].as_object() {
            obj.keys().cloned().collect()
        } else if let Some(arr) = report["harnesses_detected"].as_array() {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        } else {
            Vec::new()
        };
    let events = read_recent_stats_events(
        home_override,
        MAX_STATS_READ_BYTES,
        MAX_STATS_EVENTS,
        summary.since_hours,
    );
    let ctx_summary = compute_context_capped_summary_from_events(&events, summary.since_hours);
    let usage = &report["usage_summary"];
    CrossHarnessGain {
        harnesses_detected,
        prompt_cache_hit_pct: report["prompt_cache_hit_pct"].as_f64().unwrap_or(0.0),
        cache_savings_usd: usage["cache_savings_usd"].as_f64().unwrap_or(0.0),
        total_tokens: usage["total_tokens"].as_u64().unwrap_or(0),
        turns_with_usage: usage["turns_with_usage"].as_u64().unwrap_or(0),
        kv_cache_cold_drops: usage["kv_cache_cold_drops"].as_u64().unwrap_or(0),
        prevented_derailments: summary.windows_heals.saturating_add(summary.quality_gates),
        context_raw_bytes: ctx_summary.raw_bytes,
        context_direct_tokens_saved: ctx_summary.direct_tokens_saved,
        context_tokens_saved: ctx_summary.estimated_total_tokens_saved,
        context_compression_pct: ctx_summary.compression_pct,
        context_wall_time_saved_secs: ctx_summary.estimated_wall_time_saved_secs,
        context_usd_saved: ctx_summary.estimated_usd_saved,
    }
}

fn fmt_human_count(n: u64) -> String {
    if n >= 1_000_000_000 {
        format!("{:.2}B", n as f64 / 1_000_000_000.0)
    } else if n >= 1_000_000 {
        format!("{:.2}M", n as f64 / 1_000_000.0)
    } else if n >= 10_000 {
        format!("{:.1}K", n as f64 / 1_000.0)
    } else {
        n.to_string()
    }
}

fn fmt_human_bytes(bytes: u64) -> String {
    if bytes >= 1024 * 1024 * 1024 {
        format!("{:.2} GB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    } else if bytes >= 1024 * 1024 {
        format!("{:.2} MB", bytes as f64 / (1024.0 * 1024.0))
    } else {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    }
}

fn fmt_human_dur(secs: f64) -> String {
    if secs >= 3600.0 {
        format!("{:.1}h", secs / 3600.0)
    } else if secs >= 60.0 {
        format!("{:.1}m", secs / 60.0)
    } else {
        format!("{:.1}s", secs)
    }
}

pub fn render_gain_scorecard(summary: &SavingsSummary, cross: &CrossHarnessGain) -> String {
    let harnesses = if cross.harnesses_detected.is_empty() {
        "local".to_string()
    } else {
        cross.harnesses_detected.join(", ")
    };
    let mut lines = Vec::new();
    lines.push(
        "+----------------------------------------------------------------------+".to_string(),
    );
    lines.push(
        "|  ap gain — Unified Process-RSI Scorecard (100% Local, Zero Upload)   |".to_string(),
    );
    lines.push(
        "+----------------------------------------------------------------------+".to_string(),
    );
    lines.push(format!("  Harnesses Detected   : {harnesses}"));
    lines.push(format!(
        "  Estimated token delta: ~{} ({} diet + {} retry avoided)",
        fmt_human_count(cross.context_tokens_saved),
        fmt_human_count(cross.context_direct_tokens_saved),
        fmt_human_count(summary.retry_tokens_avoided)
    ));
    lines.push(format!(
        "  Est. USD Saved       : Gemini ${:.2} | GPT ${:.2} | Claude ${:.2} (+${:.2} KV cache)",
        cross.context_usd_saved.gemini_usd,
        cross.context_usd_saved.gpt_usd,
        cross.context_usd_saved.claude_usd,
        cross.cache_savings_usd
    ));
    lines.push(format!(
        "  KV Prompt Cache Hit  : {:.1}% ({} turns, {} cold drops)",
        cross.prompt_cache_hit_pct,
        fmt_human_count(cross.turns_with_usage),
        cross.kv_cache_cold_drops
    ));
    lines.push(format!(
        "  Recorded actions     : {} total ({} Windows heals, {} quality gates)",
        cross.prevented_derailments, summary.windows_heals, summary.quality_gates
    ));
    lines.push(format!(
        "  Log Clutter Filtered : {} -> {} (-{:.1}%, ~{} saved)",
        fmt_human_bytes(cross.context_raw_bytes),
        fmt_human_bytes(summary.emitted_bytes),
        cross.context_compression_pct,
        fmt_human_dur(cross.context_wall_time_saved_secs)
    ));
    lines.push(
        "+----------------------------------------------------------------------+".to_string(),
    );
    lines.join("\n")
}

// Explicit, bounded origin labels only. Never copy free-form environment strings,
// command text, account names or session IDs into an attribution label.
const HARNESSES: &[&str] = &[
    "codex",
    "pi",
    "antigravity",
    "dsh",
    "claude-code",
    "opencode",
    "terminal",
];
const FAMILIES: &[&str] = &["gpt", "claude", "gemini", "deepseek", "local"];

fn label(value: Option<&str>, allowed: &'static [&'static str]) -> Option<&'static str> {
    allowed.iter().copied().find(|item| Some(*item) == value)
}

#[derive(Default, Serialize)]
struct Observed {
    harness: &'static str,
    model_family: &'static str,
    command: &'static str,
    calls: u64,
    nonzero: u64,
    input_bytes: u64,
    returned_bytes: u64,
    mod_applied: u64,
    compared: u64,
    selected: u64,
    bytes_avoided: u64,
}

fn origin(event: &StatEvent) -> (&'static str, &'static str) {
    (
        label(event.harness.as_deref(), HARNESSES).unwrap_or("unattributed"),
        label(event.model_family.as_deref(), FAMILIES).unwrap_or("unattributed"),
    )
}

fn observed_report(events: &[StatEvent]) -> Vec<Observed> {
    let mut groups = BTreeMap::new();
    for ev in events {
        let command = match ev.kind.as_str() {
            "exec" => "exec",
            // Old dispatch records included list/search actions with zero placeholders.
            "sieve" if ev.raw_bytes > 0 || ev.out_bytes > 0 => "sieve",
            _ => continue,
        };
        let (harness, model_family) = origin(ev);
        let row = groups
            .entry((harness, model_family, command))
            .or_insert_with(|| Observed {
                harness,
                model_family,
                command,
                ..Default::default()
            });
        row.calls += 1;
        row.nonzero += u64::from(ev.ok == Some(false));
        row.input_bytes = row.input_bytes.saturating_add(ev.raw_bytes);
        row.returned_bytes = row.returned_bytes.saturating_add(ev.out_bytes);
        row.mod_applied += u64::from(command == "sieve" && ev.note.starts_with("mod:"));
        if let Some(baseline) = ev.baseline_bytes.filter(|_| command == "sieve") {
            row.compared += 1;
            if ev.note.starts_with("mod:") && baseline > ev.out_bytes {
                row.selected += 1;
                row.bytes_avoided = row.bytes_avoided.saturating_add(baseline - ev.out_bytes);
            }
        }
    }
    groups.into_values().collect()
}

#[derive(Default, Serialize)]
struct McpObserved {
    harness: &'static str,
    model_family: &'static str,
    tool: String,
    calls: u64,
    failed: u64,
    previews: u64,
    task_calls: u64,
    elapsed_ms: u64,
    returned_bytes: u64,
}

fn mcp_tool(event: &StatEvent) -> &str {
    if event.note == "ap_edit.preview" {
        "ap_edit"
    } else if event.note == "ap_orient.task" {
        "ap_orient"
    } else if event.note == "ap_call.orient.task" {
        "ap_call"
    } else {
        event.note.as_str()
    }
}

// Count top-level tools/call events only. Subcommands and nested ap_call
// executions are implementation details and can also have journal entries.
fn observed_mcp(events: &[StatEvent]) -> Vec<McpObserved> {
    let schema = crate::mcp::mcp_tools_schema();
    let names: std::collections::HashSet<&str> = schema
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|tool| tool["name"].as_str())
        .chain(["ap_call", "ap_discover"])
        .collect();
    let mut groups = BTreeMap::new();
    for event in events.iter().filter(|e| e.kind == "mcp" && e.ok.is_some()) {
        let preview = event.note == "ap_edit.preview";
        let tool = mcp_tool(event);
        if !names.contains(tool) {
            continue;
        }
        let (harness, model_family) = origin(event);
        let row = groups
            .entry((harness, model_family, tool))
            .or_insert_with(|| McpObserved {
                harness,
                model_family,
                tool: tool.to_string(),
                ..Default::default()
            });
        row.calls += 1;
        row.failed += u64::from(event.ok == Some(false));
        row.previews += u64::from(preview && event.ok == Some(true));
        row.task_calls += u64::from(matches!(
            event.note.as_str(),
            "ap_orient.task" | "ap_call.orient.task"
        ));
        row.elapsed_ms = row.elapsed_ms.saturating_add(event.ms.unwrap_or(0));
        row.returned_bytes = row.returned_bytes.saturating_add(event.out_bytes);
    }
    groups.into_values().collect()
}

const SLOW_MS: u64 = 30_000;

#[derive(Default, Serialize)]
struct RunBreakdown {
    calls: u64,
    capture_ms: u64,
    processing_ms: u64,
}

#[derive(Default, Serialize)]
struct Timing {
    harness: &'static str,
    model_family: &'static str,
    command: String,
    calls: u64,
    nonzero: u64,
    p50_ms: u64,
    p95_ms: u64,
    slow: u64,
    slow_nonzero: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    breakdown: Option<RunBreakdown>,
}

// Only named operations have timing rows. Do not infer an action from a
// digest mode or copy a free-form journal note into a report.
fn sieve_operation(event: &StatEvent) -> Option<(&'static str, Option<u64>)> {
    match event.sieve_timing {
        Some(SieveTiming::Run { capture_ms }) => Some(("sieve run", Some(capture_ms))),
        Some(SieveTiming::Pipe) => Some(("sieve pipe", None)),
        None => match event.note.as_str() {
            "run" => Some(("sieve run", None)),
            "pipe" => Some(("sieve pipe", None)),
            "peek" => Some(("sieve peek", None)),
            _ if event.raw_bytes > 0 || event.out_bytes > 0 => Some(("sieve", None)),
            _ => None,
        },
    }
}

fn observed_timings(events: &[StatEvent], mcp: &[McpObserved]) -> Vec<Timing> {
    let tools: std::collections::HashSet<_> = mcp.iter().map(|r| r.tool.as_str()).collect();
    let mut groups = BTreeMap::new();
    for event in events {
        let (Some(ms), Some(ok)) = (event.ms, event.ok) else {
            continue;
        };
        let (command, capture) = match event.kind.as_str() {
            "exec" => ("exec", None),
            "sieve" => match sieve_operation(event) {
                Some(pair) => pair,
                None => continue,
            },
            "mcp" => {
                let tool = mcp_tool(event);
                if !tools.contains(tool) {
                    continue;
                }
                (tool, None)
            }
            _ => continue,
        };
        let (harness, model_family) = origin(event);
        let (row, samples) = groups
            .entry((harness, model_family, command))
            .or_insert_with(|| {
                (
                    Timing {
                        harness,
                        model_family,
                        command: command.to_string(),
                        ..Default::default()
                    },
                    Vec::new(),
                )
            });
        samples.push(ms);
        row.calls += 1;
        row.nonzero += u64::from(!ok);
        row.slow += u64::from(ms >= SLOW_MS);
        row.slow_nonzero += u64::from(ms >= SLOW_MS && !ok);
        if let Some(wait) = capture.filter(|wait| *wait <= ms) {
            let part = row.breakdown.get_or_insert_with(RunBreakdown::default);
            part.calls += 1;
            part.capture_ms = part.capture_ms.saturating_add(wait);
            part.processing_ms = part.processing_ms.saturating_add(ms - wait);
        }
    }
    groups
        .into_values()
        .map(|(mut row, mut samples)| {
            samples.sort_unstable();
            // Nearest rank. Groups are nonempty and limited by MAX_STATS_EVENTS.
            row.p50_ms = samples[samples.len().div_ceil(2) - 1];
            row.p95_ms = samples[(samples.len() * 95).div_ceil(100) - 1];
            row
        })
        .collect()
}

fn print_observed(cli: &StatsCli) {
    let events = read_recent_stats_events(
        cli.home.as_deref(),
        MAX_STATS_READ_BYTES,
        MAX_STATS_EVENTS,
        cli.since_hours,
    );
    let rows = observed_report(&events);
    let mcp = observed_mcp(&events);
    let timings = observed_timings(&events, &mcp);
    if cli.json {
        println!(
            "{}",
            json!({"since_hours":cli.since_hours,"rows":rows,"mcp":mcp,
                "timings":timings,"slow_ms":SLOW_MS,
                "max_events":MAX_STATS_EVENTS,"max_read_bytes":MAX_STATS_READ_BYTES})
        );
        return;
    }
    println!("Local observations / explicit labels only / recent journal tail");
    if rows.is_empty() && mcp.is_empty() && timings.is_empty() {
        println!("No measured commands yet. Try ap sieve run -- cargo test in a Rust project.");
    }
    for r in &timings {
        println!(
            "{} / {} / {}   {} timed   p50 {} ms   p95 {} ms   {} >= {} ms ({} nonzero)",
            r.harness,
            r.model_family,
            r.command,
            r.calls,
            r.p50_ms,
            r.p95_ms,
            r.slow,
            SLOW_MS,
            r.slow_nonzero
        );
        if let Some(b) = &r.breakdown {
            println!("  totals over {} runs with phase data: {} ms capturing command output, {} ms other processing",
                b.calls, b.capture_ms, b.processing_ms);
        }
    }
    if timings.iter().any(|r| r.harness == "unattributed") {
        println!("Missing host labels. Set AP_HARNESS on the ap process to label future calls.");
    }
    for r in mcp {
        println!(
            "{} / {} / MCP {}   {} calls   {} failed   {} previews   {} ms   {} B returned",
            r.harness,
            r.model_family,
            r.tool,
            r.calls,
            r.failed,
            r.previews,
            r.elapsed_ms,
            r.returned_bytes
        );
        if r.task_calls > 0 {
            println!("  {} task-scoped calls", r.task_calls);
        }
    }
    for r in rows {
        println!(
            "{} / {} / {}   {} calls   {} nonzero   {} B -> {} B   {} Mod hits",
            r.harness,
            r.model_family,
            r.command,
            r.calls,
            r.nonzero,
            r.input_bytes,
            r.returned_bytes,
            r.mod_applied
        );
        if r.compared > 0 {
            println!(
                "  same input: {}/{} selected, {} B less than standard digests",
                r.selected, r.compared, r.bytes_avoided
            );
        }
    }
    println!("A call is not a completed task. Nonzero can mean a test failed. See AP_HARNESS and AP_MODEL_FAMILY.");
}

pub fn run_cli(args: &[String]) -> i32 {
    let is_gain = args.first().map(|s| s.as_str()) == Some("gain");
    let cli = match StatsCli::try_parse_from(args) {
        Ok(c) => c,
        Err(e) => {
            let code = if e.use_stderr() { 2 } else { 0 };
            let _ = e.print();
            return code;
        }
    };
    if cli.observed {
        print_observed(&cli);
        return 0;
    }
    let path = stats_file_path(cli.home.as_deref());
    if cli.reset {
        let _ = fs::remove_file(&path);
        if cli.json {
            println!("{}", json!({"ok": true, "reset": true}));
        } else {
            println!("[ap stats] Local token & execution ledger reset.");
        }
        return 0;
    }

    let summary = compute_savings_summary(cli.home.as_deref(), cli.since_hours);

    if is_gain {
        let cross = compute_cross_harness_gain(cli.home.as_deref(), &summary);
        if cli.json {
            let payload = GainSummaryJson {
                summary,
                cross_harness: cross,
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&payload).unwrap_or_default()
            );
        } else {
            println!("{}", render_gain_scorecard(&summary, &cross));
            println!(
                "For measured bytes by explicit host and model labels, run ap gain --observed."
            );
        }
        return 0;
    }

    if cli.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&summary).unwrap_or_default()
        );
        return 0;
    }

    println!("[ap stats] Coding-Agent Efficiency & Thinking-Flow Ledger (100% offline)");
    println!("------------------------------------------------------------------------");
    if summary.total_calls == 0 {
        println!("  No recorded runs yet. Use your coding agent normally (after `ap init`),");
        println!("  then run `ap stats` anytime to see prevented derailments & speedups!");
        return 0;
    }
    println!(
        "  Accelerated Agent Steps      : {} actions",
        summary.total_calls
    );
    println!(
        "  Windows and shell actions   : {} recorded (not confirmed retries)",
        summary.windows_heals
    );
    println!(
        "  1-Shot Edits & Browser Gates : {} verified (Tree-sitter AST + Headless Edge/Chrome + 0-slop)",
        summary.quality_gates
    );
    println!(
        "  Working-Memory Noise Filtered: {:.1} KB -> {:.1} KB (-{:.1}% log/context clutter)",
        summary.raw_bytes as f64 / 1024.0,
        summary.emitted_bytes as f64 / 1024.0,
        summary.compression_pct
    );
    println!(
        "  Byproduct Token Savings      : ~{} wasted tokens avoided (~{} diet + ~{} retry)",
        summary.estimated_total_tokens_saved,
        summary.direct_tokens_saved,
        summary.retry_tokens_avoided
    );
    println!(
        "  Est. Wall Time & API Savings : ~{:.1}s saved | Gemini ${:.4} | GPT ${:.4} | Claude ${:.4}",
        summary.estimated_wall_time_saved_secs,
        summary.estimated_usd_saved.gemini_usd,
        summary.estimated_usd_saved.gpt_usd,
        summary.estimated_usd_saved.claude_usd
    );
    if !summary.by_kind.is_empty() {
        let mut ranked: Vec<(&String, &u64)> = summary.by_kind.iter().collect();
        ranked.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
        let summary_line = ranked
            .into_iter()
            .take(6)
            .map(|(k, c)| format!("{k}={c}"))
            .collect::<Vec<_>>()
            .join(", ");
        println!("  Top Primitives Breakdown     : {summary_line}");
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stats_concurrent_16_threads_zero_malformed_lines() {
        let dir = tempfile::tempdir().unwrap();
        let ap_home = dir.path().join("ap_home");
        fs::create_dir_all(&ap_home).unwrap();
        let _guard = ApHomeTestGuard::set(&ap_home);

        let threads = 16usize;
        let per_thread = 20usize;
        std::thread::scope(|s| {
            for tid in 0..threads {
                s.spawn(move || {
                    for iter in 0..per_thread {
                        let ok = !(tid == 0 && iter == 0);
                        let err = (!ok).then_some("simulated error");
                        record_event_ex(
                            "search",
                            (tid * 100 + iter) as u64,
                            42,
                            0,
                            0,
                            "concurrent-test",
                            ok,
                            (iter as u64) + 1,
                            err,
                        );
                    }
                });
            }
        });

        let raw = fs::read_to_string(stats_file_path(None)).unwrap();
        let lines: Vec<&str> = raw.lines().collect();
        assert!(
            lines.len() >= threads * per_thread,
            "expected at least {} lines, got {}",
            threads * per_thread,
            lines.len()
        );
        let mut concurrent_cnt = 0usize;
        let mut err_cnt = 0usize;
        for (idx, ln) in lines.iter().enumerate() {
            let ev: StatEvent = serde_json::from_str(ln)
                .unwrap_or_else(|e| panic!("malformed stats.jsonl line {}: {e}: {ln:?}", idx + 1));
            // Parallel unit tests outside AP_HOME_TEST_LOCK may also emit record_event_ex calls
            // into AP_HOME while this test runs; verify every line is well-formed JSON and count
            // specifically our 16-thread tagged events.
            if ev.note == "concurrent-test" {
                concurrent_cnt += 1;
                assert!(ev.ok.is_some());
                assert!(ev.ms.is_some());
                if ev.ok == Some(false) {
                    err_cnt += 1;
                    assert_eq!(ev.err.as_deref(), Some("simulated error"));
                }
            }
        }
        assert_eq!(
            concurrent_cnt,
            threads * per_thread,
            "expected exact concurrent-test event count without dropped/merged lines"
        );
        assert_eq!(err_cnt, 1);
    }

    #[test]
    fn savings_summary_computes_deterministic_roi_and_redacts_paths_commands_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let stats_dir = home.join(".agent-primitives");
        fs::create_dir_all(&stats_dir).unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let old_ts = now.saturating_sub(48 * 3600);

        let lines = [
            serde_json::to_string(&StatEvent {
                sieve_timing: None,
                baseline_bytes: None,
                harness: None,
                model_family: None,
                ts: now,
                kind: "sieve".to_string(),
                raw_bytes: 400_000,
                out_bytes: 40_000,
                win_heals: 0,
                guards: 0,
                note: "curl -H 'Authorization: Bearer SECRET_CANARY_9911' https://internal.invalid"
                    .to_string(),
                ok: Some(true),
                ms: Some(18),
                err: None,
            })
            .unwrap(),
            serde_json::to_string(&StatEvent {
                sieve_timing: None,
                baseline_bytes: None,
                harness: None,
                model_family: None,
                ts: now,
                kind: "exec".to_string(),
                raw_bytes: 80_000,
                out_bytes: 20_000,
                win_heals: 2,
                guards: 1,
                note: "/private/workspace/secret_project/run.sh".to_string(),
                ok: Some(false),
                ms: Some(120),
                err: Some("FAIL_PATH=/home/alice/.ssh/id_rsa TOKEN=sk-secret-canary".to_string()),
            })
            .unwrap(),
            serde_json::to_string(&StatEvent {
                sieve_timing: None,
                baseline_bytes: None,
                harness: None,
                model_family: None,
                ts: now,
                kind: "bad/cmd --token=SECRET_KIND_8822".to_string(),
                raw_bytes: 20_000,
                out_bytes: 4_000,
                win_heals: 0,
                guards: 2,
                note: "canary_note".to_string(),
                ok: Some(true),
                ms: Some(45),
                err: None,
            })
            .unwrap(),
            // Stale event (>48h old): included when since_hours=None, excluded when since_hours=Some(24)
            serde_json::to_string(&StatEvent {
                sieve_timing: None,
                baseline_bytes: None,
                harness: None,
                model_family: None,
                ts: old_ts,
                kind: "atlas".to_string(),
                raw_bytes: 1_000_000,
                out_bytes: 100_000,
                win_heals: 5,
                guards: 3,
                note: "stale".to_string(),
                ok: Some(true),
                ms: Some(900),
                err: None,
            })
            .unwrap(),
        ];
        fs::write(
            stats_dir.join("stats.jsonl"),
            format!("{}\n", lines.join("\n")),
        )
        .unwrap();

        let home_s = home.to_string_lossy().to_string();
        let s24 = compute_savings_summary(Some(&home_s), Some(24));
        assert_eq!(s24.total_calls, 3);
        assert_eq!(s24.raw_bytes, 500_000);
        assert_eq!(s24.emitted_bytes, 64_000);
        assert_eq!(s24.saved_bytes, 436_000);
        assert_eq!(s24.compression_pct, 87.2);
        assert_eq!(s24.windows_heals, 2);
        assert_eq!(s24.quality_gates, 3);
        assert_eq!(s24.direct_tokens_saved, 109_000);
        assert_eq!(s24.retry_tokens_avoided, 7_000);
        assert_eq!(s24.estimated_total_tokens_saved, 116_000);
        assert_eq!(s24.error_count, 1);
        assert_eq!(s24.p95_ms, Some(120));
        assert_eq!(s24.since_hours, Some(24));
        // 2*12 + 3*3 + 3*0.25 + 109000/4000 = 24 + 9 + 0.75 + 27.25 = 61.0s
        assert_eq!(s24.estimated_wall_time_saved_secs, 61.0);
        // 116k tokens: Gemini=0.145, Claude=0.348, GPT=0.29
        assert_eq!(s24.estimated_usd_saved.gemini_usd, 0.145);
        assert_eq!(s24.estimated_usd_saved.claude_usd, 0.348);
        assert_eq!(s24.estimated_usd_saved.gpt_usd, 0.29);
        assert_eq!(s24.by_kind.get("sieve"), Some(&1));
        assert_eq!(s24.by_kind.get("exec"), Some(&1));
        assert_eq!(s24.by_kind.get("other"), Some(&1));

        // Privacy redline: ZERO raw commands, file paths, or secrets in serialized JSON
        let serialized = serde_json::to_string(&s24).unwrap();
        for forbidden in [
            "SECRET_CANARY_9911",
            "SECRET_KIND_8822",
            "sk-secret-canary",
            "id_rsa",
            "secret_project",
            "internal.invalid",
            "canary_note",
        ] {
            assert!(
                !serialized.contains(forbidden),
                "SavingsSummary leaked sensitive token `{forbidden}`: {serialized}"
            );
        }

        let s_all = compute_savings_summary(Some(&home_s), None);
        assert_eq!(s_all.total_calls, 4);
        assert_eq!(s_all.windows_heals, 7);

        // Empty home -> deterministic zeros
        let empty_dir = tempfile::tempdir().unwrap();
        let empty_s = compute_savings_summary(Some(&empty_dir.path().to_string_lossy()), None);
        assert_eq!(empty_s.total_calls, 0);
        assert_eq!(empty_s.estimated_wall_time_saved_secs, 0.0);
        assert_eq!(empty_s.estimated_usd_saved.claude_usd, 0.0);
    }

    #[test]
    fn gain_json_remains_backward_compatible_with_savings_summary_and_caps_disk_scans() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let stats_dir = home.join(".agent-primitives");
        fs::create_dir_all(&stats_dir).unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let giant_scan = StatEvent {
            sieve_timing: None,
            baseline_bytes: None,
            harness: None,
            model_family: None,
            ts: now,
            kind: "ls".to_string(),
            raw_bytes: 10_000_000_000,
            out_bytes: 512,
            win_heals: 0,
            guards: 0,
            note: "du".to_string(),
            ok: Some(true),
            ms: Some(15),
            err: None,
        };
        fs::write(
            stats_dir.join("stats.jsonl"),
            format!("{}\n", serde_json::to_string(&giant_scan).unwrap()),
        )
        .unwrap();

        let home_s = home.to_string_lossy().to_string();
        let summary = compute_savings_summary(Some(&home_s), None);
        let cross = compute_cross_harness_gain(Some(&home_s), &summary);
        assert_eq!(cross.context_raw_bytes, MAX_CONTEXT_RAW_BYTES_PER_EVENT);
        assert!(cross.context_tokens_saved <= MAX_CONTEXT_RAW_BYTES_PER_EVENT / 4);
        assert!(cross.context_usd_saved.gemini_usd < 0.05);

        let payload = GainSummaryJson {
            summary: summary.clone(),
            cross_harness: cross.clone(),
        };
        let json_str = serde_json::to_string(&payload).unwrap();
        let decoded_summary: SavingsSummary = serde_json::from_str(&json_str).unwrap();
        assert_eq!(decoded_summary, summary);
        let val: serde_json::Value = serde_json::from_str(&json_str).unwrap();
        assert!(val.get("cross_harness").is_some());

        let scorecard = render_gain_scorecard(&summary, &cross);
        assert!(scorecard.contains("ap gain"));
        assert!(scorecard.contains("KV Prompt Cache Hit"));
        assert!(scorecard.contains("Recorded actions"));
    }
}
