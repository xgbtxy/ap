use crate::audit::{audit_home_ex, default_home_dir, Counters};
use crate::stats::{stats_file_path, StatEvent};
use clap::{Parser, ValueEnum};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read};
use std::path::PathBuf;

const MAX_MINE_STATS_BYTES: u64 = 16 * 1024 * 1024;
const MAX_MINE_STATS_EVENTS: usize = 200_000;

#[derive(Clone, Copy, Debug, ValueEnum, PartialEq, Eq)]
enum MineFormat {
    Md,
    Json,
}

#[derive(Parser, Debug)]
#[command(
    name = "mine",
    about = "Local zero-telemetry Process-RSI friction miner (Top-N wasted-token tools & Mod briefs)"
)]
struct MineCli {
    /// Override home directory for local session & stats scan
    #[arg(long)]
    home: Option<String>,
    /// Number of top friction tools/commands to emit
    #[arg(long, default_value_t = 5)]
    top: usize,
    /// Maximum sessions per harness to scan
    #[arg(long, default_value_t = 50)]
    max_sessions: usize,
    /// Output format (`md` or `json`)
    #[arg(long, value_enum, default_value_t = MineFormat::Md)]
    format: MineFormat,
    /// Emit machine-readable JSON output (alias for `--format json`)
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FrictionCandidate {
    pub name: String,
    pub source: String,
    pub category: String,
    pub events: u64,
    pub retries: u64,
    pub avg_latency_ms: u64,
    pub wasted_tokens: u64,
    pub friction_score: u64,
    pub mod_init_cmd: String,
    pub mod_brief: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MineReport {
    pub privacy_guarantee: String,
    pub harnesses_detected: Vec<String>,
    pub stats_events_scanned: u64,
    pub top_n: usize,
    pub candidates: Vec<FrictionCandidate>,
    pub agent_brief: String,
}

fn sanitize_tool_slug(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty()
        || trimmed.len() > 32
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return "custom-tool".to_string();
    }
    trimmed
}

#[derive(Default)]
pub struct KindAgg {
    calls: u64,
    errors: u64,
    win_heals: u64,
    raw_bytes: u64,
    out_bytes: u64,
    total_ms: u64,
    ms_count: u64,
}

fn read_stats_aggregates(home_override: Option<&str>) -> (u64, BTreeMap<String, KindAgg>) {
    let path = stats_file_path(home_override);
    let mut aggs: BTreeMap<String, KindAgg> = BTreeMap::new();
    let mut total = 0u64;

    if let Ok(meta) = fs::symlink_metadata(&path) {
        if !meta.file_type().is_symlink() && meta.is_file() {
            if let Ok(file) = File::open(&path) {
                let mut reader = BufReader::new(file.take(MAX_MINE_STATS_BYTES));
                let mut line = String::new();
                while total < MAX_MINE_STATS_EVENTS as u64 {
                    line.clear();
                    match reader.read_line(&mut line) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {
                            if let Ok(ev) = serde_json::from_str::<StatEvent>(line.trim_end()) {
                                total = total.saturating_add(1);
                                let key = sanitize_tool_slug(&ev.kind);
                                let entry = aggs.entry(key).or_default();
                                entry.calls = entry.calls.saturating_add(1);
                                if ev.ok == Some(false) {
                                    entry.errors = entry.errors.saturating_add(1);
                                }
                                entry.win_heals =
                                    entry.win_heals.saturating_add(ev.win_heals as u64);
                                entry.raw_bytes = entry.raw_bytes.saturating_add(ev.raw_bytes);
                                entry.out_bytes = entry.out_bytes.saturating_add(ev.out_bytes);
                                if let Some(ms) = ev.ms {
                                    entry.total_ms = entry.total_ms.saturating_add(ms);
                                    entry.ms_count = entry.ms_count.saturating_add(1);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    (total, aggs)
}

fn push_audit_candidate(
    out: &mut Vec<FrictionCandidate>,
    name: &str,
    category: &str,
    events: u64,
    retries: u64,
    tok_per_event: u64,
    mod_brief: &str,
) {
    if events == 0 && retries == 0 {
        return;
    }
    let wasted_tokens = events.saturating_mul(tok_per_event);
    let friction_score = wasted_tokens.saturating_add(retries.saturating_mul(1_500));
    out.push(FrictionCandidate {
        name: name.to_string(),
        source: "audit".to_string(),
        category: category.to_string(),
        events,
        retries,
        avg_latency_ms: 0,
        wasted_tokens,
        friction_score,
        mod_init_cmd: format!("ap mod init tool {name}"),
        mod_brief: mod_brief.to_string(),
    });
}

pub fn mine_friction_from_parts(
    counters: &Counters,
    harnesses: Vec<String>,
    stats_events_scanned: u64,
    stats_aggs: BTreeMap<String, KindAgg>,
    top_n: usize,
) -> MineReport {
    let mut candidates: Vec<FrictionCandidate> = Vec::new();

    push_audit_candidate(
        &mut candidates,
        "unfiltered-cli-output",
        "build",
        (counters.outputs_over_8kb + counters.output_truncation_spill) as u64,
        counters.output_truncation_spill as u64,
        2_400,
        "Wrap high-volume build/test stdout via `ap sieve` rules to drop >80% boilerplate while preserving failures.",
    );
    push_audit_candidate(
        &mut candidates,
        "blind-file-reread",
        "cli",
        (counters.redundant_same_file_rereads + counters.shell_line_slice_read) as u64,
        counters.redundant_same_file_rereads as u64,
        1_500,
        "Route repeated file/line-slice reads through `ap splice view` AST symbol extraction.",
    );
    push_audit_candidate(
        &mut candidates,
        "broad-shell-search",
        "cli",
        counters.shell_broad_search as u64,
        0,
        1_200,
        "Replace broad recursive shell grep/find calls with `ap atlas` / `ap search` compact structural maps.",
    );
    push_audit_candidate(
        &mut candidates,
        "inline-probe-script",
        "debugger",
        (counters.adhoc_inline_python
            + counters.import_syspath_error
            + counters.shell_quoting_collision) as u64,
        (counters.import_syspath_error + counters.shell_quoting_collision) as u64,
        1_800,
        "Replace brittle inline `python -c` / quoting probes with `ap probe` or a dedicated typed tool wrapper.",
    );
    push_audit_candidate(
        &mut candidates,
        "fragile-patch-edit",
        "cli",
        (counters.patch_target_mismatch + counters.encoding_utf8_crash) as u64,
        counters.patch_target_mismatch as u64,
        2_000,
        "Use `ap splice apply --stdin` symbol-anchored edits to eliminate target mismatches and UTF-8 crashes.",
    );
    push_audit_candidate(
        &mut candidates,
        "unbounded-retry-loop",
        "cli",
        counters.identical_retry_loops as u64,
        counters.identical_retry_loops as u64,
        3_500,
        "Enforce `ap guard` / circuit-breaker post-conditions so identical failing commands halt after 1 retry.",
    );
    push_audit_candidate(
        &mut candidates,
        "hanging-shell-command",
        "build",
        counters.shell_timeouts as u64,
        counters.shell_timeouts as u64,
        2_500,
        "Wrap long-running commands with explicit timeout & non-blocking `ap winjob` / stdin-close guards.",
    );

    for (kind, agg) in stats_aggs {
        if agg.errors == 0 && agg.win_heals == 0 && agg.out_bytes < 40_000 {
            continue;
        }
        let avg_ms = agg.total_ms.checked_div(agg.ms_count).unwrap_or(0);
        let retries = agg.errors.saturating_add(agg.win_heals);
        let wasted_tokens = (agg.out_bytes / 4)
            .saturating_add(agg.errors.saturating_mul(1_200))
            .saturating_add(agg.win_heals.saturating_mul(3_500));
        let friction_score = wasted_tokens
            .saturating_add(retries.saturating_mul(1_500))
            .saturating_add(avg_ms.saturating_mul(2));
        let name = format!("stat-{kind}");
        candidates.push(FrictionCandidate {
            mod_init_cmd: format!("ap mod init tool {name}"),
            mod_brief: format!(
                "Observed {} calls ({} errors, {} heals, avg {}ms) for `{kind}` — add deterministic sieve/wrapper fixture.",
                agg.calls, agg.errors, agg.win_heals, avg_ms
            ),
            name,
            source: "stats".to_string(),
            category: "custom".to_string(),
            events: agg.calls,
            retries,
            avg_latency_ms: avg_ms,
            wasted_tokens,
            friction_score,
        });
    }

    candidates.sort_by(|a, b| {
        b.friction_score
            .cmp(&a.friction_score)
            .then_with(|| b.wasted_tokens.cmp(&a.wasted_tokens))
            .then_with(|| a.name.cmp(&b.name))
    });
    candidates.truncate(top_n.max(1));

    let agent_brief = if candidates.is_empty() {
        "No significant local friction detected yet. Run coding sessions normally, then re-run `ap mine`.".to_string()
    } else {
        let top = &candidates[0];
        format!(
            "Top friction: `{}` ({} events, {} retries, ~{} wasted tokens). Scaffold a targeted Mod with `{}` and verify via `ap mod verify mods/tools/{}`.",
            top.name, top.events, top.retries, top.wasted_tokens, top.mod_init_cmd, top.name
        )
    };

    MineReport {
        privacy_guarantee: "100% local & strictly anonymized: zero prompts, zero file paths, zero raw commands/secrets emitted.".to_string(),
        harnesses_detected: harnesses,
        stats_events_scanned,
        top_n,
        candidates,
        agent_brief,
    }
}

pub fn mine_home(home_override: Option<&str>, top_n: usize, max_sessions: usize) -> MineReport {
    let explicit_home = home_override.is_some_and(|s| !s.trim().is_empty());
    let home_dir = home_override
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(default_home_dir);

    let audit = audit_home_ex(&home_dir, max_sessions, false, false, explicit_home);
    let counters: Counters =
        serde_json::from_value(audit["aggregate_friction_counts"].clone()).unwrap_or_default();
    let harnesses: Vec<String> = if let Some(obj) = audit["harnesses_detected"].as_object() {
        obj.keys().cloned().collect()
    } else if let Some(arr) = audit["harnesses_detected"].as_array() {
        arr.iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect()
    } else {
        Vec::new()
    };

    let (stats_scanned, stats_aggs) = read_stats_aggregates(home_override);
    mine_friction_from_parts(&counters, harnesses, stats_scanned, stats_aggs, top_n)
}

pub fn render_mine_markdown(report: &MineReport) -> String {
    let mut lines = Vec::new();
    lines.push("# ap mine — Local Process-RSI Friction Report (Zero Upload)".to_string());
    lines.push(format!(
        "- Harnesses: {} | Stats Events: {} | Top-{}",
        if report.harnesses_detected.is_empty() {
            "none".to_string()
        } else {
            report.harnesses_detected.join(", ")
        },
        report.stats_events_scanned,
        report.top_n
    ));
    if report.candidates.is_empty() {
        lines.push("- No friction hotspots detected yet.".to_string());
        return lines.join("\n");
    }
    lines.push("".to_string());
    lines.push(
        "| # | Friction Target | Cat | Events | Retries | ~Wasted Tok | Avg ms | Scaffold |"
            .to_string(),
    );
    lines.push("|---|---|---|---:|---:|---:|---:|---|".to_string());
    for (idx, c) in report.candidates.iter().enumerate() {
        lines.push(format!(
            "| {} | `{}` | {} | {} | {} | {} | {} | `{}` |",
            idx + 1,
            c.name,
            c.category,
            c.events,
            c.retries,
            c.wasted_tokens,
            c.avg_latency_ms,
            c.mod_init_cmd
        ));
    }
    lines.push("".to_string());
    lines.push("## Coding-Agent Mod Brief".to_string());
    lines.push(report.agent_brief.clone());
    lines.join("\n")
}

pub fn run_cli(args: &[String]) -> i32 {
    let cli = match MineCli::try_parse_from(args) {
        Ok(c) => c,
        Err(e) => {
            let code = if e.use_stderr() { 2 } else { 0 };
            let _ = e.print();
            return code;
        }
    };

    let report = mine_home(cli.home.as_deref(), cli.top, cli.max_sessions);
    if cli.json || cli.format == MineFormat::Json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_default()
        );
    } else {
        println!("{}", render_mine_markdown(&report));
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn mine_ranks_top_friction_and_redacts_secrets_and_paths() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let stats_dir = home.join(".agent-primitives");
        fs::create_dir_all(&stats_dir).unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let ev = StatEvent {
            ts: now,
            kind: "exec".to_string(),
            raw_bytes: 200_000,
            out_bytes: 80_000,
            win_heals: 3,
            guards: 1,
            note: "/secret/path/token=sk-canary-999".to_string(),
            ok: Some(false),
            ms: Some(450),
            err: Some("SECRET_CANARY_ERR /home/alice/.ssh/id_rsa".to_string()),
        };
        fs::write(
            stats_dir.join("stats.jsonl"),
            format!("{}\n", serde_json::to_string(&ev).unwrap()),
        )
        .unwrap();

        let home_s = home.to_string_lossy().to_string();
        let report = mine_home(Some(&home_s), 5, 10);
        assert!(!report.candidates.is_empty());
        assert_eq!(report.candidates[0].name, "stat-exec");
        assert!(report.candidates[0]
            .mod_init_cmd
            .contains("ap mod init tool"));

        let json_out = serde_json::to_string(&report).unwrap();
        for forbidden in [
            "sk-canary-999",
            "SECRET_CANARY_ERR",
            "id_rsa",
            "/secret/path",
        ] {
            assert!(
                !json_out.contains(forbidden),
                "mine leaked `{forbidden}`: {json_out}"
            );
        }
    }

    #[test]
    fn mine_ranks_audit_counters_by_friction_score() {
        let counters = Counters {
            outputs_over_8kb: 10,
            output_truncation_spill: 2,
            shell_broad_search: 3,
            identical_retry_loops: 4,
            ..Default::default()
        };
        let report = mine_friction_from_parts(
            &counters,
            vec!["codex_cli".to_string()],
            0,
            BTreeMap::new(),
            2,
        );
        assert_eq!(report.candidates.len(), 2);
        assert_eq!(report.candidates[0].name, "unfiltered-cli-output");
        assert_eq!(report.candidates[1].name, "unbounded-retry-loop");
        assert!(report.agent_brief.contains("unfiltered-cli-output"));
    }

    #[test]
    fn mine_empty_home_returns_empty_candidates() {
        let dir = tempfile::tempdir().unwrap();
        let home_s = dir.path().to_string_lossy().to_string();
        let report = mine_home(Some(&home_s), 5, 5);
        assert!(report.candidates.is_empty());
        let md = render_mine_markdown(&report);
        assert!(md.contains("No friction hotspots detected yet"));
    }
}
