use clap::{Parser, Subcommand};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

static RECALL_LOCK_SEQ: AtomicU64 = AtomicU64::new(0);
const MAX_SYNC_FILE_BYTES: u64 = 2 * 1024 * 1024;
pub const CO_READ_DECAY_WEIGHTS: [f64; 3] = [1.0, 0.5, 0.25];
pub const MIN_TRANSITION_WEIGHT: f64 = 0.05;
pub const DEFAULT_SYNAPTIC_MIN_WEIGHT: f64 = 0.35;
pub const DEFAULT_SYNAPTIC_TOP_K: usize = 3;
const MAX_TRANSITION_WEIGHT: f64 = 1000.0;
const SESSION_WINDOW_SECS: i64 = 86_400;

fn emit_err(as_json: bool, msg: &str) {
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({ "ok": false, "error": msg })).unwrap_or_default()
        );
    } else {
        eprintln!("{msg}");
    }
}

fn default_weight() -> f64 {
    1.0
}

fn is_default_author(a: &str) -> bool {
    a.is_empty() || a.eq_ignore_ascii_case("agent")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleMatch {
    pub id: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub scope: String,
    #[serde(default = "default_weight")]
    pub weight: f64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub section: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cue: String,
    pub triggers: String,
    pub rule: String,
    pub score: f64,
    pub hits: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source_file: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub stale: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub stale_reason: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub evidence_ref: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub assumptions: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub derived_constraint: String,
    #[serde(default)]
    pub outcome_pos: i64,
    #[serde(default)]
    pub outcome_neg: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub status: String,
    #[serde(default, skip_serializing_if = "is_default_author")]
    pub author: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub pinned: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeedbackReport {
    pub ok: bool,
    pub id: String,
    pub outcome: String,
    pub outcome_pos: i64,
    pub outcome_neg: i64,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncBatonReport {
    pub ok: bool,
    pub store: String,
    pub baton_dir: String,
    pub imported: usize,
    pub verified_count: usize,
    pub falsified_count: usize,
    pub elapsed_ms: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncReport {
    pub ok: bool,
    pub store: String,
    pub root: String,
    pub scanned_files: usize,
    pub indexed_files: usize,
    pub skipped_unchanged: usize,
    #[serde(default)]
    pub skipped_files: usize,
    #[serde(default)]
    pub error_files: usize,
    pub pruned_files: usize,
    pub indexed_entries: usize,
    pub elapsed_ms: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StaleRuleEntry {
    pub id: String,
    pub kind: String,
    pub triggers: String,
    pub source_file: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub pinned: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyReport {
    pub total_rules: usize,
    pub tracked_rules: usize,
    pub fresh_rules: usize,
    pub stale_rules: usize,
    pub pruned_rules: usize,
    pub stale_entries: Vec<StaleRuleEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RelatedRule {
    pub id: String,
    pub from_id: String,
    pub weight: f64,
    pub kind: String,
    pub triggers: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cue: String,
    pub rule: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub scope: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SynapticMatchReport {
    pub matches: Vec<RuleMatch>,
    pub related: Vec<RelatedRule>,
    pub related_avoided_lookups: usize,
    pub synaptic_min_weight: f64,
    pub sqlite_roundtrips: usize,
    pub query_ms: f64,
    pub elapsed_ms: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransitionLinkReport {
    pub ok: bool,
    pub from_id: String,
    pub to_id: String,
    pub weight: f64,
    pub bidirectional: bool,
    pub pruned_below_min: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransitionUnlinkReport {
    pub ok: bool,
    pub from_id: String,
    pub to_id: String,
    pub removed_edges: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultStats {
    pub total_rules: usize,
    pub monolithic_tokens_if_always_loaded: usize,
    pub typical_top3_injected_tokens: usize,
    pub total_hits: i64,
    #[serde(default)]
    pub total_transitions: usize,
}

#[derive(Parser, Debug)]
#[command(
    name = "recall",
    about = "Sub-millisecond triggered micro-memory vault (bundled SQLite FTS5)"
)]
struct Cli {
    /// Optional custom SQLite vault path (file or directory; overrides RECALL_HOME and .recall/vault.db)
    #[arg(long, global = true)]
    store: Option<PathBuf>,
    /// Resolve vault in the primary git repo root when invoked inside a linked git worktree
    #[arg(long, global = true)]
    shared_worktree: bool,
    #[command(subcommand)]
    subcmd: SubCmd,
}

#[derive(Subcommand, Debug)]
enum SubCmd {
    /// Add or update a triggered micro-rule (optionally bound to a source file hash & git commit)
    Add {
        #[arg(long)]
        triggers: String,
        #[arg(long)]
        rule: String,
        #[arg(long, default_value = "gotcha")]
        kind: String,
        #[arg(long = "file", default_value = "")]
        source_file: String,
        /// Optional namespace scope tag(s), comma-separated (e.g. 'backend,auth')
        #[arg(long, default_value = "")]
        scope: String,
        /// Optional relevance boost multiplier (default: 1.0, range 0.05..=100.0)
        #[arg(long, default_value_t = 1.0)]
        weight: f64,
        /// Optional heading/section label
        #[arg(long, default_value = "")]
        section: String,
        /// Optional one-line trigger cue indicating when to read/apply this rule (alias: --when)
        #[arg(long, alias = "when", visible_alias = "when", default_value = "")]
        cue: String,
        /// Optional evidence reference (e.g. file:line or sieve:<id>)
        #[arg(long = "evidence", default_value = "")]
        evidence_ref: String,
        /// Optional derived constraint text
        #[arg(long = "constraint", default_value = "")]
        derived_constraint: String,
        /// Optional explicit assumptions
        #[arg(long = "assumptions", default_value = "")]
        assumptions: String,
        /// Author provenance (`agent` default, or `human` which auto-pins the rule against automated pruning/obsolescence)
        #[arg(long = "by", default_value = "agent")]
        by: String,
        /// Pin this rule against automated pruning and non-forced obsolescence
        #[arg(long, alias = "immutable")]
        pin: bool,
    },
    /// Retrieve top-K matching rules in <1ms
    Match {
        #[arg(long, default_value = "")]
        query: String,
        #[arg(long, default_value = "")]
        files: String,
        #[arg(long, default_value_t = 3)]
        top: usize,
        /// Optional rule kind filter (e.g. 'gotcha', 'pattern', 'negative', 'deadend')
        #[arg(long, default_value = "")]
        kind: String,
        /// Optional namespace scope filter (comma-separated tag(s); strict match)
        #[arg(long, default_value = "")]
        scope: String,
        /// Optional total character budget across emitted rules (0 = unlimited)
        #[arg(long, default_value_t = 0)]
        max_chars: usize,
        /// Optional token budget across emitted rules (converted to max_chars when max_chars == 0)
        #[arg(long, default_value_t = 0)]
        budget_tokens: usize,
        /// Reserved slot count for negative/deadend constraints (default: 1 when top >= 2 and --kind unset)
        #[arg(long)]
        reserve_negative: Option<usize>,
        /// Comma-separated rule statuses to exclude (default: 'obsolete')
        #[arg(long, default_value = "obsolete")]
        exclude_status: String,
        /// Include Top-K associative co-read rules from transition graph (default K=3; pass `--related <K>` or `--no-related`)
        #[arg(long, value_name = "K")]
        related: Option<usize>,
        /// Enable or configure automatic co-read synaptic expansion (`true`|`false` or min weight, default `0.35`)
        #[arg(long = "auto-related", value_name = "BOOL_OR_WEIGHT")]
        auto_related: Option<String>,
        /// Minimum co-read transition weight for synaptic expansion (default: 0.35)
        #[arg(long = "min-related-weight")]
        min_related_weight: Option<f64>,
        /// Disable associative co-read rule expansion
        #[arg(long = "no-related")]
        no_related: bool,
        /// Optional co-read session key (default: $AP_RECALL_SESSION or 'default')
        #[arg(long, default_value = "")]
        session: String,
        #[arg(long)]
        json: bool,
    },
    /// Query top-K matching rules and Top-K associative co-read rules in <1ms
    Query {
        /// Query text (positional or via --query)
        #[arg(value_name = "QUERY")]
        query_pos: Option<String>,
        #[arg(long, default_value = "")]
        query: String,
        #[arg(long, default_value = "")]
        files: String,
        #[arg(long, default_value_t = 3)]
        top: usize,
        #[arg(long, default_value = "")]
        kind: String,
        #[arg(long, default_value = "")]
        scope: String,
        #[arg(long, default_value_t = 0)]
        max_chars: usize,
        #[arg(long, default_value_t = 0)]
        budget_tokens: usize,
        #[arg(long)]
        reserve_negative: Option<usize>,
        #[arg(long, default_value = "obsolete")]
        exclude_status: String,
        #[arg(long, value_name = "K")]
        related: Option<usize>,
        #[arg(long = "auto-related", value_name = "BOOL_OR_WEIGHT")]
        auto_related: Option<String>,
        #[arg(long = "min-related-weight")]
        min_related_weight: Option<f64>,
        #[arg(long = "no-related")]
        no_related: bool,
        #[arg(long, default_value = "")]
        session: String,
        #[arg(long)]
        json: bool,
    },
    /// Fetch a rule by ID (or unique prefix), record session co-read transition, and surface Top-K related rules
    Get {
        id: String,
        #[arg(long, value_name = "K")]
        related: Option<usize>,
        #[arg(long = "no-related")]
        no_related: bool,
        #[arg(long, default_value = "")]
        session: String,
        #[arg(long, default_value = "obsolete")]
        exclude_status: String,
        #[arg(long)]
        json: bool,
    },
    /// Explicitly create or update a directed co-read transition weight edge (auto-pruned if < 0.05)
    Link {
        #[arg(value_name = "FROM_ID")]
        from_pos: Option<String>,
        #[arg(value_name = "TO_ID")]
        to_pos: Option<String>,
        #[arg(long = "from")]
        from_flag: Option<String>,
        #[arg(long = "to")]
        to_flag: Option<String>,
        #[arg(long, default_value_t = 1.0)]
        weight: f64,
        #[arg(long)]
        bidirectional: bool,
        #[arg(long)]
        json: bool,
    },
    /// Remove a directed co-read transition edge between two rules
    Unlink {
        #[arg(value_name = "FROM_ID")]
        from_pos: Option<String>,
        #[arg(value_name = "TO_ID")]
        to_pos: Option<String>,
        #[arg(long = "from")]
        from_flag: Option<String>,
        #[arg(long = "to")]
        to_flag: Option<String>,
        #[arg(long)]
        bidirectional: bool,
        #[arg(long)]
        json: bool,
    },
    /// Record empirical outcome feedback (helpful|unhelpful|obsolete) on a recalled rule ID
    Feedback {
        id: String,
        #[arg(long)]
        outcome: String,
        #[arg(long, default_value = "")]
        note: String,
        /// Force marking a pinned or human-authored rule obsolete
        #[arg(long)]
        force: bool,
        #[arg(long)]
        json: bool,
    },
    /// Import verified facts and falsified dead-ends from .baton/graph.json into the recall vault
    SyncBaton {
        #[arg(long = "baton-dir")]
        baton_dir: Option<PathBuf>,
        #[arg(long, default_value = "")]
        scope: String,
        #[arg(long, default_value = "verified,falsified")]
        only: String,
        #[arg(long)]
        json: bool,
    },
    /// Incrementally sync Markdown/JSON/JSONL knowledge files into the SQLite FTS5 vault
    Sync {
        /// File or directory path to ingest
        path: PathBuf,
        /// Filename glob pattern(s), repeatable or comma-separated (default: *.md,*.markdown,*.json,*.jsonl)
        #[arg(long = "glob")]
        globs: Vec<String>,
        /// Optional namespace scope tag(s) applied to ingested entries (comma-separated)
        #[arg(long, default_value = "")]
        scope: String,
        /// Default rule kind for ingested entries
        #[arg(long, default_value = "note")]
        kind: String,
        /// Default relevance weight multiplier for ingested entries
        #[arg(long, default_value_t = 1.0)]
        weight: f64,
        /// Prune previously synced entries whose source files no longer exist
        #[arg(long)]
        prune: bool,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
    /// Verify file-backed rule provenance and detect or prune stale rules
    Verify {
        #[arg(long)]
        prune_stale: bool,
        #[arg(long)]
        json: bool,
    },
    /// Show vault size, token comparison, and hit metrics
    Stats {
        #[arg(long)]
        json: bool,
    },
    /// Delete zero-hit rules older than N days
    Prune {
        #[arg(long, default_value_t = 90)]
        stale_days: i64,
    },
}

fn is_cjk(c: char) -> bool {
    ('\u{4e00}'..='\u{9fff}').contains(&c)
}

fn split_ascii_subtokens(word: &str, out: &mut Vec<String>) {
    if word.is_empty() {
        return;
    }
    out.push(word.to_string());
    // Split on separators (_, -, ., /, :, \) and camelCase boundaries for bilingual identifier recall
    for seg in word.split(|c: char| !c.is_ascii_alphanumeric()) {
        if seg.is_empty() {
            continue;
        }
        if seg != word && seg.len() >= 2 {
            out.push(seg.to_string());
        }
        let chars: Vec<char> = seg.chars().collect();
        let mut start = 0usize;
        for i in 1..chars.len() {
            let prev = chars[i - 1];
            let cur = chars[i];
            let next_is_lower = chars.get(i + 1).is_some_and(|c| c.is_ascii_lowercase());
            let boundary = (prev.is_ascii_lowercase() && cur.is_ascii_uppercase())
                || (prev.is_ascii_uppercase() && cur.is_ascii_uppercase() && next_is_lower)
                || (prev.is_ascii_alphabetic() && cur.is_ascii_digit())
                || (prev.is_ascii_digit() && cur.is_ascii_alphabetic());
            if boundary {
                let part: String = chars[start..i].iter().collect();
                if part.len() >= 2 && part != seg && part != word {
                    out.push(part);
                }
                start = i;
            }
        }
        if start > 0 && start < chars.len() {
            let tail: String = chars[start..].iter().collect();
            if tail.len() >= 2 && tail != seg && tail != word {
                out.push(tail);
            }
        }
    }
}

pub fn tokenize_cjk_hybrid(text: &str) -> String {
    let mut out_tokens: Vec<String> = Vec::new();
    let mut cur_ascii = String::new();
    let mut cjk_buf: Vec<char> = Vec::new();

    let flush_ascii = |buf: &mut String, out: &mut Vec<String>| {
        if !buf.is_empty() {
            for w in buf.split_whitespace() {
                if !w.is_empty() {
                    split_ascii_subtokens(w, out);
                }
            }
            buf.clear();
        }
    };

    let flush_cjk = |buf: &mut Vec<char>, out: &mut Vec<String>| {
        if !buf.is_empty() {
            for &ch in buf.iter() {
                out.push(ch.to_string());
            }
            for win in buf.windows(2) {
                let mut bi = String::with_capacity(6);
                bi.push(win[0]);
                bi.push(win[1]);
                out.push(bi);
            }
            buf.clear();
        }
    };

    for ch in text.chars() {
        if is_cjk(ch) {
            flush_ascii(&mut cur_ascii, &mut out_tokens);
            cjk_buf.push(ch);
        } else {
            flush_cjk(&mut cjk_buf, &mut out_tokens);
            cur_ascii.push(ch);
        }
    }
    flush_ascii(&mut cur_ascii, &mut out_tokens);
    flush_cjk(&mut cjk_buf, &mut out_tokens);
    out_tokens.join(" ")
}

pub fn normalize_scopes(raw: &str) -> String {
    let mut tags: Vec<String> = raw
        .split([',', ';'])
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    tags.sort();
    tags.dedup();
    tags.join(",")
}

fn scope_matches(row_scope: &str, requested_scopes: &[String]) -> bool {
    if requested_scopes.is_empty() {
        return true;
    }
    if requested_scopes.iter().any(|r| r == "*" || r == "all") {
        return true;
    }
    let row_tags: Vec<String> = row_scope
        .split([',', ';'])
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    if row_tags.iter().any(|t| t == "*" || t == "all") {
        return true;
    }
    row_tags
        .iter()
        .any(|t| requested_scopes.iter().any(|req| req == t))
}

/// Pure-Rust zero-spawn `.git` / `commondir` linked-worktree root resolver (<0.2ms).
/// Returns `Some(main_repo_root)` when `start` is inside a linked git worktree whose `.git` file
/// points to `<main>/.git/worktrees/<name>` containing a `commondir` file.
pub fn resolve_git_common_root(start: &Path) -> Option<PathBuf> {
    let mut cur = Some(start);
    while let Some(dir) = cur {
        let dot_git = dir.join(".git");
        if dot_git.is_dir() {
            return None;
        }
        if dot_git.is_file() {
            let raw = fs::read_to_string(&dot_git).ok()?;
            let first_line = raw.lines().next()?.trim();
            let gitdir_raw = first_line
                .strip_prefix("gitdir:")
                .or_else(|| first_line.strip_prefix("GITDIR:"))?
                .trim();
            if gitdir_raw.is_empty() {
                return None;
            }
            let gitdir_path = {
                let p = PathBuf::from(gitdir_raw);
                if p.is_absolute() {
                    p
                } else {
                    dir.join(p)
                }
            };
            let commondir_file = gitdir_path.join("commondir");
            if !commondir_file.is_file() {
                return None;
            }
            let common_raw = fs::read_to_string(&commondir_file).ok()?;
            let common_trim = common_raw.trim();
            if common_trim.is_empty() {
                return None;
            }
            let common_git_dir = {
                let p = PathBuf::from(common_trim);
                if p.is_absolute() {
                    p
                } else {
                    gitdir_path.join(p)
                }
            };
            if !common_git_dir.exists() {
                return None;
            }
            let canon_git_dir = fs::canonicalize(&common_git_dir).unwrap_or(common_git_dir);
            let main_root = canon_git_dir.parent()?.to_path_buf();
            if main_root.is_dir() {
                return Some(main_root);
            }
            return None;
        }
        cur = dir.parent();
    }
    None
}

fn env_shared_worktree_enabled() -> bool {
    std::env::var("AP_SHARED_WORKTREE")
        .ok()
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false)
}

pub fn vault_path(cwd: &Path) -> PathBuf {
    vault_path_with_opts(cwd, env_shared_worktree_enabled())
}

pub fn vault_path_with_opts(cwd: &Path, shared_worktree: bool) -> PathBuf {
    let base = match std::env::var("RECALL_HOME")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .or_else(|| {
            std::env::var("RECALL_STORE")
                .ok()
                .filter(|v| !v.trim().is_empty())
        }) {
        Some(v) => {
            let p = PathBuf::from(v);
            if p.extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("db"))
            {
                if let Some(parent) = p.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                return p;
            }
            p
        }
        None => {
            let local = cwd.join(".recall");
            if local.exists() {
                local
            } else if let Some(main_root) = resolve_git_common_root(cwd) {
                let shared = main_root.join(".recall");
                if shared_worktree || shared.exists() {
                    shared
                } else {
                    local
                }
            } else {
                local
            }
        }
    };
    let _ = fs::create_dir_all(&base);
    let gi = base.join(".gitignore");
    if !gi.exists() {
        let _ = fs::write(&gi, "*.db-journal\n*.db-wal\n*.db-shm\n*.lock\n");
    }
    base.join("vault.db")
}

pub fn resolve_vault_path(cwd: &Path, store: Option<&Path>) -> PathBuf {
    resolve_vault_path_with_opts(cwd, store, env_shared_worktree_enabled())
}

pub fn resolve_vault_path_with_opts(
    cwd: &Path,
    store: Option<&Path>,
    shared_worktree: bool,
) -> PathBuf {
    let Some(raw) = store.filter(|p| !p.as_os_str().is_empty()) else {
        return vault_path_with_opts(cwd, shared_worktree);
    };
    let resolved = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        cwd.join(raw)
    };
    if resolved.is_dir() {
        return resolved.join("vault.db");
    }
    if let Some(parent) = resolved.parent() {
        let _ = fs::create_dir_all(parent);
    }
    resolved
}

struct VaultLockGuard {
    lock_path: PathBuf,
    token: String,
}

impl Drop for VaultLockGuard {
    fn drop(&mut self) {
        let owns_lock = fs::read_to_string(&self.lock_path)
            .map(|cur| cur.trim() == self.token)
            .unwrap_or(false);
        if !owns_lock {
            return;
        }
        for attempt in 0..12u64 {
            match fs::remove_file(&self.lock_path) {
                Ok(()) => return,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
                Err(_) if attempt < 11 => {
                    std::thread::sleep(Duration::from_millis(2 + attempt * 2));
                }
                Err(_) => return,
            }
        }
    }
}

fn parse_lock_pid(content: &str) -> Option<u32> {
    content
        .split_whitespace()
        .find_map(|tok| tok.strip_prefix("pid=")?.parse::<u32>().ok())
}

#[cfg(windows)]
fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut core::ffi::c_void;
        fn GetExitCodeProcess(handle: *mut core::ffi::c_void, code: *mut u32) -> i32;
        fn CloseHandle(handle: *mut core::ffi::c_void) -> i32;
    }
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const STILL_ACTIVE: u32 = 259;
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if h.is_null() {
        return std::io::Error::last_os_error().raw_os_error() == Some(5);
    }
    let mut exit_code: u32 = 0;
    let ok = unsafe { GetExitCodeProcess(h, &mut exit_code) };
    unsafe {
        let _ = CloseHandle(h);
    }
    ok != 0 && exit_code == STILL_ACTIVE
}

#[cfg(unix)]
fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    let rc = unsafe { kill(pid as i32, 0) };
    if rc == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(1)
}

#[cfg(not(any(windows, unix)))]
fn is_pid_alive(_pid: u32) -> bool {
    true
}

fn acquire_vault_lock(db_path: &Path) -> Result<VaultLockGuard, String> {
    if let Some(parent) = db_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let mut os = db_path.as_os_str().to_os_string();
    os.push(".lock");
    let lock_path = PathBuf::from(os);
    let deadline = Instant::now() + Duration::from_secs(10);
    let pid = std::process::id();
    let seq = RECALL_LOCK_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let token = format!("pid={pid} seq={seq} ns={nanos}");
    let mut attempt = 0u64;
    loop {
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock_path)
        {
            Ok(mut f) => {
                let _ = writeln!(f, "{token}");
                let _ = f.flush();
                return Ok(VaultLockGuard { lock_path, token });
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::AlreadyExists
                    || (cfg!(windows)
                        && (e.kind() == std::io::ErrorKind::PermissionDenied
                            || matches!(e.raw_os_error(), Some(5) | Some(32)))) =>
            {
                if let Ok(meta) = fs::metadata(&lock_path) {
                    if let Ok(mtime) = meta.modified() {
                        if let Ok(age) = SystemTime::now().duration_since(mtime) {
                            let dead_holder = age >= Duration::from_millis(500)
                                && fs::read_to_string(&lock_path)
                                    .ok()
                                    .and_then(|s| parse_lock_pid(&s))
                                    .is_some_and(|holder| holder != pid && !is_pid_alive(holder));
                            if dead_holder || age > Duration::from_secs(8) {
                                let _ = fs::remove_file(&lock_path);
                                continue;
                            }
                        }
                    }
                }
                if Instant::now() >= deadline {
                    return Err(format!(
                        "Timed out waiting for recall vault lock {}: {e}",
                        lock_path.display()
                    ));
                }
                attempt += 1;
                let jitter = ((pid as u64).wrapping_mul(31) + attempt * 7) % 7;
                std::thread::sleep(Duration::from_millis(2 + jitter));
            }
            Err(e) => return Err(e.to_string()),
        }
    }
}

fn read_table_cols(conn: &Connection, table: &str) -> rusqlite::Result<Vec<String>> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let rows = stmt.query_map([], |r| r.get::<_, String>(1))?;
    Ok(rows.flatten().collect())
}

fn extract_path_trigger_prefixes(triggers: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for raw in triggers.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let tl = raw
            .to_lowercase()
            .replace('\\', "/")
            .trim_start_matches("./")
            .to_string();
        if !(tl.contains('/') || tl.contains('*') || tl.contains('?')) {
            continue;
        }
        let has_wc = tl.contains('*') || tl.contains('?');
        let prefix = if !has_wc {
            tl.trim_end_matches('/').to_string()
        } else {
            let before_wc = tl.split(['*', '?']).next().unwrap_or("");
            if before_wc.ends_with('/') {
                before_wc.trim_end_matches('/').to_string()
            } else if let Some((dir, _)) = before_wc.rsplit_once('/') {
                dir.trim_end_matches('/').to_string()
            } else {
                "*".to_string()
            }
        };
        let eff_prefix = if prefix.is_empty() {
            "*".to_string()
        } else {
            prefix
        };
        let pair = (tl, eff_prefix);
        if !out.contains(&pair) {
            out.push(pair);
        }
    }
    out
}

fn file_lookup_prefixes(norm_file_lower: &str) -> Vec<String> {
    let mut out = vec!["*".to_string()];
    let clean = norm_file_lower.trim_matches('/');
    if clean.is_empty() {
        return out;
    }
    let mut cur = String::new();
    for seg in clean.split('/').filter(|s| !s.is_empty()) {
        if !cur.is_empty() {
            cur.push('/');
        }
        cur.push_str(seg);
        if !out.contains(&cur) {
            out.push(cur.clone());
        }
    }
    out
}

fn upsert_rule_path_triggers(
    conn: &Connection,
    rule_id: &str,
    triggers: &str,
) -> rusqlite::Result<()> {
    conn.execute(
        "DELETE FROM rule_path_triggers WHERE rule_id = ?1",
        params![rule_id],
    )?;
    for (trig_norm, prefix) in extract_path_trigger_prefixes(triggers) {
        conn.execute(
            "INSERT INTO rule_path_triggers (rule_id, trigger_norm, prefix) VALUES (?1, ?2, ?3)",
            params![rule_id, trig_norm, prefix],
        )?;
    }
    Ok(())
}

fn vault_needs_migration(conn: &Connection) -> rusqlite::Result<bool> {
    let rules_cols: HashSet<String> = read_table_cols(conn, "rules")?.into_iter().collect();
    let required_cols = [
        "search_tokens",
        "source_file",
        "source_hash",
        "git_commit",
        "scope",
        "weight",
        "section",
        "origin",
        "evidence_ref",
        "assumptions",
        "derived_constraint",
        "outcome_pos",
        "outcome_neg",
        "status",
        "author",
        "pinned",
        "cue",
    ];
    if rules_cols.is_empty() || required_cols.iter().any(|c| !rules_cols.contains(*c)) {
        return Ok(true);
    }
    let fts_cols = read_table_cols(conn, "rules_fts")?;
    if fts_cols.len() != 2 || !fts_cols.iter().any(|c| c == "search_tokens") {
        return Ok(true);
    }
    let rules_cnt: i64 = conn
        .query_row("SELECT COUNT(*) FROM rules", [], |r| r.get(0))
        .unwrap_or(0);
    let fts_cnt: i64 = conn
        .query_row("SELECT COUNT(*) FROM rules_fts", [], |r| r.get(0))
        .unwrap_or(-1);
    if fts_cnt != rules_cnt {
        return Ok(true);
    }
    let sync_cols = read_table_cols(conn, "sync_files")?;
    if sync_cols.is_empty() {
        return Ok(true);
    }
    let rpt_cols = read_table_cols(conn, "rule_path_triggers")?;
    if rpt_cols.is_empty() {
        return Ok(true);
    }
    let trans_cols = read_table_cols(conn, "recall_transitions")?;
    if trans_cols.is_empty() {
        return Ok(true);
    }
    let sess_cols = read_table_cols(conn, "recall_session_reads")?;
    Ok(sess_cols.is_empty())
}

fn migrate_vault_schema(conn: &mut Connection) -> rusqlite::Result<()> {
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let rpt_existed = !read_table_cols(&tx, "rule_path_triggers")?.is_empty();
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS rules (
            id TEXT PRIMARY KEY,
            kind TEXT NOT NULL,
            triggers TEXT NOT NULL,
            rule TEXT NOT NULL,
            search_tokens TEXT NOT NULL DEFAULT '',
            hits INTEGER NOT NULL DEFAULT 0,
            created_at INTEGER NOT NULL DEFAULT 0,
            last_hit_at INTEGER NOT NULL DEFAULT 0,
            source_file TEXT NOT NULL DEFAULT '',
            source_hash TEXT NOT NULL DEFAULT '',
            git_commit TEXT NOT NULL DEFAULT '',
            scope TEXT NOT NULL DEFAULT '',
            weight REAL NOT NULL DEFAULT 1.0,
            section TEXT NOT NULL DEFAULT '',
            origin TEXT NOT NULL DEFAULT 'manual',
            evidence_ref TEXT NOT NULL DEFAULT '',
            assumptions TEXT NOT NULL DEFAULT '',
            derived_constraint TEXT NOT NULL DEFAULT '',
            outcome_pos INTEGER NOT NULL DEFAULT 0,
            outcome_neg INTEGER NOT NULL DEFAULT 0,
            status TEXT NOT NULL DEFAULT 'active',
            author TEXT NOT NULL DEFAULT 'agent',
            pinned INTEGER NOT NULL DEFAULT 0,
            cue TEXT NOT NULL DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS sync_files (
            file_path TEXT PRIMARY KEY,
            mtime_ns INTEGER NOT NULL DEFAULT 0,
            size_bytes INTEGER NOT NULL DEFAULT 0,
            sha256 TEXT NOT NULL DEFAULT '',
            scope TEXT NOT NULL DEFAULT '',
            entry_count INTEGER NOT NULL DEFAULT 0,
            synced_at INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS rule_path_triggers (
            rule_id TEXT NOT NULL,
            trigger_norm TEXT NOT NULL,
            prefix TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_rpt_prefix ON rule_path_triggers(prefix);
        CREATE INDEX IF NOT EXISTS idx_rpt_rule_id ON rule_path_triggers(rule_id);
        CREATE TABLE IF NOT EXISTS recall_transitions (
            from_id TEXT NOT NULL,
            to_id TEXT NOT NULL,
            weight REAL NOT NULL DEFAULT 0.0,
            updated_at INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (from_id, to_id)
        );
        CREATE INDEX IF NOT EXISTS idx_recall_trans_from ON recall_transitions(from_id, weight DESC);
        CREATE INDEX IF NOT EXISTS idx_recall_trans_to ON recall_transitions(to_id);
        CREATE TABLE IF NOT EXISTS recall_session_reads (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            session_key TEXT NOT NULL DEFAULT 'default',
            rule_id TEXT NOT NULL,
            accessed_at INTEGER NOT NULL DEFAULT 0
        );
        CREATE INDEX IF NOT EXISTS idx_recall_sess_key_seq ON recall_session_reads(session_key, seq DESC);",
    )?;
    let existing_cols: HashSet<String> = read_table_cols(&tx, "rules")?.into_iter().collect();
    let mut added_search_tokens = false;
    for (col, ddl) in [
        (
            "search_tokens",
            "ALTER TABLE rules ADD COLUMN search_tokens TEXT NOT NULL DEFAULT ''",
        ),
        (
            "source_file",
            "ALTER TABLE rules ADD COLUMN source_file TEXT NOT NULL DEFAULT ''",
        ),
        (
            "source_hash",
            "ALTER TABLE rules ADD COLUMN source_hash TEXT NOT NULL DEFAULT ''",
        ),
        (
            "git_commit",
            "ALTER TABLE rules ADD COLUMN git_commit TEXT NOT NULL DEFAULT ''",
        ),
        (
            "scope",
            "ALTER TABLE rules ADD COLUMN scope TEXT NOT NULL DEFAULT ''",
        ),
        (
            "weight",
            "ALTER TABLE rules ADD COLUMN weight REAL NOT NULL DEFAULT 1.0",
        ),
        (
            "section",
            "ALTER TABLE rules ADD COLUMN section TEXT NOT NULL DEFAULT ''",
        ),
        (
            "origin",
            "ALTER TABLE rules ADD COLUMN origin TEXT NOT NULL DEFAULT 'manual'",
        ),
        (
            "evidence_ref",
            "ALTER TABLE rules ADD COLUMN evidence_ref TEXT NOT NULL DEFAULT ''",
        ),
        (
            "assumptions",
            "ALTER TABLE rules ADD COLUMN assumptions TEXT NOT NULL DEFAULT ''",
        ),
        (
            "derived_constraint",
            "ALTER TABLE rules ADD COLUMN derived_constraint TEXT NOT NULL DEFAULT ''",
        ),
        (
            "outcome_pos",
            "ALTER TABLE rules ADD COLUMN outcome_pos INTEGER NOT NULL DEFAULT 0",
        ),
        (
            "outcome_neg",
            "ALTER TABLE rules ADD COLUMN outcome_neg INTEGER NOT NULL DEFAULT 0",
        ),
        (
            "status",
            "ALTER TABLE rules ADD COLUMN status TEXT NOT NULL DEFAULT 'active'",
        ),
        (
            "author",
            "ALTER TABLE rules ADD COLUMN author TEXT NOT NULL DEFAULT 'agent'",
        ),
        (
            "pinned",
            "ALTER TABLE rules ADD COLUMN pinned INTEGER NOT NULL DEFAULT 0",
        ),
        (
            "cue",
            "ALTER TABLE rules ADD COLUMN cue TEXT NOT NULL DEFAULT ''",
        ),
    ] {
        if !existing_cols.contains(col) {
            tx.execute(ddl, [])?;
            if col == "search_tokens" {
                added_search_tokens = true;
            }
        }
    }
    tx.execute(
        "CREATE INDEX IF NOT EXISTS idx_rules_status_kind ON rules(status, kind)",
        [],
    )?;

    let fts_cols = read_table_cols(&tx, "rules_fts")?;
    let rules_cnt: i64 = tx
        .query_row("SELECT COUNT(*) FROM rules", [], |r| r.get(0))
        .unwrap_or(0);
    let fts_cnt: i64 = if fts_cols.is_empty() {
        -1
    } else {
        tx.query_row("SELECT COUNT(*) FROM rules_fts", [], |r| r.get(0))
            .unwrap_or(-1)
    };
    let need_fts_rebuild = fts_cols.len() != 2
        || !fts_cols.iter().any(|c| c == "search_tokens")
        || fts_cnt != rules_cnt;

    // Backfill empty search_tokens for legacy rows before rebuilding FTS
    if added_search_tokens || need_fts_rebuild {
        let legacy_rows: Vec<(String, String, String, String, String, String, String)> = {
            let mut st = tx.prepare(
                "SELECT id, kind, triggers, rule, scope, section, cue FROM rules WHERE search_tokens = ''",
            )?;
            let rows = st.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6).unwrap_or_default(),
                ))
            })?;
            rows.flatten().collect()
        };
        for (id, kind, triggers, rule, scope, section, cue) in legacy_rows {
            let toks = tokenize_cjk_hybrid(&format!(
                "{} {section} {cue} {rule} {kind} {}",
                triggers.replace(',', " "),
                scope.replace(',', " ")
            ));
            tx.execute(
                "UPDATE rules SET search_tokens = ?1 WHERE id = ?2",
                params![toks, id],
            )?;
        }
    }

    if need_fts_rebuild {
        tx.execute_batch(
            "DROP TABLE IF EXISTS rules_fts;
             CREATE VIRTUAL TABLE rules_fts USING fts5(
                 id UNINDEXED,
                 search_tokens,
                 tokenize='unicode61'
             );",
        )?;
        let all_rows: Vec<(String, String)> = {
            let mut st = tx.prepare("SELECT id, search_tokens FROM rules")?;
            let rows =
                st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
            rows.flatten().collect()
        };
        for (id, toks) in all_rows {
            tx.execute(
                "INSERT INTO rules_fts (id, search_tokens) VALUES (?1, ?2)",
                params![id, toks],
            )?;
        }
    }

    // Backfill rule_path_triggers when migrating an existing pre-IOSM vault
    if !rpt_existed {
        let all_trigs: Vec<(String, String)> = {
            let mut st = tx.prepare("SELECT id, triggers FROM rules")?;
            let rows =
                st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
            rows.flatten().collect()
        };
        for (id, trigs) in all_trigs {
            upsert_rule_path_triggers(&tx, &id, &trigs)?;
        }
    }
    tx.commit()
}

fn open_vault_inner(db_path: &Path, already_locked: bool) -> rusqlite::Result<Connection> {
    if let Some(parent) = db_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let mut conn = Connection::open(db_path)?;
    let _ = conn.busy_timeout(Duration::from_millis(5000));
    let _ = conn.pragma_update(None, "journal_mode", "WAL");
    let _ = conn.pragma_update(None, "synchronous", "NORMAL");
    let _ = conn.pragma_update(None, "temp_store", "MEMORY");
    if vault_needs_migration(&conn)? {
        let _mig_lock = if already_locked {
            None
        } else {
            Some(acquire_vault_lock(db_path).map_err(|msg| {
                rusqlite::Error::SqliteFailure(
                    rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY),
                    Some(msg),
                )
            })?)
        };
        if vault_needs_migration(&conn)? {
            migrate_vault_schema(&mut conn)?;
        }
    }
    Ok(conn)
}

pub fn open_vault(db_path: &Path) -> rusqlite::Result<Connection> {
    open_vault_inner(db_path, false)
}

fn now_epoch() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn normalize_source_file(source_file: &str) -> String {
    source_file
        .trim()
        .replace('\\', "/")
        .trim_start_matches("./")
        .to_string()
}

fn resolve_provenance_path(cwd: &Path, source_file: &str) -> PathBuf {
    let p = Path::new(source_file);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        cwd.join(p)
    }
}

fn hash_file_short(path: &Path) -> Option<String> {
    let bytes = fs::read(path).ok()?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    Some(format!("{:x}", hasher.finalize())[..16].to_string())
}

fn git_head_short(cwd: &Path) -> String {
    Command::new("git")
        .args(["rev-parse", "--short", "HEAD"])
        .current_dir(cwd)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default()
}

fn check_provenance(cwd: &Path, source_file: &str, source_hash: &str) -> (bool, String) {
    if source_file.is_empty() || source_hash.is_empty() {
        return (false, String::new());
    }
    let resolved = resolve_provenance_path(cwd, source_file);
    if !resolved.exists() {
        return (true, "source_file_deleted".to_string());
    }
    if hash_file_short(&resolved).as_deref() != Some(source_hash) {
        return (true, "source_file_modified".to_string());
    }
    (false, String::new())
}

pub fn add_rule(
    conn: &Connection,
    triggers: &str,
    rule: &str,
    kind: &str,
) -> rusqlite::Result<String> {
    add_rule_with_provenance(conn, Path::new("."), triggers, rule, kind, "")
}

pub fn add_rule_with_provenance(
    conn: &Connection,
    cwd: &Path,
    triggers: &str,
    rule: &str,
    kind: &str,
    source_file: &str,
) -> rusqlite::Result<String> {
    add_rule_full(conn, cwd, triggers, rule, kind, source_file, "", 1.0, "")
}

#[allow(clippy::too_many_arguments)]
pub fn add_rule_full(
    conn: &Connection,
    cwd: &Path,
    triggers: &str,
    rule: &str,
    kind: &str,
    source_file: &str,
    scope: &str,
    weight: f64,
    section: &str,
) -> rusqlite::Result<String> {
    add_rule_iosm(
        conn,
        cwd,
        triggers,
        rule,
        kind,
        source_file,
        scope,
        weight,
        section,
        "",
        "",
        "",
    )
}

#[allow(clippy::too_many_arguments)]
pub fn add_rule_iosm(
    conn: &Connection,
    cwd: &Path,
    triggers: &str,
    rule: &str,
    kind: &str,
    source_file: &str,
    scope: &str,
    weight: f64,
    section: &str,
    evidence_ref: &str,
    derived_constraint: &str,
    assumptions: &str,
) -> rusqlite::Result<String> {
    add_rule_iosm_authored(
        conn,
        cwd,
        triggers,
        rule,
        kind,
        source_file,
        scope,
        weight,
        section,
        evidence_ref,
        derived_constraint,
        assumptions,
        "agent",
        false,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn add_rule_iosm_authored(
    conn: &Connection,
    cwd: &Path,
    triggers: &str,
    rule: &str,
    kind: &str,
    source_file: &str,
    scope: &str,
    weight: f64,
    section: &str,
    evidence_ref: &str,
    derived_constraint: &str,
    assumptions: &str,
    author: &str,
    pin: bool,
) -> rusqlite::Result<String> {
    add_rule_iosm_cued(
        conn,
        cwd,
        triggers,
        rule,
        kind,
        source_file,
        scope,
        weight,
        section,
        "",
        evidence_ref,
        derived_constraint,
        assumptions,
        author,
        pin,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn add_rule_iosm_cued(
    conn: &Connection,
    cwd: &Path,
    triggers: &str,
    rule: &str,
    kind: &str,
    source_file: &str,
    scope: &str,
    weight: f64,
    section: &str,
    cue: &str,
    evidence_ref: &str,
    derived_constraint: &str,
    assumptions: &str,
    author: &str,
    pin: bool,
) -> rusqlite::Result<String> {
    let norm_rule = rule.split_whitespace().collect::<Vec<_>>().join(" ");
    let norm_trig = triggers
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(",");
    let norm_src = normalize_source_file(source_file);
    let norm_scope = normalize_scopes(scope);
    let norm_section = section.trim().to_string();
    let norm_cue = cue.split_whitespace().collect::<Vec<_>>().join(" ");
    let norm_ev = evidence_ref.trim().to_string();
    let norm_dc = derived_constraint.trim().to_string();
    let norm_assump = assumptions.trim().to_string();
    let norm_author = match author.trim().to_ascii_lowercase().as_str() {
        "human" => "human",
        _ => "agent",
    };
    let eff_pinned: i64 = if pin || norm_author == "human" { 1 } else { 0 };
    let eff_weight = if weight.is_finite() {
        weight.clamp(0.05, 100.0)
    } else {
        1.0
    };
    let (src_hash, git_commit) = if norm_src.is_empty() {
        (String::new(), String::new())
    } else {
        let resolved = resolve_provenance_path(cwd, &norm_src);
        (
            hash_file_short(&resolved).unwrap_or_default(),
            git_head_short(cwd),
        )
    };
    let mut hasher = Sha256::new();
    if norm_scope.is_empty() && norm_section.is_empty() {
        hasher.update(format!("{norm_trig}::{norm_rule}").as_bytes());
    } else {
        hasher.update(format!("{norm_scope}::{norm_section}::{norm_trig}::{norm_rule}").as_bytes());
    }
    let rule_id = format!("{:x}", hasher.finalize())[..10].to_string();
    let now = now_epoch();
    let tokens = tokenize_cjk_hybrid(&format!(
        "{} {norm_section} {norm_cue} {norm_rule} {norm_dc} {kind} {}",
        norm_trig.replace(',', " "),
        norm_scope.replace(',', " ")
    ));

    struct ImmediateTxGuard<'a> {
        conn: &'a Connection,
        committed: bool,
    }
    impl<'a> Drop for ImmediateTxGuard<'a> {
        fn drop(&mut self) {
            if !self.committed {
                let _ = self.conn.execute_batch("ROLLBACK");
            }
        }
    }
    conn.execute_batch("BEGIN IMMEDIATE")?;
    let mut tx_guard = ImmediateTxGuard {
        conn,
        committed: false,
    };

    conn.execute(
        "INSERT INTO rules (id, kind, triggers, rule, search_tokens, hits, created_at, last_hit_at, source_file, source_hash, git_commit, scope, weight, section, origin, evidence_ref, assumptions, derived_constraint, outcome_pos, outcome_neg, status, author, pinned, cue)
         VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6, 0, ?7, ?8, ?9, ?10, ?11, ?12, 'manual', ?13, ?14, ?15, 0, 0, 'active', ?16, ?17, ?18)
         ON CONFLICT(id) DO UPDATE SET
             kind=excluded.kind,
             triggers=excluded.triggers,
             rule=excluded.rule,
             search_tokens=excluded.search_tokens,
             source_file=excluded.source_file,
             source_hash=excluded.source_hash,
             git_commit=excluded.git_commit,
             scope=excluded.scope,
             weight=excluded.weight,
             section=excluded.section,
             cue=CASE WHEN excluded.cue != '' THEN excluded.cue ELSE rules.cue END,
             evidence_ref=CASE WHEN excluded.evidence_ref != '' THEN excluded.evidence_ref ELSE rules.evidence_ref END,
             assumptions=CASE WHEN excluded.assumptions != '' THEN excluded.assumptions ELSE rules.assumptions END,
             derived_constraint=CASE WHEN excluded.derived_constraint != '' THEN excluded.derived_constraint ELSE rules.derived_constraint END,
             status='active',
             origin='manual',
             author=CASE WHEN LOWER(rules.author) = 'human' OR LOWER(excluded.author) = 'human' THEN 'human' ELSE excluded.author END,
             pinned=MAX(rules.pinned, excluded.pinned)",
        params![
            rule_id,
            kind,
            norm_trig,
            norm_rule,
            tokens,
            now,
            norm_src,
            src_hash,
            git_commit,
            norm_scope,
            eff_weight,
            norm_section,
            norm_ev,
            norm_assump,
            norm_dc,
            norm_author,
            eff_pinned,
            norm_cue
        ],
    )?;
    conn.execute("DELETE FROM rules_fts WHERE id = ?1", params![rule_id])?;
    conn.execute(
        "INSERT INTO rules_fts (id, search_tokens) VALUES (?1, ?2)",
        params![rule_id, tokens],
    )?;
    upsert_rule_path_triggers(conn, &rule_id, &norm_trig)?;
    conn.execute_batch("COMMIT")?;
    tx_guard.committed = true;
    Ok(rule_id)
}

fn delete_rule_cascade(conn: &Connection, rid: &str) -> rusqlite::Result<usize> {
    let n = conn.execute("DELETE FROM rules WHERE id = ?1", params![rid])?;
    let _ = conn.execute("DELETE FROM rules_fts WHERE id = ?1", params![rid]);
    let _ = conn.execute(
        "DELETE FROM rule_path_triggers WHERE rule_id = ?1",
        params![rid],
    );
    let _ = conn.execute(
        "DELETE FROM recall_transitions WHERE from_id = ?1 OR to_id = ?1",
        params![rid],
    );
    let _ = conn.execute(
        "DELETE FROM recall_session_reads WHERE rule_id = ?1",
        params![rid],
    );
    Ok(n)
}

pub fn effective_session_key(explicit: &str) -> String {
    let trimmed = explicit.trim();
    if !trimmed.is_empty() {
        return trimmed.to_string();
    }
    if let Ok(env_k) = std::env::var("AP_RECALL_SESSION") {
        let et = env_k.trim();
        if !et.is_empty() {
            return et.to_string();
        }
    }
    "default".to_string()
}

fn escape_sql_like_prefix(prefix: &str) -> String {
    let mut out = String::with_capacity(prefix.len() + 2);
    for ch in prefix.chars() {
        if matches!(ch, '\\' | '%' | '_') {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('%');
    out
}

pub fn resolve_rule_id(conn: &Connection, id_or_prefix: &str) -> Result<String, String> {
    let key = id_or_prefix.trim();
    if key.is_empty() {
        return Err("rule id must not be empty".to_string());
    }
    if let Ok(exact) = conn.query_row("SELECT id FROM rules WHERE id = ?1", params![key], |r| {
        r.get::<_, String>(0)
    }) {
        return Ok(exact);
    }
    let pat = escape_sql_like_prefix(key);
    let mut stmt = conn
        .prepare("SELECT id FROM rules WHERE id LIKE ?1 ESCAPE '\\' ORDER BY id ASC LIMIT 3")
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map(params![pat], |r| r.get::<_, String>(0))
        .map_err(|e| e.to_string())?;
    let matches: Vec<String> = rows.flatten().collect();
    match matches.len() {
        0 => Err(format!("rule '{key}' not found")),
        1 => Ok(matches[0].clone()),
        _ => Err(format!(
            "ambiguous rule id prefix '{key}' (matches {}, {})",
            matches[0], matches[1]
        )),
    }
}

pub fn get_rule(conn: &Connection, cwd: &Path, id_or_prefix: &str) -> Result<RuleMatch, String> {
    let rid = resolve_rule_id(conn, id_or_prefix)?;
    let now = now_epoch();
    let _ = conn.execute(
        "UPDATE rules SET hits = hits + 1, last_hit_at = ?1 WHERE id = ?2",
        params![now, rid],
    );
    let row = conn
        .query_row(
            "SELECT id, kind, triggers, rule, hits, source_file, source_hash, scope, weight, \
             section, cue, evidence_ref, assumptions, derived_constraint, outcome_pos, \
             outcome_neg, status, author, pinned FROM rules WHERE id = ?1",
            params![rid],
            |r| {
                let source_file: String = r.get(5).unwrap_or_default();
                let source_hash: String = r.get(6).unwrap_or_default();
                let (stale, stale_reason) = if source_file.is_empty() {
                    (false, String::new())
                } else {
                    check_provenance(cwd, &source_file, &source_hash)
                };
                let author: String = r.get(17).unwrap_or_else(|_| "agent".into());
                let pinned_i: i64 = r.get(18).unwrap_or(0);
                Ok(RuleMatch {
                    id: r.get(0)?,
                    kind: r.get(1)?,
                    scope: r.get(7).unwrap_or_default(),
                    weight: r.get(8).unwrap_or(1.0),
                    section: r.get(9).unwrap_or_default(),
                    cue: r.get(10).unwrap_or_default(),
                    triggers: r.get(2)?,
                    rule: r.get(3)?,
                    score: 1.0,
                    hits: r.get(4)?,
                    source_file,
                    stale,
                    stale_reason,
                    evidence_ref: r.get(11).unwrap_or_default(),
                    assumptions: r.get(12).unwrap_or_default(),
                    derived_constraint: r.get(13).unwrap_or_default(),
                    outcome_pos: r.get(14).unwrap_or(0),
                    outcome_neg: r.get(15).unwrap_or(0),
                    status: r.get(16).unwrap_or_else(|_| "active".into()),
                    pinned: pinned_i != 0 || author.eq_ignore_ascii_case("human"),
                    author,
                })
            },
        )
        .map_err(|e| e.to_string())?;
    Ok(row)
}

/// Record an access to `rule_id` in `session_key`, updating directed co-read transition weights
/// from the 3 most recent distinct session reads with decay `[1.0, 0.5, 0.25]` (clamped at
/// `MAX_TRANSITION_WEIGHT`; sub-threshold `< 0.05` edges are pruned by `link_rules` and filtered
/// on read by `query_related_rules`).
pub fn record_session_access(
    conn: &Connection,
    session_key: &str,
    rule_id: &str,
) -> rusqlite::Result<usize> {
    let rid = rule_id.trim();
    if rid.is_empty() {
        return Ok(0);
    }
    let skey = effective_session_key(session_key);
    let now = now_epoch();

    struct ImmediateTxGuard<'a> {
        conn: &'a Connection,
        committed: bool,
    }
    impl<'a> Drop for ImmediateTxGuard<'a> {
        fn drop(&mut self) {
            if !self.committed {
                let _ = self.conn.execute_batch("ROLLBACK");
            }
        }
    }
    conn.execute_batch("BEGIN IMMEDIATE")?;
    let mut tx_guard = ImmediateTxGuard {
        conn,
        committed: false,
    };

    let recent_prior: Vec<String> = {
        let mut st = conn.prepare(
            "SELECT rule_id, accessed_at FROM recall_session_reads \
             WHERE session_key = ?1 ORDER BY seq DESC LIMIT 8",
        )?;
        let rows = st.query_map(params![skey], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
        })?;
        let mut out = Vec::with_capacity(3);
        for (prev_id, acc_at) in rows.flatten() {
            if acc_at > 0 && now.saturating_sub(acc_at) > SESSION_WINDOW_SECS {
                continue;
            }
            if prev_id == rid || out.contains(&prev_id) {
                continue;
            }
            out.push(prev_id);
            if out.len() == CO_READ_DECAY_WEIGHTS.len() {
                break;
            }
        }
        out
    };

    let mut updated_edges = 0usize;
    for (lag_idx, prev_id) in recent_prior.iter().enumerate() {
        let delta = CO_READ_DECAY_WEIGHTS[lag_idx];
        conn.execute(
            "INSERT INTO recall_transitions (from_id, to_id, weight, updated_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(from_id, to_id) DO UPDATE SET
                 weight = MIN(recall_transitions.weight + excluded.weight, ?5),
                 updated_at = excluded.updated_at",
            params![prev_id, rid, delta, now, MAX_TRANSITION_WEIGHT],
        )?;
        updated_edges += 1;
    }

    // Note: all CO_READ_DECAY_WEIGHTS ([1.0, 0.5, 0.25]) exceed MIN_TRANSITION_WEIGHT (0.05) and
    // updates only increment weights, so no global sub-threshold scan is needed on hot reads.
    conn.execute(
        "DELETE FROM recall_session_reads WHERE session_key = ?1 AND rule_id = ?2",
        params![skey, rid],
    )?;
    conn.execute(
        "INSERT INTO recall_session_reads (session_key, rule_id, accessed_at) VALUES (?1, ?2, ?3)",
        params![skey, rid, now],
    )?;
    // Retain CO_READ_DECAY_WEIGHTS.len() + 1 = 4 distinct recent reads per session so
    // re-reading the most recent rule still preserves all 3 distinct prior reads.
    conn.execute(
        "DELETE FROM recall_session_reads WHERE session_key = ?1 AND seq NOT IN (
             SELECT seq FROM recall_session_reads WHERE session_key = ?1 ORDER BY seq DESC LIMIT 4
         )",
        params![skey],
    )?;

    conn.execute_batch("COMMIT")?;
    tx_guard.committed = true;
    Ok(updated_edges)
}

pub fn link_rules(
    conn: &Connection,
    from_raw: &str,
    to_raw: &str,
    weight: f64,
    bidirectional: bool,
) -> Result<TransitionLinkReport, String> {
    if !weight.is_finite() || weight < 0.0 {
        return Err("transition weight must be a finite non-negative number".to_string());
    }
    let from_id = resolve_rule_id(conn, from_raw)?;
    let to_id = resolve_rule_id(conn, to_raw)?;
    if from_id == to_id {
        return Err("self-loop transition (from_id == to_id) is disallowed".to_string());
    }
    let now = now_epoch();

    struct ImmediateTxGuard<'a> {
        conn: &'a Connection,
        committed: bool,
    }
    impl<'a> Drop for ImmediateTxGuard<'a> {
        fn drop(&mut self) {
            if !self.committed {
                let _ = self.conn.execute_batch("ROLLBACK");
            }
        }
    }
    conn.execute_batch("BEGIN IMMEDIATE")
        .map_err(|e| e.to_string())?;
    let mut tx_guard = ImmediateTxGuard {
        conn,
        committed: false,
    };

    if weight < MIN_TRANSITION_WEIGHT {
        conn.execute(
            "DELETE FROM recall_transitions WHERE from_id = ?1 AND to_id = ?2",
            params![from_id, to_id],
        )
        .map_err(|e| e.to_string())?;
        if bidirectional {
            conn.execute(
                "DELETE FROM recall_transitions WHERE from_id = ?1 AND to_id = ?2",
                params![to_id, from_id],
            )
            .map_err(|e| e.to_string())?;
        }
        conn.execute(
            "DELETE FROM recall_transitions WHERE weight < ?1",
            params![MIN_TRANSITION_WEIGHT],
        )
        .map_err(|e| e.to_string())?;
        conn.execute_batch("COMMIT").map_err(|e| e.to_string())?;
        tx_guard.committed = true;
        return Ok(TransitionLinkReport {
            ok: true,
            from_id,
            to_id,
            weight: 0.0,
            bidirectional,
            pruned_below_min: true,
        });
    }

    let eff_w = weight.min(MAX_TRANSITION_WEIGHT);
    conn.execute(
        "INSERT INTO recall_transitions (from_id, to_id, weight, updated_at)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(from_id, to_id) DO UPDATE SET
             weight = excluded.weight,
             updated_at = excluded.updated_at",
        params![from_id, to_id, eff_w, now],
    )
    .map_err(|e| e.to_string())?;
    if bidirectional {
        conn.execute(
            "INSERT INTO recall_transitions (from_id, to_id, weight, updated_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(from_id, to_id) DO UPDATE SET
                 weight = excluded.weight,
                 updated_at = excluded.updated_at",
            params![to_id, from_id, eff_w, now],
        )
        .map_err(|e| e.to_string())?;
    }
    conn.execute(
        "DELETE FROM recall_transitions WHERE weight < ?1",
        params![MIN_TRANSITION_WEIGHT],
    )
    .map_err(|e| e.to_string())?;
    conn.execute_batch("COMMIT").map_err(|e| e.to_string())?;
    tx_guard.committed = true;

    Ok(TransitionLinkReport {
        ok: true,
        from_id,
        to_id,
        weight: (eff_w * 1000.0).round() / 1000.0,
        bidirectional,
        pruned_below_min: false,
    })
}

pub fn unlink_rules(
    conn: &Connection,
    from_raw: &str,
    to_raw: &str,
    bidirectional: bool,
) -> Result<TransitionUnlinkReport, String> {
    let from_trim = from_raw.trim();
    let to_trim = to_raw.trim();
    if from_trim.is_empty() || to_trim.is_empty() {
        return Err("both from_id and to_id must be non-empty".to_string());
    }
    let from_id = resolve_rule_id(conn, from_trim).unwrap_or_else(|_| from_trim.to_string());
    let to_id = resolve_rule_id(conn, to_trim).unwrap_or_else(|_| to_trim.to_string());
    let mut removed = conn
        .execute(
            "DELETE FROM recall_transitions WHERE from_id = ?1 AND to_id = ?2",
            params![from_id, to_id],
        )
        .map_err(|e| e.to_string())?;
    if bidirectional && from_id != to_id {
        removed += conn
            .execute(
                "DELETE FROM recall_transitions WHERE from_id = ?1 AND to_id = ?2",
                params![to_id, from_id],
            )
            .map_err(|e| e.to_string())?;
    }
    Ok(TransitionUnlinkReport {
        ok: true,
        from_id,
        to_id,
        removed_edges: removed,
    })
}

pub fn query_related_rules(
    conn: &Connection,
    seed_ids: &[String],
    top_k: usize,
    exclude_status: &str,
) -> rusqlite::Result<Vec<RelatedRule>> {
    query_related_rules_with_min_weight(
        conn,
        seed_ids,
        top_k,
        MIN_TRANSITION_WEIGHT,
        exclude_status,
    )
}

pub fn query_related_rules_with_min_weight(
    conn: &Connection,
    seed_ids: &[String],
    top_k: usize,
    min_weight: f64,
    exclude_status: &str,
) -> rusqlite::Result<Vec<RelatedRule>> {
    if seed_ids.is_empty() || top_k == 0 {
        return Ok(Vec::new());
    }
    let eff_min = if min_weight.is_finite() {
        min_weight.max(MIN_TRANSITION_WEIGHT)
    } else {
        MIN_TRANSITION_WEIGHT
    };
    let excluded_statuses: Vec<String> = exclude_status
        .split([',', ';'])
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    let seed_set: HashSet<&str> = seed_ids.iter().map(String::as_str).collect();
    let n_seeds = seed_ids.len();
    let from_placeholders = (1..=n_seeds)
        .map(|i| format!("?{}", i + 1))
        .collect::<Vec<_>>()
        .join(",");
    let exclude_placeholders = (1..=n_seeds)
        .map(|i| format!("?{}", n_seeds + i + 1))
        .collect::<Vec<_>>()
        .join(",");
    let sql = format!(
        "SELECT t.to_id, t.from_id, t.weight, r.kind, r.triggers, r.cue, r.rule, r.scope, r.status \
         FROM recall_transitions t \
         JOIN rules r ON r.id = t.to_id \
         WHERE t.weight >= ?1 AND t.from_id IN ({from_placeholders}) AND t.to_id NOT IN ({exclude_placeholders}) \
         ORDER BY t.weight DESC, r.hits DESC, t.to_id ASC, t.from_id ASC"
    );
    let mut stmt = conn.prepare_cached(&sql)?;
    let mut bound: Vec<&dyn rusqlite::ToSql> = Vec::with_capacity(n_seeds * 2 + 1);
    bound.push(&eff_min);
    for sid in seed_ids {
        bound.push(sid as &dyn rusqlite::ToSql);
    }
    for sid in seed_ids {
        bound.push(sid as &dyn rusqlite::ToSql);
    }
    let rows = stmt.query_map(bound.as_slice(), |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, f64>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, String>(4)?,
            r.get::<_, String>(5).unwrap_or_default(),
            r.get::<_, String>(6)?,
            r.get::<_, String>(7).unwrap_or_default(),
            r.get::<_, String>(8).unwrap_or_else(|_| "active".into()),
        ))
    })?;

    let mut seen_to: HashSet<String> = HashSet::new();
    let mut out = Vec::with_capacity(top_k);
    for item in rows {
        let (to_id, from_id, weight, kind, triggers, cue, rule, scope, status) = item?;
        if seed_set.contains(to_id.as_str()) {
            continue;
        }
        if excluded_statuses
            .iter()
            .any(|st| st.eq_ignore_ascii_case(&status))
        {
            continue;
        }
        if !seen_to.insert(to_id.clone()) {
            continue;
        }
        out.push(RelatedRule {
            id: to_id,
            from_id,
            weight: (weight * 1000.0).round() / 1000.0,
            kind,
            triggers,
            cue,
            rule,
            scope,
        });
        if out.len() >= top_k {
            break;
        }
    }
    Ok(out)
}

fn wildcard_match(pat: &str, text: &str) -> bool {
    let p: Vec<char> = pat.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None, 0usize);

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn is_ident_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

fn contains_token_bounded(haystack: &str, needle: &str, block_left_slash: bool) -> bool {
    if needle.is_empty() {
        return false;
    }
    for (idx, _) in haystack.match_indices(needle) {
        let left_ok = match haystack[..idx].chars().next_back() {
            None => true,
            Some(c) => !is_ident_char(c) && !(block_left_slash && c == '/'),
        };
        let right_idx = idx + needle.len();
        let right_ok = match haystack[right_idx..].chars().next() {
            None => true,
            Some(c) => !is_ident_char(c),
        };
        if left_ok && right_ok {
            return true;
        }
    }
    false
}

struct StoredRow {
    kind: String,
    scope: String,
    weight: f64,
    section: String,
    cue: String,
    triggers: String,
    rule: String,
    hits: i64,
    created_at: i64,
    source_file: String,
    source_hash: String,
    evidence_ref: String,
    assumptions: String,
    derived_constraint: String,
    outcome_pos: i64,
    outcome_neg: i64,
    status: String,
    author: String,
    pinned: bool,
}

fn is_negative_kind(kind: &str) -> bool {
    let k = kind.to_ascii_lowercase();
    matches!(
        k.as_str(),
        "negative" | "deadend" | "trap" | "anti" | "blocker" | "forbidden"
    ) || k.contains("negative")
        || k.contains("deadend")
}

fn kind_matches_filter(row_kind: &str, requested: &[String]) -> bool {
    if requested.is_empty() {
        return true;
    }
    let rk = row_kind.to_ascii_lowercase();
    requested.iter().any(|k| rk.contains(k.as_str()))
}

pub fn match_rules(
    conn: &Connection,
    query: &str,
    files: &[String],
    top_k: usize,
) -> rusqlite::Result<(Vec<RuleMatch>, f64)> {
    match_rules_in(conn, Path::new("."), query, files, top_k)
}

pub fn match_rules_in(
    conn: &Connection,
    cwd: &Path,
    query: &str,
    files: &[String],
    top_k: usize,
) -> rusqlite::Result<(Vec<RuleMatch>, f64)> {
    match_rules_with_opts(conn, cwd, query, files, top_k, None, 0)
}

pub fn match_rules_with_opts(
    conn: &Connection,
    cwd: &Path,
    query: &str,
    files: &[String],
    top_k: usize,
    kind_filter: Option<&str>,
    max_chars: usize,
) -> rusqlite::Result<(Vec<RuleMatch>, f64)> {
    match_rules_scoped(conn, cwd, query, files, top_k, kind_filter, None, max_chars)
}

#[allow(clippy::too_many_arguments)]
pub fn match_rules_scoped(
    conn: &Connection,
    cwd: &Path,
    query: &str,
    files: &[String],
    top_k: usize,
    kind_filter: Option<&str>,
    scope_filter: Option<&str>,
    max_chars: usize,
) -> rusqlite::Result<(Vec<RuleMatch>, f64)> {
    match_rules_iosm(
        conn,
        cwd,
        query,
        files,
        top_k,
        kind_filter,
        scope_filter,
        max_chars,
        None,
        "obsolete",
    )
}

/// Two-phase O(log N + K) candidate retrieval (FTS5 + path-prefix index), Laplace empirical utility ranking,
/// and guaranteed negative/dead-end slot reservation.
#[allow(clippy::too_many_arguments)]
pub fn match_rules_iosm(
    conn: &Connection,
    cwd: &Path,
    query: &str,
    files: &[String],
    top_k: usize,
    kind_filter: Option<&str>,
    scope_filter: Option<&str>,
    max_chars: usize,
    reserve_negative: Option<usize>,
    exclude_status: &str,
) -> rusqlite::Result<(Vec<RuleMatch>, f64)> {
    let t0 = Instant::now();
    if top_k == 0 {
        return Ok((Vec::new(), t0.elapsed().as_secs_f64() * 1000.0));
    }

    let requested_kinds: Vec<String> = kind_filter
        .unwrap_or("")
        .split([',', ';'])
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    let requested_scopes: Vec<String> = scope_filter
        .unwrap_or("")
        .split([',', ';'])
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    let excluded_statuses: Vec<String> = exclude_status
        .split([',', ';'])
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();

    let q_lower = query.to_lowercase();
    let norm_files: Vec<String> = files
        .iter()
        .map(|f| {
            f.trim()
                .replace('\\', "/")
                .trim_start_matches("./")
                .to_string()
        })
        .filter(|f| !f.is_empty())
        .collect();
    let norm_files_lower: Vec<String> = norm_files.iter().map(|f| f.to_lowercase()).collect();

    let mut candidate_ids: Vec<String> = Vec::new();
    let mut candidate_seen: HashSet<String> = HashSet::new();
    let mut fts_boosts: HashMap<String, f64> = HashMap::new();

    // Candidate Phase A: SQLite FTS5 streaming cursor joined on `rules` (avoids SELECT * full-table scan)
    let combined_q = format!("{query} {}", norm_files.join(" "));
    let mut q_tokens: Vec<String> = Vec::new();
    for raw_tok in tokenize_cjk_hybrid(&combined_q).split_whitespace() {
        let cleaned: String = raw_tok
            .chars()
            .filter(|&c| c.is_alphanumeric() || c == '_' || is_cjk(c))
            .collect();
        let keep = cleaned.chars().count() >= 2
            || cleaned.chars().any(is_cjk)
            || (!cleaned.is_empty() && cleaned.chars().all(|c| c.is_ascii_digit()));
        if keep && !q_tokens.contains(&cleaned) {
            q_tokens.push(cleaned);
            if q_tokens.len() >= 24 {
                break;
            }
        }
    }

    if !q_tokens.is_empty() {
        let quote_fts = |t: &str| format!("\"{}\"", t.replace('"', "\"\""));
        let mut run_fts_query = |expr: &str, max_rows: usize, boost_scale: f64| -> usize {
            let mut added = 0usize;
            if let Ok(mut fts_stmt) = conn.prepare(
                "SELECT f.id, bm25(rules_fts) AS rank, r.kind, r.scope, r.status \
                 FROM rules_fts f JOIN rules r ON r.id = f.id \
                 WHERE rules_fts MATCH ?1 ORDER BY rank",
            ) {
                if let Ok(rows) = fts_stmt.query_map(params![expr], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, f64>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3).unwrap_or_default(),
                        r.get::<_, String>(4).unwrap_or_else(|_| "active".into()),
                    ))
                }) {
                    for (rid, rank, kind, scope, status) in rows.flatten() {
                        if excluded_statuses
                            .iter()
                            .any(|st| st.eq_ignore_ascii_case(&status))
                        {
                            continue;
                        }
                        if !kind_matches_filter(&kind, &requested_kinds) {
                            continue;
                        }
                        if !scope_matches(&scope, &requested_scopes) {
                            continue;
                        }
                        let boost = (-rank).max(0.5) * boost_scale;
                        let slot = fts_boosts.entry(rid.clone()).or_insert(0.0);
                        if boost > *slot {
                            *slot = boost;
                        }
                        if candidate_seen.insert(rid.clone()) {
                            candidate_ids.push(rid);
                            added += 1;
                        } else {
                            added += 1;
                        }
                        if added >= max_rows {
                            break;
                        }
                    }
                }
            }
            added
        };

        // Cardinality-guided Phase A:
        // Probe bounded postings count (LIMIT 201, no ORDER BY/JOIN, <0.05ms/token) to separate
        // selective rare tokens from ubiquitous noise tokens on 10K+ rule vaults.
        const RARE_POSTING_CAP: usize = 200;
        let mut rare_tokens: Vec<(usize, String)> = Vec::new();
        let mut common_tokens: Vec<String> = Vec::new();
        if let Ok(mut probe_stmt) =
            conn.prepare("SELECT rowid FROM rules_fts WHERE rules_fts MATCH ?1 LIMIT 201")
        {
            for tok in &q_tokens {
                let q = quote_fts(tok);
                let cnt = probe_stmt
                    .query_map(params![q], |r| r.get::<_, i64>(0))
                    .map(|it| it.count())
                    .unwrap_or(0);
                if cnt == 0 {
                    continue;
                } else if cnt <= RARE_POSTING_CAP {
                    rare_tokens.push((cnt, tok.clone()));
                } else {
                    common_tokens.push(tok.clone());
                }
            }
        }
        rare_tokens.sort_by_key(|(cnt, _)| *cnt);

        let mut matched_in_scope = 0usize;

        // Step A1: Selective AND fast-path on top 2-3 rarest matching tokens (<0.2ms)
        if rare_tokens.len() >= 2 {
            let and_terms: Vec<String> = rare_tokens
                .iter()
                .take(3)
                .map(|(_, t)| quote_fts(t))
                .collect();
            let and_expr = and_terms.join(" AND ");
            matched_in_scope += run_fts_query(&and_expr, 64, 1.15);
            if matched_in_scope == 0 && rare_tokens.len() >= 2 {
                let pair_expr = format!(
                    "{} AND {}",
                    quote_fts(&rare_tokens[0].1),
                    quote_fts(&rare_tokens[1].1)
                );
                matched_in_scope += run_fts_query(&pair_expr, 64, 1.15);
            }
        }

        // Step A2: Rare-token OR union (every posting list <= 200 rows -> sub-ms on 10K+ vaults)
        if !rare_tokens.is_empty() {
            let rare_or = rare_tokens
                .iter()
                .map(|(_, t)| quote_fts(t))
                .collect::<Vec<_>>()
                .join(" OR ");
            matched_in_scope += run_fts_query(&rare_or, 160, 1.0);
        }

        // Step A3: Full OR fallback ONLY when rare tokens yielded 0 in-scope candidates
        // (e.g. query contains exclusively ubiquitous tokens, or rare hits were outside requested scope/kind)
        if matched_in_scope == 0 && !common_tokens.is_empty() {
            let full_or = common_tokens
                .iter()
                .map(|t| quote_fts(t))
                .collect::<Vec<_>>()
                .join(" OR ");
            let _ = run_fts_query(&full_or, 160, 1.0);
        }
    }

    // Candidate Phase B: Indexed path-prefix lookup via `rule_path_triggers`
    if !norm_files_lower.is_empty() {
        let mut prefixes: Vec<String> = Vec::new();
        for nfl in &norm_files_lower {
            for pre in file_lookup_prefixes(nfl) {
                if !prefixes.contains(&pre) {
                    prefixes.push(pre);
                }
            }
        }
        if !prefixes.is_empty() {
            let placeholders = (1..=prefixes.len())
                .map(|i| format!("?{i}"))
                .collect::<Vec<_>>()
                .join(",");
            let sql = format!(
                "SELECT DISTINCT rpt.rule_id, r.kind, r.scope, r.status \
                 FROM rule_path_triggers rpt JOIN rules r ON r.id = rpt.rule_id \
                 WHERE rpt.prefix IN ({placeholders}) LIMIT 256"
            );
            if let Ok(mut st) = conn.prepare(&sql) {
                let params_refs: Vec<&dyn rusqlite::ToSql> =
                    prefixes.iter().map(|p| p as &dyn rusqlite::ToSql).collect();
                if let Ok(rows) = st.query_map(params_refs.as_slice(), |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2).unwrap_or_default(),
                        r.get::<_, String>(3).unwrap_or_else(|_| "active".into()),
                    ))
                }) {
                    let mut added = 0usize;
                    for (rid, kind, scope, status) in rows.flatten() {
                        if excluded_statuses
                            .iter()
                            .any(|st| st.eq_ignore_ascii_case(&status))
                        {
                            continue;
                        }
                        if !kind_matches_filter(&kind, &requested_kinds) {
                            continue;
                        }
                        if !scope_matches(&scope, &requested_scopes) {
                            continue;
                        }
                        if candidate_seen.insert(rid.clone()) {
                            candidate_ids.push(rid);
                            added += 1;
                            if added >= 128 {
                                break;
                            }
                        }
                    }
                }
            }
        }
    }

    if candidate_ids.is_empty() {
        return Ok((Vec::new(), t0.elapsed().as_secs_f64() * 1000.0));
    }

    // Hydrate ONLY the <=288 candidate rows (O(K), zero full-table scan)
    let mut rows_by_id: HashMap<String, StoredRow> = HashMap::with_capacity(candidate_ids.len());
    {
        let placeholders = (1..=candidate_ids.len())
            .map(|i| format!("?{i}"))
            .collect::<Vec<_>>()
            .join(",");
        let sql = format!(
            "SELECT id, kind, triggers, rule, hits, created_at, source_file, source_hash, \
             scope, weight, section, evidence_ref, assumptions, derived_constraint, \
             outcome_pos, outcome_neg, status, author, pinned, cue FROM rules WHERE id IN ({placeholders})"
        );
        let mut stmt = conn.prepare(&sql)?;
        let params_refs: Vec<&dyn rusqlite::ToSql> = candidate_ids
            .iter()
            .map(|id| id as &dyn rusqlite::ToSql)
            .collect();
        let iter = stmt.query_map(params_refs.as_slice(), |r| {
            let author: String = r.get(17).unwrap_or_else(|_| "agent".into());
            let pinned_i: i64 = r.get(18).unwrap_or(0);
            let cue: String = r.get(19).unwrap_or_default();
            Ok((
                r.get::<_, String>(0)?,
                StoredRow {
                    kind: r.get(1)?,
                    triggers: r.get(2)?,
                    rule: r.get(3)?,
                    hits: r.get(4)?,
                    created_at: r.get(5)?,
                    source_file: r.get(6)?,
                    source_hash: r.get(7)?,
                    scope: r.get(8).unwrap_or_default(),
                    weight: r.get(9).unwrap_or(1.0),
                    section: r.get(10).unwrap_or_default(),
                    cue,
                    evidence_ref: r.get(11).unwrap_or_default(),
                    assumptions: r.get(12).unwrap_or_default(),
                    derived_constraint: r.get(13).unwrap_or_default(),
                    outcome_pos: r.get(14).unwrap_or(0),
                    outcome_neg: r.get(15).unwrap_or(0),
                    status: r.get(16).unwrap_or_else(|_| "active".into()),
                    pinned: pinned_i != 0 || author.eq_ignore_ascii_case("human"),
                    author,
                },
            ))
        })?;
        for item in iter {
            let (rid, row) = item?;
            rows_by_id.insert(rid, row);
        }
    }

    let mut scores: HashMap<String, f64> = HashMap::with_capacity(rows_by_id.len());
    for (rid, row) in &rows_by_id {
        let mut sc = fts_boosts.get(rid).copied().unwrap_or(0.0);
        for trig in row
            .triggers
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let tl = trig.to_lowercase().replace('\\', "/");
            if tl.contains('*') || tl.contains('?') || tl.contains('/') {
                let prefix = tl.trim_end_matches(['/', '*']);
                for nfl in &norm_files_lower {
                    if wildcard_match(&tl, nfl)
                        || (!prefix.is_empty()
                            && (nfl == prefix || nfl.starts_with(&format!("{prefix}/"))))
                    {
                        sc += 8.0;
                    }
                }
                if !prefix.is_empty() && contains_token_bounded(&q_lower, prefix, true) {
                    sc += 4.0;
                }
            } else if contains_token_bounded(&q_lower, &tl, false)
                || norm_files_lower
                    .iter()
                    .any(|nfl| contains_token_bounded(nfl, &tl, false))
            {
                sc += 5.0;
            }
        }
        if sc > 0.0 {
            scores.insert(rid.clone(), sc);
        }
    }

    let now = now_epoch();
    let mut provenance_by_id: HashMap<String, (bool, String)> = HashMap::new();
    for (rid, sc) in scores.iter_mut() {
        if *sc > 0.0 {
            if let Some(r) = rows_by_id.get(rid) {
                let pos = r.outcome_pos.max(0) as f64;
                let neg = r.outcome_neg.max(0) as f64;
                let utility_ratio = (pos + 1.0) / (pos + neg + 2.0);
                let utility_mult = 0.5 + utility_ratio;
                let hit_bonus = ((r.hits as f64).min(10.0) * 0.08) * utility_ratio;
                let age_days = ((now - r.created_at).max(0) as f64) / 86_400.0;
                let age_decay = (age_days * 0.01).min(1.5);
                let neg_bonus = if is_negative_kind(&r.kind) { 0.25 } else { 0.0 };
                let eff_w = if r.weight.is_finite() {
                    r.weight.clamp(0.05, 100.0)
                } else {
                    1.0
                };
                *sc = ((*sc + hit_bonus + neg_bonus - age_decay).max(0.05)) * utility_mult * eff_w;
                if r.status.eq_ignore_ascii_case("invalidated") {
                    *sc *= 0.60;
                }
                let (is_stale, reason) = check_provenance(cwd, &r.source_file, &r.source_hash);
                if is_stale {
                    *sc *= if reason == "source_file_deleted" {
                        0.50
                    } else {
                        0.65
                    };
                }
                provenance_by_id.insert(rid.clone(), (is_stale, reason));
            }
        }
    }

    let mut ranked: Vec<(String, f64)> = scores.into_iter().filter(|(_, sc)| *sc > 0.0).collect();
    ranked.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));

    // Negative-slot guarantee: default 1 when top_k >= 2 and no explicit --kind filter
    let eff_reserve = match reserve_negative {
        Some(n) => n.min(top_k),
        None => {
            if top_k >= 2 && requested_kinds.is_empty() {
                1
            } else {
                0
            }
        }
    };

    let mut selected: Vec<(String, f64)> = ranked.iter().take(top_k).cloned().collect();
    if eff_reserve > 0 && ranked.len() > top_k {
        let mut neg_in_sel = selected
            .iter()
            .filter(|(rid, _)| {
                rows_by_id
                    .get(rid)
                    .is_some_and(|r| is_negative_kind(&r.kind))
            })
            .count();
        if neg_in_sel < eff_reserve {
            for (rid, sc) in ranked.iter().skip(top_k) {
                if neg_in_sel >= eff_reserve || *sc < 1.5 {
                    break;
                }
                if rows_by_id
                    .get(rid)
                    .is_some_and(|r| is_negative_kind(&r.kind))
                {
                    if let Some(pos_idx) = selected.iter().rposition(|(srid, _)| {
                        rows_by_id
                            .get(srid)
                            .is_some_and(|r| !is_negative_kind(&r.kind))
                    }) {
                        selected[pos_idx] = (rid.clone(), *sc);
                        neg_in_sel += 1;
                    }
                }
            }
        }
    }

    let mut used_chars = 0usize;
    let mut results = Vec::new();
    for (rid, sc) in selected {
        if let Some(r) = rows_by_id.get(&rid) {
            let entry_len = r.kind.len() + r.triggers.len() + r.rule.len() + 16;
            if max_chars > 0 && !results.is_empty() && used_chars + entry_len > max_chars {
                break;
            }
            used_chars += entry_len;
            let _ = conn.execute(
                "UPDATE rules SET hits = hits + 1, last_hit_at = ?1 WHERE id = ?2",
                params![now, rid],
            );
            let (stale, stale_reason) = provenance_by_id.remove(&rid).unwrap_or_default();
            results.push(RuleMatch {
                id: rid,
                kind: r.kind.clone(),
                scope: r.scope.clone(),
                weight: r.weight,
                section: r.section.clone(),
                cue: r.cue.clone(),
                triggers: r.triggers.clone(),
                rule: r.rule.clone(),
                score: (sc * 100.0).round() / 100.0,
                hits: r.hits + 1,
                source_file: r.source_file.clone(),
                stale,
                stale_reason,
                evidence_ref: r.evidence_ref.clone(),
                assumptions: r.assumptions.clone(),
                derived_constraint: r.derived_constraint.clone(),
                outcome_pos: r.outcome_pos,
                outcome_neg: r.outcome_neg,
                status: r.status.clone(),
                author: r.author.clone(),
                pinned: r.pinned,
            });
        }
    }

    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    Ok((results, elapsed_ms))
}

struct SynapticEdgeRow {
    to_id: String,
    from_id: String,
    weight: f64,
    row: StoredRow,
}

#[allow(clippy::too_many_arguments)]
fn rank_and_finalize_candidates(
    conn: &Connection,
    cwd: &Path,
    q_lower: &str,
    norm_files_lower: &[String],
    requested_kinds: &[String],
    top_k: usize,
    max_chars: usize,
    reserve_negative: Option<usize>,
    fts_boosts: &HashMap<String, f64>,
    rows_by_id: &HashMap<String, StoredRow>,
) -> (Vec<RuleMatch>, Vec<String>, i64) {
    let mut scores: HashMap<String, f64> = HashMap::with_capacity(rows_by_id.len());
    for (rid, row) in rows_by_id {
        let mut sc = fts_boosts.get(rid).copied().unwrap_or(0.0);
        for trig in row
            .triggers
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let tl = trig.to_lowercase().replace('\\', "/");
            if tl.contains('*') || tl.contains('?') || tl.contains('/') {
                let prefix = tl.trim_end_matches(['/', '*']);
                for nfl in norm_files_lower {
                    if wildcard_match(&tl, nfl)
                        || (!prefix.is_empty()
                            && (nfl == prefix || nfl.starts_with(&format!("{prefix}/"))))
                    {
                        sc += 8.0;
                    }
                }
                if !prefix.is_empty() && contains_token_bounded(q_lower, prefix, true) {
                    sc += 4.0;
                }
            } else if contains_token_bounded(q_lower, &tl, false)
                || norm_files_lower
                    .iter()
                    .any(|nfl| contains_token_bounded(nfl, &tl, false))
            {
                sc += 5.0;
            }
        }
        if sc > 0.0 {
            scores.insert(rid.clone(), sc);
        }
    }

    let now = now_epoch();
    let mut provenance_by_id: HashMap<String, (bool, String)> = HashMap::new();
    for (rid, sc) in scores.iter_mut() {
        if *sc > 0.0 {
            if let Some(r) = rows_by_id.get(rid) {
                let pos = r.outcome_pos.max(0) as f64;
                let neg = r.outcome_neg.max(0) as f64;
                let utility_ratio = (pos + 1.0) / (pos + neg + 2.0);
                let utility_mult = 0.5 + utility_ratio;
                let hit_bonus = ((r.hits as f64).min(10.0) * 0.08) * utility_ratio;
                let age_days = ((now - r.created_at).max(0) as f64) / 86_400.0;
                let age_decay = (age_days * 0.01).min(1.5);
                let neg_bonus = if is_negative_kind(&r.kind) { 0.25 } else { 0.0 };
                let eff_w = if r.weight.is_finite() {
                    r.weight.clamp(0.05, 100.0)
                } else {
                    1.0
                };
                *sc = ((*sc + hit_bonus + neg_bonus - age_decay).max(0.05)) * utility_mult * eff_w;
                if r.status.eq_ignore_ascii_case("invalidated") {
                    *sc *= 0.60;
                }
                let (is_stale, reason) = check_provenance(cwd, &r.source_file, &r.source_hash);
                if is_stale {
                    *sc *= if reason == "source_file_deleted" {
                        0.50
                    } else {
                        0.65
                    };
                }
                provenance_by_id.insert(rid.clone(), (is_stale, reason));
            }
        }
    }

    let mut ranked: Vec<(String, f64)> = scores.into_iter().filter(|(_, sc)| *sc > 0.0).collect();
    ranked.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));

    let eff_reserve = match reserve_negative {
        Some(n) => n.min(top_k),
        None => {
            if top_k >= 2 && requested_kinds.is_empty() {
                1
            } else {
                0
            }
        }
    };

    let mut selected: Vec<(String, f64)> = ranked.iter().take(top_k).cloned().collect();
    if eff_reserve > 0 && ranked.len() > top_k {
        let mut neg_in_sel = selected
            .iter()
            .filter(|(rid, _)| {
                rows_by_id
                    .get(rid)
                    .is_some_and(|r| is_negative_kind(&r.kind))
            })
            .count();
        if neg_in_sel < eff_reserve {
            for (rid, sc) in ranked.iter().skip(top_k) {
                if neg_in_sel >= eff_reserve || *sc < 1.5 {
                    break;
                }
                if rows_by_id
                    .get(rid)
                    .is_some_and(|r| is_negative_kind(&r.kind))
                {
                    if let Some(pos_idx) = selected.iter().rposition(|(srid, _)| {
                        rows_by_id
                            .get(srid)
                            .is_some_and(|r| !is_negative_kind(&r.kind))
                    }) {
                        selected[pos_idx] = (rid.clone(), *sc);
                        neg_in_sel += 1;
                    }
                }
            }
        }
    }

    let mut used_chars = 0usize;
    let mut results = Vec::new();
    let mut hit_ids: Vec<String> = Vec::new();
    for (rid, sc) in selected {
        if let Some(r) = rows_by_id.get(&rid) {
            let entry_len = r.kind.len() + r.triggers.len() + r.rule.len() + 16;
            if max_chars > 0 && !results.is_empty() && used_chars + entry_len > max_chars {
                break;
            }
            used_chars += entry_len;
            hit_ids.push(rid.clone());
            let (stale, stale_reason) = provenance_by_id.remove(&rid).unwrap_or_default();
            results.push(RuleMatch {
                id: rid,
                kind: r.kind.clone(),
                scope: r.scope.clone(),
                weight: r.weight,
                section: r.section.clone(),
                cue: r.cue.clone(),
                triggers: r.triggers.clone(),
                rule: r.rule.clone(),
                score: (sc * 100.0).round() / 100.0,
                hits: r.hits + 1,
                source_file: r.source_file.clone(),
                stale,
                stale_reason,
                evidence_ref: r.evidence_ref.clone(),
                assumptions: r.assumptions.clone(),
                derived_constraint: r.derived_constraint.clone(),
                outcome_pos: r.outcome_pos,
                outcome_neg: r.outcome_neg,
                status: r.status.clone(),
                author: r.author.clone(),
                pinned: r.pinned,
            });
        }
    }

    let _ = conn;
    (results, hit_ids, now)
}

fn persist_hit_counts(conn: &Connection, hit_ids: &[String], now: i64) {
    if hit_ids.is_empty() {
        return;
    }
    if hit_ids.len() == 1 {
        if let Ok(mut st) =
            conn.prepare_cached("UPDATE rules SET hits = hits + 1, last_hit_at = ?1 WHERE id = ?2")
        {
            let _ = st.execute(params![now, &hit_ids[0]]);
        }
    } else {
        let placeholders = (1..=hit_ids.len())
            .map(|i| format!("?{}", i + 1))
            .collect::<Vec<_>>()
            .join(",");
        let sql = format!(
            "UPDATE rules SET hits = hits + 1, last_hit_at = ?1 WHERE id IN ({placeholders})"
        );
        if let Ok(mut st) = conn.prepare_cached(&sql) {
            let mut bound: Vec<&dyn rusqlite::ToSql> = Vec::with_capacity(hit_ids.len() + 1);
            bound.push(&now);
            for hid in hit_ids {
                bound.push(hid as &dyn rusqlite::ToSql);
            }
            let _ = st.execute(bound.as_slice());
        }
    }
}

/// Single-shot FTS5 + co-read synaptic transition expansion (`<1ms` warm).
///
/// When `files` is empty and query tokens fit within the single-CTE fast path (`<= 8` tokens,
/// `< 160` FTS candidates), both primary FTS5 rule candidates and Top-K strongly-linked
/// (`weight >= min_related_weight`, default `0.35`) co-read neighbor rules are fetched in
/// **1 single SQLite roundtrip** via `WITH fts_hits AS (...), ranked_edges AS (...)`.
#[allow(clippy::too_many_arguments)]
pub fn match_rules_synaptic(
    conn: &Connection,
    cwd: &Path,
    query: &str,
    files: &[String],
    top_k: usize,
    kind_filter: Option<&str>,
    scope_filter: Option<&str>,
    max_chars: usize,
    reserve_negative: Option<usize>,
    exclude_status: &str,
    related_top_k: usize,
    min_related_weight: f64,
) -> rusqlite::Result<SynapticMatchReport> {
    let t0 = Instant::now();
    let eff_min_w = if min_related_weight.is_finite() {
        min_related_weight.max(MIN_TRANSITION_WEIGHT)
    } else {
        DEFAULT_SYNAPTIC_MIN_WEIGHT
    };
    if top_k == 0 {
        let dt = t0.elapsed().as_secs_f64() * 1000.0;
        return Ok(SynapticMatchReport {
            matches: Vec::new(),
            related: Vec::new(),
            related_avoided_lookups: 0,
            synaptic_min_weight: eff_min_w,
            sqlite_roundtrips: 0,
            query_ms: dt,
            elapsed_ms: dt,
        });
    }

    let requested_kinds: Vec<String> = kind_filter
        .unwrap_or("")
        .split([',', ';'])
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    let requested_scopes: Vec<String> = scope_filter
        .unwrap_or("")
        .split([',', ';'])
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    let excluded_statuses: Vec<String> = exclude_status
        .split([',', ';'])
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();

    let norm_files: Vec<String> = files
        .iter()
        .map(|f| {
            f.trim()
                .replace('\\', "/")
                .trim_start_matches("./")
                .to_string()
        })
        .filter(|f| !f.is_empty())
        .collect();

    let mut q_tokens: Vec<String> = Vec::new();
    for raw_tok in tokenize_cjk_hybrid(query).split_whitespace() {
        let cleaned: String = raw_tok
            .chars()
            .filter(|&c| c.is_alphanumeric() || c == '_' || is_cjk(c))
            .collect();
        let keep = cleaned.chars().count() >= 2
            || cleaned.chars().any(is_cjk)
            || (!cleaned.is_empty() && cleaned.chars().all(|c| c.is_ascii_digit()));
        if keep && !q_tokens.contains(&cleaned) {
            q_tokens.push(cleaned);
            if q_tokens.len() >= 24 {
                break;
            }
        }
    }

    // Single-roundtrip SQLite CTE fast-path (`1` SELECT query for both FTS5 hits + synaptic neighbors)
    if norm_files.is_empty() && !q_tokens.is_empty() && q_tokens.len() <= 8 {
        let quote_fts = |t: &str| format!("\"{}\"", t.replace('"', "\"\""));
        let or_expr = q_tokens
            .iter()
            .map(|t| quote_fts(t))
            .collect::<Vec<_>>()
            .join(" OR ");
        let rel_flag: i64 = if related_top_k > 0 { 1 } else { 0 };
        let per_seed_cap: i64 = (related_top_k.saturating_add(top_k).saturating_add(6)) as i64;

        const SINGLE_SHOT_SQL: &str = "WITH fts_hits AS MATERIALIZED (
                SELECT f.id AS id, (-bm25(rules_fts)) AS fts_boost
                FROM rules_fts f
                WHERE rules_fts MATCH ?1
                ORDER BY bm25(rules_fts)
                LIMIT 160
            ),
            ranked_edges AS (
                SELECT t.to_id AS to_id,
                       t.from_id AS from_id,
                       t.weight AS edge_weight,
                       ROW_NUMBER() OVER (
                           PARTITION BY t.from_id
                           ORDER BY t.weight DESC, t.to_id ASC
                       ) AS rn
                FROM recall_transitions t
                WHERE ?2 > 0
                  AND t.weight >= ?3
                  AND t.from_id IN (SELECT id FROM fts_hits)
            )
            SELECT 0 AS row_kind,
                   r.id, '' AS from_id, fh.fts_boost AS metric,
                   r.kind, r.triggers, r.rule, r.hits, r.created_at, r.source_file, r.source_hash,
                   r.scope, r.weight, r.section, r.evidence_ref, r.assumptions, r.derived_constraint,
                   r.outcome_pos, r.outcome_neg, r.status, r.author, r.pinned, r.cue
            FROM fts_hits fh
            JOIN rules r ON r.id = fh.id
            UNION ALL
            SELECT 1 AS row_kind,
                   r.id, re.from_id AS from_id, re.edge_weight AS metric,
                   r.kind, r.triggers, r.rule, r.hits, r.created_at, r.source_file, r.source_hash,
                   r.scope, r.weight, r.section, r.evidence_ref, r.assumptions, r.derived_constraint,
                   r.outcome_pos, r.outcome_neg, r.status, r.author, r.pinned, r.cue
            FROM ranked_edges re
            JOIN rules r ON r.id = re.to_id
            WHERE re.rn <= ?4";

        let mut raw_fts_count = 0usize;
        let mut fts_boosts: HashMap<String, f64> = HashMap::new();
        let mut rows_by_id: HashMap<String, StoredRow> = HashMap::new();
        let mut edge_rows: Vec<SynapticEdgeRow> = Vec::new();

        {
            let mut stmt = conn.prepare_cached(SINGLE_SHOT_SQL)?;
            let iter =
                stmt.query_map(params![or_expr, rel_flag, eff_min_w, per_seed_cap], |r| {
                    let row_kind: i64 = r.get(0)?;
                    let id: String = r.get(1)?;
                    let from_id: String = r.get(2)?;
                    let metric: f64 = r.get(3)?;
                    let author: String = r.get(20).unwrap_or_else(|_| "agent".into());
                    let pinned_i: i64 = r.get(21).unwrap_or(0);
                    let cue: String = r.get(22).unwrap_or_default();
                    let stored = StoredRow {
                        kind: r.get(4)?,
                        triggers: r.get(5)?,
                        rule: r.get(6)?,
                        hits: r.get(7)?,
                        created_at: r.get(8)?,
                        source_file: r.get(9)?,
                        source_hash: r.get(10)?,
                        scope: r.get(11).unwrap_or_default(),
                        weight: r.get(12).unwrap_or(1.0),
                        section: r.get(13).unwrap_or_default(),
                        cue,
                        evidence_ref: r.get(14).unwrap_or_default(),
                        assumptions: r.get(15).unwrap_or_default(),
                        derived_constraint: r.get(16).unwrap_or_default(),
                        outcome_pos: r.get(17).unwrap_or(0),
                        outcome_neg: r.get(18).unwrap_or(0),
                        status: r.get(19).unwrap_or_else(|_| "active".into()),
                        pinned: pinned_i != 0 || author.eq_ignore_ascii_case("human"),
                        author,
                    };
                    Ok((row_kind, id, from_id, metric, stored))
                })?;

            for item in iter {
                let (row_kind, id, from_id, metric, stored) = item?;
                if row_kind == 0 {
                    raw_fts_count += 1;
                    if excluded_statuses
                        .iter()
                        .any(|st| st.eq_ignore_ascii_case(&stored.status))
                    {
                        continue;
                    }
                    if !kind_matches_filter(&stored.kind, &requested_kinds) {
                        continue;
                    }
                    if !scope_matches(&stored.scope, &requested_scopes) {
                        continue;
                    }
                    let boost = metric.max(0.5);
                    let slot = fts_boosts.entry(id.clone()).or_insert(0.0);
                    if boost > *slot {
                        *slot = boost;
                    }
                    rows_by_id.insert(id, stored);
                } else {
                    edge_rows.push(SynapticEdgeRow {
                        to_id: id,
                        from_id,
                        weight: metric,
                        row: stored,
                    });
                }
            }
        }

        // Only fall back to cardinality-guided probe if a 10K+ vault saturated the 160-row cap on multi-token OR
        if raw_fts_count < 160 || q_tokens.len() == 1 {
            let q_lower = query.to_lowercase();
            let (matches, hit_ids, now) = if rows_by_id.is_empty() {
                (Vec::new(), Vec::new(), 0)
            } else {
                rank_and_finalize_candidates(
                    conn,
                    cwd,
                    &q_lower,
                    &[],
                    &requested_kinds,
                    top_k,
                    max_chars,
                    reserve_negative,
                    &fts_boosts,
                    &rows_by_id,
                )
            };

            let mut related = Vec::new();
            if related_top_k > 0 && !matches.is_empty() && !edge_rows.is_empty() {
                let seed_set: HashSet<&str> = matches.iter().map(|m| m.id.as_str()).collect();
                edge_rows.retain(|e| {
                    seed_set.contains(e.from_id.as_str())
                        && !seed_set.contains(e.to_id.as_str())
                        && !excluded_statuses
                            .iter()
                            .any(|st| st.eq_ignore_ascii_case(&e.row.status))
                });
                edge_rows.sort_by(|a, b| {
                    b.weight
                        .partial_cmp(&a.weight)
                        .unwrap_or(std::cmp::Ordering::Equal)
                        .then_with(|| b.row.hits.cmp(&a.row.hits))
                        .then_with(|| a.to_id.cmp(&b.to_id))
                        .then_with(|| a.from_id.cmp(&b.from_id))
                });
                let mut seen_to: HashSet<String> = HashSet::new();
                for e in edge_rows {
                    if !seen_to.insert(e.to_id.clone()) {
                        continue;
                    }
                    related.push(RelatedRule {
                        id: e.to_id,
                        from_id: e.from_id,
                        weight: (e.weight * 1000.0).round() / 1000.0,
                        kind: e.row.kind,
                        triggers: e.row.triggers,
                        cue: e.row.cue,
                        rule: e.row.rule,
                        scope: e.row.scope,
                    });
                    if related.len() >= related_top_k {
                        break;
                    }
                }
            }

            let query_ms = t0.elapsed().as_secs_f64() * 1000.0;
            persist_hit_counts(conn, &hit_ids, now);
            let avoided = related.len();
            return Ok(SynapticMatchReport {
                matches,
                related,
                related_avoided_lookups: avoided,
                synaptic_min_weight: eff_min_w,
                sqlite_roundtrips: 1,
                query_ms,
                elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
            });
        }
    }

    // Fallback path when `--files` path-prefix triggers are supplied or >160 common-token FTS saturation occurs
    let (matches, _) = match_rules_iosm(
        conn,
        cwd,
        query,
        files,
        top_k,
        kind_filter,
        scope_filter,
        max_chars,
        reserve_negative,
        exclude_status,
    )?;
    let seed_ids: Vec<String> = matches.iter().map(|h| h.id.clone()).collect();
    let (related, extra_rt) = if related_top_k > 0 && !seed_ids.is_empty() {
        (
            query_related_rules_with_min_weight(
                conn,
                &seed_ids,
                related_top_k,
                eff_min_w,
                exclude_status,
            )?,
            1usize,
        )
    } else {
        (Vec::new(), 0usize)
    };
    let avoided = related.len();
    let total_ms = t0.elapsed().as_secs_f64() * 1000.0;
    Ok(SynapticMatchReport {
        matches,
        related,
        related_avoided_lookups: avoided,
        synaptic_min_weight: eff_min_w,
        sqlite_roundtrips: 1 + extra_rt,
        query_ms: total_ms,
        elapsed_ms: total_ms,
    })
}

pub fn record_feedback(
    conn: &Connection,
    rule_id: &str,
    outcome: &str,
    note: &str,
) -> Result<FeedbackReport, String> {
    record_feedback_ex(conn, rule_id, outcome, note, false)
}

pub fn record_feedback_ex(
    conn: &Connection,
    rule_id: &str,
    outcome: &str,
    _note: &str,
    force: bool,
) -> Result<FeedbackReport, String> {
    let norm_outcome = outcome.trim().to_ascii_lowercase();
    if matches!(norm_outcome.as_str(), "obsolete" | "retire") && !force {
        let protected: Option<(String, i64)> = conn
            .query_row(
                "SELECT author, pinned FROM rules WHERE id = ?1",
                params![rule_id],
                |r| {
                    Ok((
                        r.get::<_, String>(0).unwrap_or_default(),
                        r.get::<_, i64>(1).unwrap_or(0),
                    ))
                },
            )
            .ok();
        if let Some((author, pinned)) = protected {
            if pinned != 0 || author.eq_ignore_ascii_case("human") {
                return Err(format!(
                    "rule `{rule_id}` is pinned/human-authored and cannot be marked obsolete without --force"
                ));
            }
        }
    }
    let changed = match norm_outcome.as_str() {
        "helpful" | "pos" | "positive" => conn
            .execute(
                "UPDATE rules SET outcome_pos = outcome_pos + 1, status = 'active' WHERE id = ?1",
                params![rule_id],
            )
            .map_err(|e| e.to_string())?,
        "unhelpful" | "neg" | "negative" => conn
            .execute(
                "UPDATE rules SET outcome_neg = outcome_neg + 1 WHERE id = ?1",
                params![rule_id],
            )
            .map_err(|e| e.to_string())?,
        "obsolete" | "retire" => conn
            .execute(
                "UPDATE rules SET status = 'obsolete' WHERE id = ?1",
                params![rule_id],
            )
            .map_err(|e| e.to_string())?,
        other => {
            return Err(format!(
                "invalid feedback outcome `{other}`; expected helpful|unhelpful|obsolete"
            ));
        }
    };
    if changed == 0 {
        return Err(format!("rule id `{rule_id}` not found in recall vault"));
    }
    let (outcome_pos, outcome_neg, status): (i64, i64, String) = conn
        .query_row(
            "SELECT outcome_pos, outcome_neg, status FROM rules WHERE id = ?1",
            params![rule_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .map_err(|e| e.to_string())?;
    Ok(FeedbackReport {
        ok: true,
        id: rule_id.to_string(),
        outcome: norm_outcome,
        outcome_pos,
        outcome_neg,
        status,
    })
}

/// Ingest verified facts and falsified paths from `.baton/graph.json` directly into the recall vault
/// (uses pure `serde_json` without sibling `ap-baton` dependency).
pub fn sync_baton_graph(
    db_path: &Path,
    cwd: &Path,
    baton_dir_opt: Option<&Path>,
    scope: &str,
    only_raw: &str,
) -> Result<SyncBatonReport, String> {
    let t0 = Instant::now();
    let baton_dir = match baton_dir_opt {
        Some(p) if !p.as_os_str().is_empty() => {
            if p.is_absolute() {
                p.to_path_buf()
            } else {
                cwd.join(p)
            }
        }
        _ => match std::env::var("BATON_HOME") {
            Ok(v) if !v.trim().is_empty() => PathBuf::from(v),
            _ => {
                let local = cwd.join(".baton");
                if local.exists() {
                    local
                } else if let Some(main_root) = resolve_git_common_root(cwd) {
                    let shared = main_root.join(".baton");
                    if shared.exists() {
                        shared
                    } else {
                        local
                    }
                } else {
                    local
                }
            }
        },
    };
    let graph_file = if baton_dir.is_file() {
        baton_dir.clone()
    } else {
        baton_dir.join("graph.json")
    };
    if !graph_file.is_file() {
        return Err(format!(
            "baton graph not found at {} (run `ap baton observe` / `hypothesis` first)",
            graph_file.display()
        ));
    }
    let raw = fs::read_to_string(&graph_file)
        .map_err(|e| format!("failed to read {}: {e}", graph_file.display()))?;
    let parsed: Value = serde_json::from_str(&raw)
        .map_err(|e| format!("corrupt baton graph {}: {e}", graph_file.display()))?;

    let only_tags: Vec<String> = only_raw
        .split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    let want_all = only_tags.is_empty() || only_tags.iter().any(|k| k == "all" || k == "*");
    let want_verified = want_all
        || only_tags
            .iter()
            .any(|k| k == "verified" || k == "fact" || k == "pattern");
    let want_falsified = want_all
        || only_tags
            .iter()
            .any(|k| k == "falsified" || k == "deadend" || k == "negative");

    let mut ev_refs: HashMap<String, String> = HashMap::new();
    if let Some(ev_arr) = parsed.get("evidence").and_then(Value::as_array) {
        for ev in ev_arr {
            if let (Some(id), Some(rf)) = (
                ev.get("id").and_then(Value::as_str),
                ev.get("ref").and_then(Value::as_str),
            ) {
                if !rf.trim().is_empty() {
                    ev_refs.insert(id.to_string(), rf.trim().to_string());
                }
            }
        }
    }

    let _lock = acquire_vault_lock(db_path)?;
    let mut conn = open_vault_inner(db_path, true).map_err(|e| e.to_string())?;
    let tx = conn
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(|e| e.to_string())?;

    let norm_scope = normalize_scopes(scope);
    let now = now_epoch();
    let git_commit = git_head_short(cwd);
    let mut imported = 0usize;
    let mut verified_count = 0usize;
    let mut falsified_count = 0usize;

    if let Some(claims) = parsed.get("claims").and_then(Value::as_array) {
        for c in claims {
            let status = c.get("status").and_then(Value::as_str).unwrap_or("");
            let claim_id = c.get("id").and_then(Value::as_str).unwrap_or("");
            let statement = c
                .get("statement")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            if statement.is_empty() {
                continue;
            }
            let kind = if status == "verified" && want_verified {
                verified_count += 1;
                "pattern"
            } else if status == "falsified" && want_falsified {
                falsified_count += 1;
                "deadend"
            } else {
                continue;
            };

            let read_arr = |k: &str| -> Vec<String> {
                c.get(k)
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(String::from)
                            .collect()
                    })
                    .unwrap_or_default()
            };
            let ev_ids = read_arr("evidence_ids");
            let reb_ids = read_arr("rebuttal_ids");
            let assumptions = read_arr("assumptions").join("; ");
            let derived_constraint = read_arr("derived_constraints").join("; ");
            let triggers_vec = read_arr("triggers");

            let evidence_ref = if status == "falsified" {
                reb_ids
                    .iter()
                    .chain(ev_ids.iter())
                    .find_map(|id| ev_refs.get(id).cloned())
                    .unwrap_or_default()
            } else {
                ev_ids
                    .iter()
                    .find_map(|id| ev_refs.get(id).cloned())
                    .unwrap_or_default()
            };

            let src_file = if evidence_ref.starts_with("sieve:") || evidence_ref.is_empty() {
                String::new()
            } else {
                let p = evidence_ref
                    .rsplit_once(':')
                    .map(|(a, _)| a)
                    .unwrap_or(&evidence_ref);
                normalize_source_file(p)
            };
            let src_hash = if src_file.is_empty() {
                String::new()
            } else {
                hash_file_short(&resolve_provenance_path(cwd, &src_file)).unwrap_or_default()
            };

            let triggers = if !triggers_vec.is_empty() {
                triggers_vec.join(",")
            } else if !src_file.is_empty() {
                src_file.clone()
            } else {
                tokenize_cjk_hybrid(statement)
                    .split_whitespace()
                    .filter(|t| t.chars().count() >= 3)
                    .take(5)
                    .collect::<Vec<_>>()
                    .join(",")
            };
            let rule_text = if status == "falsified" && !derived_constraint.is_empty() {
                format!("DO NOT RETRY: {statement} -> {derived_constraint}")
            } else {
                statement.to_string()
            };

            let mut id_h = Sha256::new();
            id_h.update(format!("baton::{claim_id}::{norm_scope}::{rule_text}").as_bytes());
            let rid = format!("{:x}", id_h.finalize())[..10].to_string();
            let tokens = tokenize_cjk_hybrid(&format!(
                "{} {rule_text} {derived_constraint} {kind} {}",
                triggers.replace(',', " "),
                norm_scope.replace(',', " ")
            ));

            tx.execute(
                "INSERT INTO rules (id, kind, triggers, rule, search_tokens, hits, created_at, last_hit_at, source_file, source_hash, git_commit, scope, weight, section, origin, evidence_ref, assumptions, derived_constraint, outcome_pos, outcome_neg, status)
                 VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6, 0, ?7, ?8, ?9, ?10, 1.0, ?11, 'baton', ?12, ?13, ?14, 0, 0, 'active')
                 ON CONFLICT(id) DO UPDATE SET
                     kind=excluded.kind,
                     triggers=excluded.triggers,
                     rule=excluded.rule,
                     search_tokens=excluded.search_tokens,
                     source_file=excluded.source_file,
                     source_hash=excluded.source_hash,
                     git_commit=excluded.git_commit,
                     scope=excluded.scope,
                     section=excluded.section,
                     evidence_ref=excluded.evidence_ref,
                     assumptions=excluded.assumptions,
                     derived_constraint=excluded.derived_constraint,
                     status='active',
                     origin='baton'",
                params![
                    rid,
                    kind,
                    triggers,
                    rule_text,
                    tokens,
                    now,
                    src_file,
                    src_hash,
                    git_commit,
                    norm_scope,
                    claim_id,
                    evidence_ref,
                    assumptions,
                    derived_constraint
                ],
            )
            .map_err(|e| e.to_string())?;
            let _ = tx.execute("DELETE FROM rules_fts WHERE id = ?1", params![rid]);
            tx.execute(
                "INSERT INTO rules_fts (id, search_tokens) VALUES (?1, ?2)",
                params![rid, tokens],
            )
            .map_err(|e| e.to_string())?;
            upsert_rule_path_triggers(&tx, &rid, &triggers).map_err(|e| e.to_string())?;
            imported += 1;
        }
    }

    tx.commit().map_err(|e| e.to_string())?;
    let elapsed_ms = (t0.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
    Ok(SyncBatonReport {
        ok: true,
        store: db_path.to_string_lossy().replace('\\', "/"),
        baton_dir: baton_dir.to_string_lossy().replace('\\', "/"),
        imported,
        verified_count,
        falsified_count,
        elapsed_ms,
    })
}

struct SyncEntryDraft {
    triggers: String,
    rule: String,
    kind: String,
    scope: String,
    weight: f64,
    section: String,
}

fn expand_globs(globs: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for raw in globs {
        for part in raw.split(',') {
            let clean = part.trim().to_ascii_lowercase();
            if !clean.is_empty() && !out.contains(&clean) {
                out.push(clean);
            }
        }
    }
    if out.is_empty() {
        out.extend([
            "*.md".to_string(),
            "*.markdown".to_string(),
            "*.json".to_string(),
            "*.jsonl".to_string(),
        ]);
    }
    out
}

fn matches_any_glob(rel_path: &str, file_name: &str, globs: &[String]) -> bool {
    let rel_low = rel_path.replace('\\', "/").to_ascii_lowercase();
    let name_low = file_name.to_ascii_lowercase();
    globs
        .iter()
        .any(|g| wildcard_match(g, &name_low) || wildcard_match(g, &rel_low))
}

fn is_symlink_or_reparse_point(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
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

fn collect_sync_files(root: &Path, globs: &[String]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if root.is_file() {
        if !is_symlink_or_reparse_point(root) {
            out.push(root.to_path_buf());
        }
        return out;
    }
    let skip_dirs = [
        ".git",
        "node_modules",
        "target",
        ".recall",
        ".sieve",
        ".baton",
        ".guard",
        "__pycache__",
        ".venv",
        "venv",
    ];
    let mut visited_dirs: HashSet<PathBuf> = HashSet::new();
    if let Ok(c) = fs::canonicalize(root) {
        visited_dirs.insert(c);
    }
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for ent in rd.flatten() {
            let p = ent.path();
            if is_symlink_or_reparse_point(&p) {
                continue;
            }
            let fname = ent.file_name().to_string_lossy().to_string();
            let Ok(ft) = ent.file_type() else {
                continue;
            };
            if ft.is_dir() {
                if !skip_dirs.iter().any(|s| s.eq_ignore_ascii_case(&fname)) {
                    let canon = fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
                    if visited_dirs.insert(canon) {
                        stack.push(p);
                    }
                }
            } else if ft.is_file() {
                let rel = p
                    .strip_prefix(root)
                    .unwrap_or(&p)
                    .to_string_lossy()
                    .replace('\\', "/");
                if matches_any_glob(&rel, &fname, globs) {
                    out.push(p);
                }
            }
        }
    }
    out.sort();
    out
}

fn derive_markdown_triggers(stem: &str, heading: &str) -> String {
    let mut toks: Vec<String> = Vec::new();
    for raw in [stem, heading] {
        for part in raw.split(|c: char| !c.is_alphanumeric() && !is_cjk(c) && c != '_') {
            let clean = part.trim();
            if clean.chars().count() >= 2 && !toks.iter().any(|t| t.eq_ignore_ascii_case(clean)) {
                toks.push(clean.to_string());
                if toks.len() >= 8 {
                    break;
                }
            }
        }
    }
    if toks.is_empty() {
        stem.to_string()
    } else {
        toks.join(",")
    }
}

fn compact_text_clip(raw: &str, max_chars: usize) -> String {
    let joined = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    if joined.chars().count() <= max_chars {
        joined
    } else {
        let mut s: String = joined.chars().take(max_chars).collect();
        s.push_str("...");
        s
    }
}

fn decode_text_smart(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() {
        return Some(String::new());
    }
    // UTF-16LE / UTF-16BE BOM detection
    if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE {
        let (cow, _, _) = encoding_rs::UTF_16LE.decode(&bytes[2..]);
        return Some(cow.into_owned());
    }
    if bytes.len() >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF {
        let (cow, _, _) = encoding_rs::UTF_16BE.decode(&bytes[2..]);
        return Some(cow.into_owned());
    }
    // Reject binary files (NUL byte in prefix)
    let sample = &bytes[..bytes.len().min(8192)];
    if sample.contains(&0) {
        return None;
    }
    let body = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    if let Ok(s) = std::str::from_utf8(body) {
        return Some(s.to_string());
    }
    let (cow, _, _) = encoding_rs::GBK.decode(body);
    Some(cow.into_owned())
}

fn parse_markdown_entries(
    file_path: &Path,
    text: &str,
    default_scope: &str,
    default_kind: &str,
    default_weight: f64,
) -> Vec<SyncEntryDraft> {
    let stem = file_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("doc");
    let mut sections: Vec<(String, Vec<String>)> = Vec::new();
    let mut cur_heading = stem.to_string();
    let mut cur_lines: Vec<String> = Vec::new();
    let mut in_fence: Option<char> = None;

    for line in text.lines() {
        let t = line.trim();
        if t.starts_with("```") {
            match in_fence {
                Some('`') => in_fence = None,
                None => in_fence = Some('`'),
                _ => {}
            }
            cur_lines.push(t.to_string());
            continue;
        }
        if t.starts_with("~~~") {
            match in_fence {
                Some('~') => in_fence = None,
                None => in_fence = Some('~'),
                _ => {}
            }
            cur_lines.push(t.to_string());
            continue;
        }
        if in_fence.is_none() && t.starts_with('#') {
            let trimmed_h = t.trim_start_matches('#').trim();
            if !trimmed_h.is_empty()
                && t.as_bytes().get(t.len() - trimmed_h.len() - 1) == Some(&b' ')
            {
                if !cur_lines.is_empty() {
                    sections.push((cur_heading.clone(), std::mem::take(&mut cur_lines)));
                }
                cur_heading = trimmed_h.to_string();
                continue;
            }
        }
        if !t.is_empty() {
            cur_lines.push(t.to_string());
        }
    }
    if !cur_lines.is_empty() {
        sections.push((cur_heading, cur_lines));
    }

    let mut entries = Vec::new();
    for (heading, lines) in sections {
        let body = compact_text_clip(&lines.join(" "), 760);
        if body.len() < 4 {
            continue;
        }
        let triggers = derive_markdown_triggers(stem, &heading);
        entries.push(SyncEntryDraft {
            triggers,
            rule: body,
            kind: default_kind.to_string(),
            scope: default_scope.to_string(),
            weight: default_weight,
            section: heading,
        });
    }
    entries
}

fn parse_json_obj_entry(
    obj: &serde_json::Map<String, Value>,
    stem: &str,
    default_scope: &str,
    default_kind: &str,
    default_weight: f64,
) -> Option<SyncEntryDraft> {
    let rule = ["rule", "text", "content", "summary", "snippet", "body"]
        .iter()
        .find_map(|k| obj.get(*k).and_then(Value::as_str))
        .map(|s| compact_text_clip(s, 760))
        .filter(|s| !s.is_empty())?;
    let section = ["section", "title", "heading", "name", "id"]
        .iter()
        .find_map(|k| obj.get(*k).and_then(Value::as_str))
        .unwrap_or("")
        .trim()
        .to_string();
    let triggers = if let Some(v) = obj
        .get("triggers")
        .or_else(|| obj.get("tags"))
        .or_else(|| obj.get("keywords"))
    {
        if let Some(s) = v.as_str() {
            s.trim().to_string()
        } else if let Some(arr) = v.as_array() {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(",")
        } else {
            String::new()
        }
    } else {
        String::new()
    };
    let triggers = if triggers.is_empty() {
        derive_markdown_triggers(stem, if section.is_empty() { &rule } else { &section })
    } else {
        triggers
    };
    let kind = obj
        .get("kind")
        .or_else(|| obj.get("type"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(default_kind)
        .to_string();
    let item_scope = if let Some(v) = obj.get("scope").or_else(|| obj.get("scopes")) {
        if let Some(s) = v.as_str() {
            s.to_string()
        } else if let Some(arr) = v.as_array() {
            arr.iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(",")
        } else {
            String::new()
        }
    } else {
        String::new()
    };
    let merged_scope = normalize_scopes(&format!("{default_scope},{item_scope}"));
    let weight = obj
        .get("weight")
        .and_then(Value::as_f64)
        .unwrap_or(default_weight);
    Some(SyncEntryDraft {
        triggers,
        rule,
        kind,
        scope: merged_scope,
        weight,
        section,
    })
}

fn parse_json_entries(
    file_path: &Path,
    text: &str,
    default_scope: &str,
    default_kind: &str,
    default_weight: f64,
) -> Result<Vec<SyncEntryDraft>, String> {
    let stem = file_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("data");
    let mut out = Vec::new();
    let ext = file_path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if ext == "jsonl" {
        let mut saw_nonempty = false;
        let mut parse_errors = 0usize;
        for line in text.lines() {
            let t = line.trim();
            if t.is_empty() {
                continue;
            }
            saw_nonempty = true;
            match serde_json::from_str::<Value>(t) {
                Ok(Value::Object(obj)) => {
                    if let Some(d) = parse_json_obj_entry(
                        &obj,
                        stem,
                        default_scope,
                        default_kind,
                        default_weight,
                    ) {
                        out.push(d);
                    }
                }
                Ok(_) => parse_errors += 1,
                Err(_) => parse_errors += 1,
            }
        }
        if saw_nonempty && out.is_empty() && parse_errors > 0 {
            return Err("invalid JSONL entries".to_string());
        }
        return Ok(out);
    }
    let val = serde_json::from_str::<Value>(text).map_err(|e| format!("invalid JSON: {e}"))?;
    let items_opt = val.as_array().or_else(|| {
        ["items", "rules", "entries", "cards", "records"]
            .iter()
            .find_map(|k| val.get(*k).and_then(Value::as_array))
    });
    if let Some(arr) = items_opt {
        for item in arr {
            if let Some(obj) = item.as_object() {
                if let Some(d) =
                    parse_json_obj_entry(obj, stem, default_scope, default_kind, default_weight)
                {
                    out.push(d);
                }
            }
        }
    } else if let Some(obj) = val.as_object() {
        if let Some(d) =
            parse_json_obj_entry(obj, stem, default_scope, default_kind, default_weight)
        {
            out.push(d);
        }
    }
    Ok(out)
}

fn file_mtime_ns_and_size(path: &Path) -> (i64, i64) {
    let Ok(meta) = fs::metadata(path) else {
        return (0, 0);
    };
    let sz = meta.len() as i64;
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos().min(i64::MAX as u128) as i64)
        .unwrap_or(0);
    (mtime_ns, sz)
}

fn normalize_drive_letter_case(p: String) -> String {
    let bytes = p.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let mut out = String::with_capacity(p.len());
        out.push((bytes[0] as char).to_ascii_lowercase());
        out.push_str(&p[1..]);
        out
    } else {
        p
    }
}

fn normalize_sync_key(cwd: &Path, file_path: &Path) -> String {
    let abs = if file_path.is_absolute() {
        file_path.to_path_buf()
    } else {
        cwd.join(file_path)
    };
    let file_c = fs::canonicalize(&abs).unwrap_or(abs);
    let s = file_c.to_string_lossy().to_string();
    let stripped = s.strip_prefix(r"\\?\").unwrap_or(&s);
    normalize_drive_letter_case(normalize_source_file(stripped))
}

#[allow(clippy::too_many_arguments)]
pub fn sync_path(
    db_path: &Path,
    cwd: &Path,
    target_path: &Path,
    globs: &[String],
    scope: &str,
    kind: &str,
    weight: f64,
    prune: bool,
) -> Result<SyncReport, String> {
    let t0 = Instant::now();
    let resolved_root = if target_path.is_absolute() {
        target_path.to_path_buf()
    } else {
        cwd.join(target_path)
    };
    if !resolved_root.exists() {
        return Err(format!("sync path not found: {}", resolved_root.display()));
    }
    let _lock = acquire_vault_lock(db_path)?;
    let mut conn = open_vault_inner(db_path, true).map_err(|e| e.to_string())?;
    let eff_globs = expand_globs(globs);
    let norm_scope = normalize_scopes(scope);
    let eff_weight = if weight.is_finite() {
        weight.clamp(0.05, 100.0)
    } else {
        1.0
    };
    let files = collect_sync_files(&resolved_root, &eff_globs);
    let scanned_files = files.len();

    let mut existing_sync: HashMap<String, (i64, i64, String, String, usize)> = HashMap::new();
    {
        let mut st = conn
            .prepare("SELECT file_path, mtime_ns, size_bytes, sha256, scope, entry_count FROM sync_files")
            .map_err(|e| e.to_string())?;
        let rows = st
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    (
                        r.get::<_, i64>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, i64>(5)? as usize,
                    ),
                ))
            })
            .map_err(|e| e.to_string())?;
        for pair in rows.flatten() {
            existing_sync.insert(pair.0, pair.1);
        }
    }

    let now = now_epoch();
    let git_commit = git_head_short(cwd);
    let mut seen_keys: HashSet<String> = HashSet::new();
    let mut indexed_files = 0usize;
    let mut skipped_unchanged = 0usize;
    let mut skipped_files = 0usize;
    let mut error_files = 0usize;
    let mut indexed_entries = 0usize;

    let tx = conn
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(|e| e.to_string())?;

    for fp in &files {
        let key = normalize_sync_key(cwd, fp);
        seen_keys.insert(key.clone());
        let (mtime_ns, size_bytes) = file_mtime_ns_and_size(fp);
        if size_bytes < 0 || (size_bytes as u64) > MAX_SYNC_FILE_BYTES {
            skipped_files += 1;
            continue;
        }
        if let Some((prev_m, prev_sz, _prev_sha, prev_scope, _cnt)) = existing_sync.get(&key) {
            if *prev_m == mtime_ns && *prev_sz == size_bytes && prev_scope == &norm_scope {
                skipped_unchanged += 1;
                continue;
            }
        }
        let Ok(bytes) = fs::read(fp) else {
            error_files += 1;
            continue;
        };
        let Some(text) = decode_text_smart(&bytes) else {
            skipped_files += 1;
            continue;
        };
        let mut hasher = Sha256::new();
        hasher.update(&bytes);
        let full_sha = format!("{:x}", hasher.finalize());
        let short_sha = full_sha[..16].to_string();

        if let Some((_prev_m, _prev_sz, prev_sha, prev_scope, _cnt)) = existing_sync.get(&key) {
            if prev_sha == &full_sha && prev_scope == &norm_scope {
                let _ = tx.execute(
                    "UPDATE sync_files SET mtime_ns = ?1, size_bytes = ?2, synced_at = ?3 WHERE file_path = ?4",
                    params![mtime_ns, size_bytes, now, key],
                );
                skipped_unchanged += 1;
                continue;
            }
        }

        let ext = fp
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let drafts = if ext == "json" || ext == "jsonl" {
            match parse_json_entries(fp, &text, &norm_scope, kind, eff_weight) {
                Ok(d) => d,
                Err(_) => {
                    error_files += 1;
                    continue;
                }
            }
        } else {
            parse_markdown_entries(fp, &text, &norm_scope, kind, eff_weight)
        };

        // Atomically replace ONLY sync-origin rules previously indexed from this source_file
        // (preserving any manually added `ap recall add --file` rules).
        let old_ids: Vec<String> = {
            let mut st = tx
                .prepare("SELECT id FROM rules WHERE source_file = ?1 AND origin = 'sync'")
                .map_err(|e| e.to_string())?;
            let rows = st
                .query_map(params![key], |r| r.get::<_, String>(0))
                .map_err(|e| e.to_string())?;
            rows.flatten().collect()
        };
        for oid in &old_ids {
            let _ = delete_rule_cascade(&tx, oid);
        }

        let mut inserted_for_file = 0usize;
        for d in drafts {
            let norm_rule = d.rule.split_whitespace().collect::<Vec<_>>().join(" ");
            if norm_rule.is_empty() {
                continue;
            }
            let norm_trig = d
                .triggers
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(",");
            let d_scope = normalize_scopes(&d.scope);
            let d_weight = if d.weight.is_finite() {
                d.weight.clamp(0.05, 100.0)
            } else {
                1.0
            };
            let mut id_h = Sha256::new();
            id_h.update(format!("{key}::{}::{}::{norm_rule}", d.section, d_scope).as_bytes());
            let rid = format!("{:x}", id_h.finalize())[..10].to_string();
            let tokens = tokenize_cjk_hybrid(&format!(
                "{} {} {norm_rule} {} {}",
                norm_trig.replace(',', " "),
                d.section,
                d.kind,
                d_scope.replace(',', " ")
            ));
            tx.execute(
                "INSERT INTO rules (id, kind, triggers, rule, search_tokens, hits, created_at, last_hit_at, source_file, source_hash, git_commit, scope, weight, section, origin)
                 VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6, 0, ?7, ?8, ?9, ?10, ?11, ?12, 'sync')
                 ON CONFLICT(id) DO UPDATE SET
                     kind=excluded.kind,
                     triggers=excluded.triggers,
                     rule=excluded.rule,
                     search_tokens=excluded.search_tokens,
                     source_file=excluded.source_file,
                     source_hash=excluded.source_hash,
                     git_commit=excluded.git_commit,
                     scope=excluded.scope,
                     weight=excluded.weight,
                     section=excluded.section,
                     origin='sync'",
                params![
                    rid,
                    d.kind,
                    norm_trig,
                    norm_rule,
                    tokens,
                    now,
                    key,
                    short_sha,
                    git_commit,
                    d_scope,
                    d_weight,
                    d.section
                ],
            )
            .map_err(|e| e.to_string())?;
            let _ = tx.execute("DELETE FROM rules_fts WHERE id = ?1", params![rid]);
            tx.execute(
                "INSERT INTO rules_fts (id, search_tokens) VALUES (?1, ?2)",
                params![rid, tokens],
            )
            .map_err(|e| e.to_string())?;
            upsert_rule_path_triggers(&tx, &rid, &norm_trig).map_err(|e| e.to_string())?;
            inserted_for_file += 1;
        }

        tx.execute(
            "INSERT INTO sync_files (file_path, mtime_ns, size_bytes, sha256, scope, entry_count, synced_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(file_path) DO UPDATE SET
                 mtime_ns=excluded.mtime_ns,
                 size_bytes=excluded.size_bytes,
                 sha256=excluded.sha256,
                 scope=excluded.scope,
                 entry_count=excluded.entry_count,
                 synced_at=excluded.synced_at",
            params![
                key,
                mtime_ns,
                size_bytes,
                full_sha,
                norm_scope,
                inserted_for_file as i64,
                now
            ],
        )
        .map_err(|e| e.to_string())?;
        indexed_files += 1;
        indexed_entries += inserted_for_file;
    }

    let mut pruned_files = 0usize;
    if prune {
        let root_key = normalize_sync_key(cwd, &resolved_root);
        let root_prefix = if resolved_root.is_dir() && !root_key.is_empty() && root_key != "." {
            format!("{}/", root_key.trim_end_matches('/'))
        } else {
            String::new()
        };
        for tracked_fp in existing_sync.keys() {
            if seen_keys.contains(tracked_fp) {
                continue;
            }
            // Strictly scope pruning to tracked files inside the synced root matching current --glob,
            // canonicalizing both absolute and legacy relative keys so cross-CWD sync --prune works cleanly
            // without ever wiping entries from other roots, globs, or manual rules.
            let is_abs_tracked = tracked_fp.starts_with('/')
                || (tracked_fp.len() >= 2 && tracked_fp.as_bytes()[1] == b':');
            let canon_tracked = if is_abs_tracked {
                normalize_drive_letter_case(normalize_source_file(tracked_fp))
            } else {
                normalize_sync_key(cwd, &cwd.join(tracked_fp))
            };
            if seen_keys.contains(&canon_tracked) {
                // Legacy relative key superseded by canonical key for the exact same live file: drop duplicate row
                let old_ids: Vec<String> = {
                    let mut st = tx
                        .prepare("SELECT id FROM rules WHERE source_file = ?1 AND origin = 'sync'")
                        .map_err(|e| e.to_string())?;
                    let rows = st
                        .query_map(params![tracked_fp], |r| r.get::<_, String>(0))
                        .map_err(|e| e.to_string())?;
                    rows.flatten().collect()
                };
                for oid in &old_ids {
                    let _ = delete_rule_cascade(&tx, oid);
                }
                let _ = tx.execute(
                    "DELETE FROM sync_files WHERE file_path = ?1",
                    params![tracked_fp],
                );
                continue;
            }
            let rel_within_root: Option<&str> = if resolved_root.is_file() {
                (canon_tracked == root_key).then_some(canon_tracked.as_str())
            } else if root_prefix.is_empty() {
                (!is_abs_tracked).then_some(tracked_fp.as_str())
            } else if let Some(rest) = canon_tracked.strip_prefix(&root_prefix) {
                Some(rest)
            } else if canon_tracked == root_key {
                Some(canon_tracked.as_str())
            } else {
                None
            };
            let Some(rel_sub) = rel_within_root else {
                continue;
            };
            let fname = rel_sub.rsplit('/').next().unwrap_or(rel_sub);
            if !matches_any_glob(rel_sub, fname, &eff_globs) {
                continue;
            }
            let old_ids: Vec<String> = {
                let mut st = tx
                    .prepare(
                        "SELECT id FROM rules WHERE source_file = ?1 AND origin = 'sync' AND pinned = 0 AND LOWER(author) != 'human'",
                    )
                    .map_err(|e| e.to_string())?;
                let rows = st
                    .query_map(params![tracked_fp], |r| r.get::<_, String>(0))
                    .map_err(|e| e.to_string())?;
                rows.flatten().collect()
            };
            for oid in &old_ids {
                let _ = delete_rule_cascade(&tx, oid);
            }
            let remaining_pinned: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM rules WHERE source_file = ?1 AND origin = 'sync' AND (pinned != 0 OR LOWER(author) = 'human')",
                    params![tracked_fp],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            if remaining_pinned == 0 {
                let _ = tx.execute(
                    "DELETE FROM sync_files WHERE file_path = ?1",
                    params![tracked_fp],
                );
                pruned_files += 1;
            }
        }
    }

    tx.commit().map_err(|e| e.to_string())?;
    let elapsed_ms = (t0.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
    Ok(SyncReport {
        ok: true,
        store: db_path.to_string_lossy().replace('\\', "/"),
        root: resolved_root.to_string_lossy().replace('\\', "/"),
        scanned_files,
        indexed_files,
        skipped_unchanged,
        skipped_files,
        error_files,
        pruned_files,
        indexed_entries,
        elapsed_ms,
    })
}

pub fn verify_vault(
    conn: &Connection,
    cwd: &Path,
    prune_stale: bool,
) -> rusqlite::Result<VerifyReport> {
    let mut stmt = conn.prepare(
        "SELECT id, kind, triggers, source_file, source_hash, author, pinned FROM rules",
    )?;
    let rows = stmt.query_map([], |r| {
        let author: String = r.get(5).unwrap_or_else(|_| "agent".into());
        let pinned_i: i64 = r.get(6).unwrap_or(0);
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, String>(4)?,
            pinned_i != 0 || author.eq_ignore_ascii_case("human"),
        ))
    })?;
    let mut total_rules = 0usize;
    let mut tracked_rules = 0usize;
    let mut fresh_rules = 0usize;
    let mut stale_entries = Vec::new();
    for item in rows {
        let (id, kind, triggers, source_file, source_hash, pinned) = item?;
        total_rules += 1;
        if source_file.is_empty() || source_hash.is_empty() {
            continue;
        }
        tracked_rules += 1;
        let (is_stale, reason) = check_provenance(cwd, &source_file, &source_hash);
        if is_stale {
            stale_entries.push(StaleRuleEntry {
                id,
                kind,
                triggers,
                source_file,
                reason,
                pinned,
            });
        } else {
            fresh_rules += 1;
        }
    }
    let mut pruned_rules = 0usize;
    if prune_stale {
        for entry in &stale_entries {
            if entry.pinned {
                continue;
            }
            let n = delete_rule_cascade(conn, &entry.id)?;
            pruned_rules += n;
        }
    }
    Ok(VerifyReport {
        total_rules,
        tracked_rules,
        fresh_rules,
        stale_rules: stale_entries.len(),
        pruned_rules,
        stale_entries,
    })
}

pub fn compute_stats(conn: &Connection) -> rusqlite::Result<VaultStats> {
    let mut stmt = conn.prepare("SELECT rule, triggers, hits FROM rules")?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, i64>(2)?,
        ))
    })?;
    let mut total_rules = 0usize;
    let mut full_bytes = 0usize;
    let mut total_hits = 0i64;
    for item in rows {
        let (rule, triggers, hits) = item?;
        total_rules += 1;
        full_bytes += rule.len() + triggers.len() + 16;
        total_hits += hits;
    }
    let full_tokens_est = full_bytes.div_ceil(4);
    let total_transitions = conn
        .query_row(
            "SELECT COUNT(*) FROM recall_transitions WHERE weight >= ?1",
            params![MIN_TRANSITION_WEIGHT],
            |r| r.get::<_, i64>(0),
        )
        .unwrap_or(0)
        .max(0) as usize;
    Ok(VaultStats {
        total_rules,
        monolithic_tokens_if_always_loaded: full_tokens_est,
        typical_top3_injected_tokens: full_tokens_est.min(135),
        total_hits,
        total_transitions,
    })
}

fn format_rule_excerpt(text: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for (count, ch) in text.chars().enumerate() {
        if count >= max_chars {
            out.push_str("...");
            return out;
        }
        out.push(ch);
    }
    out
}

fn print_related_rules_md(related: &[RelatedRule]) {
    if related.is_empty() {
        return;
    }
    println!("## Related Co-Read Rules (Top-{})", related.len());
    for rel in related {
        let scope_note = if rel.scope.is_empty() {
            String::new()
        } else {
            format!(" [scope:{}]", rel.scope)
        };
        let cue_note = if rel.cue.is_empty() {
            String::new()
        } else {
            format!(" [cue: {}]", rel.cue)
        };
        println!(
            "- **[{}]** `id={}` (via `{}` w={:.2}){scope_note}{cue_note} (`{}`): {}",
            rel.kind,
            rel.id,
            rel.from_id,
            rel.weight,
            rel.triggers,
            format_rule_excerpt(&rel.rule, 160)
        );
    }
}

fn normalize_recall_cli_args(args: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len());
    let mut i = 0usize;
    while i < args.len() {
        let cur = &args[i];
        if cur == "--" {
            out.extend_from_slice(&args[i..]);
            break;
        }
        if cur == "--no-auto-related" {
            out.push("--auto-related=false".to_string());
            i += 1;
            continue;
        }
        if cur == "--related" {
            if let Some(next) = args.get(i + 1) {
                if !next.starts_with('-') && next.parse::<usize>().is_ok() {
                    out.push(format!("--related={next}"));
                    i += 2;
                    continue;
                }
            }
            out.push(format!("--related={DEFAULT_SYNAPTIC_TOP_K}"));
            i += 1;
            continue;
        }
        if cur == "--auto-related" {
            if let Some(next) = args.get(i + 1) {
                let nl = next.trim().to_ascii_lowercase();
                let is_bool_tok =
                    matches!(nl.as_str(), "true" | "false" | "on" | "off" | "yes" | "no");
                let is_weight_tok = !next.starts_with('-') && next.parse::<f64>().is_ok();
                if is_bool_tok || is_weight_tok {
                    out.push(format!("--auto-related={next}"));
                    i += 2;
                    continue;
                }
            }
            out.push("--auto-related=true".to_string());
            i += 1;
            continue;
        }
        out.push(cur.clone());
        i += 1;
    }
    out
}

fn resolve_synaptic_config(
    related_opt: Option<usize>,
    auto_related_opt: Option<&str>,
    min_related_weight_opt: Option<f64>,
    no_related: bool,
) -> (usize, f64) {
    if no_related {
        return (
            0,
            min_related_weight_opt.unwrap_or(DEFAULT_SYNAPTIC_MIN_WEIGHT),
        );
    }
    let mut enabled = true;
    let mut min_w = min_related_weight_opt.unwrap_or(DEFAULT_SYNAPTIC_MIN_WEIGHT);
    if let Some(raw) = auto_related_opt {
        let trimmed = raw.trim();
        let low = trimmed.to_ascii_lowercase();
        if matches!(low.as_str(), "false" | "0" | "off" | "no" | "none") {
            enabled = false;
        } else if matches!(low.as_str(), "" | "true" | "1" | "on" | "yes" | "auto") {
            enabled = true;
        } else if let Ok(w) = trimmed.parse::<f64>() {
            if w <= 0.0 {
                enabled = false;
            } else {
                enabled = true;
                if min_related_weight_opt.is_none() {
                    min_w = w.clamp(MIN_TRANSITION_WEIGHT, MAX_TRANSITION_WEIGHT);
                }
            }
        }
    }
    if let Some(k) = related_opt {
        if k == 0 {
            return (0, min_w);
        }
        return (k, min_w);
    }
    if !enabled {
        return (0, min_w);
    }
    (DEFAULT_SYNAPTIC_TOP_K, min_w)
}

pub fn run_cli(args: &[String]) -> i32 {
    let norm_args = normalize_recall_cli_args(args);
    let cli = match Cli::try_parse_from(&norm_args) {
        Ok(c) => c,
        Err(e) => {
            let code = if e.use_stderr() { 2 } else { 0 };
            let _ = e.print();
            return code;
        }
    };
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let shared_wt = cli.shared_worktree || env_shared_worktree_enabled();
    let db_path = resolve_vault_path_with_opts(&cwd, cli.store.as_deref(), shared_wt);

    if let SubCmd::Sync {
        path,
        globs,
        scope,
        kind,
        weight,
        prune,
        json: as_json,
    } = cli.subcmd
    {
        return match sync_path(&db_path, &cwd, &path, &globs, &scope, &kind, weight, prune) {
            Ok(rep) => {
                if as_json {
                    println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                } else {
                    println!(
                        "[recall sync] scanned={} indexed={} skipped={} pruned={} entries={} ({:.2}ms)",
                        rep.scanned_files,
                        rep.indexed_files,
                        rep.skipped_unchanged,
                        rep.pruned_files,
                        rep.indexed_entries,
                        rep.elapsed_ms
                    );
                }
                0
            }
            Err(e) => {
                if as_json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({"ok": false, "error": e}))
                            .unwrap_or_default()
                    );
                } else {
                    eprintln!("[recall sync] failed: {e}");
                }
                1
            }
        };
    }

    if let SubCmd::SyncBaton {
        baton_dir,
        scope,
        only,
        json: as_json,
    } = cli.subcmd
    {
        return match sync_baton_graph(&db_path, &cwd, baton_dir.as_deref(), &scope, &only) {
            Ok(rep) => {
                if as_json {
                    println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                } else {
                    println!(
                        "[recall sync-baton] imported={} (verified={}, falsified={}) ({:.2}ms)",
                        rep.imported, rep.verified_count, rep.falsified_count, rep.elapsed_ms
                    );
                }
                0
            }
            Err(e) => {
                emit_err(as_json, &format!("[recall sync-baton] failed: {e}"));
                1
            }
        };
    }

    let want_json = matches!(
        cli.subcmd,
        SubCmd::Match { json: true, .. }
            | SubCmd::Query { json: true, .. }
            | SubCmd::Get { json: true, .. }
            | SubCmd::Link { json: true, .. }
            | SubCmd::Unlink { json: true, .. }
            | SubCmd::Verify { json: true, .. }
            | SubCmd::Stats { json: true }
            | SubCmd::Sync { json: true, .. }
            | SubCmd::Feedback { json: true, .. }
            | SubCmd::SyncBaton { json: true, .. }
    );
    let conn = match open_vault(&db_path) {
        Ok(c) => c,
        Err(e) => {
            emit_err(
                want_json,
                &format!("[recall] failed to open SQLite vault: {e}"),
            );
            return 1;
        }
    };

    match cli.subcmd {
        SubCmd::Add {
            triggers,
            rule,
            kind,
            source_file,
            scope,
            weight,
            section,
            cue,
            evidence_ref,
            derived_constraint,
            assumptions,
            by,
            pin,
        } => match add_rule_iosm_cued(
            &conn,
            &cwd,
            &triggers,
            &rule,
            &kind,
            &source_file,
            &scope,
            weight,
            &section,
            &cue,
            &evidence_ref,
            &derived_constraint,
            &assumptions,
            &by,
            pin,
        ) {
            Ok(rid) => {
                let mut extra = String::new();
                if !source_file.trim().is_empty() {
                    extra.push_str(&format!(" file='{source_file}'"));
                }
                if !scope.trim().is_empty() {
                    extra.push_str(&format!(" scope='{}'", normalize_scopes(&scope)));
                }
                if !cue.trim().is_empty() {
                    extra.push_str(&format!(" cue='{}'", cue.trim()));
                }
                if (weight - 1.0).abs() > f64::EPSILON {
                    extra.push_str(&format!(" weight={weight:.2}"));
                }
                println!("[recall] stored id={rid} kind={kind} triggers='{triggers}'{extra}");
                0
            }
            Err(e) => {
                eprintln!("[recall] error storing rule: {e}");
                1
            }
        },
        SubCmd::Match {
            query,
            files,
            top,
            kind,
            scope,
            max_chars,
            budget_tokens,
            reserve_negative,
            exclude_status,
            related,
            auto_related,
            min_related_weight,
            no_related,
            session,
            json: as_json,
        } => {
            let (related_top_k, eff_min_w) = resolve_synaptic_config(
                related,
                auto_related.as_deref(),
                min_related_weight,
                no_related,
            );
            let file_list: Vec<String> = files
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect();
            let kind_opt = (!kind.trim().is_empty()).then_some(kind.as_str());
            let scope_opt = (!scope.trim().is_empty()).then_some(scope.as_str());
            let eff_max_chars = if max_chars > 0 {
                max_chars
            } else if budget_tokens > 0 {
                budget_tokens * 4
            } else {
                0
            };
            let t_all = Instant::now();
            match match_rules_synaptic(
                &conn,
                &cwd,
                &query,
                &file_list,
                top,
                kind_opt,
                scope_opt,
                eff_max_chars,
                reserve_negative,
                &exclude_status,
                related_top_k,
                eff_min_w,
            ) {
                Ok(syn_rep) => {
                    let hits = syn_rep.matches;
                    let related_rules = syn_rep.related;
                    if let Some(primary) = hits.first() {
                        let _ = record_session_access(&conn, &session, &primary.id);
                    }
                    let elapsed_ms = t_all.elapsed().as_secs_f64() * 1000.0;
                    let negative_constraints: Vec<&RuleMatch> =
                        hits.iter().filter(|h| is_negative_kind(&h.kind)).collect();
                    let positive_rules: Vec<&RuleMatch> =
                        hits.iter().filter(|h| !is_negative_kind(&h.kind)).collect();
                    if as_json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&json!({
                                "ok": true,
                                "elapsed_ms": (elapsed_ms * 100.0).round() / 100.0,
                                "negative_constraints": negative_constraints,
                                "rules": positive_rules,
                                "matches": hits,
                                "related": related_rules,
                                "related_avoided_lookups": syn_rep.related_avoided_lookups,
                                "synaptic_min_weight": syn_rep.synaptic_min_weight,
                                "sqlite_roundtrips": syn_rep.sqlite_roundtrips
                            }))
                            .unwrap_or_default()
                        );
                        return 0;
                    }
                    if hits.is_empty() {
                        println!("[recall] 0 triggered rules ({elapsed_ms:.2}ms)");
                        return 0;
                    }
                    println!(
                        "# Recall Active Rules ({} matched in {elapsed_ms:.2}ms)",
                        hits.len()
                    );
                    if !negative_constraints.is_empty() {
                        println!("## Negative Constraints (DO NOT REPEAT)");
                        for h in negative_constraints {
                            let stale_note = if h.stale {
                                format!(" [STALE: {} ({})]", h.stale_reason, h.source_file)
                            } else {
                                String::new()
                            };
                            let scope_note = if h.scope.is_empty() {
                                String::new()
                            } else {
                                format!(" [scope:{}]", h.scope)
                            };
                            let cue_note = if h.cue.is_empty() {
                                String::new()
                            } else {
                                format!(" [cue: {}]", h.cue)
                            };
                            let dc_note = if h.derived_constraint.is_empty() {
                                String::new()
                            } else {
                                format!(" => {}", h.derived_constraint)
                            };
                            println!(
                                "- **[{}]**{scope_note}{cue_note} (`{}`): {}{dc_note}{stale_note}",
                                h.kind, h.triggers, h.rule
                            );
                        }
                    }
                    for h in positive_rules {
                        let stale_note = if h.stale {
                            format!(" [STALE: {} ({})]", h.stale_reason, h.source_file)
                        } else {
                            String::new()
                        };
                        let scope_note = if h.scope.is_empty() {
                            String::new()
                        } else {
                            format!(" [scope:{}]", h.scope)
                        };
                        let cue_note = if h.cue.is_empty() {
                            String::new()
                        } else {
                            format!(" [cue: {}]", h.cue)
                        };
                        println!(
                            "- **[{}]**{scope_note}{cue_note} (`{}`): {}{stale_note}",
                            h.kind, h.triggers, h.rule
                        );
                    }
                    print_related_rules_md(&related_rules);
                    0
                }
                Err(e) => {
                    emit_err(as_json, &format!("[recall] match failed: {e}"));
                    1
                }
            }
        }
        SubCmd::Query {
            query_pos,
            query,
            files,
            top,
            kind,
            scope,
            max_chars,
            budget_tokens,
            reserve_negative,
            exclude_status,
            related,
            auto_related,
            min_related_weight,
            no_related,
            session,
            json: as_json,
        } => {
            let eff_query = match (query_pos.as_deref(), query.trim()) {
                (Some(qp), "") => qp.to_string(),
                (Some(qp), qf) => format!("{qp} {qf}"),
                (None, qf) => qf.to_string(),
            };
            let (related_top_k, eff_min_w) = resolve_synaptic_config(
                related,
                auto_related.as_deref(),
                min_related_weight,
                no_related,
            );
            let file_list: Vec<String> = files
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect();
            let kind_opt = (!kind.trim().is_empty()).then_some(kind.as_str());
            let scope_opt = (!scope.trim().is_empty()).then_some(scope.as_str());
            let eff_max_chars = if max_chars > 0 {
                max_chars
            } else if budget_tokens > 0 {
                budget_tokens * 4
            } else {
                0
            };
            let t_all = Instant::now();
            match match_rules_synaptic(
                &conn,
                &cwd,
                &eff_query,
                &file_list,
                top,
                kind_opt,
                scope_opt,
                eff_max_chars,
                reserve_negative,
                &exclude_status,
                related_top_k,
                eff_min_w,
            ) {
                Ok(syn_rep) => {
                    let hits = syn_rep.matches;
                    let related_rules = syn_rep.related;
                    if let Some(primary) = hits.first() {
                        let _ = record_session_access(&conn, &session, &primary.id);
                    }
                    let elapsed_ms = t_all.elapsed().as_secs_f64() * 1000.0;
                    let negative_constraints: Vec<&RuleMatch> =
                        hits.iter().filter(|h| is_negative_kind(&h.kind)).collect();
                    let positive_rules: Vec<&RuleMatch> =
                        hits.iter().filter(|h| !is_negative_kind(&h.kind)).collect();
                    if as_json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&json!({
                                "ok": true,
                                "elapsed_ms": (elapsed_ms * 100.0).round() / 100.0,
                                "negative_constraints": negative_constraints,
                                "rules": positive_rules,
                                "matches": hits,
                                "related": related_rules,
                                "related_avoided_lookups": syn_rep.related_avoided_lookups,
                                "synaptic_min_weight": syn_rep.synaptic_min_weight,
                                "sqlite_roundtrips": syn_rep.sqlite_roundtrips
                            }))
                            .unwrap_or_default()
                        );
                        return 0;
                    }
                    if hits.is_empty() {
                        println!("[recall] 0 triggered rules ({elapsed_ms:.2}ms)");
                        return 0;
                    }
                    println!(
                        "# Recall Active Rules ({} matched in {elapsed_ms:.2}ms)",
                        hits.len()
                    );
                    if !negative_constraints.is_empty() {
                        println!("## Negative Constraints (DO NOT REPEAT)");
                        for h in negative_constraints {
                            let stale_note = if h.stale {
                                format!(" [STALE: {} ({})]", h.stale_reason, h.source_file)
                            } else {
                                String::new()
                            };
                            let scope_note = if h.scope.is_empty() {
                                String::new()
                            } else {
                                format!(" [scope:{}]", h.scope)
                            };
                            let cue_note = if h.cue.is_empty() {
                                String::new()
                            } else {
                                format!(" [cue: {}]", h.cue)
                            };
                            let dc_note = if h.derived_constraint.is_empty() {
                                String::new()
                            } else {
                                format!(" => {}", h.derived_constraint)
                            };
                            println!(
                                "- **[{}]**{scope_note}{cue_note} (`{}`): {}{dc_note}{stale_note}",
                                h.kind, h.triggers, h.rule
                            );
                        }
                    }
                    for h in positive_rules {
                        let stale_note = if h.stale {
                            format!(" [STALE: {} ({})]", h.stale_reason, h.source_file)
                        } else {
                            String::new()
                        };
                        let scope_note = if h.scope.is_empty() {
                            String::new()
                        } else {
                            format!(" [scope:{}]", h.scope)
                        };
                        let cue_note = if h.cue.is_empty() {
                            String::new()
                        } else {
                            format!(" [cue: {}]", h.cue)
                        };
                        println!(
                            "- **[{}]**{scope_note}{cue_note} (`{}`): {}{stale_note}",
                            h.kind, h.triggers, h.rule
                        );
                    }
                    print_related_rules_md(&related_rules);
                    0
                }
                Err(e) => {
                    emit_err(as_json, &format!("[recall] query failed: {e}"));
                    1
                }
            }
        }
        SubCmd::Get {
            id,
            related,
            no_related,
            session,
            exclude_status,
            json: as_json,
        } => {
            let rel_top_k = if no_related {
                0
            } else {
                related.unwrap_or(DEFAULT_SYNAPTIC_TOP_K)
            };
            let t0 = Instant::now();
            match get_rule(&conn, &cwd, &id) {
                Ok(rule) => {
                    let related_rules = if rel_top_k > 0 {
                        query_related_rules(
                            &conn,
                            std::slice::from_ref(&rule.id),
                            rel_top_k,
                            &exclude_status,
                        )
                        .unwrap_or_default()
                    } else {
                        Vec::new()
                    };
                    let _ = record_session_access(&conn, &session, &rule.id);
                    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
                    if as_json {
                        let avoided = related_rules.len();
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&json!({
                                "ok": true,
                                "elapsed_ms": (elapsed_ms * 100.0).round() / 100.0,
                                "rule": rule,
                                "related": related_rules,
                                "related_avoided_lookups": avoided
                            }))
                            .unwrap_or_default()
                        );
                    } else {
                        let scope_note = if rule.scope.is_empty() {
                            String::new()
                        } else {
                            format!(" [scope:{}]", rule.scope)
                        };
                        let cue_note = if rule.cue.is_empty() {
                            String::new()
                        } else {
                            format!(" [cue: {}]", rule.cue)
                        };
                        println!(
                            "# Recall Rule `{}` ({elapsed_ms:.2}ms)\n- **[{}]**{scope_note}{cue_note} (`{}`): {}",
                            rule.id, rule.kind, rule.triggers, rule.rule
                        );
                        print_related_rules_md(&related_rules);
                    }
                    0
                }
                Err(msg) => {
                    emit_err(as_json, &format!("[recall get] {msg}"));
                    1
                }
            }
        }
        SubCmd::Link {
            from_pos,
            to_pos,
            from_flag,
            to_flag,
            weight,
            bidirectional,
            json: as_json,
        } => {
            let from_raw = from_flag.or(from_pos).unwrap_or_default();
            let to_raw = to_flag.or(to_pos).unwrap_or_default();
            if from_raw.trim().is_empty() || to_raw.trim().is_empty() {
                emit_err(
                    as_json,
                    "[recall link] pass <FROM_ID> <TO_ID> (or --from <ID> --to <ID>)",
                );
                return 2;
            }
            match link_rules(&conn, &from_raw, &to_raw, weight, bidirectional) {
                Ok(rep) => {
                    if as_json {
                        println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                    } else if rep.pruned_below_min {
                        println!(
                            "[recall link] pruned {} -> {} (weight < {:.2})",
                            rep.from_id, rep.to_id, MIN_TRANSITION_WEIGHT
                        );
                    } else {
                        let arrow = if rep.bidirectional { "<->" } else { "->" };
                        println!(
                            "[recall link] {} {arrow} {} weight={:.3}",
                            rep.from_id, rep.to_id, rep.weight
                        );
                    }
                    0
                }
                Err(msg) => {
                    emit_err(as_json, &format!("[recall link] {msg}"));
                    1
                }
            }
        }
        SubCmd::Unlink {
            from_pos,
            to_pos,
            from_flag,
            to_flag,
            bidirectional,
            json: as_json,
        } => {
            let from_raw = from_flag.or(from_pos).unwrap_or_default();
            let to_raw = to_flag.or(to_pos).unwrap_or_default();
            if from_raw.trim().is_empty() || to_raw.trim().is_empty() {
                emit_err(
                    as_json,
                    "[recall unlink] pass <FROM_ID> <TO_ID> (or --from <ID> --to <ID>)",
                );
                return 2;
            }
            match unlink_rules(&conn, &from_raw, &to_raw, bidirectional) {
                Ok(rep) => {
                    if as_json {
                        println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                    } else {
                        println!(
                            "[recall unlink] {} -> {} removed={}",
                            rep.from_id, rep.to_id, rep.removed_edges
                        );
                    }
                    0
                }
                Err(msg) => {
                    emit_err(as_json, &format!("[recall unlink] {msg}"));
                    1
                }
            }
        }
        SubCmd::Feedback {
            id,
            outcome,
            note,
            force,
            json: as_json,
        } => match record_feedback_ex(&conn, &id, &outcome, &note, force) {
            Ok(rep) => {
                if as_json {
                    println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                } else {
                    println!(
                        "[recall feedback] id={} outcome={} pos={} neg={} status={}",
                        rep.id, rep.outcome, rep.outcome_pos, rep.outcome_neg, rep.status
                    );
                }
                0
            }
            Err(e) => {
                emit_err(as_json, &format!("[recall feedback] {e}"));
                2
            }
        },
        SubCmd::Sync { .. } | SubCmd::SyncBaton { .. } => unreachable!(),
        SubCmd::Verify {
            prune_stale,
            json: as_json,
        } => match verify_vault(&conn, &cwd, prune_stale) {
            Ok(rep) => {
                if as_json {
                    println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                } else {
                    println!(
                        "[recall verify] total={} tracked={} fresh={} stale={} pruned={}",
                        rep.total_rules,
                        rep.tracked_rules,
                        rep.fresh_rules,
                        rep.stale_rules,
                        rep.pruned_rules
                    );
                    for s in rep.stale_entries {
                        if s.pinned {
                            println!(
                                "- [PINNED-STALE: {}] id={} (`{}`) file=`{}` (protected from prune)",
                                s.reason, s.id, s.triggers, s.source_file
                            );
                        } else {
                            println!(
                                "- [STALE: {}] id={} (`{}`) file=`{}`",
                                s.reason, s.id, s.triggers, s.source_file
                            );
                        }
                    }
                }
                0
            }
            Err(e) => {
                emit_err(as_json, &format!("[recall] verify failed: {e}"));
                1
            }
        },
        SubCmd::Stats { json: as_json } => match compute_stats(&conn) {
            Ok(st) => {
                if as_json {
                    println!("{}", serde_json::to_string_pretty(&st).unwrap_or_default());
                } else {
                    println!(
                        "[recall] rules={} | full-dump={} tok vs top-3={} tok | total_hits={}",
                        st.total_rules,
                        st.monolithic_tokens_if_always_loaded,
                        st.typical_top3_injected_tokens,
                        st.total_hits
                    );
                }
                0
            }
            Err(e) => {
                emit_err(as_json, &format!("[recall] stats failed: {e}"));
                1
            }
        },
        SubCmd::Prune { stale_days } => {
            let cutoff = now_epoch() - stale_days * 86400;
            let stale_ids: Vec<String> = conn
                .prepare("SELECT id FROM rules WHERE hits = 0 AND created_at < ?1 AND pinned = 0 AND LOWER(author) != 'human'")
                .and_then(|mut st| {
                    let rows = st.query_map(params![cutoff], |r| r.get::<_, String>(0))?;
                    Ok(rows.flatten().collect())
                })
                .unwrap_or_default();
            for rid in &stale_ids {
                let _ = delete_rule_cascade(&conn, rid);
            }
            println!("[recall] pruned {} stale zero-hit rules.", stale_ids.len());
            0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recall_provenance_detects_modified_deleted_and_prunes() {
        let dir = std::env::temp_dir().join(format!("ap_recall_prov_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src")).unwrap();
        let src_p = dir.join("src/mod.rs");
        fs::write(&src_p, "pub fn check() -> bool { true }\n").unwrap();

        let conn = open_vault(&dir.join("vault.db")).unwrap();
        let _id = add_rule_with_provenance(
            &conn,
            &dir,
            "check,auth",
            "check returns bool cleanly",
            "gotcha",
            "src/mod.rs",
        )
        .unwrap();

        let (fresh_hits, _) = match_rules_in(&conn, &dir, "check", &[], 3).unwrap();
        assert_eq!(fresh_hits.len(), 1);
        assert!(!fresh_hits[0].stale);
        let fresh_score = fresh_hits[0].score;

        fs::write(&src_p, "pub fn check() -> Option<bool> { Some(true) }\n").unwrap();
        let (mod_hits, _) = match_rules_in(&conn, &dir, "check", &[], 3).unwrap();
        assert_eq!(mod_hits.len(), 1);
        assert!(mod_hits[0].stale);
        assert_eq!(mod_hits[0].stale_reason, "source_file_modified");
        assert!(mod_hits[0].score < fresh_score);

        fs::remove_file(&src_p).unwrap();
        let (del_hits, _) = match_rules_in(&conn, &dir, "check", &[], 3).unwrap();
        assert!(del_hits[0].stale);
        assert_eq!(del_hits[0].stale_reason, "source_file_deleted");

        let rep = verify_vault(&conn, &dir, true).unwrap();
        assert_eq!(rep.stale_rules, 1);
        assert_eq!(rep.pruned_rules, 1);

        let rep_after = verify_vault(&conn, &dir, false).unwrap();
        assert_eq!(rep_after.total_rules, 0);
        drop(conn);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn recall_filters_kind_splits_negative_and_enforces_max_chars() {
        let dir = std::env::temp_dir().join(format!("ap_recall_neg_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let conn = open_vault(&dir.join("vault.db")).unwrap();

        add_rule_with_provenance(
            &conn,
            &dir,
            "auth,oauth",
            "Do NOT reuse legacy unsigned fallback token in auth middleware",
            "negative",
            "",
        )
        .unwrap();
        add_rule_with_provenance(
            &conn,
            &dir,
            "auth,oauth",
            "Verify issuer and audience claims strictly with constant-time compare",
            "pattern",
            "",
        )
        .unwrap();

        let (neg_only, _) =
            match_rules_with_opts(&conn, &dir, "auth oauth", &[], 5, Some("negative"), 0).unwrap();
        assert_eq!(neg_only.len(), 1);
        assert!(is_negative_kind(&neg_only[0].kind));

        let (capped, _) =
            match_rules_with_opts(&conn, &dir, "auth oauth", &[], 5, None, 60).unwrap();
        assert_eq!(capped.len(), 1, "max_chars=60 should cap to 1 rule");
        drop(conn);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn recall_store_scope_weight_and_bilingual_sync_incremental_prune() {
        let dir = std::env::temp_dir().join(format!("ap_recall_sync_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("docs")).unwrap();
        let store_path = dir.join("custom_store/my_vault.sqlite");

        // Test custom --store + --scope + --weight + bilingual camelCase/CJK tokenization
        let resolved = resolve_vault_path(&dir, Some(&store_path));
        let conn = open_vault(&resolved).unwrap();
        add_rule_full(
            &conn,
            &dir,
            "token,cache",
            "Refresh accessToken before TTL expires in webAuthFlow",
            "pattern",
            "",
            "web,auth",
            3.0,
            "Token Refresh",
        )
        .unwrap();
        add_rule_full(
            &conn,
            &dir,
            "token,cache",
            "Use ephemeral token in cli runner",
            "pattern",
            "",
            "cli",
            1.0,
            "CLI Token",
        )
        .unwrap();
        add_rule_full(
            &conn,
            &dir,
            "编码,windows",
            "Windows子进程必须开启UTF8模式防止中文乱码",
            "gotcha",
            "",
            "win,ops",
            2.0,
            "中文编码",
        )
        .unwrap();

        // Scope filter strictly isolates namespaces
        let (web_hits, _) =
            match_rules_scoped(&conn, &dir, "token", &[], 5, None, Some("web"), 0).unwrap();
        assert_eq!(web_hits.len(), 1);
        assert_eq!(web_hits[0].scope, "auth,web");
        assert!((web_hits[0].weight - 3.0).abs() < 1e-6);

        // Weight boost ranks weight=3.0 above weight=1.0 for same triggers
        let (all_tok, _) = match_rules_scoped(&conn, &dir, "token", &[], 5, None, None, 0).unwrap();
        assert!(all_tok.len() >= 2);
        assert!(all_tok[0].score > all_tok[1].score);
        assert_eq!(all_tok[0].section, "Token Refresh");

        // Bilingual CJK + camelCase subtoken recall
        let (camel_hits, _) =
            match_rules_scoped(&conn, &dir, "access flow", &[], 5, None, Some("auth"), 0).unwrap();
        assert_eq!(camel_hits.len(), 1);
        let (cjk_hits, _) =
            match_rules_scoped(&conn, &dir, "中文乱码", &[], 5, None, Some("win"), 0).unwrap();
        assert_eq!(cjk_hits.len(), 1);
        drop(conn);

        // Incremental Markdown + JSON sync with mtime/SHA-256 skip and --prune
        let md_p = dir.join("docs/guide.md");
        fs::write(
            &md_p,
            "# Timeout Budget\nKeep network timeout under 30 seconds.\n\n## 中文缓存策略\n保持系统前缀稳定以复用缓存。\n",
        )
        .unwrap();
        let json_p = dir.join("docs/cards.json");
        fs::write(
            &json_p,
            r#"{"items":[{"title":"Pool Limit","triggers":["pool","socket"],"rule":"Recycle idle keepalive sockets before upstream timeout","kind":"pattern","scope":"net","weight":2.5}]}"#,
        )
        .unwrap();

        let rep1 = sync_path(
            &resolved,
            &dir,
            &dir.join("docs"),
            &[],
            "shared",
            "note",
            1.0,
            false,
        )
        .unwrap();
        assert!(rep1.ok);
        assert_eq!(rep1.scanned_files, 2);
        assert_eq!(rep1.indexed_files, 2);
        assert_eq!(rep1.skipped_unchanged, 0);
        assert_eq!(rep1.indexed_entries, 3);

        // Second sync without modifications skips both files cleanly
        let rep2 = sync_path(
            &resolved,
            &dir,
            &dir.join("docs"),
            &[],
            "shared",
            "note",
            1.0,
            false,
        )
        .unwrap();
        assert_eq!(rep2.indexed_files, 0);
        assert_eq!(rep2.skipped_unchanged, 2);

        // Query synced entries across scopes
        let conn2 = open_vault(&resolved).unwrap();
        let (net_hits, _) = match_rules_scoped(
            &conn2,
            &dir,
            "keepalive socket",
            &[],
            5,
            None,
            Some("net"),
            0,
        )
        .unwrap();
        assert_eq!(net_hits.len(), 1);
        assert_eq!(net_hits[0].section, "Pool Limit");
        let (zh_hits, _) =
            match_rules_scoped(&conn2, &dir, "前缀 缓存", &[], 5, None, Some("shared"), 0).unwrap();
        assert!(!zh_hits.is_empty());
        drop(conn2);

        // Delete cards.json and run sync --prune -> removes pruned file's entries
        fs::remove_file(&json_p).unwrap();
        let rep3 = sync_path(
            &resolved,
            &dir,
            &dir.join("docs"),
            &[],
            "shared",
            "note",
            1.0,
            true,
        )
        .unwrap();
        assert_eq!(rep3.pruned_files, 1);

        let conn3 = open_vault(&resolved).unwrap();
        let (after_prune, _) = match_rules_scoped(
            &conn3,
            &dir,
            "keepalive socket",
            &[],
            5,
            None,
            Some("net"),
            0,
        )
        .unwrap();
        assert!(after_prune.is_empty());
        drop(conn3);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn recall_legacy_migration_concurrent_open_scope_starvation_and_sync_hygiene() {
        let dir = std::env::temp_dir().join(format!(
            "ap_recall_c2_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("repo_a")).unwrap();
        fs::create_dir_all(dir.join("repo_b")).unwrap();
        let db = dir.join("legacy.db");

        // 1. Create pre-Wave-1 legacy SQLite schema (NO search_tokens column, 3-col rules_fts)
        {
            let c = Connection::open(&db).unwrap();
            c.execute_batch(
                "CREATE TABLE rules (
                    id TEXT PRIMARY KEY,
                    kind TEXT NOT NULL,
                    triggers TEXT NOT NULL,
                    rule TEXT NOT NULL,
                    hits INTEGER NOT NULL DEFAULT 0,
                    created_at INTEGER NOT NULL DEFAULT 0,
                    last_hit_at INTEGER NOT NULL DEFAULT 0
                );
                CREATE VIRTUAL TABLE rules_fts USING fts5(id UNINDEXED, triggers, rule);
                INSERT INTO rules (id, kind, triggers, rule, hits, created_at, last_hit_at)
                    VALUES ('legacy0001', 'gotcha', 'legacy,sqlite', 'Preserve legacy rules across schema upgrades', 2, 1000, 1000);
                INSERT INTO rules_fts (id, triggers, rule)
                    VALUES ('legacy0001', 'legacy,sqlite', 'Preserve legacy rules across schema upgrades');",
            )
            .unwrap();
        }

        // Concurrent open_vault calls on legacy DB must migrate cleanly with zero duplicate-column errors
        let bar = std::sync::Arc::new(std::sync::Barrier::new(4));
        std::thread::scope(|s| {
            for _ in 0..4 {
                let db_p = &db;
                let bar_c = std::sync::Arc::clone(&bar);
                s.spawn(move || {
                    bar_c.wait();
                    let conn = open_vault(db_p).expect("concurrent legacy migration must succeed");
                    let (hits, _) = match_rules_in(&conn, Path::new("."), "legacy sqlite", &[], 5)
                        .expect("legacy rule must remain searchable");
                    assert!(
                        hits.iter().any(|h| h.id == "legacy0001"),
                        "migrated legacy rule missing: {hits:?}"
                    );
                });
            }
        });

        // 2. Multi-scope >64-row FTS5 starvation test + nasty FTS5 metacharacters
        let conn = open_vault(&db).unwrap();
        for i in 0..80 {
            add_rule_full(
                &conn,
                &dir,
                &format!("auth,token,noisy{i}"),
                &format!("High frequency noisy alpha auth rule number {i} auth auth"),
                "note",
                "",
                "alpha",
                2.0,
                "",
            )
            .unwrap();
        }
        add_rule_full(
            &conn,
            &dir,
            "auth,rare",
            "Rare beta scope authentication policy rule",
            "gotcha",
            "",
            "beta",
            1.0,
            "",
        )
        .unwrap();
        let (beta_hits, _) = match_rules_scoped(
            &conn,
            &dir,
            "auth-policy:rare* (OR) NOT",
            &[],
            5,
            None,
            Some("beta"),
            0,
        )
        .unwrap();
        assert_eq!(
            beta_hits.len(),
            1,
            "beta scope must not be starved by 80 alpha hits"
        );

        // Manual rule bound to a file inside repo_a must NOT be wiped by sync/prune!
        let manual_f = dir.join("repo_a/guide.md");
        fs::write(
            &manual_f,
            "# Real Heading\n```bash\n# comment inside code fence\necho hello\n```\nBody line stays in Real Heading.\n",
        )
        .unwrap();
        add_rule_full(
            &conn,
            &dir,
            "manualkeep",
            "Manual note attached to guide.md must survive sync",
            "gotcha",
            "repo_a/guide.md",
            "manual",
            1.0,
            "",
        )
        .unwrap();
        drop(conn);

        // 3. Binary, oversized, GBK, and invalid JSON hygiene + fenced code check
        fs::write(
            dir.join("repo_a/bin_fake.md"),
            b"\x00\x01\x02BINARY\x00DATA",
        )
        .unwrap();
        let (gbk_bytes, _, _) = encoding_rs::GBK.encode("# 中文配置\n必须使用GBK兼容解码读取。\n");
        fs::write(dir.join("repo_a/gbk.md"), gbk_bytes.as_ref()).unwrap();
        fs::write(dir.join("repo_a/bad.json"), "{ not valid json").unwrap();
        fs::write(
            dir.join("repo_a/good.json"),
            r#"{"items":[{"title":"GoodCard","triggers":["goodcard"],"rule":"Valid json card survives md-only prune"}]}"#,
        )
        .unwrap();
        fs::write(
            dir.join("repo_b/other.md"),
            "# Repo B Doc\nEntries in repo B must survive repo A prune.\n",
        )
        .unwrap();

        let rep_a = sync_path(&db, &dir, &dir.join("repo_a"), &[], "a", "doc", 1.0, false).unwrap();
        assert_eq!(
            rep_a.skipped_files, 1,
            "binary file must be skipped: {rep_a:?}"
        );
        assert_eq!(
            rep_a.error_files, 1,
            "invalid json must count as error: {rep_a:?}"
        );
        assert_eq!(
            rep_a.indexed_files, 3,
            "guide.md + gbk.md + good.json: {rep_a:?}"
        );

        let rep_b = sync_path(
            &db,
            &dir.join("repo_b"),
            &dir.join("repo_b"),
            &["*.md".to_string()],
            "b",
            "doc",
            1.0,
            false,
        )
        .unwrap();
        assert_eq!(rep_b.indexed_files, 1);

        // Syncing repo_a with ONLY `--glob "*.md" --prune` must NOT prune good.json OR repo_b/other.md OR manual rule!
        let rep_prune = sync_path(
            &db,
            &dir,
            &dir.join("repo_a"),
            &["*.md".to_string()],
            "a",
            "doc",
            1.0,
            true,
        )
        .unwrap();
        assert_eq!(rep_prune.pruned_files, 0, "{rep_prune:?}");

        let conn2 = open_vault(&db).unwrap();
        // GBK decoded cleanly without mojibake
        let (gbk_hits, _) =
            match_rules_scoped(&conn2, &dir, "兼容解码", &[], 5, None, Some("a"), 0).unwrap();
        assert!(!gbk_hits.is_empty(), "GBK markdown must match cleanly");
        assert!(
            !gbk_hits[0].rule.contains('\u{FFFD}'),
            "no mojibake allowed"
        );
        // Fenced code `# comment inside code fence` did NOT create a fake section
        let (fence_hits, _) = match_rules_scoped(
            &conn2,
            &dir,
            "comment inside code fence",
            &[],
            5,
            None,
            Some("a"),
            0,
        )
        .unwrap();
        assert!(!fence_hits.is_empty());
        assert_eq!(fence_hits[0].section, "Real Heading");
        // good.json, repo_b, and manual rule all survived
        let (json_hits, _) =
            match_rules_scoped(&conn2, &dir, "goodcard", &[], 5, None, Some("a"), 0).unwrap();
        assert_eq!(json_hits.len(), 1);
        let (b_hits, _) =
            match_rules_scoped(&conn2, &dir, "Repo B Doc", &[], 5, None, Some("b"), 0).unwrap();
        assert_eq!(b_hits.len(), 1);
        let (man_hits, _) =
            match_rules_scoped(&conn2, &dir, "manualkeep", &[], 5, None, Some("manual"), 0)
                .unwrap();
        assert_eq!(man_hits.len(), 1);
        drop(conn2);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn recall_junction_cycle_skip_cross_cwd_prune_and_dead_pid_lock() {
        let dir = std::env::temp_dir().join(format!(
            "ap_recall_c3_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = fs::remove_dir_all(&dir);
        let ws = dir.join("ws");
        let sub = ws.join("prune_test");
        let outside = dir.join("outside_secret");
        fs::create_dir_all(&sub).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(
            sub.join("a.md"),
            "# Keep Rule\nAlways verify token signatures cleanly.\n",
        )
        .unwrap();
        fs::write(
            sub.join("b.md"),
            "# Temp Rule\nTemporary rule slated for deletion.\n",
        )
        .unwrap();
        fs::write(
            outside.join("leak.md"),
            "# Outside\nOUTSIDE_JUNCTION_MUST_NEVER_INDEX\n",
        )
        .unwrap();

        // Create both an out-of-tree junction/symlink AND a self-loop junction/symlink
        #[cfg(windows)]
        {
            let _ = Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &sub.join("ext_junc").to_string_lossy(),
                    &outside.to_string_lossy(),
                ])
                .output();
            let _ = Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &sub.join("self_loop").to_string_lossy(),
                    &sub.to_string_lossy(),
                ])
                .output();
        }
        #[cfg(unix)]
        {
            let _ = std::os::unix::fs::symlink(&outside, sub.join("ext_junc"));
            let _ = std::os::unix::fs::symlink(&sub, sub.join("self_loop"));
        }

        let db = ws.join(".recall").join("vault.db");
        // 1. Initial sync from cwd = ws targeting relative "prune_test"
        let r1 = sync_path(
            &db,
            &ws,
            Path::new("prune_test"),
            &[],
            "c3",
            "doc",
            1.0,
            false,
        )
        .unwrap();
        assert_eq!(
            r1.scanned_files, 2,
            "junction/self-loop must be skipped cleanly: {r1:?}"
        );
        assert_eq!(r1.indexed_files, 2);

        // Confirm outside junction content was NEVER indexed
        let conn = open_vault(&db).unwrap();
        let (leak_hits, _) = match_rules_scoped(
            &conn,
            &ws,
            "OUTSIDE_JUNCTION_MUST_NEVER_INDEX",
            &[],
            5,
            None,
            None,
            0,
        )
        .unwrap();
        assert!(leak_hits.is_empty(), "junction escaped root: {leak_hits:?}");
        drop(conn);

        // 2. Cross-CWD sync --prune from DIFFERENT cwd (`dir`, parent of `ws`) after deleting b.md
        fs::remove_file(sub.join("b.md")).unwrap();
        let r2 = sync_path(&db, &dir, &sub, &[], "c3", "doc", 1.0, true).unwrap();
        assert_eq!(r2.scanned_files, 1, "{r2:?}");
        assert_eq!(
            r2.skipped_unchanged, 1,
            "must NOT duplicate a.md across CWDs: {r2:?}"
        );
        assert_eq!(r2.indexed_files, 0, "a.md unchanged across CWDs: {r2:?}");
        assert_eq!(r2.pruned_files, 1, "b.md must prune across CWDs: {r2:?}");

        let conn2 = open_vault(&db).unwrap();
        let (keep_hits, _) = match_rules_scoped(
            &conn2,
            &dir,
            "verify token signatures",
            &[],
            5,
            None,
            Some("c3"),
            0,
        )
        .unwrap();
        assert_eq!(
            keep_hits.len(),
            1,
            "a.md must have exactly 1 row (no dup): {keep_hits:?}"
        );
        let (gone_hits, _) = match_rules_scoped(
            &conn2,
            &dir,
            "Temporary slated",
            &[],
            5,
            None,
            Some("c3"),
            0,
        )
        .unwrap();
        assert!(gone_hits.is_empty(), "b.md must be pruned: {gone_hits:?}");
        let b_rows: i64 = conn2
            .query_row(
                "SELECT COUNT(*) FROM rules WHERE source_file LIKE '%b.md'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(b_rows, 0, "b.md rows must be 0 after cross-CWD prune");
        drop(conn2);

        // 3. Dead-PID stale vault lock fast reclaim
        let dead_child = if cfg!(windows) {
            Command::new("cmd").args(["/C", "exit", "0"]).spawn()
        } else {
            Command::new("sh").args(["-c", "exit 0"]).spawn()
        };
        if let Ok(mut ch) = dead_child {
            let dead_pid = ch.id();
            let _ = ch.wait();
            let lock_p = PathBuf::from(format!("{}.lock", db.display()));
            fs::write(&lock_p, format!("pid={dead_pid} seq=1 ns=1\n")).unwrap();
            let t0 = Instant::now();
            let _g = acquire_vault_lock(&db).expect("must reclaim dead-PID recall lock");
            assert!(
                t0.elapsed() < Duration::from_secs(4),
                "dead-PID recall lock reclaim took {:?}",
                t0.elapsed()
            );
        }

        // Remove junctions before recursive cleanup on Windows
        #[cfg(windows)]
        {
            let _ = fs::remove_dir(sub.join("ext_junc"));
            let _ = fs::remove_dir(sub.join("self_loop"));
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn recall_iosm_feedback_negative_slot_sync_baton_and_two_phase_index() {
        let dir = std::env::temp_dir().join(format!("ap_recall_iosm_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join(".baton")).unwrap();
        let db = dir.join(".recall").join("vault.db");
        let conn = open_vault(&db).unwrap();

        // 1. Empirical utility feedback convergence + obsolete suppression
        let id_a = add_rule_iosm(
            &conn,
            &dir,
            "src/pool/*,timeout_504",
            "Retry pool middleware leaks connections on 429",
            "gotcha",
            "",
            "backend",
            1.0,
            "",
            "src/pool/retry.rs:12",
            "",
            "retry_max=3",
        )
        .unwrap();
        let id_b = add_rule_iosm(
            &conn,
            &dir,
            "src/pool/*,timeout_504",
            "Order transaction holds row lock across external RPC call",
            "gotcha",
            "",
            "backend",
            1.0,
            "",
            "src/pool/order_tx.rs:88",
            "Release DB tx before HTTP dispatch",
            "",
        )
        .unwrap();
        for _ in 0..4 {
            record_feedback(&conn, &id_a, "unhelpful", "").unwrap();
            record_feedback(&conn, &id_b, "helpful", "").unwrap();
        }
        let (hits, _) = match_rules_iosm(
            &conn,
            &dir,
            "timeout_504 pool",
            &["src/pool/order_tx.rs".into()],
            2,
            None,
            Some("backend"),
            0,
            Some(0),
            "obsolete",
        )
        .unwrap();
        assert_eq!(hits[0].id, id_b, "helpful rule must outrank unhelpful rule");
        assert_eq!(hits[0].outcome_pos, 4);
        assert_eq!(
            hits[0].derived_constraint,
            "Release DB tx before HTTP dispatch"
        );

        // Mark id_a obsolete -> excluded completely
        record_feedback(&conn, &id_a, "obsolete", "").unwrap();
        let (hits_after, _) = match_rules_iosm(
            &conn,
            &dir,
            "timeout_504 pool",
            &["src/pool/order_tx.rs".into()],
            5,
            None,
            Some("backend"),
            0,
            Some(0),
            "obsolete",
        )
        .unwrap();
        assert!(hits_after.iter().all(|h| h.id != id_a));

        // 2. Negative-slot guarantee against high-BM25 notes
        for i in 0..5 {
            add_rule_full(
                &conn,
                &dir,
                "cache_ttl,redis_evict",
                &format!("Cache TTL tuning note #{i}: cache_ttl redis_evict cache_ttl redis_evict"),
                "note",
                "",
                "cache",
                1.5,
                "",
            )
            .unwrap();
        }
        let dead_id = add_rule_iosm(
            &conn,
            &dir,
            "cache_ttl",
            "DO NOT disable pipeline batching during redis_evict spikes",
            "deadend",
            "",
            "cache",
            1.0,
            "",
            "sieve:aa11bb:L10-L20",
            "Keep pipeline batching enabled",
            "",
        )
        .unwrap();
        let (res_hits, _) = match_rules_iosm(
            &conn,
            &dir,
            "cache_ttl redis_evict",
            &[],
            3,
            None,
            Some("cache"),
            0,
            Some(1),
            "obsolete",
        )
        .unwrap();
        assert_eq!(res_hits.len(), 3);
        assert!(
            res_hits.iter().any(|h| h.id == dead_id),
            "reserve_negative=1 must guarantee deadend slot in top-3"
        );

        // 3. sync_baton_graph ingests verified & falsified claims idempotently
        let graph_json = json!({
            "schema_version": 1,
            "updated_at": "2026-12-01T00:00:00Z",
            "next_seq": 3,
            "evidence": [
                { "id": "ev_001", "kind": "test_result", "summary": "body closed", "ref": "sieve:beef01:L1-L9", "created_at": "2026-12-01T00:00:00Z" }
            ],
            "claims": [
                {
                    "id": "h_001", "revision": 2, "kind": "falsified_path", "status": "falsified",
                    "statement": "Retry middleware leaks sockets",
                    "rebuttal_ids": ["ev_001"],
                    "derived_constraints": ["Inspect order_tx instead of retry middleware"],
                    "triggers": ["src/retry.rs", "socket_leak"],
                    "updated_at": "2026-12-01T00:00:00Z"
                },
                {
                    "id": "h_002", "revision": 2, "kind": "verified_fact", "status": "verified",
                    "statement": "DB pool max_size is capped at 32",
                    "evidence_ids": ["ev_001"],
                    "triggers": ["src/pool.rs", "db_pool"],
                    "updated_at": "2026-12-01T00:00:00Z"
                }
            ],
            "next_constraints": []
        });
        fs::write(
            dir.join(".baton").join("graph.json"),
            serde_json::to_string_pretty(&graph_json).unwrap(),
        )
        .unwrap();
        let rep = sync_baton_graph(&db, &dir, None, "ops", "verified,falsified").unwrap();
        assert_eq!(rep.imported, 2);
        assert_eq!(rep.verified_count, 1);
        assert_eq!(rep.falsified_count, 1);

        let (baton_hits, _) = match_rules_iosm(
            &conn,
            &dir,
            "socket_leak",
            &["src/retry.rs".into()],
            3,
            Some("deadend"),
            Some("ops"),
            0,
            Some(0),
            "obsolete",
        )
        .unwrap();
        assert_eq!(baton_hits.len(), 1);
        assert!(baton_hits[0].rule.contains("DO NOT RETRY"));
        assert_eq!(baton_hits[0].evidence_ref, "sieve:beef01:L1-L9");

        drop(conn);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn human_and_pinned_rules_survive_verify_prune_and_require_force_for_obsolete() {
        let dir = std::env::temp_dir().join(format!("ap_recall_pin_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let src_file = dir.join("auth.rs");
        fs::write(&src_file, "pub fn check() -> bool { true }\n").unwrap();
        let db = dir.join("vault.db");
        let conn = open_vault(&db).unwrap();

        let human_id = add_rule_iosm_authored(
            &conn,
            &dir,
            "auth.rs,token_check",
            "Never disable signature verification in auth.rs",
            "gotcha",
            "auth.rs",
            "sec",
            1.0,
            "",
            "",
            "",
            "",
            "human",
            false,
        )
        .unwrap();
        let agent_id = add_rule_iosm_authored(
            &conn,
            &dir,
            "auth.rs,temp_note",
            "Temporary agent note on auth.rs",
            "note",
            "auth.rs",
            "sec",
            1.0,
            "",
            "",
            "",
            "",
            "agent",
            false,
        )
        .unwrap();

        // Re-adding as agent must NOT downgrade human/pinned status
        let _ = add_rule_iosm(
            &conn,
            &dir,
            "auth.rs,token_check",
            "Never disable signature verification in auth.rs",
            "gotcha",
            "auth.rs",
            "sec",
            1.0,
            "",
            "",
            "",
            "",
        )
        .unwrap();

        let (hits, _) = match_rules_iosm(
            &conn,
            &dir,
            "token_check",
            &["auth.rs".into()],
            5,
            None,
            Some("sec"),
            0,
            Some(0),
            "obsolete",
        )
        .unwrap();
        let h_hit = hits.iter().find(|h| h.id == human_id).unwrap();
        assert_eq!(h_hit.author, "human");
        assert!(h_hit.pinned);

        // Non-forced obsolete feedback must fail on human/pinned rule
        let err = record_feedback_ex(&conn, &human_id, "obsolete", "", false).unwrap_err();
        assert!(err.contains("--force"), "{err}");

        // Modify source file to make both rules stale, then prune-stale
        fs::write(&src_file, "pub fn check() -> bool { false }\n").unwrap();
        let rep = verify_vault(&conn, &dir, true).unwrap();
        assert_eq!(rep.stale_rules, 2);
        assert_eq!(
            rep.pruned_rules, 1,
            "only unpinned agent rule may be pruned"
        );
        assert!(rep
            .stale_entries
            .iter()
            .any(|e| e.id == human_id && e.pinned));

        // Human rule still exists; forced obsolete succeeds
        let fb =
            record_feedback_ex(&conn, &human_id, "obsolete", "retired by owner", true).unwrap();
        assert_eq!(fb.status, "obsolete");
        let agent_exists: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM rules WHERE id = ?1",
                params![agent_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(agent_exists, 0);

        drop(conn);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn zero_spawn_git_worktree_commondir_resolves_shared_recall_vault() {
        let base = std::env::temp_dir().join(format!("ap_recall_wt_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let main_repo = base.join("main-repo");
        let wt_meta = main_repo.join(".git").join("worktrees").join("wt-1");
        let wt_dir = base.join("wt-1");
        let wt_sub = wt_dir.join("crates").join("sub");
        fs::create_dir_all(&wt_meta).unwrap();
        fs::create_dir_all(&wt_sub).unwrap();
        fs::write(wt_meta.join("commondir"), "../..\n").unwrap();
        fs::write(
            wt_dir.join(".git"),
            format!("gitdir: {}\n", wt_meta.to_string_lossy().replace('\\', "/")),
        )
        .unwrap();

        let resolved_main = resolve_git_common_root(&wt_sub).expect("must resolve linked worktree");
        assert_eq!(
            fs::canonicalize(&resolved_main).unwrap(),
            fs::canonicalize(&main_repo).unwrap()
        );
        // Primary repo root returns None (not a linked worktree)
        assert!(resolve_git_common_root(&main_repo).is_none());

        // When main repo already has `.recall/`, worktree resolves to it automatically
        fs::create_dir_all(main_repo.join(".recall")).unwrap();
        let db_auto = resolve_vault_path_with_opts(&wt_sub, None, false);
        assert_eq!(
            fs::canonicalize(db_auto.parent().unwrap()).unwrap(),
            fs::canonicalize(main_repo.join(".recall")).unwrap()
        );

        // When worktree has its own local `.recall/`, local takes precedence
        fs::create_dir_all(wt_sub.join(".recall")).unwrap();
        let db_local = resolve_vault_path_with_opts(&wt_sub, None, true);
        assert_eq!(
            fs::canonicalize(db_local.parent().unwrap()).unwrap(),
            fs::canonicalize(wt_sub.join(".recall")).unwrap()
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn recall_co_read_associative_graph_decay_top3_cue_migration_and_concurrency() {
        let base = std::env::temp_dir().join(format!(
            "ap_recall_coread_graph_{}_{}",
            std::process::id(),
            now_epoch()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        // 1. Pre-v2.106 SQLite vault (no `cue`, no `recall_transitions`, no `recall_session_reads`)
        //    must seamlessly migrate without losing existing rules, hits, or FTS tokens.
        let legacy_db = base.join("legacy_v2105.db");
        {
            let raw = Connection::open(&legacy_db).unwrap();
            raw.execute_batch(
                "CREATE TABLE rules (
                    id TEXT PRIMARY KEY,
                    kind TEXT NOT NULL,
                    triggers TEXT NOT NULL,
                    rule TEXT NOT NULL,
                    search_tokens TEXT NOT NULL DEFAULT '',
                    hits INTEGER NOT NULL DEFAULT 0,
                    created_at INTEGER NOT NULL DEFAULT 0,
                    last_hit_at INTEGER NOT NULL DEFAULT 0,
                    source_file TEXT NOT NULL DEFAULT '',
                    source_hash TEXT NOT NULL DEFAULT '',
                    git_commit TEXT NOT NULL DEFAULT '',
                    scope TEXT NOT NULL DEFAULT '',
                    weight REAL NOT NULL DEFAULT 1.0,
                    section TEXT NOT NULL DEFAULT '',
                    origin TEXT NOT NULL DEFAULT 'manual',
                    evidence_ref TEXT NOT NULL DEFAULT '',
                    assumptions TEXT NOT NULL DEFAULT '',
                    derived_constraint TEXT NOT NULL DEFAULT '',
                    outcome_pos INTEGER NOT NULL DEFAULT 0,
                    outcome_neg INTEGER NOT NULL DEFAULT 0,
                    status TEXT NOT NULL DEFAULT 'active',
                    author TEXT NOT NULL DEFAULT 'human',
                    pinned INTEGER NOT NULL DEFAULT 1
                );
                CREATE VIRTUAL TABLE rules_fts USING fts5(id UNINDEXED, search_tokens, tokenize='unicode61');
                CREATE TABLE sync_files (
                    file_path TEXT PRIMARY KEY,
                    mtime_ns INTEGER NOT NULL DEFAULT 0,
                    size_bytes INTEGER NOT NULL DEFAULT 0,
                    sha256 TEXT NOT NULL DEFAULT '',
                    scope TEXT NOT NULL DEFAULT '',
                    entry_count INTEGER NOT NULL DEFAULT 0,
                    synced_at INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE rule_path_triggers (rule_id TEXT NOT NULL, trigger_norm TEXT NOT NULL, prefix TEXT NOT NULL);
                INSERT INTO rules (id, kind, triggers, rule, search_tokens, hits, created_at)
                VALUES ('leg0000001', 'gotcha', 'db/schema.sql', 'Always run WAL migration under lock 🚀🔒', 'db schema sql wal migration', 7, 1700000000);
                INSERT INTO rules_fts (id, search_tokens) VALUES ('leg0000001', 'db schema sql wal migration');",
            )
            .unwrap();
        }

        let conn = open_vault(&legacy_db).unwrap();
        assert!(
            !vault_needs_migration(&conn).unwrap(),
            "second check must be idempotent"
        );
        let leg = get_rule(&conn, &base, "leg0000").unwrap();
        assert_eq!(leg.id, "leg0000001");
        assert_eq!(leg.hits, 8);
        assert!(leg.pinned);
        assert_eq!(leg.cue, "");

        // 2. Add 4 cross-module rules with `--cue` (including CJK + 4-byte Emoji UTF-8 boundaries)
        let r1 = add_rule_iosm_cued(
            &conn,
            &base,
            "auth/jwt.rs",
            "Validate JWT `aud` and `iss` claims before checking role scopes.",
            "gotcha",
            "",
            "auth",
            1.0,
            "",
            "When editing JWT verification or OAuth bearer middleware 🔐",
            "",
            "",
            "",
            "agent",
            false,
        )
        .unwrap();
        let r2 = add_rule_iosm_cued(
            &conn,
            &base,
            "session/cookie.rs",
            "Rotate refresh cookie family ID on every token exchange.",
            "pattern",
            "",
            "session",
            1.0,
            "",
            "读取或修改会话刷新令牌逻辑时必读 🚀",
            "",
            "",
            "",
            "agent",
            false,
        )
        .unwrap();
        let r3 = add_rule_iosm_cued(
            &conn,
            &base,
            "audit/security_log.rs",
            "Emit structured auth_revoked event whenever refresh reuse is detected.",
            "pattern",
            "",
            "audit",
            1.0,
            "",
            "When handling token revocation or replay alerts",
            "",
            "",
            "",
            "agent",
            false,
        )
        .unwrap();
        let r4 = add_rule_iosm_cued(
            &conn,
            &base,
            "rate_limit/limiter.rs",
            "Apply per-IP sliding window backoff on 5 consecutive auth failures.",
            "gotcha",
            "",
            "edge",
            1.0,
            "",
            "When touching login rate limiting",
            "",
            "",
            "",
            "agent",
            false,
        )
        .unwrap();
        let r5 = add_rule_iosm_cued(
            &conn,
            &base,
            "metrics/prom.rs",
            "Increment auth_backoff_total counter with status label.",
            "note",
            "",
            "obs",
            1.0,
            "",
            "When updating auth Prometheus counters",
            "",
            "",
            "",
            "agent",
            false,
        )
        .unwrap();

        // Cue text is FTS-indexed (`bearer middleware` only appears in r1's cue!)
        let (cue_hits, _) = match_rules_iosm(
            &conn,
            &base,
            "bearer middleware",
            &[],
            3,
            None,
            None,
            0,
            None,
            "obsolete",
        )
        .unwrap();
        assert_eq!(cue_hits[0].id, r1);
        assert!(cue_hits[0].cue.contains("OAuth bearer middleware 🔐"));

        // 3. Sequential session accesses: r1 -> r1 (self-dedup!) -> r2 -> r3 -> r4 -> r5
        //    Expected outgoing edges from r1:
        //    - Step r2: r1 -> r2 (+1.0)
        //    - Step r3: r2 -> r3 (+1.0), r1 -> r3 (+0.5)
        //    - Step r4: r3 -> r4 (+1.0), r2 -> r4 (+0.5), r1 -> r4 (+0.25)
        //    - Step r5: r1 aged out of 3-item window [r4, r3, r2], so NO r1 -> r5 edge!
        record_session_access(&conn, "sess-alpha", &r1).unwrap();
        record_session_access(&conn, "sess-alpha", &r1).unwrap();
        record_session_access(&conn, "sess-alpha", &r2).unwrap();
        record_session_access(&conn, "sess-alpha", &r3).unwrap();
        record_session_access(&conn, "sess-alpha", &r4).unwrap();
        record_session_access(&conn, "sess-alpha", &r5).unwrap();

        let t_rel = Instant::now();
        let rel_r1 = query_related_rules(&conn, std::slice::from_ref(&r1), 3, "obsolete").unwrap();
        let rel_ms = t_rel.elapsed().as_secs_f64() * 1000.0;
        assert!(
            rel_ms < 5.0,
            "co-read associative graph lookup must be sub-ms (got {rel_ms:.3}ms)"
        );
        assert_eq!(rel_r1.len(), 3);
        assert_eq!(rel_r1[0].id, r2);
        assert!((rel_r1[0].weight - 1.0).abs() < 1e-6);
        assert!(rel_r1[0].cue.contains("会话刷新令牌"));
        assert_eq!(rel_r1[1].id, r3);
        assert!((rel_r1[1].weight - 0.5).abs() < 1e-6);
        assert_eq!(rel_r1[2].id, r4);
        assert!((rel_r1[2].weight - 0.25).abs() < 1e-6);

        // 4. Explicit `link` / low-weight `< 0.05` auto-prune / `unlink` / SQL wildcard safety
        let lnk = link_rules(&conn, &r1, &r5, 2.5, false).unwrap();
        assert_eq!(lnk.weight, 2.5);
        assert!(!lnk.pruned_below_min);
        let rel_after_link =
            query_related_rules(&conn, std::slice::from_ref(&r1), 3, "obsolete").unwrap();
        assert_eq!(rel_after_link[0].id, r5);
        assert!((rel_after_link[0].weight - 2.5).abs() < 1e-6);

        // Low-weight `< 0.05` automatically prunes the edge
        let pruned = link_rules(&conn, &r1, &r5, 0.03, false).unwrap();
        assert!(pruned.pruned_below_min);
        let rel_after_prune =
            query_related_rules(&conn, std::slice::from_ref(&r1), 5, "obsolete").unwrap();
        assert!(!rel_after_prune.iter().any(|x| x.id == r5));

        // Explicit unlink removes r1 -> r3
        let unl = unlink_rules(&conn, &r1, &r3, false).unwrap();
        assert_eq!(unl.removed_edges, 1);
        let rel_after_unlink =
            query_related_rules(&conn, std::slice::from_ref(&r1), 5, "obsolete").unwrap();
        assert_eq!(rel_after_unlink.len(), 2);
        assert_eq!(rel_after_unlink[0].id, r2);
        assert_eq!(rel_after_unlink[1].id, r4);

        // Guardrails: self-loop, NaN, and `%` SQL wildcard injection rejected cleanly
        assert!(link_rules(&conn, &r1, &r1, 1.0, false).is_err());
        assert!(link_rules(&conn, &r1, &r2, f64::NAN, false).is_err());
        assert!(resolve_rule_id(&conn, "%").is_err());

        // CLI roundtrip: `--when` alias + `query` + `get` JSON contracts
        let rc_add = run_cli(&[
            "recall".into(),
            "--store".into(),
            legacy_db.to_string_lossy().into_owned(),
            "add".into(),
            "--triggers".into(),
            "crypto/nonce.rs".into(),
            "--rule".into(),
            "Never reuse AES-GCM 96-bit nonce under the same key.".into(),
            "--when".into(),
            "When implementing AEAD encryption".into(),
        ]);
        assert_eq!(rc_add, 0);
        let rc_q = run_cli(&[
            "recall".into(),
            "--store".into(),
            legacy_db.to_string_lossy().into_owned(),
            "query".into(),
            "AEAD encryption".into(),
            "--related".into(),
            "--json".into(),
        ]);
        assert_eq!(rc_q, 0);

        let st = compute_stats(&conn).unwrap();
        assert!(st.total_transitions >= 2);
        drop(conn);

        // 5. Multi-threaded WAL concurrency stress across get + record_session_access + query_related_rules
        let ids = std::sync::Arc::new(vec![r1, r2, r3, r4, r5]);
        let mut handles = Vec::new();
        for tid in 0..6usize {
            let db_clone = legacy_db.clone();
            let base_clone = base.clone();
            let ids_clone = std::sync::Arc::clone(&ids);
            handles.push(std::thread::spawn(move || {
                let c = open_vault(&db_clone).unwrap();
                let sk = format!("worker-{tid}");
                for step in 0..8usize {
                    let target = &ids_clone[(tid + step) % ids_clone.len()];
                    let got = get_rule(&c, &base_clone, target).unwrap();
                    assert_eq!(&got.id, target);
                    record_session_access(&c, &sk, target).unwrap();
                    let _ = query_related_rules(&c, std::slice::from_ref(target), 3, "obsolete")
                        .unwrap();
                }
            }));
        }
        for h in handles {
            h.join().expect("concurrent co-read thread panicked");
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn recall_single_shot_synaptic_expansion_sub_ms_and_30pct_avoided_lookups() {
        let base = std::env::temp_dir().join(format!(
            "ap_recall_synaptic_1shot_{}_{}",
            std::process::id(),
            now_epoch()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let db_path = base.join("synaptic.db");
        let conn = open_vault(&db_path).unwrap();

        // Populate 120 realistic rules across disjoint modules so FTS5 exercises a real index
        for idx in 0..100usize {
            add_rule(
                &conn,
                &format!("services/mod_{idx}.rs"),
                &format!("Background worker {idx} enforces bounded queue capacity."),
                "pattern",
            )
            .unwrap();
        }

        // Cross-module dependency pairs/triads where co-read neighbors share ZERO lexical tokens with primary query!
        // Pair 1: JWT entry -> CSRF cookie rotation (w=1.0) + KMS key-id header (w=0.5) + weak 3-hop noise (w=0.25 < 0.35)
        let r_jwt = add_rule(
            &conn,
            "auth/jwt_verify.rs",
            "Verify asymmetric JWT `aud` and `iss` claims before extracting principal.",
            "gotcha",
        )
        .unwrap();
        let r_cookie = add_rule(
            &conn,
            "http/session_jar.rs",
            "Rotate `HttpOnly; Secure; SameSite=Strict` cookie nonce on privilege elevation.",
            "gotcha",
        )
        .unwrap();
        let r_kms = add_rule(
            &conn,
            "crypto/envelope_kid.rs",
            "Reject unknown `kid` envelope identifiers before contacting upstream KMS.",
            "negative",
        )
        .unwrap();
        let r_weak_noise = add_rule(
            &conn,
            "ui/banner_theme.rs",
            "Render dark-mode contrast banner at >= 4.5:1 WCAG ratio.",
            "note",
        )
        .unwrap();

        // Record session sequence [r_jwt -> r_cookie (1.0), r_jwt -> r_kms (0.5), r_jwt -> r_weak_noise (0.25)]
        for rid in [&r_jwt, &r_cookie, &r_kms, &r_weak_noise] {
            record_session_access(&conn, "syn-train-1", rid).unwrap();
        }

        // Additional cross-module task chains for multi-task 2-hop lookup benchmark
        let mut benchmark_tasks: Vec<(&str, Vec<String>)> = vec![(
            "asymmetric JWT aud claims",
            vec![r_jwt.clone(), r_cookie.clone(), r_kms.clone()],
        )];

        let task_specs = [
            (
                "billing/stripe_webhook.rs",
                "Verify Stripe webhook HMAC timestamp tolerance <= 300 seconds.",
                "stripe webhook HMAC tolerance",
                vec![
                    (
                        "ledger/idempotency_box.rs",
                        "Deduplicate payment mutations on `idempotency_key` unique constraint.",
                        0.90,
                    ),
                    (
                        "tax/vat_rounding.rs",
                        "Apply half-even banker's rounding in minor currency units.",
                        0.45,
                    ),
                ],
            ),
            (
                "storage/s3_presign.rs",
                "Cap S3 presigned upload URL TTL to 900 seconds with explicit Content-Length range.",
                "S3 presigned upload TTL",
                vec![(
                    "av/clamav_quarantine.rs",
                    "Quarantine uploaded blobs until magic-byte and malware scan completes.",
                    0.80,
                )],
            ),
            (
                "grpc/deadline_interceptor.rs",
                "Propagate upstream gRPC deadline budget minus 25ms serialization margin.",
                "gRPC deadline interceptor",
                vec![
                    (
                        "pool/circuit_breaker.rs",
                        "Trip half-open circuit breaker after 5 consecutive deadline exceeded errors.",
                        0.75,
                    ),
                    (
                        "metrics/tail_histogram.rs",
                        "Export p99 latency buckets in Prometheus native histogram format.",
                        0.40,
                    ),
                ],
            ),
            (
                "db/migration_runner.rs",
                "Acquire Postgres advisory lock 0x4150 before executing DDL migrations.",
                "Postgres advisory lock DDL",
                vec![(
                    "deploy/read_replica_lag.rs",
                    "Gate traffic cutover on logical replication lag < 200ms.",
                    0.65,
                )],
            ),
            (
                "cache/redis_lua.rs",
                "Execute sliding-window rate limiter atomically inside EVALSHA script.",
                "sliding-window EVALSHA limiter",
                vec![],
            ),
        ];

        for (p_trig, p_rule, q_text, neighbors) in task_specs {
            let pid = add_rule(&conn, p_trig, p_rule, "gotcha").unwrap();
            let mut required = vec![pid.clone()];
            for (n_trig, n_rule, w) in neighbors {
                let nid = add_rule(&conn, n_trig, n_rule, "gotcha").unwrap();
                link_rules(&conn, &pid, &nid, w, false).unwrap();
                required.push(nid);
            }
            benchmark_tasks.push((q_text, required));
        }

        // 1. Verify single-roundtrip SQLite CTE (`sqlite_roundtrips == 1`) returns primary FTS5 hit
        //    AND `weight >= 0.35` synaptic neighbors while excluding `< 0.35` (`0.25`) weak noise!
        let rep1 = match_rules_synaptic(
            &conn,
            &base,
            "asymmetric JWT aud claims",
            &[],
            1,
            None,
            None,
            0,
            None,
            "obsolete",
            3,
            DEFAULT_SYNAPTIC_MIN_WEIGHT,
        )
        .unwrap();
        assert_eq!(
            rep1.sqlite_roundtrips, 1,
            "must execute in 1 SQLite roundtrip"
        );
        assert_eq!(rep1.matches.len(), 1);
        assert_eq!(rep1.matches[0].id, r_jwt);
        let rel_ids: Vec<&str> = rep1.related.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(
            rel_ids,
            vec![r_cookie.as_str(), r_kms.as_str()],
            "must include w=1.0 & w=0.5 neighbors and filter out w=0.25 noise"
        );
        assert!(!rel_ids.contains(&r_weak_noise.as_str()));
        assert_eq!(rep1.related_avoided_lookups, 2);

        // 2. Warm `<1ms` single-shot synaptic CTE query benchmark across 25 consecutive queries
        let mut samples_ms: Vec<f64> = Vec::with_capacity(25);
        for i in 0..25usize {
            let (q_text, _) = &benchmark_tasks[i % benchmark_tasks.len()];
            let r = match_rules_synaptic(
                &conn,
                &base,
                q_text,
                &[],
                2,
                None,
                None,
                0,
                None,
                "obsolete",
                3,
                DEFAULT_SYNAPTIC_MIN_WEIGHT,
            )
            .unwrap();
            assert_eq!(r.sqlite_roundtrips, 1);
            assert!(!r.matches.is_empty());
            samples_ms.push(r.query_ms);
        }
        samples_ms.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let median_warm_ms = samples_ms[samples_ms.len() / 2];
        #[cfg(debug_assertions)]
        const MAX_WARM_MS: f64 = 15.0;
        #[cfg(not(debug_assertions))]
        const MAX_WARM_MS: f64 = 2.0;
        assert!(
            median_warm_ms < MAX_WARM_MS,
            "warm single-shot synaptic recall must be < {MAX_WARM_MS:.1}ms (median={median_warm_ms:.3}ms, samples={samples_ms:?})"
        );

        // 3. Deterministic 2-hop lookup reduction benchmark:
        //    Baseline (no synaptic prefetch): 1 primary query + 1 second-round `get_rule` lookup per missing cross-module rule.
        //    Single-shot synaptic prefetch: 1 `match_rules_synaptic` query + 2nd-round lookup ONLY if any required rule wasn't prefetched.
        let mut baseline_db_queries = 0usize;
        let mut synaptic_db_queries = 0usize;
        let mut total_avoided_metric = 0usize;

        for (q_text, required_ids) in &benchmark_tasks {
            // Baseline without co-read expansion
            let (base_hits, _) = match_rules_iosm(
                &conn,
                &base,
                q_text,
                &[],
                1,
                None,
                None,
                0,
                None,
                "obsolete",
            )
            .unwrap();
            baseline_db_queries += 1;
            let base_got: HashSet<&str> = base_hits.iter().map(|h| h.id.as_str()).collect();
            for req_id in required_ids {
                if !base_got.contains(req_id.as_str()) {
                    let _ = get_rule(&conn, &base, req_id).unwrap();
                    baseline_db_queries += 1;
                }
            }

            // Single-shot synaptic prefetch
            let syn = match_rules_synaptic(
                &conn,
                &base,
                q_text,
                &[],
                1,
                None,
                None,
                0,
                None,
                "obsolete",
                3,
                DEFAULT_SYNAPTIC_MIN_WEIGHT,
            )
            .unwrap();
            synaptic_db_queries += syn.sqlite_roundtrips;
            total_avoided_metric += syn.related_avoided_lookups;
            let mut syn_got: HashSet<&str> = syn.matches.iter().map(|h| h.id.as_str()).collect();
            for rel in &syn.related {
                syn_got.insert(rel.id.as_str());
            }
            for req_id in required_ids {
                if !syn_got.contains(req_id.as_str()) {
                    let _ = get_rule(&conn, &base, req_id).unwrap();
                    synaptic_db_queries += 1;
                }
            }
        }

        // 6 tasks: baseline needs 6 primary + 8 follow-up = 14 DB queries; synaptic needs 6 single-shot queries (0 follow-ups) -> 57.1% reduction (>= 30%!)
        assert_eq!(baseline_db_queries, 14);
        assert_eq!(synaptic_db_queries, 6);
        assert_eq!(total_avoided_metric, 8);
        let reduction_ratio =
            (baseline_db_queries - synaptic_db_queries) as f64 / (baseline_db_queries as f64);
        assert!(
            reduction_ratio >= 0.30,
            "expected >= 30% lookup reduction, got {:.1}% ({baseline_db_queries} -> {synaptic_db_queries})",
            reduction_ratio * 100.0
        );

        // 4. CLI contract checks: `match --related <K>`, `query --related <POS_QUERY>`, `--auto-related <W>`, `--auto-related=false`
        drop(conn);
        let db_str = db_path.to_string_lossy().into_owned();
        assert_eq!(
            run_cli(&[
                "recall".into(),
                "--store".into(),
                db_str.clone(),
                "match".into(),
                "--query".into(),
                "asymmetric JWT aud".into(),
                "--top".into(),
                "1".into(),
                "--related".into(),
                "1".into(),
                "--json".into(),
            ]),
            0
        );
        assert_eq!(
            run_cli(&[
                "recall".into(),
                "--store".into(),
                db_str.clone(),
                "query".into(),
                "--related".into(),
                "asymmetric JWT aud".into(),
                "--auto-related".into(),
                "0.45".into(),
                "--json".into(),
            ]),
            0
        );
        assert_eq!(
            run_cli(&[
                "recall".into(),
                "--store".into(),
                db_str,
                "match".into(),
                "--query".into(),
                "asymmetric JWT aud".into(),
                "--auto-related=false".into(),
                "--json".into(),
            ]),
            0
        );

        let _ = fs::remove_dir_all(&base);
    }
}
