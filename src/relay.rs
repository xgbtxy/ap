use ap_atlas::scan_workspace;
use ap_baton::BatonState;
use clap::{Parser, Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::stats::{stats_file_path, StatEvent};

pub const RELAY_MD_MAX_CHARS: usize = 1500;
const MAX_RELAY_STATS_READ_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Parser, Debug)]
#[command(
    name = "relay",
    about = "0-token cross-agent handoff capsule (`pack`, `show`, `resume`)"
)]
struct RelayCli {
    #[command(subcommand)]
    subcmd: RelaySubCmd,
}

#[derive(Subcommand, Debug)]
enum RelaySubCmd {
    /// Deterministically pack workspace, AST, baton & verify state into .ap/RELAY.md (<=1,500 chars)
    Pack {
        #[arg(long, default_value = ".ap/RELAY.md")]
        out: String,
        /// Pin one workspace-relative file. Supply the same path on resume.
        #[arg(long, conflicts_with = "out")]
        watch: Option<String>,
        #[arg(long, default_value = ".")]
        dir: String,
        #[arg(long)]
        json: bool,
    },
    /// Show saved .ap/RELAY.md or .ap/relay.json
    Show {
        #[arg(long, default_value = ".")]
        dir: String,
        #[arg(long)]
        json: bool,
    },
    /// Render harness-native boot handoff snippet from saved relay
    Resume {
        #[arg(long, value_enum)]
        to: RelayTarget,
        /// Check the file pinned by pack before rendering or copying a handoff
        #[arg(long)]
        watch: Option<String>,
        #[arg(long, default_value = ".")]
        dir: String,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Clone, Copy, Debug, ValueEnum, PartialEq, Eq)]
pub enum RelayTarget {
    Antigravity,
    Codex,
    Pi,
    Claude,
    Opencode,
    Clipboard,
}

impl RelayTarget {
    fn as_str(self) -> &'static str {
        match self {
            Self::Antigravity => "antigravity",
            Self::Codex => "codex",
            Self::Pi => "pi",
            Self::Claude => "claude",
            Self::Opencode => "opencode",
            Self::Clipboard => "clipboard",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AstHotspot {
    pub path: String,
    pub dirty: bool,
    pub symbols: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayStatsSnapshot {
    pub total_calls: u64,
    pub error_count: u64,
    pub windows_heals: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayPayload {
    pub schema_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub watch_fingerprint: Option<String>,
    pub generated_at_epoch: u64,
    pub is_git: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub git_branch: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub git_head: Option<String>,
    pub changed_files: Vec<String>,
    pub ast_hotspots: Vec<AstHotspot>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub goal: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_step: Option<String>,
    pub recent_facts: Vec<String>,
    pub recent_deadends: Vec<String>,
    pub graph_notes: Vec<String>,
    pub stats: RelayStatsSnapshot,
    pub verify_cmd: String,
    pub markdown_chars: usize,
}

fn reject_if_symlink(path: &Path, label: &str) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing symlink in `{label}`: `{}`",
                path.display()
            ));
        }
    }
    Ok(())
}

pub fn validate_safe_path(path: &Path, label: &str) -> Result<(), String> {
    if path.as_os_str().is_empty() {
        return Err(format!("empty `{label}` path"));
    }
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(format!(
                "refusing parent traversal `..` in `{label}`: `{}`",
                path.display()
            ));
        }
    }
    reject_if_symlink(path, label)?;
    // Walk only relative components so OS-level ancestor symlinks above a workspace
    // root (such as `/var -> private/var` on macOS tempdirs) are not falsely rejected.
    if path.is_relative() {
        let mut prefix = PathBuf::new();
        for comp in path.components() {
            prefix.push(comp.as_os_str());
            if let Ok(meta) = fs::symlink_metadata(&prefix) {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "refusing symlink traversal in `{label}`: `{}`",
                        prefix.display()
                    ));
                }
            }
        }
    }
    Ok(())
}

fn validate_subpath_under(root: &Path, rel: &Path, label: &str) -> Result<PathBuf, String> {
    validate_safe_path(rel, label)?;
    let mut cur = root.to_path_buf();
    for comp in rel.components() {
        cur.push(comp.as_os_str());
        if let Ok(meta) = fs::symlink_metadata(&cur) {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "refusing symlink traversal in `{label}`: `{}`",
                    cur.display()
                ));
            }
        }
    }
    Ok(cur)
}

fn resolve_under_dir(dir: &Path, raw_out: &str) -> Result<PathBuf, String> {
    let out_path = Path::new(raw_out);
    validate_safe_path(out_path, "--out")?;
    if !out_path.is_absolute() {
        return validate_subpath_under(dir, out_path, "--out");
    }
    if let Ok(rel) = out_path.strip_prefix(dir) {
        return validate_subpath_under(dir, rel, "--out");
    }
    reject_if_symlink(out_path, "--out")?;
    if let Some(parent) = out_path.parent() {
        reject_if_symlink(parent, "--out parent")?;
    }
    Ok(out_path.to_path_buf())
}

fn run_git(dir: &Path, args: &[&str]) -> Option<String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if text.is_empty() {
        None
    } else {
        Some(text)
    }
}

fn collect_git_info(dir: &Path) -> (bool, Option<String>, Option<String>, Vec<String>) {
    let inside = run_git(dir, &["rev-parse", "--is-inside-work-tree"]);
    if inside.as_deref() != Some("true") {
        return (false, None, None, Vec::new());
    }
    let branch = run_git(dir, &["rev-parse", "--abbrev-ref", "HEAD"]);
    let head = run_git(dir, &["rev-parse", "--short=10", "HEAD"]);
    let mut changed = Vec::new();
    if let Ok(output) = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["status", "--porcelain"])
        .stdin(Stdio::null())
        .output()
    {
        if output.status.success() {
            for line in String::from_utf8_lossy(&output.stdout).lines() {
                let trimmed = line.trim_end();
                if trimmed.len() >= 4 {
                    let path_part = trimmed[3..].trim();
                    if !path_part.is_empty() {
                        changed.push(path_part.to_string());
                    }
                }
                if changed.len() >= 10 {
                    break;
                }
            }
        }
    }
    (true, branch, head, changed)
}

fn collect_ast_hotspots(dir: &Path) -> Vec<AstHotspot> {
    let atlas = scan_workspace(dir, "", 80, 30);
    let mut records = atlas.top_code;
    records.sort_by(|a, b| {
        b.dirty
            .cmp(&a.dirty)
            .then_with(|| b.score.total_cmp(&a.score))
            .then_with(|| a.path.cmp(&b.path))
    });
    records
        .into_iter()
        .take(6)
        .map(|r| AstHotspot {
            path: r.path,
            dirty: r.dirty,
            symbols: r.symbols.into_iter().take(3).collect(),
        })
        .collect()
}

fn clip_str(s: &str, max_chars: usize) -> String {
    let trimmed = s.split_whitespace().collect::<Vec<_>>().join(" ");
    let count = trimmed.chars().count();
    if count <= max_chars {
        trimmed
    } else if max_chars > 3 {
        let mut out: String = trimmed.chars().take(max_chars - 3).collect();
        out.push_str("...");
        out
    } else {
        trimmed.chars().take(max_chars).collect()
    }
}

struct BatonInfo {
    goal: Option<String>,
    next_step: Option<String>,
    facts: Vec<String>,
    deadends: Vec<String>,
    graph_notes: Vec<String>,
}

fn collect_baton_info(dir: &Path) -> BatonInfo {
    let baton_dir = dir.join(".baton");
    let mut goal = None;
    let mut next_step = None;
    let mut facts = Vec::new();
    let mut deadends = Vec::new();
    let mut graph_notes = Vec::new();

    let state_path = baton_dir.join("state.json");
    if let Ok(meta) = fs::symlink_metadata(&state_path) {
        if !meta.file_type().is_symlink() && meta.is_file() {
            if let Ok(raw) = fs::read_to_string(&state_path) {
                if let Ok(st) = serde_json::from_str::<BatonState>(&raw) {
                    if !st.goal.trim().is_empty() {
                        goal = Some(clip_str(&st.goal, 140));
                    }
                    if !st.next_step.trim().is_empty() {
                        next_step = Some(clip_str(&st.next_step, 140));
                    }
                    for f in st.facts.iter().rev().take(3).rev() {
                        if !f.text.trim().is_empty() {
                            facts.push(clip_str(&f.text, 100));
                        }
                    }
                    for d in st.deadends.iter().rev().take(3).rev() {
                        if !d.text.trim().is_empty() {
                            let item = if d.reason.trim().is_empty() {
                                clip_str(&d.text, 100)
                            } else {
                                clip_str(&format!("{} ({})", d.text, d.reason), 110)
                            };
                            deadends.push(item);
                        }
                    }
                }
            }
        }
    }

    let graph_path = baton_dir.join("graph.json");
    if let Ok(meta) = fs::symlink_metadata(&graph_path) {
        if !meta.file_type().is_symlink() && meta.is_file() {
            if let Ok(raw) = fs::read_to_string(&graph_path) {
                if let Ok(val) = serde_json::from_str::<Value>(&raw) {
                    if let Some(claims) = val.get("claims").and_then(Value::as_array) {
                        for c in claims.iter().rev().take(3).rev() {
                            if let Some(s) = c.get("statement").and_then(Value::as_str) {
                                if !s.trim().is_empty() {
                                    graph_notes.push(clip_str(s, 90));
                                }
                            }
                        }
                    }
                    if graph_notes.is_empty() {
                        if let Some(ev) = val.get("evidence").and_then(Value::as_array) {
                            for e in ev.iter().rev().take(3).rev() {
                                if let Some(s) = e.get("summary").and_then(Value::as_str) {
                                    if !s.trim().is_empty() {
                                        graph_notes.push(clip_str(s, 90));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    BatonInfo {
        goal,
        next_step,
        facts,
        deadends,
        graph_notes,
    }
}

fn collect_stats_snapshot() -> RelayStatsSnapshot {
    let path = stats_file_path(None);
    let mut total_calls = 0u64;
    let mut error_count = 0u64;
    let mut windows_heals = 0u64;

    if let Ok(meta) = fs::symlink_metadata(&path) {
        if !meta.file_type().is_symlink() && meta.is_file() {
            if let Ok(file) = File::open(&path) {
                let mut reader = BufReader::new(file.take(MAX_RELAY_STATS_READ_BYTES));
                let mut line = String::new();
                while total_calls < 100_000 {
                    line.clear();
                    match reader.read_line(&mut line) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {
                            if let Ok(ev) = serde_json::from_str::<StatEvent>(line.trim_end()) {
                                total_calls = total_calls.saturating_add(1);
                                windows_heals = windows_heals.saturating_add(ev.win_heals as u64);
                                if ev.ok == Some(false) {
                                    error_count = error_count.saturating_add(1);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    RelayStatsSnapshot {
        total_calls,
        error_count,
        windows_heals,
    }
}

pub fn infer_verify_command(dir: &Path, is_git: bool) -> String {
    if dir.join("Cargo.toml").is_file() {
        return "cargo test".to_string();
    }
    if dir.join("pyproject.toml").is_file() || dir.join("pytest.ini").is_file() {
        return "pytest".to_string();
    }
    if dir.join("package.json").is_file() {
        return "npm test".to_string();
    }
    if dir.join("go.mod").is_file() {
        return "go test ./...".to_string();
    }
    if dir.join("Makefile").is_file() {
        return "make test".to_string();
    }
    if is_git {
        "git status -s".to_string()
    } else {
        "ap atlas .".to_string()
    }
}

pub fn enforce_char_cap(text: &str, max_chars: usize) -> String {
    let count = text.chars().count();
    if count <= max_chars {
        return text.to_string();
    }
    let suffix = "\n...[truncated]";
    let suffix_len = suffix.chars().count();
    if max_chars <= suffix_len {
        return text.chars().take(max_chars).collect();
    }
    let mut out: String = text.chars().take(max_chars - suffix_len).collect();
    out.push_str(suffix);
    out
}

const WATCH_PREFIX: &str = "- Watch: ";

// Both sides supply the path. Never open a path taken from relay text.
fn watch_fingerprint(dir: &Path, name: &str) -> Result<String, String> {
    const MAX_BYTES: u64 = 16 * 1024 * 1024;
    let rel = Path::new(name);
    if name.is_empty()
        || name.chars().any(char::is_control)
        || rel
            .components()
            .any(|c| !matches!(c, Component::Normal(_) | Component::CurDir))
        || rel
            .components()
            .any(|c| c.as_os_str().eq_ignore_ascii_case(".ap"))
    {
        return Err("--watch requires a workspace-relative file outside .ap".into());
    }
    let file = validate_subpath_under(dir, rel, "--watch")?;
    let root = fs::canonicalize(dir).map_err(|_| "Cannot resolve workspace")?;
    let canonical = fs::canonicalize(&file).map_err(|_| "Watched file is unavailable")?;
    if !canonical.starts_with(root) || !canonical.is_file() {
        return Err("Expected a regular file inside the workspace".into());
    }
    let mut bytes = Vec::new();
    File::open(canonical)
        .and_then(|f| f.take(MAX_BYTES + 1).read_to_end(&mut bytes))
        .map_err(|_| "Cannot read watched file")?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err("Watched file exceeds 16 MiB".into());
    }
    let mut hash = blake3::Hasher::new();
    for component in rel.components() {
        if let Component::Normal(part) = component {
            hash.update(part.as_encoded_bytes()).update(&[0]);
        }
    }
    hash.update(&[0]).update(&bytes);
    Ok(hash.finalize().to_hex().to_string())
}

fn verify_watch(dir: &Path, md: &str, watch: Option<&str>) -> Result<bool, String> {
    let saved = md
        .lines()
        .nth(1)
        .and_then(|row| row.strip_prefix(WATCH_PREFIX));
    match (saved, watch) {
        (None, None) => Ok(false),
        (Some(_), None) => Err("Repeat --watch with the file used at pack time".into()),
        (None, Some(_)) => Err("No watch recorded. Pack again with --watch".into()),
        (Some(expected), Some(name)) => {
            let actual = watch_fingerprint(dir, name)?;
            if actual != expected {
                return Err(
                    "Watched path or bytes changed. Re-read the file and verify before repacking"
                        .into(),
                );
            }
            Ok(true)
        }
    }
}

pub fn render_relay_markdown(p: &RelayPayload) -> String {
    let mut lines = Vec::new();
    lines.push("# AP Relay".to_string());
    if let Some(hash) = &p.watch_fingerprint {
        lines.push(format!("{WATCH_PREFIX}{hash}"));
    }
    // Keep verification visible even when a long workspace summary hits the cap.
    lines.push(format!("- Verify: `{}`", p.verify_cmd));
    if p.is_git {
        let br = p.git_branch.as_deref().unwrap_or("HEAD");
        let hd = p.git_head.as_deref().unwrap_or("unborn");
        lines.push(format!(
            "- Git: `{}` @ `{}` ({} changed)",
            br,
            hd,
            p.changed_files.len()
        ));
    } else {
        lines.push("- Git: non-git workspace".to_string());
    }

    if let Some(g) = &p.goal {
        lines.push(format!("- Goal: {g}"));
    }
    if let Some(n) = &p.next_step {
        lines.push(format!("- Next: {n}"));
    }

    if !p.changed_files.is_empty() {
        lines.push(format!(
            "- Changed: {}",
            p.changed_files
                .iter()
                .take(6)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }

    if !p.ast_hotspots.is_empty() {
        lines.push("## AST Hotspots".to_string());
        for h in p.ast_hotspots.iter().take(5) {
            let tag = if h.dirty { "*" } else { "" };
            let syms = if h.symbols.is_empty() {
                "-".to_string()
            } else {
                h.symbols.join(", ")
            };
            lines.push(format!("- `{}{}`: {}", h.path, tag, syms));
        }
    }

    if !p.recent_facts.is_empty() {
        lines.push("## Facts".to_string());
        for f in &p.recent_facts {
            lines.push(format!("- {f}"));
        }
    }
    if !p.recent_deadends.is_empty() {
        lines.push("## Dead-Ends".to_string());
        for d in &p.recent_deadends {
            lines.push(format!("- {d}"));
        }
    }
    if !p.graph_notes.is_empty() {
        lines.push("## Graph".to_string());
        for g in &p.graph_notes {
            lines.push(format!("- {g}"));
        }
    }

    lines.push(format!(
        "- Stats: calls={} errs={} heals={}",
        p.stats.total_calls, p.stats.error_count, p.stats.windows_heals
    ));
    let raw = lines.join("\n");
    enforce_char_cap(&raw, RELAY_MD_MAX_CHARS)
}

pub fn pack_relay(
    dir: &Path,
    out_arg: &str,
) -> Result<(PathBuf, PathBuf, RelayPayload, String), String> {
    pack_with_watch(dir, out_arg, None)
}

fn pack_with_watch(
    dir: &Path,
    out_arg: &str,
    watch: Option<&str>,
) -> Result<(PathBuf, PathBuf, RelayPayload, String), String> {
    validate_safe_path(dir, "--dir")?;
    if !dir.is_dir() {
        return Err(format!(
            "workspace directory not found: `{}`",
            dir.display()
        ));
    }
    let watch_fingerprint = watch.map(|name| watch_fingerprint(dir, name)).transpose()?;
    let out_md_path = resolve_under_dir(dir, out_arg)?;
    let ap_dir = validate_subpath_under(dir, Path::new(".ap"), ".ap")?;
    fs::create_dir_all(&ap_dir)
        .map_err(|e| format!("failed to create `.ap` dir `{}`: {e}", ap_dir.display()))?;
    if let Some(parent) = out_md_path.parent() {
        reject_if_symlink(parent, "--out parent")?;
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create output dir `{}`: {e}", parent.display()))?;
    }

    let (is_git, git_branch, git_head, changed_files) = collect_git_info(dir);
    let ast_hotspots = collect_ast_hotspots(dir);
    let baton = collect_baton_info(dir);
    let stats = collect_stats_snapshot();
    let verify_cmd = infer_verify_command(dir, is_git);
    let generated_at_epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let mut payload = RelayPayload {
        schema_version: 1,
        watch_fingerprint,
        generated_at_epoch,
        is_git,
        git_branch,
        git_head,
        changed_files,
        ast_hotspots,
        goal: baton.goal,
        next_step: baton.next_step,
        recent_facts: baton.facts,
        recent_deadends: baton.deadends,
        graph_notes: baton.graph_notes,
        stats,
        verify_cmd,
        markdown_chars: 0,
    };
    let md = render_relay_markdown(&payload);
    payload.markdown_chars = md.chars().count();

    let json_path =
        validate_subpath_under(dir, &Path::new(".ap").join("relay.json"), "relay.json")?;
    reject_if_symlink(&out_md_path, "--out")?;
    fs::write(&out_md_path, md.as_bytes())
        .map_err(|e| format!("failed to write `{}`: {e}", out_md_path.display()))?;
    let json_text = serde_json::to_string_pretty(&payload)
        .map_err(|e| format!("failed to serialize relay.json: {e}"))?;
    fs::write(&json_path, json_text.as_bytes())
        .map_err(|e| format!("failed to write `{}`: {e}", json_path.display()))?;

    Ok((out_md_path, json_path, payload, md))
}

pub fn render_resume_snippet(target: RelayTarget, md: &str) -> String {
    match target {
        RelayTarget::Antigravity => format!(
            "[Antigravity Relay Handoff]\n{md}\n\nNext: Resume from Goal/Verify above using `ap splice` / `ap sieve`."
        ),
        RelayTarget::Codex => format!(
            "<INSTRUCTIONS>\n# Codex Session Handoff\n{md}\n</INSTRUCTIONS>"
        ),
        RelayTarget::Pi => format!(
            "## Pi Session Relay\n{md}\n\nTip: Run the Verify command above before final report."
        ),
        RelayTarget::Claude => format!(
            "<handoff source=\"ap-relay\">\n{md}\n</handoff>"
        ),
        RelayTarget::Opencode => format!(
            "# OpenCode Context Relay\n{md}"
        ),
        RelayTarget::Clipboard => md.to_string(),
    }
}

fn try_copy_clipboard(text: &str) -> Result<(), String> {
    let mut cmd = if cfg!(target_os = "windows") {
        Command::new("clip")
    } else if cfg!(target_os = "macos") {
        Command::new("pbcopy")
    } else {
        Command::new("xclip")
    };
    if !cfg!(target_os = "windows") && !cfg!(target_os = "macos") {
        cmd.args(["-selection", "clipboard"]);
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("clipboard command unavailable: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(text.as_bytes())
            .map_err(|e| format!("failed writing to clipboard: {e}"))?;
    }
    let output = child
        .wait_with_output()
        .map_err(|e| format!("clipboard wait failed: {e}"))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(format!("clipboard exited with {}", output.status))
    }
}

pub fn run_cli(args: &[String]) -> i32 {
    let cli = match RelayCli::try_parse_from(args) {
        Ok(c) => c,
        Err(e) => {
            let code = if e.use_stderr() { 2 } else { 0 };
            let _ = e.print();
            return code;
        }
    };

    match cli.subcmd {
        RelaySubCmd::Pack {
            out,
            dir,
            json,
            watch,
        } => {
            let dir_path = Path::new(&dir);
            match pack_with_watch(dir_path, &out, watch.as_deref()) {
                Ok((out_md, json_path, payload, _md)) => {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&json!({
                                "ok": true,
                                "out": out_md.to_string_lossy(),
                                "relay_json": json_path.to_string_lossy(),
                                "markdown_chars": payload.markdown_chars,
                                "relay": payload,
                            }))
                            .unwrap_or_default()
                        );
                    } else {
                        println!(
                            "[ap relay] Packed {} chars -> {} (+ {})",
                            payload.markdown_chars,
                            out_md.display(),
                            json_path.display()
                        );
                    }
                    0
                }
                Err(e) => {
                    if json {
                        println!("{}", json!({"ok": false, "error": e}));
                    } else {
                        eprintln!("[ap relay] error: {e}");
                    }
                    2
                }
            }
        }
        RelaySubCmd::Show { dir, json } => {
            let dir_path = Path::new(&dir);
            if let Err(e) = validate_safe_path(dir_path, "--dir") {
                eprintln!("[ap relay] error: {e}");
                return 2;
            }
            if json {
                let json_path = match validate_subpath_under(
                    dir_path,
                    &Path::new(".ap").join("relay.json"),
                    "relay.json",
                ) {
                    Ok(p) => p,
                    Err(e) => {
                        eprintln!("[ap relay] error: {e}");
                        return 2;
                    }
                };
                match fs::read_to_string(&json_path) {
                    Ok(content) => {
                        println!("{content}");
                        0
                    }
                    Err(e) => {
                        eprintln!(
                            "[ap relay] missing `{}` ({e}); run `ap relay pack` first.",
                            json_path.display()
                        );
                        1
                    }
                }
            } else {
                let md_path = match validate_subpath_under(
                    dir_path,
                    &Path::new(".ap").join("RELAY.md"),
                    "RELAY.md",
                ) {
                    Ok(p) => p,
                    Err(e) => {
                        eprintln!("[ap relay] error: {e}");
                        return 2;
                    }
                };
                match fs::read_to_string(&md_path) {
                    Ok(content) => {
                        println!("{content}");
                        0
                    }
                    Err(e) => {
                        eprintln!(
                            "[ap relay] missing `{}` ({e}); run `ap relay pack` first.",
                            md_path.display()
                        );
                        1
                    }
                }
            }
        }
        RelaySubCmd::Resume {
            to,
            dir,
            json,
            watch,
        } => {
            let dir_path = Path::new(&dir);
            if let Err(e) = validate_safe_path(dir_path, "--dir") {
                eprintln!("[ap relay] error: {e}");
                return 2;
            }
            let md_path = match validate_subpath_under(
                dir_path,
                &Path::new(".ap").join("RELAY.md"),
                "RELAY.md",
            ) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("[ap relay] error: {e}");
                    return 2;
                }
            };
            let md = match fs::read_to_string(&md_path) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!(
                        "[ap relay] missing `{}` ({e}); run `ap relay pack` first.",
                        md_path.display()
                    );
                    return 1;
                }
            };
            let watch_verified = match verify_watch(dir_path, &md, watch.as_deref()) {
                Ok(result) => result,
                Err(error) => {
                    if json {
                        println!(
                            "{}",
                            json!({"ok":false,"watch_verified":false,"error":error})
                        );
                    } else {
                        eprintln!("[ap relay] {error}");
                    }
                    return 1;
                }
            };
            let snippet = render_resume_snippet(to, &md);
            let mut copied = false;
            let mut notice: Option<String> = None;
            if to == RelayTarget::Clipboard {
                match try_copy_clipboard(&snippet) {
                    Ok(()) => copied = true,
                    Err(err) => {
                        notice = Some(format!(
                            "Clipboard unavailable ({err}); printed handoff below."
                        ));
                    }
                }
            }
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "ok": true,
                        "target": to.as_str(),
                        "watch_verified": watch_verified,
                        "copied": copied,
                        "notice": notice,
                        "snippet": snippet,
                    }))
                    .unwrap_or_default()
                );
            } else {
                if let Some(msg) = notice {
                    eprintln!("[ap relay] {msg}");
                } else if copied {
                    eprintln!("[ap relay] Copied relay handoff to clipboard.");
                }
                println!("{snippet}");
            }
            0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_pack_writes_capped_markdown_and_json_in_non_git_workspace() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("src").join("lib.rs"),
            "pub fn compute_alpha(x: i32) -> i32 { x + 1 }\n",
        )
        .unwrap();
        fs::create_dir_all(root.join(".baton")).unwrap();
        fs::write(
            root.join(".baton").join("state.json"),
            r#"{"goal":"Ship relay","next_step":"Run cargo test","facts":[{"text":"lib.rs compiles","ref":"src/lib.rs","at":"2026-01-01T00:00:00Z"}],"deadends":[{"text":"avoid regex hack","reason":"too slow","at":"2026-01-01T00:00:00Z"}]}"#,
        )
        .unwrap();

        let (md_path, json_path, payload, md) = pack_relay(root, ".ap/RELAY.md").unwrap();
        assert!(md_path.is_file());
        assert!(json_path.is_file());
        assert!(!payload.is_git);
        assert_eq!(payload.verify_cmd, "cargo test");
        assert!(md.chars().count() <= RELAY_MD_MAX_CHARS);
        assert!(md.contains("Ship relay"));
        assert!(md.contains("cargo test"));
    }

    #[test]
    fn relay_pack_enforces_1500_char_hard_cap() {
        let payload = RelayPayload {
            schema_version: 1,
            watch_fingerprint: None,
            generated_at_epoch: 0,
            is_git: true,
            git_branch: Some("main".to_string()),
            git_head: Some("abcdef1234".to_string()),
            changed_files: (0..20)
                .map(|i| format!("src/very_long_module_name_{i}.rs"))
                .collect(),
            ast_hotspots: (0..10)
                .map(|i| AstHotspot {
                    path: format!("src/long_path_component_{i}/mod.rs"),
                    dirty: true,
                    symbols: vec![
                        "very_long_function_alpha".to_string(),
                        "very_long_function_beta".to_string(),
                        "very_long_function_gamma".to_string(),
                    ],
                })
                .collect(),
            goal: Some("G".repeat(140)),
            next_step: Some("N".repeat(140)),
            recent_facts: vec!["F".repeat(100); 5],
            recent_deadends: vec!["D".repeat(100); 5],
            graph_notes: vec!["K".repeat(90); 5],
            stats: RelayStatsSnapshot {
                total_calls: 99,
                error_count: 1,
                windows_heals: 2,
            },
            verify_cmd: "cargo test".to_string(),
            markdown_chars: 0,
        };
        let md = render_relay_markdown(&payload);
        assert!(md.contains("Verify: `cargo test`"));
        assert!(
            md.chars().count() <= RELAY_MD_MAX_CHARS,
            "markdown exceeded cap: {}",
            md.chars().count()
        );
    }

    #[test]
    fn relay_rejects_parent_traversal() {
        let dir = tempfile::tempdir().unwrap();
        let err = pack_relay(dir.path(), "../escape.md").unwrap_err();
        assert!(err.contains(".."));
        let err_dir = validate_safe_path(Path::new("../outside"), "--dir").unwrap_err();
        assert!(err_dir.contains(".."));
    }

    #[test]
    fn relay_resume_formats_all_targets() {
        let md = "# AP Relay\n- Verify: `cargo test`";
        assert!(render_resume_snippet(RelayTarget::Codex, md).contains("<INSTRUCTIONS>"));
        assert!(render_resume_snippet(RelayTarget::Claude, md).contains("<handoff"));
        assert!(render_resume_snippet(RelayTarget::Antigravity, md).contains("Antigravity"));
        assert!(render_resume_snippet(RelayTarget::Pi, md).contains("Pi Session Relay"));
        assert!(render_resume_snippet(RelayTarget::Opencode, md).contains("OpenCode"));
        assert_eq!(render_resume_snippet(RelayTarget::Clipboard, md), md);
    }

    #[cfg(unix)]
    #[test]
    fn relay_allows_ancestor_symlink_and_blocks_internal_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        let real_parent = tmp.path().join("real_parent");
        let ws = real_parent.join("workspace");
        fs::create_dir_all(&ws).unwrap();
        let alias_parent = tmp.path().join("alias_parent");
        std::os::unix::fs::symlink(&real_parent, &alias_parent).unwrap();

        let alias_ws = alias_parent.join("workspace");
        let (md_path, json_path, _payload, _md) = pack_relay(&alias_ws, ".ap/RELAY.md").unwrap();
        assert!(md_path.is_file());
        assert!(json_path.is_file());

        let sym_ws = tmp.path().join("sym_internal");
        fs::create_dir_all(&sym_ws).unwrap();
        let outside = tmp.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, sym_ws.join(".ap")).unwrap();
        let err = pack_relay(&sym_ws, ".ap/RELAY.md").unwrap_err();
        assert!(
            err.contains("symlink"),
            "expected symlink error, got: {err}"
        );
    }
}
