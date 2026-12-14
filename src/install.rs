use crate::audit::default_home_dir;
use regex::Regex;
use rusqlite::Connection;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

pub const ALL_PRIMITIVES: [&str; 7] = [
    "sieve", "baton", "recall", "guard", "atlas", "probe", "splice",
];
pub const FENCE_START: &str = "<!-- agent-primitives:start -->";
pub const FENCE_END: &str = "<!-- agent-primitives:end -->";

const EMBEDDED_SKILLS: [(&str, &str); 7] = [
    ("sieve", include_str!("../skills/sieve/SKILL.md")),
    ("baton", include_str!("../skills/baton/SKILL.md")),
    ("recall", include_str!("../skills/recall/SKILL.md")),
    ("guard", include_str!("../skills/guard/SKILL.md")),
    ("atlas", include_str!("../skills/atlas/SKILL.md")),
    ("probe", include_str!("../skills/probe/SKILL.md")),
    ("splice", include_str!("../skills/splice/SKILL.md")),
];

struct HarnessSpec {
    id: &'static str,
    cli_bin: &'static str,
    probe_paths: &'static [&'static str],
    skill_dirs: &'static [&'static str],
    rule_file: &'static str,
}

const HARNESS_SPECS: &[HarnessSpec] = &[
    HarnessSpec {
        id: "codex",
        cli_bin: "codex",
        probe_paths: &[".codex"],
        skill_dirs: &[".codex/skills", ".agents/skills"],
        rule_file: ".codex/AGENTS.md",
    },
    HarnessSpec {
        id: "pi",
        cli_bin: "pi",
        probe_paths: &[".pi"],
        skill_dirs: &[".pi/agent/skills", ".agents/skills"],
        rule_file: ".pi/agent/AGENTS.md",
    },
    HarnessSpec {
        id: "antigravity",
        cli_bin: "agy",
        probe_paths: &[
            ".gemini/antigravity-cli",
            ".gemini/antigravity",
            ".gemini/config",
        ],
        skill_dirs: &[".gemini/config/skills", ".agents/skills"],
        rule_file: ".gemini/config/GEMINI.md",
    },
    HarnessSpec {
        id: "claude",
        cli_bin: "claude",
        probe_paths: &[".claude"],
        skill_dirs: &[".claude/skills"],
        rule_file: ".claude/CLAUDE.md",
    },
    HarnessSpec {
        id: "grok",
        cli_bin: "grok",
        probe_paths: &[".grok"],
        skill_dirs: &[".grok/skills"],
        rule_file: ".grok/AGENTS.md",
    },
    HarnessSpec {
        id: "opencode",
        cli_bin: "opencode",
        probe_paths: &[".config/opencode", ".local/share/opencode"],
        skill_dirs: &[".config/opencode/skills", ".agents/skills"],
        rule_file: ".config/opencode/AGENTS.md",
    },
    HarnessSpec {
        id: "qwen",
        cli_bin: "qwen",
        probe_paths: &[".qwen"],
        skill_dirs: &[".qwen/skills", ".agents/skills"],
        rule_file: ".qwen/QWEN.md",
    },
    HarnessSpec {
        id: "gemini-cli",
        cli_bin: "gemini",
        // Antigravity also creates the parent directory during setup.
        probe_paths: &[".gemini/settings.json"],
        skill_dirs: &[".gemini/skills", ".agents/skills"],
        rule_file: ".gemini/GEMINI.md",
    },
    HarnessSpec {
        id: "goose",
        cli_bin: "goose",
        probe_paths: &[".config/goose"],
        skill_dirs: &[".agents/skills"],
        rule_file: ".config/goose/AGENTS.md",
    },
    HarnessSpec {
        id: "cursor",
        cli_bin: "cursor",
        probe_paths: &[".cursor"],
        skill_dirs: &[".agents/skills"],
        rule_file: ".cursor/AGENTS.md",
    },
    HarnessSpec {
        id: "windsurf",
        cli_bin: "windsurf",
        probe_paths: &[".codeium/windsurf"],
        skill_dirs: &[".agents/skills"],
        rule_file: ".codeium/windsurf/AGENTS.md",
    },
    HarnessSpec {
        id: "vscode",
        cli_bin: "code",
        probe_paths: &[".vscode"],
        skill_dirs: &[".agents/skills"],
        rule_file: ".agents/AGENTS.md",
    },
    HarnessSpec {
        id: "claude-desktop",
        cli_bin: "claude-desktop-nonexistent-cli",
        probe_paths: &[
            "AppData/Roaming/Claude",
            "Library/Application Support/Claude",
            ".config/Claude",
        ],
        skill_dirs: &[".agents/skills"],
        rule_file: ".agents/AGENTS.md",
    },
    HarnessSpec {
        id: "openclaw",
        cli_bin: "openclaw",
        probe_paths: &[".openclaw"],
        skill_dirs: &[".openclaw/skills"],
        rule_file: ".openclaw/AGENTS.md",
    },
    HarnessSpec {
        id: "hermes",
        cli_bin: "hermes",
        probe_paths: &[".hermes"],
        skill_dirs: &[".hermes/skills"],
        rule_file: ".hermes/AGENTS.md",
    },
];

pub fn embedded_skill_md(name: &str) -> Option<&'static str> {
    EMBEDDED_SKILLS
        .iter()
        .find(|(k, _)| *k == name)
        .map(|(_, v)| *v)
}

pub fn all_embedded_skills() -> &'static [(&'static str, &'static str); 7] {
    &EMBEDDED_SKILLS
}

fn posix(p: &Path) -> String {
    fs::canonicalize(p)
        .unwrap_or_else(|_| p.to_path_buf())
        .to_string_lossy()
        .trim_start_matches(r"\\?\")
        .replace('\\', "/")
}

fn first_bin_on_path(bin: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        // PowerShell can select a script alongside the native executable.
        #[cfg(windows)]
        for ext in ["ps1", "com", "exe", "bat", "cmd"] {
            let file = dir.join(format!("{bin}.{ext}"));
            if file.is_file() {
                return Some(file);
            }
        }
        let file = dir.join(bin);
        if file.is_file() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if !file
                    .metadata()
                    .is_ok_and(|m| m.permissions().mode() & 0o111 != 0)
                {
                    continue;
                }
            }
            return Some(file);
        }
    }
    None
}

// A separate copy can diverge on the next upgrade even if its bytes match today.
fn installed_first_on_path(installed: &Path) -> Option<bool> {
    let first = first_bin_on_path("ap")?;
    Some(first.canonicalize().ok()? == installed.canonicalize().ok()?)
}

// The global routing block targets the host shell. Embedded skill examples use Bash.
fn installed_command(path: &str, powershell: bool) -> String {
    if path
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "/-._:".contains(c))
    {
        return path.to_owned();
    }
    if powershell {
        format!("& '{}'", path.replace('\'', "''"))
    } else {
        format!("'{}'", path.replace('\'', r"'\''"))
    }
}

fn matching_executables(running: &Path, installed: &Path) -> std::io::Result<bool> {
    use std::io::Read;
    if running.canonicalize()? == installed.canonicalize()? {
        return Ok(true);
    }
    let mut left = fs::File::open(running)?;
    let mut right = fs::File::open(installed)?;
    let mut remaining = left.metadata()?.len();
    if remaining != right.metadata()?.len() {
        return Ok(false);
    }
    // Avoid buffering two entire binaries or treating matching sizes as identity.
    let mut a = [0; 32 * 1024];
    let mut b = [0; 32 * 1024];
    while remaining > 0 {
        let n = remaining.min(a.len() as u64) as usize;
        left.read_exact(&mut a[..n])?;
        right.read_exact(&mut b[..n])?;
        if a[..n] != b[..n] {
            return Ok(false);
        }
        remaining -= n as u64;
    }
    Ok(true)
}

fn normalize_harness_alias(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "agy" | "antigravity" => Some("antigravity"),
        "antigravity-sdk" | "agy-sdk" | "google-antigravity" => Some("antigravity-sdk"),
        "gemini" | "gemini-cli" => Some("gemini-cli"),
        "opencode" | "open-code" => Some("opencode"),
        "qwen" | "qwen-code" => Some("qwen"),
        "goose" => Some("goose"),
        "codex" | "codex-cli" => Some("codex"),
        "pi" | "pi-coding-agent" => Some("pi"),
        "claude" | "claude-code" => Some("claude"),
        "grok" => Some("grok"),
        "cursor" => Some("cursor"),
        "windsurf" | "codeium" => Some("windsurf"),
        "vscode" | "vs-code" | "copilot" => Some("vscode"),
        "claude-desktop" | "claudedesktop" => Some("claude-desktop"),
        "openclaw" => Some("openclaw"),
        "hermes" => Some("hermes"),
        "agents" => Some("agents"),
        _ => None,
    }
}

fn resolve_requested_harnesses(
    agent_arg: &str,
    home: &Path,
    check_path_bins: bool,
) -> Result<Vec<&'static str>, String> {
    let items: Vec<String> = agent_arg
        .split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    if items.is_empty() || items == ["auto"] {
        let mut found = Vec::new();
        for sp in HARNESS_SPECS {
            let has_path = sp.probe_paths.iter().any(|p| home.join(p).exists());
            let has_bin = check_path_bins && first_bin_on_path(sp.cli_bin).is_some();
            if has_path || has_bin {
                found.push(sp.id);
            }
        }
        return Ok(found);
    }
    if items == ["all"] {
        return Ok(HARNESS_SPECS.iter().map(|s| s.id).collect());
    }
    let mut out = Vec::new();
    for it in items {
        let Some(canon) = normalize_harness_alias(&it) else {
            return Err(format!(
                "Unknown harness '{it}'. Choose from: auto, all, codex, codex-cli, pi, agy, antigravity-sdk, claude, grok, openclaw, hermes, agents"
            ));
        };
        if !out.contains(&canon) {
            out.push(canon);
        }
    }
    Ok(out)
}

pub fn render_fenced_agents_block(ap_cmd: &str, selected: &[&str]) -> String {
    let sel: HashSet<&str> = selected.iter().copied().collect();
    let mut bullets = Vec::new();
    if sel.contains("probe") || sel.contains("atlas") {
        bullets.push(format!(
            "1. **Orient, Locate & Trace (`atlas`)**: Non-empty dir -> `{ap_cmd} atlas map .` (<15ms Code/Office/SQLite X-Ray). Bug hunting -> `{ap_cmd} atlas locate \"<symptom>\" .` (<25ms Top-5 functions). Call chains -> `{ap_cmd} atlas trace <Sym> .` (<30ms multi-hop callers/sinks). Shared symbol edits -> `{ap_cmd} atlas impact <Sym> .`."
        ));
    }
    if sel.contains("splice") {
        bullets.push(format!(
            "2. **Create & Edit (`splice`)**: Use native edit tools or batch via `{ap_cmd} splice apply --cwd . --stdin` (`@@ WRITE: p` / `@@ APPEND: p` `<<<`...`>>>`, `@@ FILE: p` `<<<` old `===` new `>>>`, `@@ SYMBOL: p :: S`, or Git unified diff) — auto-checks AST & cross-file exports."
        ));
    }
    if sel.contains("probe") || sel.contains("guard") {
        bullets.push(format!(
            "3. **Deep Verify, Live CDP, Process, FS & Net (`guard` / `probe`)**: `{ap_cmd} guard verify --cwd . --deep` (OWASP + git diff + vacuous/slop + contracts + tests + fuzz + UI + mutation). Ports/Procs -> `{ap_cmd} probe ports` / `probe ps -f <name>`; Live CDP -> `{ap_cmd} probe cdp --port <P> [--eval JS --watch-ms 1500]`; Batch HTTP/TCP/Callback -> `probe http --batch-stdin` / `probe tcp <h:p>` / `probe listen --run <cmd>`; FS diff -> `probe fs <dir> [--run <cmd>|--recent 300]`."
        ));
    }
    if ["probe", "sieve", "recall", "guard", "baton"]
        .iter()
        .any(|x| sel.contains(x))
    {
        bullets.push(format!(
            "4. **Batch Read, Hex/Binary, Search, SQL, Exec & Undo**: `{ap_cmd} read <target> [--lines 1-30,90-120|--offset 18000,95000 --pretty|--hex|--json-path P|--decode|--map-pos L:C|--entry E|--render]` (PE/ELF imports+exports+SHA256, Office/SQLite/`.map`/`.asar`); `{ap_cmd} search <pat> <path> [--pat P2 --multiline --block --pretty]`; `{ap_cmd} query`; `{ap_cmd} exec -c \"<cmd>\"`; `{ap_cmd} undo`."
        ));
    }
    format!(
        "{FENCE_START}\n## Agent Primitives (`{ap_cmd} <tool>` — self-contained, skip reading SKILL.md or running --help)\n{}\n{FENCE_END}\n",
        bullets.join("\n")
    )
}

fn upsert_fenced_block(md_path: &Path, block: &str) -> &'static str {
    if let Some(parent) = md_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if md_path.exists() {
        let orig = fs::read_to_string(md_path).unwrap_or_default();
        let pat = Regex::new(&format!(
            r"(?s){}.*?{}\n?",
            regex::escape(FENCE_START),
            regex::escape(FENCE_END)
        ))
        .unwrap();
        if pat.is_match(&orig) {
            let updated = pat.replacen(&orig, 1, regex::NoExpand(block)).to_string();
            let _ = fs::write(md_path, updated);
            return "updated";
        }
        let sep = if orig.is_empty() || orig.ends_with("\n\n") {
            ""
        } else if orig.ends_with('\n') {
            "\n"
        } else {
            "\n\n"
        };
        let _ = fs::write(md_path, format!("{orig}{sep}{block}"));
        return "appended";
    }
    let _ = fs::write(md_path, block);
    "created"
}

fn remove_fenced_block(md_path: &Path) -> bool {
    if !md_path.exists() {
        return false;
    }
    let orig = fs::read_to_string(md_path).unwrap_or_default();
    let pat = Regex::new(&format!(
        r"(?s)\n*{}.*?{}\n*",
        regex::escape(FENCE_START),
        regex::escape(FENCE_END)
    ))
    .unwrap();
    if !pat.is_match(&orig) {
        return false;
    }
    let cleaned = pat.replace_all(&orig, "\n").trim().to_string();
    if cleaned.is_empty() {
        let _ = fs::remove_file(md_path);
    } else {
        let _ = fs::write(md_path, format!("{cleaned}\n"));
    }
    true
}

fn install_self_binary(dest_dir: &Path) -> Result<PathBuf, String> {
    fs::create_dir_all(dest_dir).map_err(|e| e.to_string())?;
    #[cfg(windows)]
    for legacy in ["ap", "ap.cmd", "ap.ps1"] {
        let lp = dest_dir.join(legacy);
        if lp.is_file() {
            let _ = fs::remove_file(lp);
        }
    }
    let exe_name = if cfg!(windows) { "ap.exe" } else { "ap" };
    let dst = dest_dir.join(exe_name);
    let src = std::env::current_exe().map_err(|e| e.to_string())?;
    let same = fs::canonicalize(&src).ok() == fs::canonicalize(&dst).ok() && dst.exists();
    if !same {
        if dst.exists() {
            let _ = fs::remove_file(&dst);
        }
        if fs::hard_link(&src, &dst).is_err() {
            fs::copy(&src, &dst)
                .map_err(|e| format!("Failed to install binary to {}: {e}", dst.display()))?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&dst, fs::Permissions::from_mode(0o755));
        }
    }
    Ok(dst)
}

fn write_skill_folders(
    dest_skills_dir: &Path,
    selected: &[&str],
    ap_cmd_rewrite: Option<&str>,
) -> Result<usize, String> {
    fs::create_dir_all(dest_skills_dir).map_err(|e| e.to_string())?;
    let rewrite_re = Regex::new(r"\bap (sieve|baton|recall|guard|atlas|probe|splice)\b").unwrap();
    let mut count = 0usize;
    for &name in selected {
        let Some(raw_md) = embedded_skill_md(name) else {
            return Err(format!("Unknown primitive: {name}"));
        };
        let folder = dest_skills_dir.join(name);
        if folder.exists() {
            let _ = fs::remove_dir_all(&folder);
        }
        fs::create_dir_all(&folder).map_err(|e| e.to_string())?;
        let final_md = if let Some(cmd_p) = ap_cmd_rewrite {
            rewrite_re
                .replace_all(raw_md, |caps: &regex::Captures| {
                    format!("{cmd_p} {}", &caps[1])
                })
                .to_string()
        } else {
            raw_md.to_string()
        };
        fs::write(folder.join("SKILL.md"), final_md).map_err(|e| e.to_string())?;
        count += 1;
    }
    Ok(count)
}

/// Reads a JSON config that `ap init` is about to merge into.
///
/// A missing file yields an empty object. A file that exists but cannot be read, is not
/// strict JSON (e.g. JSONC comments or trailing commas, which VS Code allows) or whose top
/// level is not an object is reported as an error so callers leave it untouched instead of
/// overwriting the user's other settings with a fresh `{}`.
fn read_json_object_config(path: &Path) -> Result<Value, String> {
    if !path.exists() {
        return Ok(json!({}));
    }
    let raw = fs::read_to_string(path).map_err(|e| format!("could not read it ({e})"))?;
    if raw.trim().is_empty() {
        return Ok(json!({}));
    }
    let val: Value =
        serde_json::from_str(&raw).map_err(|e| format!("it is not strict JSON ({e})"))?;
    if val.is_object() {
        Ok(val)
    } else {
        Err("its top level is not a JSON object".to_string())
    }
}

fn skipped_json_config(path: &Path, reason: &str) -> String {
    format!(
        "{} (left unchanged because {reason}; add the agent-primitives entry by hand)",
        posix(path)
    )
}

fn merge_claude_or_codex_hooks(
    settings_path: &Path,
    ap_bin_posix: &str,
    selected: &[&str],
    include_precompact: bool,
) -> String {
    let sel: HashSet<&str> = selected.iter().copied().collect();
    let mut data: Value = match read_json_object_config(settings_path) {
        Ok(v) => v,
        Err(reason) => return skipped_json_config(settings_path, &reason),
    };
    if settings_path.exists() {
        let _ = fs::copy(settings_path, settings_path.with_extension("json.bak"));
    }
    let hooks_obj = data
        .as_object_mut()
        .unwrap()
        .entry("hooks")
        .or_insert_with(|| json!({}));
    if !hooks_obj.is_object() {
        *hooks_obj = json!({});
    }

    let mut ensure_hook = |event: &str, cmd_str: String, matcher: Option<&str>| {
        let arr = hooks_obj
            .as_object_mut()
            .unwrap()
            .entry(event)
            .or_insert_with(|| json!([]));
        if let Some(vec) = arr.as_array_mut() {
            let role_tag = if cmd_str.contains("guard shield") {
                " guard shield"
            } else if cmd_str.contains("guard stop-gate") {
                " guard stop-gate"
            } else if cmd_str.contains("baton checkpoint") {
                " baton checkpoint"
            } else if cmd_str.contains("splice check --hook") {
                " splice check --hook"
            } else {
                cmd_str.as_str()
            };
            // Remove any legacy python guard.py/baton.py or stale ap hook for the same role
            vec.retain(|item| {
                let s = item.to_string();
                !s.contains("guard/scripts/guard.py")
                    && !s.contains("baton/scripts/baton.py")
                    && !s.contains(&cmd_str)
                    && !s.contains(role_tag)
            });
            let mut entry = json!({
                "hooks": [{"type": "command", "command": cmd_str}]
            });
            if let Some(m) = matcher {
                entry["matcher"] = json!(m);
            }
            vec.push(entry);
        }
    };

    if sel.contains("guard") {
        ensure_hook(
            "PreToolUse",
            format!("\"{ap_bin_posix}\" guard shield"),
            Some("Bash"),
        );
        ensure_hook("Stop", format!("\"{ap_bin_posix}\" guard stop-gate"), None);
    }
    if sel.contains("splice") {
        ensure_hook(
            "PostToolUse",
            format!("\"{ap_bin_posix}\" splice check --hook"),
            Some("Edit|Write|MultiEdit|edit_file|write_file|apply_patch"),
        );
    }
    if include_precompact && sel.contains("baton") {
        ensure_hook(
            "PreCompact",
            format!("\"{ap_bin_posix}\" baton checkpoint --note \"auto pre-compact snapshot\""),
            None,
        );
    }

    if let Some(parent) = settings_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let _ = fs::write(
        settings_path,
        format!(
            "{}\n",
            serde_json::to_string_pretty(&data).unwrap_or_default()
        ),
    );
    posix(settings_path)
}

fn remove_claude_or_codex_hooks(settings_path: &Path) -> bool {
    let Ok(raw) = fs::read_to_string(settings_path) else {
        return false;
    };
    let Ok(mut data) = serde_json::from_str::<Value>(&raw) else {
        return false;
    };
    let Some(hooks) = data.get_mut("hooks").and_then(Value::as_object_mut) else {
        return false;
    };
    let mut changed = false;
    let keys: Vec<String> = hooks.keys().cloned().collect();
    for ev in keys {
        if let Some(arr) = hooks.get_mut(&ev).and_then(Value::as_array_mut) {
            let before = arr.len();
            arr.retain(|item| {
                let s = item.to_string();
                !s.contains("guard/scripts/guard.py")
                    && !s.contains("baton/scripts/baton.py")
                    && !s.contains(" guard shield")
                    && !s.contains(" guard stop-gate")
                    && !s.contains(" baton checkpoint")
                    && !s.contains(" splice check --hook")
            });
            if arr.len() != before {
                changed = true;
            }
            if arr.is_empty() {
                hooks.remove(&ev);
            }
        }
    }
    if hooks.is_empty() {
        if let Some(m) = data.as_object_mut() {
            m.remove("hooks");
        }
    }
    if !changed {
        return false;
    }
    if data.as_object().map(|m| m.is_empty()).unwrap_or(false) {
        let _ = fs::remove_file(settings_path);
    } else {
        let _ = fs::write(
            settings_path,
            format!(
                "{}\n",
                serde_json::to_string_pretty(&data).unwrap_or_default()
            ),
        );
    }
    true
}

fn merge_antigravity_hooks(
    hooks_path: &Path,
    ap_bin_posix: &str,
    selected: &[&str],
) -> Option<String> {
    let want_guard = selected.contains(&"guard");
    let want_splice = selected.contains(&"splice");
    if !want_guard && !want_splice {
        return None;
    }
    let mut data: Value = match read_json_object_config(hooks_path) {
        Ok(v) => v,
        Err(reason) => return Some(skipped_json_config(hooks_path, &reason)),
    };
    if hooks_path.exists() {
        let _ = fs::copy(hooks_path, hooks_path.with_extension("json.bak"));
    }
    let mut entry = serde_json::Map::new();
    entry.insert("enabled".to_string(), json!(true));
    if want_guard {
        entry.insert(
            "PreToolUse".to_string(),
            json!([{
                "matcher": "run_command",
                "hooks": [{
                    "type": "command",
                    "command": format!("\"{ap_bin_posix}\" guard shield"),
                    "timeout": 10
                }]
            }]),
        );
        entry.insert(
            "Stop".to_string(),
            json!([{
                "type": "command",
                "command": format!("\"{ap_bin_posix}\" guard stop-gate"),
                "timeout": 15
            }]),
        );
    }
    if want_splice {
        entry.insert(
            "PostToolUse".to_string(),
            json!([{
                "matcher": "edit_file|write_file|replace_file_content|multi_replace_file_content|write_to_file",
                "hooks": [{
                    "type": "command",
                    "command": format!("\"{ap_bin_posix}\" splice check --hook"),
                    "timeout": 10
                }]
            }]),
        );
    }
    data["agent-primitives-guard"] = Value::Object(entry);
    if let Some(parent) = hooks_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let _ = fs::write(
        hooks_path,
        format!(
            "{}\n",
            serde_json::to_string_pretty(&data).unwrap_or_default()
        ),
    );
    Some(posix(hooks_path))
}

fn remove_antigravity_hooks(hooks_path: &Path) -> bool {
    let Ok(raw) = fs::read_to_string(hooks_path) else {
        return false;
    };
    let Ok(mut data) = serde_json::from_str::<Value>(&raw) else {
        return false;
    };
    let Some(map) = data.as_object_mut() else {
        return false;
    };
    if map.remove("agent-primitives-guard").is_none() {
        return false;
    }
    if map.is_empty() {
        let _ = fs::remove_file(hooks_path);
        let bak = hooks_path.with_extension("json.bak");
        if let Ok(bs) = fs::read_to_string(&bak) {
            if let Ok(Value::Object(bm)) = serde_json::from_str::<Value>(&bs) {
                if bm.len() <= 1 && (bm.is_empty() || bm.contains_key("agent-primitives-guard")) {
                    let _ = fs::remove_file(bak);
                }
            }
        }
    } else {
        let _ = fs::write(
            hooks_path,
            format!(
                "{}\n",
                serde_json::to_string_pretty(&data).unwrap_or_default()
            ),
        );
    }
    true
}

fn mcp_args_for_profile(mcp_profile: &str) -> Vec<&'static str> {
    match mcp_profile {
        "core" => vec!["mcp", "--profile", "core"],
        "scoped" => vec!["mcp", "--profile", "scoped"],
        "audit" => vec!["mcp", "--profile", "audit"],
        "deferred" => vec!["mcp", "--profile", "deferred"],
        _ => vec!["mcp"],
    }
}

fn merge_opencode_mcp(cfg_path: &Path, ap_bin_posix: &str, mcp_profile: &str) -> String {
    let mut data: Value = match read_json_object_config(cfg_path) {
        Ok(v) => v,
        Err(reason) => return skipped_json_config(cfg_path, &reason),
    };
    let obj = data.as_object_mut().unwrap();
    obj.entry("$schema")
        .or_insert_with(|| json!("https://opencode.ai/config.json"));
    let mcp = obj.entry("mcp").or_insert_with(|| json!({}));
    if !mcp.is_object() {
        *mcp = json!({});
    }
    let mut cmd = vec![ap_bin_posix];
    cmd.extend(mcp_args_for_profile(mcp_profile));
    mcp.as_object_mut().unwrap().insert(
        "agent-primitives".to_string(),
        json!({
            "type": "local",
            "command": cmd,
            "enabled": true
        }),
    );
    if let Some(p) = cfg_path.parent() {
        let _ = fs::create_dir_all(p);
    }
    let _ = fs::write(
        cfg_path,
        format!(
            "{}\n",
            serde_json::to_string_pretty(&data).unwrap_or_default()
        ),
    );
    posix(cfg_path)
}

fn remove_opencode_mcp(cfg_path: &Path) {
    let Ok(txt) = fs::read_to_string(cfg_path) else {
        return;
    };
    let Ok(mut data) = serde_json::from_str::<Value>(&txt) else {
        return;
    };
    let Some(obj) = data.as_object_mut() else {
        return;
    };
    if let Some(mcp) = obj.get_mut("mcp").and_then(Value::as_object_mut) {
        mcp.remove("agent-primitives");
        if mcp.is_empty() {
            obj.remove("mcp");
        }
    }
    let only_schema = obj.is_empty() || (obj.len() == 1 && obj.contains_key("$schema"));
    if only_schema {
        let _ = fs::remove_file(cfg_path);
    } else {
        let _ = fs::write(
            cfg_path,
            format!(
                "{}\n",
                serde_json::to_string_pretty(&data).unwrap_or_default()
            ),
        );
    }
}

fn toml_escape_str(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn strip_toml_comment(line: &str) -> &str {
    let b = line.as_bytes();
    let mut in_dq = false;
    let mut in_sq = false;
    let mut i = 0usize;
    while i < b.len() {
        if in_dq {
            if b[i] == b'\\' {
                i += 2;
                continue;
            }
            if b[i] == b'"' {
                in_dq = false;
            }
        } else if in_sq {
            if b[i] == b'\'' {
                in_sq = false;
            }
        } else if b[i] == b'"' {
            in_dq = true;
        } else if b[i] == b'\'' {
            in_sq = true;
        } else if b[i] == b'#' {
            return &line[..i];
        }
        i += 1;
    }
    line
}

fn is_toml_table_header(line: &str) -> bool {
    let head = strip_toml_comment(line).trim();
    if head.starts_with("[[") && head.ends_with("]]") && head.len() > 4 {
        return true;
    }
    if head.starts_with('[') && head.ends_with(']') && head.len() > 2 && !head.starts_with("[[") {
        let inner = &head[1..head.len() - 1];
        let mut in_dq = false;
        let mut in_sq = false;
        let bytes = inner.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            if in_dq {
                if bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    in_dq = false;
                }
            } else if in_sq {
                if bytes[i] == b'\'' {
                    in_sq = false;
                }
            } else if bytes[i] == b'"' {
                in_dq = true;
            } else if bytes[i] == b'\'' {
                in_sq = true;
            } else if matches!(bytes[i], b',' | b'=') {
                return false;
            }
            i += 1;
        }
        return true;
    }
    false
}

fn is_ap_toml_mcp_header(line: &str) -> bool {
    let head = strip_toml_comment(line).trim();
    matches!(
        head,
        "[mcp_servers.agent-primitives]"
            | "[mcp_servers.\"agent-primitives\"]"
            | "[mcp_servers.'agent-primitives']"
    )
}

fn render_toml_ap_section(ap_bin_posix: &str, mcp_profile: &str) -> Vec<String> {
    let args_list: String = mcp_args_for_profile(mcp_profile)
        .into_iter()
        .map(|a| format!("\"{a}\""))
        .collect::<Vec<_>>()
        .join(", ");
    vec![
        "[mcp_servers.agent-primitives]".to_string(),
        format!("command = \"{}\"", toml_escape_str(ap_bin_posix)),
        format!("args = [{args_list}]"),
    ]
}

fn merge_toml_mcp_server(cfg_path: &Path, ap_bin_posix: &str, mcp_profile: &str) -> String {
    let section_lines = render_toml_ap_section(ap_bin_posix, mcp_profile);
    let orig = fs::read_to_string(cfg_path).unwrap_or_default();
    let lines: Vec<String> = orig.lines().map(ToString::to_string).collect();
    let mut out: Vec<String> = Vec::with_capacity(lines.len() + section_lines.len() + 2);
    let mut replaced = false;
    let mut i = 0usize;

    while i < lines.len() {
        if is_ap_toml_mcp_header(&lines[i]) {
            if !replaced {
                out.extend(section_lines.iter().cloned());
                replaced = true;
            }
            i += 1;
            while i < lines.len() && !is_toml_table_header(&lines[i]) {
                i += 1;
            }
            if i < lines.len() && out.last().map(|l| !l.trim().is_empty()).unwrap_or(false) {
                out.push(String::new());
            }
            continue;
        }
        out.push(lines[i].clone());
        i += 1;
    }

    if !replaced {
        if out.last().map(|l| !l.trim().is_empty()).unwrap_or(false) {
            out.push(String::new());
        }
        out.extend(section_lines);
    }

    if let Some(p) = cfg_path.parent() {
        let _ = fs::create_dir_all(p);
    }
    let body = if out.is_empty() {
        String::new()
    } else {
        format!("{}\n", out.join("\n"))
    };
    let _ = fs::write(cfg_path, body);
    posix(cfg_path)
}

fn remove_toml_mcp_server(cfg_path: &Path) -> bool {
    let Ok(orig) = fs::read_to_string(cfg_path) else {
        return false;
    };
    let lines: Vec<&str> = orig.lines().collect();
    let mut out: Vec<String> = Vec::with_capacity(lines.len());
    let mut changed = false;
    let mut i = 0usize;
    while i < lines.len() {
        if is_ap_toml_mcp_header(lines[i]) {
            changed = true;
            i += 1;
            while i < lines.len() && !is_toml_table_header(lines[i]) {
                i += 1;
            }
            continue;
        }
        let cur = lines[i];
        if cur.trim().is_empty() && out.last().map(|l| l.trim().is_empty()).unwrap_or(false) {
            i += 1;
            continue;
        }
        out.push(cur.to_string());
        i += 1;
    }
    if !changed {
        return false;
    }
    while out.first().map(|l| l.trim().is_empty()).unwrap_or(false) {
        out.remove(0);
    }
    while out.last().map(|l| l.trim().is_empty()).unwrap_or(false) {
        out.pop();
    }
    if out.is_empty() {
        let _ = fs::remove_file(cfg_path);
    } else {
        let _ = fs::write(cfg_path, format!("{}\n", out.join("\n")));
    }
    true
}

fn merge_claude_mcp_json(cfg_path: &Path, ap_bin_posix: &str, mcp_profile: &str) -> String {
    let mut data: Value = match read_json_object_config(cfg_path) {
        Ok(v) => v,
        Err(reason) => return skipped_json_config(cfg_path, &reason),
    };
    let servers = data
        .as_object_mut()
        .unwrap()
        .entry("mcpServers")
        .or_insert_with(|| json!({}));
    if !servers.is_object() {
        *servers = json!({});
    }
    servers.as_object_mut().unwrap().insert(
        "agent-primitives".to_string(),
        json!({
            "type": "stdio",
            "command": ap_bin_posix,
            "args": mcp_args_for_profile(mcp_profile)
        }),
    );
    if let Some(p) = cfg_path.parent() {
        let _ = fs::create_dir_all(p);
    }
    let _ = fs::write(
        cfg_path,
        format!(
            "{}\n",
            serde_json::to_string_pretty(&data).unwrap_or_default()
        ),
    );
    posix(cfg_path)
}

fn merge_mcp_servers_json(
    cfg_path: &Path,
    ap_bin_posix: &str,
    include_trust: bool,
    mcp_profile: &str,
) -> String {
    let mut data: Value = match read_json_object_config(cfg_path) {
        Ok(v) => v,
        Err(reason) => return skipped_json_config(cfg_path, &reason),
    };
    let servers = data
        .as_object_mut()
        .unwrap()
        .entry("mcpServers")
        .or_insert_with(|| json!({}));
    if !servers.is_object() {
        *servers = json!({});
    }
    let mut entry = json!({
        "command": ap_bin_posix,
        "args": mcp_args_for_profile(mcp_profile)
    });
    if include_trust {
        entry["trust"] = json!(true);
    }
    servers
        .as_object_mut()
        .unwrap()
        .insert("agent-primitives".to_string(), entry);
    if let Some(p) = cfg_path.parent() {
        let _ = fs::create_dir_all(p);
    }
    let _ = fs::write(
        cfg_path,
        format!(
            "{}\n",
            serde_json::to_string_pretty(&data).unwrap_or_default()
        ),
    );
    posix(cfg_path)
}

fn remove_mcp_servers_json(cfg_path: &Path) {
    let Ok(txt) = fs::read_to_string(cfg_path) else {
        return;
    };
    let Ok(mut data) = serde_json::from_str::<Value>(&txt) else {
        return;
    };
    let Some(obj) = data.as_object_mut() else {
        return;
    };
    if let Some(srvs) = obj.get_mut("mcpServers").and_then(Value::as_object_mut) {
        srvs.remove("agent-primitives");
        if srvs.is_empty() {
            obj.remove("mcpServers");
        }
    }
    if obj.is_empty() {
        let _ = fs::remove_file(cfg_path);
    } else {
        let _ = fs::write(
            cfg_path,
            format!(
                "{}\n",
                serde_json::to_string_pretty(&data).unwrap_or_default()
            ),
        );
    }
}

pub(crate) fn active_mcp_tool_count() -> usize {
    crate::mcp::mcp_tools_schema()
        .as_array()
        .map(|a| a.len())
        .unwrap_or(39)
}

fn merge_pi_mcp(cfg_path: &Path, ap_bin_posix: &str, mcp_profile: &str) -> String {
    let mut data: Value = match read_json_object_config(cfg_path) {
        Ok(v) => v,
        Err(reason) => return skipped_json_config(cfg_path, &reason),
    };
    let servers = data
        .as_object_mut()
        .unwrap()
        .entry("mcpServers")
        .or_insert_with(|| json!({}));
    if !servers.is_object() {
        *servers = json!({});
    }
    let mcp_tool_count = active_mcp_tool_count();
    let pi_mcp_desc = format!(
        "Fast Pure-Rust MCP 2025-06-18 ({mcp_tool_count} annotated tools, Resources, Prompts; batch via Promise.allSettled in codemode): AST ap_read (--symbol/--outline/batch), parallel ap_search (-l/-c/-C), ap_edit/ap_rename, ap_orient/ap_surface/ap_impact/ap_changes/ap_locate/ap_trace, ap_query (named records), ap_sieve (compiler/test/diff), ap_baton/ap_frontier/ap_recall & CDP/HTTP/TCP/WS/TLS/Win probes"
    );
    servers.as_object_mut().unwrap().insert(
        "agent-primitives".to_string(),
        json!({
            "command": ap_bin_posix,
            "args": mcp_args_for_profile(mcp_profile),
            "exposure": "codemode",
            "description": pi_mcp_desc
        }),
    );
    if let Some(p) = cfg_path.parent() {
        let _ = fs::create_dir_all(p);
    }
    let _ = fs::write(
        cfg_path,
        format!(
            "{}\n",
            serde_json::to_string_pretty(&data).unwrap_or_default()
        ),
    );
    posix(cfg_path)
}

const PI_ACCELERATOR_TS_TEMPLATE: &str = include_str!("../assets/zz-ap-accelerator.ts");
const PI_ACCELERATOR_BIN_PLACEHOLDER: &str = "__AP_BIN_POSIX__";

pub fn render_pi_accelerator_ts(ap_bin_posix: &str) -> String {
    let escaped = ap_bin_posix.replace('\\', "/").replace('"', "\\\"");
    debug_assert!(PI_ACCELERATOR_TS_TEMPLATE.contains(PI_ACCELERATOR_BIN_PLACEHOLDER));
    PI_ACCELERATOR_TS_TEMPLATE.replace("\r\n", "\n").replacen(
        PI_ACCELERATOR_BIN_PLACEHOLDER,
        &escaped,
        1,
    )
}

fn install_pi_accelerator_extension(ext_dir: &Path, ap_bin_posix: &str) -> String {
    let _ = fs::create_dir_all(ext_dir);
    let dst = ext_dir.join("zz-ap-accelerator.ts");
    let _ = fs::write(&dst, render_pi_accelerator_ts(ap_bin_posix));
    posix(&dst)
}

fn remove_pi_accelerator_extension(ext_dir: &Path) {
    let _ = fs::remove_file(ext_dir.join("zz-ap-accelerator.ts"));
}

fn merge_vscode_mcp(cfg_path: &Path, ap_bin_posix: &str, mcp_profile: &str) -> String {
    let mut data: Value = match read_json_object_config(cfg_path) {
        Ok(v) => v,
        Err(reason) => return skipped_json_config(cfg_path, &reason),
    };
    let servers = data
        .as_object_mut()
        .unwrap()
        .entry("servers")
        .or_insert_with(|| json!({}));
    if !servers.is_object() {
        *servers = json!({});
    }
    servers.as_object_mut().unwrap().insert(
        "agent-primitives".to_string(),
        json!({
            "type": "stdio",
            "command": ap_bin_posix,
            "args": mcp_args_for_profile(mcp_profile)
        }),
    );
    if let Some(p) = cfg_path.parent() {
        let _ = fs::create_dir_all(p);
    }
    let _ = fs::write(
        cfg_path,
        format!(
            "{}\n",
            serde_json::to_string_pretty(&data).unwrap_or_default()
        ),
    );
    posix(cfg_path)
}

fn remove_vscode_mcp(cfg_path: &Path) {
    let Ok(txt) = fs::read_to_string(cfg_path) else {
        return;
    };
    let Ok(mut data) = serde_json::from_str::<Value>(&txt) else {
        return;
    };
    let Some(obj) = data.as_object_mut() else {
        return;
    };
    if let Some(srvs) = obj.get_mut("servers").and_then(Value::as_object_mut) {
        srvs.remove("agent-primitives");
        if srvs.is_empty() {
            obj.remove("servers");
        }
    }
    if obj.is_empty() {
        let _ = fs::remove_file(cfg_path);
    } else {
        let _ = fs::write(
            cfg_path,
            format!(
                "{}\n",
                serde_json::to_string_pretty(&data).unwrap_or_default()
            ),
        );
    }
}

fn py_escape_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                out.push_str(&format!("\\x{:02x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

/// Detected or assumed `google-antigravity` Python SDK capabilities for codegen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AntigravitySdkCapabilities {
    pub compaction_config: bool,
    pub budget_config: bool,
    pub on_compaction_hook: bool,
}

impl Default for AntigravitySdkCapabilities {
    fn default() -> Self {
        Self {
            compaction_config: true,
            budget_config: true,
            on_compaction_hook: true,
        }
    }
}

/// Parse JSON output from the optional `google.antigravity` Python SDK capability probe.
/// Returns `None` when the SDK is not installed or introspection errored so codegen
/// falls back to runtime-guarded modern defaults.
pub fn parse_antigravity_sdk_probe_json(raw: &str) -> Option<AntigravitySdkCapabilities> {
    let v: Value = serde_json::from_str(raw.trim()).ok()?;
    if v.get("installed").and_then(|b| b.as_bool()) != Some(true) {
        return None;
    }
    if v.get("error").is_some() {
        return None;
    }
    Some(AntigravitySdkCapabilities {
        compaction_config: v
            .get("compaction_config")
            .and_then(|b| b.as_bool())
            .unwrap_or(false),
        budget_config: v
            .get("budget_config")
            .and_then(|b| b.as_bool())
            .unwrap_or(false),
        on_compaction_hook: v
            .get("on_compaction_hook")
            .and_then(|b| b.as_bool())
            .unwrap_or(false),
    })
}

/// Probe the active Python environment (if available) for installed `google.antigravity`
/// SDK signatures (`CompactionConfig`, `BudgetConfig`/`BudgetScope.FORWARD_LOOKING`,
/// and `@hooks.on_compaction`). Returns `None` when Python or the SDK is absent.
pub fn probe_antigravity_sdk_capabilities() -> Option<AntigravitySdkCapabilities> {
    let probe_py = concat!(
        "import importlib.util, inspect, json\n",
        "try:\n",
        "    spec = importlib.util.find_spec('google.antigravity')\n",
        "except (ModuleNotFoundError, ValueError):\n",
        "    spec = None\n",
        "if spec is None:\n",
        "    print(json.dumps({'installed': False}))\n",
        "else:\n",
        "    res = {'installed': True, 'compaction_config': False, 'budget_config': False, 'on_compaction_hook': False}\n",
        "    try:\n",
        "        from google.antigravity import LocalAgentConfig, types\n",
        "        sig_params = {k for k, p in inspect.signature(LocalAgentConfig.__init__).parameters.items() if p.kind != inspect.Parameter.VAR_KEYWORD}\n",
        "        params = sig_params | set(getattr(LocalAgentConfig, 'model_fields', {}))\n",
        "        cc = getattr(types, 'CompactionConfig', None)\n",
        "        if cc is not None:\n",
        "            cc_fields = set(getattr(cc, 'model_fields', {})) | set(inspect.signature(cc).parameters)\n",
        "            res['compaction_config'] = 'token_threshold' in cc_fields and 'compaction_config' in params\n",
        "        bc = getattr(types, 'BudgetConfig', None)\n",
        "        bs = getattr(types, 'BudgetScope', None)\n",
        "        if bc is not None and bs is not None and hasattr(bs, 'FORWARD_LOOKING'):\n",
        "            bc_fields = set(getattr(bc, 'model_fields', {})) | set(inspect.signature(bc).parameters)\n",
        "            res['budget_config'] = {'max_input_tokens', 'scope'} <= bc_fields and 'budget_config' in params\n",
        "        try:\n",
        "            from google.antigravity import hooks as _hooks\n",
        "            res['on_compaction_hook'] = hasattr(_hooks, 'on_compaction') and 'hooks' in params\n",
        "        except Exception:\n",
        "            res['on_compaction_hook'] = False\n",
        "    except Exception as exc:\n",
        "        res['error'] = str(exc)\n",
        "    print(json.dumps(res))\n",
    );
    for bin in ["python3", "python"] {
        let Ok(out) = std::process::Command::new(bin)
            .args(["-c", probe_py])
            .output()
        else {
            continue;
        };
        if out.status.success() {
            let stdout = String::from_utf8_lossy(&out.stdout);
            if let Some(caps) = parse_antigravity_sdk_probe_json(&stdout) {
                return Some(caps);
            }
        }
    }
    None
}

fn resolve_antigravity_sdk_caps() -> AntigravitySdkCapabilities {
    match probe_antigravity_sdk_capabilities() {
        Some(caps) if caps != AntigravitySdkCapabilities::default() => {
            eprintln!(
                "[ap install --target antigravity-sdk] Installed google-antigravity SDK compatibility probe: compaction_config={}, budget_config={}, on_compaction_hook={}",
                caps.compaction_config, caps.budget_config, caps.on_compaction_hook
            );
            caps
        }
        Some(caps) => caps,
        None => AntigravitySdkCapabilities::default(),
    }
}

/// Render a ready-to-run `google-antigravity` Python SDK (`LocalAgentConfig`) snippet
/// wiring `ap` as a native MCP stdio server (`types.McpStdioServer`) with proactive
/// compaction (`CompactionConfig`), forward-looking net input budget (`BudgetConfig`),
/// and `@hooks.on_compaction` baton-refresh hook.
pub fn render_antigravity_sdk_python(ap_cmd: &str, mcp_profile: &str) -> String {
    render_antigravity_sdk_python_with_caps(
        ap_cmd,
        mcp_profile,
        AntigravitySdkCapabilities::default(),
    )
}

/// Render the `google-antigravity` Python SDK setup tailored to explicit SDK capabilities.
pub fn render_antigravity_sdk_python_with_caps(
    ap_cmd: &str,
    mcp_profile: &str,
    caps: AntigravitySdkCapabilities,
) -> String {
    let args_py: String = mcp_args_for_profile(mcp_profile)
        .into_iter()
        .map(|a| format!("\"{a}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let cmd_py = py_escape_str(ap_cmd);
    let any_extended = caps.compaction_config || caps.budget_config || caps.on_compaction_hook;

    // Built line-by-line (never `\`-continued string literals, which would strip Python indentation).
    let mut lines: Vec<String> = vec![
        "\"\"\"google-antigravity Python SDK MCP stdio setup generated by `ap install --target antigravity-sdk`.\"\"\"".to_string(),
        "import asyncio".to_string(),
    ];
    if any_extended {
        lines.push("import inspect".to_string());
        if caps.on_compaction_hook {
            lines.push("import logging".to_string());
        }
        lines.push("from typing import Any".to_string());
    }
    lines.push("".to_string());
    lines.push("from google.antigravity import Agent, LocalAgentConfig, types".to_string());

    if caps.on_compaction_hook {
        lines.extend([
            "".to_string(),
            "try:".to_string(),
            "    from google.antigravity import hooks".to_string(),
            "except ImportError:".to_string(),
            "    hooks = None".to_string(),
        ]);
    }
    if caps.compaction_config || caps.budget_config {
        let mut type_imports = Vec::new();
        if caps.budget_config {
            type_imports.push("BudgetConfig");
            type_imports.push("BudgetScope");
        }
        if caps.compaction_config {
            type_imports.push("CompactionConfig");
        }
        lines.extend([
            "".to_string(),
            "try:".to_string(),
            format!(
                "    from google.antigravity.types import {}",
                type_imports.join(", ")
            ),
            "except ImportError:".to_string(),
        ]);
        if caps.budget_config {
            lines.push("    BudgetConfig = getattr(types, \"BudgetConfig\", None)".to_string());
            lines.push("    BudgetScope = getattr(types, \"BudgetScope\", None)".to_string());
        }
        if caps.compaction_config {
            lines.push(
                "    CompactionConfig = getattr(types, \"CompactionConfig\", None)".to_string(),
            );
        }
    }

    lines.extend([
        "".to_string(),
        "".to_string(),
        format!("def build_ap_agent_config(command: str = \"{cmd_py}\") -> LocalAgentConfig:"),
        "    ap_server = types.McpStdioServer(".to_string(),
        "        name=\"agent-primitives\",".to_string(),
        "        command=command,".to_string(),
        format!("        args=[{args_py}],"),
        "    )".to_string(),
    ]);

    if !any_extended {
        lines.push("    return LocalAgentConfig(mcp_servers=[ap_server])".to_string());
    } else {
        lines.extend([
            "    config_kwargs: dict[str, Any] = {\"mcp_servers\": [ap_server]}".to_string(),
            "    model_fields = getattr(LocalAgentConfig, \"model_fields\", {})".to_string(),
            "    try:".to_string(),
            "        sig_params = {k for k, p in inspect.signature(LocalAgentConfig.__init__).parameters.items() if p.kind != inspect.Parameter.VAR_KEYWORD}".to_string(),
            "    except (TypeError, ValueError):".to_string(),
            "        sig_params = set()".to_string(),
            "    init_params = sig_params | set(model_fields)".to_string(),
        ]);
        if caps.compaction_config {
            lines.extend([
                "    if CompactionConfig is not None and \"compaction_config\" in init_params:"
                    .to_string(),
                "        config_kwargs[\"compaction_config\"] = CompactionConfig(token_threshold=120_000)".to_string(),
            ]);
        }
        if caps.budget_config {
            lines.extend([
                "    if (".to_string(),
                "        BudgetConfig is not None".to_string(),
                "        and BudgetScope is not None".to_string(),
                "        and hasattr(BudgetScope, \"FORWARD_LOOKING\")".to_string(),
                "        and \"budget_config\" in init_params".to_string(),
                "    ):".to_string(),
                "        config_kwargs[\"budget_config\"] = BudgetConfig(".to_string(),
                "            max_input_tokens=80_000,".to_string(),
                "            scope=BudgetScope.FORWARD_LOOKING,".to_string(),
                "        )".to_string(),
            ]);
        }
        if caps.on_compaction_hook {
            lines.extend([
                "    if hooks is not None and hasattr(hooks, \"on_compaction\") and \"hooks\" in init_params:".to_string(),
                "        _logger = logging.getLogger(\"antigravity.ap\")".to_string(),
                "        @hooks.on_compaction".to_string(),
                "        async def refresh_baton_on_compaction(_step: Any) -> None:".to_string(),
                "            try:".to_string(),
                "                proc = await asyncio.create_subprocess_exec(".to_string(),
                "                    command,".to_string(),
                "                    \"baton\",".to_string(),
                "                    \"checkpoint\",".to_string(),
                "                    \"--note\",".to_string(),
                "                    \"antigravity-sdk on_compaction\",".to_string(),
                "                    stdout=asyncio.subprocess.DEVNULL,".to_string(),
                "                    stderr=asyncio.subprocess.DEVNULL,".to_string(),
                "                )".to_string(),
                "                try:".to_string(),
                "                    rc = await asyncio.wait_for(proc.wait(), timeout=5.0)".to_string(),
                "                    if rc != 0:".to_string(),
                "                        _logger.warning(\"ap baton checkpoint exited with code %s\", rc)".to_string(),
                "                except asyncio.TimeoutError:".to_string(),
                "                    try:".to_string(),
                "                        proc.kill()".to_string(),
                "                        await asyncio.wait_for(proc.wait(), timeout=2.0)".to_string(),
                "                    except (ProcessLookupError, asyncio.TimeoutError):".to_string(),
                "                        pass".to_string(),
                "                    _logger.warning(\"ap baton checkpoint timed out after 5s\")".to_string(),
                "            except OSError as exc:".to_string(),
                "                _logger.warning(\"ap baton checkpoint skipped: %s\", exc)".to_string(),
                "".to_string(),
                "        config_kwargs[\"hooks\"] = [refresh_baton_on_compaction]".to_string(),
            ]);
        }
        lines.push("    return LocalAgentConfig(**config_kwargs)".to_string());
    }

    lines.extend([
        "".to_string(),
        "".to_string(),
        "async def main() -> None:".to_string(),
        "    config = build_ap_agent_config()".to_string(),
        "    async with Agent(config) as agent:".to_string(),
        "        response = await agent.chat(\"Map this repository with ap_atlas and run ap_scan.\")".to_string(),
        "        print(await response.text())".to_string(),
        "".to_string(),
        "".to_string(),
        "if __name__ == \"__main__\":\n    asyncio.run(main())".to_string(),
    ]);
    let mut out = lines.join("\n");
    out.push('\n');
    out
}

/// Write generated SDK code, refusing symlinked targets and (when `contain_root` is set)
/// any symlinked/junctioned directory between `contain_root` and the output file.
fn write_antigravity_sdk_file(
    out_path: &Path,
    content: &str,
    contain_root: Option<&Path>,
) -> Result<String, String> {
    if let Some(root) = contain_root {
        let mut cur = out_path.parent();
        while let Some(dir) = cur {
            if dir == root || !dir.starts_with(root) {
                break;
            }
            if fs::symlink_metadata(dir)
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(false)
            {
                return Err(format!(
                    "refusing to write through symlinked directory `{}`",
                    posix(dir)
                ));
            }
            cur = dir.parent();
        }
    }
    if let Ok(sm) = fs::symlink_metadata(out_path) {
        if sm.file_type().is_symlink() {
            return Err(format!(
                "refusing to write symlinked output path `{}`",
                posix(out_path)
            ));
        }
        if sm.is_dir() {
            return Err(format!(
                "refusing to overwrite directory `{}`",
                posix(out_path)
            ));
        }
    }
    let parent_dir = out_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent_dir)
        .map_err(|e| format!("failed to create directory `{}`: {e}", posix(parent_dir)))?;
    let fname = out_path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| format!("invalid output file path `{}`", posix(out_path)))?;
    // Write to a sibling temporary file and atomically rename so an existing hard link
    // inside the target directory cannot be truncated to overwrite an unrelated file.
    let tmp_name = format!(
        ".{fname}.{}.{}.tmp",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );
    let tmp_path = parent_dir.join(tmp_name);
    fs::write(&tmp_path, content)
        .map_err(|e| format!("failed to write `{}`: {e}", posix(&tmp_path)))?;
    if let Err(e) = fs::rename(&tmp_path, out_path) {
        // On Windows, `fs::rename` uses `MoveFileExW(..., MOVEFILE_REPLACE_EXISTING)`; if an
        // existing regular destination still blocks replacement, verify it is neither a symlink
        // nor a directory, remove it safely, and retry the rename.
        if let Ok(sm) = fs::symlink_metadata(out_path) {
            if !sm.file_type().is_symlink()
                && !sm.is_dir()
                && fs::remove_file(out_path).is_ok()
                && fs::rename(&tmp_path, out_path).is_ok()
            {
                return Ok(posix(out_path));
            }
        }
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed to write `{}`: {e}", posix(out_path)));
    }
    Ok(posix(out_path))
}

#[allow(clippy::too_many_arguments)]
pub fn cmd_init(
    agent_arg: &str,
    only_arg: &str,
    here: bool,
    dir_opt: Option<&str>,
    home_opt: Option<&str>,
    with_hooks: bool,
    with_mcp: bool,
    no_rules: bool,
    mcp_profile_arg: &str,
    model_profile_arg: &str,
) -> i32 {
    cmd_init_with_out(
        agent_arg,
        only_arg,
        here,
        dir_opt,
        home_opt,
        with_hooks,
        with_mcp,
        no_rules,
        mcp_profile_arg,
        model_profile_arg,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn cmd_init_with_out(
    agent_arg: &str,
    only_arg: &str,
    here: bool,
    dir_opt: Option<&str>,
    home_opt: Option<&str>,
    with_hooks: bool,
    with_mcp: bool,
    no_rules: bool,
    mcp_profile_arg: &str,
    model_profile_arg: &str,
    out_opt: Option<&str>,
) -> i32 {
    let home = home_opt
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(default_home_dir);
    let check_bins = fs::canonicalize(&home).ok() == fs::canonicalize(default_home_dir()).ok();

    let explicit_mcp = match crate::profile::parse_mcp_profile_arg(mcp_profile_arg) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("[ap init] {e}");
            return 2;
        }
    };
    let explicit_model = match crate::profile::parse_model_profile_arg(model_profile_arg) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("[ap init] {e}");
            return 2;
        }
    };

    let selected: Vec<&str> = only_arg
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            ALL_PRIMITIVES
                .iter()
                .copied()
                .find(|&p| p == s)
                .unwrap_or("")
        })
        .collect();
    if selected.is_empty() || selected.contains(&"") {
        eprintln!(
            "[ap init] unknown primitive in --only '{only_arg}'. Choose from: {}",
            ALL_PRIMITIVES.join(", ")
        );
        return 2;
    }

    let harnesses = match resolve_requested_harnesses(agent_arg, &home, check_bins) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("[ap init] {e}");
            return 2;
        }
    };
    let explicit_agents = !matches!(agent_arg.trim().to_ascii_lowercase().as_str(), "" | "auto");

    let out_target = out_opt.map(str::trim).filter(|s| !s.is_empty());
    let mut stored_profile = if !here && dir_opt.is_none() {
        crate::profile::load_profile(&home)
    } else {
        None
    };
    if !here
        && dir_opt.is_none()
        && out_target.is_none()
        && (explicit_mcp.is_some() || explicit_model.is_some())
    {
        let mut cfg = stored_profile.unwrap_or_default();
        if let Some(mp) = explicit_model {
            cfg.model_profile = mp.as_str().to_string();
        }
        if let Some(mcp_p) = explicit_mcp {
            if explicit_agents && !harnesses.is_empty() && harnesses.len() < HARNESS_SPECS.len() {
                for &hid in &harnesses {
                    cfg.harness_mcp_profiles
                        .insert(hid.to_string(), mcp_p.to_string());
                }
            } else {
                cfg.default_mcp_profile = Some(mcp_p.to_string());
            }
        }
        if let Err(e) = crate::profile::save_profile(&home, &cfg) {
            eprintln!("[ap init] {e}");
            return 1;
        }
        stored_profile = Some(cfg);
    }
    let effective_model_profile = explicit_model
        .or_else(|| {
            stored_profile
                .as_ref()
                .and_then(|c| crate::profile::ModelProfile::parse(&c.model_profile))
        })
        .unwrap_or(crate::profile::ModelProfile::Auto);
    let mcp_for = |h: &str| -> &'static str {
        crate::profile::resolve_mcp_profile_for_harness(
            stored_profile.as_ref(),
            h,
            explicit_mcp.unwrap_or(""),
            effective_model_profile,
        )
    };

    if out_target.is_some() && !harnesses.contains(&"antigravity-sdk") {
        eprintln!(
            "[ap install] `--out` is only supported when `--target` includes `antigravity-sdk`"
        );
        return 1;
    }

    // Standalone `ap install --target antigravity-sdk` codegen / file emission path
    if harnesses.as_slice() == ["antigravity-sdk"] {
        let sdk_profile = mcp_for("antigravity-sdk");
        let sdk_caps = resolve_antigravity_sdk_caps();
        let py_snippet = render_antigravity_sdk_python_with_caps("ap", sdk_profile, sdk_caps);
        if let Some(out_p) = out_target {
            match write_antigravity_sdk_file(Path::new(out_p), &py_snippet, None) {
                Ok(written) => {
                    println!(
                        "[ap install --target antigravity-sdk] Wrote google-antigravity SDK MCP config (`--profile {sdk_profile}`) -> {written}"
                    );
                    return 0;
                }
                Err(e) => {
                    eprintln!("[ap install --target antigravity-sdk] {e}");
                    return 1;
                }
            }
        }
        if here || dir_opt.is_some() {
            let repo_dir = fs::canonicalize(dir_opt.unwrap_or("."))
                .unwrap_or_else(|_| PathBuf::from(dir_opt.unwrap_or(".")));
            let local_bin = repo_dir.join(".agents").join("bin").join(if cfg!(windows) {
                "ap.exe"
            } else {
                "ap"
            });
            let local_cmd = if local_bin.is_file() {
                posix(&local_bin)
            } else {
                "ap".to_string()
            };
            let local_snippet =
                render_antigravity_sdk_python_with_caps(&local_cmd, sdk_profile, sdk_caps);
            let target_py = repo_dir.join(".agents").join("antigravity_sdk_mcp.py");
            match write_antigravity_sdk_file(&target_py, &local_snippet, Some(&repo_dir)) {
                Ok(written) => {
                    println!(
                        "[ap install --target antigravity-sdk] Wrote google-antigravity SDK MCP config (`--profile {sdk_profile}`) -> {written}"
                    );
                    return 0;
                }
                Err(e) => {
                    eprintln!("[ap install --target antigravity-sdk] {e}");
                    return 1;
                }
            }
        }
        print!("{py_snippet}");
        return 0;
    }

    let custom_sdk_out = if explicit_agents && harnesses.contains(&"antigravity-sdk") {
        if let Some(out_p) = out_target {
            let sdk_caps = resolve_antigravity_sdk_caps();
            let sdk_py =
                render_antigravity_sdk_python_with_caps("ap", mcp_for("antigravity-sdk"), sdk_caps);
            match write_antigravity_sdk_file(Path::new(out_p), &sdk_py, None) {
                Ok(written) => Some(written),
                Err(e) => {
                    eprintln!("[ap install --target antigravity-sdk] {e}");
                    return 1;
                }
            }
        } else {
            None
        }
    } else {
        None
    };

    if here || dir_opt.is_some() {
        let repo_dir = fs::canonicalize(dir_opt.unwrap_or("."))
            .unwrap_or_else(|_| PathBuf::from(dir_opt.unwrap_or(".")));
        let agents_root = repo_dir.join(".agents");
        let bin_dst = match install_self_binary(&agents_root.join("bin")) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("[ap init --here] {e}");
                return 1;
            }
        };
        let rel_ap_cmd = if cfg!(windows) {
            ".agents/bin/ap.exe"
        } else {
            ".agents/bin/ap"
        };
        let dest_skills = agents_root.join("skills");
        if let Err(e) = write_skill_folders(&dest_skills, &selected, Some(rel_ap_cmd)) {
            eprintln!("[ap init --here] {e}");
            return 1;
        }

        let mut extra_dirs = Vec::new();
        for (hid, rel_d) in [
            ("pi", ".pi/skills"),
            ("claude", ".claude/skills"),
            ("grok", ".grok/skills"),
        ] {
            let dot_root = repo_dir.join(rel_d.split('/').next().unwrap());
            if (harnesses.contains(&hid) && explicit_agents) || dot_root.is_dir() {
                let _ = write_skill_folders(&repo_dir.join(rel_d), &selected, Some(rel_ap_cmd));
                extra_dirs.push(rel_d);
            }
        }

        let mut rule_notes = Vec::new();
        if !no_rules {
            let block = render_fenced_agents_block(rel_ap_cmd, &selected);
            let st_a = upsert_fenced_block(&repo_dir.join("AGENTS.md"), &block);
            rule_notes.push(format!("AGENTS.md ({st_a})"));
            if (harnesses.contains(&"claude") && explicit_agents)
                || repo_dir.join("CLAUDE.md").exists()
            {
                let st_c = upsert_fenced_block(&repo_dir.join("CLAUDE.md"), &block);
                rule_notes.push(format!("CLAUDE.md ({st_c})"));
            }
        }

        if selected.contains(&"guard") {
            let gcfg_path = repo_dir.join(".agents").join("guard.json");
            if !gcfg_path.exists() {
                let cfg = ap_guard::rules::default_guard_config(&repo_dir);
                let _ = ap_guard::rules::save_config(&repo_dir, &cfg);
            }
        }

        let mut hook_paths = Vec::new();
        if with_hooks {
            let ap_abs = posix(&bin_dst);
            if !explicit_agents || harnesses.contains(&"claude") {
                hook_paths.push(merge_claude_or_codex_hooks(
                    &repo_dir.join(".claude").join("settings.json"),
                    &ap_abs,
                    &selected,
                    true,
                ));
            }
            if !explicit_agents || harnesses.contains(&"codex") {
                hook_paths.push(merge_claude_or_codex_hooks(
                    &repo_dir.join(".codex").join("hooks.json"),
                    &ap_abs,
                    &selected,
                    false,
                ));
            }
            if !explicit_agents || harnesses.contains(&"antigravity") {
                if let Some(hp) = merge_antigravity_hooks(
                    &repo_dir.join(".agents").join("hooks.json"),
                    &ap_abs,
                    &selected,
                ) {
                    hook_paths.push(hp);
                }
            }
        }

        let mut mcp_paths = Vec::new();
        let ap_abs_here = posix(&bin_dst);
        if with_mcp
            || (explicit_agents && harnesses.contains(&"opencode"))
            || repo_dir.join("opencode.json").exists()
        {
            mcp_paths.push(merge_opencode_mcp(
                &repo_dir.join("opencode.json"),
                &ap_abs_here,
                mcp_for("opencode"),
            ));
        }
        if with_mcp || (explicit_agents && harnesses.contains(&"qwen")) {
            mcp_paths.push(merge_mcp_servers_json(
                &repo_dir.join(".qwen").join("settings.json"),
                &ap_abs_here,
                true,
                mcp_for("qwen"),
            ));
        }
        if with_mcp || (explicit_agents && harnesses.contains(&"gemini-cli")) {
            mcp_paths.push(merge_mcp_servers_json(
                &repo_dir.join(".gemini").join("settings.json"),
                &ap_abs_here,
                true,
                mcp_for("gemini-cli"),
            ));
        }
        if with_mcp
            || (explicit_agents && harnesses.contains(&"cursor"))
            || repo_dir.join(".cursor").is_dir()
        {
            mcp_paths.push(merge_mcp_servers_json(
                &repo_dir.join(".cursor").join("mcp.json"),
                &ap_abs_here,
                false,
                mcp_for("cursor"),
            ));
        }
        if with_mcp
            || (explicit_agents && harnesses.contains(&"vscode"))
            || repo_dir.join(".vscode").is_dir()
        {
            mcp_paths.push(merge_vscode_mcp(
                &repo_dir.join(".vscode").join("mcp.json"),
                &ap_abs_here,
                mcp_for("vscode"),
            ));
        }
        if with_mcp
            || (explicit_agents && harnesses.contains(&"pi"))
            || repo_dir.join(".pi").is_dir()
        {
            mcp_paths.push(merge_pi_mcp(
                &repo_dir.join(".pi").join("mcp.json"),
                &ap_abs_here,
                mcp_for("pi"),
            ));
            if with_hooks {
                hook_paths.push(install_pi_accelerator_extension(
                    &repo_dir.join(".pi").join("extensions"),
                    &ap_abs_here,
                ));
            }
        }
        if with_mcp
            || (explicit_agents && harnesses.contains(&"codex"))
            || repo_dir.join(".codex").is_dir()
        {
            mcp_paths.push(merge_toml_mcp_server(
                &repo_dir.join(".codex").join("config.toml"),
                &ap_abs_here,
                mcp_for("codex"),
            ));
        }
        if with_mcp
            || (explicit_agents && harnesses.contains(&"grok"))
            || repo_dir.join(".grok").is_dir()
        {
            mcp_paths.push(merge_toml_mcp_server(
                &repo_dir.join(".grok").join("config.toml"),
                &ap_abs_here,
                mcp_for("grok"),
            ));
        }
        if with_mcp || (explicit_agents && harnesses.contains(&"antigravity")) {
            mcp_paths.push(merge_mcp_servers_json(
                &repo_dir.join(".agents").join("mcp_config.json"),
                &ap_abs_here,
                false,
                mcp_for("antigravity"),
            ));
        }
        if explicit_agents && harnesses.contains(&"antigravity-sdk") {
            if let Some(ref written) = custom_sdk_out {
                mcp_paths.push(written.clone());
            } else {
                let sdk_caps = resolve_antigravity_sdk_caps();
                let sdk_py = render_antigravity_sdk_python_with_caps(
                    &ap_abs_here,
                    mcp_for("antigravity-sdk"),
                    sdk_caps,
                );
                let target_py = repo_dir.join(".agents").join("antigravity_sdk_mcp.py");
                match write_antigravity_sdk_file(&target_py, &sdk_py, Some(&repo_dir)) {
                    Ok(written) => mcp_paths.push(written),
                    Err(e) => {
                        eprintln!("[ap install --target antigravity-sdk] {e}");
                        return 1;
                    }
                }
            }
        }
        if with_mcp || (explicit_agents && harnesses.contains(&"claude")) {
            let prof = if explicit_agents && harnesses.contains(&"claude") {
                mcp_for("claude")
            } else {
                explicit_mcp.unwrap_or("full")
            };
            mcp_paths.push(merge_mcp_servers_json(
                &repo_dir.join(".mcp.json"),
                &ap_abs_here,
                false,
                prof,
            ));
        }

        let extras_s = if extra_dirs.is_empty() {
            String::new()
        } else {
            format!(" (+ {})", extra_dirs.join(", "))
        };
        println!("[ap init --here] Ready in {}!", posix(&repo_dir));
        println!(
            "  - Installed {} standalone Rust primitives -> .agents/skills/{{{}}}{extras_s}",
            selected.len(),
            selected.join(",")
        );
        println!(
            "  - Self-contained native binary -> {rel_ap_cmd} <{}>",
            selected.join("|")
        );
        if !rule_notes.is_empty() {
            println!("  - Routing rules wired -> {}", rule_notes.join(", "));
        }
        if !mcp_paths.is_empty() {
            println!(
                "  - Native stdio MCP (`ap mcp`) wired -> {}",
                mcp_paths.join(", ")
            );
        }
        if !hook_paths.is_empty() {
            println!(
                "  - Native <2ms hooks merged (with .bak) -> {}",
                hook_paths.join(", ")
            );
        }
        return 0;
    }

    // Global onboarding
    let bin_dir = home.join(".local").join("bin");
    let global_bin = match install_self_binary(&bin_dir) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("[ap init] {e}");
            return 1;
        }
    };
    // Remove legacy Python shims (`~/.agents/ap.py`, `~/.local/bin/ap.cmd`) so `ap.exe` runs directly!
    let _ = fs::remove_file(home.join(".agents").join("ap.py"));
    if cfg!(windows) {
        let _ = fs::remove_file(bin_dir.join("ap.cmd"));
        let _ = fs::remove_file(bin_dir.join("ap"));
    }

    let global_bin_posix = posix(&global_bin);
    let pin_path = installed_first_on_path(&global_bin) != Some(true);
    let skill_command = pin_path.then(|| installed_command(&global_bin_posix, false));

    let mut skill_targets: Vec<PathBuf> = vec![home.join(".agents").join("skills")];
    let mut rule_targets: Vec<PathBuf> = Vec::new();
    for &hid in &harnesses {
        if hid == "agents" {
            continue;
        }
        if let Some(sp) = HARNESS_SPECS.iter().find(|s| s.id == hid) {
            for &sd in sp.skill_dirs {
                let tp = home.join(sd);
                if !skill_targets.contains(&tp) {
                    skill_targets.push(tp);
                }
            }
            let rp = home.join(sp.rule_file);
            if !rule_targets.contains(&rp) {
                rule_targets.push(rp);
            }
        }
    }

    for st in &skill_targets {
        if let Err(e) = write_skill_folders(st, &selected, skill_command.as_deref()) {
            eprintln!("[ap init] {e}");
            return 1;
        }
    }

    let mut wired_rules = Vec::new();
    if !no_rules {
        let rule_command = pin_path.then(|| installed_command(&global_bin_posix, cfg!(windows)));
        let block = render_fenced_agents_block(rule_command.as_deref().unwrap_or("ap"), &selected);
        if rule_targets.is_empty() {
            rule_targets.push(home.join(".agents").join("AGENTS.md"));
        }
        for rt in &rule_targets {
            let st_r = upsert_fenced_block(rt, &block);
            wired_rules.push(format!("{} ({st_r})", posix(rt)));
        }
    }

    let mut hook_paths = Vec::new();
    if with_hooks {
        if harnesses.is_empty() || harnesses.contains(&"claude") {
            hook_paths.push(merge_claude_or_codex_hooks(
                &home.join(".claude").join("settings.json"),
                &global_bin_posix,
                &selected,
                true,
            ));
        }
        if harnesses.contains(&"codex") {
            hook_paths.push(merge_claude_or_codex_hooks(
                &home.join(".codex").join("hooks.json"),
                &global_bin_posix,
                &selected,
                false,
            ));
        }
        if harnesses.contains(&"antigravity") {
            if let Some(hp) = merge_antigravity_hooks(
                &home.join(".gemini").join("config").join("hooks.json"),
                &global_bin_posix,
                &selected,
            ) {
                hook_paths.push(hp);
            }
        }
        if harnesses.contains(&"pi") {
            hook_paths.push(install_pi_accelerator_extension(
                &home.join(".pi").join("agent").join("extensions"),
                &global_bin_posix,
            ));
        }
    }

    // Zero-flag automatic MCP registration for supported CLIs & IDEs (Pi codemode, OpenCode, Codex, Grok, Claude Code, Antigravity, Qwen, Gemini CLI, Cursor, Windsurf, Claude Desktop)
    let mut mcp_paths = Vec::new();
    if harnesses.contains(&"pi") {
        mcp_paths.push(merge_pi_mcp(
            &home.join(".pi").join("agent").join("mcp.json"),
            &global_bin_posix,
            mcp_for("pi"),
        ));
    }
    if harnesses.contains(&"codex") {
        mcp_paths.push(merge_toml_mcp_server(
            &home.join(".codex").join("config.toml"),
            &global_bin_posix,
            mcp_for("codex"),
        ));
    }
    if harnesses.contains(&"grok") {
        mcp_paths.push(merge_toml_mcp_server(
            &home.join(".grok").join("config.toml"),
            &global_bin_posix,
            mcp_for("grok"),
        ));
    }
    if harnesses.contains(&"claude") {
        mcp_paths.push(merge_claude_mcp_json(
            &home.join(".claude.json"),
            &global_bin_posix,
            mcp_for("claude"),
        ));
    }
    if harnesses.contains(&"antigravity") {
        mcp_paths.push(merge_mcp_servers_json(
            &home.join(".gemini").join("config").join("mcp_config.json"),
            &global_bin_posix,
            false,
            mcp_for("antigravity"),
        ));
    }
    if explicit_agents && harnesses.contains(&"antigravity-sdk") {
        if let Some(ref written) = custom_sdk_out {
            mcp_paths.push(written.clone());
        } else {
            let sdk_caps = resolve_antigravity_sdk_caps();
            let sdk_py = render_antigravity_sdk_python_with_caps(
                &global_bin_posix,
                mcp_for("antigravity-sdk"),
                sdk_caps,
            );
            let target_py = home.join(".agents").join("antigravity_sdk_mcp.py");
            match write_antigravity_sdk_file(&target_py, &sdk_py, Some(&home)) {
                Ok(written) => mcp_paths.push(written),
                Err(e) => {
                    eprintln!("[ap install --target antigravity-sdk] {e}");
                    return 1;
                }
            }
        }
    }
    if harnesses.contains(&"opencode") {
        mcp_paths.push(merge_opencode_mcp(
            &home.join(".config").join("opencode").join("opencode.json"),
            &global_bin_posix,
            mcp_for("opencode"),
        ));
    }
    if harnesses.contains(&"qwen") {
        mcp_paths.push(merge_mcp_servers_json(
            &home.join(".qwen").join("settings.json"),
            &global_bin_posix,
            true,
            mcp_for("qwen"),
        ));
    }
    if harnesses.contains(&"gemini-cli") {
        mcp_paths.push(merge_mcp_servers_json(
            &home.join(".gemini").join("settings.json"),
            &global_bin_posix,
            true,
            mcp_for("gemini-cli"),
        ));
    }
    if harnesses.contains(&"cursor") {
        mcp_paths.push(merge_mcp_servers_json(
            &home.join(".cursor").join("mcp.json"),
            &global_bin_posix,
            false,
            mcp_for("cursor"),
        ));
    }
    if harnesses.contains(&"windsurf") {
        mcp_paths.push(merge_mcp_servers_json(
            &home
                .join(".codeium")
                .join("windsurf")
                .join("mcp_config.json"),
            &global_bin_posix,
            false,
            mcp_for("windsurf"),
        ));
    }
    if harnesses.contains(&"claude-desktop") {
        let cd_rel = [
            "AppData/Roaming/Claude",
            "Library/Application Support/Claude",
            ".config/Claude",
        ]
        .iter()
        .copied()
        .find(|d| home.join(d).is_dir())
        .unwrap_or(if cfg!(windows) {
            "AppData/Roaming/Claude"
        } else if cfg!(target_os = "macos") {
            "Library/Application Support/Claude"
        } else {
            ".config/Claude"
        });
        mcp_paths.push(merge_mcp_servers_json(
            &home.join(cd_rel).join("claude_desktop_config.json"),
            &global_bin_posix,
            false,
            mcp_for("claude-desktop"),
        ));
    }

    println!("[ap init] Global native Rust onboarding complete!");
    println!(
        "  - Harnesses configured: {}",
        if harnesses.is_empty() {
            "agents (~/.agents)".to_string()
        } else {
            harnesses.join(", ")
        }
    );
    println!(
        "  - Synced {} primitives into {} skill directory(s): {}",
        selected.len(),
        skill_targets.len(),
        skill_targets
            .iter()
            .map(|t| posix(t))
            .collect::<Vec<_>>()
            .join(", ")
    );
    println!("  - Installed native single binary: {global_bin_posix}");
    if stored_profile.is_some() || explicit_mcp.is_some() || explicit_model.is_some() {
        println!(
            "  - Layer 3 adapter profile : model={}, mcp={}",
            effective_model_profile.as_str(),
            explicit_mcp.unwrap_or(effective_model_profile.knobs().recommended_mcp_profile)
        );
    }
    if !wired_rules.is_empty() {
        println!(
            "  - Global routing blocks wired: {}",
            wired_rules.join(", ")
        );
    }
    if !mcp_paths.is_empty() {
        println!(
            "  - Native stdio MCP (`ap mcp`) auto-wired: {}",
            mcp_paths.join(", ")
        );
    }
    if !hook_paths.is_empty() {
        println!(
            "  - Native <2ms hooks merged (with .bak): {}",
            hook_paths.join(", ")
        );
    }
    0
}

pub fn cmd_uninstall(here: bool, dir_opt: Option<&str>, home_opt: Option<&str>) -> i32 {
    if here || dir_opt.is_some() {
        let repo_dir = fs::canonicalize(dir_opt.unwrap_or("."))
            .unwrap_or_else(|_| PathBuf::from(dir_opt.unwrap_or(".")));
        let mut removed: HashSet<&str> = HashSet::new();
        for sub in [
            ".agents/skills",
            ".pi/skills",
            ".claude/skills",
            ".grok/skills",
        ] {
            let sr = repo_dir.join(sub);
            for &nm in &ALL_PRIMITIVES {
                let p = sr.join(nm);
                if p.exists() {
                    let _ = fs::remove_dir_all(&p);
                    removed.insert(nm);
                }
            }
            if sr.is_dir()
                && fs::read_dir(&sr)
                    .map(|mut r| r.next().is_none())
                    .unwrap_or(false)
            {
                let _ = fs::remove_dir(&sr);
            }
        }
        let _ = fs::remove_dir_all(repo_dir.join(".agents").join("bin"));
        let _ = fs::remove_file(repo_dir.join(".agents").join("ap.py"));
        let _ = fs::remove_file(repo_dir.join(".agents").join("guard.json"));
        remove_antigravity_hooks(&repo_dir.join(".agents").join("hooks.json"));
        remove_claude_or_codex_hooks(&repo_dir.join(".claude").join("settings.json"));
        remove_claude_or_codex_hooks(&repo_dir.join(".codex").join("hooks.json"));
        remove_toml_mcp_server(&repo_dir.join(".codex").join("config.toml"));
        remove_toml_mcp_server(&repo_dir.join(".grok").join("config.toml"));
        remove_mcp_servers_json(&repo_dir.join(".agents").join("mcp_config.json"));
        remove_opencode_mcp(&repo_dir.join("opencode.json"));
        remove_mcp_servers_json(&repo_dir.join(".mcp.json"));
        remove_mcp_servers_json(&repo_dir.join(".cursor").join("mcp.json"));
        remove_vscode_mcp(&repo_dir.join(".vscode").join("mcp.json"));
        remove_mcp_servers_json(&repo_dir.join(".qwen").join("settings.json"));
        remove_mcp_servers_json(&repo_dir.join(".gemini").join("settings.json"));
        remove_mcp_servers_json(&repo_dir.join(".pi").join("mcp.json"));
        remove_pi_accelerator_extension(&repo_dir.join(".pi").join("extensions"));

        for dot in [
            ".agents", ".pi", ".claude", ".codex", ".grok", ".qwen", ".gemini", ".cursor",
            ".vscode",
        ] {
            let dp = repo_dir.join(dot);
            if dp.is_dir()
                && fs::read_dir(&dp)
                    .map(|mut r| r.next().is_none())
                    .unwrap_or(false)
            {
                let _ = fs::remove_dir(&dp);
            }
        }
        let md_removed = remove_fenced_block(&repo_dir.join("AGENTS.md"));
        remove_fenced_block(&repo_dir.join("CLAUDE.md"));
        println!(
            "[ap uninstall --here] Removed {} primitives from {} (AGENTS.md block removed={md_removed}).",
            removed.len(),
            posix(&repo_dir)
        );
        return 0;
    }

    let home = home_opt
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(default_home_dir);
    let mut skill_dirs: Vec<PathBuf> = vec![home.join(".agents").join("skills")];
    let mut rule_files: Vec<PathBuf> = vec![home.join(".agents").join("AGENTS.md")];
    for sp in HARNESS_SPECS {
        for &sd in sp.skill_dirs {
            let p = home.join(sd);
            if !skill_dirs.contains(&p) {
                skill_dirs.push(p);
            }
        }
        let rf = home.join(sp.rule_file);
        if !rule_files.contains(&rf) {
            rule_files.push(rf);
        }
    }

    let mut count = 0usize;
    for st in skill_dirs {
        for &nm in &ALL_PRIMITIVES {
            let p = st.join(nm);
            if p.exists() {
                let _ = fs::remove_dir_all(&p);
                count += 1;
            }
        }
    }
    let mut rules_cleaned = 0usize;
    for rf in rule_files {
        if remove_fenced_block(&rf) {
            rules_cleaned += 1;
        }
    }
    remove_claude_or_codex_hooks(&home.join(".claude").join("settings.json"));
    remove_claude_or_codex_hooks(&home.join(".codex").join("hooks.json"));
    remove_antigravity_hooks(&home.join(".gemini").join("config").join("hooks.json"));
    remove_toml_mcp_server(&home.join(".codex").join("config.toml"));
    remove_toml_mcp_server(&home.join(".grok").join("config.toml"));
    remove_mcp_servers_json(&home.join(".claude.json"));
    remove_mcp_servers_json(&home.join(".gemini").join("config").join("mcp_config.json"));
    remove_opencode_mcp(&home.join(".config").join("opencode").join("opencode.json"));
    remove_mcp_servers_json(&home.join(".qwen").join("settings.json"));
    remove_mcp_servers_json(&home.join(".gemini").join("settings.json"));
    remove_mcp_servers_json(&home.join(".pi").join("agent").join("mcp.json"));
    remove_pi_accelerator_extension(&home.join(".pi").join("agent").join("extensions"));
    remove_mcp_servers_json(&home.join(".cursor").join("mcp.json"));
    remove_mcp_servers_json(
        &home
            .join(".codeium")
            .join("windsurf")
            .join("mcp_config.json"),
    );
    for cd_rel in [
        "AppData/Roaming/Claude",
        "Library/Application Support/Claude",
        ".config/Claude",
    ] {
        remove_mcp_servers_json(&home.join(cd_rel).join("claude_desktop_config.json"));
    }

    let cur_exe = std::env::current_exe()
        .ok()
        .and_then(|p| fs::canonicalize(p).ok());
    for f in [
        home.join(".agents").join("ap.py"),
        home.join(".agents").join("audit").join("audit_sessions.py"),
        home.join(".local").join("bin").join("ap"),
        home.join(".local").join("bin").join("ap.cmd"),
        home.join(".local").join("bin").join("ap.exe"),
    ] {
        if f.exists() && fs::canonicalize(&f).ok() != cur_exe {
            let _ = fs::remove_file(&f);
        }
    }
    let _ = fs::remove_file(crate::profile::profile_path(&home));
    let _ = fs::remove_dir_all(home.join(".agent-primitives"));
    println!("[ap uninstall] Removed {count} installed skill folder(s) and {rules_cleaned} global rule block(s).");
    0
}

fn inspect_pi_runtime(home: &Path, mcp_server: Option<McpConfig>) -> Value {
    let pi_agent = home.join(".pi").join("agent");
    if !pi_agent.is_dir() {
        return json!({
            "detected": false,
            "hints": []
        });
    }

    let accel_path = pi_agent.join("extensions").join("zz-ap-accelerator.ts");
    let accel_txt = fs::read_to_string(&accel_path).ok();
    let accelerator_present = accel_txt.is_some();
    let accelerator_up_to_date = accel_txt
        .as_deref()
        .map(|s| {
            s.contains("planObservationMasking")
                && s.contains("extractDsmlToolCalls")
                && s.contains("extractXmlJsonToolCalls")
                && s.contains("extractErrorSignatureLines")
                && s.contains("serializeBranchForHandoff")
                && s.contains("LOOP_ERR_THRESHOLD")
                && s.contains("QUOTE_OR_BS_ERR")
                && s.contains("shouldAutoSieveShellOutput")
                && s.contains("classifyShellFailureTip")
                && s.contains("sessionTurnCount")
                && s.contains("healEditBlock")
                && s.contains("findClosestEditWindow")
                && s.contains("countCodemodeStoreKeys")
                && s.contains("listCodemodeStoreKeys")
                && s.contains("isBenignGrepNoMatch")
                && s.contains("MASK_TIER2_TOKENS")
                && s.contains("classifyCodemodeFailureTip")
                && s.contains("resolveSafeShellTimeout")
                && s.contains("serializeMessagesForCompaction")
                && s.contains("stabilizeProviderTools")
                && s.contains("healCodemodeSource")
                && s.contains("healJsStringRawNewlines")
                && s.contains("loadApProfile")
                && s.contains("normalizeEditArgs")
                && s.contains("findAllEditOccurrenceLines")
                && s.contains("--fw-surface")
                && s.contains("--ipc-graph")
                && s.contains("ap surface-tip")
                && s.contains("extractAllToolResultText")
                && s.contains("sieveCodemodeContentBlocks")
                && s.contains("formatInstantSyntaxAlert")
                && s.contains("decideDeepSeekCacheWarming")
                && s.contains("injectDeepSeekGuidelines")
                && s.contains("hashlineTag")
                && s.contains("annotateReadWithHashlines")
                && s.contains("extractNonCodeOutline")
                && s.contains("hashline-anchor-expanded")
                && s.contains("cache_warming_decision")
                && s.contains("before_agent_start")
                && s.contains("before_provider_request")
                && s.contains("session_before_compact")
                && s.contains("agent_before_settle")
                && s.contains("routeDeepSeekFlashEffort")
                && s.contains("registerCommand(\"ap\"")
                && s.contains("session_before_tree")
                && s.contains("repairHallucinatedToolName")
                && s.contains("healMultiEditsSequential")
                && s.contains("isDeepCacheDiscountModel")
                && s.contains("healBashPowerShellCommand")
                && s.contains("clampKvSafeSleep")
                && s.contains("shellQuoteBashPat")
                && s.contains("normalizeWindowsToolPath")
                && s.contains("healMsysPathConv")
                && s.contains("healCmdForLoop")
                && s.contains("shouldYieldCompaction")
                && s.contains("resolveEffectiveMaskHighWaterTokens")
                && s.contains("scrubLeakedToolMarkup")
                && s.contains("callSubLlmWithRetry")
        })
        .unwrap_or(false);

    let mcp_codemode_wired = mcp_server.is_some_and(|server| server.codemode);

    let settings_json = fs::read_to_string(pi_agent.join("settings.json"))
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok());
    let default_provider = settings_json
        .as_ref()
        .and_then(|v| v.get("defaultProvider"))
        .and_then(Value::as_str)
        .map(str::to_string);
    let default_model_id = settings_json
        .as_ref()
        .and_then(|v| v.get("defaultModel"))
        .and_then(Value::as_str)
        .map(str::to_string);
    let default_model = match (&default_provider, &default_model_id) {
        (Some(p), Some(m)) => Some(format!("{p}/{m}")),
        (None, Some(m)) => Some(m.clone()),
        _ => None,
    };
    let codemode_enabled = settings_json
        .as_ref()
        .and_then(|v| v.get("defaultTools"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .any(|t| t == "+codemode" || t == "codemode")
        })
        .unwrap_or(false);
    let compaction_reserve_tokens = settings_json
        .as_ref()
        .and_then(|v| {
            default_model
                .as_deref()
                .and_then(|dm| {
                    v.pointer("/compaction/modelOverrides")
                        .and_then(|mo| mo.get(dm))
                        .and_then(|ov| ov.get("reserveTokens"))
                })
                .or_else(|| {
                    if default_model.as_deref() == Some("deepseek/flash-auto") {
                        v.pointer("/compaction/modelOverrides")
                            .and_then(|mo| mo.get("deepseek/deepseek-flash"))
                            .and_then(|ov| ov.get("reserveTokens"))
                    } else {
                        None
                    }
                })
                .or_else(|| v.pointer("/compaction/reserveTokens"))
        })
        .and_then(Value::as_u64);
    let show_cache_miss_notices = settings_json
        .as_ref()
        .and_then(|v| {
            v.pointer("/notices/cacheMisses")
                .or_else(|| v.get("showCacheMissNotices"))
        })
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let flash_auto_enabled = settings_json
        .as_ref()
        .and_then(|v| v.get("enabledModels"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .any(|m| m == "deepseek/flash-auto")
        })
        .unwrap_or(false);
    let retry_max_retries = settings_json
        .as_ref()
        .and_then(|v| v.pointer("/retry/maxRetries"))
        .and_then(Value::as_u64);
    let retry_base_delay_ms = settings_json
        .as_ref()
        .and_then(|v| v.pointer("/retry/baseDelayMs"))
        .and_then(Value::as_u64);
    // Pi v1.5 default is 300_000ms (5 min); "disabled" => 0
    let http_idle_timeout_ms: u64 = settings_json
        .as_ref()
        .and_then(|v| v.get("httpIdleTimeoutMs"))
        .map(|v| {
            if let Some(n) = v.as_u64() {
                n
            } else if v
                .as_str()
                .is_some_and(|s| s.eq_ignore_ascii_case("disabled"))
            {
                0
            } else {
                300_000
            }
        })
        .unwrap_or(300_000);

    let models_json = fs::read_to_string(pi_agent.join("models.json"))
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok());
    let deepseek_mid_convo_system = models_json
        .as_ref()
        .and_then(|v| {
            default_model_id
                .as_deref()
                .and_then(|mid| {
                    v.pointer(&format!(
                        "/providers/deepseek/modelOverrides/{mid}/compat/supportsMidConvoSystemMessages"
                    ))
                })
                .or_else(|| {
                    v.pointer(
                        "/providers/deepseek/modelOverrides/deepseek-flash/compat/supportsMidConvoSystemMessages",
                    )
                })
        })
        .and_then(Value::as_bool);
    let deepseek_prompt_cache_ttl_s = models_json
        .as_ref()
        .and_then(|v| {
            default_model_id
                .as_deref()
                .and_then(|mid| {
                    v.pointer(&format!(
                        "/providers/deepseek/modelOverrides/{mid}/promptCache/short"
                    ))
                })
                .or_else(|| {
                    v.pointer("/providers/deepseek/modelOverrides/deepseek-flash/promptCache/short")
                })
        })
        .and_then(Value::as_u64);
    let cache_warming_mode = settings_json
        .as_ref()
        .and_then(|v| v.get("cacheWarming"))
        .and_then(Value::as_str)
        .unwrap_or("idle");
    let provider_timeout_ms = settings_json
        .as_ref()
        .and_then(|v| v.pointer("/retry/provider/timeoutMs"))
        .and_then(Value::as_u64);

    let mut hints: Vec<String> = Vec::new();
    if accelerator_present && !accelerator_up_to_date {
        hints.push(
            "Run `ap init -a pi --with-hooks --no-rules` to install/upgrade zz-ap-accelerator.ts (context_edit batch masking, agent_before_settle gate, deepseek/flash-auto router & DSML recovery)."
                .to_string(),
        );
    }
    if mcp_server.is_some() && !mcp_codemode_wired {
        hints.push(
            "Optional: set `\"exposure\": \"codemode\"` for the ap server in ~/.pi/agent/mcp.json to keep provider tool schemas deferred and preserve KV-cache hits."
                .to_string(),
        );
    }
    if mcp_codemode_wired && !codemode_enabled {
        hints.push(
            "Add `\"+codemode\"` to `defaultTools` in ~/.pi/agent/settings.json so Pi can invoke deferred MCP tools in QuickJS scripts."
                .to_string(),
        );
    }
    let is_deepseek = default_provider.as_deref() == Some("deepseek")
        || default_model_id
            .as_deref()
            .map(|m| m.contains("deepseek"))
            .unwrap_or(false);
    if is_deepseek && deepseek_mid_convo_system != Some(true) {
        hints.push(
            "Consider enabling `compat.supportsMidConvoSystemMessages: true` under providers.deepseek.modelOverrides in ~/.pi/agent/models.json to keep DeepSeek prefix KV-cache intact."
                .to_string(),
        );
    }

    let effective_compaction_trigger_tokens = if is_deepseek
        && matches!(
            default_model_id.as_deref(),
            Some("deepseek-flash") | Some("flash-auto")
        ) {
        compaction_reserve_tokens.map(|r| 1_000_000u64.saturating_sub(r))
    } else {
        None
    };

    let mut recommendations: Vec<String> = Vec::new();
    if let Some(trigger) = effective_compaction_trigger_tokens {
        if trigger > 400_000 {
            recommendations.push(
                format!("deepseek-flash (1M window) auto-compacts at {trigger} tokens; set compaction.modelOverrides[\"deepseek/deepseek-flash\"].reserveTokens=650000 (350k trigger; or 780000 for 220k) to compact cleanly before the >=400k latency cliff.")
            );
        }
    }
    if is_deepseek && !show_cache_miss_notices {
        recommendations.push(
            "Set `\"notices\": { \"cacheMisses\": true }` in ~/.pi/agent/settings.json (Pi v1.6.1+; legacy `showCacheMissNotices: true`) to surface DeepSeek prefix cache misses immediately."
                .to_string(),
        );
    }
    if is_deepseek && retry_max_retries.is_some_and(|r| r < 5) {
        recommendations.push(
            "Raise `retry.maxRetries` to 6 in ~/.pi/agent/settings.json to survive transient DeepSeek stream drops/timeouts during long sessions."
                .to_string(),
        );
    }
    if is_deepseek && retry_base_delay_ms.is_some_and(|d| d > 1500) {
        recommendations.push(
            "Lower `retry.baseDelayMs` to 1000 in ~/.pi/agent/settings.json so transient socket/TLS retries finish inside DeepSeek's 2-minute 98.7% KV-cache hot zone."
                .to_string(),
        );
    }
    if is_deepseek && (http_idle_timeout_ms == 0 || http_idle_timeout_ms > 150_000) {
        recommendations.push(
            "Set `\"httpIdleTimeoutMs\": 120000` in ~/.pi/agent/settings.json (default 300s lets stalled TCP streams cross DeepSeek's 2-5m KV-cache eviction cliff before retrying)."
                .to_string(),
        );
    }
    if is_deepseek && provider_timeout_ms.is_some_and(|t| t > 300_000) {
        recommendations.push(
            "Remove `retry.provider.timeoutMs` (currently >5m) in ~/.pi/agent/settings.json — in Pi sdk.js it overrides `httpIdleTimeoutMs` and causes long zombie stream hangs."
                .to_string(),
        );
    }
    if is_deepseek
        && models_json.is_some()
        && cache_warming_mode != "off"
        && deepseek_prompt_cache_ttl_s.is_none()
    {
        recommendations.push(
            "Add `\"promptCache\": { \"short\": 90 }` under providers.deepseek.modelOverrides.deepseek-flash in ~/.pi/agent/models.json to activate Pi's native CacheWarmer (80s keep-warm ping, beating 95-120s eviction at 49x ROI)."
                .to_string(),
        );
    }

    let runtime_patches = crate::pi_patch::inspect_pi_patches(None);

    json!({
        "detected": true,
        "accelerator_present": accelerator_present,
        "accelerator_up_to_date": accelerator_up_to_date,
        "mcp_configured": mcp_server.is_some(),
        "mcp_codemode_wired": mcp_codemode_wired,
        "codemode_enabled": codemode_enabled,
        "default_model": default_model,
        "compaction_reserve_tokens": compaction_reserve_tokens,
        "effective_compaction_trigger_tokens": effective_compaction_trigger_tokens,
        "show_cache_miss_notices": show_cache_miss_notices,
        "flash_auto_enabled": flash_auto_enabled,
        "retry_max_retries": retry_max_retries,
        "retry_base_delay_ms": retry_base_delay_ms,
        "http_idle_timeout_ms": http_idle_timeout_ms,
        "provider_timeout_ms": provider_timeout_ms,
        "cache_warming_mode": cache_warming_mode,
        "deepseek_mid_convo_system": deepseek_mid_convo_system,
        "deepseek_prompt_cache_ttl_s": deepseek_prompt_cache_ttl_s,
        "runtime_patches": runtime_patches,
        "hints": hints,
        "recommendations": recommendations,
    })
}

// Read-only discovery is deliberately broader than install/uninstall ownership.
// Server keys are user-defined. Only recognize direct invocations of the ap CLI.
#[derive(Clone, Copy)]
struct McpConfig {
    profile: &'static str,
    codemode: bool,
    entries: usize,
}

fn ap_stdio_entry(entry: &Value, opencode: bool) -> Option<McpConfig> {
    use clap::Parser;
    let (command, args) = if opencode {
        if entry.get("type")?.as_str()? != "local" {
            return None;
        }
        let (program, args) = entry.get("command")?.as_array()?.split_first()?;
        (program.as_str()?, args)
    } else {
        if entry.get("type").is_some_and(|t| t != "stdio") || entry.get("url").is_some() {
            return None;
        }
        (
            entry.get("command")?.as_str()?,
            entry.get("args")?.as_array()?.as_slice(),
        )
    };
    let name = command.rsplit(['/', '\\']).next()?;
    if !matches!(
        name.to_ascii_lowercase().as_str(),
        "ap" | "ap.exe" | "agent-primitives" | "agent-primitives.exe"
    ) || args.first()?.as_str()? != "mcp"
    {
        return None;
    }
    // Reuse CLI validation (including --profile=..., aliases and --list-tools).
    // Never execute the command or echo arguments, paths or parse errors.
    let args = args.iter().map(Value::as_str).collect::<Option<Vec<_>>>()?;
    let cli = crate::TopCli::try_parse_from(std::iter::once("ap").chain(args)).ok()?;
    let crate::TopCmd::Mcp {
        profile,
        tools,
        list_tools: false,
        ..
    } = cli.cmd
    else {
        return None;
    };
    // Only the server's declared overrides apply, never the doctor's environment.
    let setting = |key: &str| {
        entry
            .get("env")
            .and_then(|env| env.get(key))
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
    };
    let mut mode = profile.trim();
    if mode.is_empty() {
        mode = setting("AP_MCP_PROFILE");
    }
    let profile = if !tools.trim().is_empty() || !setting("AP_MCP_TOOLS").is_empty() {
        "custom"
    } else if mode.is_empty() {
        "full"
    } else {
        crate::mcp::McpProfile::resolve(mode).as_str()
    };
    Some(McpConfig {
        profile,
        codemode: entry.get("exposure").and_then(Value::as_str) == Some("codemode"),
        entries: 1,
    })
}

fn mcp_config(hid: &str, path: &Path) -> Result<Option<McpConfig>, &'static str> {
    let raw = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("unreadable"),
    };
    let text = raw.trim_start_matches('\u{feff}');
    let (root, key): (Value, _) = match hid {
        "codex" | "grok" => (
            toml::from_str(text).map_err(|_| "invalid-toml")?,
            "mcp_servers",
        ),
        "opencode" => (
            serde_json::from_str(text).map_err(|_| "invalid-json")?,
            "mcp",
        ),
        _ => (
            serde_json::from_str(text).map_err(|_| "invalid-json")?,
            "mcpServers",
        ),
    };
    let Some(servers) = root.get(key) else {
        return Ok(None);
    };
    let mut config: Option<McpConfig> = None;
    let mut disabled = false;
    for entry in servers.as_object().ok_or("invalid-servers")?.values() {
        let Some(found) = ap_stdio_entry(entry, hid == "opencode") else {
            continue;
        };
        if entry.get("enabled").is_some_and(|v| v != true)
            || entry.get("disabled").is_some_and(|v| v != false)
        {
            disabled = true;
            continue;
        }
        if let Some(current) = &mut config {
            if current.profile != found.profile {
                current.profile = "multiple";
            }
            current.codemode &= found.codemode;
            current.entries += 1;
        } else {
            config = Some(found);
        }
    }
    if disabled && config.is_none() {
        return Err("disabled");
    }
    Ok(config)
}

#[derive(serde::Serialize)]
struct WiredHarness {
    harness: &'static str,
    mcp_profile: &'static str,
    mcp_entries: usize,
    codemode_deferred: bool,
    hooks: bool,
}

#[derive(serde::Serialize)]
struct McpConfigIssue {
    harness: &'static str,
    reason: &'static str,
}

#[derive(Default)]
struct Wiring {
    rows: Vec<WiredHarness>,
    issues: Vec<McpConfigIssue>,
    pi: Option<McpConfig>,
}

fn has_ap_hook_file(path: &Path) -> bool {
    fs::read_to_string(path)
        .map(|s| {
            s.contains("agent-primitives")
                || s.contains("ap exec")
                || s.contains("ap.exe")
                || s.contains(" guard shield")
                || s.contains(" guard stop-gate")
                || s.contains(" splice check --hook")
        })
        .unwrap_or(false)
}

pub fn inspect_wired_harness_profiles(home: &Path) -> Value {
    json!(inspect_wiring(home).rows)
}

fn inspect_wiring(home: &Path) -> Wiring {
    let cd_rel = [
        "AppData/Roaming/Claude",
        "Library/Application Support/Claude",
        ".config/Claude",
    ]
    .iter()
    .copied()
    .find(|d| home.join(d).join("claude_desktop_config.json").is_file())
    .unwrap_or(if cfg!(windows) {
        "AppData/Roaming/Claude"
    } else if cfg!(target_os = "macos") {
        "Library/Application Support/Claude"
    } else {
        ".config/Claude"
    });

    let mcp_specs = [
        ("pi", home.join(".pi/agent/mcp.json")),
        ("opencode", home.join(".config/opencode/opencode.json")),
        ("claude", home.join(".claude.json")),
        ("antigravity", home.join(".gemini/config/mcp_config.json")),
        ("cursor", home.join(".cursor/mcp.json")),
        ("gemini-cli", home.join(".gemini/settings.json")),
        ("qwen", home.join(".qwen/settings.json")),
        ("windsurf", home.join(".codeium/windsurf/mcp_config.json")),
        (
            "claude-desktop",
            home.join(cd_rel).join("claude_desktop_config.json"),
        ),
        ("codex", home.join(".codex/config.toml")),
        ("grok", home.join(".grok/config.toml")),
    ];

    let hook_for = |hid: &str| -> bool {
        match hid {
            "pi" => home
                .join(".pi")
                .join("agent")
                .join("extensions")
                .join("zz-ap-accelerator.ts")
                .is_file(),
            "claude" => has_ap_hook_file(&home.join(".claude").join("settings.json")),
            "codex" => has_ap_hook_file(&home.join(".codex").join("hooks.json")),
            "antigravity" => {
                has_ap_hook_file(&home.join(".gemini").join("config").join("hooks.json"))
            }
            _ => false,
        }
    };

    let mut wiring = Wiring::default();
    for (hid, path) in mcp_specs {
        let hooks = hook_for(hid);
        let mcp = match mcp_config(hid, &path) {
            Ok(mcp) => mcp,
            Err(reason) => {
                wiring.issues.push(McpConfigIssue {
                    harness: hid,
                    reason,
                });
                None
            }
        };
        if hid == "pi" {
            wiring.pi = mcp;
        }
        if mcp.is_none() && !hooks {
            continue;
        }
        wiring.rows.push(WiredHarness {
            harness: hid,
            mcp_profile: mcp.map_or("hook-only", |m| m.profile),
            mcp_entries: mcp.map_or(0, |m| m.entries),
            codemode_deferred: hid == "pi" && mcp.is_some_and(|m| m.codemode),
            hooks,
        });
    }
    wiring
}

struct DoctorBenchTempDir {
    path: PathBuf,
    created_by_us: bool,
}

impl DoctorBenchTempDir {
    fn new() -> std::io::Result<Self> {
        static BENCH_DIR_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let base = std::env::temp_dir();
        if let Ok(md) = fs::symlink_metadata(&base) {
            if md.file_type().is_symlink() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "refusing symlinked temp root for doctor benchmark",
                ));
            }
        }
        let pid = std::process::id();
        for _ in 0..32 {
            let seq = BENCH_DIR_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let stack_nonce = (&seq as *const u64) as usize;
            let token = blake3::hash(format!("{pid}:{seq}:{nanos}:{stack_nonce}").as_bytes())
                .to_hex()
                .to_string();
            let dir = base.join(format!("ap_doctor_bench_{}", &token[..24]));
            let mut db = fs::DirBuilder::new();
            db.recursive(false);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                db.mode(0o700);
            }
            match db.create(&dir) {
                Ok(()) => {
                    return Ok(Self {
                        path: dir,
                        created_by_us: true,
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "failed creating unique doctor benchmark directory after retries",
        ))
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for DoctorBenchTempDir {
    fn drop(&mut self) {
        if !self.created_by_us {
            return;
        }
        if let Ok(md) = fs::symlink_metadata(&self.path) {
            let is_reparse = {
                #[cfg(windows)]
                {
                    use std::os::windows::fs::MetadataExt;
                    (md.file_attributes() & 0x0400) != 0
                }
                #[cfg(not(windows))]
                {
                    false
                }
            };
            if !md.file_type().is_symlink() && !is_reparse && md.is_dir() {
                let _ = fs::remove_dir_all(&self.path);
            }
        }
    }
}

/// Deterministic `<1s` self-benchmark in a fresh temporary workspace measuring:
/// (a) native shell spawn baseline vs in-process built-in `ls` + `read`,
/// (b) Tree-sitter AST `ap-atlas` & `ap-splice` throughput (ms & symbols/sec),
/// (c) `ap-sieve` compression ratio & latency on representative multi-line log output.
pub fn run_doctor_self_bench() -> Value {
    let t_total = std::time::Instant::now();
    let Ok(tmp) = DoctorBenchTempDir::new() else {
        return json!({
            "ok": false,
            "error": "failed to create temporary benchmark directory"
        });
    };

    let corpus_dir = tmp.path().join("corpus");
    let src_dir = corpus_dir.join("src");
    if let Err(e) = fs::create_dir_all(&src_dir) {
        return json!({
            "ok": false,
            "error": format!("failed to create benchmark corpus directory: {e}")
        });
    }
    for idx in 0..12usize {
        let code = format!(
            "pub struct Worker{idx:02} {{ pub budget_ms: u64 }}\n\
             impl Worker{idx:02} {{\n\
             \x20   pub fn new(budget_ms: u64) -> Self {{ Self {{ budget_ms }} }}\n\
             \x20   pub fn execute(&self, input: usize) -> usize {{ input + {idx} }}\n\
             \x20   pub fn verify(&self) -> bool {{ self.budget_ms > 0 }}\n\
             }}\n\
             pub fn build_worker_{idx:02}() -> Worker{idx:02} {{ Worker{idx:02}::new(150) }}\n"
        );
        if let Err(e) = fs::write(src_dir.join(format!("mod_{idx:02}.rs")), code) {
            return json!({
                "ok": false,
                "error": format!("failed to write benchmark corpus file: {e}")
            });
        }
    }
    let sample_file = src_dir.join("mod_00.rs");

    // (a) Native shell spawn baseline vs in-process built-in `ls` + `read`
    let shell_iters = 2usize;
    let t_shell = std::time::Instant::now();
    let mut shell_ok = true;
    for _ in 0..shell_iters {
        #[cfg(windows)]
        let out = std::process::Command::new("cmd")
            .args(["/C", "echo", "ok"])
            .output();
        #[cfg(not(windows))]
        let out = std::process::Command::new("sh")
            .args(["-c", "echo ok"])
            .output();
        if !out.map(|o| o.status.success()).unwrap_or(false) {
            shell_ok = false;
        }
    }
    let shell_avg_ms = (t_shell.elapsed().as_secs_f64() * 1000.0) / (shell_iters as f64);

    let builtin_iters = 5usize;
    let t_builtin = std::time::Instant::now();
    let mut ls_files_seen = 0usize;
    let mut read_lines_seen = 0usize;
    for _ in 0..builtin_iters {
        ls_files_seen = ignore::WalkBuilder::new(&corpus_dir)
            .max_depth(Some(3))
            .build()
            .filter_map(Result::ok)
            .filter(|e| e.file_type().map(|ft| ft.is_file()).unwrap_or(false))
            .count();
        if let Ok(content) = fs::read_to_string(&sample_file) {
            read_lines_seen = content.lines().take(20).count();
        }
    }
    let builtin_avg_ms = (t_builtin.elapsed().as_secs_f64() * 1000.0) / (builtin_iters as f64);
    let speedup_x = ((shell_avg_ms / builtin_avg_ms.max(0.001)) * 10.0).round() / 10.0;

    // (b) Tree-sitter AST `ap-atlas` / `ap-splice` throughput
    let t_ast = std::time::Instant::now();
    let atlas_data = ap_atlas::scan_workspace(&corpus_dir, "", 24, 60);
    let ast_elapsed_s = t_ast.elapsed().as_secs_f64();
    let ast_scan_ms = (ast_elapsed_s * 1000.0 * 100.0).round() / 100.0;
    let symbols_indexed: usize = atlas_data.top_code.iter().map(|c| c.symbols.len()).sum();
    let symbols_per_sec = if ast_elapsed_s > 0.0 {
        (symbols_indexed as f64 / ast_elapsed_s).round() as u64
    } else {
        symbols_indexed as u64
    };
    let t_splice = std::time::Instant::now();
    let splice_view_ok =
        ap_splice::view_single_file(&sample_file, &["Worker00.execute".to_string()], "", "")
            .map(|v| !v.blocks.is_empty())
            .unwrap_or(false);
    let splice_view_ms = (t_splice.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;

    // (c) `ap-sieve` compression ratio & latency on representative multi-line log output
    let mut log_lines = Vec::with_capacity(610);
    for i in 0..600usize {
        if i == 210 {
            log_lines.extend([
                "FAIL tests/api/test_gateway.py::test_timeout_retry".to_string(),
                "Traceback (most recent call last):".to_string(),
                "  File \"tests/api/test_gateway.py\", line 88, in test_timeout_retry".to_string(),
                "AssertionError: expected status 200, got 504".to_string(),
            ]);
        } else if i == 475 {
            log_lines.extend([
                "ERROR worker::pool flush_batch failed".to_string(),
                "RuntimeError: deadline exceeded after 150ms".to_string(),
            ]);
        } else {
            log_lines.push(format!(
                "2026-12-09T10:{:02}:{:02}Z INFO  ci.runner test_unit_{:03} PASSED [0.01s]",
                (i / 60) % 60,
                i % 60,
                i % 40
            ));
        }
    }
    let raw_log = format!("{}\n", log_lines.join("\n"));
    let sieve_dir = tmp.path().join("sieve_bench");
    if let Err(e) = fs::create_dir_all(&sieve_dir) {
        return json!({
            "ok": false,
            "error": format!("failed to create benchmark sieve directory: {e}")
        });
    }
    let t_sieve = std::time::Instant::now();
    let sv = ap_sieve::compress_stream_in(&sieve_dir, &raw_log, "doctor-bench-ci", 1, 0.0);
    let sieve_ms = (t_sieve.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
    let signal_preserved = sv.rendered.contains("AssertionError: expected status 200")
        && sv.rendered.contains("deadline exceeded");
    let corpus_ok = ls_files_seen == 12
        && read_lines_seen > 0
        && atlas_data.scanned_files == 12
        && symbols_indexed >= 24;

    let total_ms = (t_total.elapsed().as_secs_f64() * 1000.0 * 10.0).round() / 10.0;
    json!({
        "ok": shell_ok && corpus_ok && splice_view_ok && signal_preserved,
        "total_ms": total_ms,
        "under_1s": total_ms < 1000.0,
        "shell_vs_builtin": {
            "shell_cmd": if cfg!(windows) { "cmd /C echo ok" } else { "sh -c 'echo ok'" },
            "shell_spawn_ms": (shell_avg_ms * 100.0).round() / 100.0,
            "builtin_ls_read_ms": (builtin_avg_ms * 100.0).round() / 100.0,
            "speedup_x": speedup_x,
            "files_listed": ls_files_seen,
            "lines_read": read_lines_seen,
        },
        "ast": {
            "files_scanned": atlas_data.scanned_files,
            "symbols_indexed": symbols_indexed,
            "atlas_scan_ms": ast_scan_ms,
            "symbols_per_sec": symbols_per_sec,
            "splice_view_ms": splice_view_ms,
            "splice_view_ok": splice_view_ok,
        },
        "sieve": {
            "raw_bytes": sv.raw_bytes,
            "digest_bytes": sv.digest_bytes,
            "compression_pct": sv.saved_pct,
            "latency_ms": sieve_ms,
            "signal_preserved": signal_preserved,
        }
    })
}

pub fn cmd_doctor(as_json: bool) -> i32 {
    cmd_doctor_ex(as_json, false)
}

pub fn cmd_doctor_ex(as_json: bool, bench: bool) -> i32 {
    let mut ok = true;
    let fts5_ok = Connection::open_in_memory()
        .and_then(|c| {
            c.execute_batch(
                "CREATE VIRTUAL TABLE t USING fts5(x, tokenize='unicode61'); INSERT INTO t VALUES ('ok');",
            )
        })
        .is_ok();
    if !fts5_ok {
        ok = false;
    }
    let mut ast_ok = true;
    for ext in [
        "py", "ts", "js", "go", "rs", "c", "cpp", "hpp", "sol", "vy", "vyi", "move",
    ] {
        if ap_splice::ast::language_for_ext(ext).is_none() {
            ast_ok = false;
            ok = false;
        }
    }
    for (_, md) in all_embedded_skills() {
        if md.is_empty() {
            ok = false;
        }
    }

    let browser_found = [
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "/usr/bin/google-chrome",
        "/usr/bin/chromium",
    ]
    .iter()
    .copied()
    .find(|p| Path::new(p).is_file());

    let home = default_home_dir();
    let detected = resolve_requested_harnesses("auto", &home, true).unwrap_or_default();

    let global_bin =
        home.join(".local")
            .join("bin")
            .join(if cfg!(windows) { "ap.exe" } else { "ap" });
    let installed = global_bin.is_file();
    let global_bin_version = if installed {
        std::process::Command::new(&global_bin)
            .arg("--version")
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
    } else {
        None
    };
    // Preview builds can share a version. Probe the same installed copy, never a PATH lookup.
    let global_bin_demo_help_ok = global_bin_version.as_ref().and_then(|_| {
        use std::process::{Command, Stdio};
        Command::new(&global_bin)
            .args(["demo", "--help"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .ok()
            .map(|status| status.success())
    });
    let version_matches =
        global_bin_version.as_deref() == Some(concat!("ap ", env!("CARGO_PKG_VERSION")));
    let global_bin_matches_running = if installed {
        std::env::current_exe()
            .and_then(|exe| matching_executables(&exe, &global_bin))
            .ok()
    } else {
        None
    };
    let global_bin_first_on_path = installed_first_on_path(&global_bin);
    let global_bin_up_to_date = version_matches
        && global_bin_demo_help_ok == Some(true)
        && global_bin_matches_running == Some(true);
    let build_hint = match global_bin_demo_help_ok {
        Some(false) => Some(
            "The installed copy failed `demo --help`. From the preview source root, run \
             `cargo run --locked --bin ap -- demo`.",
        ),
        Some(true) if !version_matches => {
            Some("The installed version differs from this build. Check which copy your shell runs.")
        }
        Some(true) if global_bin_matches_running == Some(false) => Some(
            "Same version, different executable files. Run the intended build by its full path.",
        ),
        Some(true) if global_bin_matches_running.is_none() => {
            Some("Could not compare the installed and running executable files.")
        }
        None if installed => Some(
            "Could not verify the installed copy. Check `--version` and `demo --help` directly.",
        ),
        _ => None,
    };
    let path_hint = (global_bin_first_on_path == Some(false)).then_some(if cfg!(windows) {
        "Another ap comes first on PATH. Check PowerShell with `Get-Command ap -All`."
    } else {
        "Another ap comes first on PATH. Check your shell with `command -v ap`."
    });
    let global_bin_hint = match (build_hint, path_hint) {
        (Some(a), Some(b)) => Some(format!("{a} {b}")),
        (a, b) => a.or(b).map(str::to_owned),
    };

    let wiring = inspect_wiring(&home);
    let configured = wiring.rows.iter().filter(|r| r.mcp_entries > 0);
    let wired_mcp_count = configured.clone().count();

    let hook_candidates = [
        home.join(".claude").join("settings.json"),
        home.join(".codex").join("hooks.json"),
        home.join(".gemini").join("config").join("hooks.json"),
        home.join(".pi")
            .join("agent")
            .join("extensions")
            .join("zz-ap-accelerator.ts"),
    ];
    let wired_hooks_count = hook_candidates
        .iter()
        .filter(|p| has_ap_hook_file(p))
        .count();

    let sieve_dir = home.join(".ap").join("sieve");
    let mut sieve_archives = 0usize;
    let mut sieve_bytes = 0u64;
    if let Ok(rd) = fs::read_dir(&sieve_dir) {
        for ent in rd.flatten() {
            if ent.path().extension().and_then(|e| e.to_str()) == Some("raw") {
                sieve_archives += 1;
                sieve_bytes += ent.metadata().map(|m| m.len()).unwrap_or(0);
            }
        }
    }

    let pi_runtime = inspect_pi_runtime(&home, wiring.pi);
    let stored_profile = crate::profile::load_profile(&home);
    let active_model_profile = stored_profile
        .as_ref()
        .map(|c| c.model_profile.as_str())
        .unwrap_or("auto");
    let wired_harnesses = &wiring.rows;
    let mcp_tool_count = active_mcp_tool_count();
    let adapter_layers = json!({
        "core_version": env!("CARGO_PKG_VERSION"),
        "mcp_tools": mcp_tool_count,
        "idle_skill_tokens": 390,
        "model_profile": active_model_profile,
        "profile_file_present": stored_profile.is_some(),
        "wired_harnesses": wired_harnesses,
        "mcp_config_scope": "default-user-files",
        "mcp_connection": "not-checked",
        "mcp_config_issues": wiring.issues,
    });
    let bench_report = bench.then(run_doctor_self_bench);

    if as_json {
        let mut payload = json!({
            "ok": ok,
            "version": env!("CARGO_PKG_VERSION"),
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "fts5_ok": fts5_ok,
            "ast_ok": ast_ok,
            "browser_cdp": browser_found,
            "detected_agents": detected,
            "global_bin_version": global_bin_version,
            "global_bin_demo_help_ok": global_bin_demo_help_ok,
            "global_bin_matches_running": global_bin_matches_running,
            "global_bin_first_on_path": global_bin_first_on_path,
            "global_bin_hint": global_bin_hint,
            "global_bin_up_to_date": global_bin_up_to_date,
            "wired_mcp_count": wired_mcp_count,
            "wired_hooks_count": wired_hooks_count,
            "sieve_archives": sieve_archives,
            "sieve_kb": ((sieve_bytes as f64 / 1024.0) * 10.0).round() / 10.0,
            "adapter_layers": adapter_layers,
            "pi_runtime": pi_runtime,
        });
        if let Some(ref b) = bench_report {
            payload["bench"] = b.clone();
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).unwrap_or_default()
        );
        return if ok { 0 } else { 1 };
    }

    println!(
        "[ap doctor] agent-primitives v{} ({}/{}) -> OK (Pure-Rust single binary, zero external runtime)",
        env!("CARGO_PKG_VERSION"),
        std::env::consts::OS,
        std::env::consts::ARCH
    );
    if fts5_ok {
        println!("  [OK] Engine Core       : Bundled SQLite FTS5/BM25 + 7 embedded modules ready");
    } else {
        println!("  [FAIL] Engine Core     : Bundled SQLite FTS5 failed");
    }
    if ast_ok {
        println!(
            "  [OK] AST Syntax Gate   : 10 native AST languages ready (Python, TypeScript/TSX, JavaScript, Go, Rust, C, C++20, Solidity, Vyper, Move)"
        );
    } else {
        println!("  [FAIL] AST Syntax Gate : One or more AST grammars failed initialization");
    }

    #[cfg(windows)]
    {
        let has_pwsh7 = crate::exec::probe_pwsh7().is_some();
        let git_bash = crate::exec::probe_git_bash();
        let py_utf8 = std::env::var("PYTHONUTF8").ok().as_deref() == Some("1");
        println!(
            "  [OK] Windows Shell     : pwsh7={}, git-bash={}, PYTHONUTF8={} (`ap exec` auto-heals UTF-8, `&&`, `curl.exe` & POSIX pipes)",
            if has_pwsh7 { "yes" } else { "no (PS 5.1)" },
            if git_bash.is_some() { "yes" } else { "no" },
            if py_utf8 { "1" } else { "auto-injected by ap" }
        );
    }
    #[cfg(not(windows))]
    {
        println!(
            "  [OK] Host Shell        : POSIX sh + UTF-8 lock & deadlock-free timeout shield ready"
        );
    }

    if let Some(bp) = browser_found {
        println!("  [OK] Browser Smoke CDP : READY ({bp}) — 0-MB native headless verification");
    } else {
        println!("  [INFO] Browser Smoke   : HTTP/API smoke ready (install Edge/Chrome to enable DOM CDP)");
    }

    if !detected.is_empty() {
        println!("  [OK] Detected Agents   : {}", detected.join(", "));
    }
    let wiring_badge = if global_bin_hint.is_some() {
        "[WARN]"
    } else {
        "[OK]"
    };
    println!(
        "  {wiring_badge} Agent Wiring      : {wired_mcp_count} MCP config(s), {wired_hooks_count} hook/extension(s), global bin={} | ~/.ap/sieve: {sieve_archives} archive(s) ({:.1} KB)",
        global_bin_version.as_deref().unwrap_or(if installed { "unverified" } else { "not installed" }),
        sieve_bytes as f64 / 1024.0
    );
    if let Some(hint) = global_bin_hint {
        println!("         -> {hint}");
    }
    let clients = configured
        .map(|row| {
            let label = format!("{}={}", row.harness, row.mcp_profile);
            if row.mcp_entries > 1 {
                format!("{label} ({} entries)", row.mcp_entries)
            } else {
                label
            }
        })
        .collect::<Vec<_>>()
        .join(", ");
    println!(
        "         MCP configured  : {} (default user files only, connection not checked)",
        if clients.is_empty() {
            "none detected"
        } else {
            &clients
        }
    );
    for issue in &wiring.issues {
        println!(
            "         MCP config      : {} ({})",
            issue.harness, issue.reason
        );
    }
    let wired_n = wired_harnesses.len();
    println!(
        "  [OK] Adapter Layers    : Core v{} ({mcp_tool_count} MCP tools, 390 idle tok) | model_profile={active_model_profile} (custom={}) | wired_adapters={wired_n}",
        env!("CARGO_PKG_VERSION"),
        stored_profile.is_some()
    );
    if pi_runtime["detected"].as_bool() == Some(true) {
        let accel_present = pi_runtime["accelerator_present"] == true;
        let accel_ok = pi_runtime["accelerator_up_to_date"].as_bool() == Some(true);
        let configured = pi_runtime["mcp_configured"] == true;
        let mcp_ok = pi_runtime["mcp_codemode_wired"].as_bool() == Some(true);
        let cm_ok = pi_runtime["codemode_enabled"].as_bool() == Some(true);
        let model = pi_runtime["default_model"].as_str().unwrap_or("unset");
        let badge = if (accel_present && !accel_ok) || (mcp_ok && !cm_ok) {
            "[WARN]"
        } else if configured || accel_ok {
            "[OK]"
        } else {
            "[INFO]"
        };
        println!(
            "  {badge} Pi Runtime        : model={model}, mcp_configured={configured}, codemode={}, mcp_deferred={}, accelerator={}",
            if cm_ok { "on" } else { "off" },
            if mcp_ok { "yes" } else { "no" },
            if accel_ok { "current" } else if accel_present { "stale" } else { "off (optional)" }
        );
        if pi_runtime["runtime_patches"]["detected"].as_bool() == Some(true) {
            let applied = pi_runtime["runtime_patches"]["applied_count"]
                .as_u64()
                .unwrap_or(0);
            let total = pi_runtime["runtime_patches"]["total_count"]
                .as_u64()
                .unwrap_or(0);
            let ver = pi_runtime["runtime_patches"]["pi_version"]
                .as_str()
                .unwrap_or("?");
            let hint = if applied < total {
                " (run `ap pi patch` to apply)"
            } else {
                ""
            };
            println!(
                "         [pi-patch] Pi v{ver}: {applied}/{total} runtime patches applied{hint}"
            );
        }
        if let Some(hints) = pi_runtime["hints"].as_array() {
            for h in hints.iter().filter_map(Value::as_str) {
                println!("         -> {h}");
            }
        }
        if let Some(recs) = pi_runtime["recommendations"].as_array() {
            for r in recs.iter().filter_map(Value::as_str) {
                println!("         [tune] {r}");
            }
        }
    }
    if let Some(ref b) = bench_report {
        let total_ms = b["total_ms"].as_f64().unwrap_or(0.0);
        let sh_ms = b["shell_vs_builtin"]["shell_spawn_ms"]
            .as_f64()
            .unwrap_or(0.0);
        let bi_ms = b["shell_vs_builtin"]["builtin_ls_read_ms"]
            .as_f64()
            .unwrap_or(0.0);
        let sp_x = b["shell_vs_builtin"]["speedup_x"].as_f64().unwrap_or(0.0);
        let ast_ms = b["ast"]["atlas_scan_ms"].as_f64().unwrap_or(0.0);
        let sym_n = b["ast"]["symbols_indexed"].as_u64().unwrap_or(0);
        let sym_s = b["ast"]["symbols_per_sec"].as_u64().unwrap_or(0);
        let sp_ms = b["ast"]["splice_view_ms"].as_f64().unwrap_or(0.0);
        let sv_pct = b["sieve"]["compression_pct"].as_f64().unwrap_or(0.0);
        let sv_ms = b["sieve"]["latency_ms"].as_f64().unwrap_or(0.0);
        let sv_raw = b["sieve"]["raw_bytes"].as_u64().unwrap_or(0);
        let sv_dig = b["sieve"]["digest_bytes"].as_u64().unwrap_or(0);
        println!("  [OK] Self-Bench ({total_ms:.1} ms total):");
        println!(
            "         Shell vs Built-in : {sh_ms:.2} ms shell spawn vs {bi_ms:.2} ms in-process ls+read ({sp_x:.1}x faster)"
        );
        println!(
            "         Tree-sitter AST   : {sym_n} symbols in {ast_ms:.2} ms ({sym_s} sym/s) | ap-splice view: {sp_ms:.2} ms"
        );
        println!(
            "         ap-sieve Log Diet : {sv_raw} B -> {sv_dig} B (-{sv_pct:.1}%) in {sv_ms:.2} ms"
        );
    }
    println!(
        "  Tip: Run `ap stats` (or `ap ui`) anytime to view saved tokens, ROI & prevented crashes."
    );
    if ok {
        0
    } else {
        1
    }
}

pub fn cmd_status(dir_opt: Option<&str>, home_opt: Option<&str>) -> i32 {
    let repo_dir = fs::canonicalize(dir_opt.unwrap_or(".")).unwrap_or_else(|_| PathBuf::from("."));
    let home = home_opt
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(default_home_dir);
    let local_skills: Vec<&str> = ALL_PRIMITIVES
        .iter()
        .copied()
        .filter(|nm| {
            repo_dir
                .join(".agents")
                .join("skills")
                .join(nm)
                .join("SKILL.md")
                .is_file()
        })
        .collect();
    let has_fence = fs::read_to_string(repo_dir.join("AGENTS.md"))
        .map(|s| s.contains(FENCE_START))
        .unwrap_or(false);
    println!("[ap status]");
    println!(
        "  - Repo ({}): {}/7 primitives ({}), AGENTS.md wired={has_fence}",
        posix(&repo_dir),
        local_skills.len(),
        if local_skills.is_empty() {
            "none".to_string()
        } else {
            local_skills.join(", ")
        }
    );
    for sp in HARNESS_SPECS {
        let st_dir = home.join(sp.skill_dirs[0]);
        let installed: Vec<&str> = ALL_PRIMITIVES
            .iter()
            .copied()
            .filter(|nm| st_dir.join(nm).join("SKILL.md").is_file())
            .collect();
        let rf_wired = fs::read_to_string(home.join(sp.rule_file))
            .map(|s| s.contains(FENCE_START))
            .unwrap_or(false);
        if !installed.is_empty() || rf_wired {
            println!(
                "  - Global [{}] ({}): {}/7 primitives, rules wired={rf_wired}",
                sp.id,
                posix(&st_dir),
                installed.len()
            );
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installed_commands_retain_literal_path_characters() {
        let path = "a user's $tools/ap";
        assert_eq!(installed_command(path, true), "& 'a user''s $tools/ap'");
        assert_eq!(installed_command(path, false), r"'a user'\''s $tools/ap'");
        assert_eq!(installed_command("bin/ap", true), "bin/ap");
    }

    #[test]
    fn build_comparison_checks_equal_length_files_to_the_end() {
        let tmp = tempfile::tempdir().unwrap();
        let a = tmp.path().join("running");
        let b = tmp.path().join("installed");
        let mut bytes = vec![0; 65537];
        fs::write(&a, &bytes).unwrap();
        assert!(matching_executables(&a, &b).is_err());
        fs::write(&b, &bytes).unwrap();
        assert!(matching_executables(&a, &b).unwrap());
        *bytes.last_mut().unwrap() = 1;
        fs::write(&b, &bytes).unwrap();
        assert!(!matching_executables(&a, &b).unwrap());
        fs::write(&b, &bytes[..65536]).unwrap();
        assert!(!matching_executables(&a, &b).unwrap());
    }

    #[test]
    fn toml_mcp_upsert_and_remove_preserves_existing_tables() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("config.toml");
        let seed = "\
# user comment preserved
model = \"gpt-5-codex\"

[features]
shell_tool = true

[plugins.\"sample@bundled\"]
enabled = true
";
        fs::write(&cfg, seed).unwrap();

        merge_toml_mcp_server(&cfg, "/usr/local/bin/ap", "full");
        let configured = || mcp_config("codex", &cfg).unwrap().map(|m| m.profile);
        assert_eq!(configured(), Some("full"));
        let after_full = fs::read_to_string(&cfg).unwrap();
        assert!(after_full.contains("# user comment preserved"));
        assert!(after_full.contains("[features]\nshell_tool = true"));
        assert!(after_full.contains("[plugins.\"sample@bundled\"]\nenabled = true"));
        assert!(after_full.contains("[mcp_servers.agent-primitives]"));

        merge_toml_mcp_server(&cfg, "/usr/local/bin/ap", "core");
        assert_eq!(configured(), Some("core"));
        let after_core = fs::read_to_string(&cfg).unwrap();
        assert_eq!(
            after_core.matches("[mcp_servers.agent-primitives]").count(),
            1
        );
        assert!(after_core.contains("args = [\"mcp\", \"--profile\", \"core\"]"));

        merge_toml_mcp_server(&cfg, "/usr/local/bin/ap", "deferred");
        assert_eq!(configured(), Some("deferred"));

        assert!(remove_toml_mcp_server(&cfg));
        assert_eq!(configured(), None);
        let after_rm = fs::read_to_string(&cfg).unwrap();
        assert!(!after_rm.contains("agent-primitives"));
        assert!(after_rm.contains("# user comment preserved"));
        assert!(after_rm.contains("[features]\nshell_tool = true"));
        assert!(after_rm.contains("[plugins.\"sample@bundled\"]\nenabled = true"));

        let standalone = dir.path().join("only_ap.toml");
        merge_toml_mcp_server(&standalone, "/usr/local/bin/ap", "core");
        assert!(standalone.is_file());
        assert!(remove_toml_mcp_server(&standalone));
        assert!(!standalone.exists());
    }

    #[test]
    fn inspect_pi_runtime_recognizes_v161_notices_and_legacy_cache_miss_setting() {
        let dir = tempfile::tempdir().unwrap();
        let pi_agent = dir.path().join(".pi").join("agent");
        fs::create_dir_all(&pi_agent).unwrap();

        // Pi v1.6.1 nested notices.cacheMisses = true
        fs::write(
            pi_agent.join("settings.json"),
            r#"{"defaultProvider":"deepseek","defaultModel":"deepseek-flash","notices":{"cacheMisses":true}}"#,
        )
        .unwrap();
        let r1 = inspect_pi_runtime(dir.path(), None);
        assert_eq!(r1["show_cache_miss_notices"], true);
        let recs1 = r1["recommendations"].as_array().unwrap();
        assert!(
            !recs1
                .iter()
                .any(|x| x.as_str().unwrap_or("").contains("cacheMisses")),
            "notices.cacheMisses=true must silence cache-miss recommendation: {recs1:?}"
        );

        // Legacy showCacheMissNotices = true still recognized
        fs::write(
            pi_agent.join("settings.json"),
            r#"{"defaultProvider":"deepseek","defaultModel":"deepseek-flash","showCacheMissNotices":true}"#,
        )
        .unwrap();
        let r2 = inspect_pi_runtime(dir.path(), None);
        assert_eq!(r2["show_cache_miss_notices"], true);

        // Missing notice triggers v1.6.1 notices.cacheMisses recommendation
        fs::write(
            pi_agent.join("settings.json"),
            r#"{"defaultProvider":"deepseek","defaultModel":"deepseek-flash"}"#,
        )
        .unwrap();
        let r3 = inspect_pi_runtime(dir.path(), None);
        assert_eq!(r3["show_cache_miss_notices"], false);
        let recs3 = r3["recommendations"].as_array().unwrap();
        assert!(recs3
            .iter()
            .any(|x| x.as_str().unwrap_or("").contains("notices")));
    }

    #[test]
    fn pi_accelerator_ts_node_verifies_yield_masking_scrubbing_bash_and_sub_llm_retry() {
        let node_ok = std::process::Command::new("node")
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if !node_ok {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let ts_path = dir.path().join("zz-ap-accelerator.ts");
        let rendered = render_pi_accelerator_ts("ap");
        // Guard existing integration invariants
        assert!(rendered.contains("MASK_HIGH_WATER_TOKENS = 180000"));
        assert!(rendered.contains("highWaterTokens: 210000"));
        assert!(rendered.contains("staleCharsFallback: 360000"));
        fs::write(&ts_path, &rendered).unwrap();

        let prof_yield = dir.path().join("profile-yield.json");
        fs::write(
            &prof_yield,
            r#"{"schema_version":1,"model_profile":"auto","yield_compact":true}"#,
        )
        .unwrap();
        let prof_small = dir.path().join("profile-small.json");
        fs::write(
            &prof_small,
            r#"{"schema_version":1,"model_profile":"small"}"#,
        )
        .unwrap();
        let settings_p = dir.path().join("settings.json");
        fs::write(
            &settings_p,
            r#"{"compaction":{"reserveTokens":16384,"modelOverrides":{"deepseek/deepseek-flash":{"reserveTokens":840000}}}}"#,
        )
        .unwrap();

        let url = format!("file:///{}", ts_path.to_string_lossy().replace('\\', "/"));
        let py_str = prof_yield.to_string_lossy().replace('\\', "/");
        let ps_str = prof_small.to_string_lossy().replace('\\', "/");
        let st_str = settings_p.to_string_lossy().replace('\\', "/");

        let script = format!(
            r#"
import assert from "node:assert/strict";
import mod from "{url}";
import {{
  loadApProfile,
  shouldYieldCompaction,
  readModelCompactionTriggerTokens,
  resolveEffectiveMaskHighWaterTokens,
  scrubLeakedToolMarkup,
  repairHallucinatedToolName,
  normalizeRepairedToolArgs,
  healCommand,
  classifyCodemodeFailureTip,
  callSubLlmWithRetry,
  isNonRetryableSubLlmError,
}} from "{url}";

// 1. Profile + yield_compact protocol
const py = loadApProfile("{py_str}");
assert.strictEqual(py?.yieldCompact, true);
const ps = loadApProfile("{ps_str}");
assert.strictEqual(ps?.sieveHardChars, 10000);
assert.strictEqual(shouldYieldCompaction({{ compactionClaimed: true }}), true);
assert.strictEqual(shouldYieldCompaction({{ envYieldCompact: "1" }}), true);
assert.strictEqual(shouldYieldCompaction({{ profileYieldCompact: true }}), true);
assert.strictEqual(shouldYieldCompaction({{ peerClaimed: true }}), true);
assert.strictEqual(shouldYieldCompaction({{}}), false);

// 2. Dynamic masking threshold: preserve emergency 210k on deep-cache-discount models (never bust hot KV-cache before 160k compaction!), while standard models cap at 85%
const trigger = readModelCompactionTriggerTokens({{ provider: "deepseek", id: "flash-auto", contextWindow: 1000000 }}, "{st_str}");
assert.strictEqual(trigger, 160000);
const effMaskDeep = resolveEffectiveMaskHighWaterTokens({{ deepCacheDiscount: true, compactionTriggerTokens: trigger }});
assert.strictEqual(effMaskDeep, 210000, "deepCacheDiscount models must NOT clamp below 160k compaction trigger");
const effMaskStd = resolveEffectiveMaskHighWaterTokens({{ deepCacheDiscount: false, compactionTriggerTokens: trigger }});
assert.strictEqual(effMaskStd, 136000, "standard models must clamp below 85% of 160k compaction trigger");

// 3. Tool alias + arg healing + DSML/tool_call scrubbing
const active = new Set(["bash", "read", "edit", "write", "codemode", "grep"]);
assert.strictEqual(repairHallucinatedToolName("run_bash", active), "bash");
assert.strictEqual(repairHallucinatedToolName("str_replace", active), "edit");
assert.strictEqual(repairHallucinatedToolName("js_eval", active), "codemode");
assert.deepStrictEqual(normalizeRepairedToolArgs("edit", {{ file: "a.ts", old_text: "x", new_text: "y" }}).args, {{ path: "a.ts", oldText: "x", newText: "y" }});
assert.deepStrictEqual(normalizeRepairedToolArgs("bash", {{ shell_command: "ls" }}).args, {{ command: "ls" }});
const scrubbed = scrubLeakedToolMarkup('before <|DSML|function_calls><|DSML|invoke name="bash"></|DSML|invoke></|DSML|function_calls> <tool_call>{{"name":"read"}}</tool_call> after');
assert.strictEqual(scrubbed.replace(/\s+/g, " "), "before after");
assert.ok(!scrubbed.includes("DSML") && !scrubbed.includes("tool_call"));

// 4. RSI bash rewrites (2>&1, ls | head, cat | grep | head, strict pass-through on semantic-changing pipes)
assert.ok(healCommand("ls -la src 2>&1 | head -n 10", "bash")?.includes('ls "src" -a --depth 1 --limit 10'));
assert.strictEqual(healCommand("ls -lt --color=never src | tail -n 5", "bash"), undefined);
assert.strictEqual(healCommand("ls -r | head -10", "bash"), undefined);
assert.strictEqual(healCommand("ls --reverse | head -10", "bash"), undefined);
assert.strictEqual(healCommand("ls src 2>&1 | grep -i foo | head -n 15", "bash"), undefined);
assert.ok(healCommand("cat app.log 2>&1 | grep -in 'error' | head -n 20", "bash")?.includes('search --max 20 -i'));
assert.ok(!healCommand("cat Makefile | grep -i build", "bash")?.includes('"ap" search'));
assert.ok(healCommand("head -n 25 README.md 2>&1", "bash")?.includes('read "README.md" --lines 1-25'));

// 5. Codemode failure tip retains all contract phrases + live JSON.stringify/JSON.parse hints
const tip = classifyCodemodeFailureTip("TypeError: cannot read property 'slice' of undefined");
assert.ok(tip.includes("VOID output printer"));
assert.ok(tip.includes("JSON.stringify(undefined)"));
assert.ok(tip.includes("res?.output"));
const parseObjTip = classifyCodemodeFailureTip("SyntaxError: unexpected token: 'object'");
assert.ok(parseObjTip.includes("ALREADY return structured JS objects"));

// 6. Sub-LLM retry: retries transient stopReason=error, NEVER retries 402 insufficient balance, never false-positives bare numbers
assert.strictEqual(isNonRetryableSubLlmError("HTTP 402 Insufficient Balance"), true);
assert.strictEqual(isNonRetryableSubLlmError("ECONNRESET socket hang up"), false);
assert.strictEqual(isNonRetryableSubLlmError("Connection reset after 404 ms"), false);
assert.strictEqual(isNonRetryableSubLlmError("ECONNRESET while reading 422 bytes"), false);
let callsTransient = 0;
const okResp = await callSubLlmWithRetry(
  {{
    modelRegistry: {{
      find: (_p, id) => ({{ provider: "deepseek", id }}),
      streamSimple: () => ({{
        async result() {{
          callsTransient += 1;
          if (callsTransient === 1) return {{ stopReason: "error", errorMessage: "ECONNRESET" }};
          return {{ stopReason: "stop", content: [{{ type: "text", text: "recovered" }}] }};
        }}
      }})
    }}
  }},
  {{ provider: "deepseek", id: "flash-auto" }},
  {{}},
  {{ unwrapVirtual: true, retryDelayMs: 5, timeoutMs: 2000 }}
);
assert.strictEqual(callsTransient, 2);
assert.strictEqual(okResp?.stopReason, "stop");

let calls402 = 0;
const resp402 = await callSubLlmWithRetry(
  {{
    modelRegistry: {{
      streamSimple: () => ({{
        async result() {{
          calls402 += 1;
          return {{ stopReason: "error", errorMessage: "402 Insufficient Balance" }};
        }}
      }})
    }}
  }},
  {{ provider: "deepseek", id: "deepseek-flash" }},
  {{}},
  {{ retryDelayMs: 5, timeoutMs: 2000 }}
);
assert.strictEqual(calls402, 1, "402 must NEVER be retried");
assert.strictEqual(resp402?.stopReason, "error");

// 7. Extension hook wiring: ap:claim_compaction, context scrub, message_end stopReason=toolUse, agent_before_settle yield
const handlers = new Map();
const eventSubs = new Map();
const fakePi = {{
  on(ev, fn) {{ handlers.set(ev, fn); }},
  events: {{
    on(ch, fn) {{ eventSubs.set(ch, fn); }},
    emit(ch) {{ eventSubs.get(ch)?.(); }},
  }},
  getActiveTools: () => ["bash", "read", "edit", "write", "codemode"],
}};
mod(fakePi);

// agent_before_settle must yield when continue===true or entries non-empty
const settleFn = handlers.get("agent_before_settle");
assert.strictEqual(settleFn({{ outcome: "completed", continue: true, entries: [] }}, {{}}), undefined);
assert.strictEqual(settleFn({{ outcome: "completed", continue: false, entries: [{{ type: "custom_message" }}] }}, {{}}), undefined);

// context hook scrubs leaked DSML on assistant without toolCall, leaves clean messages untouched
const ctxFn = handlers.get("context");
assert.strictEqual(ctxFn({{ messages: [{{ role: "assistant", content: [{{ type: "text", text: "clean" }}] }}] }}), undefined);
const scrubbedCtx = ctxFn({{ messages: [{{ role: "assistant", content: [{{ type: "text", text: 'hi <tool_call>{{"name":"bash"}}</tool_call>' }}] }}] }});
assert.strictEqual(scrubbedCtx?.messages?.[0]?.content?.[0]?.text, "hi");

// message_end sets stopReason: "toolUse" on DSML recovery and heals native arg aliases
const msgEndFn = handlers.get("message_end");
const recMsg = msgEndFn({{ message: {{ role: "assistant", stopReason: "stop", content: [{{ type: "text", text: '<|DSML|invoke name="bash"><|DSML|parameter name="command">echo ok</|DSML|parameter></|DSML|invoke>' }}] }} }});
assert.strictEqual(recMsg?.message?.stopReason, "toolUse");
assert.strictEqual(recMsg?.message?.content?.[0]?.type, "toolCall");
const argHealMsg = msgEndFn({{ message: {{ role: "assistant", stopReason: "toolUse", content: [{{ type: "toolCall", id: "1", name: "bash", arguments: {{ cmd: "pwd" }} }}] }} }});
assert.strictEqual(argHealMsg?.message?.content?.[0]?.arguments?.command, "pwd");

// session_before_compact yields after ap:claim_compaction event
fakePi.events.emit("ap:claim_compaction");
const compactFn = handlers.get("session_before_compact");
const compactRes = await compactFn({{ preparation: {{ firstKeptEntryId: "x", tokensBefore: 100000, messagesToSummarize: [{{ role: "user", content: "hi" }}] }} }}, {{ model: {{ provider: "deepseek", id: "deepseek-flash" }}, modelRegistry: {{ streamSimple: () => {{ throw new Error("should not call LLM when yielded"); }} }} }});
assert.strictEqual(compactRes, undefined);
console.log("OK_PI_ACCELERATOR_NODE");
"#
        );
        let suite_mjs = dir.path().join("adversarial_suite.mjs");
        std::fs::write(&suite_mjs, &script).unwrap();
        let run = std::process::Command::new("node")
            .args(["--experimental-strip-types", "--no-warnings"])
            .arg(&suite_mjs)
            .output()
            .unwrap();
        assert!(
            run.status.success(),
            "Node accelerator verification failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&run.stdout),
            String::from_utf8_lossy(&run.stderr)
        );
    }

    #[test]
    fn pi_accelerator_adversarial_metamorphic_and_live_ap_cli_suite() {
        let node_ok = std::process::Command::new("node")
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if !node_ok {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let fixture_dir = dir.path().join("src");
        fs::create_dir_all(&fixture_dir).unwrap();
        let sample_file = fixture_dir.join("sample.log");
        fs::write(
            &sample_file,
            "alpha line 1\nERROR token_abc=42\nwarn foo bar\nERROR token_xyz=99\nbeta line 5\n",
        )
        .unwrap();
        let ts_path = dir.path().join("zz-ap-accelerator.ts");
        fs::write(&ts_path, render_pi_accelerator_ts("ap")).unwrap();

        let url = format!("file:///{}", ts_path.to_string_lossy().replace('\\', "/"));
        let fix_dir_s = fixture_dir.to_string_lossy().replace('\\', "/");
        let sample_s = sample_file.to_string_lossy().replace('\\', "/");

        // 65+ adversarial / metamorphic assertions + export every rewritten `"ap" ...` command for live in-process ap CLI verification
        let script = format!(
            r#"
import assert from "node:assert/strict";
import {{ spawnSync }} from "node:child_process";
import {{ existsSync, writeFileSync }} from "node:fs";
import initAccelerator, {{
  healCommand,
  healCodemodeSource,
  guardEphemeralServerCommand,
  scrubLeakedToolMarkup,
  extractDsmlToolCalls,
  extractXmlJsonToolCalls,
  isNonRetryableSubLlmError,
  callSubLlmWithRetry,
  classifyCodemodeFailureTip,
  isDeepSeekModel,
  snapshotProviderRequestHashes,
  classifyCacheDropCause,
  resolveEffectiveMaskHighWaterTokens,
  normCmdFingerprint,
  detectShellLoopPattern,
  isSieveSelfCommand,
  isSieveSelfCodemode,
  shouldSkipAutoSieveForSelf,
  SIEVE_SELF_MAX_BYPASS_CHARS,
  formatAutoSieveDigest,
  healMsysPathConv,
  healBashPowerShellCommand,
}} from "{url}";

const DIR = "{fix_dir_s}";
const FILE = "{sample_s}";

// A) MUST PASS THROUGH (undefined) or NOT emit ap search/ls/read — semantic preservation invariants (34 cases)
const mustNotRewriteToAp = [
  // ls semantic traps (reverse sort, multi-dir, glob, tail/grep format & >120 truncation)
  `ls -r | head -10`,
  `ls -lr ${{DIR}} | head -n 5`,
  `ls --reverse ${{DIR}} | head -n 5`,
  `ls -la ${{DIR}} ${{DIR}} | head -n 10`,
  `ls ${{DIR}}/*.log | head -n 5`,
  `ls -la ${{DIR}} | tail -n 5`,
  `ls -1 ${{DIR}} | tail -n 3`,
  `ls -la ${{DIR}} | grep "^d"`,
  `ls -la ${{DIR}} | grep "Nov"`,
  `ls ${{DIR}} 2>&1 | grep -v foo | head -n 10`,
  `ls -R ${{DIR}} | head -n 10`,
  `(ls ${{DIR}}) | head -n 5`,
  `ls ${{DIR}} & head -n 5`,
  // cat + grep semantic traps (-w unsupported, -c format, -l format, bare cat|grep, sort -u order, multi-file, && / || exit-code)
  `cat ${{FILE}} ${{FILE}} | head -n 5`,
  `cat ${{FILE}} | grep ERROR`,
  `cat ${{FILE}} | grep -n ERROR`,
  `cat ${{FILE}} | grep -w ERROR`,
  `cat ${{FILE}} | grep -w ERROR | head -n 5`,
  `grep -rnw ERROR ${{DIR}}`,
  `grep -w ERROR ${{FILE}} | head -n 5`,
  `rg --word-regexp ERROR ${{DIR}} | head -n 5`,
  `cat ${{FILE}} | grep -c ERROR`,
  `cat ${{FILE}} | grep -c ERROR | head -n 5`,
  `cat ${{FILE}} | grep -l ERROR | head -n 5`,
  `cat ${{FILE}} | grep -n ERROR | sort -u | head -n 10`,
  `grep -n ERROR ${{FILE}} | sort -u | head -n 10`,
  `cat ${{FILE}} | grep ERROR | wc -l`,
  `cat ${{FILE}} | grep ERROR && echo found`,
  `cat ${{FILE}} | grep ERROR | head -n 5 && echo found`,
  `grep ERROR ${{FILE}} || echo missing`,
  // 2>&1 boundary / quoting / subshell traps
  `echo foo2>&1 | head -n 1`,
  `echo "a | b" 2>&1 | head -n 1`,
  `head -n 5 ${{FILE}} ${{FILE}}`,
  `ls ${{DIR}} 2>&12 | head -n 5`,
];
for (const cmd of mustNotRewriteToAp) {{
  const out = healCommand(cmd, "bash");
  const badAp = typeof out === "string" && /"ap"\s+(?:search|ls|read)\b/.test(out);
  assert.strictEqual(badAp, false, `Semantic trap must NOT rewrite to ap: ${{cmd}} => ${{out}}`);
}}

// Fast-path A3 regression: `cat f | grep -E "a|b"` MUST NEVER inject `-o`
const catE = healCommand(`cat ${{FILE}} | grep -E "ERROR|warn" | head -n 10`, "bash");
assert.ok(catE && catE.includes(`"ap" search --max 10`), `expected safe ap search, got: ${{catE}}`);
assert.ok(!catE.includes(" -o"), `cat | grep -E must never inject -o: ${{catE}}`);

// A hyphen inside an ordinary path is part of the filename.
for (const cmd of ["cat @ | head -n 2", "head -n 3 @", "tail -n 2 @", "sed -n '2,3p' @", "cat @ | grep ERROR | head -n 2"]) {{
  const regular = healCommand(cmd.replace("@", "build_1/my_log.txt"), "bash");
  const hyphen = healCommand(cmd.replace("@", "build-1/my-log.txt"), "bash");
  assert.ok(regular && regular.includes("build_1/my_log.txt"), cmd);
  assert.equal(hyphen, regular.replace("build_1/my_log.txt", "build-1/my-log.txt"), cmd);
}}

// Fast-path A3 positive: explicit `cat f | grep -oE` still accelerates safely (and without -n/-A)
const catOE = healCommand(`cat ${{FILE}} | grep -oE 'token_[a-z]+'`, "bash");
assert.ok(catOE && catOE.includes("rg -a --no-ignore -o"), `expected rg -o fast-path: ${{catOE}}`);
const catNoDropN = healCommand(`cat ${{FILE}} | grep -on 'token_[a-z]+'`, "bash");
assert.ok(!catNoDropN?.includes("rg -a --no-ignore -o"), `must not drop -n in Fast-path A3: ${{catNoDropN}}`);

// B) Safe positive rewrites -> verify output AND collect all `"ap" ...` invocations for live Rust CLI execution (18 cases)
const positiveCases = [
  [`ls -la ${{DIR}} | head -n 5`, `"ap" ls`],
  [`ls -la ${{DIR}} 2>&1 | head -n 5`, `"ap" ls`],
  [`ls -t --color=never ${{DIR}} | head -n 5`, `"ap" ls`],
  [`ls -S --group-directories-first ${{DIR}} 2>/dev/null | head -5`, `"ap" ls`],
  [`ls -A --human-readable ${{DIR}} 2>&1|head -n 4`, `"ap" ls`],
  [`cat ${{FILE}} | head -n 3`, `"ap" read`],
  [`cat ${{FILE}} 2>&1 | tail -n 2`, `"ap" read`],
  [`cat ${{FILE}} | sed -n '1,3p'`, `"ap" read`],
  [`head -n 3 ${{FILE}} 2>&1`, `"ap" read`],
  [`tail -n 2 ${{FILE}} 2>&1`, `"ap" read`],
  [`sed -n '2,4p' ${{FILE}} 2>&1`, `"ap" read`],
  [`cat ${{FILE}} 2>&1 | grep -i error | head -n 5`, `"ap" search`],
  [`cat ${{FILE}} | grep -E "ERROR|warn" | head -n 5`, `"ap" search`],
  [`cat ${{FILE}} | egrep -i "error|warn" | cut -c 1-80`, `"ap" search`],
  [`cat ${{FILE}} | fgrep "token_abc" | head -n 3`, `"ap" search`],
  [`grep -in "error" ${{FILE}} 2>&1 | head -n 5`, `"ap" search`],
  [`grep -oE "token_[a-z]+" ${{FILE}} | sort -u | head -n 5`, `"ap" search`],
  [`grep -rn "ERROR" ${{DIR}}`, `"ap" search`],
  [`grep -rlI "ERROR" ${{DIR}} | head -n 5`, `"ap" search`],
  [`grep -rnI -C 1 "ERROR" ${{DIR}}`, `"ap" search`],
];

function splitShellArgs(cmdStr) {{
  const out = [];
  let cur = "";
  let q = null;
  for (let i = 0; i < cmdStr.length; i++) {{
    const c = cmdStr[i];
    if (q) {{
      if (c === q) {{ q = null; continue; }}
      if (q === '"' && c === "\\" && i + 1 < cmdStr.length) {{ cur += cmdStr[++i]; continue; }}
      cur += c;
    }} else if (c === "'" || c === '"') {{
      q = c;
    }} else if (/\s/.test(c)) {{
      if (cur.length > 0) {{ out.push(cur); cur = ""; }}
    }} else {{
      cur += c;
    }}
  }}
  if (cur.length > 0) out.push(cur);
  return out;
}}

const emittedApInvocations = [];
for (const [cmd, expectedPrefix] of positiveCases) {{
  const rewritten = healCommand(cmd, "bash");
  assert.ok(rewritten && rewritten.startsWith(expectedPrefix), `Expected ${{expectedPrefix}} for ${{cmd}}, got ${{rewritten}}`);
  emittedApInvocations.push(splitShellArgs(rewritten));
}}

// C) isNonRetryableSubLlmError positive & negative matrix (14 cases)
for (const e of [
  "HTTP 402 Insufficient Balance",
  "HTTP/1.1 401 Unauthorized",
  "HTTP/2 403 Forbidden",
  "status: 400 Bad Request",
  "status code=422 Unprocessable",
  "402 Insufficient Balance",
  "invalid_api_key provided",
  "context_length_exceeded",
]) {{
  assert.strictEqual(isNonRetryableSubLlmError(e), true, `Expected non-retryable: ${{e}}`);
}}
for (const e of [
  "Error at line 400 of stream",
  "Connection reset after 404 ms",
  "ECONNRESET while reading 422 bytes",
  "terminated: read ECONNRESET",
  "getaddrinfo ENOTFOUND api.deepseek.com",
  "HTTP 502 Bad Gateway",
]) {{
  assert.strictEqual(isNonRetryableSubLlmError(e), false, `Expected retryable: ${{e}}`);
}}

// D) scrubLeakedToolMarkup preserves inline & fenced code blocks (incl. 4-backtick nested, unclosed-to-EOF, double-backtick, escaped \` + no-op KV-cache identity)
assert.strictEqual(scrubLeakedToolMarkup("Use `<|DSML|invoke>` syntax in tests"), "Use `<|DSML|invoke>` syntax in tests");
const fencedXml = "Here is ```xml\n<tool_call>{{\"name\":\"bash\"}}</tool_call>\n``` example";
assert.strictEqual(scrubLeakedToolMarkup(fencedXml), fencedXml);
const tildeFence = "~~~xml\n<|DSML|invoke name=\"bash\"></|DSML|invoke>\n~~~";
assert.strictEqual(scrubLeakedToolMarkup(tildeFence), tildeFence);
const nested4Fence = "````md\n```xml\n<|DSML|invoke name=\"bash\">x</|DSML|invoke>\n```\n````";
assert.strictEqual(scrubLeakedToolMarkup(nested4Fence), nested4Fence);
const unclosedFence = "Intro\n```xml\n<|DSML|invoke name=\"bash\">example</|DSML|invoke>";
assert.strictEqual(scrubLeakedToolMarkup(unclosedFence), unclosedFence);
const doubleBtInline = "Use `` `<|DSML|invoke>` `` inline.";
assert.strictEqual(scrubLeakedToolMarkup(doubleBtInline), doubleBtInline);
const escBtShield = "Here is \\`not code <tool_call>{{\"name\":\"bash\"}}</tool_call>\\` ok";
assert.ok(!scrubLeakedToolMarkup(escBtShield).includes("tool_call"));
const escBtBeforeCode = "Note \\` here then `<tool_call>inside_real_code</tool_call>` end";
assert.strictEqual(scrubLeakedToolMarkup(escBtBeforeCode), escBtBeforeCode);
const noopWithTripleNl = "Example:\n```md\nline1\n\n\n<|DSML|invoke>\n```\n";
assert.strictEqual(scrubLeakedToolMarkup(noopWithTripleNl), noopWithTripleNl, "no-op scrub must never mutate KV-cache prefix");
const mixedLeak = "Keep `<code>` and <tool_call>{{\"name\":\"bash\"}}</tool_call> done";
assert.strictEqual(scrubLeakedToolMarkup(mixedLeak).replace(/\s+/g, " "), "Keep `<code>` and done");
assert.ok(!scrubLeakedToolMarkup("raw <|DSML|function_calls><|DSML|invoke name=\"x\"></|DSML|invoke></|DSML|function_calls> end").includes("DSML"));
assert.strictEqual(isDeepSeekModel({{ provider: "deepseek", id: "flash-auto" }}), true);
assert.strictEqual(isDeepSeekModel({{ provider: "anthropic", id: "claude-sonnet" }}), false);
assert.strictEqual(isDeepSeekModel({{ provider: "google", id: "gemini-flash-auto" }}), false);

// E) Codemode tips for #50 top live crashes
assert.ok(classifyCodemodeFailureTip("TypeError: cannot read property 'slice' of undefined").includes("JSON.stringify(undefined)"));
assert.ok(classifyCodemodeFailureTip("SyntaxError: unexpected token: 'object'").includes("ALREADY return structured JS objects"));

// F) Cycle 3 regression checks: guardEphemeralServerCommand, healCodemodeSource balanced JSON.stringify().slice,
//    Fast-path A2b/A3/A4/ls/grep/heredoc/REDIR_NUL, isNonRetryableSubLlmError 429/paren, callSubLlmWithRetry timeout retry,
//    and before_provider_request retry-safe KV-cache classifier
assert.strictEqual(
  guardEphemeralServerCommand("cd /tmp/site && python -m http.server 8000 &"),
  "cd /tmp/site && timeout 900 python -m http.server 8000 &"
);
assert.strictEqual(
  guardEphemeralServerCommand("echo hi; python -m http.server 8000 &"),
  "echo hi; timeout 900 python -m http.server 8000 &"
);
assert.strictEqual(
  guardEphemeralServerCommand("nohup node proxy.js &"),
  "nohup timeout 900 node proxy.js &"
);
assert.strictEqual(
  guardEphemeralServerCommand("cd /tmp && nohup python3 mitm.py 8899 > m.log 2>&1 &"),
  "cd /tmp && nohup timeout 900 python3 mitm.py 8899 > m.log 2>&1 &"
);
assert.strictEqual(guardEphemeralServerCommand("(cd /tmp && python -m http.server 8000) &"), undefined);
assert.strictEqual(guardEphemeralServerCommand("timeout 60 python -m http.server 8000 &"), undefined);

// Balanced JSON.stringify(...).slice( preventive guard in healCodemodeSource
assert.strictEqual(
  healCodemodeSource("text(JSON.stringify(r.result).slice(0, 200));"),
  'text((JSON.stringify(r.result) ?? "undefined").slice(0, 200));'
);
assert.strictEqual(
  healCodemodeSource("const s = JSON.stringify(foo(a, b(1)), null, 2).slice(0, 50);"),
  'const s = (JSON.stringify(foo(a, b(1)), null, 2) ?? "undefined").slice(0, 50);'
);
assert.strictEqual(
  healCodemodeSource("const s = JSON.stringify(JSON.stringify(x).slice(0, 5)).slice(0, 10);"),
  'const s = (JSON.stringify((JSON.stringify(x) ?? "undefined").slice(0, 5)) ?? "undefined").slice(0, 10);'
);
assert.strictEqual(
  healCodemodeSource("const s = `len=${{JSON.stringify(x).slice(0, 5)}}`;"),
  'const s = `len=${{(JSON.stringify(x) ?? "undefined").slice(0, 5)}}`;'
);
// Must NOT touch optional chaining, already-guarded, strings, comments, regexes, property access, or ASI-unsafe bare newline
for (const untouched of [
  "const s = JSON.stringify(x)?.slice(0, 10);",
  'const s = (JSON.stringify(x) ?? "undefined").slice(0, 10);',
  'const s = "JSON.stringify(x).slice(0, 10)";',
  "// JSON.stringify(x).slice(0, 10)\nconst a = 1;",
  "/* JSON.stringify(x).slice(0, 10) */\nconst a = 1;",
  "const r = /JSON\\.stringify\\(x\\)\\.slice\\(/;",
  "const fn = myObj.JSON.stringify(x).slice(0, 10);",
  "const a = foo\nJSON.stringify(x).slice(0, 10)",
]) {{
  assert.strictEqual(healCodemodeSource(untouched), undefined, `must leave untouched: ${{untouched}}`);
}}
// Live execution check: healed JSON.stringify(undefined).slice(0, 5) returns "undef" without throwing
const healedUndef = healCodemodeSource("return JSON.stringify(undefined).slice(0, 5);");
assert.strictEqual(new Function(healedUndef)(), "undef");

// Bash rewriter Cycle 3 fixes
const echoCat = healCommand('echo header; cat f.txt | grep -o "foo"', "bash");
assert.ok(echoCat && echoCat.includes("echo header;") && echoCat.includes("rg -a --no-ignore -o"));
const breCat = healCommand("cat f.txt | grep -o 'foo\\|bar'", "bash");
assert.ok(breCat && breCat.includes("'foo|bar'"), `BRE must translate for rg: ${{breCat}}`);
const catN = healCommand('cat -n f.txt | grep -o "foo"', "bash");
assert.ok(!catN?.includes("rg -a") && !catN?.includes('"ap" search'), `cat -n must not rewrite to rg/ap: ${{catN}}`);
assert.ok(healCommand("grep -oi 'foo' a.txt b.txt", "bash")?.includes(" -i"));
assert.ok(healCommand('for f in a.txt b.txt; do echo "$f"; grep -oi \'foo\' "$f"; done', "bash")?.includes(" -i"));
assert.strictEqual(healCommand("ls '$HOME' | head -n 5", "bash"), undefined);
assert.ok(healCommand("grep -rla 'pat' . 2>&1", "bash")?.includes('"ap" search -l'));
assert.ok(healCommand("cd /c/foo && grep -rla 'pat' . || true", "bash")?.endsWith("|| true"));
const hdCd = healCommand("cd D:\\foo\\bar && python - <<'PY'\nprint(r'D:\\keep\\me')\nPY", "bash");
assert.ok(hdCd && hdCd.includes("cd D:/foo/bar") && hdCd.includes("print(r'D:\\keep\\me')"));
assert.strictEqual(healCommand("ls>nul", "bash"), "ls> /dev/null");
assert.strictEqual(healCommand('echo "a>nul"', "bash"), undefined);

// isNonRetryableSubLlmError Cycle 3 checks
assert.strictEqual(isNonRetryableSubLlmError("HTTP 429 Too Many Requests: per-minute quota exceeded"), false);
assert.strictEqual(isNonRetryableSubLlmError("DeepSeek API error (402): balance too low"), true);
assert.strictEqual(isNonRetryableSubLlmError("Provider returned 400 Bad Request"), true);
assert.strictEqual(isNonRetryableSubLlmError("Retry after (404 ms)"), false);

// callSubLlmWithRetry must retry internal timeout abort, but NOT caller abort
let toCalls = 0;
const toResp = await callSubLlmWithRetry(
  {{
    modelRegistry: {{
      streamSimple(_m, _c, opts) {{
        toCalls += 1;
        return {{
          result() {{
            if (toCalls === 1) {{
              return new Promise((res) => {{
                opts.signal.addEventListener("abort", () => res({{ stopReason: "aborted", errorMessage: "Request was aborted" }}));
              }});
            }}
            return Promise.resolve({{ stopReason: "stop", content: [{{ type: "text", text: "ok-after-timeout" }}] }});
          }}
        }};
      }}
    }}
  }},
  {{ provider: "deepseek", id: "deepseek-flash" }},
  {{ messages: [] }},
  {{ timeoutMs: 1000, maxAttempts: 2, retryDelayMs: 5 }}
);
assert.strictEqual(toCalls, 2, "internal timeout abort must retry attempt 2");
assert.strictEqual(toResp?.stopReason, "stop");

const callerAc = new AbortController();
let callerAbortCalls = 0;
const callerAbortResp = await callSubLlmWithRetry(
  {{
    modelRegistry: {{
      streamSimple(_m, _c, opts) {{
        callerAbortCalls += 1;
        return {{
          result() {{
            return new Promise((res) => {{
              opts.signal.addEventListener("abort", () => res({{ stopReason: "aborted" }}));
              setTimeout(() => callerAc.abort(), 15);
            }});
          }}
        }};
      }}
    }}
  }},
  {{ provider: "deepseek", id: "deepseek-flash" }},
  {{ messages: [] }},
  {{ signal: callerAc.signal, timeoutMs: 2000, maxAttempts: 2, retryDelayMs: 5 }}
);
assert.strictEqual(callerAbortCalls, 1, "caller abort must never retry");
assert.strictEqual(callerAbortResp?.stopReason, "aborted");

// before_provider_request retry-safe KV-cache drop classification + thinking/system detection
const hMap = new Map();
let dropEvt = null;
const fakePi = {{
  on(ev, fn) {{ hMap.set(ev, fn); }},
  events: {{ on() {{}}, emit(ch, d) {{ if (ch === "ap:cache_drop") dropEvt = d; }} }},
  getActiveTools: () => ["bash", "read"],
}};
initAccelerator(fakePi);
const bpr = hMap.get("before_provider_request");
const te = hMap.get("turn_end");
bpr({{ payload: {{ model: "deepseek-flash", thinking: {{ type: "enabled" }}, tools: [], messages: [{{ role: "system", content: "sysA" }}] }} }});
te({{ message: {{ role: "assistant", content: [], usage: {{ input: 1000, cacheRead: 25000 }} }} }});
// Turn 2 fires twice due to transient retry before turn_end
bpr({{ payload: {{ model: "deepseek-flash", thinking: {{ type: "enabled" }}, tools: [], messages: [{{ role: "system", content: "sysB" }}] }} }});
bpr({{ payload: {{ model: "deepseek-flash", thinking: {{ type: "enabled" }}, tools: [], messages: [{{ role: "system", content: "sysB" }}] }} }});
te({{ message: {{ role: "assistant", content: [], usage: {{ input: 25000, cacheRead: 1000 }} }} }});
assert.strictEqual(dropEvt?.cause, "msg[0]_mutated", "mid-turn retry must preserve real KV-cache drop cause");
const hThink1 = snapshotProviderRequestHashes({{ model: "deepseek-flash", thinking: {{ type: "enabled" }}, tools: [], messages: [] }});
const hThink2 = snapshotProviderRequestHashes({{ model: "deepseek-flash", thinking: {{ type: "disabled" }}, tools: [], messages: [] }});
assert.strictEqual(classifyCacheDropCause(hThink1, hThink2), "thinking_changed");
const hSys1 = snapshotProviderRequestHashes({{ model: "claude", system: "A", tools: [], messages: [] }});
const hSys2 = snapshotProviderRequestHashes({{ model: "claude", system: "B", tools: [], messages: [] }});
assert.strictEqual(classifyCacheDropCause(hSys1, hSys2), "system_changed");

// G) Cycle 4 regression checks:
// 1. CommonMark fence/inline-code isolation for extractDsmlToolCalls & extractXmlJsonToolCalls + §4.5/indent3 nits
const activeTools = new Set(["bash", "read"]);
assert.strictEqual(
  extractXmlJsonToolCalls(
    'Here is an example:\n```xml\n<tool_call>{{"name":"bash","arguments":{{"command":"echo pwned"}}}}</tool_call>\n```\nDone.',
    activeTools,
  ),
  undefined,
  "fenced XML <tool_call> must never extract live tool calls",
);
assert.strictEqual(
  extractDsmlToolCalls(
    'Example DSML:\n```xml\n<｜DSML｜invoke name="bash"><｜DSML｜parameter name="command">echo pwned</｜DSML｜parameter></｜DSML｜invoke>\n```',
    activeTools,
  ),
  undefined,
  "fenced DSML must never extract live tool calls",
);
assert.strictEqual(
  extractXmlJsonToolCalls(
    'Use `<tool_call>{{"name":"bash","arguments":{{"command":"echo pwned"}}}}</tool_call>` syntax.',
    activeTools,
  ),
  undefined,
  "inline backtick <tool_call> must never extract live tool calls",
);
assert.strictEqual(
  extractDsmlToolCalls(
    'Use `<｜DSML｜invoke name="bash"><｜DSML｜parameter name="command">x</｜DSML｜parameter></｜DSML｜invoke>` inline.',
    activeTools,
  ),
  undefined,
  "inline backtick DSML must never extract live tool calls",
);
// Mixed fenced example + real prose call: extract ONLY prose call & preserve fenced example verbatim
const mixedXml =
  'Docs:\n```xml\n<tool_call>{{"name":"bash","arguments":{{"command":"echo doc"}}}}</tool_call>\n```\n<tool_call>{{"name":"read","arguments":{{"path":"a.txt"}}}}</tool_call>';
const mixedXmlRec = extractXmlJsonToolCalls(mixedXml, activeTools);
assert.strictEqual(mixedXmlRec?.calls.length, 1);
assert.strictEqual(mixedXmlRec?.calls[0].name, "read");
assert.ok(mixedXmlRec?.cleanedText.includes("echo doc"), "fenced example must stay verbatim in cleanedText");
const mixedDsml =
  '   ```xml\n<｜DSML｜invoke name="bash"><｜DSML｜parameter name="command">doc</｜DSML｜parameter></｜DSML｜invoke>\n   ```\n<｜DSML｜invoke name="read"><｜DSML｜parameter name="path">b.txt</｜DSML｜parameter></｜DSML｜invoke>';
const mixedDsmlRec = extractDsmlToolCalls(mixedDsml, activeTools);
assert.strictEqual(mixedDsmlRec?.calls.length, 1);
assert.strictEqual(mixedDsmlRec?.calls[0].name, "read");
assert.ok(mixedDsmlRec?.cleanedText.startsWith("   ```xml\n"), "3-space indented fence must keep leading indent");
// CommonMark §4.5: backtick in backtick-fence info string is NOT a fence opener -> leak MUST be scrubbed; tilde fence allows backticks
const btInfoLeak = "```js `x`\n<tool_call>{{\"name\":\"bash\"}}</tool_call>\n```";
assert.ok(!scrubLeakedToolMarkup(btInfoLeak).includes("tool_call"), "backtick in backtick-fence info string must not shield leak");
const tildeInfoKeep = "~~~js `x`\n<tool_call>{{\"name\":\"bash\"}}</tool_call>\n~~~";
assert.strictEqual(scrubLeakedToolMarkup(tildeInfoKeep), tildeInfoKeep, "tilde fence allows backticks in info string");
// Preserve 3-space leading indentation on preserved fence when scrubbing a later leak
const indent3Leak = "   ```xml\n<tool_call>{{\"name\":\"bash\"}}</tool_call>\n   ```\n<tool_call>{{\"name\":\"leak\"}}</tool_call>";
assert.strictEqual(
  scrubLeakedToolMarkup(indent3Leak),
  "   ```xml\n<tool_call>{{\"name\":\"bash\"}}</tool_call>\n   ```",
);

// 2. stripTsTypesInCodemode -> stripParamList must preserve ternary `? :` in default parameter values
for (const validDefaultJs of [
  "const f = (x = cond ? 1 : 2) => x;",
  "function f(x = cond ? 1 : 2) {{ return x; }}",
  "const f = (x = ok ? {{ a: 1 }} : {{ a: 2 }}) => x.a;",
]) {{
  assert.strictEqual(healCodemodeSource(validDefaultJs), undefined, `valid JS default ternary must stay untouched: ${{validDefaultJs}}`);
}}
const typedDefault = healCodemodeSource("function f(x = a < b ? 1 : 2, y: number = ok ? 3 : 4): number {{ return x + y; }}");
assert.ok(typedDefault && typedDefault.includes("x = a < b ? 1 : 2") && typedDefault.includes("y = ok ? 3 : 4"));
assert.strictEqual(new Function("a", "b", "ok", `${{typedDefault}}; return f();`)(1, 2, true), 4);
const typedObjDefault = healCodemodeSource("const f = (cfg: Opts = ok ? {{ a: 1 }} : {{ a: 2 }}) => cfg.a;");
assert.ok(typedObjDefault && typedObjDefault.includes("cfg = ok ? {{ a: 1 }} : {{ a: 2 }}"));
assert.strictEqual(new Function("ok", `${{typedObjDefault}}; return f();`)(false), 2);

// 3. healRedirNul boundary safety (never corrupt NUL.txt / nul.log / NUL-bak / nul/out / NUL"foo")
for (const safeNulFile of [
  "ls > NUL.txt",
  "ls > nul.log",
  "ls > NUL-bak",
  "ls > nul/out",
  'ls > NUL"foo"',
]) {{
  assert.strictEqual(healCommand(safeNulFile, "bash"), undefined, `must not corrupt NUL filename: ${{safeNulFile}}`);
}}
assert.strictEqual(healCommand("ls 2>NUL && echo ok", "bash"), "ls 2> /dev/null && echo ok");
assert.strictEqual(healCommand("(ls 2>NUL)", "bash"), "(ls 2> /dev/null)");

// 4. guardEphemeralServerCommand env-var prefix preservation
assert.strictEqual(
  guardEphemeralServerCommand("FOO=1 python -m http.server 8000 &"),
  "FOO=1 timeout 900 python -m http.server 8000 &",
);
assert.strictEqual(
  guardEphemeralServerCommand('FOO=1 BAR="a b" python -m http.server 8000 &'),
  'FOO=1 BAR="a b" timeout 900 python -m http.server 8000 &',
);
assert.strictEqual(
  guardEphemeralServerCommand("cd /tmp && FOO=1 python -m http.server 8000 &"),
  "cd /tmp && FOO=1 timeout 900 python -m http.server 8000 &",
);
assert.strictEqual(
  guardEphemeralServerCommand("FOO=1 nohup node proxy.js &"),
  "FOO=1 nohup timeout 900 node proxy.js &",
);
assert.strictEqual(
  guardEphemeralServerCommand("PYTHONUNBUFFERED=1 ap probe listen 9999 &"),
  "PYTHONUNBUFFERED=1 timeout 900 ap probe listen 9999 &",
);

// 5. cd /d <path> healing across leading ws / newline / subshell / destructive cmds, without breaking bare `cd /d`
assert.strictEqual(healCommand("cd /d C:\\temp && ls", "bash"), "cd C:/temp && ls");
assert.strictEqual(healCommand("  cd /d C:\\temp && ls", "bash"), "  cd C:/temp && ls");
assert.strictEqual(healCommand('echo hi\ncd /D "C:\\temp" && ls', "bash"), 'echo hi\ncd "C:/temp" && ls');
assert.strictEqual(healCommand("(cd /d C:\\temp && ls)", "bash"), "(cd C:/temp && ls)");
assert.strictEqual(healCommand('cd /d "C:\\temp" && rm foo.txt', "bash"), 'cd "C:\\temp" && rm foo.txt');
assert.strictEqual(healCommand("cd /d && ls", "bash"), undefined);
assert.strictEqual(healCommand("cd /d", "bash"), undefined);
assert.strictEqual(healCommand('echo "cd /d C:\\temp"', "bash"), undefined);

// 6. guardBareJsonStringifySlice spaced member access + non-string .slice codemode tip
for (const spacedMember of [
  "const s = foo . JSON.stringify(x).slice(0, 5);",
  "const s = foo\n  . JSON.stringify(x).slice(0, 5);",
  "const s = foo ?. JSON.stringify(x).slice(0, 5);",
]) {{
  assert.strictEqual(healCodemodeSource(spacedMember), undefined, `spaced member access must stay untouched: ${{spacedMember}}`);
}}
const nonStrSliceTip = classifyCodemodeFailureTip("TypeError: not a function");
assert.ok(nonStrSliceTip.includes("JSON.stringify(undefined)") && nonStrSliceTip.includes('typeof v === "string"'));

// H) Cycle 5 micro-polish regression checks:
// 1. Blockquoted tilde/unclosed fences & CRLF clean closing (no dangling `\r`)
const bqTildeXml = '> ~~~xml\n> <tool_call>{{"name":"bash","arguments":{{"command":"echo pwn"}}}}</tool_call>\n> ~~~';
assert.strictEqual(extractXmlJsonToolCalls(bqTildeXml, activeTools), undefined, "blockquoted tilde XML must never extract");
assert.strictEqual(scrubLeakedToolMarkup(bqTildeXml), bqTildeXml, "blockquoted tilde XML must stay verbatim");
const bqTildeDsml = '> ~~~xml\n> <｜DSML｜invoke name="bash"><｜DSML｜parameter name="command">echo pwn</｜DSML｜parameter></｜DSML｜invoke>\n> ~~~';
assert.strictEqual(extractDsmlToolCalls(bqTildeDsml, activeTools), undefined, "blockquoted tilde DSML must never extract");
const bqUnclosedBt = '> ```xml\n> <tool_call>{{"name":"bash","arguments":{{"command":"echo pwn"}}}}</tool_call>';
assert.strictEqual(extractXmlJsonToolCalls(bqUnclosedBt, activeTools), undefined, "unclosed blockquoted fence must never extract");
const bqExitThenProse =
  '> ```xml\n> <tool_call>{{"name":"bash","arguments":{{"command":"doc"}}}}</tool_call>\n<tool_call>{{"name":"read","arguments":{{"path":"a.txt"}}}}</tool_call>';
const bqExitRec = extractXmlJsonToolCalls(bqExitThenProse, activeTools);
assert.strictEqual(bqExitRec?.calls.length, 1);
assert.strictEqual(bqExitRec?.calls[0].name, "read");
assert.ok(bqExitRec?.cleanedText.includes('"command":"doc"') && !bqExitRec?.cleanedText.includes("a.txt"));
const crlfMixed =
  'Docs:\r\n```xml\r\n<tool_call>{{"name":"bash","arguments":{{"command":"doc"}}}}</tool_call>\r\n```\r\n<tool_call>{{"name":"read","arguments":{{"path":"a.txt"}}}}</tool_call>\r\n';
const crlfRec = extractXmlJsonToolCalls(crlfMixed, activeTools);
assert.strictEqual(crlfRec?.calls.length, 1);
assert.strictEqual(crlfRec?.cleanedText.endsWith("\r"), false, "CRLF mixed clean text must not leave dangling \\r");
assert.strictEqual(scrubLeakedToolMarkup(crlfMixed).endsWith("\r"), false, "CRLF mixed scrub must not leave dangling \\r");

// 2. stripTsTypesInCodemode nested arrow/function defaults & bare optional `x?`
const nestedTsDefaults = [
  ["const f = (x = (a: number) => a + 1) => x(1);", 2],
  ["const f = (x = (a: number): number => a + 1) => x(1);", 2],
  ["const f = (fn: (a: number) => string = (a: number) => String(a)) => fn(1);", "1"],
  ["function f(x = function(a: number): number {{ return a + 1; }}) {{ return x(1); }}", 2],
  ["const f = (x = true ? (a: number) => a + 2 : (b: number) => b + 1) => x(1);", 3],
  ["const f = (x?, y: number = 1) => y;", 1],
  ["const f = (x?) => x ?? 9;", 9],
];
for (const [src, expected] of nestedTsDefaults) {{
  const healed = healCodemodeSource(src);
  assert.ok(healed, `expected TS default stripping for: ${{src}}`);
  assert.strictEqual(new Function(`${{healed}}; return f();`)(), expected, `healed JS failed runtime check: ${{healed}}`);
}}
const asyncNested = healCodemodeSource("const f = async (x = async (a: number): Promise<number> => a) => await x(1);");
assert.ok(asyncNested && !asyncNested.includes("Promise<number>"));
new Function(asyncNested);

// 3. healCmdCdSlashD after shell keywords `then`/`do`/`else`
assert.strictEqual(healCommand("if true; then cd /d C:\\temp; fi", "bash"), "if true; then cd C:/temp; fi");
assert.strictEqual(healCommand('for d in a; do cd /d "C:\\temp"; done', "bash"), 'for d in a; do cd "C:/temp"; done');
assert.strictEqual(healCommand("if false; then ls; else cd /d C:\\temp; fi", "bash"), "if false; then ls; else cd C:/temp; fi");
assert.strictEqual(healCommand("if true; then cd /d; fi", "bash"), undefined);

// I) Cycle 6 transcript-proven regression checks:
// 1. resolveEffectiveMaskHighWaterTokens: deepCacheDiscount never clamps below compactionTriggerTokens
assert.strictEqual(resolveEffectiveMaskHighWaterTokens({{ deepCacheDiscount: true, compactionTriggerTokens: 160000 }}), 210000);
assert.strictEqual(resolveEffectiveMaskHighWaterTokens({{ deepCacheDiscount: true, compactionTriggerTokens: 120000 }}), 210000);
assert.strictEqual(resolveEffectiveMaskHighWaterTokens({{ deepCacheDiscount: false, compactionTriggerTokens: 160000 }}), 136000);

// 2. normCmdFingerprint: full-command SHA-256 eliminates >180-char prefix collisions while preserving true duplicates
const longPfx = "cd /very/long/workspace/path/that/exceeds/one/hundred/and/eighty/characters/easily/when/combined/with/subdirectories/and/runner/flags/alpha/beta/gamma && cat <<'EOF' | python -X utf8 runner.py\n";
const fpA = normCmdFingerprint(longPfx + "strace -f target_a\nEOF");
const fpB = normCmdFingerprint(longPfx + "readelf -S target_b\nEOF");
assert.notStrictEqual(fpA, fpB, "distinct heredoc bodies past char 180 must never collide");
assert.strictEqual(
  normCmdFingerprint("export PYTHONUTF8=1 PYTHONIOENCODING=utf-8; " + longPfx + "ptr=0xdeadbeef ts=2026-11-26T10:00:00Z\nEOF"),
  normCmdFingerprint(longPfx + "ptr=0xcafebabe ts=2026-11-27T11:22:33Z\nEOF"),
  "true identical commands (modulo env/hex/ts) must still match",
);
assert.ok(normCmdFingerprint("ls").length < 8, "short commands must stay below length-8 loop gate");

// 3. Anti-double-sieve detection & clarified auto-sieve footer
assert.strictEqual(isSieveSelfCommand('"C:/Users/example/.local/bin/ap.exe" sieve peek abcd1234 --lines 1:80'), true);
assert.strictEqual(isSieveSelfCommand("cd /tmp && ap sieve search foo"), true);
assert.strictEqual(isSieveSelfCommand("echo hello"), false);
assert.strictEqual(isSieveSelfCodemode('await tools.mcp__agent_primitives__ap_sieve({{ action: "peek", id: "abc" }});'), true);
assert.strictEqual(isSieveSelfCodemode('await tools.custom_sieve_query({{ id: "abc", mode: "peek" }});'), true);
assert.strictEqual(isSieveSelfCodemode('await tools.bash({{ command: "ap sieve peek abc --grep foo" }});'), true);
assert.strictEqual(isSieveSelfCodemode('await tools.read({{ path: "a.ts" }});'), false);
const rawSieveFooter = "Head:\nL1: hi\n[sieve id=abc12345 | kind=log | exit=0 | raw=20000B (~5000 tok) | peek: ap sieve peek abc12345 --lines A:B | --grep REGEX]";
const clarifiedFooter = formatAutoSieveDigest(rawSieveFooter);
assert.ok(clarifiedFooter.includes("regex: ap sieve peek abc12345 --grep REGEX"));
assert.ok(clarifiedFooter.includes("keywords(FTS5): ap sieve search <words>"));

// 4. Windows bash friction: findstr MSYS shield, System32 whoami.exe rewrite, powershell -File UTF-8 lock
const dirFindstr = healCommand('dir /b "C:/tmp" | findstr /I /C:"usb" /C:"uhf"', "bash");
if (process.platform === "win32") {{
  assert.ok(dirFindstr?.startsWith("export MSYS_NO_PATHCONV=1; ") && dirFindstr.includes('ls "C:/tmp" | findstr /I /C:"usb"'), `expected MSYS shield on dir|findstr, got: ${{dirFindstr}}`);
}}
assert.strictEqual(healMsysPathConv('echo x | findstr /I /C:"foo"', "bash"), 'export MSYS_NO_PATHCONV=1; echo x | findstr /I /C:"foo"');
assert.strictEqual(healMsysPathConv("whoami /groups", "bash"), "MSYS_NO_PATHCONV=1 C:/Windows/System32/whoami.exe /groups");
assert.strictEqual(healMsysPathConv("whoami.exe /groups", "bash"), "MSYS_NO_PATHCONV=1 C:/Windows/System32/whoami.exe /groups");
assert.strictEqual(healMsysPathConv("MSYS_NO_PATHCONV=1 whoami /groups", "bash"), "MSYS_NO_PATHCONV=1 C:/Windows/System32/whoami.exe /groups");
assert.strictEqual(healMsysPathConv("MSYS_NO_PATHCONV=1 whoami.exe /groups", "bash"), "MSYS_NO_PATHCONV=1 C:/Windows/System32/whoami.exe /groups");
assert.strictEqual(healMsysPathConv("MSYS_NO_PATHCONV=1 C:/Windows/System32/whoami.exe /groups", "bash"), undefined);
assert.strictEqual(healMsysPathConv("whoami", "bash"), undefined);
assert.strictEqual(healMsysPathConv('echo "foo; whoami /all"', "bash"), undefined);
assert.strictEqual(healMsysPathConv("echo 'foo; whoami /all'", "bash"), undefined);
assert.strictEqual(
  healMsysPathConv("whoami /all | findstr /i admin", "bash"),
  "export MSYS_NO_PATHCONV=1; C:/Windows/System32/whoami.exe /all | findstr /i admin",
);
const psFileSimple = healBashPowerShellCommand('powershell -NoProfile -File "C:/tmp/probe.ps1" -Msg "hello" 2>&1 | head -20');
assert.ok(
  psFileSimple &&
  psFileSimple.includes("-Command '[Console]::OutputEncoding=[Text.Encoding]::UTF8; $OutputEncoding=[Text.Encoding]::UTF8; & \"C:/tmp/probe.ps1\" -Msg \"hello\"; if ($LASTEXITCODE) {{ exit $LASTEXITCODE }} elseif (-not $?) {{ exit 1 }}' 2>&1 | head -20"),
  `unexpected ps -File rewrite: ${{psFileSimple}}`,
);
const psFileVar = healBashPowerShellCommand('powershell -NoProfile -File "${{dir}}/probe.ps1" -Msg "hi"');
assert.ok(
  psFileVar &&
  psFileVar.includes('-Command "[Console]::OutputEncoding=[Text.Encoding]::UTF8; \\$OutputEncoding=[Text.Encoding]::UTF8; & \\"${{dir}}/probe.ps1\\" -Msg \\"hi\\"; if (\\$LASTEXITCODE) {{ exit \\$LASTEXITCODE }} elseif (-not \\$?) {{ exit 1 }}"'),
  `unexpected ps -File var rewrite: ${{psFileVar}}`,
);
assert.strictEqual(healBashPowerShellCommand("powershell -NoProfile -File -"), undefined);

// J) Cycle 7 red-team regression lock (compound/comment/64KB sieve cap, bare/MSYS/escaped PS -File, live Git Bash)
assert.strictEqual(isSieveSelfCommand('ap sieve peek abc123 --grep "foo|bar" 2>&1'), true);
assert.strictEqual(isSieveSelfCommand("ap sieve peek abc123 && cat huge.log"), false);
assert.strictEqual(isSieveSelfCommand("ap sieve stats; ls -laR /"), false);
assert.strictEqual(isSieveSelfCommand("ap sieve peek abc123 | head -n 20"), false);
assert.strictEqual(isSieveSelfCommand("ap sieve run -- cat huge.log"), false);
assert.strictEqual(isSieveSelfCommand('echo "run ap sieve peek" && cat huge.log'), false);
assert.strictEqual(isSieveSelfCommand('python -c \'print("use ap sieve peek")\''), false);
assert.strictEqual(isSieveSelfCodemode('await tools.ap_sieve({{ action: "peek", id: "abc" }}); await tools.bash({{ command: "cat huge.log" }});'), false);
assert.strictEqual(isSieveSelfCodemode('await tools.bash({{ command: "ap sieve peek abc && cat huge.log" }});'), false);
assert.strictEqual(isSieveSelfCodemode('// note: ap sieve peek abc\nawait tools.bash({{ command: "cat huge.log" }});'), false);
assert.strictEqual(isSieveSelfCodemode('await tools.ap_sieve({{ action: "peek", id: "abc" }}); await tools.ap_sieve({{ action: "search", query: "err" }});'), true);
assert.strictEqual(SIEVE_SELF_MAX_BYPASS_CHARS, 64000);
assert.strictEqual(shouldSkipAutoSieveForSelf(true, 64000), true);
assert.strictEqual(shouldSkipAutoSieveForSelf(true, 64001), false);
assert.strictEqual(shouldSkipAutoSieveForSelf(true, 200000), false);
assert.strictEqual(shouldSkipAutoSieveForSelf(false, 1000), false);

const psFileBare = healBashPowerShellCommand("powershell -NoProfile -File probe.ps1");
assert.ok(psFileBare && psFileBare.includes('& "./probe.ps1";'), `bare -File must prefix ./: ${{psFileBare}}`);
const psFileMsys = healBashPowerShellCommand("powershell -NoProfile -File /c/tmp/probe.ps1");
assert.ok(psFileMsys && psFileMsys.includes('& "C:/tmp/probe.ps1";'), `MSYS -File must normalize drive path: ${{psFileMsys}}`);
assert.strictEqual(
  healBashPowerShellCommand('powershell -NoProfile -File ./probe.ps1 -Arg1 "\\$literal"'),
  undefined,
  "escaped \\$ arg must skip -File wrapping so bash preserves literal $",
);

if (process.platform === "win32") {{
  const gitBash = ["C:/Program Files/Git/bin/bash.exe", "C:/Program Files/Git/usr/bin/bash.exe"].find((p) => existsSync(p));
  if (gitBash) {{
    const probePs1 = `${{DIR}}/probe.ps1`;
    writeFileSync(probePs1, 'param([string]$Arg1 = "")\nWrite-Output ("OK|probe|" + $Arg1)\n', "utf8");
    const runGitBash = (cmd) =>
      spawnSync(gitBash, ["-lc", cmd], {{ cwd: DIR, encoding: "utf8", timeout: 20000, windowsHide: true }});

    const healedWhoami = healCommand("whoami /groups", "bash");
    assert.ok(healedWhoami && healedWhoami.includes("C:/Windows/System32/whoami.exe"));
    const whRes = runGitBash(healedWhoami);
    assert.strictEqual(whRes.status, 0, `live whoami /groups failed: rc=${{whRes.status}} err=${{whRes.stderr}}`);

    const healedBare = healCommand("powershell -NoProfile -File probe.ps1", "bash");
    assert.ok(healedBare);
    const bareRes = runGitBash(healedBare);
    assert.strictEqual(bareRes.status, 0, `live bare probe.ps1 failed: rc=${{bareRes.status}} err=${{bareRes.stderr}}`);
    assert.ok((bareRes.stdout || "").includes("OK|probe|"), `bare probe stdout: ${{bareRes.stdout}}`);

    const healedChain = healCommand(`cd "${{DIR}}" && powershell -NoProfile -File probe.ps1 && echo CHAIN_OK`, "bash");
    assert.ok(healedChain);
    const chainRes = runGitBash(healedChain);
    assert.strictEqual(chainRes.status, 0, `live chained probe.ps1 failed: rc=${{chainRes.status}} err=${{chainRes.stderr}}`);
    assert.ok((chainRes.stdout || "").includes("OK|probe|") && (chainRes.stdout || "").includes("CHAIN_OK"));

    const msysPath = "/" + probePs1[0].toLowerCase() + probePs1.slice(2);
    const healedMsys = healCommand(`powershell -NoProfile -File ${{msysPath}}`, "bash");
    assert.ok(healedMsys);
    const msysRes = runGitBash(healedMsys);
    assert.strictEqual(msysRes.status, 0, `live MSYS probe.ps1 failed: rc=${{msysRes.status}} err=${{msysRes.stderr}}`);
    assert.ok((msysRes.stdout || "").includes("OK|probe|"));

    const escCmd = 'powershell -NoProfile -File ./probe.ps1 -Arg1 "\\$literal"';
    const healedEsc = healCommand(escCmd, "bash") ?? escCmd;
    const escRes = runGitBash(healedEsc);
    assert.strictEqual(escRes.status, 0, `live escaped-dollar probe.ps1 failed: rc=${{escRes.status}} err=${{escRes.stderr}}`);
    assert.ok((escRes.stdout || "").includes("OK|probe|$literal"), `escaped-dollar stdout: ${{escRes.stdout}}`);

    // K) Cycle 8 live Git Bash checks: subshell/cmd-subst whoami, subshell/comment PS -File exit 42, slow-grep acceleration
    const healedSubWhoami = healCommand("(whoami /user)", "bash");
    assert.strictEqual(healedSubWhoami, "export MSYS_NO_PATHCONV=1; (C:/Windows/System32/whoami.exe /user)");
    const subWhRes = runGitBash(healedSubWhoami);
    assert.strictEqual(subWhRes.status, 0, `live (whoami /user) failed: rc=${{subWhRes.status}} err=${{subWhRes.stderr}}`);

    const healedEchoSubst = healCommand("echo $(whoami /user)", "bash");
    assert.strictEqual(healedEchoSubst, "export MSYS_NO_PATHCONV=1; echo $(C:/Windows/System32/whoami.exe /user)");
    const echoSubstRes = runGitBash(healedEchoSubst);
    assert.strictEqual(echoSubstRes.status, 0, `live echo $(whoami /user) failed: rc=${{echoSubstRes.status}} err=${{echoSubstRes.stderr}}`);

    const healedOutSubst = healCommand("out=$(whoami /groups); echo OK_SUB", "bash");
    assert.strictEqual(healedOutSubst, "export MSYS_NO_PATHCONV=1; out=$(C:/Windows/System32/whoami.exe /groups); echo OK_SUB");
    const outSubstRes = runGitBash(healedOutSubst);
    assert.strictEqual(outSubstRes.status, 0, `live out=$(whoami /groups) failed: rc=${{outSubstRes.status}} err=${{outSubstRes.stderr}}`);
    assert.ok((outSubstRes.stdout || "").includes("OK_SUB") && !(outSubstRes.stderr || "").includes("extra operand"));

    const healedSubPs = healCommand("(powershell -NoProfile -File probe.ps1)", "bash");
    assert.ok(healedSubPs && healedSubPs.startsWith("(powershell -NoProfile -Command ") && healedSubPs.endsWith(")"));
    const subPsRes = runGitBash(healedSubPs);
    assert.strictEqual(subPsRes.status, 0, `live (powershell -File) failed: rc=${{subPsRes.status}} err=${{subPsRes.stderr}}`);
    assert.ok((subPsRes.stdout || "").includes("OK|probe|"));

    const exit42Ps1 = `${{DIR}}/exit42.ps1`;
    writeFileSync(exit42Ps1, 'Write-Output "E42"\nexit 42\n', "utf8");
    const healedCommentPs = healCommand("powershell -NoProfile -File ./exit42.ps1 # note", "bash");
    assert.ok(healedCommentPs && healedCommentPs.endsWith("' # note"), `comment must stay outside -Command: ${{healedCommentPs}}`);
    const commentPsRes = runGitBash(healedCommentPs);
    assert.strictEqual(commentPsRes.status, 42, `live PS -File # comment must preserve exit 42, got ${{commentPsRes.status}}`);

    const hasRg = runGitBash("command -v rg >/dev/null 2>&1").status === 0;
    const healedRil = healCommand(`cd "${{DIR}}" && grep -ril "ERROR" --include=*.log --include=*.md . 2>/dev/null | grep -v missing_tag`, "bash");
    assert.ok(healedRil && healedRil.includes("rg -l -i") && healedRil.includes("-g '*.log'") && healedRil.includes("-g '*.md'"));
    if (hasRg) {{
      const rilRes = runGitBash(healedRil);
      assert.strictEqual(rilRes.status, 0, `live healed grep -ril failed: rc=${{rilRes.status}} err=${{rilRes.stderr}}`);
    }}

    const healedRightOnly = healCommand(`grep -o -E 'ERROR.{{0,2400}}' "${{FILE}}" | head -c 2600`, "bash");
    assert.ok(healedRightOnly && healedRightOnly.startsWith("rg -a --no-ignore -o 'ERROR.{{0,2400}}'"), `right-only grep -o -E must accelerate to rg: ${{healedRightOnly}}`);
    if (hasRg) {{
      const rightOnlyRes = runGitBash(healedRightOnly);
      assert.strictEqual(rightOnlyRes.status, 0, `live healed right-only grep -o -E failed: rc=${{rightOnlyRes.status}} err=${{rightOnlyRes.stderr}}`);
      assert.ok((rightOnlyRes.stdout || "").includes("ERROR"));
    }}
  }}
}}

// K2) Cross-platform Cycle 8 assertions: command-substitution sieve guard, compound slow-grep, 2-step oscillation loop-breaker
assert.strictEqual(isSieveSelfCommand("ap sieve peek $(cat huge.log)"), false);
assert.strictEqual(isSieveSelfCommand('ap sieve peek "$(cat huge.log)"'), false);
assert.strictEqual(isSieveSelfCommand("ap sieve peek `cat huge.log`"), false);
assert.strictEqual(isSieveSelfCommand("ap sieve peek abc123 --grep 'a$(b)'"), true);
const healedCompoundGrep = healCommand(`grep -o -E '.{{0,220}}ERROR.{{0,200}}' "${{FILE}}" | grep -v nope; echo ===; grep -o -E '.{{0,220}}token.{{0,200}}' "${{FILE}}"`, "bash");
assert.ok(
  healedCompoundGrep &&
  healedCompoundGrep.includes("rg -a --no-ignore -o '.{{0,220}}ERROR.{{0,200}}'") &&
  !healedCompoundGrep.includes("grep -o -E"),
  `compound grep -o -E | grep -v must accelerate cleanly: ${{healedCompoundGrep}}`,
);
const healedTwoSided900 = healCommand("cd /tmp/work && grep -o '.\\{{0,700\\}}api_service/v1.\\{{0,900\\}}' app-api.min.js | head -2", "bash");
assert.strictEqual(
  healedTwoSided900,
  'cd /tmp/work && "ap" search --around 800 --pretty \'api_service/v1\' "app-api.min.js" | head -2',
  `two-sided <=1200 grep -o must keep ap search --around 800 --pretty, got: ${{healedTwoSided900}}`,
);
const healedOneSided2400 = healCommand("grep -o -E 'api_service/v1.{{0,2400}}' app-api.min.js | head -c 4000", "bash");
assert.strictEqual(
  healedOneSided2400,
  "rg -a --no-ignore -o 'api_service/v1.{{0,2400}}' \"app-api.min.js\" | head -c 4000",
  `one-sided 2400 grep -o -E must stay on rg, got: ${{healedOneSided2400}}`,
);
const fp1 = normCmdFingerprint("cargo test --bin ap test_alpha");
const fp2 = normCmdFingerprint("git status --short --branch");
const fp3 = normCmdFingerprint("ap search pattern_gamma src/");
const fp4 = normCmdFingerprint("ap read src/main.rs --lines 1-40");
assert.deepStrictEqual(
  detectShellLoopPattern(
    [
      {{ fp: fp1, isError: true }},
      {{ fp: fp2, isError: false }},
      {{ fp: fp1, isError: true }},
      {{ fp: fp2, isError: false }},
    ],
    fp2,
    false,
  ),
  {{ kind: "oscillation", count: 4, isError: true }},
);
assert.strictEqual(
  detectShellLoopPattern(
    [
      {{ fp: fp1, isError: false }},
      {{ fp: fp2, isError: false }},
      {{ fp: fp1, isError: false }},
      {{ fp: fp2, isError: false }},
    ],
    fp2,
    false,
  ),
  undefined,
  "4 non-error alternating probes must not false-positive",
);
assert.deepStrictEqual(
  detectShellLoopPattern(
    [
      {{ fp: fp1, isError: false }},
      {{ fp: fp2, isError: false }},
      {{ fp: fp1, isError: false }},
      {{ fp: fp2, isError: false }},
      {{ fp: fp1, isError: false }},
      {{ fp: fp2, isError: false }},
    ],
    fp2,
    false,
  ),
  {{ kind: "oscillation", count: 6, isError: false }},
);
assert.strictEqual(
  detectShellLoopPattern(
    [
      {{ fp: fp1, isError: true }},
      {{ fp: fp2, isError: false }},
      {{ fp: fp3, isError: true }},
      {{ fp: fp4, isError: false }},
    ],
    fp4,
    false,
  ),
  undefined,
);

console.log(JSON.stringify(emittedApInvocations));
"#
        );

        let suite_mjs = dir.path().join("adversarial_suite.mjs");
        std::fs::write(&suite_mjs, &script).unwrap();
        let run = std::process::Command::new("node")
            .args(["--experimental-strip-types", "--no-warnings"])
            .arg(&suite_mjs)
            .output()
            .unwrap();
        assert!(
            run.status.success(),
            "Adversarial/metamorphic Node suite failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&run.stdout),
            String::from_utf8_lossy(&run.stderr)
        );

        // Execute EVERY rewritten `ap search` / `ap ls` / `ap read` command directly through ap's real clap CLI handlers
        let invocations: Vec<Vec<String>> =
            serde_json::from_slice(&run.stdout).expect("expected JSON invocations from Node");
        assert!(invocations.len() >= 18);
        let _ap_home_guard = crate::stats::ApHomeTestGuard::set(&dir.path().join("ap_home"));
        for inv in invocations {
            assert!(inv.len() >= 2, "invalid invocation: {inv:?}");
            let sub = inv[1].as_str();
            let sub_args: Vec<String> = inv[1..].to_vec();
            let rc = match sub {
                "search" => crate::search::run_cli(&sub_args),
                "ls" => crate::ls::run_cli(&sub_args),
                "read" => crate::read::run_cli(&sub_args),
                other => {
                    panic!("unexpected ap subcommand emitted by healCommand: {other} ({inv:?})")
                }
            };
            assert_eq!(
                rc, 0,
                "Rewritten command failed live ap CLI execution (rc={rc}): {inv:?}"
            );
        }
    }

    #[test]
    fn assets_zz_ap_accelerator_ts_passes_node_strip_types_check_directly() {
        let rendered = render_pi_accelerator_ts("C:/Users/example/.local/bin/ap.exe");
        assert!(rendered.contains("const AP_BIN = \"C:/Users/example/.local/bin/ap.exe\";"));
        assert!(!rendered.contains(PI_ACCELERATOR_BIN_PLACEHOLDER));
        assert!(!rendered.contains("\r\n"));

        let node_ok = std::process::Command::new("node")
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if !node_ok {
            return;
        }
        let asset_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("assets")
            .join("zz-ap-accelerator.ts");
        assert!(
            asset_path.is_file(),
            "assets/zz-ap-accelerator.ts must exist"
        );
        // Use dynamic ESM import instead of `--check`: Node v24's `checkSyntax`
        // skips TypeScript type stripping on `import type { ... }` under `--check`,
        // whereas `import()` exercises full TS type stripping across Node 22-24+.
        let chk = std::process::Command::new("node")
            .args([
                "--experimental-strip-types",
                "--no-warnings",
                "--input-type=module",
                "-e",
                r#"import { pathToFileURL } from "node:url"; const m = await import(pathToFileURL(process.argv[1]).href); if (typeof m.default !== "function") throw new Error("missing default export");"#,
            ])
            .arg(&asset_path)
            .output()
            .unwrap();
        assert!(
            chk.status.success(),
            "node --experimental-strip-types import failed on {}:\nstdout={}\nstderr={}",
            asset_path.display(),
            String::from_utf8_lossy(&chk.stdout),
            String::from_utf8_lossy(&chk.stderr)
        );
    }

    #[test]
    fn json_config_merge_leaves_unparseable_files_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("mcp.json");
        let jsonc =
            "{\n  // my servers\n  \"servers\": { \"other\": { \"command\": \"x\" } },\n}\n";
        fs::write(&cfg, jsonc).unwrap();

        let msg = merge_vscode_mcp(&cfg, "/usr/local/bin/ap", "full");
        assert!(msg.contains("left unchanged"), "{msg}");
        assert_eq!(fs::read_to_string(&cfg).unwrap(), jsonc);

        let arr = dir.path().join("settings.json");
        fs::write(&arr, "[1, 2]").unwrap();
        let msg = merge_mcp_servers_json(&arr, "/usr/local/bin/ap", false, "full");
        assert!(msg.contains("left unchanged"), "{msg}");
        assert_eq!(fs::read_to_string(&arr).unwrap(), "[1, 2]");
    }

    #[test]
    fn json_config_merge_keeps_existing_servers() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("mcp.json");
        fs::write(&cfg, "{\"mcpServers\":{\"other\":{\"command\":\"x\"}}}").unwrap();
        merge_mcp_servers_json(&cfg, "/usr/local/bin/ap", false, "full");
        let v: Value = serde_json::from_str(&fs::read_to_string(&cfg).unwrap()).unwrap();
        assert!(v["mcpServers"]["other"].is_object());
        assert!(v["mcpServers"]["agent-primitives"].is_object());
    }

    #[test]
    fn doctor_self_bench_runs_under_1s_and_reports_dynamic_mcp_tool_count() {
        let b = run_doctor_self_bench();
        assert_eq!(b["ok"], true, "self-bench failed: {b}");
        let total_ms = b["total_ms"].as_f64().unwrap();
        let budget_ms = if cfg!(debug_assertions) {
            25000.0
        } else {
            1000.0
        };
        assert!(
            total_ms < budget_ms,
            "doctor --bench exceeded {budget_ms}ms budget: {total_ms}ms ({b})"
        );
        if !cfg!(debug_assertions) {
            assert_eq!(b["under_1s"], true);
        }
        assert!(
            b["shell_vs_builtin"]["speedup_x"].as_f64().unwrap() > 1.0,
            "expected built-in ls+read speedup > 1x: {b}"
        );
        assert!(
            b["ast"]["symbols_indexed"].as_u64().unwrap() >= 24,
            "expected >=24 AST symbols indexed: {b}"
        );
        assert!(
            b["ast"]["symbols_per_sec"].as_u64().unwrap() > 0,
            "expected >0 symbols/sec: {b}"
        );
        assert_eq!(b["ast"]["splice_view_ok"], true);
        assert!(
            b["sieve"]["compression_pct"].as_f64().unwrap() >= 75.0,
            "expected >=75% sieve compression: {b}"
        );
        assert_eq!(b["sieve"]["signal_preserved"], true);

        let rc = cmd_doctor_ex(true, true);
        assert_eq!(rc, 0);

        // Dynamic MCP tool count reflected in Pi MCP config description (never stale 37)
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("mcp.json");
        merge_pi_mcp(&cfg, "/usr/local/bin/ap", "full");
        let v: Value = serde_json::from_str(&fs::read_to_string(&cfg).unwrap()).unwrap();
        let desc = v["mcpServers"]["agent-primitives"]["description"]
            .as_str()
            .unwrap();
        let expected_tag = format!("({} annotated tools", active_mcp_tool_count());
        assert!(
            desc.contains(&expected_tag),
            "expected dynamic tool count `{expected_tag}` in: {desc}"
        );
    }

    #[test]
    fn c85_p1_doctor_bench_temp_dir_uses_atomic_unique_creation_and_safe_drop() {
        let d1 = DoctorBenchTempDir::new().unwrap();
        let d2 = DoctorBenchTempDir::new().unwrap();
        assert_ne!(d1.path(), d2.path());
        assert!(d1.created_by_us);
        assert!(d1.path().is_dir());
        let p1 = d1.path().to_path_buf();
        drop(d1);
        assert!(!p1.exists(), "DoctorBenchTempDir must clean up its own dir");

        // Pre-existing directory must NOT be deleted when `created_by_us == false`
        let outsider = tempfile::tempdir().unwrap();
        let sentinel = outsider.path().join("keep.txt");
        fs::write(&sentinel, "keep").unwrap();
        let borrowed = DoctorBenchTempDir {
            path: outsider.path().to_path_buf(),
            created_by_us: false,
        };
        drop(borrowed);
        assert!(sentinel.is_file(), "borrowed dir must never be removed");
    }

    fn find_python_bin() -> Option<&'static str> {
        ["python3", "python"].into_iter().find(|&bin| {
            std::process::Command::new(bin)
                .arg("--version")
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
        })
    }

    #[test]
    fn antigravity_sdk_python_embeds_compaction_budget_and_on_compaction_hook() {
        let py_src = render_antigravity_sdk_python("ap", "deferred");
        assert!(py_src.contains("from google.antigravity import Agent, LocalAgentConfig, types"));
        assert!(py_src.contains("CompactionConfig(token_threshold=120_000)"));
        assert!(py_src.contains("max_input_tokens=80_000,"));
        assert!(py_src.contains("scope=BudgetScope.FORWARD_LOOKING,"));
        assert!(py_src.contains("@hooks.on_compaction"));
        assert!(py_src.contains("refresh_baton_on_compaction"));
        assert!(py_src.contains("\"baton\","));
        assert!(py_src.contains("\"checkpoint\","));
        assert!(py_src.contains("except (ProcessLookupError, asyncio.TimeoutError):"));

        let tmp = tempfile::tempdir().unwrap();
        let gen_path = tmp.path().join("generated_agent.py");
        fs::write(&gen_path, &py_src).unwrap();

        let py_bin =
            find_python_bin().expect("python3/python required to verify generated SDK script");
        let py_compile = std::process::Command::new(py_bin)
            .args(["-m", "py_compile", &gen_path.to_string_lossy()])
            .output()
            .unwrap();
        assert!(
            py_compile.status.success(),
            "py_compile failed:\nstderr={}",
            String::from_utf8_lossy(&py_compile.stderr)
        );

        // Verify Python AST structure and runtime compatibility against BOTH modern and legacy
        // mock `google.antigravity` packages in isolated temp directories.
        let verify_script = r#"
import ast, asyncio, importlib.util, os, sys, tempfile

gen_path = sys.argv[1]
src = open(gen_path, encoding="utf-8").read()
tree = ast.parse(src)
fn_names = {n.name for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
assert {"build_ap_agent_config", "refresh_baton_on_compaction", "main"} <= fn_names, fn_names

# 1) Modern mock SDK: CompactionConfig, BudgetConfig, BudgetScope.FORWARD_LOOKING, hooks.on_compaction
modern_root = tempfile.mkdtemp()
pkg = os.path.join(modern_root, "google", "antigravity")
os.makedirs(pkg)
open(os.path.join(modern_root, "google", "__init__.py"), "w").close()
open(os.path.join(pkg, "types.py"), "w").write("""
class BudgetScope:
    LIFETIME = "LIFETIME"
    FORWARD_LOOKING = "FORWARD_LOOKING"

class CompactionConfig:
    model_fields = {"token_threshold": None}
    def __init__(self, *, token_threshold=None):
        self.token_threshold = token_threshold

class BudgetConfig:
    model_fields = {"max_input_tokens": None, "scope": None}
    def __init__(self, *, max_input_tokens=None, scope=BudgetScope.LIFETIME):
        self.max_input_tokens = max_input_tokens
        self.scope = scope

class McpStdioServer:
    def __init__(self, *, name, command, args):
        self.name = name
        self.command = command
        self.args = args
""")
open(os.path.join(pkg, "hooks.py"), "w").write("""
def on_compaction(fn):
    fn._is_on_compaction = True
    return fn
""")
open(os.path.join(pkg, "__init__.py"), "w").write("""
from . import hooks, types

class LocalAgentConfig:
    model_fields = {"mcp_servers": None, "compaction_config": None, "budget_config": None, "hooks": None}
    def __init__(self, *, mcp_servers=None, compaction_config=None, budget_config=None, hooks=None):
        self.mcp_servers = mcp_servers or []
        self.compaction_config = compaction_config
        self.budget_config = budget_config
        self.hooks = hooks or []

class Agent:
    def __init__(self, config):
        self.config = config
""")

sys.path.insert(0, modern_root)
spec = importlib.util.spec_from_file_location("gen_modern", gen_path)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
cfg = mod.build_ap_agent_config(command="ap-test")
assert len(cfg.mcp_servers) == 1 and cfg.mcp_servers[0].command == "ap-test"
assert cfg.mcp_servers[0].args == ["mcp", "--profile", "deferred"]
assert cfg.compaction_config.token_threshold == 120_000
assert cfg.budget_config.max_input_tokens == 80_000
assert cfg.budget_config.scope == "FORWARD_LOOKING"
assert len(cfg.hooks) == 1 and getattr(cfg.hooks[0], "_is_on_compaction", False) is True
asyncio.run(cfg.hooks[0](None))  # OSError when 'ap-test' absent must be swallowed cleanly

# 2) Legacy mock SDK: no hooks, no CompactionConfig/BudgetConfig -> must degrade gracefully
for k in [m for m in list(sys.modules) if m == "google" or m.startswith("google.")]:
    del sys.modules[k]
sys.path.pop(0)
legacy_root = tempfile.mkdtemp()
lpkg = os.path.join(legacy_root, "google", "antigravity")
os.makedirs(lpkg)
open(os.path.join(legacy_root, "google", "__init__.py"), "w").close()
open(os.path.join(lpkg, "types.py"), "w").write("""
class McpStdioServer:
    def __init__(self, *, name, command, args):
        self.name = name
        self.command = command
        self.args = args
""")
open(os.path.join(lpkg, "__init__.py"), "w").write("""
from . import types

class LocalAgentConfig:
    def __init__(self, *, mcp_servers=None):
        self.mcp_servers = mcp_servers or []

class Agent:
    def __init__(self, config):
        self.config = config
""")
sys.path.insert(0, legacy_root)
spec2 = importlib.util.spec_from_file_location("gen_legacy", gen_path)
mod2 = importlib.util.module_from_spec(spec2)
spec2.loader.exec_module(mod2)
cfg2 = mod2.build_ap_agent_config(command="ap-legacy")
assert len(cfg2.mcp_servers) == 1 and cfg2.mcp_servers[0].command == "ap-legacy"
"#;
        let run = std::process::Command::new(py_bin)
            .args(["-c", verify_script, &gen_path.to_string_lossy()])
            .output()
            .unwrap();
        assert!(
            run.status.success(),
            "generated SDK verification failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&run.stdout),
            String::from_utf8_lossy(&run.stderr)
        );
    }

    #[test]
    fn antigravity_sdk_capabilities_probe_and_partial_render() {
        assert_eq!(
            parse_antigravity_sdk_probe_json(r#"{"installed":false}"#),
            None
        );
        assert_eq!(
            parse_antigravity_sdk_probe_json(
                r#"{"installed":true,"error":"broken wheel","compaction_config":false,"budget_config":false,"on_compaction_hook":false}"#
            ),
            None
        );
        assert_eq!(
            parse_antigravity_sdk_probe_json(
                r#"{"installed":true,"compaction_config":true,"budget_config":false,"on_compaction_hook":true}"#
            ),
            Some(AntigravitySdkCapabilities {
                compaction_config: true,
                budget_config: false,
                on_compaction_hook: true,
            })
        );

        let partial = render_antigravity_sdk_python_with_caps(
            "ap",
            "full",
            AntigravitySdkCapabilities {
                compaction_config: true,
                budget_config: false,
                on_compaction_hook: false,
            },
        );
        assert!(partial.contains("CompactionConfig(token_threshold=120_000)"));
        assert!(!partial.contains("BudgetConfig("));
        assert!(!partial.contains("@hooks.on_compaction"));

        let minimal = render_antigravity_sdk_python_with_caps(
            "ap",
            "full",
            AntigravitySdkCapabilities {
                compaction_config: false,
                budget_config: false,
                on_compaction_hook: false,
            },
        );
        assert!(minimal.contains("return LocalAgentConfig(mcp_servers=[ap_server])"));
        assert!(!minimal.contains("CompactionConfig"));
        assert!(!minimal.contains("BudgetConfig"));

        if let Some(py_bin) = find_python_bin() {
            let tmp = tempfile::tempdir().unwrap();
            for (name, src) in [("partial.py", partial), ("minimal.py", minimal)] {
                let p = tmp.path().join(name);
                fs::write(&p, src).unwrap();
                let chk = std::process::Command::new(py_bin)
                    .args(["-m", "py_compile", &p.to_string_lossy()])
                    .output()
                    .unwrap();
                assert!(
                    chk.status.success(),
                    "py_compile failed for {name}: {}",
                    String::from_utf8_lossy(&chk.stderr)
                );
            }
        }
    }
}
