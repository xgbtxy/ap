use crate::changes::{extract_node_name, lang_for_ext, parse_with_parser};
use crate::surface::{
    collect_c_cpp_comment_and_string_ranges, collect_move_comment_string_and_test_ranges,
    collect_rust_comment_string_and_test_ranges, collect_vyper_comment_and_string_ranges,
    is_scannable_text_ext, ExcludeMatcher,
};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use tree_sitter::{Node, Parser};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SurfaceDiffSpec {
    pub diff_days: Option<u32>,
    pub diff_ref: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GuardRegression {
    pub file: String,
    pub line: usize,
    pub old_line: usize,
    pub enclosing_symbol: String,
    pub removed_guard: String,
    pub snippet: String,
}

#[derive(Debug, Clone)]
pub(crate) struct DiffHunk {
    pub new_start: usize,
    pub header_ctx: String,
    pub deleted_lines: Vec<(usize, String)>,
    pub added_lines: Vec<(usize, String)>,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct FileDiffPlan {
    pub old_rel: Option<String>,
    pub new_rel: Option<String>,
    pub all_new: bool,
    pub added_ranges: Vec<(usize, usize)>,
    pub deletion_anchors: Vec<usize>,
    pub hunks: Vec<DiffHunk>,
}

pub(crate) struct GitDiffContext {
    pub diff_ref_label: String,
    pub git_cwd: PathBuf,
    pub sub_prefix: String,
    pub lhs_rev: Option<String>,
    pub rhs_rev: Option<String>,
    pub files: BTreeMap<String, FileDiffPlan>,
}

#[derive(Debug, Clone)]
pub(crate) struct AstScopeSpan {
    qual_name: String,
    start_line: usize,
    end_line: usize,
    is_leaf: bool,
}

fn unified_hunk_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^@@\s+-(\d+)(?:,(\d+))?\s+\+(\d+)(?:,(\d+))?\s+@@(?:\s*(.*))?$").unwrap()
    })
}

fn cjs_require_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"\brequire\s*\(\s*['"`]"#).unwrap())
}

fn guard_token_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?:@nonreentrant\b|\brequire(?:_keys_eq|_eq|_gt|_gte|_neq)?!\s*\(|\brequire\s*\(|\bensure!\s*\(|\b(?:static_)?assert(?:_eq|_ne)?!\s*\(|\b(?:static_)?assert\s*\(|\bsigner::address_of\b|\btx_context::sender\b|\bSigner\s*<|\bhas_one\s*=|\bconstraint\s*=|\bmsg\.sender\s*==|==\s*msg\.sender\b|\bchecked_(?:add|sub|mul|div|rem|shl|shr|neg|pow|ilog2)\b|\bverify_[A-Za-z0-9_]+\b|\bverify(?:Signature|Token|Proof|Hmac|Jwt|Auth|Origin|Cap|Owner|Admin|Role|Nonce|Checksum)\b|\bsanitize[A-Za-z0-9_]*\b|(?i:\b[A-Za-z0-9_]*csrf[A-Za-z0-9_]*\b)|\b(?:onlyOwner|onlyRole|onlyAdmin|onlyGovernance|onlyAuthorized|onlyOperator|onlyKeeper|onlyGuardian|requiresAuth|requireAuth|only_admin|only_owner|nonReentrant|non_reentrant|whenNotPaused|_require_not_paused|_checkOwner|_checkRole|_check_owner|_check_role|check_admin|assert_admin|is_admin|isAdmin|has_role|hasRole|has_permission|hasPermission|check_permission|checkPermission|is_authorized|isAuthorized|check_auth|require_auth|require_admin|check_origin|checkOrigin|same_origin|sameOrigin|verify_origin|verifyOrigin|isWorkspaceTrusted|escapeHtml|escape_html|constant_time_eq|timingSafeEqual|ecrecover|AdminCap|OwnerCap|UpgradeCap|GovernanceCap|OperatorCap|TreasuryCap|AuthCap|is_signer|check_bounds|bounds_check|verify_bounds|assert_bounds|in_bounds)\b|[<>]=?\s*bounds\b|\bbounds\s*[<>]=?|\bbounds\s*\()",
        )
        .unwrap()
    })
}

fn py_assert_stmt_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\bassert\s+[^\s#]").unwrap())
}

fn is_guard_code_ext(ext: &str) -> bool {
    matches!(
        ext,
        "rs" | "move"
            | "sol"
            | "vy"
            | "vyi"
            | "py"
            | "ts"
            | "tsx"
            | "mts"
            | "cts"
            | "js"
            | "jsx"
            | "mjs"
            | "cjs"
            | "go"
            | "c"
            | "h"
            | "cpp"
            | "cc"
            | "cxx"
            | "hpp"
            | "hh"
            | "hxx"
            | "ipp"
            | "tpp"
            | "java"
            | "kt"
            | "cs"
            | "rb"
            | "php"
            | "swift"
            | "zig"
    )
}

pub(crate) fn is_test_rel_path(low_rel: &str) -> bool {
    let fname = low_rel.rsplit('/').next().unwrap_or(low_rel);
    let is_vy = low_rel.ends_with(".vy") || low_rel.ends_with(".vyi");
    let is_move = low_rel.ends_with(".move");
    let is_py = low_rel.ends_with(".py");
    let is_c_cpp = matches!(
        Path::new(low_rel).extension().and_then(|e| e.to_str()),
        Some("c" | "h" | "cpp" | "cc" | "cxx" | "hpp" | "hh" | "hxx" | "ipp" | "tpp")
    );
    low_rel.contains("/test/")
        || low_rel.contains("/tests/")
        || low_rel.starts_with("test/")
        || low_rel.starts_with("tests/")
        || low_rel.contains(".test.")
        || low_rel.contains(".spec.")
        || low_rel.contains("_test.")
        || low_rel.ends_with(".t.sol")
        || low_rel.ends_with(".t.vy")
        || low_rel.ends_with("_tests.move")
        || low_rel.ends_with("_test.move")
        || ((is_vy || is_c_cpp || is_move || is_py) && fname.starts_with("test_"))
}

fn git_cmd(git_cwd: &Path) -> Command {
    let mut cmd = Command::new("git");
    cmd.current_dir(git_cwd)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_PAGER", "cat")
        .args(["-c", "core.quotePath=false"]);
    cmd
}

fn validate_git_ref_component(part: &str, full_ref: &str) -> Result<(), String> {
    if part.is_empty() {
        return Err(format!(
            "invalid --diff-ref `{full_ref}`: empty ref component"
        ));
    }
    if part.starts_with('-') {
        return Err(format!(
            "invalid --diff-ref `{full_ref}`: ref component `{part}` cannot start with `-`"
        ));
    }
    if part.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!(
            "invalid --diff-ref `{full_ref}`: ref component contains whitespace or control characters"
        ));
    }
    Ok(())
}

fn validate_and_split_diff_ref(dref: &str) -> Result<(Option<String>, Option<String>), String> {
    if dref.is_empty()
        || dref.starts_with('-')
        || dref.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(format!("invalid --diff-ref `{dref}`"));
    }
    if let Some((l, r)) = dref.split_once("...") {
        if r.contains("..") || (l.is_empty() && r.is_empty()) {
            return Err(format!("invalid --diff-ref `{dref}`"));
        }
        if !l.is_empty() {
            validate_git_ref_component(l, dref)?;
        }
        if !r.is_empty() {
            validate_git_ref_component(r, dref)?;
        }
        let lhs = if l.is_empty() {
            "HEAD".to_string()
        } else {
            l.to_string()
        };
        let rhs = if r.is_empty() {
            "HEAD".to_string()
        } else {
            r.to_string()
        };
        Ok((Some(lhs), Some(rhs)))
    } else if let Some((l, r)) = dref.split_once("..") {
        if r.contains("..") || (l.is_empty() && r.is_empty()) {
            return Err(format!("invalid --diff-ref `{dref}`"));
        }
        if !l.is_empty() {
            validate_git_ref_component(l, dref)?;
        }
        if !r.is_empty() {
            validate_git_ref_component(r, dref)?;
        }
        let lhs = if l.is_empty() {
            "HEAD".to_string()
        } else {
            l.to_string()
        };
        let rhs = if r.is_empty() {
            "HEAD".to_string()
        } else {
            r.to_string()
        };
        Ok((Some(lhs), Some(rhs)))
    } else {
        validate_git_ref_component(dref, dref)?;
        Ok((Some(dref.to_string()), None))
    }
}

fn git_empty_tree_hash(git_cwd: &Path) -> String {
    if let Ok(mut child) = git_cmd(git_cwd)
        .args(["hash-object", "-t", "tree", "--stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    {
        drop(child.stdin.take());
        if let Ok(out) = child.wait_with_output() {
            if out.status.success() {
                let h = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if !h.is_empty() {
                    return h;
                }
            }
        }
    }
    "4b825dc642cb6eb9a060e54bf8d69288fbee4904".to_string()
}

fn git_rev_parse_quiet(git_cwd: &Path, rev: &str) -> Option<String> {
    let out = git_cmd(git_cwd)
        .args(["rev-parse", "--verify", "--quiet", rev])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (!s.is_empty()).then_some(s)
}

fn strip_diff_prefix_path(raw: &str, prefix: &str) -> Option<String> {
    let t = raw.trim();
    if t == "/dev/null" {
        return None;
    }
    let unquoted = t
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(t);
    let rel = unquoted.strip_prefix(prefix).unwrap_or(unquoted);
    let norm = rel.replace('\\', "/");
    (!norm.is_empty() && norm != "/dev/null").then_some(norm)
}

pub(crate) fn parse_unified_zero_diff(
    diff_txt: &str,
    single_file_filter: Option<&str>,
) -> BTreeMap<String, FileDiffPlan> {
    let mut files: BTreeMap<String, FileDiffPlan> = BTreeMap::new();
    let hre = unified_hunk_re();
    let mut cur_key: Option<String> = None;
    let mut pending_old: Option<String> = None;
    let mut cur_old_ln = 0usize;
    let mut cur_new_ln = 0usize;
    let mut old_rem = 0usize;
    let mut new_rem = 0usize;
    let mut in_hunk = false;

    for ln in diff_txt.lines() {
        if in_hunk {
            if ln.starts_with('\\') {
                continue;
            }
            if old_rem > 0 {
                if let Some(rest) = ln.strip_prefix('-') {
                    if let Some(ref key) = cur_key {
                        if let Some(plan) = files.get_mut(key) {
                            if let Some(h) = plan.hunks.last_mut() {
                                h.deleted_lines.push((cur_old_ln, rest.to_string()));
                            }
                        }
                    }
                    cur_old_ln = cur_old_ln.saturating_add(1);
                    old_rem -= 1;
                    if old_rem == 0 && new_rem == 0 {
                        in_hunk = false;
                    }
                    continue;
                }
            }
            if new_rem > 0 {
                if let Some(rest) = ln.strip_prefix('+') {
                    if let Some(ref key) = cur_key {
                        if let Some(plan) = files.get_mut(key) {
                            if let Some(h) = plan.hunks.last_mut() {
                                h.added_lines.push((cur_new_ln, rest.to_string()));
                            }
                        }
                    }
                    cur_new_ln = cur_new_ln.saturating_add(1);
                    new_rem -= 1;
                    if old_rem == 0 && new_rem == 0 {
                        in_hunk = false;
                    }
                    continue;
                }
            }
            if old_rem > 0 && new_rem > 0 && ln.starts_with(' ') {
                cur_old_ln = cur_old_ln.saturating_add(1);
                cur_new_ln = cur_new_ln.saturating_add(1);
                old_rem -= 1;
                new_rem -= 1;
                if old_rem == 0 && new_rem == 0 {
                    in_hunk = false;
                }
                continue;
            }
            old_rem = 0;
            new_rem = 0;
            in_hunk = false;
        }

        if ln.starts_with("diff --git ") {
            cur_key = None;
            pending_old = None;
            continue;
        }
        if let Some(after_minus) = ln.strip_prefix("--- ") {
            pending_old = strip_diff_prefix_path(after_minus, "a/");
            continue;
        }
        if let Some(after_plus) = ln.strip_prefix("+++ ") {
            let new_p = strip_diff_prefix_path(after_plus, "b/");
            let key_opt = new_p.clone().or_else(|| pending_old.clone());
            if let Some(key) = key_opt {
                let keep = match single_file_filter {
                    Some(sf) => {
                        if cfg!(windows) {
                            key.eq_ignore_ascii_case(sf)
                        } else {
                            key == sf
                        }
                    }
                    None => true,
                };
                if keep {
                    let entry = files.entry(key.clone()).or_default();
                    if entry.old_rel.is_none() {
                        entry.old_rel = pending_old.clone();
                    }
                    if entry.new_rel.is_none() {
                        entry.new_rel = new_p;
                    }
                    cur_key = Some(key);
                } else {
                    cur_key = None;
                }
            }
            continue;
        }
        let Some(ref key) = cur_key else {
            continue;
        };
        if let Some(cap) = hre.captures(ln) {
            let old_start: usize = cap[1].parse().unwrap_or(1);
            let old_count: usize = cap
                .get(2)
                .and_then(|m| m.as_str().parse().ok())
                .unwrap_or(1);
            let new_start: usize = cap[3].parse().unwrap_or(1);
            let new_count: usize = cap
                .get(4)
                .and_then(|m| m.as_str().parse().ok())
                .unwrap_or(1);
            let header_ctx = cap
                .get(5)
                .map(|m| m.as_str().trim().to_string())
                .unwrap_or_default();
            cur_old_ln = old_start.max(1);
            cur_new_ln = new_start.max(1);
            old_rem = old_count;
            new_rem = new_count;
            in_hunk = old_rem > 0 || new_rem > 0;
            if let Some(plan) = files.get_mut(key) {
                if new_count > 0 {
                    let s = new_start.max(1);
                    plan.added_ranges
                        .push((s, s.saturating_add(new_count.saturating_sub(1))));
                } else if old_count > 0 {
                    plan.deletion_anchors.push(new_start.max(1));
                }
                plan.hunks.push(DiffHunk {
                    new_start,
                    header_ctx,
                    deleted_lines: Vec::new(),
                    added_lines: Vec::new(),
                });
            }
        }
    }
    files
}

pub(crate) fn resolve_git_diff_context(
    root: &Path,
    spec: &SurfaceDiffSpec,
) -> Result<GitDiffContext, String> {
    let ref_trimmed = spec
        .diff_ref
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if spec.diff_days.is_some() && ref_trimmed.is_some() {
        return Err("cannot specify both --diff-days and --diff-ref".to_string());
    }
    if spec.diff_days.is_none() && ref_trimmed.is_none() {
        return Err("empty diff specification".to_string());
    }
    if spec.diff_days == Some(0) {
        return Err("--diff-days must be >= 1".to_string());
    }

    let (git_cwd, single_file_filter) = if root.is_file() {
        let parent = root
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        let fname = root
            .file_name()
            .and_then(|s| s.to_str())
            .map(|s| s.to_string());
        (parent, fname)
    } else {
        (root.to_path_buf(), None)
    };

    let top_out = git_cmd(&git_cwd)
        .args(["rev-parse", "--show-toplevel"])
        .output()
        .map_err(|e| format!("failed to invoke git: {e}"))?;
    if !top_out.status.success() {
        return Err("diff-scoped surface scan requires a git repository".to_string());
    }

    let pref_out = git_cmd(&git_cwd)
        .args(["rev-parse", "--show-prefix"])
        .output()
        .ok();
    let sub_prefix = pref_out
        .filter(|o| o.status.success())
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .trim()
                .replace('\\', "/")
                .to_string()
        })
        .unwrap_or_default();

    if let Some(days) = spec.diff_days {
        let head_opt = git_rev_parse_quiet(&git_cwd, "HEAD");
        let mut files: BTreeMap<String, FileDiffPlan> = BTreeMap::new();
        let (diff_ref_label, lhs_rev) = if let Some(head_sha) = head_opt {
            let since_arg = format!("--since={days}.days.ago");
            let log_out = git_cmd(&git_cwd)
                .args(["log", &since_arg, "--format=%H"])
                .output()
                .map_err(|e| format!("git log failed: {e}"))?;
            if !log_out.status.success() {
                return Err(format!(
                    "git log failed: {}",
                    String::from_utf8_lossy(&log_out.stderr).trim()
                ));
            }
            let log_txt = String::from_utf8_lossy(&log_out.stdout);
            let hashes: Vec<&str> = log_txt
                .lines()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();

            let short_h: String = head_sha.chars().take(12).collect();
            let (base_rev, is_empty_tree, label) = if let Some(&oldest) = hashes.last() {
                let parent_spec = format!("{oldest}^");
                if let Some(parent_sha) = git_rev_parse_quiet(&git_cwd, &parent_spec) {
                    let short_b: String = parent_sha.chars().take(12).collect();
                    (
                        parent_sha,
                        false,
                        format!("{short_b}..{short_h}+dirty (diff_days={days})"),
                    )
                } else {
                    (
                        git_empty_tree_hash(&git_cwd),
                        true,
                        format!("ROOT..{short_h}+dirty (diff_days={days})"),
                    )
                }
            } else {
                (
                    head_sha.clone(),
                    false,
                    format!("{short_h}..WORKTREE (diff_days={days})"),
                )
            };

            let diff_out = git_cmd(&git_cwd)
                .args([
                    "diff",
                    "--relative",
                    "--no-ext-diff",
                    "--no-textconv",
                    "--no-color",
                    "--unified=0",
                    &base_rev,
                    "--",
                ])
                .output()
                .map_err(|e| format!("git diff failed: {e}"))?;
            if !diff_out.status.success() {
                return Err(format!(
                    "git diff failed: {}",
                    String::from_utf8_lossy(&diff_out.stderr).trim()
                ));
            }
            let diff_txt = String::from_utf8_lossy(&diff_out.stdout);
            files = parse_unified_zero_diff(&diff_txt, single_file_filter.as_deref());
            let lhs = if is_empty_tree {
                if let Some(&oldest) = hashes.last() {
                    if let Ok(post_root_diff) = git_cmd(&git_cwd)
                        .args([
                            "diff",
                            "--relative",
                            "--no-ext-diff",
                            "--no-textconv",
                            "--no-color",
                            "--unified=0",
                            oldest,
                            "--",
                        ])
                        .output()
                    {
                        if post_root_diff.status.success() {
                            let post_txt = String::from_utf8_lossy(&post_root_diff.stdout);
                            let post_files =
                                parse_unified_zero_diff(&post_txt, single_file_filter.as_deref());
                            for (k, post_plan) in post_files {
                                let entry = files.entry(k).or_default();
                                if entry.old_rel.is_none() {
                                    entry.old_rel = post_plan.old_rel;
                                }
                                entry.hunks = post_plan.hunks;
                            }
                        }
                    }
                    Some(oldest.to_string())
                } else {
                    None
                }
            } else {
                Some(base_rev)
            };
            (label, lhs)
        } else {
            (format!("UNBORN..WORKTREE (diff_days={days})"), None)
        };

        // Include brand-new untracked working-tree files under git_cwd
        if let Ok(untracked_out) = git_cmd(&git_cwd)
            .args(["ls-files", "--others", "--exclude-standard"])
            .output()
        {
            if untracked_out.status.success() {
                let txt = String::from_utf8_lossy(&untracked_out.stdout);
                for raw in txt.lines().map(str::trim).filter(|s| !s.is_empty()) {
                    let norm = raw.replace('\\', "/");
                    if let Some(ref sf) = single_file_filter {
                        let same = if cfg!(windows) {
                            norm.eq_ignore_ascii_case(sf)
                        } else {
                            &norm == sf
                        };
                        if !same {
                            continue;
                        }
                    }
                    files.entry(norm.clone()).or_insert_with(|| FileDiffPlan {
                        old_rel: None,
                        new_rel: Some(norm),
                        all_new: true,
                        added_ranges: vec![(1, usize::MAX)],
                        deletion_anchors: Vec::new(),
                        hunks: Vec::new(),
                    });
                }
            }
        }

        return Ok(GitDiffContext {
            diff_ref_label,
            git_cwd,
            sub_prefix,
            lhs_rev,
            rhs_rev: None,
            files,
        });
    }

    let dref = ref_trimmed.unwrap();
    let (lhs_rev, rhs_rev) = validate_and_split_diff_ref(dref)?;

    let diff_out = git_cmd(&git_cwd)
        .args([
            "diff",
            "--relative",
            "--no-ext-diff",
            "--no-textconv",
            "--no-color",
            "--unified=0",
            dref,
            "--",
        ])
        .output()
        .map_err(|e| format!("git diff failed: {e}"))?;
    if !diff_out.status.success() {
        return Err(format!(
            "git diff failed for `{dref}`: {}",
            String::from_utf8_lossy(&diff_out.stderr).trim()
        ));
    }
    let diff_txt = String::from_utf8_lossy(&diff_out.stdout);
    let files = parse_unified_zero_diff(&diff_txt, single_file_filter.as_deref());

    Ok(GitDiffContext {
        diff_ref_label: dref.to_string(),
        git_cwd,
        sub_prefix,
        lhs_rev,
        rhs_rev,
        files,
    })
}

pub(crate) fn read_git_blob_text(
    git_cwd: &Path,
    sub_prefix: &str,
    rev: &str,
    rel: &str,
) -> Option<String> {
    if rev.starts_with('-') || rev.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return None;
    }
    let git_rel = format!("{sub_prefix}{rel}");
    let spec = format!("{rev}:{git_rel}");
    let out = git_cmd(git_cwd).args(["show", &spec]).output().ok()?;
    if !out.status.success() || out.stdout.is_empty() || out.stdout.len() > 2 * 1024 * 1024 {
        return None;
    }
    let cap = out.stdout.len().min(768_000);
    Some(String::from_utf8_lossy(&out.stdout[..cap]).into_owned())
}

fn node_contains_callable_descendant(node: Node) -> bool {
    let mut cur = node.walk();
    for ch in node.children(&mut cur) {
        if matches!(
            ch.kind(),
            "function_definition"
                | "function_declaration"
                | "function_item"
                | "method_definition"
                | "method_declaration"
                | "template_function"
        ) {
            return true;
        }
        if matches!(
            ch.kind(),
            "field_declaration_list" | "declaration_list" | "template_declaration"
        ) && node_contains_callable_descendant(ch)
        {
            return true;
        }
    }
    false
}

fn extract_go_receiver_type<'a>(node: Node<'a>, src: &'a [u8]) -> Option<&'a str> {
    let recv = node.child_by_field_name("receiver")?;
    let mut cur = recv.walk();
    for ch in recv.children(&mut cur) {
        if ch.kind() == "parameter_declaration" {
            if let Some(ty) = ch.child_by_field_name("type") {
                if let Ok(raw) = ty.utf8_text(src) {
                    let clean = raw.trim().trim_start_matches('*').trim();
                    let base = clean.split('[').next().unwrap_or(clean).trim();
                    if !base.is_empty() {
                        return Some(base);
                    }
                }
            }
        }
    }
    None
}

fn collect_ast_scopes_walk(
    node: Node,
    src: &[u8],
    container: Option<&str>,
    out: &mut Vec<AstScopeSpan>,
) {
    let k = node.kind();

    let is_cpp_class_like_struct =
        k == "struct_specifier" && node_contains_callable_descendant(node);
    let is_container = matches!(
        k,
        "contract_declaration"
            | "abstract_contract_declaration"
            | "library_declaration"
            | "interface_declaration"
            | "class_declaration"
            | "abstract_class_declaration"
            | "class_definition"
            | "class_specifier"
            | "namespace_definition"
            | "mod_item"
            | "impl_item"
            | "trait_item"
    ) || is_cpp_class_like_struct;

    if is_container {
        let skip_forward_decl = matches!(k, "class_specifier" | "struct_specifier")
            && node.child_by_field_name("body").is_none();
        if !skip_forward_decl {
            let cname_opt = if k == "impl_item" {
                node.child_by_field_name("type")
                    .and_then(|t| extract_node_name(t, src))
            } else {
                extract_node_name(node, src)
            };
            if let Some(cname) = cname_opt {
                let s = node.start_position().row + 1;
                let e = (node.end_position().row + 1).max(s);
                out.push(AstScopeSpan {
                    qual_name: cname.to_string(),
                    start_line: s,
                    end_line: e,
                    is_leaf: false,
                });
                let mut cur = node.walk();
                for ch in node.children(&mut cur) {
                    collect_ast_scopes_walk(ch, src, Some(cname), out);
                }
                return;
            }
        }
    }

    let is_callable_or_leaf = matches!(
        k,
        "function_declaration"
            | "generator_function_declaration"
            | "function_definition"
            | "function_item"
            | "method_definition"
            | "method_declaration"
            | "constructor_definition"
            | "fallback_receive_definition"
            | "modifier_definition"
            | "struct_item"
            | "struct_declaration"
    ) || (k == "struct_specifier"
        && !is_cpp_class_like_struct
        && node.child_by_field_name("body").is_some());

    if is_callable_or_leaf {
        if let Some(nm) = extract_node_name(node, src) {
            let mut outer = node;
            while let Some(p) = outer.parent() {
                if matches!(
                    p.kind(),
                    "decorated_definition" | "template_declaration" | "export_statement"
                ) {
                    outer = p;
                } else {
                    break;
                }
            }
            let mut s = outer.start_position().row + 1;
            let mut prev = outer.prev_named_sibling();
            while let Some(attr) = prev {
                if attr.kind() == "attribute_item" {
                    s = (attr.start_position().row + 1).min(s);
                    prev = attr.prev_named_sibling();
                } else {
                    break;
                }
            }
            let e = (outer.end_position().row + 1).max(s);
            let effective_container = container.or_else(|| {
                (k == "method_declaration")
                    .then(|| extract_go_receiver_type(node, src))
                    .flatten()
            });
            let qual = match effective_container {
                Some(c) if !c.is_empty() => format!("{c}.{nm}"),
                _ => nm.to_string(),
            };
            out.push(AstScopeSpan {
                qual_name: qual,
                start_line: s,
                end_line: e,
                is_leaf: true,
            });
        }
    } else if matches!(
        k,
        "variable_declarator" | "public_field_definition" | "field_definition"
    ) {
        if let (Some(nn), Some(vn)) = (
            node.child_by_field_name("name"),
            node.child_by_field_name("value"),
        ) {
            if matches!(
                vn.kind(),
                "arrow_function" | "function_expression" | "function" | "generator_function"
            ) {
                if let Ok(raw_nm) = nn.utf8_text(src) {
                    let nm = raw_nm.trim();
                    if !nm.is_empty() {
                        let mut outer = node;
                        while let Some(p) = outer.parent() {
                            if matches!(
                                p.kind(),
                                "lexical_declaration" | "variable_declaration" | "export_statement"
                            ) {
                                outer = p;
                            } else {
                                break;
                            }
                        }
                        let s = outer.start_position().row + 1;
                        let e = (outer.end_position().row + 1).max(s);
                        let qual = match container {
                            Some(c) if !c.is_empty() => format!("{c}.{nm}"),
                            _ => nm.to_string(),
                        };
                        out.push(AstScopeSpan {
                            qual_name: qual,
                            start_line: s,
                            end_line: e,
                            is_leaf: true,
                        });
                    }
                }
            }
        }
    }

    let mut cur = node.walk();
    for ch in node.children(&mut cur) {
        collect_ast_scopes_walk(ch, src, container, out);
    }
}

fn collect_ast_scopes(ext: &str, text: &str) -> Vec<AstScopeSpan> {
    let Some(lang) = lang_for_ext(ext) else {
        return Vec::new();
    };
    let mut parser = Parser::new();
    if parser.set_language(&lang).is_err() {
        return Vec::new();
    }
    let Some(tree) = parse_with_parser(&mut parser, ext, text) else {
        return Vec::new();
    };
    let mut spans = Vec::new();
    collect_ast_scopes_walk(tree.root_node(), text.as_bytes(), None, &mut spans);
    spans
}

fn resolve_enclosing_symbol(spans: &[AstScopeSpan], line: usize) -> Option<String> {
    let best_leaf = spans
        .iter()
        .filter(|sp| sp.is_leaf && line >= sp.start_line && line <= sp.end_line)
        .min_by_key(|sp| sp.end_line.saturating_sub(sp.start_line));
    if let Some(sp) = best_leaf {
        return Some(sp.qual_name.clone());
    }
    spans
        .iter()
        .filter(|sp| !sp.is_leaf && line >= sp.start_line && line <= sp.end_line)
        .min_by_key(|sp| sp.end_line.saturating_sub(sp.start_line))
        .map(|sp| sp.qual_name.clone())
}

fn merge_line_intervals(mut ranges: Vec<(usize, usize)>) -> Vec<(usize, usize)> {
    if ranges.is_empty() {
        return ranges;
    }
    ranges.sort_unstable_by_key(|&(s, e)| (s, e));
    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(ranges.len());
    for (s, e) in ranges {
        if let Some(last) = merged.last_mut() {
            if s <= last.1.saturating_add(1) {
                last.1 = last.1.max(e);
                continue;
            }
        }
        merged.push((s, e));
    }
    merged
}

pub(crate) fn compute_allowed_diff_lines(
    ext: &str,
    text: &str,
    plan: &FileDiffPlan,
) -> (Vec<(usize, usize)>, Vec<AstScopeSpan>) {
    if plan.all_new {
        let scopes = collect_ast_scopes(ext, text);
        return (vec![(1, usize::MAX)], scopes);
    }
    let scopes = collect_ast_scopes(ext, text);
    let mut intervals: Vec<(usize, usize)> = plan.added_ranges.clone();
    for sp in scopes.iter().filter(|s| s.is_leaf) {
        let has_added = plan
            .added_ranges
            .iter()
            .any(|&(rs, re)| rs <= sp.end_line && re >= sp.start_line);
        let has_interior_del = plan
            .deletion_anchors
            .iter()
            .any(|&anc| anc >= sp.start_line && anc < sp.end_line);
        if has_added || has_interior_del {
            intervals.push((sp.start_line, sp.end_line));
        }
    }
    (merge_line_intervals(intervals), scopes)
}

fn is_rust_lifetime_quote(bytes: &[u8], i: usize) -> bool {
    if bytes.get(i) != Some(&b'\'') {
        return false;
    }
    let Some(&n1) = bytes.get(i + 1) else {
        return true;
    };
    if !(n1.is_ascii_alphabetic() || n1 == b'_') {
        return false;
    }
    bytes.get(i + 2) != Some(&b'\'')
}

fn sanitize_code_line_for_guards(
    raw_line: &str,
    ext: &str,
    in_block_comment: &mut bool,
    in_py_triple: &mut Option<u8>,
) -> String {
    let is_py_family = matches!(ext, "py" | "vy" | "vyi" | "rb");
    let is_rs_or_move = matches!(ext, "rs" | "move");
    let is_js_ts = matches!(
        ext,
        "js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx" | "mts" | "cts"
    );

    let trimmed = raw_line.trim_start();
    if !*in_block_comment && in_py_triple.is_none() {
        if !is_py_family
            && (trimmed.starts_with("//")
                || trimmed == "*"
                || trimmed.starts_with("* ")
                || trimmed.starts_with("*\t")
                || trimmed.starts_with("*/"))
        {
            return String::new();
        }
        if is_py_family && trimmed.starts_with('#') {
            return String::new();
        }
    }

    let working = if is_js_ts && raw_line.contains("require") {
        cjs_require_re()
            .replace_all(raw_line, "import_(\"")
            .into_owned()
    } else {
        raw_line.to_string()
    };

    let b = working.as_bytes();
    let n = b.len();
    let mut out = Vec::with_capacity(n);
    let mut i = 0usize;

    while i < n {
        if let Some(q) = *in_py_triple {
            if i + 3 <= n && b[i] == q && b[i + 1] == q && b[i + 2] == q {
                *in_py_triple = None;
                out.extend_from_slice(b"   ");
                i += 3;
            } else {
                out.push(b' ');
                i += 1;
            }
            continue;
        }
        if *in_block_comment {
            if i + 2 <= n && b[i] == b'*' && b[i + 1] == b'/' {
                *in_block_comment = false;
                out.extend_from_slice(b"  ");
                i += 2;
            } else {
                out.push(b' ');
                i += 1;
            }
            continue;
        }

        if is_py_family {
            if b[i] == b'#' {
                break;
            }
            if i + 3 <= n
                && ((b[i] == b'"' && b[i + 1] == b'"' && b[i + 2] == b'"')
                    || (b[i] == b'\'' && b[i + 1] == b'\'' && b[i + 2] == b'\''))
            {
                let q = b[i];
                *in_py_triple = Some(q);
                out.extend_from_slice(b"   ");
                i += 3;
                continue;
            }
        } else {
            if i + 2 <= n && b[i] == b'/' && b[i + 1] == b'/' {
                break;
            }
            if i + 2 <= n && b[i] == b'/' && b[i + 1] == b'*' {
                *in_block_comment = true;
                out.extend_from_slice(b"  ");
                i += 2;
                continue;
            }
        }

        if b[i] == b'"'
            || (b[i] == b'\'' && !(is_rs_or_move && is_rust_lifetime_quote(b, i)))
            || (is_js_ts && b[i] == b'`')
        {
            let q = b[i];
            out.push(q);
            i += 1;
            while i < n {
                if b[i] == b'\\' {
                    out.extend_from_slice(b"  ");
                    i = (i + 2).min(n);
                    continue;
                }
                if b[i] == q {
                    out.push(q);
                    i += 1;
                    break;
                }
                out.push(b' ');
                i += 1;
            }
            continue;
        }

        out.push(b[i]);
        i += 1;
    }

    String::from_utf8_lossy(&out).into_owned()
}

fn canonicalize_guard_match(raw_tok: &str) -> (String, String) {
    let trimmed = raw_tok.trim();
    let low = trimmed.to_ascii_lowercase();
    if low.starts_with("require") && (trimmed.ends_with('(') || trimmed.contains('!')) {
        let disp = if let Some(bang) = trimmed.find('!') {
            trimmed[..=bang].to_string()
        } else {
            "require(".to_string()
        };
        return ("require(".to_string(), disp);
    }
    if low.starts_with("ensure!") {
        return ("ensure!".to_string(), "ensure!".to_string());
    }
    if low.starts_with("assert") || low.starts_with("static_assert") {
        let disp = if let Some(bang) = trimmed.find('!') {
            trimmed[..=bang].to_string()
        } else if trimmed.ends_with('(') {
            "assert(".to_string()
        } else {
            "assert".to_string()
        };
        return ("assert".to_string(), disp);
    }
    if low.contains("msg.sender") {
        return ("msg.sender==".to_string(), "msg.sender ==".to_string());
    }
    if low.starts_with("signer") && trimmed.ends_with('<') {
        return ("signer<".to_string(), "Signer<".to_string());
    }
    if low.starts_with("has_one") {
        return ("has_one=".to_string(), "has_one =".to_string());
    }
    if low.starts_with("constraint") {
        return ("constraint=".to_string(), "constraint =".to_string());
    }
    if low == "@nonreentrant" || low == "nonreentrant" || low == "non_reentrant" {
        return ("nonreentrant".to_string(), trimmed.to_string());
    }
    (low, trimmed.to_string())
}

fn extract_line_guard_tokens(sanitized: &str, ext: &str) -> Vec<(String, String)> {
    if sanitized.trim().is_empty() {
        return Vec::new();
    }
    let mut tokens: Vec<(String, String)> = Vec::new();
    for m in guard_token_re().find_iter(sanitized) {
        tokens.push(canonicalize_guard_match(m.as_str()));
    }
    if matches!(ext, "py" | "vy" | "vyi")
        && !tokens.iter().any(|(k, _)| k == "assert")
        && py_assert_stmt_re().is_match(sanitized)
    {
        tokens.push(("assert".to_string(), "assert".to_string()));
    }
    tokens
}

fn collect_generic_comment_ranges(text: &str, is_py_family: bool) -> Vec<(usize, usize)> {
    let b = text.as_bytes();
    let n = b.len();
    let mut ranges = Vec::new();
    let mut i = 0usize;
    while i < n {
        if is_py_family {
            if b[i] == b'#' {
                let s = i;
                while i < n && b[i] != b'\n' {
                    i += 1;
                }
                ranges.push((s, i));
                continue;
            }
            if i + 3 <= n
                && ((b[i] == b'"' && b[i + 1] == b'"' && b[i + 2] == b'"')
                    || (b[i] == b'\'' && b[i + 1] == b'\'' && b[i + 2] == b'\''))
            {
                let q = b[i];
                let s = i;
                i += 3;
                while i + 3 <= n && !(b[i] == q && b[i + 1] == q && b[i + 2] == q) {
                    if b[i] == b'\\' {
                        i = (i + 2).min(n);
                    } else {
                        i += 1;
                    }
                }
                i = (i + 3).min(n);
                ranges.push((s, i));
                continue;
            }
        } else {
            if i + 2 <= n && b[i] == b'/' && b[i + 1] == b'/' {
                let s = i;
                while i < n && b[i] != b'\n' {
                    i += 1;
                }
                ranges.push((s, i));
                continue;
            }
            if i + 2 <= n && b[i] == b'/' && b[i + 1] == b'*' {
                let s = i;
                i += 2;
                while i + 2 <= n && !(b[i] == b'*' && b[i + 1] == b'/') {
                    i += 1;
                }
                i = (i + 2).min(n);
                ranges.push((s, i));
                continue;
            }
        }
        if b[i] == b'"' || b[i] == b'\'' {
            let q = b[i];
            i += 1;
            while i < n {
                if b[i] == b'\\' {
                    i = (i + 2).min(n);
                    continue;
                }
                if b[i] == q || b[i] == b'\n' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        i += 1;
    }
    ranges
}

fn build_pre_image_non_code_ranges(ext: &str, text: &str) -> Vec<(usize, usize)> {
    match ext {
        "rs" => collect_rust_comment_string_and_test_ranges(text),
        "move" => collect_move_comment_string_and_test_ranges(text),
        "vy" | "vyi" => collect_vyper_comment_and_string_ranges(text),
        "c" | "h" | "cpp" | "cc" | "cxx" | "hpp" | "hh" | "hxx" | "ipp" | "tpp" => {
            collect_c_cpp_comment_and_string_ranges(text)
        }
        "py" | "rb" => collect_generic_comment_ranges(text, true),
        _ => collect_generic_comment_ranges(text, false),
    }
}

fn line_code_byte_span_in_text(text: &str, line_1idx: usize) -> Option<(usize, usize)> {
    if line_1idx == 0 {
        return None;
    }
    let mut cur_ln = 1usize;
    let mut line_start = 0usize;
    for (idx, b) in text.bytes().enumerate() {
        if cur_ln == line_1idx {
            let line_end = text[line_start..]
                .find('\n')
                .map(|rel| line_start + rel)
                .unwrap_or(text.len());
            let slice = &text[line_start..line_end];
            let lead_ws = slice.len() - slice.trim_start().len();
            let trail_ws = slice.len() - slice.trim_end().len();
            let cs = line_start + lead_ws;
            let ce = line_end.saturating_sub(trail_ws).max(cs);
            return Some((cs, ce));
        }
        if b == b'\n' {
            cur_ln += 1;
            line_start = idx + 1;
        }
    }
    if cur_ln == line_1idx && line_start <= text.len() {
        let slice = &text[line_start..];
        let lead_ws = slice.len() - slice.trim_start().len();
        let trail_ws = slice.len() - slice.trim_end().len();
        let cs = line_start + lead_ws;
        let ce = text.len().saturating_sub(trail_ws).max(cs);
        return Some((cs, ce));
    }
    None
}

fn extract_hunk_header_symbol_hint(header_ctx: &str) -> Option<String> {
    let t = header_ctx.trim();
    if t.is_empty() {
        return None;
    }
    let paren_idx = t.find('(').unwrap_or(t.len());
    let prefix = t[..paren_idx].trim_end();
    let ident: String = prefix
        .chars()
        .rev()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == ':')
        .collect::<String>()
        .chars()
        .rev()
        .collect();
    let short = ident.rsplit(':').next().unwrap_or(&ident).trim();
    (!short.is_empty()
        && !matches!(
            short,
            "if" | "for" | "while" | "match" | "switch" | "fn" | "def" | "func" | "function"
        ))
    .then(|| short.to_string())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn detect_file_guard_regressions(
    rel_file: &str,
    ext: &str,
    plan: &FileDiffPlan,
    post_text: Option<&str>,
    post_scopes: &[AstScopeSpan],
    ctx: &GitDiffContext,
    matcher: &ExcludeMatcher,
    include_vendor: bool,
) -> Vec<GuardRegression> {
    if plan.hunks.is_empty() || !is_guard_code_ext(ext) {
        return Vec::new();
    }
    let low_rel = rel_file.to_ascii_lowercase();
    if is_test_rel_path(&low_rel) || matcher.is_excluded_with_vendor(rel_file, true, include_vendor)
    {
        return Vec::new();
    }
    let fname = rel_file.rsplit('/').next().unwrap_or(rel_file);
    if !is_scannable_text_ext(ext, fname) {
        return Vec::new();
    }

    let post_total_lines = post_text.map(|t| t.lines().count().max(1)).unwrap_or(1);
    let post_non_code: Vec<(usize, usize)> = match (ext, post_text) {
        ("rs", Some(t)) => collect_rust_comment_string_and_test_ranges(t),
        ("move", Some(t)) => collect_move_comment_string_and_test_ranges(t),
        _ => Vec::new(),
    };

    struct PendingHit {
        anchor_new_line: usize,
        old_line: usize,
        header_ctx: String,
        removed_displays: Vec<String>,
        snippet: String,
    }

    let mut pending: Vec<PendingHit> = Vec::new();

    for hunk in &plan.hunks {
        if hunk.deleted_lines.is_empty() {
            continue;
        }
        let mut add_block = false;
        let mut add_py_triple = None;
        let mut added_counts: HashMap<String, usize> = HashMap::new();
        for (_, add_ln) in &hunk.added_lines {
            let clean =
                sanitize_code_line_for_guards(add_ln, ext, &mut add_block, &mut add_py_triple);
            for (canon, _) in extract_line_guard_tokens(&clean, ext) {
                *added_counts.entry(canon).or_insert(0) += 1;
            }
        }

        struct DeletedGuardLine {
            old_line: usize,
            snippet: String,
            tokens: Vec<(String, String)>,
        }

        let mut del_block = false;
        let mut del_py_triple = None;
        let mut del_candidates: Vec<DeletedGuardLine> = Vec::new();
        for (old_ln, del_ln) in &hunk.deleted_lines {
            let clean =
                sanitize_code_line_for_guards(del_ln, ext, &mut del_block, &mut del_py_triple);
            let toks = extract_line_guard_tokens(&clean, ext);
            if !toks.is_empty() {
                del_candidates.push(DeletedGuardLine {
                    old_line: *old_ln,
                    snippet: del_ln.trim().to_string(),
                    tokens: toks,
                });
            }
        }
        if del_candidates.is_empty() {
            continue;
        }

        // Pass 1: cancel deleted lines whose full guard token multiset was restored in `+` lines of the same hunk
        let mut satisfied = vec![false; del_candidates.len()];
        for (idx, cand) in del_candidates.iter().enumerate() {
            let mut needed: HashMap<&str, usize> = HashMap::new();
            for (k, _) in &cand.tokens {
                *needed.entry(k.as_str()).or_insert(0) += 1;
            }
            if needed
                .iter()
                .all(|(k, &cnt)| added_counts.get(*k).copied().unwrap_or(0) >= cnt)
            {
                for (k, cnt) in needed {
                    if let Some(slot) = added_counts.get_mut(k) {
                        *slot = slot.saturating_sub(cnt);
                    }
                }
                satisfied[idx] = true;
            }
        }

        // Pass 2: consume any remaining partial guard restorations and emit surviving removed guards
        let anchor_new = hunk.new_start.max(1).min(post_total_lines.max(1));

        // Skip hunks anchored inside Rust `#[cfg(test)]`/`#[test]` or Move `#[test_only]`/`#[test]` items in post-image
        if !post_non_code.is_empty() {
            if let Some(pt) = post_text {
                if let Some((cs, ce)) = line_code_byte_span_in_text(pt, anchor_new) {
                    let pt_bytes = pt.as_bytes();
                    if cs <= ce
                        && post_non_code.iter().any(|&(rs, re)| {
                            pt_bytes.get(rs) == Some(&b'#') && cs >= rs && ce <= re
                        })
                    {
                        continue;
                    }
                }
            }
        }

        for (idx, cand) in del_candidates.into_iter().enumerate() {
            if satisfied[idx] {
                continue;
            }
            let mut missing_displays: Vec<String> = Vec::new();
            let mut seen_disp: HashSet<String> = HashSet::new();
            for (canon, disp) in cand.tokens {
                if let Some(rem) = added_counts.get_mut(&canon) {
                    if *rem > 0 {
                        *rem -= 1;
                        continue;
                    }
                }
                if seen_disp.insert(disp.clone()) {
                    missing_displays.push(disp);
                }
            }
            if !missing_displays.is_empty() {
                let clipped: String = cand.snippet.chars().take(120).collect();
                pending.push(PendingHit {
                    anchor_new_line: anchor_new,
                    old_line: cand.old_line,
                    header_ctx: hunk.header_ctx.clone(),
                    removed_displays: missing_displays,
                    snippet: clipped,
                });
            }
        }
    }

    if pending.is_empty() {
        return Vec::new();
    }

    let pre_rel = plan.old_rel.as_deref().unwrap_or(rel_file);
    let pre_text = ctx
        .lhs_rev
        .as_deref()
        .and_then(|rev| read_git_blob_text(&ctx.git_cwd, &ctx.sub_prefix, rev, pre_rel));
    let pre_non_code = pre_text
        .as_deref()
        .map(|t| build_pre_image_non_code_ranges(ext, t))
        .unwrap_or_default();
    let pre_scopes = pre_text
        .as_deref()
        .map(|t| collect_ast_scopes(ext, t))
        .unwrap_or_default();

    let mut out = Vec::new();
    for hit in pending {
        if let Some(ref pt) = pre_text {
            if let Some((cs, ce)) = line_code_byte_span_in_text(pt, hit.old_line) {
                // If the entire trimmed deleted line was inside a multi-line comment, docstring, or `#[cfg(test)]` block in pre-image, skip!
                if cs < ce && pre_non_code.iter().any(|&(rs, re)| cs >= rs && ce <= re) {
                    continue;
                }
            }
        }

        let enclosing_symbol = resolve_enclosing_symbol(post_scopes, hit.anchor_new_line)
            .or_else(|| resolve_enclosing_symbol(&pre_scopes, hit.old_line))
            .or_else(|| extract_hunk_header_symbol_hint(&hit.header_ctx))
            .unwrap_or_else(|| "<top-level>".to_string());

        out.push(GuardRegression {
            file: rel_file.to_string(),
            line: hit.anchor_new_line,
            old_line: hit.old_line,
            enclosing_symbol,
            removed_guard: hit.removed_displays.join(", "),
            snippet: hit.snippet,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::surface::{render_surface_md, try_build_surface_map_with_options};
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TempDirClean(PathBuf);
    impl TempDirClean {
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TempDirClean {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn mk_tmp(tag: &str) -> TempDirClean {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("ap_surface_diff_{tag}_{}_{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        TempDirClean(dir)
    }

    fn run_git(dir: &Path, args: &[&str], extra_env: &[(&str, &str)]) {
        let mut cmd = Command::new("git");
        cmd.args(args).current_dir(dir);
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        let out = cmd.output().expect("git must execute");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn init_git_repo(dir: &Path) {
        run_git(dir, &["init"], &[]);
        run_git(dir, &["config", "user.email", "test@example.com"], &[]);
        run_git(dir, &["config", "user.name", "Test Bot"], &[]);
        run_git(dir, &["config", "core.autocrlf", "false"], &[]);
    }

    #[test]
    fn diff_scoped_surface_filters_all_10_ast_languages_and_eliminates_historical_noise() {
        let tmp = mk_tmp("ten_langs");
        let root = tmp.path();
        init_git_repo(root);
        fs::create_dir_all(root.join("src")).unwrap();

        // Commit 1 (30 days ago): historical sinks across all 10 AST languages + an untouched legacy file
        fs::write(
            root.join("src/legacy_untouched.rs"),
            "use std::process::Command;\npub fn old_untouched_exec(c: &str) { let _ = Command::new(c).status(); }\n",
        )
        .unwrap();
        fs::write(
            root.join("src/app.py"),
            "import subprocess\n\ndef legacy_py(cmd):\n    subprocess.Popen(cmd, shell=True)\n\ndef safe_py():\n    return 1\n",
        )
        .unwrap();
        fs::write(
            root.join("src/api.ts"),
            "import { exec } from 'child_process';\nexport class Runner {\n    oldRun(c: string) {\n        exec(c);\n    }\n    noop() {\n        return 0;\n    }\n}\n",
        )
        .unwrap();
        fs::write(
            root.join("src/web.js"),
            "function legacyDom(el, x) {\n    el.innerHTML = x;\n}\n",
        )
        .unwrap();
        fs::write(
            root.join("src/srv.go"),
            "package srv\nimport \"os/exec\"\nfunc OldGo(c string) {\n    exec.Command(c).Run()\n}\n",
        )
        .unwrap();
        fs::write(
            root.join("src/prog.rs"),
            "use anchor_lang::prelude::*;\ndeclare_id!(\"Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS\");\n#[program]\npub mod prog {\n    use super::*;\n    pub fn old_ix(ctx: Context<OldAcc>) -> Result<()> { Ok(()) }\n}\n#[derive(Accounts)]\npub struct OldAcc<'info> {\n    /// CHECK: historical\n    pub raw_old: AccountInfo<'info>,\n}\n",
        )
        .unwrap();
        fs::write(
            root.join("src/core.c"),
            "#include <string.h>\nvoid old_copy(char *d, const char *s, size_t n) {\n    memcpy(d, s, n);\n}\n",
        )
        .unwrap();
        fs::write(
            root.join("src/engine.cpp"),
            "#include <cstdlib>\nclass Engine {\npublic:\n    void oldSys(const char* c) {\n        std::system(c);\n    }\n};\n",
        )
        .unwrap();
        fs::write(
            root.join("src/vault.sol"),
            "// SPDX-License-Identifier: MIT\npragma solidity ^0.8.20;\ncontract Vault {\n    function oldWithdraw(address to, uint256 v) external {\n        (bool ok, ) = to.call{value: v}(\"\");\n        require(ok);\n    }\n}\n",
        )
        .unwrap();
        fs::write(
            root.join("src/pool.vy"),
            "# @version ^0.3.10\n@external\ndef old_raw(target: address, data: Bytes[64]):\n    raw_call(target, data)\n",
        )
        .unwrap();
        fs::write(
            root.join("src/amm.move"),
            "module 0x1::amm {\n    use sui::transfer;\n    public entry fun old_pay(c: Coin, r: address) {\n        transfer::public_transfer(c, r);\n    }\n}\n",
        )
        .unwrap();

        run_git(root, &["add", "."], &[]);
        let old_date = "2020-01-15T12:00:00Z";
        run_git(
            root,
            &["commit", "-m", "historical baseline"],
            &[
                ("GIT_AUTHOR_DATE", old_date),
                ("GIT_COMMITTER_DATE", old_date),
            ],
        );

        // Commit 2 (recent, within 14 days): append ONE fresh function/sink in each of the 10 AST languages
        fs::write(
            root.join("src/app.py"),
            "import subprocess\n\ndef legacy_py(cmd):\n    subprocess.Popen(cmd, shell=True)\n\ndef fresh_py(user_cmd):\n    eval(user_cmd)\n",
        )
        .unwrap();
        fs::write(
            root.join("src/api.ts"),
            "import { exec, execSync } from 'child_process';\nexport class Runner {\n    oldRun(c: string) {\n        exec(c);\n    }\n    freshRun(c: string) {\n        execSync(c);\n    }\n}\n",
        )
        .unwrap();
        fs::write(
            root.join("src/web.js"),
            "function legacyDom(el, x) {\n    el.innerHTML = x;\n}\nfunction freshDom(code) {\n    return new Function(code)();\n}\n",
        )
        .unwrap();
        fs::write(
            root.join("src/srv.go"),
            "package srv\nimport (\n    \"net/http\"\n    \"os/exec\"\n)\nfunc OldGo(c string) {\n    exec.Command(c).Run()\n}\nfunc FreshListen(addr string) {\n    http.ListenAndServe(addr, nil)\n}\n",
        )
        .unwrap();
        fs::write(
            root.join("src/prog.rs"),
            "use anchor_lang::prelude::*;\ndeclare_id!(\"Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS\");\n#[program]\npub mod prog {\n    use super::*;\n    pub fn old_ix(ctx: Context<OldAcc>) -> Result<()> { Ok(()) }\n}\n#[derive(Accounts)]\npub struct OldAcc<'info> {\n    /// CHECK: historical\n    pub raw_old: AccountInfo<'info>,\n}\n#[derive(Accounts)]\npub struct FreshAcc<'info> {\n    pub raw_fresh: UncheckedAccount<'info>,\n}\n",
        )
        .unwrap();
        fs::write(
            root.join("src/core.c"),
            "#include <string.h>\nvoid old_copy(char *d, const char *s, size_t n) {\n    memcpy(d, s, n);\n}\nvoid fresh_str(char *d, const char *s) {\n    strcpy(d, s);\n}\n",
        )
        .unwrap();
        fs::write(
            root.join("src/engine.cpp"),
            "#include <cstdlib>\n#include <cstring>\nclass Engine {\npublic:\n    void oldSys(const char* c) {\n        std::system(c);\n    }\n    void freshMove(void* d, const void* s, size_t n) {\n        std::memmove(d, s, n);\n    }\n};\n",
        )
        .unwrap();
        fs::write(
            root.join("src/vault.sol"),
            "// SPDX-License-Identifier: MIT\npragma solidity ^0.8.20;\ncontract Vault {\n    function oldWithdraw(address to, uint256 v) external {\n        (bool ok, ) = to.call{value: v}(\"\");\n        require(ok);\n    }\n    function freshDelegate(address impl, bytes calldata data) external {\n        impl.delegatecall(data);\n    }\n}\n",
        )
        .unwrap();
        fs::write(
            root.join("src/pool.vy"),
            "# @version ^0.3.10\n@external\ndef old_raw(target: address, data: Bytes[64]):\n    raw_call(target, data)\n\n@external\ndef fresh_math(a: uint256, b: uint256) -> uint256:\n    return unsafe_add(a, b)\n",
        )
        .unwrap();
        fs::write(
            root.join("src/amm.move"),
            "module 0x1::amm {\n    use sui::transfer;\n    public entry fun old_pay(c: Coin, r: address) {\n        transfer::public_transfer(c, r);\n    }\n    public entry fun fresh_share(obj: Pool) {\n        transfer::public_share_object(obj);\n    }\n}\n",
        )
        .unwrap();

        run_git(root, &["add", "."], &[]);
        run_git(
            root,
            &["commit", "-m", "recent changes across 10 languages"],
            &[],
        );

        let spec = SurfaceDiffSpec {
            diff_days: Some(14),
            diff_ref: None,
        };
        let map = try_build_surface_map_with_options(root, 500, 30, false, false, &[], Some(&spec))
            .expect("diff-days surface scan succeeds");
        assert!(map.diff_scoped);
        assert!(map
            .diff_ref
            .as_deref()
            .unwrap_or("")
            .contains("diff_days=14"));
        assert_eq!(
            map.scanned_files, 10,
            "legacy_untouched.rs must not be scanned"
        );

        // Zero historical hits from Commit 1 may leak through
        assert!(
            !map.items
                .iter()
                .any(|i| i.target == "src/legacy_untouched.rs"),
            "untouched file leaked into diff surface"
        );
        for item in &map.items {
            assert!(
                !item.snippet.contains("Popen")
                    && !item.snippet.contains("exec(c)")
                    && !item.snippet.contains("innerHTML")
                    && !item.snippet.contains("exec.Command")
                    && !item.snippet.contains("raw_old")
                    && !item.snippet.contains("memcpy")
                    && !item.snippet.contains("std::system")
                    && !item.snippet.contains("to.call")
                    && !item.snippet.contains("raw_call")
                    && !item.snippet.contains("public_transfer"),
                "historical sink leaked into diff-scoped output: {item:?}"
            );
        }

        // All 10 AST languages' fresh hits MUST be present
        let targets: HashSet<&str> = map.items.iter().map(|i| i.target.as_str()).collect();
        for expected_file in [
            "src/app.py",
            "src/api.ts",
            "src/web.js",
            "src/srv.go",
            "src/prog.rs",
            "src/core.c",
            "src/engine.cpp",
            "src/vault.sol",
            "src/pool.vy",
            "src/amm.move",
        ] {
            assert!(
                targets.contains(expected_file),
                "missing fresh diff hit for {expected_file}; got targets={targets:?}"
            );
        }
    }

    #[test]
    fn guard_regression_detects_removed_guards_and_ignores_same_hunk_restores_and_comments() {
        let tmp = mk_tmp("guard_reg");
        let root = tmp.path();
        init_git_repo(root);
        fs::create_dir_all(root.join("src")).unwrap();

        // Baseline commit with real guards + comments mentioning guard words
        fs::write(
            root.join("src/vault.sol"),
            "// SPDX-License-Identifier: MIT\npragma solidity ^0.8.20;\ncontract Vault {\n    // Historical note: require(msg.sender == owner) and onlyOwner were discussed here\n    /*\n       Multi-line doc mentioning nonReentrant and verify_signature(sig)\n    */\n    function withdraw(uint256 amt) external onlyOwner nonReentrant {\n        require(amt <= maxLimit, \"bounds\");\n    }\n\n    function setFee(uint256 fee) external onlyOwner {\n        require(fee < 1000, \"fee cap\");\n    }\n}\n",
        )
        .unwrap();
        fs::write(
            root.join("src/auth.rs"),
            "pub fn transfer_tokens(user: &User, amount: u64, bal: u64) -> Option<u64> {\n    // comment with assert!(is_admin) and check_origin\n    assert!(user.is_admin());\n    bal.checked_sub(amount)\n}\n\npub fn verify_webhook(req: &Req) -> bool {\n    if !check_origin(req) || !verify_hmac(req) {\n        return false;\n    }\n    true\n}\n",
        )
        .unwrap();
        fs::write(
            root.join("src/portal.py"),
            "def update_profile(req, html_bio):\n    \"\"\"\n    Docstring mentioning assert req.csrf_token and sanitize_html(html_bio)\n    \"\"\"\n    # Single-line comment: assert is_admin(req)\n    assert verify_csrf(req)\n    clean = sanitize_html(html_bio)\n    return clean\n",
        )
        .unwrap();

        run_git(root, &["add", "."], &[]);
        run_git(root, &["commit", "-m", "guarded baseline"], &[]);

        // Commit 2:
        // 1. Positive regressions:
        //    - vault.sol `withdraw`: drops `nonReentrant` (keeps `onlyOwner`!)
        //    - auth.rs `transfer_tokens`: replaces `bal.checked_sub(amount)` with raw `Some(bal - amount)` and drops `assert!(user.is_admin())`
        //    - portal.py `update_profile`: drops `assert verify_csrf(req)`
        // 2. Negative controls (MUST NOT false-positive):
        //    - vault.sol `setFee`: reformats `onlyOwner` + `require(fee < 1000, ...)` across lines in the same hunk -> restored in same hunk!
        //    - vault.sol / auth.rs / portal.py: deletes single-line `//` / `#` comments, multi-line `/* ... */` block comments, and Python `""" ... """` docstrings containing guard words!
        //    - auth.rs `verify_webhook`: refactors `check_origin` + `verify_hmac` in same hunk -> restored in same hunk!
        //    - portal.py `update_profile`: keeps `sanitize_html` on refactored line -> restored in same hunk!
        fs::write(
            root.join("src/vault.sol"),
            "// SPDX-License-Identifier: MIT\npragma solidity ^0.8.20;\ncontract Vault {\n    function withdraw(uint256 amt) external onlyOwner {\n        require(amt <= maxLimit, \"bounds\");\n    }\n\n    function setFee(\n        uint256 fee\n    ) external onlyOwner {\n        require(\n            fee <= 500,\n            \"tighter fee cap\"\n        );\n    }\n}\n",
        )
        .unwrap();
        fs::write(
            root.join("src/auth.rs"),
            "pub fn transfer_tokens(_user: &User, amount: u64, bal: u64) -> Option<u64> {\n    Some(bal - amount)\n}\n\npub fn verify_webhook(req: &Req) -> bool {\n    let ok = check_origin(req) && verify_hmac(req);\n    ok\n}\n",
        )
        .unwrap();
        fs::write(
            root.join("src/portal.py"),
            "def update_profile(req, html_bio):\n    return sanitize_html(html_bio.strip())\n",
        )
        .unwrap();

        run_git(root, &["add", "."], &[]);
        run_git(root, &["commit", "-m", "refactor and regressions"], &[]);

        let spec = SurfaceDiffSpec {
            diff_days: None,
            diff_ref: Some("HEAD~1..HEAD".to_string()),
        };
        let map = try_build_surface_map_with_options(root, 200, 20, false, false, &[], Some(&spec))
            .expect("diff-ref surface scan succeeds");
        assert!(map.diff_scoped);
        assert_eq!(map.diff_ref.as_deref(), Some("HEAD~1..HEAD"));

        let regs = &map.guard_regressions;
        // Must catch Vault.withdraw removing nonReentrant (and NOT flag onlyOwner which stayed!)
        let sol_hits: Vec<&GuardRegression> =
            regs.iter().filter(|r| r.file == "src/vault.sol").collect();
        assert_eq!(
            sol_hits.len(),
            1,
            "expected exactly 1 regression in vault.sol (no comment or setFee FPs), got: {sol_hits:?}"
        );
        assert_eq!(sol_hits[0].enclosing_symbol, "Vault.withdraw");
        assert_eq!(sol_hits[0].removed_guard, "nonReentrant");

        // Must catch transfer_tokens removing assert!/is_admin and checked_sub, with ZERO hits on verify_webhook or `//` comment
        let rs_hits: Vec<&GuardRegression> =
            regs.iter().filter(|r| r.file == "src/auth.rs").collect();
        assert_eq!(
            rs_hits.len(),
            2,
            "expected 2 deleted guard lines in transfer_tokens and 0 FPs in verify_webhook/comments: {rs_hits:?}"
        );
        assert!(rs_hits
            .iter()
            .all(|r| r.enclosing_symbol == "transfer_tokens"));
        assert!(rs_hits
            .iter()
            .any(|r| r.removed_guard.contains("assert!") && r.removed_guard.contains("is_admin")));
        assert!(rs_hits
            .iter()
            .any(|r| r.removed_guard.contains("checked_sub")));

        // Must catch update_profile removing assert/verify_csrf, while ignoring deleted docstring, `#` comment, and restored `sanitize_html`
        let py_hits: Vec<&GuardRegression> =
            regs.iter().filter(|r| r.file == "src/portal.py").collect();
        assert_eq!(
            py_hits.len(),
            1,
            "expected 1 regression in portal.py (0 docstring/comment/sanitize FPs): {py_hits:?}"
        );
        assert_eq!(py_hits[0].enclosing_symbol, "update_profile");
        assert!(py_hits[0].removed_guard.contains("verify_csrf"));

        // Verify compact Markdown rendering includes diff_scoped, diff_ref, and Guard Regressions section
        let md = render_surface_md(&map);
        assert!(md.contains("diff_scoped"));
        assert!(md.contains("HEAD~1..HEAD"));
        assert!(md.contains("## Guard Regressions"));
        assert!(md.contains("Vault.withdraw"));
        assert!(md.contains("nonReentrant"));
    }

    #[test]
    fn diff_days_includes_uncommitted_edits_and_ignores_commonjs_require_imports() {
        let tmp = mk_tmp("uncommitted");
        let root = tmp.path();
        init_git_repo(root);
        fs::create_dir_all(root.join("src")).unwrap();

        fs::write(
            root.join("src/server.js"),
            "const fs = require('fs');\nconst path = require(\"path\");\nfunction handleReq(user, idx, bounds, cmd) {\n    if (!has_role(user, 'admin')) return;\n    if (idx >= bounds) return;\n    return fs.readFileSync(cmd);\n}\n",
        )
        .unwrap();
        run_git(root, &["add", "."], &[]);
        run_git(root, &["commit", "-m", "init js server"], &[]);

        // Working-tree uncommitted edit:
        // - Removes CommonJS `const path = require("path");` (MUST NOT trigger `require(` guard regression!)
        // - Removes `has_role` and `bounds` checks in `handleReq`, and adds `eval(cmd)`
        // - Adds untracked `src/untracked_exec.py` with `os.system(x)`
        fs::write(
            root.join("src/server.js"),
            "const fs = require('fs');\nfunction handleReq(user, idx, limit, cmd) {\n    return eval(cmd);\n}\n",
        )
        .unwrap();
        fs::write(
            root.join("src/untracked_exec.py"),
            "import os\ndef run_new(x):\n    os.system(x)\n",
        )
        .unwrap();

        let spec = SurfaceDiffSpec {
            diff_days: Some(14),
            diff_ref: None,
        };
        let map = try_build_surface_map_with_options(root, 100, 20, false, false, &[], Some(&spec))
            .expect("uncommitted diff_days scan succeeds");

        assert!(map.diff_scoped);
        assert!(map
            .items
            .iter()
            .any(|i| i.target == "src/untracked_exec.py"));
        assert!(map
            .items
            .iter()
            .any(|i| i.target == "src/server.js" && i.snippet.contains("eval")));

        // CommonJS `require("path")` deletion must NOT appear, while `has_role` and `bounds` regressions MUST appear
        assert!(
            !map.guard_regressions
                .iter()
                .any(|r| r.removed_guard.contains("require(")),
            "CommonJS require('path') must not trigger guard regression: {:?}",
            map.guard_regressions
        );
        assert!(map
            .guard_regressions
            .iter()
            .any(|r| r.enclosing_symbol == "handleReq" && r.removed_guard.contains("has_role")));
        assert!(map
            .guard_regressions
            .iter()
            .any(|r| r.enclosing_symbol == "handleReq" && r.removed_guard.contains("bounds")));
    }

    #[test]
    fn hardens_diff_ref_injection_line_one_double_dash_deletions_and_rust_cfg_test_skip() {
        let tmp = mk_tmp("hardening");
        let root = tmp.path();
        init_git_repo(root);
        fs::create_dir_all(root.join("src")).unwrap();

        // 1. Line-1 guard deletion + line starting with `-- ` (`--- ` in unified diff!) + `#[cfg(test)]` guard deletion
        fs::write(
            root.join("src/guard_edge.rs"),
            "pub fn check_top(x: usize, bounds: usize) -> bool { assert!(x < bounds); --x < bounds }\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn t_local() {\n        assert!(true);\n    }\n}\n",
        )
        .unwrap();
        fs::write(
            root.join("src/dash_line.c"),
            "int step(int n, int bounds) {\n-- n; assert(n < bounds);\n    return n;\n}\n",
        )
        .unwrap();
        run_git(root, &["add", "."], &[]);
        run_git(root, &["commit", "-m", "edge baseline"], &[]);

        // Delete line 1 guard in guard_edge.rs, delete `assert!(true)` inside `#[cfg(test)]`,
        // and delete `-- n; assert(n < bounds);` (which renders as `--- n; assert(n < bounds);` in unified diff!)
        fs::write(
            root.join("src/guard_edge.rs"),
            "pub fn check_top(x: usize, _b: usize) -> bool { x > 0 }\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn t_local() {}\n}\n",
        )
        .unwrap();
        fs::write(
            root.join("src/dash_line.c"),
            "int step(int n, int limit) {\n    return n;\n}\n",
        )
        .unwrap();
        run_git(root, &["add", "."], &[]);
        run_git(root, &["commit", "-m", "edge deletions"], &[]);

        let ok_spec = SurfaceDiffSpec {
            diff_days: None,
            diff_ref: Some("HEAD~1..HEAD".to_string()),
        };
        let map =
            try_build_surface_map_with_options(root, 100, 20, false, false, &[], Some(&ok_spec))
                .unwrap();

        // Line-1 deletion in check_top MUST be caught, while `#[cfg(test)]` deletion MUST NOT fire
        let rs_regs: Vec<&GuardRegression> = map
            .guard_regressions
            .iter()
            .filter(|r| r.file == "src/guard_edge.rs")
            .collect();
        assert_eq!(
            rs_regs.len(),
            1,
            "expected line-1 regression and 0 #[cfg(test)] FP: {rs_regs:?}"
        );
        assert_eq!(rs_regs[0].old_line, 1);
        assert_eq!(rs_regs[0].enclosing_symbol, "check_top");

        // Deleted line starting with `-- ` (`--- n; assert(n < bounds);`) MUST NOT be swallowed as a `--- ` file header
        let c_regs: Vec<&GuardRegression> = map
            .guard_regressions
            .iter()
            .filter(|r| r.file == "src/dash_line.c")
            .collect();
        assert_eq!(
            c_regs.len(),
            1,
            "deleted `-- ` line (`--- `) must be parsed inside hunk: {c_regs:?}"
        );
        assert!(c_regs[0].removed_guard.contains("assert("));

        // 2. Reject diff_days == 0 and argument-injection diff_ref components
        let zero_days = SurfaceDiffSpec {
            diff_days: Some(0),
            diff_ref: None,
        };
        assert!(try_build_surface_map_with_options(
            root,
            50,
            10,
            false,
            false,
            &[],
            Some(&zero_days)
        )
        .is_err());

        for bad_ref in [
            "--output=/tmp/leak",
            "HEAD..--output=/tmp/leak",
            "HEAD...--no-index",
            "-n1..HEAD",
            "HEAD..main --stat",
            "HEAD..main\n--stat",
            "..",
            "...",
            "HEAD~2..HEAD~1..HEAD",
        ] {
            let bad_spec = SurfaceDiffSpec {
                diff_days: None,
                diff_ref: Some(bad_ref.to_string()),
            };
            assert!(
                try_build_surface_map_with_options(
                    root,
                    50,
                    10,
                    false,
                    false,
                    &[],
                    Some(&bad_spec)
                )
                .is_err(),
                "must reject unsafe diff_ref `{bad_ref}`"
            );
        }
    }
}
