use crate::ast::{is_cpp_ext, parse_source_tree, verify_syntax};
use ignore::WalkBuilder;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::time::Instant;

const SKIP_DIRS: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    "env",
    "dist",
    "build",
    "target",
    ".tox",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".sieve",
    ".baton",
    ".recall",
    ".guard",
    ".probe",
    ".splice",
    ".agents",
    ".claude",
    ".grok",
    ".cursor",
    ".codex",
    ".openclaw",
    ".hermes",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TestRunResult {
    pub ok: bool,
    pub command: String,
    pub returncode: i32,
    pub elapsed_ms: f64,
    pub output: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckPayload {
    pub ok: bool,
    pub checked_py_files: usize,
    pub checked_ts_js_files: usize,
    pub checked_rs_go_c_files: usize,
    #[serde(default)]
    pub checked_cpp_files: usize,
    #[serde(default)]
    pub checked_sol_files: usize,
    #[serde(default)]
    pub checked_vy_files: usize,
    #[serde(default)]
    pub checked_move_files: usize,
    pub issues: Vec<String>,
    pub elapsed_ms: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub test_result: Option<TestRunResult>,
}

fn check_regexes() -> &'static (Regex, Regex, Regex) {
    static RE: OnceLock<(Regex, Regex, Regex)> = OnceLock::new();
    RE.get_or_init(|| {
        let conflict = Regex::new(r"(?m)^(?:<<<<<<<|=======|>>>>>>>)\s").unwrap();
        let ts_rel = Regex::new(
            r#"(?m)(?:import|export)\s+(?:type\s+)?(?:[^'"]*?\s+from\s+)?['"](\.[^'"]+)['"]|require\(\s*['"](\.[^'"]+)['"]\s*\)"#,
        )
        .unwrap();
        let py_from = Regex::new(r"(?m)^\s*from\s+(\.*)\s*([A-Za-z0-9_.]*)\s+import\b").unwrap();
        (conflict, ts_rel, py_from)
    })
}

fn which_exists(bin: &str) -> bool {
    Command::new(bin)
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn find_python_bin(root: &Path) -> Option<String> {
    #[cfg(windows)]
    let venv_cands = [
        root.join(".venv").join("Scripts").join("python.exe"),
        root.join("venv").join("Scripts").join("python.exe"),
    ];
    #[cfg(not(windows))]
    let venv_cands = [
        root.join(".venv").join("bin").join("python"),
        root.join("venv").join("bin").join("python"),
    ];
    for c in venv_cands {
        if c.is_file() {
            return Some(c.to_string_lossy().to_string());
        }
    }
    for bin in ["python3", "python"] {
        if which_exists(bin) {
            return Some(bin.to_string());
        }
    }
    None
}

fn resolve_ts_rel_target(
    from_file: &Path,
    spec: &str,
    all_code_set: &HashSet<PathBuf>,
) -> Option<PathBuf> {
    let parent = from_file.parent().unwrap_or_else(|| Path::new("."));
    let base = parent.join(spec);
    let mut cands = vec![base.clone()];
    if let Some(ext) = base.extension().and_then(|e| e.to_str()) {
        if matches!(ext, "js" | "mjs" | "cjs") {
            let stem = base.with_extension("");
            cands.push(stem.with_extension("ts"));
            cands.push(stem.with_extension("tsx"));
        }
    } else {
        for ext in ["ts", "tsx", "js", "jsx", "mjs", "json"] {
            cands.push(PathBuf::from(format!("{}.{ext}", base.display())));
        }
        for ext in ["ts", "tsx", "js", "mjs"] {
            cands.push(base.join(format!("index.{ext}")));
        }
    }
    for c in cands {
        if let Ok(cc) = fs::canonicalize(&c) {
            if all_code_set.contains(&cc) || cc.is_file() {
                return Some(cc);
            }
        }
        if c.is_file() {
            return Some(c);
        }
    }
    None
}

struct TsModuleInterface {
    exports: HashSet<String>,
    has_wildcard_export: bool,
    fn_arities: HashMap<String, (usize, usize)>,
}

fn ts_export_regexes() -> &'static (Regex, Regex, Regex, Regex, Regex) {
    static RE: OnceLock<(Regex, Regex, Regex, Regex, Regex)> = OnceLock::new();
    RE.get_or_init(|| {
        let fn_re = Regex::new(
            r"(?m)^\s*export\s+(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*(?:<[^>]*>)?\s*\(([^)]*)\)",
        )
        .unwrap();
        let decl_re = Regex::new(
            r"(?m)^\s*export\s+(?:declare\s+)?(?:const|let|var|class|interface|type|enum)\s+([A-Za-z_$][\w$]*)",
        )
        .unwrap();
        let list_re = Regex::new(r"(?m)^\s*export\s+(?:type\s+)?\{([^}]+)\}").unwrap();
        let star_re = Regex::new(r"(?m)^\s*export\s+\*\s+from\s+").unwrap();
        let named_imp_re = Regex::new(
            r#"(?m)^\s*import\s+\{([^}]+)\}\s+from\s+['"](\.[^'"]+)['"]"#,
        )
        .unwrap();
        (fn_re, decl_re, list_re, star_re, named_imp_re)
    })
}

fn parse_param_arity(params_raw: &str) -> (usize, usize) {
    let p = params_raw.trim();
    if p.is_empty() {
        return (0, 0);
    }
    let mut min_a = 0usize;
    let mut max_a = 0usize;
    let mut depth = 0i32;
    let mut seg = String::new();
    let mut parts = Vec::new();
    for ch in p.chars() {
        match ch {
            '(' | '[' | '{' | '<' => {
                depth += 1;
                seg.push(ch);
            }
            ')' | ']' | '}' | '>' => {
                depth -= 1;
                seg.push(ch);
            }
            ',' if depth == 0 => {
                parts.push(seg.trim().to_string());
                seg.clear();
            }
            _ => seg.push(ch),
        }
    }
    if !seg.trim().is_empty() {
        parts.push(seg.trim().to_string());
    }
    for item in parts {
        if item.starts_with("this:") || item.starts_with("this ") {
            continue;
        }
        if item.starts_with("...") {
            return (min_a, usize::MAX);
        }
        max_a += 1;
        let head = item.split(':').next().unwrap_or(&item).trim();
        if !item.contains('=') && !head.ends_with('?') {
            min_a += 1;
        }
    }
    (min_a, max_a)
}

fn extract_ts_interface(txt: &str) -> TsModuleInterface {
    let (fn_re, decl_re, list_re, star_re, _) = ts_export_regexes();
    let mut exports = HashSet::new();
    let mut fn_arities = HashMap::new();
    let has_wildcard_export =
        star_re.is_match(txt) || txt.contains("module.exports") || txt.contains("exports.");
    if txt.contains("export default ") {
        exports.insert("default".to_string());
    }
    for cap in fn_re.captures_iter(txt) {
        let name = cap[1].to_string();
        let arity = parse_param_arity(&cap[2]);
        exports.insert(name.clone());
        fn_arities.insert(name, arity);
    }
    for cap in decl_re.captures_iter(txt) {
        exports.insert(cap[1].to_string());
    }
    for cap in list_re.captures_iter(txt) {
        for raw_item in cap[1].split(',') {
            let clean = raw_item.trim().trim_start_matches("type ").trim();
            if clean.is_empty() {
                continue;
            }
            let exported = clean
                .rsplit_once(" as ")
                .map(|(_, alias)| alias.trim())
                .unwrap_or(clean);
            exports.insert(exported.to_string());
        }
    }
    TsModuleInterface {
        exports,
        has_wildcard_export,
        fn_arities,
    }
}

fn count_top_level_args(inside: &str) -> Option<usize> {
    let t = inside.trim();
    if t.is_empty() {
        return Some(0);
    }
    if t.contains("...") {
        return None;
    }
    let mut depth = 0i32;
    let mut in_str: Option<char> = None;
    let mut prev = '\0';
    let mut commas = 0usize;
    for ch in t.chars() {
        if let Some(q) = in_str {
            if ch == q && prev != '\\' {
                in_str = None;
            }
        } else {
            match ch {
                '\'' | '"' | '`' => in_str = Some(ch),
                '(' | '[' | '{' => depth += 1,
                ')' | ']' | '}' => depth -= 1,
                ',' if depth == 0 => commas += 1,
                _ => {}
            }
        }
        prev = ch;
    }
    if depth != 0 {
        return None;
    }
    Some(commas + 1)
}

fn detect_test_command(
    root: &Path,
    py_files: &[PathBuf],
    ts_js_files: &[PathBuf],
) -> Option<Vec<String>> {
    if root.join("Cargo.toml").is_file() && which_exists("cargo") {
        return Some(vec!["cargo".into(), "test".into(), "--quiet".into()]);
    }
    if root.join("go.mod").is_file() && which_exists("go") {
        return Some(vec!["go".into(), "test".into(), "./...".into()]);
    }
    if root.join("foundry.toml").is_file() && which_exists("forge") {
        return Some(vec!["forge".into(), "test".into()]);
    }
    if root.join("moccasin.toml").is_file() && which_exists("mox") {
        return Some(vec!["mox".into(), "test".into()]);
    }
    if root.join("Move.toml").is_file() {
        if which_exists("sui") {
            return Some(vec!["sui".into(), "move".into(), "test".into()]);
        }
        if which_exists("aptos") {
            return Some(vec!["aptos".into(), "move".into(), "test".into()]);
        }
    }

    let py_tests: Vec<&PathBuf> = py_files
        .iter()
        .filter(|f| {
            let rel = f.strip_prefix(root).unwrap_or(f);
            let top = rel
                .components()
                .next()
                .map(|c| c.as_os_str().to_string_lossy().to_string())
                .unwrap_or_default();
            let nm = f.file_name().and_then(|s| s.to_str()).unwrap_or("");
            matches!(top.as_str(), "tests" | "test")
                || nm.starts_with("test_")
                || nm.ends_with("_test.py")
        })
        .collect();
    if !py_tests.is_empty() {
        if let Some(py) = find_python_bin(root) {
            let pyproject = fs::read_to_string(root.join("pyproject.toml")).unwrap_or_default();
            let wants_pytest = root.join("pytest.ini").is_file()
                || root.join("conftest.py").is_file()
                || pyproject.contains("[tool.pytest");
            if wants_pytest
                && Command::new(&py)
                    .args(["-c", "import pytest"])
                    .output()
                    .map(|o| o.status.success())
                    .unwrap_or(false)
            {
                return Some(vec![py, "-m".into(), "pytest".into(), "-q".into()]);
            }
            let start_dir = if root.join("tests").is_dir() {
                "tests"
            } else if root.join("test").is_dir() {
                "test"
            } else {
                "."
            };
            if start_dir != "." && root.join(start_dir).join("__init__.py").is_file() {
                return Some(vec![
                    py,
                    "-m".into(),
                    "unittest".into(),
                    "discover".into(),
                    "-s".into(),
                    start_dir.into(),
                    "-t".into(),
                    ".".into(),
                ]);
            }
            return Some(vec![
                py,
                "-m".into(),
                "unittest".into(),
                "discover".into(),
                "-s".into(),
                start_dir.into(),
            ]);
        }
    }

    let ts_test_files: Vec<String> = ts_js_files
        .iter()
        .filter_map(|f| {
            let rel = f.strip_prefix(root).ok()?;
            let rel_s = rel.to_string_lossy().replace('\\', "/");
            let low = rel_s.to_ascii_lowercase();
            if low.contains(".test.")
                || low.contains(".spec.")
                || low.starts_with("tests/")
                || low.starts_with("test/")
                || low.starts_with("__tests__/")
            {
                Some(rel_s)
            } else {
                None
            }
        })
        .collect();
    if !ts_test_files.is_empty() && which_exists("node") {
        let has_ts = ts_test_files
            .iter()
            .any(|p| p.ends_with(".ts") || p.ends_with(".tsx"))
            || ts_js_files
                .iter()
                .any(|f| matches!(f.extension().and_then(|e| e.to_str()), Some("ts" | "tsx")));
        let mut cmd = vec!["node".to_string()];
        if has_ts {
            cmd.push("--experimental-strip-types".to_string());
        }
        cmd.push("--test".to_string());
        cmd.extend(ts_test_files);
        return Some(cmd);
    }
    None
}

fn bound_test_output(raw: &str, max_lines: usize) -> String {
    let lines: Vec<&str> = raw.lines().collect();
    if lines.len() <= max_lines {
        return lines.join("\n").trim().to_string();
    }
    let head = &lines[..35.min(lines.len())];
    let tail_n = max_lines.saturating_sub(35);
    let tail = &lines[lines.len().saturating_sub(tail_n)..];
    let mid_msg = format!(
        "... [{} middle test log lines omitted] ...",
        lines.len() - max_lines
    );
    let mut s = head.join("\n");
    s.push('\n');
    s.push_str(&mid_msg);
    s.push('\n');
    s.push_str(&tail.join("\n"));
    s.trim().to_string()
}

fn extract_has_include_quoted_specs(cond_text: &str, out: &mut HashSet<String>) {
    let mut search_from = 0usize;
    while let Some(rel_pos) = cond_text[search_from..].find("__has_include") {
        let pos = search_from + rel_pos;
        let prev_ok = pos == 0
            || !(cond_text.as_bytes()[pos - 1].is_ascii_alphanumeric()
                || cond_text.as_bytes()[pos - 1] == b'_');
        let after_kw = &cond_text[pos + "__has_include".len()..];
        let (after_kw, kw_len) = if let Some(rest_next) = after_kw.strip_prefix("_next") {
            (rest_next, "__has_include_next".len())
        } else {
            (after_kw, "__has_include".len())
        };
        search_from = pos + kw_len;
        let next_is_ident = after_kw
            .as_bytes()
            .first()
            .map(|c| c.is_ascii_alphanumeric() || *c == b'_')
            .unwrap_or(false);
        if !prev_ok || next_is_ident {
            continue;
        }
        let before_trim = cond_text[..pos].trim_end();
        let is_negated = before_trim.ends_with('!') && !before_trim.ends_with("!=");
        let trimmed = after_kw.trim_start();
        if let Some(after_paren) = trimmed.strip_prefix('(') {
            let inner = after_paren.trim_start();
            if let Some(after_q) = inner.strip_prefix('"') {
                if let Some(end_q) = after_q.find('"') {
                    let spec = after_q[..end_q].trim();
                    let after_close = after_q[end_q + 1..]
                        .trim_start()
                        .strip_prefix(')')
                        .map(str::trim_start)
                        .unwrap_or("");
                    let eq_zero = after_close.starts_with("==")
                        && after_close[2..].trim_start().starts_with('0');
                    if !spec.is_empty() && !is_negated && !eq_zero {
                        out.insert(spec.to_string());
                    }
                }
            }
        }
    }
}

fn strip_line_comment_outside_quotes(line: &str) -> &str {
    let b = line.as_bytes();
    let mut in_dq = false;
    let mut i = 0usize;
    while i < b.len() {
        if in_dq {
            if b[i] == b'\\' && i + 1 < b.len() {
                i += 2;
                continue;
            }
            if b[i] == b'"' {
                in_dq = false;
            }
            i += 1;
        } else if b[i] == b'"' {
            in_dq = true;
            i += 1;
        } else if i + 1 < b.len() && b[i] == b'/' && b[i + 1] == b'/' {
            return &line[..i];
        } else {
            i += 1;
        }
    }
    line
}

fn collect_cpp_quoted_includes(source: &str, ext: &str) -> Vec<(usize, String)> {
    let Some(tree) = parse_source_tree(source, ext) else {
        return Vec::new();
    };
    let src = source.as_bytes();
    let lines: Vec<&str> = source.lines().collect();
    let mut out = Vec::new();
    let empty_guards = std::rc::Rc::new(HashSet::<String>::new());
    let mut stack = vec![(tree.root_node(), empty_guards)];
    while let Some((node, guards)) = stack.pop() {
        let k = node.kind();
        if k == "preproc_include" {
            if let Some(path_n) = node.child_by_field_name("path") {
                if path_n.kind() == "string_literal" {
                    if let Ok(raw) = path_n.utf8_text(src) {
                        let spec = raw.trim().trim_matches('"').trim();
                        if !spec.is_empty() && !guards.contains(spec) {
                            out.push((node.start_position().row + 1, spec.to_string()));
                        }
                    }
                }
            }
            continue;
        }
        let mut then_guards = guards.clone();
        let mut alt_id: Option<usize> = None;
        let mut cond_id: Option<usize> = None;
        if matches!(k, "preproc_if" | "preproc_elif") {
            alt_id = node.child_by_field_name("alternative").map(|n| n.id());
            if let Some(cond) = node.child_by_field_name("condition") {
                cond_id = Some(cond.id());
                let r0 = cond.start_position().row;
                let r1 = cond.end_position().row.min(lines.len().saturating_sub(1));
                let mut local = HashSet::new();
                for row in r0..=r1 {
                    if let Some(ln) = lines.get(row) {
                        let code_part = strip_line_comment_outside_quotes(ln);
                        if code_part.contains("__has_include") {
                            extract_has_include_quoted_specs(code_part, &mut local);
                        }
                    }
                }
                if !local.is_empty() {
                    let mut merged = (*guards).clone();
                    merged.extend(local);
                    then_guards = std::rc::Rc::new(merged);
                }
            }
        }
        let mut cur = node.walk();
        let children: Vec<_> = node.children(&mut cur).collect();
        for ch in children.into_iter().rev() {
            let is_non_then = alt_id == Some(ch.id())
                || cond_id == Some(ch.id())
                || matches!(
                    ch.kind(),
                    "preproc_else" | "preproc_elif" | "preproc_elifdef"
                );
            let child_guards = if is_non_then {
                guards.clone()
            } else {
                then_guards.clone()
            };
            stack.push((ch, child_guards));
        }
    }
    out
}

fn is_cpp_generated_header_name(spec_low: &str) -> bool {
    let fname = spec_low.rsplit('/').next().unwrap_or(spec_low);
    fname.starts_with("ui_")
        || fname.starts_with("moc_")
        || fname.starts_with("qrc_")
        || fname.ends_with(".pb.h")
        || fname.ends_with(".pb.hpp")
        || fname.ends_with("_pb.h")
        || fname.ends_with("_generated.h")
        || fname.ends_with("_generated.hpp")
        || fname.ends_with(".gen.h")
        || fname.ends_with(".gen.hpp")
        || matches!(
            fname,
            "config.h" | "config.hpp" | "version.h" | "version.hpp"
        )
}

fn lex_norm_rel_within_root(base_rel: &str, spec: &str) -> Option<String> {
    if spec.is_empty()
        || spec.contains('\0')
        || spec.contains(':')
        || spec.starts_with('/')
        || spec.starts_with('\\')
    {
        return None;
    }
    let clean = spec.replace('\\', "/");
    let joined = if base_rel.is_empty() || base_rel == "." {
        PathBuf::from(&clean)
    } else {
        Path::new(base_rel).join(&clean)
    };
    let mut stack: Vec<String> = Vec::new();
    for comp in joined.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                stack.pop()?;
            }
            std::path::Component::Normal(s) => {
                stack.push(s.to_string_lossy().to_string());
            }
            std::path::Component::Prefix(_) | std::path::Component::RootDir => return None,
        }
    }
    (!stack.is_empty()).then(|| stack.join("/"))
}

fn canonicalize_clean(p: &Path) -> Option<PathBuf> {
    let raw_c = fs::canonicalize(p).ok()?;
    let s = raw_c.to_string_lossy();
    if let Some(st) = s.strip_prefix(r"\\?\") {
        if st.len() >= 2 && st.as_bytes()[1] == b':' {
            return Some(PathBuf::from(st));
        }
    }
    Some(raw_c)
}

fn is_file_within_root(cand: &Path, root: &Path) -> bool {
    if !cand.is_file() {
        return false;
    }
    let Some(canon_c) = canonicalize_clean(cand) else {
        return false;
    };
    let canon_root = canonicalize_clean(root).unwrap_or_else(|| root.to_path_buf());
    canon_c.starts_with(&canon_root)
}

fn resolve_cpp_local_include(
    from_file: &Path,
    root: &Path,
    spec: &str,
    known_headers: &[String],
) -> bool {
    if spec.is_empty()
        || spec.contains('\0')
        || spec.contains(':')
        || spec.starts_with('/')
        || spec.starts_with('\\')
    {
        return false;
    }
    let norm_spec = spec.replace('\\', "/");
    let canon_root = canonicalize_clean(root).unwrap_or_else(|| root.to_path_buf());

    if let Some(parent) = from_file.parent() {
        if is_file_within_root(&parent.join(&norm_spec), &canon_root) {
            return true;
        }
    }

    let from_parent = from_file
        .parent()
        .and_then(canonicalize_clean)
        .unwrap_or_else(|| from_file.parent().unwrap_or(&canon_root).to_path_buf());
    if let Ok(rel_p) = from_parent.strip_prefix(&canon_root) {
        let from_dir_rel = rel_p.to_string_lossy().replace('\\', "/");
        if let Some(rel_from_parent) = lex_norm_rel_within_root(&from_dir_rel, &norm_spec) {
            if is_file_within_root(&canon_root.join(&rel_from_parent), &canon_root)
                || known_headers.iter().any(|h| h == &rel_from_parent)
            {
                return true;
            }
        }
    }

    if norm_spec.starts_with("../") {
        let mut anc = from_parent.as_path();
        while anc.starts_with(&canon_root) {
            if let Ok(anc_rel_p) = anc.strip_prefix(&canon_root) {
                let anc_rel = anc_rel_p.to_string_lossy().replace('\\', "/");
                if let Some(resolved) = lex_norm_rel_within_root(&anc_rel, &norm_spec) {
                    if is_file_within_root(&canon_root.join(&resolved), &canon_root)
                        || known_headers.iter().any(|h| h == &resolved)
                    {
                        return true;
                    }
                }
                if anc.join("include").is_dir() {
                    let inc_rel = if anc_rel.is_empty() {
                        "include".to_string()
                    } else {
                        format!("{anc_rel}/include")
                    };
                    if let Some(resolved) = lex_norm_rel_within_root(&inc_rel, &norm_spec) {
                        if is_file_within_root(&canon_root.join(&resolved), &canon_root)
                            || known_headers.iter().any(|h| h == &resolved)
                        {
                            return true;
                        }
                    }
                }
            }
            if anc == canon_root {
                break;
            }
            let Some(p_anc) = anc.parent() else {
                break;
            };
            anc = p_anc;
        }
        return false;
    }

    let mut stripped = norm_spec.as_str();
    while let Some(rest) = stripped.strip_prefix("./") {
        stripped = rest;
    }
    let Some(clean_spec) = lex_norm_rel_within_root("", stripped) else {
        return false;
    };
    let direct_cands = [
        canon_root.join(&clean_spec),
        canon_root.join("include").join(&clean_spec),
        canon_root.join("src").join(&clean_spec),
    ];
    if direct_cands
        .iter()
        .any(|c| is_file_within_root(c, &canon_root))
    {
        return true;
    }
    let mut anc = from_parent.as_path();
    while let Some(p_anc) = anc.parent() {
        if !p_anc.starts_with(&canon_root) {
            break;
        }
        if is_file_within_root(&p_anc.join(&clean_spec), &canon_root)
            || is_file_within_root(&p_anc.join("include").join(&clean_spec), &canon_root)
        {
            return true;
        }
        if p_anc == canon_root {
            break;
        }
        anc = p_anc;
    }
    let suffix = format!("/{clean_spec}");
    known_headers
        .iter()
        .any(|h| h == &clean_spec || h.ends_with(&suffix))
}

fn should_flag_missing_cpp_include(
    from_file: &Path,
    root: &Path,
    spec: &str,
    known_headers: &[String],
) -> bool {
    if spec.is_empty()
        || spec.contains('\0')
        || spec.contains(':')
        || spec.starts_with('/')
        || spec.starts_with('\\')
    {
        return false;
    }
    let norm = spec.replace('\\', "/");
    let low = norm.to_ascii_lowercase();
    if is_cpp_generated_header_name(&low) {
        return false;
    }
    let parent = from_file.parent().unwrap_or(root);
    let is_rel = norm.starts_with("./") || norm.starts_with("../");
    let is_local_candidate = if is_rel {
        true
    } else if let Some((first, _)) = norm.split_once('/') {
        !first.is_empty()
            && first != "."
            && first != ".."
            && (root.join(first).is_dir()
                || parent.join(first).is_dir()
                || root.join("include").join(first).is_dir())
    } else {
        let ext = Path::new(&low)
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("");
        matches!(ext, "hpp" | "hh" | "hxx" | "ipp" | "tpp")
    };
    is_local_candidate && !resolve_cpp_local_include(from_file, root, &norm, known_headers)
}

pub fn collect_check_payload(
    root: &Path,
    run_tests: bool,
    test_cmd_override: &str,
) -> CheckPayload {
    let t0 = Instant::now();
    let (conflict_re, ts_rel_re, py_from_re) = check_regexes();
    let raw_canon = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let root_canon = {
        let s = raw_canon.to_string_lossy();
        if let Some(st) = s.strip_prefix(r"\\?\") {
            if st.len() >= 2 && st.as_bytes()[1] == b':' {
                PathBuf::from(st)
            } else {
                raw_canon
            }
        } else {
            raw_canon
        }
    };
    let mut issues: Vec<String> = Vec::new();
    let mut py_files: Vec<PathBuf> = Vec::new();
    let mut ts_js_files: Vec<PathBuf> = Vec::new();
    let mut checked_py_count = 0usize;
    let mut checked_ts_js_count = 0usize;
    let mut rs_go_c_files = 0usize;
    let mut cpp_files: Vec<PathBuf> = Vec::new();
    let mut checked_cpp_count = 0usize;
    let mut sol_files = 0usize;
    let mut vy_files = 0usize;
    let mut move_files = 0usize;
    let mut all_code_files: HashSet<PathBuf> = HashSet::new();
    let mut known_headers: Vec<String> = Vec::new();
    let mut py_mod_names: HashSet<String> = HashSet::new();

    let walker = WalkBuilder::new(&root_canon)
        .hidden(false)
        .git_ignore(true)
        .git_global(false)
        .filter_entry(|e| {
            if e.depth() == 0 {
                return true;
            }
            let nm = e.file_name().to_string_lossy();
            if e.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                return !SKIP_DIRS.contains(&nm.as_ref()) && !nm.starts_with(".git");
            }
            true
        })
        .build();

    for entry in walker.flatten() {
        if !entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
            continue;
        }
        let p = entry.path().to_path_buf();
        let fname = entry.file_name().to_string_lossy().to_string();
        let ext = p
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if !matches!(
            ext.as_str(),
            "py" | "json"
                | "toml"
                | "md"
                | "yml"
                | "yaml"
                | "go"
                | "rs"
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
                | "sol"
                | "vy"
                | "vyi"
                | "move"
                | "ts"
                | "tsx"
                | "mts"
                | "cts"
                | "js"
                | "jsx"
                | "mjs"
                | "cjs"
        ) {
            continue;
        }
        let rel_s = p
            .strip_prefix(&root_canon)
            .unwrap_or(&p)
            .to_string_lossy()
            .replace('\\', "/");
        let Ok(raw_b) = fs::read(&p) else { continue };
        let txt_owned = match crate::decode_source_bytes_clean(&raw_b, &rel_s) {
            Ok((s, _)) => s,
            Err(uerr) => {
                issues.push(format!("{rel_s}: Invalid UTF-8/UTF-16 encoding ({uerr})"));
                continue;
            }
        };
        let txt = txt_owned.as_str();
        if conflict_re.is_match(txt) {
            issues.push(format!("{rel_s}: Unresolved git merge conflict marker"));
        }
        all_code_files.insert(p.clone());
        if matches!(
            ext.as_str(),
            "h" | "hpp" | "hh" | "hxx" | "ipp" | "tpp" | "inc"
        ) {
            known_headers.push(rel_s.clone());
        }

        match ext.as_str() {
            "py" => checked_py_count += 1,
            "ts" | "tsx" | "mts" | "cts" | "js" | "jsx" | "mjs" | "cjs"
                if !fname.ends_with(".d.ts") =>
            {
                checked_ts_js_count += 1;
            }
            "rs" | "go" | "c" | "h" => rs_go_c_files += 1,
            "cpp" | "cc" | "cxx" | "hpp" | "hh" | "hxx" | "ipp" | "tpp" => {
                checked_cpp_count += 1;
            }
            "sol" => sol_files += 1,
            "vy" | "vyi" => vy_files += 1,
            "move" => move_files += 1,
            _ => {}
        }

        if matches!(
            ext.as_str(),
            "py" | "json"
                | "go"
                | "rs"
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
                | "sol"
                | "vy"
                | "vyi"
                | "move"
                | "ts"
                | "tsx"
                | "mts"
                | "cts"
                | "js"
                | "jsx"
                | "mjs"
                | "cjs"
        ) && !fname.ends_with(".d.ts")
        {
            if let Err(syn_err) = verify_syntax(txt, &ext) {
                issues.push(format!("{rel_s}: {syn_err}"));
                continue;
            }
        }

        match ext.as_str() {
            "py" => {
                py_files.push(p.clone());
                if let Ok(rel_p) = p.strip_prefix(&root_canon) {
                    let mut parts: Vec<String> = rel_p
                        .components()
                        .map(|c| c.as_os_str().to_string_lossy().to_string())
                        .collect();
                    if parts.first().map(String::as_str) == Some("src") && parts.len() > 1 {
                        parts.remove(0);
                    }
                    let mname = if parts.last().map(String::as_str) == Some("__init__.py") {
                        parts[..parts.len() - 1].join(".")
                    } else if let Some(last) = parts.last_mut() {
                        *last = last.trim_end_matches(".py").to_string();
                        parts.join(".")
                    } else {
                        String::new()
                    };
                    if !mname.is_empty() {
                        if let Some(top) = mname.split('.').next() {
                            py_mod_names.insert(top.to_string());
                        }
                        py_mod_names.insert(mname);
                    }
                }
            }
            "ts" | "tsx" | "mts" | "cts" | "js" | "jsx" | "mjs" | "cjs"
                if !fname.ends_with(".d.ts") =>
            {
                ts_js_files.push(p);
            }
            "cpp" | "cc" | "cxx" | "hpp" | "hh" | "hxx" | "ipp" | "tpp" => {
                cpp_files.push(p);
            }
            _ => {}
        }
    }

    let local_top_pkgs: HashSet<String> = py_mod_names
        .iter()
        .filter_map(|m| m.split('.').next().map(String::from))
        .collect();

    let read_clean = |path: &Path| -> Option<String> {
        let raw_b = fs::read(path).ok()?;
        crate::decode_source_bytes_clean(&raw_b, &path.to_string_lossy())
            .ok()
            .map(|(s, _)| s)
    };

    for pf in &py_files {
        let rel_s = pf
            .strip_prefix(&root_canon)
            .unwrap_or(pf)
            .to_string_lossy()
            .replace('\\', "/");
        let Some(txt) = read_clean(pf) else {
            continue;
        };
        let parts: Vec<String> = pf
            .strip_prefix(&root_canon)
            .unwrap_or(pf)
            .components()
            .map(|c| c.as_os_str().to_string_lossy().to_string())
            .collect();
        let pkg_parts = if parts.first().map(String::as_str) == Some("src") && parts.len() > 1 {
            &parts[1..parts.len() - 1]
        } else {
            &parts[..parts.len().saturating_sub(1)]
        };
        for cap in py_from_re.captures_iter(&txt) {
            let dots = cap.get(1).map(|m| m.as_str()).unwrap_or("");
            let base = cap.get(2).map(|m| m.as_str()).unwrap_or("");
            let lineno = txt[..cap.get(0).unwrap().start()]
                .bytes()
                .filter(|&b| b == b'\n')
                .count()
                + 1;
            let full_m = if !dots.is_empty() {
                let level = dots.len();
                if level - 1 > pkg_parts.len() {
                    issues.push(format!(
                        "{rel_s}:L{lineno}: Relative import beyond top-level package"
                    ));
                    continue;
                }
                let cut = pkg_parts.len() - (level - 1);
                let mut segs: Vec<&str> = pkg_parts[..cut].iter().map(String::as_str).collect();
                if !base.is_empty() {
                    segs.push(base);
                }
                segs.join(".")
            } else {
                base.to_string()
            };
            let top = full_m.split('.').next().unwrap_or("");
            if !top.is_empty() && local_top_pkgs.contains(top) && !py_mod_names.contains(&full_m) {
                issues.push(format!("{rel_s}:L{lineno}: Broken local import `{full_m}`"));
            }
        }
    }

    let mut ts_interfaces: HashMap<PathBuf, TsModuleInterface> = HashMap::new();
    for tf in &ts_js_files {
        if let Some(txt) = read_clean(tf) {
            let key = fs::canonicalize(tf).unwrap_or_else(|_| tf.clone());
            ts_interfaces.insert(key, extract_ts_interface(&txt));
        }
    }
    let (_, _, _, _, named_imp_re) = ts_export_regexes();

    for tf in &ts_js_files {
        let rel_s = tf
            .strip_prefix(&root_canon)
            .unwrap_or(tf)
            .to_string_lossy()
            .replace('\\', "/");
        let Some(txt) = read_clean(tf) else {
            continue;
        };
        for cap in ts_rel_re.captures_iter(&txt) {
            let spec = cap
                .get(1)
                .or_else(|| cap.get(2))
                .map(|m| m.as_str())
                .unwrap_or("");
            if !spec.is_empty() && resolve_ts_rel_target(tf, spec, &all_code_files).is_none() {
                let lineno = txt[..cap.get(0).unwrap().start()]
                    .bytes()
                    .filter(|&b| b == b'\n')
                    .count()
                    + 1;
                issues.push(format!(
                    "{rel_s}:L{lineno}: Broken relative import `{spec}`"
                ));
            }
        }
        for cap in named_imp_re.captures_iter(&txt) {
            let raw_names = &cap[1];
            let spec = &cap[2];
            let Some(target_p) = resolve_ts_rel_target(tf, spec, &all_code_files) else {
                continue;
            };
            let ext_t = target_p.extension().and_then(|e| e.to_str()).unwrap_or("");
            if ext_t == "json" {
                continue;
            }
            let Some(iface) = ts_interfaces.get(&target_p) else {
                continue;
            };
            if iface.has_wildcard_export || iface.exports.is_empty() {
                continue;
            }
            let lineno = txt[..cap.get(0).unwrap().start()]
                .bytes()
                .filter(|&b| b == b'\n')
                .count()
                + 1;
            for item in raw_names.split(',') {
                let clean = item.trim().trim_start_matches("type ").trim();
                if clean.is_empty() {
                    continue;
                }
                let (orig, local_alias) = clean
                    .split_once(" as ")
                    .map(|(o, a)| (o.trim(), a.trim()))
                    .unwrap_or((clean, clean));
                if !iface.exports.contains(orig) {
                    let mut avail: Vec<&str> = iface.exports.iter().map(String::as_str).collect();
                    avail.sort();
                    issues.push(format!(
                        "{rel_s}:L{lineno}: Phantom named import `{orig}` from `{spec}` (exported: {})",
                        avail.into_iter().take(8).collect::<Vec<_>>().join(", ")
                    ));
                } else if let Some(&(min_a, max_a)) = iface.fn_arities.get(orig) {
                    let call_pat = format!("{local_alias}(");
                    for (l_idx, ln) in txt.lines().enumerate() {
                        if ln.trim_start().starts_with("import ")
                            || ln.trim_start().starts_with("//")
                        {
                            continue;
                        }
                        if let Some(pos) = ln.find(&call_pat) {
                            let prev_ok = pos == 0
                                || !ln.as_bytes()[pos - 1].is_ascii_alphanumeric()
                                    && ln.as_bytes()[pos - 1] != b'.'
                                    && ln.as_bytes()[pos - 1] != b'_';
                            if !prev_ok {
                                continue;
                            }
                            let after = &ln[pos + call_pat.len()..];
                            let mut depth = 1i32;
                            let mut end_off = None;
                            for (ci, ch) in after.char_indices() {
                                if ch == '(' {
                                    depth += 1;
                                } else if ch == ')' {
                                    depth -= 1;
                                    if depth == 0 {
                                        end_off = Some(ci);
                                        break;
                                    }
                                }
                            }
                            if let Some(eo) = end_off {
                                if let Some(argc) = count_top_level_args(&after[..eo]) {
                                    if argc < min_a || argc > max_a {
                                        let exp = if min_a == max_a {
                                            format!("{min_a}")
                                        } else if max_a == usize::MAX {
                                            format!(">={min_a}")
                                        } else {
                                            format!("{min_a}..={max_a}")
                                        };
                                        issues.push(format!(
                                            "{rel_s}:L{}: Call arity mismatch `{local_alias}(...{argc} args)` — `{spec}::{orig}` expects {exp} arg(s)",
                                            l_idx + 1
                                        ));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    for cf in &cpp_files {
        let ext = cf
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if !is_cpp_ext(&ext) {
            continue;
        }
        let rel_s = cf
            .strip_prefix(&root_canon)
            .unwrap_or(cf)
            .to_string_lossy()
            .replace('\\', "/");
        let Some(txt) = read_clean(cf) else {
            continue;
        };
        for (lineno, spec) in collect_cpp_quoted_includes(&txt, &ext) {
            if should_flag_missing_cpp_include(cf, &root_canon, &spec, &known_headers) {
                issues.push(format!(
                    "{rel_s}:L{lineno}: Broken local #include \"{spec}\""
                ));
            }
        }
    }

    let mut test_result = None;
    if issues.is_empty() && (run_tests || !test_cmd_override.trim().is_empty()) {
        let t_test0 = Instant::now();
        let mut py_paths = vec![root_canon.to_string_lossy().to_string()];
        if root_canon.join("src").is_dir() {
            py_paths.insert(0, root_canon.join("src").to_string_lossy().to_string());
        }
        if let Ok(existing_py) = std::env::var("PYTHONPATH") {
            if !existing_py.is_empty() {
                py_paths.push(existing_py);
            }
        }
        let sep = if cfg!(windows) { ";" } else { ":" };
        let py_path_joined = py_paths.join(sep);

        let (cmd_disp, out_opt) = if !test_cmd_override.trim().is_empty() {
            #[cfg(windows)]
            let o = Command::new("cmd")
                .args(["/C", test_cmd_override])
                .current_dir(&root_canon)
                .env("PYTHONPATH", &py_path_joined)
                .output();
            #[cfg(not(windows))]
            let o = Command::new("sh")
                .args(["-c", test_cmd_override])
                .current_dir(&root_canon)
                .env("PYTHONPATH", &py_path_joined)
                .output();
            (test_cmd_override.to_string(), o.ok())
        } else if let Some(auto_cmd) = detect_test_command(&root_canon, &py_files, &ts_js_files) {
            let disp = auto_cmd
                .iter()
                .enumerate()
                .map(|(i, s)| {
                    if i == 0 {
                        Path::new(s)
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or(s)
                            .to_string()
                    } else {
                        s.clone()
                    }
                })
                .collect::<Vec<_>>()
                .join(" ");
            let o = match Command::new(&auto_cmd[0])
                .args(&auto_cmd[1..])
                .current_dir(&root_canon)
                .env("PYTHONPATH", &py_path_joined)
                .output()
            {
                Ok(res) => Some(res),
                #[cfg(windows)]
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Command::new("cmd")
                    .arg("/C")
                    .args(&auto_cmd)
                    .current_dir(&root_canon)
                    .env("PYTHONPATH", &py_path_joined)
                    .output()
                    .ok(),
                Err(_) => None,
            };
            (disp, o)
        } else {
            ("<none detected>".to_string(), None)
        };

        if let Some(proc_out) = out_opt {
            let combined = format!(
                "{}\n{}",
                String::from_utf8_lossy(&proc_out.stdout),
                String::from_utf8_lossy(&proc_out.stderr)
            );
            let t_ms = (t_test0.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
            let code = proc_out.status.code().unwrap_or(1);
            let test_ok = code == 0;
            if !test_ok {
                issues.push(format!("Test suite failed (exit {code}): `{cmd_disp}`"));
            }
            test_result = Some(TestRunResult {
                ok: test_ok,
                command: cmd_disp,
                returncode: code,
                elapsed_ms: t_ms,
                output: bound_test_output(&combined, if test_ok { 25 } else { 95 }),
            });
        }
    }

    let elapsed_ms = (t0.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
    CheckPayload {
        ok: issues.is_empty(),
        checked_py_files: checked_py_count,
        checked_ts_js_files: checked_ts_js_count,
        checked_rs_go_c_files: rs_go_c_files,
        checked_cpp_files: checked_cpp_count,
        checked_sol_files: sol_files,
        checked_vy_files: vy_files,
        checked_move_files: move_files,
        issues,
        elapsed_ms,
        test_result,
    }
}

#[cfg(test)]
mod cpp_include_scope_tests {
    use super::*;

    #[test]
    fn cpp_has_include_guard_is_scoped_to_then_branch_and_sibling_elif() {
        let src = r#"#include "x.h"
#if __has_include("x.h")
#if defined(FOO)
#include "x.h"
#endif
#include "unguarded_in_if.hpp"
#elif __has_include("y.h")
#include "x.h"
#include "y.h"
#else
#include "x.h"
#include "y.h"
#endif
#if !__has_include("x.h")
#include "x.h"
#endif
#include "x.h"
"#;
        let found = collect_cpp_quoted_includes(src, "cpp");
        let x_lines: Vec<usize> = found
            .iter()
            .filter(|(_, s)| s == "x.h")
            .map(|(l, _)| *l)
            .collect();
        assert_eq!(
            x_lines,
            vec![1, 8, 11, 15, 17],
            "only L4 inside `#if __has_include(\"x.h\")` subtree may suppress `x.h`; sibling `#elif`, `#else`, `!__has_include`, and top-level includes must be emitted: {found:?}"
        );
        let y_lines: Vec<usize> = found
            .iter()
            .filter(|(_, s)| s == "y.h")
            .map(|(l, _)| *l)
            .collect();
        assert_eq!(
            y_lines,
            vec![12],
            "L9 inside `#elif __has_include(\"y.h\")` must be suppressed while L12 inside `#else` must be emitted: {found:?}"
        );
        assert!(
            found.iter().any(|&(l, ref s)| l == 6 && s == "unguarded_in_if.hpp"),
            "unguarded local include inside `#if __has_include(\"x.h\")` must still be emitted: {found:?}"
        );
    }

    #[test]
    fn cpp_relative_dot_and_dotdot_includes_resolve_before_flagging() {
        let dir =
            std::env::temp_dir().join(format!("ap_cpp_rel_include_scope_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("include")).unwrap();
        fs::create_dir_all(dir.join("modules/common")).unwrap();
        fs::create_dir_all(dir.join("modules/engine/detail")).unwrap();
        fs::create_dir_all(dir.join("modules/engine/build_gen")).unwrap();

        fs::write(dir.join(".gitignore"), "modules/engine/build_gen/\n").unwrap();
        fs::write(dir.join("include/root_api.hpp"), "#pragma once\n").unwrap();
        fs::write(dir.join("modules/common/shared.hpp"), "#pragma once\n").unwrap();
        fs::write(
            dir.join("modules/engine/detail/local_peer.hpp"),
            "#pragma once\n",
        )
        .unwrap();
        fs::write(
            dir.join("modules/engine/build_gen/custom_tables.hpp"),
            "#pragma once\n",
        )
        .unwrap();

        let src_file = dir.join("modules/engine/detail/worker.cpp");
        fs::write(
            &src_file,
            concat!(
                "#include \"./local_peer.hpp\"\n",
                "#include \"../build_gen/custom_tables.hpp\"\n",
                "#include \"../common/shared.hpp\"\n",
                "#include \"./root_api.hpp\"\n",
                "#include \"./missing.hpp\"\n",
                "#include \"../common/missing_parent.hpp\"\n",
                "int worker_run() { return 0; }\n",
            ),
        )
        .unwrap();

        let known = vec![
            "include/root_api.hpp".to_string(),
            "modules/common/shared.hpp".to_string(),
            "modules/engine/detail/local_peer.hpp".to_string(),
        ];
        assert!(!should_flag_missing_cpp_include(
            &src_file,
            &dir,
            "./local_peer.hpp",
            &known
        ));
        assert!(!should_flag_missing_cpp_include(
            &src_file,
            &dir,
            "../build_gen/custom_tables.hpp",
            &known
        ));
        assert!(!should_flag_missing_cpp_include(
            &src_file,
            &dir,
            "../common/shared.hpp",
            &known
        ));
        assert!(!should_flag_missing_cpp_include(
            &src_file,
            &dir,
            "./root_api.hpp",
            &known
        ));
        assert!(should_flag_missing_cpp_include(
            &src_file,
            &dir,
            "./missing.hpp",
            &known
        ));
        assert!(should_flag_missing_cpp_include(
            &src_file,
            &dir,
            "../common/missing_parent.hpp",
            &known
        ));

        let payload = collect_check_payload(&dir, false, "");
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(
            payload.issues.len(),
            2,
            "only the two genuinely missing relative includes should be flagged; got {:?}",
            payload.issues
        );
        assert!(payload
            .issues
            .iter()
            .any(|i| i.contains("Broken local #include \"./missing.hpp\"")));
        assert!(payload
            .issues
            .iter()
            .any(|i| i.contains("Broken local #include \"../common/missing_parent.hpp\"")));
    }
}
