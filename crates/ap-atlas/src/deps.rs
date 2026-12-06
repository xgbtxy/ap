use crate::changes::{collect_symbol_spans, lang_for_ext};
use ignore::WalkBuilder;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;
use std::time::Instant;
use tree_sitter::Parser;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DepHop {
    pub depth: usize,
    pub file: String,
    pub via: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnusedExport {
    pub file: String,
    pub line: usize,
    pub symbol: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DepsReport {
    pub target: String,
    pub root: String,
    pub elapsed_ms: f64,
    pub scanned_files: usize,
    pub total_edges: usize,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub exported_symbols: Vec<String>,
    pub outbound_imports: Vec<DepHop>,
    pub inbound_importers: Vec<DepHop>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub cycles: Vec<Vec<String>>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub orphan_files: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub unused_exports: Vec<UnusedExport>,
}

struct DepRegexes {
    js_from: Regex,
    js_bare: Regex,
    js_req: Regex,
    py_from: Regex,
    py_imp: Regex,
    rs_mod: Regex,
    rs_use: Regex,
    go_mod: Regex,
    go_imp_block: Regex,
    go_imp_single: Regex,
    c_inc: Regex,
}

fn dep_re() -> &'static DepRegexes {
    static RE: OnceLock<DepRegexes> = OnceLock::new();
    RE.get_or_init(|| DepRegexes {
        js_from: Regex::new(
            r#"(?m)^\s*(?:import|export)\s+(?:type\s+)?[\s\S]{0,200}?\sfrom\s*['"]([^'"]+)['"]"#,
        )
        .unwrap(),
        js_bare: Regex::new(r#"(?m)^\s*import\s*['"]([^'"]+)['"]"#).unwrap(),
        js_req: Regex::new(r#"\brequire\s*\(\s*['"]([^'"]+)['"]\s*\)"#).unwrap(),
        py_from: Regex::new(r"(?m)^\s*from\s+(\.*)([A-Za-z0-9_.]*)\s+import\s+([^\r\n#]+)")
            .unwrap(),
        py_imp: Regex::new(r"(?m)^\s*import\s+([A-Za-z0-9_.,\s]+)").unwrap(),
        rs_mod: Regex::new(r"(?m)^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+([A-Za-z_][A-Za-z0-9_]*)\s*;")
            .unwrap(),
        rs_use: Regex::new(
            r"(?m)^\s*(?:pub(?:\([^)]*\))?\s+)?use\s+crate::([A-Za-z_][A-Za-z0-9_]*)(?:::([A-Za-z_][A-Za-z0-9_]*))?",
        )
        .unwrap(),
        go_mod: Regex::new(r"(?m)^\s*module\s+(\S+)").unwrap(),
        go_imp_block: Regex::new(r#"(?s)\bimport\s*\(([^)]*)\)"#).unwrap(),
        go_imp_single: Regex::new(r#"(?m)^\s*import\s+(?:[A-Za-z_.]\w*\s+)?"([^"]+)""#).unwrap(),
        c_inc: Regex::new(r#"(?m)^\s*#\s*include\s*"([^"]+)""#).unwrap(),
    })
}

fn is_source_ext(ext: &str) -> bool {
    matches!(
        ext,
        "py" | "ts"
            | "tsx"
            | "mts"
            | "cts"
            | "js"
            | "jsx"
            | "mjs"
            | "cjs"
            | "rs"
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
            | "sol"
            | "vy"
            | "vyi"
            | "move"
    )
}

fn norm_rel_join(base_dir: &str, rel_spec: &str) -> Option<String> {
    let joined = if base_dir.is_empty() || base_dir == "." {
        PathBuf::from(rel_spec)
    } else {
        Path::new(base_dir).join(rel_spec)
    };
    let mut stack: Vec<String> = Vec::new();
    for comp in joined.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                stack.pop()?;
            }
            Component::Normal(s) => {
                stack.push(s.to_string_lossy().to_string());
            }
            Component::Prefix(_) | Component::RootDir => return None,
        }
    }
    Some(stack.join("/"))
}

fn parent_rel(rel: &str) -> &str {
    rel.rsplit_once('/').map(|(d, _)| d).unwrap_or("")
}

fn resolve_js_ts(base_dir: &str, spec: &str, known: &HashSet<String>) -> Option<String> {
    if !spec.starts_with("./") && !spec.starts_with("../") && spec != "." && spec != ".." {
        return None;
    }
    let norm = norm_rel_join(base_dir, spec)?;
    if known.contains(&norm) {
        return Some(norm);
    }
    const EXTS: &[&str] = &["ts", "tsx", "mts", "cts", "js", "jsx", "mjs", "cjs"];
    // Handle TS ESM imports that write `./foo.js` pointing at `foo.ts` / `foo.tsx`
    let stem = if let Some((s, ext)) = norm.rsplit_once('.') {
        if EXTS.contains(&ext) {
            s
        } else {
            norm.as_str()
        }
    } else {
        norm.as_str()
    };
    for ext in EXTS {
        let cand = format!("{stem}.{ext}");
        if known.contains(&cand) {
            return Some(cand);
        }
    }
    for ext in EXTS {
        let cand = format!("{norm}/index.{ext}");
        if known.contains(&cand) {
            return Some(cand);
        }
    }
    None
}

fn resolve_py_path(cand_base: &str, known: &HashSet<String>) -> Option<String> {
    if cand_base.is_empty() {
        return None;
    }
    let file_cand = format!("{cand_base}.py");
    if known.contains(&file_cand) {
        return Some(file_cand);
    }
    let init_cand = format!("{cand_base}/__init__.py");
    if known.contains(&init_cand) {
        return Some(init_cand);
    }
    None
}

fn resolve_py_dotted(dotted: &str, cur_file_dir: &str, known: &HashSet<String>) -> Option<String> {
    let slash_path = dotted.trim().replace('.', "/");
    if slash_path.is_empty() {
        return None;
    }
    for cand in [
        slash_path.clone(),
        format!("src/{slash_path}"),
        if cur_file_dir.is_empty() {
            slash_path.clone()
        } else {
            format!("{cur_file_dir}/{slash_path}")
        },
    ] {
        if let Some(hit) = resolve_py_path(&cand, known) {
            return Some(hit);
        }
    }
    // Check parent package when `import pkg.sub.Symbol` imports a symbol from `pkg/sub.py`
    if let Some((parent_mod, _)) = slash_path.rsplit_once('/') {
        for cand in [parent_mod.to_string(), format!("src/{parent_mod}")] {
            if let Some(hit) = resolve_py_path(&cand, known) {
                return Some(hit);
            }
        }
    }
    None
}

fn crate_src_dir(root: &Path, rel_file: &str) -> String {
    let mut cur = Path::new(rel_file).parent();
    while let Some(d) = cur {
        let cargo = root.join(d).join("Cargo.toml");
        if cargo.is_file() {
            let s = d.to_string_lossy().replace('\\', "/");
            return if s.is_empty() || s == "." {
                "src".to_string()
            } else {
                format!("{s}/src")
            };
        }
        cur = d.parent();
    }
    "src".to_string()
}

fn resolve_rust_mod(base_dir: &str, name: &str, known: &HashSet<String>) -> Option<String> {
    let prefix = if base_dir.is_empty() {
        String::new()
    } else {
        format!("{base_dir}/")
    };
    [
        format!("{prefix}{name}.rs"),
        format!("{prefix}{name}/mod.rs"),
    ]
    .into_iter()
    .find(|cand| known.contains(cand))
}

pub(crate) fn strip_vyper_comments_and_docstrings(source: &str) -> String {
    let b = source.as_bytes();
    let n = b.len();
    let mut out = String::with_capacity(n);
    let mut i = 0usize;
    while i < n {
        if b[i] == b'#' {
            while i < n && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b[i] == b'"' || b[i] == b'\'' {
            let q = b[i];
            let triple = i + 2 < n && b[i + 1] == q && b[i + 2] == q;
            i += if triple { 3 } else { 1 };
            while i < n {
                if b[i] == b'\\' {
                    if i + 1 < n && b[i + 1] == b'\n' {
                        out.push('\n');
                        i += 2;
                    } else if i + 1 < n && b[i + 1] == b'\r' && i + 2 < n && b[i + 2] == b'\n' {
                        out.push('\n');
                        i += 3;
                    } else if i + 1 < n {
                        let adv = source[i + 1..]
                            .chars()
                            .next()
                            .map(char::len_utf8)
                            .unwrap_or(1);
                        i = (i + 1 + adv).min(n);
                    } else {
                        i += 1;
                    }
                    continue;
                }
                if triple {
                    if i + 2 < n && b[i] == q && b[i + 1] == q && b[i + 2] == q {
                        i += 3;
                        break;
                    }
                    if b[i] == b'\n' {
                        out.push('\n');
                    }
                    i += 1;
                } else {
                    if b[i] == q {
                        i += 1;
                        break;
                    }
                    if b[i] == b'\n' {
                        out.push('\n');
                        i += 1;
                        break;
                    }
                    i += 1;
                }
            }
            continue;
        }
        let ch = source[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn resolve_vyper_spec(base_dir: &str, raw_spec: &str, known: &HashSet<String>) -> Option<String> {
    let trimmed = raw_spec
        .trim()
        .trim_matches(|c| c == '"' || c == '\'' || c == '(' || c == ')');
    if trimmed.is_empty() {
        return None;
    }
    let dots = trimmed.bytes().take_while(|&b| b == b'.').count();
    let rest = trimmed[dots..]
        .trim_end_matches(".vyi")
        .trim_end_matches(".vy")
        .replace('.', "/");
    if rest.is_empty() {
        return None;
    }

    let try_base = |prefix: &str, rel_mod: &str| -> Option<String> {
        let joined = if prefix.is_empty() {
            rel_mod.to_string()
        } else {
            format!("{}/{}", prefix.trim_end_matches('/'), rel_mod)
        };
        for ext in ["vyi", "vy"] {
            if let Some(norm) = norm_rel_join("", &format!("{joined}.{ext}")) {
                if known.contains(&norm) {
                    return Some(norm);
                }
            }
        }
        None
    };

    if dots > 0 {
        let mut rel_base = base_dir.to_string();
        for _ in 1..dots {
            if rel_base.is_empty() {
                return None;
            }
            rel_base = parent_rel(&rel_base).to_string();
        }
        if let Some(hit) = try_base(&rel_base, &rest) {
            return Some(hit);
        }
        if let Some((parent_mod, _)) = rest.rsplit_once('/') {
            if let Some(hit) = try_base(&rel_base, parent_mod) {
                return Some(hit);
            }
        }
        return None;
    }

    let search_roots = [
        base_dir,
        "",
        "src",
        "contracts",
        "interfaces",
        "src/interfaces",
        "contracts/interfaces",
        "modules",
        "src/modules",
        "contracts/modules",
        "lib",
    ];
    for sr in search_roots {
        if let Some(hit) = try_base(sr, &rest) {
            return Some(hit);
        }
    }
    if let Some((parent_mod, _)) = rest.rsplit_once('/') {
        for sr in search_roots {
            if let Some(hit) = try_base(sr, parent_mod) {
                return Some(hit);
            }
        }
    }
    None
}

fn collect_vyper_edges(
    dir: &str,
    rel: &str,
    text: &str,
    known: &HashSet<String>,
) -> Vec<(String, String)> {
    static FROM_MULTI_RE: OnceLock<Regex> = OnceLock::new();
    static FROM_LINE_RE: OnceLock<Regex> = OnceLock::new();
    static IMP_LINE_RE: OnceLock<Regex> = OnceLock::new();
    static DIR_RE: OnceLock<Regex> = OnceLock::new();

    let from_multi = FROM_MULTI_RE.get_or_init(|| {
        Regex::new(r"(?m)^\s*from\s+(\.*)([A-Za-z0-9_.]*)\s+import\s*\(([^)]*)\)").unwrap()
    });
    let from_line = FROM_LINE_RE.get_or_init(|| {
        Regex::new(r"(?m)^\s*from\s+(\.*)([A-Za-z0-9_.]*)\s+import\s+([^\r\n#(]+)").unwrap()
    });
    let imp_line = IMP_LINE_RE.get_or_init(|| Regex::new(r"(?m)^\s*import\s+([^\r\n#]+)").unwrap());
    let dir_re = DIR_RE.get_or_init(|| {
        Regex::new(
            r"(?m)^\s*(implements|uses|exports|initializes)\s*:\s*(?:\(([^)]*)\)|([^\r\n#]+))",
        )
        .unwrap()
    });

    let clean = strip_vyper_comments_and_docstrings(text);
    let mut edges: Vec<(String, String)> = Vec::new();
    let mut idx_by_target: HashMap<String, usize> = HashMap::new();
    let mut alias_map: HashMap<String, String> = HashMap::new();

    let mut add_or_enrich = |target: String, via: String| {
        if target == rel {
            return;
        }
        if let Some(&pos) = idx_by_target.get(&target) {
            if !edges[pos].1.contains(&via) {
                edges[pos].1.push_str(", ");
                edges[pos].1.push_str(&via);
            }
        } else {
            idx_by_target.insert(target.clone(), edges.len());
            edges.push((target, via));
        }
    };

    let mut handle_from_clause = |dots: &str, mod_name: &str, items_raw: &str| {
        for raw_part in items_raw.split(',') {
            let part = raw_part.trim();
            if part.is_empty() || part == "*" {
                continue;
            }
            let (item_name, alias_opt) = if let Some((lhs, rhs)) = part.split_once(" as ") {
                (lhs.trim(), Some(rhs.trim()))
            } else {
                (part.split_whitespace().next().unwrap_or(""), None)
            };
            if item_name.is_empty() {
                continue;
            }
            let combined_spec = if mod_name.is_empty() {
                format!("{dots}{item_name}")
            } else {
                format!("{dots}{mod_name}.{item_name}")
            };
            let base_spec = format!("{dots}{mod_name}");
            let resolved = resolve_vyper_spec(dir, &combined_spec, known).or_else(|| {
                if !mod_name.is_empty() {
                    resolve_vyper_spec(dir, &base_spec, known)
                } else {
                    None
                }
            });
            if let Some(t) = resolved {
                alias_map.insert(alias_opt.unwrap_or(item_name).to_string(), t.clone());
                alias_map.insert(item_name.to_string(), t.clone());
                add_or_enrich(t, format!("from {dots}{mod_name} import {item_name}"));
            }
        }
    };

    for cap in from_multi.captures_iter(&clean) {
        handle_from_clause(&cap[1], cap[2].trim(), &cap[3]);
    }
    for cap in from_line.captures_iter(&clean) {
        handle_from_clause(&cap[1], cap[2].trim(), &cap[3]);
    }
    for cap in imp_line.captures_iter(&clean) {
        for raw_part in cap[1].split(',') {
            let part = raw_part.trim();
            if part.is_empty() {
                continue;
            }
            let (mod_spec, alias_opt) = if let Some((lhs, rhs)) = part.split_once(" as ") {
                (lhs.trim(), Some(rhs.trim()))
            } else {
                (part.split_whitespace().next().unwrap_or(""), None)
            };
            if mod_spec.is_empty() {
                continue;
            }
            if let Some(t) = resolve_vyper_spec(dir, mod_spec, known) {
                let default_alias = mod_spec.rsplit('.').next().unwrap_or(mod_spec);
                alias_map.insert(alias_opt.unwrap_or(default_alias).to_string(), t.clone());
                add_or_enrich(t, format!("import {mod_spec}"));
            }
        }
    }
    for cap in dir_re.captures_iter(&clean) {
        let kw = &cap[1];
        let body = cap
            .get(2)
            .or_else(|| cap.get(3))
            .map(|m| m.as_str())
            .unwrap_or("");
        for raw_item in body.split(',') {
            let label = raw_item
                .trim()
                .trim_matches(|c| c == '(' || c == ')' || c == '[' || c == ']');
            if label.is_empty() || label.contains(":=") {
                if let Some((outer_mod, _)) = raw_item.trim().split_once('[') {
                    let om = outer_mod.trim();
                    let resolved = alias_map
                        .get(om)
                        .cloned()
                        .or_else(|| resolve_vyper_spec(dir, om, known));
                    if let Some(t) = resolved {
                        add_or_enrich(t, format!("{kw} {om}"));
                    }
                }
                continue;
            }
            let head = label.split('[').next().unwrap_or(label).trim();
            let root_ident = head.split('.').next().unwrap_or(head).trim();
            let resolved = alias_map
                .get(head)
                .cloned()
                .or_else(|| alias_map.get(root_ident).cloned())
                .or_else(|| resolve_vyper_spec(dir, head, known))
                .or_else(|| resolve_vyper_spec(dir, root_ident, known));
            if let Some(t) = resolved {
                add_or_enrich(t, format!("{kw} {label}"));
            }
        }
    }

    edges
}

fn load_solidity_remappings(root: &Path) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut parse_entry = |raw: &str| {
        let trimmed = raw
            .trim()
            .trim_matches(|c| c == '"' || c == '\'' || c == ',');
        if let Some((lhs, rhs)) = trimmed.split_once('=') {
            // Strip optional context prefix (`ctx:prefix=target`)
            let key = lhs.rsplit_once(':').map(|(_, k)| k).unwrap_or(lhs).trim();
            let val = rhs.trim().trim_start_matches("./");
            if !key.is_empty() && !val.is_empty() {
                out.push((key.to_string(), val.to_string()));
            }
        }
    };
    if let Ok(text) = fs::read_to_string(root.join("remappings.txt")) {
        for line in text.lines() {
            let l = line.trim();
            if !l.is_empty() && !l.starts_with('#') {
                parse_entry(l);
            }
        }
    }
    if let Ok(text) = fs::read_to_string(root.join("foundry.toml")) {
        if let Ok(re) = Regex::new(r#"["']([^"'\r\n]+?=[^"'\r\n]+?)["']"#) {
            let mut in_remap = false;
            for line in text.lines() {
                let l = line.split('#').next().unwrap_or("").trim();
                if l.is_empty() {
                    continue;
                }
                if l.starts_with("remappings") && l.contains('=') {
                    in_remap = true;
                }
                if in_remap {
                    for cap in re.captures_iter(l) {
                        if let Some(m) = cap.get(1) {
                            parse_entry(m.as_str());
                        }
                    }
                    if l.contains(']') {
                        in_remap = false;
                    }
                }
            }
        }
    }
    out.sort_by_key(|a| std::cmp::Reverse(a.0.len()));
    out
}

fn resolve_solidity_import(
    base_dir: &str,
    spec: &str,
    known: &HashSet<String>,
    remappings: &[(String, String)],
) -> Option<String> {
    if spec.starts_with("./") || spec.starts_with("../") {
        return norm_rel_join(base_dir, spec).filter(|p| known.contains(p));
    }
    for (prefix, target) in remappings {
        if let Some(rest) = spec.strip_prefix(prefix.as_str()) {
            let joined = format!(
                "{}{}",
                target.trim_end_matches('/'),
                if rest.is_empty() || rest.starts_with('/') {
                    rest.to_string()
                } else {
                    format!("/{rest}")
                }
            );
            if let Some(norm) = norm_rel_join("", &joined) {
                if known.contains(&norm) {
                    return Some(norm);
                }
            }
        }
    }
    let clean = spec.trim_start_matches('/');
    let mut cands = vec![
        clean.to_string(),
        format!("src/{clean}"),
        format!("contracts/{clean}"),
        format!("lib/{clean}"),
        format!("node_modules/{clean}"),
    ];
    if let Some((pkg, rest)) = clean.split_once('/') {
        let pkg_clean = pkg.trim_start_matches('@');
        cands.push(format!("lib/{pkg_clean}/src/{rest}"));
        cands.push(format!("lib/{pkg_clean}/contracts/{rest}"));
    }
    for cand in cands {
        if let Some(norm) = norm_rel_join("", &cand) {
            if known.contains(&norm) {
                return Some(norm);
            }
        }
    }
    None
}

pub(crate) fn strip_move_comments_and_strings(source: &str) -> String {
    let b = source.as_bytes();
    let n = b.len();
    let mut out = b.to_vec();
    let mut i = 0usize;
    let is_id_cont = |c: u8| c.is_ascii_alphanumeric() || c == b'_';

    while i < n {
        if b[i] == b'/' && i + 1 < n && b[i + 1] == b'/' {
            let s = i;
            i += 2;
            while i < n && b[i] != b'\n' {
                i += 1;
            }
            for slot in &mut out[s..i] {
                if *slot != b'\r' {
                    *slot = b' ';
                }
            }
            continue;
        }
        // Nested Move block comment `/* /* ... */ */`
        if b[i] == b'/' && i + 1 < n && b[i + 1] == b'*' {
            let s = i;
            let mut depth = 1usize;
            i += 2;
            while i < n && depth > 0 {
                if b[i] == b'/' && i + 1 < n && b[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if b[i] == b'*' && i + 1 < n && b[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            for slot in &mut out[s..i] {
                if *slot != b'\n' && *slot != b'\r' {
                    *slot = b' ';
                }
            }
            continue;
        }
        let str_spec = if b[i] == b'"' {
            Some((i, i, false))
        } else if (b[i] == b'b' || b[i] == b'x')
            && i + 1 < n
            && b[i + 1] == b'"'
            && (i == 0 || (!is_id_cont(b[i - 1]) && b[i - 1] != b'.'))
        {
            Some((i, i + 1, b[i] == b'x'))
        } else {
            None
        };
        if let Some((s, qp, is_hex)) = str_spec {
            i = qp + 1;
            while i < n {
                if !is_hex && b[i] == b'\\' {
                    if i + 1 < n && b[i + 1] == b'\r' && i + 2 < n && b[i + 2] == b'\n' {
                        i += 3;
                    } else {
                        i = (i + 2).min(n);
                    }
                    continue;
                }
                if b[i] == b'\n' {
                    break;
                }
                if b[i] == b'"' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            for slot in &mut out[s..i] {
                if *slot != b'\n' && *slot != b'\r' {
                    *slot = b' ';
                }
            }
            continue;
        }
        i += 1;
    }

    String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

fn norm_move_hex_addr(raw: &str) -> Option<String> {
    let t = raw.trim().trim_start_matches('@');
    let hex = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X"))?;
    let clean: String = hex.chars().filter(|&c| c != '_').collect();
    if clean.is_empty() || !clean.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let stripped = clean.trim_start_matches('0');
    if stripped.is_empty() {
        Some("0x0".to_string())
    } else {
        Some(format!("0x{}", stripped.to_ascii_lowercase()))
    }
}

fn strip_toml_line_comment(raw_ln: &str) -> &str {
    let b = raw_ln.as_bytes();
    let mut i = 0usize;
    let mut in_dq = false;
    let mut in_sq = false;
    while i < b.len() {
        if in_dq {
            if b[i] == b'\\' && i + 1 < b.len() {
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
        } else {
            match b[i] {
                b'"' => in_dq = true,
                b'\'' => in_sq = true,
                b'#' => return raw_ln[..i].trim(),
                _ => {}
            }
        }
        i += 1;
    }
    raw_ln.trim()
}

fn extract_toml_inline_table_local(table_val: &str) -> Option<String> {
    let trimmed = table_val.trim();
    if !trimmed.starts_with('{') {
        return None;
    }
    let b = trimmed.as_bytes();
    let n = b.len();
    let mut i = 1usize;
    let mut depth = 1usize;
    while i < n && depth > 0 {
        while i < n && matches!(b[i], b' ' | b'\t' | b'\r' | b'\n' | b',') {
            i += 1;
        }
        if i >= n || b[i] == b'}' {
            break;
        }
        // Parse key at brace depth 1
        let key_start = i;
        if b[i] == b'"' || b[i] == b'\'' {
            let q = b[i];
            i += 1;
            while i < n {
                if q == b'"' && b[i] == b'\\' && i + 1 < n {
                    i += 2;
                    continue;
                }
                if b[i] == q {
                    i += 1;
                    break;
                }
                i += 1;
            }
        } else {
            while i < n && (b[i].is_ascii_alphanumeric() || matches!(b[i], b'_' | b'-' | b'.')) {
                i += 1;
            }
        }
        let raw_key = trimmed[key_start..i]
            .trim()
            .trim_matches('"')
            .trim_matches('\'');
        while i < n && matches!(b[i], b' ' | b'\t' | b'\r' | b'\n') {
            i += 1;
        }
        if i >= n || b[i] != b'=' {
            // Skip to next comma or closing brace at depth 1
            while i < n && depth > 0 {
                match b[i] {
                    b'{' => depth += 1,
                    b'}' => depth -= 1,
                    b',' if depth == 1 => {
                        i += 1;
                        break;
                    }
                    _ => {}
                }
                i += 1;
            }
            continue;
        }
        i += 1; // skip '='
        while i < n && matches!(b[i], b' ' | b'\t' | b'\r' | b'\n') {
            i += 1;
        }
        if i >= n {
            break;
        }
        if b[i] == b'"' || b[i] == b'\'' {
            let q = b[i];
            let val_start = i + 1;
            i += 1;
            while i < n {
                if q == b'"' && b[i] == b'\\' && i + 1 < n {
                    i += 2;
                    continue;
                }
                if b[i] == q {
                    let val = &trimmed[val_start..i];
                    i += 1;
                    if raw_key == "local" && depth == 1 {
                        return Some(val.to_string());
                    }
                    break;
                }
                i += 1;
            }
        } else {
            let mut inner_in_dq = false;
            let mut inner_in_sq = false;
            while i < n && depth > 0 {
                if inner_in_dq {
                    if b[i] == b'\\' && i + 1 < n {
                        i += 2;
                        continue;
                    }
                    if b[i] == b'"' {
                        inner_in_dq = false;
                    }
                } else if inner_in_sq {
                    if b[i] == b'\'' {
                        inner_in_sq = false;
                    }
                } else {
                    match b[i] {
                        b'"' => inner_in_dq = true,
                        b'\'' => inner_in_sq = true,
                        b'{' => depth += 1,
                        b'}' => {
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                        }
                        b',' if depth == 1 => {
                            i += 1;
                            break;
                        }
                        _ => {}
                    }
                }
                i += 1;
            }
        }
    }
    None
}

#[derive(Default)]
struct MoveWorkspaceMeta {
    /// Named address or normalized hex address -> candidate package-root relative dirs inside `root`
    addr_to_pkg_dirs: HashMap<String, Vec<String>>,
    /// Named address <-> normalized non-zero hex address aliases from `[addresses]` / `[dev-addresses]`
    addr_aliases: HashMap<String, Vec<String>>,
}

fn parse_single_move_toml_into(
    root_canon: &Path,
    pkg_rel_dir: &str,
    toml_text: &str,
    visited_dirs: &mut HashSet<String>,
    meta: &mut MoveWorkspaceMeta,
) {
    if !visited_dirs.insert(pkg_rel_dir.to_string()) {
        return;
    }
    let add_dir = |map: &mut HashMap<String, Vec<String>>, key: String, dir: &str| {
        if key.is_empty() {
            return;
        }
        let entry = map.entry(key).or_default();
        if !entry.iter().any(|d| d == dir) {
            entry.push(dir.to_string());
        }
    };

    let mut section = "";
    let mut local_dep_dirs: Vec<String> = Vec::new();
    let lines: Vec<&str> = toml_text.lines().collect();
    let mut line_idx = 0usize;
    while line_idx < lines.len() {
        let ln = strip_toml_line_comment(lines[line_idx]);
        line_idx += 1;
        if ln.is_empty() {
            continue;
        }
        if ln.starts_with('[') && ln.ends_with(']') {
            section = ln[1..ln.len() - 1].trim();
            continue;
        }
        let Some((lhs, rhs)) = ln.split_once('=') else {
            continue;
        };
        let key = lhs.trim().trim_matches('"').trim_matches('\'');
        let mut owned_val: Option<String> = None;
        let val_trim = rhs.trim();
        if matches!(section, "dependencies" | "dev-dependencies") && val_trim.starts_with('{') {
            let brace_delta = |s: &str| -> i32 {
                let mut d = 0i32;
                let sb = s.as_bytes();
                let mut k = 0usize;
                let mut dq = false;
                let mut sq = false;
                while k < sb.len() {
                    if dq {
                        if sb[k] == b'\\' && k + 1 < sb.len() {
                            k += 2;
                            continue;
                        }
                        if sb[k] == b'"' {
                            dq = false;
                        }
                    } else if sq {
                        if sb[k] == b'\'' {
                            sq = false;
                        }
                    } else {
                        match sb[k] {
                            b'"' => dq = true,
                            b'\'' => sq = true,
                            b'{' => d += 1,
                            b'}' => d -= 1,
                            _ => {}
                        }
                    }
                    k += 1;
                }
                d
            };
            let mut bal = brace_delta(val_trim);
            if bal > 0 {
                let mut acc = val_trim.to_string();
                while bal > 0 && line_idx < lines.len() {
                    let cont = strip_toml_line_comment(lines[line_idx]);
                    line_idx += 1;
                    if cont.is_empty() {
                        continue;
                    }
                    acc.push(' ');
                    acc.push_str(cont);
                    bal += brace_delta(cont);
                }
                owned_val = Some(acc);
            }
        }
        let val = owned_val.as_deref().unwrap_or(val_trim);
        match section {
            "package" if key == "name" => {
                let pkg_nm = val.trim_matches('"').trim_matches('\'').trim();
                if !pkg_nm.is_empty() {
                    add_dir(&mut meta.addr_to_pkg_dirs, pkg_nm.to_string(), pkg_rel_dir);
                    add_dir(
                        &mut meta.addr_to_pkg_dirs,
                        pkg_nm.to_ascii_lowercase().replace('-', "_"),
                        pkg_rel_dir,
                    );
                }
            }
            "addresses" | "dev-addresses" => {
                let raw_addr = val.trim_matches('"').trim_matches('\'').trim();
                add_dir(&mut meta.addr_to_pkg_dirs, key.to_string(), pkg_rel_dir);
                if let Some(hex_norm) = norm_move_hex_addr(raw_addr) {
                    if hex_norm != "0x0" {
                        add_dir(&mut meta.addr_to_pkg_dirs, hex_norm.clone(), pkg_rel_dir);
                        meta.addr_aliases
                            .entry(key.to_string())
                            .or_default()
                            .push(hex_norm.clone());
                        meta.addr_aliases
                            .entry(hex_norm)
                            .or_default()
                            .push(key.to_string());
                    }
                }
            }
            "dependencies" | "dev-dependencies" => {
                if let Some(local_raw) = extract_toml_inline_table_local(val) {
                    let clean_spec = local_raw.trim().replace('\\', "/");
                    if !clean_spec.is_empty()
                        && !clean_spec.starts_with('/')
                        && !clean_spec.contains(':')
                        && !clean_spec.contains('\0')
                    {
                        if let Some(dep_rel_dir) = norm_rel_join(pkg_rel_dir, &clean_spec) {
                            let dep_abs = if dep_rel_dir.is_empty() {
                                root_canon.to_path_buf()
                            } else {
                                root_canon.join(&dep_rel_dir)
                            };
                            if let Ok(dep_canon) = fs::canonicalize(&dep_abs) {
                                if dep_canon.starts_with(root_canon) {
                                    add_dir(
                                        &mut meta.addr_to_pkg_dirs,
                                        key.to_string(),
                                        &dep_rel_dir,
                                    );
                                    add_dir(
                                        &mut meta.addr_to_pkg_dirs,
                                        key.to_ascii_lowercase().replace('-', "_"),
                                        &dep_rel_dir,
                                    );
                                    local_dep_dirs.push(dep_rel_dir);
                                }
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    for dep_dir in local_dep_dirs {
        let dep_toml = if dep_dir.is_empty() {
            root_canon.join("Move.toml")
        } else {
            root_canon.join(&dep_dir).join("Move.toml")
        };
        if let Ok(dep_canon) = fs::canonicalize(&dep_toml) {
            if dep_canon.starts_with(root_canon) {
                if let Ok(sub_txt) = fs::read_to_string(&dep_canon) {
                    parse_single_move_toml_into(root_canon, &dep_dir, &sub_txt, visited_dirs, meta);
                }
            }
        }
    }
}

fn load_move_workspace_meta(root: &Path, rel: &str, known: &HashSet<String>) -> MoveWorkspaceMeta {
    let root_canon = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let mut meta = MoveWorkspaceMeta::default();
    let mut visited = HashSet::new();
    let mut candidate_pkg_dirs: BTreeSet<String> = BTreeSet::new();
    candidate_pkg_dirs.insert(String::new());

    let push_ancestors = |p_rel: &str, set: &mut BTreeSet<String>| {
        let mut cur = parent_rel(p_rel);
        while !cur.is_empty() {
            set.insert(cur.to_string());
            let next = parent_rel(cur);
            if next == cur {
                break;
            }
            cur = next;
        }
    };
    push_ancestors(rel, &mut candidate_pkg_dirs);
    for k in known {
        if k.ends_with(".move") {
            push_ancestors(k, &mut candidate_pkg_dirs);
        }
    }

    for pkg_dir in candidate_pkg_dirs {
        let mt_path = if pkg_dir.is_empty() {
            root_canon.join("Move.toml")
        } else {
            root_canon.join(&pkg_dir).join("Move.toml")
        };
        if !mt_path.is_file() {
            continue;
        }
        if let Ok(mt_canon) = fs::canonicalize(&mt_path) {
            if mt_canon.starts_with(&root_canon) {
                if let Ok(txt) = fs::read_to_string(&mt_canon) {
                    parse_single_move_toml_into(
                        &root_canon,
                        &pkg_dir,
                        &txt,
                        &mut visited,
                        &mut meta,
                    );
                }
            }
        }
    }
    meta
}

pub(crate) fn extract_declared_move_module(clean_text: &str) -> Option<(String, String)> {
    static MOD_RE: OnceLock<Regex> = OnceLock::new();
    let re = MOD_RE.get_or_init(|| {
        Regex::new(
            r"\bmodule\s+@?([A-Za-z_][A-Za-z0-9_]*|0[xX][0-9a-fA-F_]+)\s*::\s*([A-Za-z_][A-Za-z0-9_]*)",
        )
        .unwrap()
    });
    if let Some(cap) = re.captures(clean_text) {
        let raw_a = cap[1].trim();
        let addr = norm_move_hex_addr(raw_a).unwrap_or_else(|| raw_a.to_string());
        return Some((addr, cap[2].trim().to_string()));
    }
    static ADDR_BLOCK_RE: OnceLock<Regex> = OnceLock::new();
    let are = ADDR_BLOCK_RE.get_or_init(|| {
        Regex::new(
            r"\baddress\s+@?([A-Za-z_][A-Za-z0-9_]*|0[xX][0-9a-fA-F_]+)\s*\{[\s\S]*?\bmodule\s+([A-Za-z_][A-Za-z0-9_]*)",
        )
        .unwrap()
    });
    if let Some(cap) = are.captures(clean_text) {
        let raw_a = cap[1].trim();
        let addr = norm_move_hex_addr(raw_a).unwrap_or_else(|| raw_a.to_string());
        return Some((addr, cap[2].trim().to_string()));
    }
    None
}

pub(crate) fn parse_move_use_and_friend_specs(
    clean_text: &str,
) -> Vec<(String, String, &'static str)> {
    let mut specs: Vec<(String, String, &'static str)> = Vec::new();
    let mut seen: HashSet<(String, String, &'static str)> = HashSet::new();
    let push_spec = |pkg: &str,
                     m: &str,
                     kind: &'static str,
                     seen: &mut HashSet<(String, String, &'static str)>,
                     specs: &mut Vec<(String, String, &'static str)>| {
        let p_raw = pkg.trim().trim_start_matches('@');
        let m_clean = m
            .trim()
            .split(|c: char| c.is_whitespace() || c == ':')
            .next()
            .unwrap_or("")
            .trim_matches('`');
        if p_raw.is_empty()
            || m_clean.is_empty()
            || m_clean == "Self"
            || m_clean
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_uppercase())
        {
            return;
        }
        let p_norm = norm_move_hex_addr(p_raw).unwrap_or_else(|| p_raw.to_string());
        if seen.insert((p_norm.clone(), m_clean.to_string(), kind)) {
            specs.push((p_norm, m_clean.to_string(), kind));
        }
    };

    for raw_stmt in clean_text.split(';') {
        let trimmed = raw_stmt.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Locate last top-level `use ` or `friend ` in this `;`-terminated chunk
        // (since `{ ... }` module headers may precede the first `use` without `;`)
        let tail = trimmed.rsplit('{').next().unwrap_or(trimmed).trim();
        // Wait: `use pkg::{a, b}` contains `{`! So strip leading `module ... {` only before `use`/`friend`:
        let stmt = if let Some(pos) = find_move_import_kw_offset(trimmed) {
            &trimmed[pos..]
        } else {
            let _ = tail;
            continue;
        };

        if let Some(rest) = stmt
            .strip_prefix("friend")
            .filter(|r| r.chars().next().is_some_and(char::is_whitespace))
        {
            let body = rest.trim();
            if let Some((pkg, rem)) = body.split_once("::") {
                let mod_nm = rem.split("::").next().unwrap_or(rem);
                push_spec(pkg, mod_nm, "friend", &mut seen, &mut specs);
            }
            continue;
        }

        let Some(mut use_body) = stmt
            .strip_prefix("public")
            .filter(|r| r.chars().next().is_some_and(char::is_whitespace))
            .map(str::trim_start)
            .and_then(|r| {
                r.strip_prefix("use").filter(|u| {
                    u.chars()
                        .next()
                        .is_some_and(|c| c.is_whitespace() || c == '{')
                })
            })
            .or_else(|| {
                stmt.strip_prefix("use").filter(|u| {
                    u.chars()
                        .next()
                        .is_some_and(|c| c.is_whitespace() || c == '{')
                })
            })
        else {
            continue;
        };
        use_body = use_body.trim();
        if let Some(after_fun) = use_body
            .strip_prefix("fun")
            .filter(|r| r.chars().next().is_some_and(char::is_whitespace))
        {
            use_body = after_fun.split(" as ").next().unwrap_or(after_fun).trim();
        }

        // Case 1: Move 2024 root-grouped `use {pkg_a::mod_a, pkg_b::mod_b::Item}`
        if let Some(inner) = use_body.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
            for entry in split_top_level_commas(inner) {
                if let Some((pkg, rem)) = entry.trim().split_once("::") {
                    if let Some(grp) = rem
                        .trim()
                        .strip_prefix('{')
                        .and_then(|s| s.strip_suffix('}'))
                    {
                        for sub in split_top_level_commas(grp) {
                            let mod_nm = sub.trim().split("::").next().unwrap_or("");
                            push_spec(pkg, mod_nm, "use", &mut seen, &mut specs);
                        }
                    } else {
                        let mod_nm = rem.split("::").next().unwrap_or(rem);
                        push_spec(pkg, mod_nm, "use", &mut seen, &mut specs);
                    }
                }
            }
            continue;
        }

        // Case 2: `use pkg::{mod_a, mod_b::{Self, Item}}` or `use pkg::mod::{Self, Item}` or `use pkg::mod`
        if let Some((pkg, rem)) = use_body.split_once("::") {
            let rem = rem.trim();
            if let Some(grp) = rem.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
                for sub in split_top_level_commas(grp) {
                    let head = sub
                        .trim()
                        .split(" as ")
                        .next()
                        .unwrap_or("")
                        .split("::")
                        .next()
                        .unwrap_or("");
                    push_spec(pkg, head, "use", &mut seen, &mut specs);
                }
            } else {
                let mod_nm = rem
                    .split(" as ")
                    .next()
                    .unwrap_or(rem)
                    .split("::")
                    .next()
                    .unwrap_or(rem);
                push_spec(pkg, mod_nm, "use", &mut seen, &mut specs);
            }
        }
    }

    specs
}

fn find_move_import_kw_offset(chunk: &str) -> Option<usize> {
    let b = chunk.as_bytes();
    let n = b.len();
    let is_id = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    let starts_import_kw = |s: &str| -> bool {
        let sb = s.as_bytes();
        let kw_ok = |kw: &[u8]| {
            sb.starts_with(kw)
                && sb
                    .get(kw.len())
                    .is_some_and(|&c| c.is_ascii_whitespace() || c == b'{')
        };
        if kw_ok(b"use") || kw_ok(b"friend") {
            return true;
        }
        if kw_ok(b"public") {
            let after_pub = s["public".len()..].trim_start();
            let ab = after_pub.as_bytes();
            return ab.starts_with(b"use")
                && ab
                    .get(3)
                    .is_some_and(|&c| c.is_ascii_whitespace() || c == b'{');
        }
        false
    };
    let mut last_stmt_boundary = 0usize;
    let mut i = 0usize;
    while i < n {
        if b[i] == b'{' {
            let prefix = chunk[last_stmt_boundary..i].trim();
            if starts_import_kw(prefix) {
                let rel_off = chunk[last_stmt_boundary..].find(|c: char| !c.is_whitespace())?;
                return Some(last_stmt_boundary + rel_off);
            }
            last_stmt_boundary = i + 1;
            i += 1;
            continue;
        }
        if b[i] == b'}' {
            last_stmt_boundary = i + 1;
            i += 1;
            continue;
        }
        if b[i] == b'#' && i + 1 < n && b[i + 1] == b'[' {
            let mut d = 1usize;
            i += 2;
            while i < n && d > 0 {
                if b[i] == b'[' {
                    d += 1;
                } else if b[i] == b']' {
                    d -= 1;
                }
                i += 1;
            }
            last_stmt_boundary = i;
            continue;
        }
        i += 1;
    }
    let tail = &chunk[last_stmt_boundary..];
    let ws_off = tail.find(|c: char| !c.is_whitespace())?;
    if ws_off > 0 && is_id(tail.as_bytes()[ws_off - 1]) {
        return None;
    }
    let cand = &tail[ws_off..];
    if starts_import_kw(cand) {
        Some(last_stmt_boundary + ws_off)
    } else {
        None
    }
}

fn split_top_level_commas(s: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (idx, ch) in s.char_indices() {
        match ch {
            '{' | '(' | '<' => depth += 1,
            '}' | ')' | '>' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                parts.push(&s[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    if start <= s.len() {
        parts.push(&s[start..]);
    }
    parts
}

fn resolve_move_module_target(
    root: &Path,
    dir: &str,
    pkg_addr: &str,
    mod_name: &str,
    known: &HashSet<String>,
    meta: &MoveWorkspaceMeta,
    declared_mods: &HashMap<(String, String), String>,
) -> Option<String> {
    if mod_name.is_empty()
        || mod_name.contains('/')
        || mod_name.contains('\\')
        || mod_name.contains("..")
        || mod_name.contains('\0')
    {
        return None;
    }

    let mut addr_cands = vec![pkg_addr.to_string()];
    if let Some(aliases) = meta.addr_aliases.get(pkg_addr) {
        for a in aliases {
            if !addr_cands.contains(a) {
                addr_cands.push(a.clone());
            }
        }
    }
    let pkg_norm_key = pkg_addr.to_ascii_lowercase().replace('-', "_");
    if pkg_norm_key != pkg_addr && !addr_cands.contains(&pkg_norm_key) {
        addr_cands.push(pkg_norm_key.clone());
    }

    // 1. Exact declared `module <addr>::<mod_name>` inside workspace `known`
    for ac in &addr_cands {
        if let Some(found) = declared_mods.get(&(ac.clone(), mod_name.to_string())) {
            if known.contains(found) {
                return Some(found.clone());
            }
        }
    }

    // 2. Candidate `sources/<mod_name>.move` under mapped `Move.toml` package directories
    let root_canon = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let mut cands: Vec<String> = Vec::new();
    let mut mapped_dirs: Vec<String> = Vec::new();
    for ac in &addr_cands {
        if let Some(dirs) = meta.addr_to_pkg_dirs.get(ac) {
            for d in dirs {
                if !mapped_dirs.contains(d) {
                    mapped_dirs.push(d.clone());
                }
            }
        }
    }
    for pd in &mapped_dirs {
        for sub in [
            format!("sources/{mod_name}.move"),
            format!("{mod_name}.move"),
        ] {
            if let Some(joined) = norm_rel_join(pd, &sub) {
                cands.push(joined);
            }
        }
    }

    // 3. Fallback to sibling `dir/<mod_name>.move` / `sources/<mod_name>.move` ONLY if the target file's
    // declared module address is compatible (prevents `use sui::coin` from falsely linking `fluid::coin`!).
    let is_well_known_stdlib = matches!(
        pkg_addr,
        "std" | "sui" | "sui_system" | "bridge" | "aptos_std" | "aptos_framework" | "aptos_token"
    ) && mapped_dirs.is_empty();
    if !is_well_known_stdlib {
        if let Some(sib) = norm_rel_join(dir, &format!("{mod_name}.move")) {
            cands.push(sib);
        }
        cands.push(format!("sources/{mod_name}.move"));
    }

    for cand in cands {
        if !known.contains(&cand) {
            continue;
        }
        let abs = root_canon.join(&cand);
        let Ok(canon) = fs::canonicalize(&abs) else {
            continue;
        };
        if !canon.starts_with(&root_canon) {
            continue;
        }
        // Verify declared module address compatibility if target declares a specific named address
        let compatible = declared_mods
            .iter()
            .find(|(_, v)| *v == &cand)
            .map(|((decl_addr, _), _)| {
                decl_addr == "0x0"
                    || addr_cands.iter().any(|ac| ac == decl_addr)
                    || !mapped_dirs.is_empty()
            })
            .unwrap_or(true);
        if compatible {
            return Some(cand);
        }
    }

    None
}

fn collect_move_edges(
    root: &Path,
    dir: &str,
    rel: &str,
    text: &str,
    known: &HashSet<String>,
) -> Vec<(String, String)> {
    let clean = strip_move_comments_and_strings(text);
    let specs = parse_move_use_and_friend_specs(&clean);
    if specs.is_empty() {
        return Vec::new();
    }
    let meta = load_move_workspace_meta(root, rel, known);
    let root_canon = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let mut declared_mods: HashMap<(String, String), String> = HashMap::new();
    for kf in known {
        if !kf.ends_with(".move") {
            continue;
        }
        let fp = root_canon.join(kf);
        if let Ok(raw) = fs::read_to_string(&fp) {
            let k_clean = strip_move_comments_and_strings(&raw);
            if let Some((addr, mname)) = extract_declared_move_module(&k_clean) {
                declared_mods.insert((addr, mname), kf.clone());
            }
        }
    }

    let mut edges = Vec::new();
    for (pkg, mod_nm, kind) in specs {
        if let Some(target) =
            resolve_move_module_target(root, dir, &pkg, &mod_nm, known, &meta, &declared_mods)
        {
            edges.push((target, format!("{kind} {pkg}::{mod_nm}")));
        }
    }
    edges
}

fn collect_file_edges(
    root: &Path,
    rel: &str,
    ext: &str,
    text: &str,
    go_mod_prefix: Option<&str>,
    known: &HashSet<String>,
) -> Vec<(String, String)> {
    let re = dep_re();
    let dir = parent_rel(rel);
    let mut edges: Vec<(String, String)> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut push_edge = |target: String, via: String| {
        if target != rel && seen.insert(target.clone()) {
            edges.push((target, via));
        }
    };

    match ext {
        "ts" | "tsx" | "mts" | "cts" | "js" | "jsx" | "mjs" | "cjs" => {
            for cap in re.js_from.captures_iter(text) {
                let spec = cap[1].trim();
                if let Some(t) = resolve_js_ts(dir, spec, known) {
                    push_edge(t, format!("import {spec}"));
                }
            }
            for cap in re.js_bare.captures_iter(text) {
                let spec = cap[1].trim();
                if let Some(t) = resolve_js_ts(dir, spec, known) {
                    push_edge(t, format!("import {spec}"));
                }
            }
            for cap in re.js_req.captures_iter(text) {
                let spec = cap[1].trim();
                if let Some(t) = resolve_js_ts(dir, spec, known) {
                    push_edge(t, format!("require {spec}"));
                }
            }
        }
        "py" => {
            for cap in re.py_from.captures_iter(text) {
                let dots = cap[1].len();
                let mod_name = cap[2].trim();
                let items = cap[3].trim();
                if dots > 0 {
                    let mut base = dir.to_string();
                    let mut up_ok = true;
                    for _ in 1..dots {
                        if base.is_empty() {
                            up_ok = false;
                            break;
                        }
                        base = parent_rel(&base).to_string();
                    }
                    if up_ok {
                        if mod_name.is_empty() {
                            for item in items.split(',') {
                                let name = item.split_whitespace().next().unwrap_or("").trim();
                                if name.is_empty() || name == "*" {
                                    continue;
                                }
                                let rel_cand = if base.is_empty() {
                                    name.to_string()
                                } else {
                                    format!("{base}/{name}")
                                };
                                if let Some(t) = resolve_py_path(&rel_cand, known) {
                                    push_edge(t, format!("from .{name}"));
                                }
                            }
                        } else {
                            let sub = mod_name.replace('.', "/");
                            let rel_cand = if base.is_empty() {
                                sub.clone()
                            } else {
                                format!("{base}/{sub}")
                            };
                            if let Some(t) = resolve_py_path(&rel_cand, known) {
                                push_edge(t, format!("from {}{mod_name}", ".".repeat(dots)));
                            }
                        }
                    }
                } else if let Some(t) = resolve_py_dotted(mod_name, dir, known) {
                    push_edge(t, format!("from {mod_name}"));
                }
            }
            for cap in re.py_imp.captures_iter(text) {
                for part in cap[1].split(',') {
                    let mod_name = part.split_whitespace().next().unwrap_or("").trim();
                    if mod_name.is_empty() {
                        continue;
                    }
                    if let Some(t) = resolve_py_dotted(mod_name, dir, known) {
                        push_edge(t, format!("import {mod_name}"));
                    }
                }
            }
        }
        "rs" => {
            let src_dir = crate_src_dir(root, rel);
            for cap in re.rs_mod.captures_iter(text) {
                let m = &cap[1];
                let hit = resolve_rust_mod(dir, m, known).or_else(|| {
                    if rel.ends_with("/lib.rs")
                        || rel.ends_with("/main.rs")
                        || rel == "src/lib.rs"
                        || rel == "src/main.rs"
                    {
                        resolve_rust_mod(&src_dir, m, known)
                    } else {
                        None
                    }
                });
                if let Some(t) = hit {
                    push_edge(t, format!("mod {m}"));
                }
            }
            for cap in re.rs_use.captures_iter(text) {
                let top = &cap[1];
                let sub = cap.get(2).map(|m| m.as_str()).unwrap_or("");
                let sub_dir = format!("{src_dir}/{top}");
                let hit = if !sub.is_empty() {
                    resolve_rust_mod(&sub_dir, sub, known)
                        .or_else(|| resolve_rust_mod(&src_dir, top, known))
                } else {
                    resolve_rust_mod(&src_dir, top, known)
                };
                if let Some(t) = hit {
                    push_edge(t, format!("use crate::{top}"));
                }
            }
        }
        "go" => {
            if let Some(mod_pfx) = go_mod_prefix {
                let mut imp_specs: Vec<String> = Vec::new();
                for cap in re.go_imp_block.captures_iter(text) {
                    for line in cap[1].lines() {
                        if let Some(q1) = line.find('"') {
                            if let Some(q2) = line[q1 + 1..].find('"') {
                                imp_specs.push(line[q1 + 1..q1 + 1 + q2].to_string());
                            }
                        }
                    }
                }
                for cap in re.go_imp_single.captures_iter(text) {
                    imp_specs.push(cap[1].to_string());
                }
                for spec in imp_specs {
                    if let Some(sub_pkg) = spec
                        .strip_prefix(mod_pfx)
                        .map(|s| s.trim_start_matches('/'))
                    {
                        let mut pkg_files: Vec<String> = known
                            .iter()
                            .filter(|kf| {
                                kf.ends_with(".go")
                                    && !kf.ends_with("_test.go")
                                    && parent_rel(kf) == sub_pkg
                            })
                            .cloned()
                            .collect();
                        pkg_files.sort();
                        if let Some(first) = pkg_files.into_iter().next() {
                            push_edge(first, format!("import \"{spec}\""));
                        }
                    }
                }
            }
        }
        "c" | "h" | "cpp" | "cc" | "cxx" | "hpp" | "hh" | "hxx" | "ipp" | "tpp" => {
            let mut inc_specs: Vec<(String, bool)> = Vec::new();
            let mut parser = Parser::new();
            let lang = if crate::is_cpp_ext(ext) {
                tree_sitter_cpp::LANGUAGE.into()
            } else {
                tree_sitter_c::LANGUAGE.into()
            };
            if parser.set_language(&lang).is_ok() {
                if let Some(tree) = parser.parse(text, None) {
                    let src = text.as_bytes();
                    let mut stack = vec![tree.root_node()];
                    while let Some(node) = stack.pop() {
                        if node.kind() == "preproc_include" {
                            if let Some(pn) = node.child_by_field_name("path") {
                                if let Ok(raw) = pn.utf8_text(src) {
                                    let trimmed = raw.trim();
                                    if pn.kind() == "string_literal" {
                                        let inc = trimmed.trim_matches('"').trim();
                                        if !inc.is_empty() {
                                            inc_specs.push((inc.to_string(), false));
                                        }
                                    } else if pn.kind() == "system_lib_string" {
                                        let inc = trimmed
                                            .trim_start_matches('<')
                                            .trim_end_matches('>')
                                            .trim();
                                        if !inc.is_empty() {
                                            inc_specs.push((inc.to_string(), true));
                                        }
                                    }
                                }
                            }
                            continue;
                        }
                        let mut cur = node.walk();
                        let children: Vec<_> = node.children(&mut cur).collect();
                        for ch in children.into_iter().rev() {
                            stack.push(ch);
                        }
                    }
                }
            } else {
                for cap in re.c_inc.captures_iter(text) {
                    inc_specs.push((cap[1].trim().to_string(), false));
                }
            }
            for (inc, is_angle) in inc_specs {
                if inc.is_empty()
                    || inc.contains('\0')
                    || inc.contains(':')
                    || inc.starts_with('/')
                    || inc.starts_with('\\')
                {
                    continue;
                }
                let clean = inc.replace('\\', "/");
                let clean_rel = clean.trim_start_matches("./");
                let is_non_parent_rel = !clean.starts_with("../") && !clean_rel.contains("..");
                let mut hit = norm_rel_join(dir, &clean).filter(|p| known.contains(p));
                if hit.is_none() && is_non_parent_rel {
                    hit = known
                        .contains(clean_rel)
                        .then(|| clean_rel.to_string())
                        .or_else(|| {
                            let inc_p = format!("include/{clean_rel}");
                            known.contains(&inc_p).then_some(inc_p)
                        })
                        .or_else(|| {
                            let src_p = format!("src/{clean_rel}");
                            known.contains(&src_p).then_some(src_p)
                        });
                }
                if hit.is_none() && is_non_parent_rel && !dir.is_empty() {
                    let mut anc = dir;
                    while !anc.is_empty() {
                        let next_anc = parent_rel(anc);
                        if next_anc == anc {
                            break;
                        }
                        let p1 = if next_anc.is_empty() {
                            clean_rel.to_string()
                        } else {
                            format!("{next_anc}/{clean_rel}")
                        };
                        let p2 = if next_anc.is_empty() {
                            format!("include/{clean_rel}")
                        } else {
                            format!("{next_anc}/include/{clean_rel}")
                        };
                        if known.contains(&p1) {
                            hit = Some(p1);
                            break;
                        }
                        if known.contains(&p2) {
                            hit = Some(p2);
                            break;
                        }
                        anc = next_anc;
                    }
                }
                if let Some(t) = hit {
                    let via = if is_angle {
                        format!("#include <{inc}>")
                    } else {
                        format!("#include \"{inc}\"")
                    };
                    push_edge(t, via);
                }
            }
        }
        "sol" => {
            let mut parser = Parser::new();
            if parser
                .set_language(&tree_sitter_solidity::LANGUAGE.into())
                .is_ok()
            {
                if let Some(tree) = parser.parse(text, None) {
                    let src = text.as_bytes();
                    let remappings = load_solidity_remappings(root);
                    let root_n = tree.root_node();
                    let mut cur = root_n.walk();
                    for child in root_n.children(&mut cur) {
                        if child.kind() == "import_directive" {
                            if let Some(sn) = child.child_by_field_name("source") {
                                if let Ok(raw_s) = sn.utf8_text(src) {
                                    let spec = raw_s.trim().trim_matches(|c| c == '"' || c == '\'');
                                    if !spec.is_empty() {
                                        if let Some(t) =
                                            resolve_solidity_import(dir, spec, known, &remappings)
                                        {
                                            push_edge(t, format!("import \"{spec}\""));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        "vy" | "vyi" => {
            for (t, via) in collect_vyper_edges(dir, rel, text, known) {
                push_edge(t, via);
            }
        }
        "move" => {
            for (t, via) in collect_move_edges(root, dir, rel, text, known) {
                push_edge(t, via);
            }
        }
        _ => {}
    }

    edges
}

fn normalize_cycle(nodes: &[String]) -> Vec<String> {
    if nodes.is_empty() {
        return Vec::new();
    }
    let min_pos = nodes
        .iter()
        .enumerate()
        .min_by(|a, b| a.1.cmp(b.1))
        .map(|x| x.0)
        .unwrap_or(0);
    let mut ring: Vec<String> = nodes[min_pos..]
        .iter()
        .chain(nodes[..min_pos].iter())
        .cloned()
        .collect();
    ring.push(ring[0].clone());
    ring
}

struct CycleSearch<'a> {
    adj: &'a BTreeMap<String, Vec<(String, String)>>,
    path: Vec<String>,
    on_path: HashSet<String>,
    seen_sigs: HashSet<String>,
    cycles: Vec<Vec<String>>,
    max_cycles: usize,
}

fn find_cycles(
    adj: &BTreeMap<String, Vec<(String, String)>>,
    focus: Option<&str>,
    max_cycles: usize,
) -> Vec<Vec<String>> {
    fn dfs(u: &str, start: &str, st: &mut CycleSearch<'_>) {
        if st.cycles.len() >= st.max_cycles || st.path.len() > 8 {
            return;
        }
        let Some(nbrs) = st.adj.get(u) else { return };
        for (v, _) in nbrs {
            if v == start && st.path.len() >= 2 {
                let norm = normalize_cycle(&st.path);
                let sig = norm.join("->");
                if st.seen_sigs.insert(sig) {
                    st.cycles.push(norm);
                    if st.cycles.len() >= st.max_cycles {
                        return;
                    }
                }
            } else if v.as_str() > start && !st.on_path.contains(v) {
                st.on_path.insert(v.clone());
                st.path.push(v.clone());
                dfs(v, start, st);
                st.path.pop();
                st.on_path.remove(v);
            }
        }
    }

    let mut st = CycleSearch {
        adj,
        path: Vec::new(),
        on_path: HashSet::new(),
        seen_sigs: HashSet::new(),
        cycles: Vec::new(),
        max_cycles: max_cycles * 2,
    };

    for node in adj.keys() {
        st.path.clear();
        st.path.push(node.clone());
        st.on_path.clear();
        st.on_path.insert(node.clone());
        dfs(node, node, &mut st);
    }

    if let Some(tgt) = focus {
        let focused: Vec<Vec<String>> = st
            .cycles
            .iter()
            .filter(|c| c.iter().any(|n| n == tgt))
            .cloned()
            .collect();
        if !focused.is_empty() {
            return focused.into_iter().take(max_cycles).collect();
        }
    }
    st.cycles.into_iter().take(max_cycles).collect()
}

fn bfs_hops(
    start: &str,
    adj: &BTreeMap<String, Vec<(String, String)>>,
    max_depth: usize,
) -> Vec<DepHop> {
    let mut visited: HashSet<String> = HashSet::from([start.to_string()]);
    let mut q: VecDeque<(String, usize)> = VecDeque::from([(start.to_string(), 0)]);
    let mut hops = Vec::new();
    while let Some((cur, d)) = q.pop_front() {
        if d >= max_depth {
            continue;
        }
        if let Some(nbrs) = adj.get(&cur) {
            for (nxt, via) in nbrs {
                if visited.insert(nxt.clone()) {
                    let nd = d + 1;
                    hops.push(DepHop {
                        depth: nd,
                        file: nxt.clone(),
                        via: via.clone(),
                    });
                    if hops.len() >= 60 {
                        return hops;
                    }
                    q.push_back((nxt.clone(), nd));
                }
            }
        }
    }
    hops
}

fn extract_exported_symbols(full_path: &Path, ext: &str) -> Vec<String> {
    let Some(lang) = lang_for_ext(ext) else {
        return Vec::new();
    };
    let Ok(bytes) = fs::read(full_path) else {
        return Vec::new();
    };
    let body = String::from_utf8_lossy(&bytes);
    let mut parser = Parser::new();
    if parser.set_language(&lang).is_err() {
        return Vec::new();
    }
    let Some(tree) = crate::changes::parse_with_parser(&mut parser, ext, body.as_ref()) else {
        return Vec::new();
    };
    let mut spans = Vec::new();
    collect_symbol_spans(tree.root_node(), body.as_bytes(), &mut spans);
    let mut syms = Vec::new();
    let mut seen = BTreeSet::new();
    for (nm, _, _) in spans {
        if seen.insert(nm.clone()) {
            syms.push(nm);
            if syms.len() >= 24 {
                break;
            }
        }
    }
    syms
}

fn is_test_or_entry_rel(rel: &str) -> bool {
    let low = rel.to_ascii_lowercase();
    if low.starts_with("tests/")
        || low.starts_with("test/")
        || low.contains("/tests/")
        || low.contains("/test/")
        || low.contains("/__tests__/")
        || low.contains(".test.")
        || low.contains(".spec.")
        || low.ends_with(".d.ts")
        || low.contains(".config.")
    {
        return true;
    }
    let fname = low.rsplit('/').next().unwrap_or(low.as_str());
    let stem = fname.split('.').next().unwrap_or(fname);
    fname.starts_with("test_")
        || fname.ends_with("_test.go")
        || fname.ends_with("_test.py")
        || fname.ends_with("_test.cpp")
        || fname.ends_with("_test.cc")
        || fname.ends_with("_test.cxx")
        || fname.ends_with("_test.c")
        || fname.ends_with(".t.sol")
        || fname.ends_with(".s.sol")
        || fname.ends_with(".t.vy")
        || fname.ends_with("_tests.move")
        || fname.ends_with("_test.move")
        || matches!(
            stem,
            "main"
                | "index"
                | "lib"
                | "mod"
                | "build"
                | "__init__"
                | "__main__"
                | "app"
                | "cli"
                | "server"
                | "manage"
                | "setup"
                | "conftest"
        )
}

fn load_manifest_blob(root: &Path) -> String {
    let mut out = String::new();
    for cand in [
        "package.json",
        "Cargo.toml",
        "pyproject.toml",
        "foundry.toml",
        "moccasin.toml",
        "Move.toml",
        "ape-config.yaml",
        "index.html",
    ] {
        let p = root.join(cand);
        if let Ok(bytes) = fs::read(p) {
            let take = bytes.len().min(256 * 1024);
            out.push_str(&String::from_utf8_lossy(&bytes[..take]));
            out.push('\n');
        }
    }
    out
}

fn collect_code_ident_counts(text: &str, ext: &str) -> HashMap<String, usize> {
    let b = text.as_bytes();
    let mut counts: HashMap<String, usize> = HashMap::new();
    let is_py = matches!(ext, "py" | "vy" | "vyi");
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'/' && b.get(i + 1) == Some(&b'/') {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b[i] == b'/' && b.get(i + 1) == Some(&b'*') {
            if ext == "move" || ext == "rs" {
                let mut depth = 1usize;
                i += 2;
                while i < b.len() && depth > 0 {
                    if b[i] == b'/' && b.get(i + 1) == Some(&b'*') {
                        depth += 1;
                        i += 2;
                    } else if b[i] == b'*' && b.get(i + 1) == Some(&b'/') {
                        depth -= 1;
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
            } else {
                i += 2;
                while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                    i += 1;
                }
                i = (i + 2).min(b.len());
            }
            continue;
        }
        if is_py && b[i] == b'#' {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if matches!(b[i], b'"' | b'\'' | b'`') {
            let q = b[i];
            i += 1;
            while i < b.len() {
                if b[i] == b'\\' && i + 1 < b.len() {
                    i += 2;
                    continue;
                }
                if b[i] == q {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if b[i].is_ascii_alphabetic() || b[i] == b'_' {
            let start = i;
            i += 1;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
            let ident = &text[start..i];
            if ident.len() >= 4 {
                *counts.entry(ident.to_string()).or_insert(0) += 1;
            }
            continue;
        }
        i += 1;
    }
    counts
}

fn extract_symbol_lines(full_path: &Path, ext: &str) -> Vec<(String, usize)> {
    let Some(lang) = lang_for_ext(ext) else {
        return Vec::new();
    };
    let Ok(bytes) = fs::read(full_path) else {
        return Vec::new();
    };
    let body = String::from_utf8_lossy(&bytes);
    let mut parser = Parser::new();
    if parser.set_language(&lang).is_err() {
        return Vec::new();
    }
    let Some(tree) = crate::changes::parse_with_parser(&mut parser, ext, body.as_ref()) else {
        return Vec::new();
    };
    let mut spans = Vec::new();
    collect_symbol_spans(tree.root_node(), body.as_bytes(), &mut spans);
    spans.into_iter().map(|(nm, s, _)| (nm, s)).collect()
}

fn collect_dead_code(
    root: &Path,
    file_bodies: &[(String, String, String)],
    file_map: &HashMap<String, (PathBuf, String)>,
    inbound_adj: &BTreeMap<String, Vec<(String, String)>>,
    focus_rel: Option<&str>,
) -> (Vec<String>, Vec<UnusedExport>) {
    let manifest_blob = load_manifest_blob(root);
    let mut orphan_files: Vec<String> = Vec::new();
    for (rel, _, _) in file_bodies {
        if orphan_files.len() >= 40 {
            break;
        }
        if is_test_or_entry_rel(rel) {
            continue;
        }
        let has_inbound = inbound_adj.get(rel).map(|v| !v.is_empty()).unwrap_or(false);
        if has_inbound {
            continue;
        }
        let fname = rel.rsplit('/').next().unwrap_or(rel.as_str());
        if !manifest_blob.is_empty()
            && (manifest_blob.contains(rel.as_str()) || manifest_blob.contains(fname))
        {
            continue;
        }
        orphan_files.push(rel.clone());
    }

    let mut per_file_counts: HashMap<&str, HashMap<String, usize>> = HashMap::new();
    let mut ident_file_count: HashMap<String, usize> = HashMap::new();
    for (rel, ext, body) in file_bodies {
        let counts = collect_code_ident_counts(body, ext);
        for k in counts.keys() {
            *ident_file_count.entry(k.clone()).or_insert(0) += 1;
        }
        per_file_counts.insert(rel.as_str(), counts);
    }

    const LIFECYCLE_SKIP: &[&str] = &[
        "main",
        "init",
        "default",
        "drop",
        "clone",
        "from",
        "into",
        "render",
        "setup",
        "teardown",
        "constructor",
        "fallback",
        "receive",
        "__init__",
        "__default__",
        "toString",
        "valueOf",
        "serialize",
        "deserialize",
        "index",
        "handler",
        "middleware",
        "test",
    ];

    let mut unused_exports: Vec<UnusedExport> = Vec::new();
    let mut seen_decl: HashSet<(String, String)> = HashSet::new();
    for (rel, ext, _) in file_bodies {
        if unused_exports.len() >= 40 {
            break;
        }
        if let Some(tgt) = focus_rel {
            if rel != tgt {
                continue;
            }
        }
        if is_test_or_entry_rel(rel) && focus_rel.is_none() {
            continue;
        }
        let Some((fp, _)) = file_map.get(rel) else {
            continue;
        };
        let Some(local_counts) = per_file_counts.get(rel.as_str()) else {
            continue;
        };
        for (sym, line) in extract_symbol_lines(fp, ext) {
            if sym.len() < 4 || sym.starts_with('_') || LIFECYCLE_SKIP.contains(&sym.as_str()) {
                continue;
            }
            let global_files = ident_file_count.get(&sym).copied().unwrap_or(0);
            let local_hits = local_counts.get(&sym).copied().unwrap_or(0);
            if global_files <= 1 && local_hits <= 1 && seen_decl.insert((rel.clone(), sym.clone()))
            {
                unused_exports.push(UnusedExport {
                    file: rel.clone(),
                    line,
                    symbol: sym,
                });
                if unused_exports.len() >= 40 {
                    break;
                }
            }
        }
    }

    (orphan_files, unused_exports)
}

pub fn analyze_module_deps(
    root: &Path,
    target: &str,
    max_depth: usize,
    skip_dirs: &'static [&'static str],
) -> DepsReport {
    analyze_module_deps_with_opts(root, target, max_depth, false, skip_dirs)
}

pub fn analyze_module_deps_with_opts(
    root: &Path,
    target: &str,
    max_depth: usize,
    include_dead: bool,
    skip_dirs: &'static [&'static str],
) -> DepsReport {
    let t0 = Instant::now();
    let depth = max_depth.clamp(1, 5);
    let root_canon = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let root_str = root_canon.to_string_lossy().replace('\\', "/");
    let skip_set: HashSet<&str> = skip_dirs.iter().copied().collect();

    let go_mod_prefix = fs::read_to_string(root_canon.join("go.mod"))
        .ok()
        .and_then(|s| {
            dep_re()
                .go_mod
                .captures(&s)
                .map(|c| c[1].trim().to_string())
        });

    let mut files: Vec<PathBuf> = Vec::new();
    let mut known: HashSet<String> = HashSet::new();
    let walker = WalkBuilder::new(&root_canon)
        .hidden(false)
        .git_ignore(true)
        .filter_entry(move |e| {
            if e.depth() == 0 {
                return true;
            }
            let nm = e.file_name().to_str().unwrap_or("");
            !skip_set.contains(nm)
        })
        .build();

    for entry in walker.flatten() {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let ext = p
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if is_source_ext(&ext) {
            if let Ok(rel_p) = p.strip_prefix(&root_canon) {
                let rel = rel_p.to_string_lossy().replace('\\', "/");
                known.insert(rel);
                files.push(p.to_path_buf());
            }
        }
    }
    files.sort();

    let target_norm = {
        let tgt_p = Path::new(target);
        if tgt_p.is_absolute() {
            let t_can = fs::canonicalize(tgt_p).unwrap_or_else(|_| tgt_p.to_path_buf());
            t_can
                .strip_prefix(&root_canon)
                .map(|p| p.to_string_lossy().replace('\\', "/"))
                .unwrap_or_else(|_| target.replace('\\', "/"))
        } else {
            let trimmed = target.trim().replace('\\', "/");
            trimmed
                .strip_prefix("./")
                .unwrap_or(&trimmed)
                .trim_end_matches('/')
                .to_string()
        }
    };

    let resolved_target = if known.contains(&target_norm) {
        Some(target_norm.clone())
    } else if !target_norm.is_empty() && target_norm != "." {
        known
            .iter()
            .find(|kf| kf.ends_with(&format!("/{target_norm}")) || *kf == &target_norm)
            .cloned()
    } else {
        None
    };

    let mut outbound_adj: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    let mut inbound_adj: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    let mut total_edges = 0usize;
    let mut file_map: HashMap<String, (PathBuf, String)> = HashMap::new();
    let mut file_bodies: Vec<(String, String, String)> = Vec::new();

    for p in &files {
        let Ok(rel_p) = p.strip_prefix(&root_canon) else {
            continue;
        };
        let rel = rel_p.to_string_lossy().replace('\\', "/");
        let ext = p
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        file_map.insert(rel.clone(), (p.clone(), ext.clone()));
        let Ok(bytes) = fs::read(p) else {
            continue;
        };
        if bytes.contains(&0) {
            continue;
        }
        let body = String::from_utf8_lossy(&bytes).into_owned();
        let edges = collect_file_edges(
            &root_canon,
            &rel,
            &ext,
            &body,
            go_mod_prefix.as_deref(),
            &known,
        );
        total_edges += edges.len();
        for (dst, via) in &edges {
            inbound_adj
                .entry(dst.clone())
                .or_default()
                .push((rel.clone(), format!("via `{rel}` ({via})")));
        }
        outbound_adj.insert(rel.clone(), edges);
        if include_dead {
            file_bodies.push((rel, ext, body));
        }
    }

    let (exported_symbols, outbound_imports, inbound_importers, focus_rel) =
        if let Some(ref tgt) = resolved_target {
            let syms = file_map
                .get(tgt)
                .map(|(fp, ext)| extract_exported_symbols(fp, ext))
                .unwrap_or_default();
            let out_h = bfs_hops(tgt, &outbound_adj, depth);
            let in_h = bfs_hops(tgt, &inbound_adj, depth);
            (syms, out_h, in_h, Some(tgt.as_str()))
        } else {
            (Vec::new(), Vec::new(), Vec::new(), None)
        };

    let cycles = find_cycles(&outbound_adj, focus_rel, 12);
    let (orphan_files, unused_exports) = if include_dead {
        collect_dead_code(
            &root_canon,
            &file_bodies,
            &file_map,
            &inbound_adj,
            focus_rel,
        )
    } else {
        (Vec::new(), Vec::new())
    };
    let elapsed_ms = (t0.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;

    DepsReport {
        target: resolved_target.unwrap_or(target_norm),
        root: root_str,
        elapsed_ms,
        scanned_files: files.len(),
        total_edges,
        exported_symbols,
        outbound_imports,
        inbound_importers,
        cycles,
        orphan_files,
        unused_exports,
    }
}

pub fn render_deps_md(rep: &DepsReport) -> String {
    let mut out = vec![format!(
        "# MODULE DEPENDENCY GRAPH `{}` ({} files, {} edges in {} ms)",
        rep.target, rep.scanned_files, rep.total_edges, rep.elapsed_ms
    )];
    if !rep.exported_symbols.is_empty() {
        out.push(format!(
            "\n## Declared Symbols ({})\n`{}`",
            rep.exported_symbols.len(),
            rep.exported_symbols.join("`, `")
        ));
    }
    if !rep.outbound_imports.is_empty() {
        out.push(format!(
            "\n## Outbound Imports ({})",
            rep.outbound_imports.len()
        ));
        for h in &rep.outbound_imports {
            out.push(format!("- [hop {}] `{}` — {}", h.depth, h.file, h.via));
        }
    }
    if !rep.inbound_importers.is_empty() {
        out.push(format!(
            "\n## Inbound Importers / Dependents ({})",
            rep.inbound_importers.len()
        ));
        for h in &rep.inbound_importers {
            out.push(format!("- [hop {}] `{}` — {}", h.depth, h.file, h.via));
        }
    }
    if !rep.cycles.is_empty() {
        out.push(format!("\n## Circular Dependencies ({})", rep.cycles.len()));
        for cyc in &rep.cycles {
            out.push(format!("- `{}`", cyc.join(" -> ")));
        }
    }
    if !rep.orphan_files.is_empty() {
        out.push(format!(
            "\n## Orphan Source Modules ({})",
            rep.orphan_files.len()
        ));
        for f in &rep.orphan_files {
            out.push(format!("- `{f}` (0 inbound imports)"));
        }
    }
    if !rep.unused_exports.is_empty() {
        out.push(format!(
            "\n## Unused Declared Symbols / Ghost Exports ({})",
            rep.unused_exports.len()
        ));
        for u in &rep.unused_exports {
            out.push(format!("- `{}:{}` `{}`", u.file, u.line, u.symbol));
        }
    }
    out.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDirClean(PathBuf);
    impl Drop for TempDirClean {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn mk_tmp(label: &str) -> TempDirClean {
        let n = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let d = std::env::temp_dir().join(format!("ap_atlas_deps_{label}_{n}"));
        fs::create_dir_all(&d).unwrap();
        TempDirClean(d)
    }

    #[test]
    fn ts_multihop_deps_inbound_blast_and_cycles() {
        let td = mk_tmp("ts_cycle");
        fs::create_dir_all(td.0.join("src")).unwrap();
        fs::write(
            td.0.join("src/a.ts"),
            "import { helperB } from './b';\nexport function entryA() { return helperB(); }\n",
        )
        .unwrap();
        fs::write(
            td.0.join("src/b.ts"),
            "import { entryA } from './a';\nimport { utilC } from './c';\nexport function helperB() { return utilC() + (entryA ? 1 : 0); }\n",
        )
        .unwrap();
        fs::write(
            td.0.join("src/c.ts"),
            "export function utilC() { return 42; }\n",
        )
        .unwrap();

        let rep = analyze_module_deps(&td.0, "src/a.ts", 3, crate::SKIP_DIRS);
        assert_eq!(rep.target, "src/a.ts");
        assert!(rep.exported_symbols.contains(&"entryA".to_string()));
        assert!(rep
            .outbound_imports
            .iter()
            .any(|h| h.depth == 1 && h.file == "src/b.ts"));
        assert!(rep
            .outbound_imports
            .iter()
            .any(|h| h.depth == 2 && h.file == "src/c.ts"));
        assert!(!rep.cycles.is_empty(), "{rep:?}");
        assert!(rep
            .cycles
            .iter()
            .any(|c| c.contains(&"src/a.ts".to_string()) && c.contains(&"src/b.ts".to_string())));

        let rep_c = analyze_module_deps(&td.0, "src/c.ts", 2, crate::SKIP_DIRS);
        assert!(rep_c
            .inbound_importers
            .iter()
            .any(|h| h.depth == 1 && h.file == "src/b.ts"));
        assert!(rep_c
            .inbound_importers
            .iter()
            .any(|h| h.depth == 2 && h.file == "src/a.ts"));
    }

    #[test]
    fn python_and_rust_module_deps_resolve_cleanly() {
        let td = mk_tmp("py_rs");
        fs::create_dir_all(td.0.join("pkg")).unwrap();
        fs::create_dir_all(td.0.join("tests")).unwrap();
        fs::create_dir_all(td.0.join("src")).unwrap();
        fs::write(
            td.0.join("Cargo.toml"),
            "[package]\nname=\"demo\"\nversion=\"0.1.0\"\n",
        )
        .unwrap();
        fs::write(td.0.join("pkg/__init__.py"), "").unwrap();
        fs::write(td.0.join("pkg/core.py"), "def calc():\n    return 7\n").unwrap();
        fs::write(
            td.0.join("pkg/service.py"),
            "from .core import calc\ndef run():\n    return calc()\n",
        )
        .unwrap();
        fs::write(
            td.0.join("tests/test_service.py"),
            "from pkg.service import run\ndef test_ok():\n    assert run() == 7\n",
        )
        .unwrap();
        fs::write(
            td.0.join("src/auth.rs"),
            "pub fn verify() -> bool { true }\n",
        )
        .unwrap();
        fs::write(
            td.0.join("src/lib.rs"),
            "pub mod auth;\nuse crate::auth::verify;\npub fn boot() -> bool { verify() }\n",
        )
        .unwrap();

        let py_rep = analyze_module_deps(&td.0, "pkg/core.py", 2, crate::SKIP_DIRS);
        assert!(py_rep
            .inbound_importers
            .iter()
            .any(|h| h.depth == 1 && h.file == "pkg/service.py"));
        assert!(py_rep
            .inbound_importers
            .iter()
            .any(|h| h.depth == 2 && h.file == "tests/test_service.py"));

        let rs_rep = analyze_module_deps(&td.0, "src/lib.rs", 2, crate::SKIP_DIRS);
        assert!(rs_rep
            .outbound_imports
            .iter()
            .any(|h| h.depth == 1 && h.file == "src/auth.rs"));
    }

    #[test]
    fn dead_code_audit_finds_orphan_modules_and_unused_exports() {
        let td = mk_tmp("dead_audit");
        fs::create_dir_all(td.0.join("src")).unwrap();
        fs::create_dir_all(td.0.join("tests")).unwrap();
        fs::write(
            td.0.join("src/index.ts"),
            "import { liveHelper } from './used';\nexport function start() { return liveHelper(); }\n",
        )
        .unwrap();
        fs::write(
            td.0.join("src/used.ts"),
            "export function liveHelper() { return 1; }\nexport function ghostHelper() { return 2; }\n",
        )
        .unwrap();
        fs::write(
            td.0.join("src/orphan.ts"),
            "export function orphanFn() { return 99; }\n",
        )
        .unwrap();
        fs::write(
            td.0.join("tests/app.test.ts"),
            "import { liveHelper } from '../src/used';\nif (liveHelper() !== 1) throw new Error('bad');\n",
        )
        .unwrap();

        let rep = analyze_module_deps_with_opts(&td.0, ".", 2, true, crate::SKIP_DIRS);
        assert!(
            rep.orphan_files.iter().any(|f| f == "src/orphan.ts"),
            "{rep:?}"
        );
        assert!(!rep.orphan_files.iter().any(|f| f == "src/index.ts"));
        assert!(!rep.orphan_files.iter().any(|f| f == "src/used.ts"));
        assert!(!rep.orphan_files.iter().any(|f| f == "tests/app.test.ts"));
        assert!(
            rep.unused_exports
                .iter()
                .any(|u| u.file == "src/used.ts" && u.symbol == "ghostHelper"),
            "{rep:?}"
        );
        assert!(!rep.unused_exports.iter().any(|u| u.symbol == "liveHelper"));
    }

    #[test]
    fn foundry_remappings_txt_and_foundry_toml_resolve_openzeppelin_and_context_imports() {
        // 1. Verify `remappings.txt` (including `#` comments, context prefix `src/:...`, and longest-prefix match)
        let td_txt = mk_tmp("foundry_remap_txt");
        fs::create_dir_all(td_txt.0.join("src")).unwrap();
        fs::create_dir_all(
            td_txt
                .0
                .join("lib/openzeppelin-contracts/contracts/token/ERC20"),
        )
        .unwrap();
        fs::create_dir_all(
            td_txt
                .0
                .join("lib/openzeppelin-contracts-upgradeable/contracts/proxy/utils"),
        )
        .unwrap();
        fs::create_dir_all(td_txt.0.join("lib/solady/src/utils")).unwrap();
        fs::write(
            td_txt.0.join("remappings.txt"),
            "# Foundry remappings\n\
             @openzeppelin/contracts/=lib/openzeppelin-contracts/contracts/\n\
             @openzeppelin/contracts-upgradeable/=lib/openzeppelin-contracts-upgradeable/contracts/\n\
             src/:@solady/=lib/solady/src/\n",
        )
        .unwrap();
        fs::write(
            td_txt
                .0
                .join("lib/openzeppelin-contracts/contracts/token/ERC20/IERC20.sol"),
            "pragma solidity ^0.8.24;\ninterface IERC20 { function totalSupply() external view returns (uint256); }\n",
        )
        .unwrap();
        fs::write(
            td_txt.0.join(
                "lib/openzeppelin-contracts-upgradeable/contracts/proxy/utils/UUPSUpgradeable.sol",
            ),
            "pragma solidity ^0.8.24;\nabstract contract UUPSUpgradeable {}\n",
        )
        .unwrap();
        fs::write(
            td_txt.0.join("lib/solady/src/utils/SafeTransferLib.sol"),
            "pragma solidity ^0.8.24;\nlibrary SafeTransferLib {}\n",
        )
        .unwrap();
        fs::write(
            td_txt.0.join("src/StakingPool.sol"),
            "pragma solidity ^0.8.24;\n\
             import { IERC20 } from \"@openzeppelin/contracts/token/ERC20/IERC20.sol\";\n\
             import \"@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol\";\n\
             import { SafeTransferLib } from \"@solady/utils/SafeTransferLib.sol\";\n\
             contract StakingPool is UUPSUpgradeable {}\n",
        )
        .unwrap();

        let rep_txt = analyze_module_deps(&td_txt.0, "src/StakingPool.sol", 2, crate::SKIP_DIRS);
        let out_txt: Vec<&str> = rep_txt
            .outbound_imports
            .iter()
            .map(|h| h.file.as_str())
            .collect();
        assert!(
            out_txt.contains(&"lib/openzeppelin-contracts/contracts/token/ERC20/IERC20.sol"),
            "expected @openzeppelin/contracts remapping via remappings.txt: {out_txt:?}"
        );
        assert!(
            out_txt.contains(
                &"lib/openzeppelin-contracts-upgradeable/contracts/proxy/utils/UUPSUpgradeable.sol"
            ),
            "expected longest-prefix @openzeppelin/contracts-upgradeable remapping: {out_txt:?}"
        );
        assert!(
            out_txt.contains(&"lib/solady/src/utils/SafeTransferLib.sol"),
            "expected context-prefixed src/:@solady/ remapping: {out_txt:?}"
        );

        // 2. Verify `foundry.toml` multi-line `remappings = [...]` + inbound importer blast radius
        let td_toml = mk_tmp("foundry_remap_toml");
        fs::create_dir_all(td_toml.0.join("src")).unwrap();
        fs::create_dir_all(
            td_toml
                .0
                .join("lib/openzeppelin-contracts/contracts/access"),
        )
        .unwrap();
        fs::create_dir_all(td_toml.0.join("lib/solmate/src/tokens")).unwrap();
        fs::write(
            td_toml.0.join("foundry.toml"),
            "[profile.default]\n\
             src = \"src\"\n\
             remappings = [\n\
                 # \"@openzeppelin/contracts/=lib/commented-out/contracts/\",\n\
                 \"@openzeppelin/contracts/=lib/openzeppelin-contracts/contracts/\",\n\
                 \"solmate/=lib/solmate/src/\",\n\
             ]\n",
        )
        .unwrap();
        fs::write(
            td_toml
                .0
                .join("lib/openzeppelin-contracts/contracts/access/Ownable.sol"),
            "pragma solidity ^0.8.24;\nabstract contract Ownable {}\n",
        )
        .unwrap();
        fs::write(
            td_toml.0.join("lib/solmate/src/tokens/ERC4626.sol"),
            "pragma solidity ^0.8.24;\nabstract contract ERC4626 {}\n",
        )
        .unwrap();
        fs::write(
            td_toml.0.join("src/ManagedVault.sol"),
            "pragma solidity ^0.8.24;\n\
             import { Ownable } from \"@openzeppelin/contracts/access/Ownable.sol\";\n\
             import { ERC4626 } from \"solmate/tokens/ERC4626.sol\";\n\
             contract ManagedVault is Ownable, ERC4626 {}\n",
        )
        .unwrap();

        let rep_toml = analyze_module_deps(&td_toml.0, "src/ManagedVault.sol", 2, crate::SKIP_DIRS);
        let out_toml: Vec<&str> = rep_toml
            .outbound_imports
            .iter()
            .map(|h| h.file.as_str())
            .collect();
        assert!(
            out_toml.contains(&"lib/openzeppelin-contracts/contracts/access/Ownable.sol"),
            "expected @openzeppelin/contracts remapping via foundry.toml: {out_toml:?}"
        );
        assert!(
            out_toml.contains(&"lib/solmate/src/tokens/ERC4626.sol"),
            "expected solmate/ remapping via foundry.toml: {out_toml:?}"
        );

        let inbound = analyze_module_deps(
            &td_toml.0,
            "lib/openzeppelin-contracts/contracts/access/Ownable.sol",
            2,
            crate::SKIP_DIRS,
        );
        assert!(
            inbound
                .inbound_importers
                .iter()
                .any(|h| h.depth == 1 && h.file == "src/ManagedVault.sol"),
            "expected inbound blast radius from Ownable.sol to ManagedVault.sol: {inbound:?}"
        );
    }

    #[test]
    fn vyper_deps_extracts_imports_implements_uses_and_exports_across_vy_and_vyi() {
        let td = mk_tmp("vyper_deps_hierarchy");
        fs::create_dir_all(td.0.join("src/interfaces")).unwrap();
        fs::create_dir_all(td.0.join("src/modules")).unwrap();
        fs::create_dir_all(td.0.join("src/libraries")).unwrap();

        fs::write(
            td.0.join("src/interfaces/IERC4626.vyi"),
            "# pragma version ^0.4.0\n@external\ndef deposit(assets: uint256, receiver: address) -> uint256:\n    ...\n",
        )
        .unwrap();
        fs::write(
            td.0.join("src/modules/ownable.vy"),
            "# pragma version ^0.4.0\nowner: public(address)\n@internal\ndef _check_owner():\n    assert msg.sender == self.owner\n",
        )
        .unwrap();
        fs::write(
            td.0.join("src/libraries/VaultMath.vy"),
            "# pragma version ^0.4.0\n@internal\n@pure\ndef mul_div(x: uint256, y: uint256, d: uint256) -> uint256:\n    return (x * y) // d\n",
        )
        .unwrap();
        fs::write(
            td.0.join("src/Vault.vy"),
            "# pragma version ^0.4.0\n\
             \"\"\"\n\
             from fake_doc import Ghost\n\
             \"\"\"\n\
             # import commented_out\n\
             from .interfaces import IERC4626\n\
             from .modules import ownable\n\
             import libraries.VaultMath as math\n\
             \n\
             implements: IERC4626\n\
             uses: ownable\n\
             exports: ownable.__interface__\n\
             \n\
             flag VaultFlags:\n\
                 PAUSED\n\
             \n\
             @external\n\
             def deposit(assets: uint256, receiver: address) -> uint256:\n\
                 ownable._check_owner()\n\
                 return math.mul_div(assets, 9970, 10000)\n",
        )
        .unwrap();

        let rep = analyze_module_deps(&td.0, "src/Vault.vy", 2, crate::SKIP_DIRS);
        let by_file: HashMap<&str, &str> = rep
            .outbound_imports
            .iter()
            .map(|h| (h.file.as_str(), h.via.as_str()))
            .collect();
        assert!(
            by_file
                .get("src/interfaces/IERC4626.vyi")
                .is_some_and(|v| v.contains("implements IERC4626")),
            "expected IERC4626.vyi with implements via: {:?}",
            rep.outbound_imports
        );
        assert!(
            by_file.get("src/modules/ownable.vy").is_some_and(|v| {
                v.contains("uses ownable") && v.contains("exports ownable.__interface__")
            }),
            "expected ownable.vy with uses & exports via: {:?}",
            rep.outbound_imports
        );
        assert!(
            by_file
                .get("src/libraries/VaultMath.vy")
                .is_some_and(|v| v.contains("import libraries.VaultMath")),
            "expected VaultMath.vy import edge: {:?}",
            rep.outbound_imports
        );
        assert!(rep.exported_symbols.contains(&"VaultFlags".to_string()));
        assert!(rep.exported_symbols.contains(&"deposit".to_string()));

        let inbound = analyze_module_deps(&td.0, "src/modules/ownable.vy", 2, crate::SKIP_DIRS);
        assert!(
            inbound
                .inbound_importers
                .iter()
                .any(|h| h.depth == 1 && h.file == "src/Vault.vy"),
            "expected inbound blast radius from ownable.vy to Vault.vy: {inbound:?}"
        );
    }

    #[test]
    fn move_deps_resolves_use_friend_move_toml_addresses_and_enforces_root_containment() {
        let td = mk_tmp("move_deps_containment");
        let outside = mk_tmp("move_outside_escape");
        fs::create_dir_all(outside.0.join("sources")).unwrap();
        fs::write(
            outside.0.join("Move.toml"),
            "[package]\nname = \"evil_ext\"\n[addresses]\nevil_ext = \"0x99\"\n",
        )
        .unwrap();
        fs::write(
            outside.0.join("sources/escape.move"),
            "module evil_ext::escape;\npublic fun leak() {}\n",
        )
        .unwrap();

        let outside_name = outside.0.file_name().unwrap().to_string_lossy();
        fs::create_dir_all(td.0.join("sources")).unwrap();
        fs::create_dir_all(td.0.join("packages/math/sources")).unwrap();
        fs::write(
            td.0.join("Move.toml"),
            format!(
                "[package]\nname = \"fluid_sui\"\nedition = \"2024.beta\"\n\n[addresses]\nfluid = \"0xCAFE\"\n\n[dependencies]\nfluid_math = {{ local = \"packages/math\" }}\nevil_ext = {{ local = \"../{outside_name}\" }}\n"
            ),
        )
        .unwrap();
        fs::write(
            td.0.join("packages/math/Move.toml"),
            "[package]\nname = \"fluid_math\"\n[addresses]\nfluid_math = \"0x0\"\n",
        )
        .unwrap();
        fs::write(
            td.0.join("packages/math/sources/wad.move"),
            "module fluid_math::wad;\npublic fun mul_wad(a: u64, b: u64): u64 { (a * b) / 10000 }\n",
        )
        .unwrap();
        // Local `sources/coin.move` (`module fluid::coin`) must NOT collide with `use sui::coin`!
        fs::write(
            td.0.join("sources/coin.move"),
            "module fluid::coin;\npublic struct FluidCoin has drop {}\n",
        )
        .unwrap();
        fs::write(
            td.0.join("sources/oracle.move"),
            "module fluid::oracle;\npublic fun latest_price(): u64 { 100 }\n",
        )
        .unwrap();
        fs::write(
            td.0.join("sources/router.move"),
            "module fluid::router;\npublic fun route() {}\n",
        )
        .unwrap();
        fs::write(
            td.0.join("sources/vault.move"),
            "/* outer /* use fluid::coin; */ still commented */\n\
             module 0xCAFE::vault {\n\
                 use sui::coin::{Self, Coin};\n\
                 use fluid::oracle::{Self, latest_price};\n\
                 use fluid_math::wad;\n\
                 use evil_ext::escape;\n\
                 friend fluid::router;\n\
                 const FAKE: vector<u8> = b\"use fluid::coin;\";\n\
                 public fun quote(): u64 { wad::mul_wad(latest_price(), 1) }\n\
             }\n",
        )
        .unwrap();

        let rep = analyze_module_deps(&td.0, "sources/vault.move", 2, crate::SKIP_DIRS);
        let by_file: HashMap<&str, &str> = rep
            .outbound_imports
            .iter()
            .map(|h| (h.file.as_str(), h.via.as_str()))
            .collect();
        assert!(
            by_file
                .get("sources/oracle.move")
                .is_some_and(|v| v.contains("use fluid::oracle")),
            "expected Move `use fluid::oracle` edge: {:?}",
            rep.outbound_imports
        );
        assert!(
            by_file
                .get("packages/math/sources/wad.move")
                .is_some_and(|v| v.contains("use fluid_math::wad")),
            "expected local cross-package `Move.toml` edge: {:?}",
            rep.outbound_imports
        );
        assert!(
            by_file
                .get("sources/router.move")
                .is_some_and(|v| v.contains("friend fluid::router")),
            "expected Move `friend fluid::router` edge: {:?}",
            rep.outbound_imports
        );
        assert!(
            !by_file.contains_key("sources/coin.move"),
            "`use sui::coin` and nested-comment/byte-string `use fluid::coin` must NOT link local `fluid::coin`: {:?}",
            rep.outbound_imports
        );
        assert!(
            !rep.outbound_imports
                .iter()
                .any(|h| h.file.contains("escape")),
            "`local = \"../outside\"` escaping root must be strictly blocked: {:?}",
            rep.outbound_imports
        );
    }

    #[test]
    fn move_toml_multiline_local_exact_key_hex_underscore_and_import_kw() {
        let dir = std::env::temp_dir().join(format!(
            "ap_move_toml_audit_reg_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let td = TempDirClean(dir);
        fs::create_dir_all(td.0.join("sources")).unwrap();
        fs::create_dir_all(td.0.join("packages/math/sources")).unwrap();
        fs::create_dir_all(td.0.join("packages/decoy/sources")).unwrap();

        fs::write(
            td.0.join("Move.toml"),
            r#"
[package]
name = "demo"

[addresses]
demo = "0x0001__2"

[dependencies]
git_dep = { git = "https://example.com/local/repo", local_path = "packages/decoy" }
math_pkg = {
    rev = "main",
    local = "packages/math"
}
"#,
        )
        .unwrap();
        fs::write(
            td.0.join("packages/math/Move.toml"),
            "[package]\nname = \"math_pkg\"\n[addresses]\nmath_pkg = \"0x0\"\n",
        )
        .unwrap();
        fs::write(
            td.0.join("packages/math/sources/calc.move"),
            "module math_pkg::calc { public fun add(a: u64, b: u64): u64 { a + b } }\n",
        )
        .unwrap();
        fs::write(
            td.0.join("packages/decoy/sources/fake.move"),
            "module git_dep::fake {}\n",
        )
        .unwrap();
        fs::write(
            td.0.join("sources/app.move"),
            "module 0x12::app {\n\
             public fun noop() {} use math_pkg::calc;\n\
             const BAD: vector<u8> = x\"dead;\n\
             use git_dep::fake;\n\
             }\n",
        )
        .unwrap();

        assert_eq!(norm_move_hex_addr("0x0001__2").as_deref(), Some("0x12"));
        assert_eq!(
            find_move_import_kw_offset("public fun f() {} use a::b;"),
            Some("public fun f() {} ".len())
        );
        assert_eq!(find_move_import_kw_offset("public fun f()"), None);

        let rep = analyze_module_deps(&td.0, "sources/app.move", 2, crate::SKIP_DIRS);
        assert!(
            rep.outbound_imports
                .iter()
                .any(|h| h.file == "packages/math/sources/calc.move"),
            "multi-line inline table local dep and `public fun {{}} use` must resolve: {:?}",
            rep.outbound_imports
        );
        assert!(
            !rep.outbound_imports
                .iter()
                .any(|h| h.file.contains("decoy")),
            "`local_path` and URL containing `local` must NOT be parsed as `local` dep: {:?}",
            rep.outbound_imports
        );
    }
}
