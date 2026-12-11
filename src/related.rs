//! Single-call code discovery: imports, importers, tests and git co-change for a file or symbol.
//! Clean-room implementation built on `workspace_cache` + `ignore`.

use ignore::{WalkBuilder, WalkState};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const RELATED_MAX_BYTES: usize = 8_800;
const SRC_EXTS: &[&str] = &[
    "rs", "py", "js", "jsx", "ts", "tsx", "mjs", "cjs", "go", "c", "h", "cc", "cpp", "hpp", "java",
    "kt", "cs", "rb", "php", "sol", "swift",
];
const SKIP_DIRS: &[&str] = &[".git", "target", "node_modules", "dist", ".sieve"];

#[derive(Debug, Default, Clone)]
pub struct RelatedReport {
    pub target: String,
    pub imports: Vec<String>,
    pub importers: Vec<(String, u32)>,
    pub tests: Vec<String>,
    pub cochange: Vec<(String, u32)>,
    pub cochange_note: String,
}

fn rel_str(root: &Path, p: &Path) -> String {
    let mut clean = PathBuf::new();
    for c in p.components() {
        match c {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                clean.pop();
            }
            o => clean.push(o.as_os_str()),
        }
    }
    clean
        .strip_prefix(root)
        .unwrap_or(&clean)
        .to_string_lossy()
        .replace('\\', "/")
}

fn ext_of(p: &Path) -> String {
    p.extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
}

fn is_src(p: &Path) -> bool {
    SRC_EXTS.contains(&ext_of(p).as_str())
}

fn walk_sources(root: &Path) -> Vec<PathBuf> {
    let out = Mutex::new(Vec::new());
    WalkBuilder::new(root)
        .follow_links(false)
        .filter_entry(|e| {
            let n = e.file_name().to_string_lossy();
            !(e.file_type().map(|t| t.is_dir()).unwrap_or(false) && SKIP_DIRS.contains(&&*n))
        })
        .build_parallel()
        .run(|| {
            Box::new(|r| {
                if let Ok(e) = r {
                    if e.file_type().map(|t| t.is_file()).unwrap_or(false) && is_src(e.path()) {
                        if let Ok(mut v) = out.lock() {
                            v.push(e.path().to_path_buf());
                        }
                    }
                }
                WalkState::Continue
            })
        });
    let mut v = out.into_inner().unwrap_or_default();
    v.sort();
    v
}

fn read_text(p: &Path) -> Option<String> {
    let b = crate::workspace_cache::read_cached_bytes(p).ok()?;
    Some(String::from_utf8_lossy(&b).into_owned())
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Whole-word occurrences of `word` in `line` (byte offsets, UTF-8 safe).
fn word_hits(line: &str, word: &str) -> Vec<usize> {
    if word.is_empty() {
        return Vec::new();
    }
    let lb = line.as_bytes();
    let mut out = Vec::new();
    for (s, _) in line.match_indices(word) {
        let e = s + word.len();
        let before_ok = s == 0 || !is_word_byte(lb[s - 1]);
        let after_ok = e >= lb.len() || !is_word_byte(lb[e]);
        if before_ok && after_ok {
            out.push(s);
        }
    }
    out
}

fn is_import_line(line: &str) -> bool {
    let t = line.trim_start();
    t.starts_with("use ")
        || t.starts_with("pub use ")
        || t.starts_with("pub(crate) use ")
        || t.starts_with("mod ")
        || t.starts_with("pub mod ")
        || t.starts_with("import ")
        || t.starts_with("from ")
        || t.starts_with("#include")
        || t.starts_with("export ") && t.contains(" from ")
        || t.contains("require(")
        || t.contains("import(")
        || t.starts_with("extern crate ")
}

/// Module specifiers referenced by import-like lines.
fn parse_specs(text: &str, ext: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let t = line.trim();
        match ext {
            "rs" => {
                let t2 = t
                    .strip_prefix("pub(crate) ")
                    .or_else(|| t.strip_prefix("pub "))
                    .unwrap_or(t);
                if let Some(r) = t2.strip_prefix("use ") {
                    out.push(format!("use:{}", r.trim_end_matches(';').trim()));
                } else if let Some(r) = t2.strip_prefix("mod ") {
                    if r.trim_end().ends_with(';') {
                        out.push(format!("mod:{}", r.trim_end_matches(';').trim()));
                    }
                }
            }
            "py" => {
                if let Some(r) = t.strip_prefix("from ") {
                    if let Some(m) = r.split_whitespace().next() {
                        out.push(format!("py:{m}"));
                    }
                } else if let Some(r) = t.strip_prefix("import ") {
                    for m in r.split(',') {
                        if let Some(n) = m.split_whitespace().next() {
                            out.push(format!("py:{n}"));
                        }
                    }
                }
            }
            "c" | "h" | "cc" | "cpp" | "hpp" => {
                if let Some(r) = t.strip_prefix("#include") {
                    let r = r.trim();
                    if let Some(s) = r.strip_prefix('"') {
                        if let Some(e) = s.find('"') {
                            out.push(format!("path:{}", &s[..e]));
                        }
                    }
                }
            }
            _ => {
                if is_import_line(t) || t.contains("require(") || t.contains(" from ") {
                    for q in ['\'', '"', '`'] {
                        let parts: Vec<&str> = t.split(q).collect();
                        if parts.len() >= 3 {
                            out.push(format!("path:{}", parts[1]));
                            break;
                        }
                    }
                }
            }
        }
    }
    out
}

fn try_file(root: &Path, base: &Path, out: &mut BTreeSet<String>) {
    const EXTS: &[&str] = &[
        "", ".rs", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".py", ".go", ".h",
    ];
    for e in EXTS {
        let mut s = base.as_os_str().to_os_string();
        s.push(e);
        let p = PathBuf::from(s);
        if p.is_file() && is_src(&p) {
            out.insert(rel_str(root, &p));
            return;
        }
    }
    for idx in ["mod.rs", "index.ts", "index.tsx", "index.js", "__init__.py"] {
        let p = base.join(idx);
        if p.is_file() {
            out.insert(rel_str(root, &p));
            return;
        }
    }
}

fn resolve_imports(root: &Path, file: &Path, text: &str) -> Vec<String> {
    let ext = ext_of(file);
    let dir = file.parent().unwrap_or(root);
    let mut found = BTreeSet::new();
    for spec in parse_specs(text, &ext) {
        let (kind, body) = spec.split_once(':').unwrap_or(("", &spec));
        match kind {
            "mod" => {
                let name = body.trim();
                let stem = file.file_stem().and_then(|s| s.to_str()).unwrap_or("");
                let base = if matches!(stem, "mod" | "lib" | "main") {
                    dir.to_path_buf()
                } else {
                    dir.join(stem)
                };
                try_file(root, &base.join(name), &mut found);
            }
            "use" => {
                let mut segs: Vec<&str> = body
                    .split(|c: char| !(c.is_alphanumeric() || c == '_' || c == ':'))
                    .next()
                    .unwrap_or("")
                    .split("::")
                    .filter(|s| !s.is_empty())
                    .collect();
                if segs
                    .first()
                    .map(|s| matches!(*s, "crate" | "self" | "super"))
                    == Some(true)
                {
                    let first = segs.remove(0);
                    let mut base = if first == "crate" {
                        let mut r = root.join("src");
                        // nearest enclosing crate src/
                        for a in file.ancestors() {
                            if a.file_name().map(|n| n == "src").unwrap_or(false) {
                                r = a.to_path_buf();
                                break;
                            }
                        }
                        r
                    } else if first == "super" {
                        dir.parent().unwrap_or(dir).to_path_buf()
                    } else {
                        dir.to_path_buf()
                    };
                    while segs.first() == Some(&"super") {
                        segs.remove(0);
                        base = base.parent().unwrap_or(&base).to_path_buf();
                    }
                    while !segs.is_empty() {
                        let cand = segs.iter().fold(base.clone(), |a, s| a.join(s));
                        let before = found.len();
                        try_file(root, &cand, &mut found);
                        if found.len() > before {
                            break;
                        }
                        segs.pop();
                    }
                }
            }
            "py" => {
                let rel = body.trim_start_matches('.').replace('.', "/");
                let base = if body.starts_with('.') {
                    dir.to_path_buf()
                } else {
                    root.to_path_buf()
                };
                try_file(root, &base.join(&rel), &mut found);
            }
            _ => {
                let b = body.trim();
                if b.starts_with('.')
                    || ext == "c"
                    || ext == "h"
                    || ext == "cpp"
                    || ext == "hpp"
                    || ext == "cc"
                {
                    try_file(root, &dir.join(b), &mut found);
                    try_file(root, &root.join(b), &mut found);
                    try_file(root, &root.join("include").join(b), &mut found);
                } else if b.contains('/') {
                    try_file(root, &root.join(b), &mut found);
                }
            }
        }
    }
    found.remove(&rel_str(root, file));
    found.into_iter().collect()
}

fn def_line(line: &str, name: &str) -> bool {
    const KW: &[&str] = &[
        "fn",
        "struct",
        "enum",
        "trait",
        "class",
        "def",
        "function",
        "interface",
        "type",
        "const",
        "func",
    ];
    let toks: Vec<&str> = line
        .split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .filter(|s| !s.is_empty())
        .collect();
    toks.windows(2).any(|w| KW.contains(&w[0]) && w[1] == name)
}

fn resolve_target(
    root: &Path,
    files: &[PathBuf],
    target: &str,
) -> Result<(PathBuf, String), String> {
    let t = target.trim();
    if t.is_empty() {
        return Err("related: empty target".into());
    }
    for cand in [root.join(t), PathBuf::from(t)] {
        if cand.is_file() {
            let name = stem_term(&cand);
            return Ok((cand, name));
        }
    }
    for f in files {
        if let Some(text) = read_text(f) {
            if text.lines().any(|l| def_line(l, t)) {
                return Ok((f.clone(), t.to_string()));
            }
        }
    }
    Err(format!(
        "related: `{t}` is neither a file nor a known symbol under the root"
    ))
}

fn stem_term(p: &Path) -> String {
    let stem = p
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_string();
    if matches!(stem.as_str(), "mod" | "index" | "lib" | "main" | "__init__") {
        if let Some(d) = p
            .parent()
            .and_then(|d| d.file_name())
            .and_then(|n| n.to_str())
        {
            return d.to_string();
        }
    }
    stem
}

fn is_test_name(rel: &str, stem: &str) -> bool {
    let lower = rel.to_ascii_lowercase();
    let file = lower.rsplit('/').next().unwrap_or("");
    let s = stem.to_ascii_lowercase();
    let base = file.split('.').next().unwrap_or("");
    base == format!("{s}_test")
        || base == format!("test_{s}")
        || file.starts_with(&format!("{s}.test."))
        || file.starts_with(&format!("{s}.spec."))
        || ((lower.starts_with("tests/") || lower.contains("/tests/")) && base.starts_with(&s))
}

fn looks_like_test_path(rel: &str) -> bool {
    let l = rel.to_ascii_lowercase();
    let file = l.rsplit('/').next().unwrap_or("");
    l.starts_with("tests/")
        || l.contains("/tests/")
        || l.contains("/__tests__/")
        || file.contains("_test.")
        || file.starts_with("test_")
        || file.contains(".test.")
        || file.contains(".spec.")
}

fn cochange(root: &Path, rel: &str) -> (Vec<(String, u32)>, String) {
    let child = std::process::Command::new("git")
        .arg("-C")
        .arg(root)
        .args([
            "log",
            "-n",
            "60",
            "--no-merges",
            "--name-only",
            "--pretty=format:COMMIT",
            "--",
        ])
        .arg(rel)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn();
    let Ok(mut child) = child else {
        return (vec![], "git unavailable".into());
    };
    let mut stdout = child.stdout.take();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut s = String::new();
        if let Some(o) = stdout.as_mut() {
            let _ = std::io::Read::read_to_string(o, &mut s);
        }
        let _ = tx.send(s);
    });
    let t0 = Instant::now();
    let out = match rx.recv_timeout(Duration::from_millis(250)) {
        Ok(s) => s,
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            return (
                vec![],
                format!("git log timed out ({}ms)", t0.elapsed().as_millis()),
            );
        }
    };
    let _ = child.wait();
    let mut counts: BTreeMap<String, u32> = BTreeMap::new();
    let mut cur: Vec<&str> = Vec::new();
    let mut flush = |cur: &mut Vec<&str>| {
        if cur.len() <= 30 {
            for f in cur.iter() {
                if *f != rel {
                    *counts.entry((*f).to_string()).or_default() += 1;
                }
            }
        }
        cur.clear();
    };
    for line in out.lines() {
        if line == "COMMIT" {
            flush(&mut cur);
        } else if !line.trim().is_empty() {
            cur.push(line.trim());
        }
    }
    flush(&mut cur);
    let mut v: Vec<(String, u32)> = counts.into_iter().collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    v.truncate(8);
    (v, String::new())
}

pub fn run_related(root: &Path, target: &str, max_bytes: usize) -> Result<RelatedReport, String> {
    let _ = max_bytes;
    crate::workspace_cache::watch_root(root);
    let files = walk_sources(root);
    let (tfile, term) = resolve_target(root, &files, target)?;
    let trel = rel_str(root, &tfile);
    let mut rep = RelatedReport {
        target: trel.clone(),
        ..Default::default()
    };
    if let Some(text) = read_text(&tfile) {
        rep.imports = resolve_imports(root, &tfile, &text);
    }
    let by_symbol = !Path::new(target.trim()).extension().is_some() && term == target.trim();
    let stem = stem_term(&tfile);
    let mut scored: Vec<(String, u32)> = Vec::new();
    let mut tests: BTreeSet<String> = BTreeSet::new();
    for f in &files {
        if f == &tfile {
            continue;
        }
        let rel = rel_str(root, f);
        if is_test_name(&rel, &stem) {
            tests.insert(rel.clone());
        }
        let Some(text) = read_text(f) else { continue };
        if !text.contains(&term) {
            continue;
        }
        let mut best = 0u32;
        let mut hits = 0u32;
        for line in text.lines() {
            if !line.contains(&term) {
                continue;
            }
            let w = word_hits(line, &term);
            if w.is_empty() {
                continue;
            }
            hits += 1;
            let lb = line.as_bytes();
            let qualified = w.iter().any(|&s| {
                let e = s + term.len();
                let after = lb.get(e..).unwrap_or(&[]);
                after.starts_with(b"::")
                    || after.starts_with(b".")
                    || after.starts_with(b"(")
                    || (s >= 2 && &lb[s - 2..s] == b"::")
                    || (s >= 1 && lb[s - 1] == b'.')
            });
            let sc = if is_import_line(line) {
                3
            } else if qualified {
                2
            } else {
                1
            };
            best = best.max(sc);
        }
        if best > 0 && (term.len() >= 3 || best >= 3) {
            scored.push((rel.clone(), best * 100 + hits.min(99)));
        }
        let _ = by_symbol;
    }
    for (rel, s) in &scored {
        if looks_like_test_path(rel) && *s >= 100 {
            tests.insert(rel.clone());
        }
    }
    scored.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    scored.truncate(15);
    rep.importers = scored.into_iter().map(|(r, s)| (r, s / 100)).collect();
    rep.tests = tests.into_iter().take(12).collect();
    let (co, note) = cochange(root, &trel);
    rep.cochange = co;
    rep.cochange_note = note;
    Ok(rep)
}

fn clip(s: &mut String, max: usize) {
    if s.len() <= max {
        return;
    }
    let mut i = max;
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    s.truncate(i);
}

pub fn render_related_md(rep: &RelatedReport, max_bytes: usize) -> String {
    let cap = max_bytes.min(RELATED_MAX_BYTES);
    let mut s = format!("# RELATED `{}`\n", rep.target);
    s.push_str(&format!("\n## Imports ({})\n", rep.imports.len()));
    for i in &rep.imports {
        s.push_str(&format!("- {i}\n"));
    }
    s.push_str(&format!(
        "\n## Importers ({}) [3=import 2=qualified 1=ident]\n",
        rep.importers.len()
    ));
    for (p, sc) in &rep.importers {
        s.push_str(&format!("- {p} (score {sc})\n"));
    }
    s.push_str(&format!("\n## Tests ({})\n", rep.tests.len()));
    for t in &rep.tests {
        s.push_str(&format!("- {t}\n"));
    }
    s.push_str(&format!("\n## Co-change ({})\n", rep.cochange.len()));
    for (p, n) in &rep.cochange {
        s.push_str(&format!("- {p} ({n} commits)\n"));
    }
    if !rep.cochange_note.is_empty() {
        s.push_str(&format!("(note: {})\n", rep.cochange_note));
    }
    clip(&mut s, cap);
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn ws() -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "ap_rel_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(d.join("src")).unwrap();
        fs::create_dir_all(d.join("tests")).unwrap();
        fs::write(d.join("src/util.rs"), "pub fn helper_fn() {}\n").unwrap();
        fs::write(
            d.join("src/lib.rs"),
            "mod util;\npub fn run() { util::helper_fn(); }\n",
        )
        .unwrap();
        fs::write(
            d.join("src/main.rs"),
            "use crate::util::helper_fn;\nfn main() { helper_fn(); }\n",
        )
        .unwrap();
        fs::write(
            d.join("src/other.rs"),
            "// mentions util only in a comment\n",
        )
        .unwrap();
        fs::write(
            d.join("tests/util_test.rs"),
            "fn t() { util::helper_fn(); }\n",
        )
        .unwrap();
        fs::write(
            d.join("src/app.ts"),
            "import { x } from './lib2';\nimport './missing';\n",
        )
        .unwrap();
        fs::write(d.join("src/lib2.ts"), "export const x = 1;\n").unwrap();
        d
    }

    #[test]
    fn related_discovers_imports_importers_tests() {
        let d = ws();
        let rep = run_related(&d, "src/util.rs", 8800).unwrap();
        assert_eq!(rep.target, "src/util.rs");
        let imp: Vec<&str> = rep.importers.iter().map(|x| x.0.as_str()).collect();
        assert!(
            imp.contains(&"src/main.rs") && imp.contains(&"src/lib.rs"),
            "{imp:?}"
        );
        assert_eq!(
            rep.importers
                .iter()
                .find(|x| x.0 == "src/main.rs")
                .unwrap()
                .1,
            3
        );
        assert!(
            rep.tests.contains(&"tests/util_test.rs".to_string()),
            "{:?}",
            rep.tests
        );
        let md = render_related_md(&rep, 8800);
        assert!(md.len() <= 8800 && md.contains("## Importers"));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn related_resolves_outbound_imports_and_symbols() {
        let d = ws();
        let rep = run_related(&d, "src/lib.rs", 8800).unwrap();
        assert_eq!(rep.imports, vec!["src/util.rs".to_string()]);
        let rep = run_related(&d, "src/app.ts", 8800).unwrap();
        assert_eq!(rep.imports, vec!["src/lib2.ts".to_string()]);
        let rep = run_related(&d, "helper_fn", 8800).unwrap();
        assert_eq!(rep.target, "src/util.rs");
        assert!(run_related(&d, "no_such_thing_zz", 8800).is_err());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn related_render_is_utf8_safe_and_capped() {
        let rep = RelatedReport {
            target: "é".repeat(50),
            imports: (0..2000).map(|i| format!("файл{i}.rs")).collect(),
            ..Default::default()
        };
        let md = render_related_md(&rep, 8800);
        assert!(md.len() <= 8800);
        assert!(std::str::from_utf8(md.as_bytes()).is_ok());
    }

    #[test]
    fn related_unicode_prefixes_never_panic() {
        let d = ws();
        fs::write(
            d.join("src/unicode_call.rs"),
            "// 中文前缀 helper_fn 与 util\nlet x = \"é\".len(); 中::util(); /* 测 */ .util(); mod::helper_fn();\n",
        )
        .unwrap();
        assert_eq!(word_hits("中文::helper_fn() 空", "helper_fn").len(), 1);
        assert!(word_hits("中文字符", "").is_empty());
        let rep = run_related(&d, "helper_fn", 8800).unwrap();
        let imp: Vec<&str> = rep.importers.iter().map(|x| x.0.as_str()).collect();
        assert!(imp.contains(&"src/unicode_call.rs"), "{imp:?}");
        let rep_file = run_related(&d, "src/util.rs", 8800).unwrap();
        let imp_f: Vec<&str> = rep_file.importers.iter().map(|x| x.0.as_str()).collect();
        assert!(imp_f.contains(&"src/unicode_call.rs"), "{imp_f:?}");
        let _ = fs::remove_dir_all(&d);
    }
}
