//! Error-locus hydration: turn `path:line` references found in failing tool output into a
//! compact, budgeted `±2` line source excerpt so an agent can fix the error without an extra
//! read round-trip.
//!
//! Safety model:
//! * every candidate path is fenced to the canonical working directory (no `..` escape, no
//!   absolute path outside it, no symlink / junction / reparse-point hop anywhere on the way);
//! * binary files (NUL in the first 4 KiB) and files larger than 2 MiB are never rendered;
//! * all extraction regexes run on the linear-time `regex` engine over a bounded prefix;
//! * the rendered block never exceeds `min(HYDRATE_BUDGET_BYTES, remaining_budget)` bytes and is
//!   always valid UTF-8.

use regex::Regex;
use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, OnceLock};

/// First line of every hydration block (also used by callers to avoid double hydration).
pub const HYDRATE_HEADER: &str = "[ap hydrate]";
/// Maximum number of rendered error loci.
pub const MAX_LOCI: usize = 6;
/// Minimum loci kept before context lines are reduced.
pub const MIN_LOCI: usize = 2;
/// Context lines rendered before/after each error line.
pub const CONTEXT_LINES: usize = 2;
/// Per-line rendering cap (characters).
pub const MAX_LINE_CHARS: usize = 120;
/// Hard ceiling for one hydration block (bytes).
pub const HYDRATE_BUDGET_BYTES: usize = 1800;
/// Source files larger than this are never read.
pub const MAX_SOURCE_BYTES: u64 = 2 * 1024 * 1024;
/// Prefix sniffed for NUL bytes to reject binaries.
pub const BINARY_SNIFF_BYTES: usize = 4096;
/// Same-file hits at most this many lines apart are merged into one locus.
pub const MERGE_GAP_LINES: usize = 4;
/// Only this prefix of the (ANSI-stripped) output is scanned for loci.
const MAX_SCAN_BYTES: usize = 1024 * 1024;
/// Lines longer than this are skipped by the extractor.
const MAX_SCAN_LINE_BYTES: usize = 4096;
/// Upper bound on distinct `(path, line)` candidates considered.
const MAX_CANDIDATES: usize = 64;

/// Optional cached file reader (e.g. an mmap / content cache shared with the host).
pub type CachedReader<'a> = &'a dyn Fn(&Path) -> Option<Arc<[u8]>>;

fn patterns() -> &'static [Regex] {
    static PATS: OnceLock<Vec<Regex>> = OnceLock::new();
    PATS.get_or_init(|| {
        [
            // Rust / rustc / clippy: `  --> src/main.rs:12:5`
            r"^\s*-->\s+(?P<p>(?:[A-Za-z]:)?[^:\s][^:\n]*?):(?P<l>\d+):\d+",
            // Python traceback: `File "pkg/mod.py", line 7, in f`
            r#"File "(?P<p>[^"\n]+)", line (?P<l>\d+)"#,
            // TypeScript (tsc classic): `src/a.ts(12,5): error TS2322: ...`
            r"^\s*(?P<p>(?:[A-Za-z]:)?[^\s:(][^:(\n]*?)\((?P<l>\d+),\d+\):\s*(?:error|warning)",
            // TypeScript (tsc pretty): `src/a.ts:12:5 - error TS2322: ...`
            r"^\s*(?P<p>(?:[A-Za-z]:)?[^\s:][^:\n]*?):(?P<l>\d+):\d+\s+-\s+(?:error|warning)",
            // Vitest / Jest / Node frames: `❯ src/a.test.ts:12:5`, `at fn (src/a.ts:3:9)`
            r"(?:❯|›|\bat\s+(?:[^\s()]+\s+)?\(?)\s*(?:file://)?(?P<p>(?:/?[A-Za-z]:)?[^\s():]*[^\s():.]\.[A-Za-z0-9]+):(?P<l>\d+):\d+",
            // Go / GCC / Clang / Pytest: `main.go:5:2: undefined`, `a.c:3:1: error:`, `t.py:9: E`
            r"^\s*(?P<p>(?:[A-Za-z]:)?[^\s:][^:\s]*\.[A-Za-z0-9]+):(?P<l>\d+):(?:\d+:)?\s",
        ]
        .iter()
        .map(|p| Regex::new(p).expect("static hydrate regex"))
        .collect()
    })
}

/// Extract `(raw_path, line)` candidates in first-appearance order (ANSI already stripped).
pub fn extract_loci(clean: &str) -> Vec<(String, usize)> {
    let mut scan = clean;
    if scan.len() > MAX_SCAN_BYTES {
        scan = &scan[..floor_boundary(scan, MAX_SCAN_BYTES)];
    }
    let mut out: Vec<(String, usize)> = Vec::new();
    for line in scan.lines() {
        if line.len() > MAX_SCAN_LINE_BYTES {
            continue;
        }
        for re in patterns() {
            if let Some(c) = re.captures(line) {
                let (Some(p), Some(l)) = (c.name("p"), c.name("l")) else {
                    continue;
                };
                let Ok(n) = l.as_str().parse::<usize>() else {
                    continue;
                };
                let p = p.as_str().trim();
                if n == 0 || p.is_empty() {
                    break;
                }
                let item = (p.to_string(), n);
                if !out.contains(&item) {
                    out.push(item);
                }
                break;
            }
        }
        if out.len() >= MAX_CANDIDATES {
            break;
        }
    }
    out
}

/// Largest char boundary `<= idx`.
pub(crate) fn floor_boundary(s: &str, idx: usize) -> usize {
    if idx >= s.len() {
        return s.len();
    }
    let mut i = idx;
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

/// Smallest char boundary `>= idx`.
pub(crate) fn ceil_boundary(s: &str, idx: usize) -> usize {
    if idx >= s.len() {
        return s.len();
    }
    let mut i = idx;
    while i < s.len() && !s.is_char_boundary(i) {
        i += 1;
    }
    i
}

fn is_link_like(p: &Path) -> bool {
    let Ok(md) = fs::symlink_metadata(p) else {
        return true;
    };
    if md.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if md.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return true;
        }
    }
    false
}

/// Lexically normalise a relative path; `None` if `..` would climb above its root or the path
/// carries a prefix / root component.
fn normalize_relative(p: &Path) -> Option<PathBuf> {
    let mut parts: Vec<&std::ffi::OsStr> = Vec::new();
    for c in p.components() {
        match c {
            Component::Normal(s) => parts.push(s),
            Component::CurDir => {}
            Component::ParentDir => {
                parts.pop()?;
            }
            Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    if parts.is_empty() {
        return None;
    }
    Some(parts.iter().collect())
}

fn strip_verbatim(p: &Path) -> PathBuf {
    let s = p.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        return PathBuf::from(format!(r"\\{rest}"));
    }
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        return PathBuf::from(rest);
    }
    p.to_path_buf()
}

/// Fence `raw` to the canonical workspace. Returns `(canonical_path, display_rel)`.
pub fn fence_path(cwd: &Path, cwd_canon: &Path, raw: &str) -> Option<(PathBuf, String)> {
    let mut s = raw.trim().trim_matches(|c| c == '\'' || c == '"');
    if let Some(rest) = s.strip_prefix("file://") {
        s = rest;
    }
    if cfg!(windows) {
        let b = s.as_bytes();
        if b.len() > 2 && b[0] == b'/' && b[1].is_ascii_alphabetic() && b[2] == b':' {
            s = &s[1..];
        }
    }
    if s.is_empty() || s.contains('\0') {
        return None;
    }
    let p = Path::new(s);
    let rel: PathBuf = if p.is_absolute() || p.has_root() {
        let plain = strip_verbatim(cwd_canon);
        [cwd, cwd_canon, plain.as_path()]
            .iter()
            .find_map(|base| p.strip_prefix(base).ok().map(Path::to_path_buf))?
    } else {
        p.to_path_buf()
    };
    let rel = normalize_relative(&rel)?;
    // Walk every component from the workspace root: no symlink / junction hop allowed.
    let mut cur = cwd_canon.to_path_buf();
    for c in rel.components() {
        cur.push(c);
        if is_link_like(&cur) {
            return None;
        }
    }
    let canon = fs::canonicalize(&cur).ok()?;
    if !canon.starts_with(cwd_canon) || !canon.is_file() {
        return None;
    }
    let display = rel.to_string_lossy().replace('\\', "/");
    Some((canon, display))
}

fn read_source(path: &Path, cached_reader: Option<CachedReader<'_>>) -> Option<String> {
    let bytes: Vec<u8> = match cached_reader.and_then(|r| r(path)) {
        Some(arc) => {
            if arc.len() as u64 > MAX_SOURCE_BYTES {
                return None;
            }
            arc.to_vec()
        }
        None => {
            let md = fs::metadata(path).ok()?;
            if !md.is_file() || md.len() > MAX_SOURCE_BYTES {
                return None;
            }
            let mut buf = Vec::with_capacity(md.len() as usize);
            fs::File::open(path)
                .ok()?
                .take(MAX_SOURCE_BYTES + 1)
                .read_to_end(&mut buf)
                .ok()?;
            if buf.len() as u64 > MAX_SOURCE_BYTES {
                return None;
            }
            buf
        }
    };
    let sniff = &bytes[..bytes.len().min(BINARY_SNIFF_BYTES)];
    if sniff.contains(&0) {
        return None;
    }
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

struct Locus {
    file: usize,
    lines: Vec<usize>,
}

struct SourceFile {
    display: String,
    lines: Vec<String>,
}

fn clip_line(s: &str) -> String {
    let s = s.trim_end_matches('\r');
    let tab = |c: char| if c == '\t' { ' ' } else { c };
    if s.chars().count() <= MAX_LINE_CHARS {
        return s.chars().map(tab).collect();
    }
    let mut out: String = s.chars().take(MAX_LINE_CHARS - 1).map(tab).collect();
    out.push('…');
    out
}

fn render_locus(src: &SourceFile, loc: &Locus, ctx: usize) -> String {
    let first = *loc.lines.iter().min().unwrap_or(&1);
    let last = *loc.lines.iter().max().unwrap_or(&first);
    let lo = first.saturating_sub(ctx).max(1);
    let hi = (last + ctx).min(src.lines.len());
    let mut out = format!("── {}:{} ──\n", src.display, first);
    for n in lo..=hi {
        let mark = if loc.lines.contains(&n) { '>' } else { ' ' };
        out.push_str(&format!(
            "{mark}{n:>5} | {}\n",
            clip_line(&src.lines[n - 1])
        ));
    }
    out
}

/// Hydrate error loci found in `raw` with `±2` lines of source context.
///
/// Returns `None` when no fenced, readable locus exists or nothing fits the budget
/// (`min(HYDRATE_BUDGET_BYTES, remaining_budget)`).
pub fn hydrate_errors(
    raw: &str,
    cwd: &Path,
    remaining_budget: usize,
    cached_reader: Option<CachedReader<'_>>,
) -> Option<String> {
    let budget = remaining_budget.min(HYDRATE_BUDGET_BYTES);
    if budget < 64 || raw.is_empty() {
        return None;
    }
    let clean = crate::strip_ansi(raw);
    let cands = extract_loci(&clean);
    if cands.is_empty() {
        return None;
    }
    let cwd_canon = fs::canonicalize(cwd).ok()?;
    let mut files: Vec<SourceFile> = Vec::new();
    let mut by_canon: HashMap<PathBuf, Option<usize>> = HashMap::new();
    let mut seen: Vec<(usize, usize)> = Vec::new();
    let mut loci: Vec<Locus> = Vec::new();
    for (p, line) in cands {
        let Some((canon, display)) = fence_path(cwd, &cwd_canon, &p) else {
            continue;
        };
        let idx = match by_canon.get(&canon) {
            Some(v) => *v,
            None => {
                let v = read_source(&canon, cached_reader).map(|text| {
                    files.push(SourceFile {
                        display,
                        lines: text.lines().map(str::to_string).collect(),
                    });
                    files.len() - 1
                });
                by_canon.insert(canon, v);
                v
            }
        };
        let Some(fi) = idx else { continue };
        if line > files[fi].lines.len() || seen.contains(&(fi, line)) {
            continue;
        }
        seen.push((fi, line));
        if let Some(l) = loci
            .iter_mut()
            .find(|l| l.file == fi && l.lines.iter().any(|&x| x.abs_diff(line) <= MERGE_GAP_LINES))
        {
            l.lines.push(line);
            continue;
        }
        if loci.len() < MAX_LOCI {
            loci.push(Locus {
                file: fi,
                lines: vec![line],
            });
        }
    }
    if loci.is_empty() {
        return None;
    }
    let plans: [(usize, usize); 7] = [
        (MAX_LOCI, CONTEXT_LINES),
        (5, CONTEXT_LINES),
        (4, CONTEXT_LINES),
        (3, CONTEXT_LINES),
        (MIN_LOCI, CONTEXT_LINES),
        (MIN_LOCI, 1),
        (1, 1),
    ];
    for (n, ctx) in plans {
        let take = n.min(loci.len());
        let mut out =
            format!("{HYDRATE_HEADER} source context for {take} error locus(es) (±{ctx}):\n");
        for loc in loci.iter().take(take) {
            out.push_str(&render_locus(&files[loc.file], loc, ctx));
        }
        if out.len() <= budget {
            return Some(out);
        }
    }
    None
}
