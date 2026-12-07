//! Pure-Rust zero-dependency, zero-subprocess diagnostic advisories (`<4ms`)
//! for read-cap outlines, missing-path recovery, and fuzzy edit-target healing.

use crate::canonical_path_shield::resolve_canonical_path_with_tail;
use serde_json::Value;
use std::collections::HashSet;
use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};

/// Prefix tags for concise factual diagnostic advisories that pass through
/// `quiet_frontier` mode unchanged (unlike verbose coaching hints).
pub const READ_CAP_OUTLINE_PREFIX: &str = "[ap-hook read-cap outline]";
pub const PATH_HEAL_PREFIX: &str = "[ap-hook path-heal]";
pub const EDIT_HEAL_PREFIX: &str = "[ap-hook edit-heal]";

const OUTLINE_MAX_READ_BYTES: u64 = 1_572_864; // 1.5 MiB hard read cap (<2.5ms)
const OUTLINE_MAX_ITEMS: usize = 20;
const OUTLINE_MAX_CHARS: usize = 1_150;

const PATH_HEAL_MAX_ENTRIES: usize = 250;
const PATH_HEAL_MAX_RESULTS: usize = 3;
const PATH_HEAL_MAX_CHARS: usize = 420;

const EDIT_HEAL_MAX_FILE_BYTES: u64 = 512 * 1024; // 512 KiB
const EDIT_HEAL_MAX_LINES: usize = 10;
const EDIT_HEAL_MAX_CHARS: usize = 950;
const EDIT_HEAL_MIN_SCORE: f64 = 0.40;

/// Returns `true` for factual, zero-turn diagnostic advisories carrying concrete coordinates
/// (symbol line numbers, existing file paths, or closest matching source lines).
pub fn is_factual_diagnostic_advisory(msg: &str) -> bool {
    msg.starts_with(READ_CAP_OUTLINE_PREFIX)
        || msg.starts_with(PATH_HEAL_PREFIX)
        || msg.starts_with(EDIT_HEAL_PREFIX)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_uri_path(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hi = *bytes.get(i + 1)?;
            let lo = *bytes.get(i + 2)?;
            let val = (hex_nibble(hi)? << 4) | hex_nibble(lo)?;
            if val == 0 {
                return None;
            }
            out.push(val);
            i += 3;
        } else {
            if bytes[i] == 0 {
                return None;
            }
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Parses a `file://` URI into its decoded relative subpath (`C:/...` or `tmp/...`).
/// Returns `Ok(None)` for non-`file://` paths, and `Err(())` for unsafe/malformed URIs
/// (`file://server/share`, `file:////server/...`, invalid `%XX`, NUL bytes, or `..` traversal).
fn parse_file_uri_subpath(raw: &str) -> Result<Option<String>, ()> {
    let trimmed = raw.trim();
    if trimmed.len() < 7 || !trimmed[..7].eq_ignore_ascii_case("file://") {
        return Ok(None);
    }
    let after_scheme = &trimmed[7..];
    if !after_scheme.starts_with('/') {
        return Err(());
    }
    let decoded = percent_decode_uri_path(&after_scheme[1..]).ok_or(())?;
    let norm = decoded.replace('\\', "/");
    if norm.is_empty() || norm.starts_with('/') || norm.split('/').any(|seg| seg == "..") {
        return Err(());
    }
    Ok(Some(norm))
}

fn has_sensitive_segment(norm_lower: &str) -> bool {
    for seg in norm_lower.split('/') {
        if seg.is_empty() {
            continue;
        }
        if matches!(seg, ".ssh" | ".aws" | ".gnupg" | ".env")
            || seg.starts_with(".env.")
            || seg == "credentials.json"
            || seg.contains("id_rsa")
            || seg.contains("id_ed25519")
        {
            return true;
        }
    }
    false
}

/// Defense-in-depth sensitive credential/dotenv/UNC guard inside `diagnostics`.
/// Callers also pass their `ActivePolicy`-backed `is_blocked` predicate for custom isolation rules.
pub fn looks_like_sensitive_path(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return true;
    }
    match parse_file_uri_subpath(trimmed) {
        Err(()) => return true,
        Ok(Some(decoded)) => {
            return has_sensitive_segment(&decoded.to_ascii_lowercase());
        }
        Ok(None) => {}
    }

    let norm = trimmed.replace('\\', "/").to_ascii_lowercase();
    let stripped = norm
        .strip_prefix("//?/")
        .or_else(|| norm.strip_prefix("//./"))
        .unwrap_or(&norm);
    // Reject non-device UNC paths such as `//server/share` / `\\server\share`.
    if stripped.is_empty() || stripped.starts_with("//") {
        return true;
    }
    has_sensitive_segment(stripped)
}

fn to_fs_path(raw: &str) -> PathBuf {
    let s = raw.trim();
    match parse_file_uri_subpath(s) {
        Err(()) => PathBuf::new(),
        Ok(Some(decoded)) => {
            let b = decoded.as_bytes();
            if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
                PathBuf::from(decoded)
            } else {
                PathBuf::from(format!("/{decoded}"))
            }
        }
        Ok(None) => PathBuf::from(s),
    }
}

fn path_or_canonical_blocked<F>(raw: &str, fs_path: &Path, is_blocked: &F) -> bool
where
    F: Fn(&Path) -> bool,
{
    if fs_path.as_os_str().is_empty() || looks_like_sensitive_path(raw) || is_blocked(fs_path) {
        return true;
    }
    let fs_str = fs_path.to_string_lossy();
    if fs_str != raw && looks_like_sensitive_path(&fs_str) {
        return true;
    }
    for cand in [Some(raw), (fs_str != raw).then_some(fs_str.as_ref())]
        .into_iter()
        .flatten()
    {
        if let Some(canon) = resolve_canonical_path_with_tail(cand) {
            if looks_like_sensitive_path(&canon) || is_blocked(Path::new(&canon)) {
                return true;
            }
        }
    }
    false
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('…');
    out
}

fn compact_single_line(s: &str, max_chars: usize) -> String {
    let cleaned: String = s
        .chars()
        .map(|c| match c {
            '\r' | '\n' | '\t' => ' ',
            c if c.is_control() => ' ',
            c => c,
        })
        .collect();
    truncate_chars(cleaned.trim(), max_chars)
}

// ============================================================================
// 1. Read-Cap Zero-Subprocess Structural Outline (`<2.5ms` pure Rust)
// ============================================================================

#[derive(Clone, Copy, PartialEq, Eq)]
enum OutlineLang {
    Rust,
    Python,
    Go,
    JsTs,
    Contract, // Solidity / Vyper / Move
    CFamily,
    PowerShell,
    Shell,
    Markdown,
    Toml,
    Yaml,
    Json,
}

fn detect_outline_lang(path: &Path) -> Option<OutlineLang> {
    let ext = path.extension()?.to_str()?.to_ascii_lowercase();
    match ext.as_str() {
        "rs" => Some(OutlineLang::Rust),
        "py" | "pyi" => Some(OutlineLang::Python),
        "go" => Some(OutlineLang::Go),
        "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs" => Some(OutlineLang::JsTs),
        "sol" | "vy" | "vyi" | "move" => Some(OutlineLang::Contract),
        "c" | "cc" | "cpp" | "cxx" | "h" | "hpp" | "hh" => Some(OutlineLang::CFamily),
        "ps1" | "psm1" | "psd1" => Some(OutlineLang::PowerShell),
        "sh" | "bash" | "zsh" => Some(OutlineLang::Shell),
        "md" | "mdx" => Some(OutlineLang::Markdown),
        "toml" => Some(OutlineLang::Toml),
        "yaml" | "yml" => Some(OutlineLang::Yaml),
        "json" => Some(OutlineLang::Json),
        _ => None,
    }
}

fn leading_spaces(line: &str) -> usize {
    line.bytes()
        .take_while(|&b| b == b' ' || b == b'\t')
        .map(|b| if b == b'\t' { 4 } else { 1 })
        .sum()
}

fn strip_trailing_body_open(s: &str) -> &str {
    s.trim_end_matches(|c: char| c == '{' || c == ':' || c.is_whitespace())
}

fn extract_outline_symbol(
    lang: OutlineLang,
    raw_line: &str,
    in_md_fence: &mut bool,
) -> Option<String> {
    let indent = leading_spaces(raw_line);
    let trimmed = raw_line.trim();
    if trimmed.is_empty() {
        return None;
    }

    match lang {
        OutlineLang::Markdown => {
            if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
                *in_md_fence = !*in_md_fence;
                return None;
            }
            if *in_md_fence || indent > 0 {
                return None;
            }
            let hashes = trimmed.bytes().take_while(|&b| b == b'#').count();
            if (1..=4).contains(&hashes) && trimmed.as_bytes().get(hashes) == Some(&b' ') {
                return Some(compact_single_line(trimmed, 68));
            }
            None
        }
        OutlineLang::Rust => {
            if indent > 4
                || trimmed.starts_with("//")
                || trimmed.starts_with("/*")
                || trimmed.starts_with('#')
            {
                return None;
            }
            const PREFIXES: &[&str] = &[
                "pub(crate) async fn ",
                "pub(super) async fn ",
                "pub async fn ",
                "async fn ",
                "pub(crate) fn ",
                "pub(super) fn ",
                "pub fn ",
                "fn ",
                "pub(crate) struct ",
                "pub struct ",
                "struct ",
                "pub(crate) enum ",
                "pub enum ",
                "enum ",
                "pub(crate) trait ",
                "pub trait ",
                "trait ",
                "impl ",
                "impl<",
                "pub mod ",
                "mod ",
            ];
            if PREFIXES.iter().any(|p| trimmed.starts_with(p)) {
                return Some(compact_single_line(strip_trailing_body_open(trimmed), 68));
            }
            None
        }
        OutlineLang::Python => {
            if indent > 4 || trimmed.starts_with('#') {
                return None;
            }
            if trimmed.starts_with("def ")
                || trimmed.starts_with("async def ")
                || trimmed.starts_with("class ")
            {
                return Some(compact_single_line(strip_trailing_body_open(trimmed), 68));
            }
            None
        }
        OutlineLang::Go => {
            if indent > 0 || trimmed.starts_with("//") {
                return None;
            }
            if trimmed.starts_with("func ") || trimmed.starts_with("type ") {
                return Some(compact_single_line(strip_trailing_body_open(trimmed), 68));
            }
            None
        }
        OutlineLang::JsTs => {
            if indent > 2 || trimmed.starts_with("//") || trimmed.starts_with("/*") {
                return None;
            }
            const PREFIXES: &[&str] = &[
                "export default function ",
                "export async function ",
                "export function ",
                "export class ",
                "export interface ",
                "export type ",
                "export enum ",
                "export const ",
                "async function ",
                "function ",
                "class ",
                "interface ",
                "type ",
                "enum ",
            ];
            if PREFIXES.iter().any(|p| trimmed.starts_with(p)) {
                if trimmed.starts_with("export const ")
                    && !trimmed.contains("=>")
                    && !trimmed.contains("function")
                {
                    return None;
                }
                return Some(compact_single_line(strip_trailing_body_open(trimmed), 68));
            }
            None
        }
        OutlineLang::Contract => {
            if indent > 4 || trimmed.starts_with("//") || trimmed.starts_with('#') {
                return None;
            }
            const PREFIXES: &[&str] = &[
                "abstract contract ",
                "contract ",
                "interface ",
                "library ",
                "module ",
                "public entry fun ",
                "public fun ",
                "entry fun ",
                "fun ",
                "function ",
                "modifier ",
                "struct ",
                "def ",
            ];
            if PREFIXES.iter().any(|p| trimmed.starts_with(p)) {
                return Some(compact_single_line(strip_trailing_body_open(trimmed), 68));
            }
            None
        }
        OutlineLang::CFamily => {
            if indent > 0
                || trimmed.starts_with("//")
                || trimmed.starts_with("/*")
                || trimmed.starts_with('*')
                || trimmed.starts_with('#')
            {
                return None;
            }
            if trimmed.starts_with("struct ")
                || trimmed.starts_with("class ")
                || trimmed.starts_with("enum ")
                || trimmed.starts_with("namespace ")
            {
                return Some(compact_single_line(strip_trailing_body_open(trimmed), 68));
            }
            if trimmed.contains('(')
                && (trimmed.ends_with('{') || trimmed.ends_with(')'))
                && !trimmed.starts_with("if ")
                && !trimmed.starts_with("if(")
                && !trimmed.starts_with("for ")
                && !trimmed.starts_with("while ")
                && !trimmed.starts_with("switch ")
                && !trimmed.starts_with("return ")
                && !trimmed.ends_with(';')
            {
                return Some(compact_single_line(strip_trailing_body_open(trimmed), 68));
            }
            None
        }
        OutlineLang::PowerShell => {
            if indent > 4 {
                return None;
            }
            let lo = trimmed.to_ascii_lowercase();
            if lo.starts_with("function ")
                || lo.starts_with("filter ")
                || lo.starts_with("class ")
                || lo.starts_with("workflow ")
            {
                return Some(compact_single_line(strip_trailing_body_open(trimmed), 68));
            }
            if indent == 0 && (trimmed.starts_with("# ===") || trimmed.starts_with("# ---")) {
                return Some(compact_single_line(trimmed, 68));
            }
            None
        }
        OutlineLang::Shell => {
            if indent > 0 || trimmed.starts_with('#') {
                return None;
            }
            if trimmed.starts_with("function ")
                || (trimmed.contains("()") && trimmed.ends_with('{'))
            {
                return Some(compact_single_line(strip_trailing_body_open(trimmed), 68));
            }
            None
        }
        OutlineLang::Toml => {
            if indent == 0
                && trimmed.starts_with('[')
                && trimmed.ends_with(']')
                && trimmed.len() >= 3
            {
                return Some(compact_single_line(trimmed, 68));
            }
            None
        }
        OutlineLang::Yaml => {
            if indent == 0
                && !trimmed.starts_with('#')
                && !trimmed.starts_with('-')
                && trimmed.contains(':')
            {
                if let Some((k, _)) = trimmed.split_once(':') {
                    let k = k.trim();
                    if !k.is_empty() && !k.contains(' ') {
                        return Some(compact_single_line(&format!("{k}:"), 68));
                    }
                }
            }
            None
        }
        OutlineLang::Json => {
            if (indent == 2 || indent == 4) && trimmed.starts_with('"') {
                if let Some(end_q) = trimmed[1..].find('"') {
                    let key = &trimmed[1..1 + end_q];
                    let after = trimmed[2 + end_q..].trim_start();
                    if !key.is_empty() && after.starts_with(':') {
                        return Some(compact_single_line(&format!("\"{key}\":"), 68));
                    }
                }
            }
            None
        }
    }
}

/// Build a compact structural outline advisory when a file read is capped at `cap_end_line`.
/// Honors `is_blocked` (caller's policy predicate + canonical symlink check).
pub fn build_read_cap_outline_advisory_with_policy<F>(
    raw_path: &str,
    file_bytes: u64,
    cap_end_line: usize,
    is_blocked: F,
) -> Option<String>
where
    F: Fn(&Path) -> bool,
{
    let fs_path = to_fs_path(raw_path);
    if path_or_canonical_blocked(raw_path, &fs_path, &is_blocked) {
        return None;
    }
    let lang = detect_outline_lang(&fs_path)?;
    let file = fs::File::open(&fs_path).ok()?;
    let mut reader = BufReader::new(file.take(OUTLINE_MAX_READ_BYTES + 1));

    let mut total_lines: usize = 0;
    let mut bytes_seen: u64 = 0;
    let mut hit_read_cap = false;
    let mut after_cap: Vec<(usize, String)> = Vec::new();
    let mut in_md_fence = false;
    let mut raw_line = String::new();

    loop {
        raw_line.clear();
        let Ok(n) = reader.read_line(&mut raw_line) else {
            break;
        };
        if n == 0 {
            break;
        }
        bytes_seen = bytes_seen.saturating_add(n as u64);
        if bytes_seen > OUTLINE_MAX_READ_BYTES {
            hit_read_cap = true;
            break;
        }
        total_lines += 1;
        let line = raw_line.trim_end_matches(['\r', '\n']);
        if let Some(sym) = extract_outline_symbol(lang, line, &mut in_md_fence) {
            if total_lines > cap_end_line {
                after_cap.push((total_lines, sym));
            }
        }
    }

    if after_cap.is_empty() {
        return None;
    }

    let base = fs_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file");
    let kb = file_bytes.saturating_add(512) / 1024;
    let truncated_scan = hit_read_cap || file_bytes > OUTLINE_MAX_READ_BYTES;
    let lines_note = if truncated_scan {
        format!("{total_lines}+L")
    } else {
        format!("{total_lines}L")
    };

    let total_syms = after_cap.len();
    let selected: Vec<&(usize, String)> = if total_syms <= OUTLINE_MAX_ITEMS {
        after_cap.iter().collect()
    } else {
        let mut picks = Vec::with_capacity(OUTLINE_MAX_ITEMS);
        for k in 0..OUTLINE_MAX_ITEMS {
            let idx = k * (total_syms - 1) / (OUTLINE_MAX_ITEMS - 1);
            picks.push(&after_cap[idx]);
        }
        picks
    };

    let mut out = format!(
        "{READ_CAP_OUTLINE_PREFIX} '{base}' ({kb}KB, {lines_note}, capped L1-{cap_end_line}; {total_syms} syms after L{cap_end_line}). Jump via line range or `ap read --symbol <name>`:"
    );
    let mut out_chars = out.chars().count();
    for (ln, sym) in selected {
        let entry = format!("\nL{ln}: {sym}");
        let entry_chars = entry.chars().count();
        if out_chars + entry_chars > OUTLINE_MAX_CHARS {
            break;
        }
        out.push_str(&entry);
        out_chars += entry_chars;
    }
    Some(out)
}

/// Convenience wrapper for `build_read_cap_outline_advisory_with_policy` using default sensitive-path guards only.
pub fn build_read_cap_outline_advisory(
    raw_path: &str,
    file_bytes: u64,
    cap_end_line: usize,
) -> Option<String> {
    build_read_cap_outline_advisory_with_policy(raw_path, file_bytes, cap_end_line, |_| false)
}

// ============================================================================
// 2. Missing-Path Zero-Turn Auto-Heal (`<3ms`, strictly bounded, no symlinks)
// ============================================================================

fn is_ignored_dir_name(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        ".git"
            | "node_modules"
            | "target"
            | "vendor"
            | ".venv"
            | "venv"
            | "__pycache__"
            | "dist"
            | "build"
            | ".next"
            | ".cache"
            | "out"
            | ".pytest_cache"
            | ".mypy_cache"
    )
}

fn bounded_levenshtein_chars(a_chars: &[char], b: &str, max_dist: usize) -> Option<usize> {
    let b_chars: Vec<char> = b.chars().collect();
    if a_chars.len().abs_diff(b_chars.len()) > max_dist {
        return None;
    }
    let m = b_chars.len();
    let mut prev: Vec<usize> = (0..=m).collect();
    let mut curr: Vec<usize> = vec![0; m + 1];
    for (i, &ca) in a_chars.iter().enumerate() {
        curr[0] = i + 1;
        let mut row_min = curr[0];
        for (j, &cb) in b_chars.iter().enumerate() {
            let cost = usize::from(ca != cb);
            let v = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
            curr[j + 1] = v;
            if v < row_min {
                row_min = v;
            }
        }
        if row_min > max_dist {
            return None;
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    if prev[m] <= max_dist {
        Some(prev[m])
    } else {
        None
    }
}

fn bounded_levenshtein(a: &str, b: &str, max_dist: usize) -> Option<usize> {
    let a_chars: Vec<char> = a.chars().collect();
    bounded_levenshtein_chars(&a_chars, b, max_dist)
}

fn score_filename_match(
    miss_lo: &str,
    miss_chars: &[char],
    miss_stem: &str,
    cand_lo: &str,
    same_dir: bool,
) -> i32 {
    if cand_lo == miss_lo {
        return if same_dir { 100 } else { 95 };
    }
    let cand_stem = cand_lo.rsplit_once('.').map(|(s, _)| s).unwrap_or(cand_lo);
    if !miss_stem.is_empty() && miss_stem.len() >= 3 && cand_stem == miss_stem {
        return if same_dir { 85 } else { 75 };
    }
    let max_d = (miss_chars.len() / 4).clamp(1, 3);
    if cand_lo.len() <= 320 {
        if let Some(d) = bounded_levenshtein_chars(miss_chars, cand_lo, max_d) {
            let base = if same_dir { 78 } else { 66 };
            return base - (d as i32) * 10;
        }
    }
    if same_dir
        && miss_stem.len() >= 4
        && (cand_lo.contains(miss_stem) || (cand_stem.len() >= 4 && miss_lo.contains(cand_stem)))
    {
        return 55;
    }
    0
}

struct PathScanCtx<'a, F> {
    miss_lo: &'a str,
    miss_chars: &'a [char],
    miss_stem: &'a str,
    budget: usize,
    is_blocked: F,
    hits: Vec<(i32, PathBuf)>,
}

impl<'a, F: Fn(&Path) -> bool> PathScanCtx<'a, F> {
    fn scan_dir(
        &mut self,
        dir: &Path,
        same_dir: bool,
        mut collect_subdirs: Option<(&mut Vec<PathBuf>, usize)>,
    ) {
        if self.budget == 0 || !dir.is_dir() || (self.is_blocked)(dir) {
            return;
        }
        let dir_str = dir.to_string_lossy();
        if path_or_canonical_blocked(&dir_str, dir, &self.is_blocked) {
            return;
        }
        // Strictly refuse descending into symlink/junction directories themselves.
        if fs::symlink_metadata(dir)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(true)
        {
            return;
        }
        let Ok(rd) = fs::read_dir(dir) else {
            return;
        };
        for entry_res in rd {
            if self.budget == 0 {
                break;
            }
            self.budget -= 1;
            let Ok(entry) = entry_res else {
                continue;
            };
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let path = entry.path();
            let Some(name_os) = entry.file_name().into_string().ok() else {
                continue;
            };
            if ft.is_dir() {
                if !is_ignored_dir_name(&name_os) {
                    if let Some((ref mut sds, cap)) = collect_subdirs {
                        if sds.len() < cap {
                            sds.push(path);
                        }
                    }
                }
                continue;
            }
            if !ft.is_file() {
                continue;
            }
            let cand_lo = name_os.to_ascii_lowercase();
            let sc = score_filename_match(
                self.miss_lo,
                self.miss_chars,
                self.miss_stem,
                &cand_lo,
                same_dir,
            );
            if sc >= 45 && !(self.is_blocked)(&path) {
                self.hits.push((sc, path));
            }
        }
    }
}

/// Pure-Rust `<3ms` bounded sibling/parent/child path suggester on `file_not_found`.
/// `is_blocked` enforces the caller's policy isolation patterns (checked on both raw and canonical paths).
pub fn build_path_heal_advisory<F>(raw_path: &str, is_blocked: F) -> Option<String>
where
    F: Fn(&Path) -> bool,
{
    let fs_path = to_fs_path(raw_path);
    if path_or_canonical_blocked(raw_path, &fs_path, &is_blocked) || fs_path.exists() {
        return None;
    }
    let miss_name = fs_path.file_name()?.to_str()?.trim();
    if miss_name.is_empty() || miss_name.chars().count() > 160 {
        return None;
    }
    let miss_lo = miss_name.to_ascii_lowercase();
    let miss_chars: Vec<char> = miss_lo.chars().collect();
    let miss_stem = miss_lo.rsplit_once('.').map(|(s, _)| s).unwrap_or(&miss_lo);

    let parent = fs_path.parent()?;
    if path_or_canonical_blocked(&parent.to_string_lossy(), parent, &is_blocked) {
        return None;
    }
    let mut ctx = PathScanCtx {
        miss_lo: &miss_lo,
        miss_chars: &miss_chars,
        miss_stem,
        budget: PATH_HEAL_MAX_ENTRIES,
        is_blocked,
        hits: Vec::new(),
    };
    let mut child_dirs: Vec<PathBuf> = Vec::new();

    if parent.is_dir() {
        ctx.scan_dir(parent, true, Some((&mut child_dirs, 12)));
        for sub in child_dirs.iter().take(12) {
            if ctx.budget == 0 {
                break;
            }
            ctx.scan_dir(sub, false, None);
        }
        let has_exact_local = ctx.hits.iter().any(|(s, _)| *s >= 95);
        if !has_exact_local && ctx.budget > 0 {
            if let Some(gp) = parent.parent() {
                if gp.is_dir()
                    && gp.parent().is_some()
                    && !path_or_canonical_blocked(&gp.to_string_lossy(), gp, &ctx.is_blocked)
                {
                    let mut gp_subs: Vec<PathBuf> = Vec::new();
                    ctx.scan_dir(gp, false, Some((&mut gp_subs, 12)));
                    for sib in gp_subs.iter().take(12) {
                        if ctx.budget == 0 || sib == parent {
                            continue;
                        }
                        ctx.scan_dir(sib, false, None);
                    }
                }
            }
        }
    } else if let Some(gp) = parent.parent() {
        if gp.is_dir()
            && gp.parent().is_some()
            && !path_or_canonical_blocked(&gp.to_string_lossy(), gp, &ctx.is_blocked)
        {
            let mut gp_subs: Vec<PathBuf> = Vec::new();
            ctx.scan_dir(gp, false, Some((&mut gp_subs, 32)));
            let miss_dir_lo = parent
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            gp_subs.sort_by_key(|p| {
                let dname = p
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                bounded_levenshtein(&miss_dir_lo, &dname, 3).unwrap_or(99)
            });
            for sib in gp_subs.iter().take(10) {
                if ctx.budget == 0 {
                    break;
                }
                ctx.scan_dir(sib, false, None);
            }
        }
    }

    if ctx.hits.is_empty() {
        return None;
    }

    ctx.hits.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| a.1.as_os_str().len().cmp(&b.1.as_os_str().len()))
            .then_with(|| a.1.cmp(&b.1))
    });

    let mut seen: HashSet<String> = HashSet::new();
    let mut formatted: Vec<String> = Vec::new();
    for (_, p) in ctx.hits {
        let s = p.to_string_lossy().to_string();
        if path_or_canonical_blocked(&s, &p, &ctx.is_blocked) {
            continue;
        }
        let key = s.to_ascii_lowercase();
        if seen.insert(key) {
            formatted.push(s);
            if formatted.len() >= PATH_HEAL_MAX_RESULTS {
                break;
            }
        }
    }
    if formatted.is_empty() {
        return None;
    }

    let mut msg = format!("{PATH_HEAL_PREFIX} '{miss_name}' not found. Closest existing: ");
    let mut msg_chars = msg.chars().count();
    for (idx, item) in formatted.iter().enumerate() {
        let sep = if idx == 0 { "" } else { " | " };
        let add_chars = sep.len() + item.chars().count();
        if msg_chars + add_chars > PATH_HEAL_MAX_CHARS {
            break;
        }
        msg.push_str(sep);
        msg.push_str(item);
        msg_chars += add_chars;
    }
    Some(msg)
}

// ============================================================================
// 3. Edit-Mismatch Fuzzy Window Auto-Heal (`<4ms` pure Rust)
// ============================================================================

fn normalize_for_edit_match(s: &str) -> String {
    let unescaped = s
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&apos;", "'");
    let mut out = String::with_capacity(unescaped.len());
    let mut prev_ws = false;
    for ch in unescaped.trim().chars() {
        if ch.is_whitespace() {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            out.push(ch);
            prev_ws = false;
        }
    }
    out
}

fn extract_tokens(norm: &str) -> HashSet<String> {
    let mut set = HashSet::new();
    let mut cur = String::new();
    for ch in norm.chars() {
        if ch.is_alphanumeric() || ch == '_' {
            for lc in ch.to_lowercase() {
                cur.push(lc);
            }
        } else if !cur.is_empty() {
            if cur.len() >= 2 {
                set.insert(std::mem::take(&mut cur));
            } else {
                cur.clear();
            }
        }
    }
    if cur.len() >= 2 {
        set.insert(cur);
    }
    set
}

fn char_bigram_dice(a: &str, b: &str) -> f64 {
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    if a == b {
        return 1.0;
    }
    let ac: Vec<char> = a.chars().take(240).collect();
    let bc: Vec<char> = b.chars().take(240).collect();
    if ac.len() < 2 || bc.len() < 2 {
        return if ac == bc { 1.0 } else { 0.0 };
    }
    let mut sa: HashSet<(char, char)> = HashSet::with_capacity(ac.len());
    for w in ac.windows(2) {
        sa.insert((w[0], w[1]));
    }
    let mut sb: HashSet<(char, char)> = HashSet::with_capacity(bc.len());
    for w in bc.windows(2) {
        sb.insert((w[0], w[1]));
    }
    let inter = sa.intersection(&sb).count() as f64;
    (2.0 * inter) / ((sa.len() + sb.len()) as f64)
}

fn token_jaccard(a: &HashSet<String>, b: &HashSet<String>) -> f64 {
    if a.is_empty() && b.is_empty() {
        return 0.0;
    }
    let inter = a.intersection(b).count() as f64;
    let union = (a.len() + b.len()) as f64 - inter;
    if union <= 0.0 {
        0.0
    } else {
        inter / union
    }
}

fn target_field_str(obj: &Value) -> Option<&str> {
    ["Target", "target", "old_string", "oldString", "old_str"]
        .into_iter()
        .find_map(|k| obj[k].as_str())
}

fn extract_failed_target<'a>(args: &'a Value, file_content: &str) -> Option<&'a str> {
    if let Some(t) = target_field_str(args) {
        if !t.trim().is_empty() && !file_content.contains(t) {
            return Some(t);
        }
    }
    if let Some(arr) = args["Edits"]
        .as_array()
        .or_else(|| args["edits"].as_array())
    {
        for item in arr {
            if let Some(t) = target_field_str(item) {
                if !t.trim().is_empty() && !file_content.contains(t) {
                    return Some(t);
                }
            }
        }
    }
    None
}

/// Pure-Rust `<4ms` fuzzy sliding-window matcher for `edit_file` target-not-found errors.
/// Catches stale context, whitespace/indent drift, `cargo fmt` line reflows, and `&amp;` entity slips.
pub fn build_edit_heal_advisory<F>(raw_path: &str, args: &Value, is_blocked: F) -> Option<String>
where
    F: Fn(&Path) -> bool,
{
    let fs_path = to_fs_path(raw_path);
    if path_or_canonical_blocked(raw_path, &fs_path, &is_blocked) {
        return None;
    }
    let meta = fs::metadata(&fs_path).ok()?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > EDIT_HEAL_MAX_FILE_BYTES {
        return None;
    }
    let content = fs::read_to_string(&fs_path).ok()?;
    let failed_target = extract_failed_target(args, &content)?;

    let target_raw_lines: Vec<&str> = failed_target
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .take(12)
        .collect();
    if target_raw_lines.is_empty() {
        return None;
    }
    let target_norm = normalize_for_edit_match(&target_raw_lines.join(" "));
    if target_norm.len() < 4 {
        return None;
    }
    let target_tokens = extract_tokens(&target_norm);
    if target_tokens.is_empty() {
        return None;
    }

    let file_lines: Vec<&str> = content.lines().collect();
    if file_lines.is_empty() {
        return None;
    }
    let norm_lines: Vec<String> = file_lines
        .iter()
        .map(|l| normalize_for_edit_match(l))
        .collect();

    let mut line_scores: Vec<(usize, usize)> = Vec::new();
    for (idx, nl) in norm_lines.iter().enumerate() {
        if nl.is_empty() {
            continue;
        }
        let ltoks = extract_tokens(nl);
        let overlap = ltoks.iter().filter(|t| target_tokens.contains(*t)).count();
        if overlap > 0 {
            line_scores.push((overlap, idx));
        }
    }
    if line_scores.is_empty() {
        return None;
    }
    line_scores.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));

    let mut candidate_starts: Vec<usize> = Vec::new();
    let tlen = target_raw_lines.len();
    for (_, idx) in line_scores.into_iter().take(48) {
        let lo = idx.saturating_sub(tlen);
        for s in [idx, lo, idx.saturating_sub(tlen / 2)] {
            if !candidate_starts.contains(&s) {
                candidate_starts.push(s);
            }
        }
        if candidate_starts.len() >= 28 {
            break;
        }
    }

    let min_win = 1usize;
    let max_win = (tlen + 3).clamp(3, 12).min(file_lines.len());
    let mut best_score = 0.0f64;
    let mut best_range: Option<(usize, usize)> = None;
    let mut exact_norm_hit = false;

    for start in candidate_starts {
        if start >= file_lines.len() {
            continue;
        }
        let max_w_here = max_win.min(file_lines.len() - start);
        let mut win_buf = String::new();
        for w in 1..=max_w_here {
            let nl = &norm_lines[start + w - 1];
            if !nl.is_empty() {
                if !win_buf.is_empty() {
                    win_buf.push(' ');
                }
                win_buf.push_str(nl);
            }
            if w < min_win || win_buf.is_empty() {
                continue;
            }
            let score = if win_buf == target_norm {
                exact_norm_hit = true;
                1.0
            } else {
                let wtoks = extract_tokens(&win_buf);
                let jac = token_jaccard(&target_tokens, &wtoks);
                let dice = char_bigram_dice(&target_norm, &win_buf);
                0.65 * jac + 0.35 * dice
            };
            if score > best_score {
                best_score = score;
                best_range = Some((start, start + w));
            }
        }
    }

    let (best_start, best_end) = best_range?;
    if best_score < EDIT_HEAL_MIN_SCORE {
        return None;
    }

    let mut disp_start = best_start.saturating_sub(1);
    let mut disp_end = (best_end + 1).min(file_lines.len());
    if disp_end.saturating_sub(disp_start) > EDIT_HEAL_MAX_LINES {
        disp_start = best_start;
        disp_end = (best_start + EDIT_HEAL_MAX_LINES).min(file_lines.len());
    }

    let base = fs_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file");
    let pct = (best_score * 100.0).round() as u32;
    let note = if exact_norm_hit {
        " — whitespace/entity/reflow diff"
    } else {
        ""
    };

    let mut out = format!(
        "{EDIT_HEAL_PREFIX} Target mismatch in '{base}' (sim {pct}%{note}). Actual L{}-L{}:",
        disp_start + 1,
        disp_end
    );
    let mut out_chars = out.chars().count();
    for (offset, line) in file_lines[disp_start..disp_end].iter().enumerate() {
        let ln = disp_start + offset + 1;
        let rendered = truncate_chars(line.trim_end_matches('\r'), 108);
        let row = format!("\nL{ln}: {rendered}");
        let row_chars = row.chars().count();
        if out_chars + row_chars > EDIT_HEAL_MAX_CHARS {
            break;
        }
        out.push_str(&row);
        out_chars += row_chars;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn tmp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("ap_diag_{tag}_{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn factual_diagnostic_prefix_and_sensitive_path_guard() {
        assert!(is_factual_diagnostic_advisory(
            "[ap-hook read-cap outline] 'x.rs'"
        ));
        assert!(is_factual_diagnostic_advisory("[ap-hook path-heal] 'x.rs'"));
        assert!(is_factual_diagnostic_advisory(
            "[ap-hook edit-heal] Target mismatch"
        ));
        assert!(!is_factual_diagnostic_advisory(
            "[ap-hook] Inline coaching tip"
        ));

        assert!(looks_like_sensitive_path(""));
        assert!(looks_like_sensitive_path("/home/user/.ssh/id_rsa"));
        assert!(looks_like_sensitive_path("/home/user/.ssh"));
        assert!(looks_like_sensitive_path(".aws/credentials"));
        assert!(looks_like_sensitive_path(".gnupg"));
        assert!(looks_like_sensitive_path("project/.env.local"));
        assert!(looks_like_sensitive_path("file://server/share/a.rs"));
        assert!(looks_like_sensitive_path("//server/share/a.rs"));
        assert!(looks_like_sensitive_path("file:///tmp/%2e%2e/secret"));
        assert!(looks_like_sensitive_path("file:///tmp/%ZZ/bad.rs"));
        assert!(!looks_like_sensitive_path("file:///tmp/a%20b.rs"));
        assert!(!looks_like_sensitive_path("/workspace/src/main.rs"));
    }

    #[test]
    fn cross_platform_file_uri_conversion_preserves_posix_and_windows_roots() {
        assert_eq!(
            to_fs_path("file:///tmp/demo.rs"),
            PathBuf::from("/tmp/demo.rs")
        );
        assert_eq!(
            to_fs_path("file:///tmp/a%20b.rs"),
            PathBuf::from("/tmp/a b.rs")
        );
        assert_eq!(
            to_fs_path("file:///C:/repo/src/lib.rs"),
            PathBuf::from("C:/repo/src/lib.rs")
        );
        assert_eq!(to_fs_path("file://server/share/a.rs"), PathBuf::new());
        assert_eq!(to_fs_path("file:///tmp/%2e%2e/secret"), PathBuf::new());
        assert_eq!(to_fs_path("file:///"), PathBuf::new());
    }

    #[test]
    fn read_cap_outline_extracts_rust_and_ps1_symbols_after_cap() {
        let dir = tmp_dir("outline");
        let rs_path = dir.join("sample.rs");
        let mut rs = String::new();
        for i in 1..=130 {
            rs.push_str(&format!("// padding line {i}\n"));
        }
        rs.push_str("pub struct AlphaConfig {\n    pub x: u32,\n}\n\n");
        rs.push_str("pub fn run_engine(cfg: &AlphaConfig) -> bool {\n    cfg.x > 0\n}\n");
        fs::write(&rs_path, &rs).unwrap();

        let adv = build_read_cap_outline_advisory(&rs_path.to_string_lossy(), rs.len() as u64, 120)
            .expect("expected outline advisory");
        assert!(adv.starts_with(READ_CAP_OUTLINE_PREFIX));
        assert!(adv.contains("L131: pub struct AlphaConfig"));
        assert!(adv.contains("L135: pub fn run_engine"));
        assert!(adv.chars().count() <= OUTLINE_MAX_CHARS + 32);

        // Saturating addition guards against u64::MAX file_bytes overflow
        assert!(
            build_read_cap_outline_advisory(&rs_path.to_string_lossy(), u64::MAX, 120).is_some()
        );

        let ps_path = dir.join("script.ps1");
        let mut ps = String::new();
        for i in 1..=125 {
            ps.push_str(&format!("# filler {i}\n"));
        }
        ps.push_str("function Invoke-SafeDeploy {\n    Write-Host 'ok'\n}\n");
        fs::write(&ps_path, &ps).unwrap();
        let ps_adv =
            build_read_cap_outline_advisory(&ps_path.to_string_lossy(), ps.len() as u64, 120)
                .expect("expected ps1 outline");
        assert!(ps_adv.contains("L126: function Invoke-SafeDeploy"));

        // Policy blocker suppresses output
        assert!(build_read_cap_outline_advisory_with_policy(
            &rs_path.to_string_lossy(),
            rs.len() as u64,
            120,
            |_| true
        )
        .is_none());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn path_heal_finds_sibling_typo_and_subdir_move_and_respects_blocker() {
        let dir = tmp_dir("path_heal");
        let src_dir = dir.join("src");
        let utils_dir = src_dir.join("utils");
        fs::create_dir_all(&utils_dir).unwrap();
        let real_a = src_dir.join("path_matcher.rs");
        let real_b = utils_dir.join("ExampleVaultUtils.sol");
        fs::write(&real_a, "pub fn m() {}\n").unwrap();
        fs::write(&real_b, "library ExampleVaultUtils {}\n").unwrap();

        let typo_path = src_dir.join("path_matcer.rs");
        let adv1 = build_path_heal_advisory(&typo_path.to_string_lossy(), |_| false)
            .expect("expected typo path heal");
        assert!(adv1.starts_with(PATH_HEAL_PREFIX));
        assert!(adv1.contains("path_matcher.rs"));

        let moved_path = src_dir.join("ExampleVaultUtils.sol");
        let adv2 = build_path_heal_advisory(&moved_path.to_string_lossy(), |_| false)
            .expect("expected subdir path heal");
        assert!(adv2.contains("ExampleVaultUtils.sol"));

        assert!(build_path_heal_advisory(&typo_path.to_string_lossy(), |_| true).is_none());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn edit_heal_catches_entity_slip_and_cargo_fmt_reflow() {
        let dir = tmp_dir("edit_heal");
        let p = dir.join("demo.rs");
        fs::write(
            &p,
            "fn header() {}\n\nfn check_flags(a: bool, b: bool) -> bool {\n    if a && b {\n        return true;\n    }\n    false\n}\n\nfn single_line_fmt(alpha: usize, beta: usize) -> usize { alpha + beta }\n",
        )
        .unwrap();

        let args1 = json!({
            "Target": "    if a &amp;&amp; b {\n        return true;\n    }"
        });
        let adv1 = build_edit_heal_advisory(&p.to_string_lossy(), &args1, |_| false)
            .expect("expected edit heal for entity slip");
        assert!(adv1.starts_with(EDIT_HEAL_PREFIX));
        assert!(adv1.contains("whitespace/entity/reflow diff"));
        assert!(adv1.contains("L4:     if a && b {"));

        let args2 = json!({
            "Edits": [
                { "Target": "fn header() {}", "Replacement": "fn header() {}" },
                { "Target": "fn single_line_fmt(\n    alpha: usize,\n    beta: usize,\n) -> usize {\n    alpha + beta\n}", "Replacement": "fn x() {}" }
            ]
        });
        let adv2 = build_edit_heal_advisory(&p.to_string_lossy(), &args2, |_| false)
            .expect("expected edit heal for reflow");
        assert!(adv2.contains(
            "L10: fn single_line_fmt(alpha: usize, beta: usize) -> usize { alpha + beta }"
        ));

        let args3 = json!({ "Target": "completely_unrelated_symbol_xyz_9999()" });
        assert!(build_edit_heal_advisory(&p.to_string_lossy(), &args3, |_| false).is_none());

        let _ = fs::remove_dir_all(&dir);
    }
}
