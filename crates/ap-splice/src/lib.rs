pub mod ast;
pub mod ast_search;
pub mod blast;
pub mod check;
pub mod patch;
pub mod rename;
pub mod rewrite;

pub use patch::{format_hashline, hashline_tag};

use ast::{find_symbol_span, scan_symbols, verify_syntax};
use base64::Engine;
use check::{collect_check_payload, CheckPayload};
use clap::{Parser, Subcommand};
use patch::{
    apply_hashline_edits_batch, dedent_and_reindent, parse_edit_spec,
    replace_crlf_tolerant_with_hint, resolve_hashline_edit, HashlineAttempt,
};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashMap;
use std::fs;
use std::io::{IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::Instant;

static SPLICE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SourceEncoding {
    Utf8,
    Utf8Bom,
    Utf16LeBom,
    Utf16BeBom,
}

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

#[cfg(windows)]
fn replace_atomic_os(src: &Path, dst: &Path) -> std::io::Result<()> {
    const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
    const MOVEFILE_WRITE_THROUGH: u32 = 0x8;
    #[link(name = "kernel32")]
    extern "system" {
        fn MoveFileExW(src: *const u16, dst: *const u16, flags: u32) -> i32;
        fn GetLastError() -> u32;
    }
    let src_w: Vec<u16> = src
        .as_os_str()
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let dst_w: Vec<u16> = dst
        .as_os_str()
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    for attempt in 0..12u64 {
        let ok = unsafe {
            MoveFileExW(
                src_w.as_ptr(),
                dst_w.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if ok != 0 {
            return Ok(());
        }
        let err = unsafe { GetLastError() };
        if (err == 5 || err == 32) && attempt < 11 {
            std::thread::sleep(std::time::Duration::from_millis(4 + attempt * 4));
            continue;
        }
        return Err(std::io::Error::from_raw_os_error(err as i32));
    }
    Err(std::io::Error::other("MoveFileExW failed after retries"))
}

#[cfg(not(windows))]
fn replace_atomic_os(src: &Path, dst: &Path) -> std::io::Result<()> {
    fs::rename(src, dst)
}

pub(crate) fn write_file_atomic(dst: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let parent = dst.parent().unwrap_or_else(|| Path::new("."));
    let seq = SPLICE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let fname = dst.file_name().and_then(|s| s.to_str()).unwrap_or("splice");
    let tmp = parent.join(format!(".{fname}.ap_tmp.{}.{seq}", std::process::id()));
    let mut f = fs::File::create(&tmp)?;
    if let Err(e) = f.write_all(bytes) {
        drop(f);
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    drop(f);
    // The temp file is created with default permissions; carry over the original
    // file's mode so edits and restores don't drop e.g. the executable bit.
    #[cfg(unix)]
    let _ = fs::metadata(dst).and_then(|meta| fs::set_permissions(&tmp, meta.permissions()));
    if let Err(e) = replace_atomic_os(&tmp, dst) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

pub(crate) fn encode_source_bytes(content_lf: &str, nl_sep: &str, enc: SourceEncoding) -> Vec<u8> {
    let body = if nl_sep == "\n" {
        std::borrow::Cow::Borrowed(content_lf)
    } else {
        std::borrow::Cow::Owned(content_lf.replace('\n', nl_sep))
    };
    match enc {
        SourceEncoding::Utf8 => body.as_bytes().to_vec(),
        SourceEncoding::Utf8Bom => {
            let mut out = Vec::with_capacity(3 + body.len());
            out.extend_from_slice(b"\xEF\xBB\xBF");
            out.extend_from_slice(body.as_bytes());
            out
        }
        SourceEncoding::Utf16LeBom => {
            let mut out = Vec::with_capacity(2 + body.len() * 2);
            out.extend_from_slice(b"\xFF\xFE");
            for u in body.encode_utf16() {
                out.extend_from_slice(&u.to_le_bytes());
            }
            out
        }
        SourceEncoding::Utf16BeBom => {
            let mut out = Vec::with_capacity(2 + body.len() * 2);
            out.extend_from_slice(b"\xFE\xFF");
            for u in body.encode_utf16() {
                out.extend_from_slice(&u.to_be_bytes());
            }
            out
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ViewBlock {
    pub selector: String,
    pub start_line: usize,
    pub end_line: usize,
    pub numbered_source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ViewFileResult {
    pub display_path: String,
    pub path: String,
    pub blocks: Vec<ViewBlock>,
}

#[derive(Parser, Debug)]
#[command(
    name = "splice",
    about = "Tree-sitter AST symbol surgeon, atomic patcher & auto-test gate"
)]
struct Cli {
    #[command(subcommand)]
    cmd: SubCmd,
}

#[derive(Subcommand, Debug)]
enum SubCmd {
    /// Read exact symbol/method (Py/TS/JS/Go/Rust/C/C++/Solidity/Vyper/Move), line range, or Markdown heading across 1+ files
    View {
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        #[arg(long = "symbol")]
        symbols: Vec<String>,
        #[arg(long, default_value = "")]
        heading: String,
        #[arg(long, default_value = "")]
        lines: String,
        /// Emit content-hashed line anchors (`11:a3|...`) for zero-ambiguity edits
        #[arg(long)]
        hashline: bool,
        #[arg(long)]
        json: bool,
    },
    /// Atomically apply UTF-8/CRLF-safe, Tree-sitter syntax-verified multi-file edits
    Apply {
        #[arg(long, default_value = ".")]
        cwd: PathBuf,
        #[arg(long)]
        stdin: bool,
        #[arg(long)]
        b64: Option<String>,
        #[arg(long)]
        spec: Option<PathBuf>,
        #[arg(long)]
        unlink_spec: bool,
        /// Validate and preview the staged bytes without writing files or running tests
        #[arg(long, conflicts_with_all = ["unlink_spec","test","test_cmd","rollback_on_test_fail"])]
        dry_run: bool,
        /// Require verified content-hashed `L:HH` line anchors on replace edits (fail-closed on stale hashes)
        #[arg(long)]
        hashline: bool,
        #[arg(long)]
        test: bool,
        #[arg(long, default_value = "")]
        test_cmd: String,
        #[arg(long)]
        rollback_on_test_fail: bool,
        #[arg(long)]
        json: bool,
    },
    /// Sub-50ms UTF-8, Tree-sitter syntax, conflict-marker & local-import verifier (+ optional --test or --hook)
    Check {
        #[arg(default_value = ".")]
        root: PathBuf,
        #[arg(long)]
        test: bool,
        #[arg(long, default_value = "")]
        test_cmd: String,
        /// PostToolUse hook mode: reads Claude/Codex/Antigravity stdin JSON and checks edited file syntax in <10ms
        #[arg(long)]
        hook: bool,
        #[arg(long)]
        json: bool,
    },
    /// Tree-sitter AST-exact workspace symbol rename across Py/TS/JS/Go/Rust/C/C++/Solidity/Vyper/Move (ignores comments & strings)
    Rename {
        old_name: String,
        new_name: String,
        #[arg(default_value = ".")]
        root: PathBuf,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        test: bool,
        #[arg(long, default_value = "")]
        test_cmd: String,
        #[arg(long)]
        rollback_on_test_fail: bool,
        #[arg(long)]
        json: bool,
    },
    /// Tree-sitter structural AST pattern codemod/rewrite across Py/TS/JS/Go/Rust/C/C++/Solidity/Vyper/Move (supports $VAR & $$$ARGS)
    Rewrite {
        pattern: String,
        replacement: String,
        #[arg(default_value = ".")]
        root: PathBuf,
        #[arg(long, default_value = "")]
        ext: String,
        #[arg(long)]
        no_tests: bool,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        test: bool,
        #[arg(long, default_value = "")]
        test_cmd: String,
        #[arg(long)]
        rollback_on_test_fail: bool,
        #[arg(long)]
        json: bool,
    },
}

fn md_heading_re() -> &'static (Regex, Regex) {
    static RE: OnceLock<(Regex, Regex)> = OnceLock::new();
    RE.get_or_init(|| {
        let md = Regex::new(r"^(#{1,6})\s+(.+?)\s*$").unwrap();
        let lr = Regex::new(r"(?i)^\s*L?(\d+)\s*[-:]\s*L?(\d+)\s*$").unwrap();
        (md, lr)
    })
}

fn find_md_section_span(lines: &[&str], heading_query: &str) -> Option<(usize, usize)> {
    let (md_re, _) = md_heading_re();
    let q = heading_query
        .trim()
        .trim_start_matches('#')
        .trim()
        .to_lowercase();
    let mut start_idx: Option<usize> = None;
    let mut start_lvl = 0usize;
    for (idx, &ln) in lines.iter().enumerate() {
        if let Some(cap) = md_re.captures(ln) {
            let lvl = cap[1].len();
            let title = cap[2].trim().to_lowercase();
            if let Some(s) = start_idx {
                if lvl <= start_lvl {
                    return Some((s + 1, idx));
                }
            } else if title.contains(&q) {
                start_idx = Some(idx);
                start_lvl = lvl;
            }
        }
    }
    start_idx.map(|s| (s + 1, lines.len()))
}

fn parse_line_range(spec: &str, total_lines: usize) -> Option<(usize, usize)> {
    let (_, lr_re) = md_heading_re();
    let cap = lr_re.captures(spec)?;
    let s = cap[1].parse::<usize>().ok()?.max(1);
    let e = cap[2].parse::<usize>().ok()?.max(s).min(total_lines);
    Some((s, e))
}

fn format_lines(lines: &[&str], s_1idx: usize, e_1idx: usize, hashline: bool) -> String {
    if lines.is_empty() || s_1idx > lines.len() {
        return String::new();
    }
    let end = e_1idx.min(lines.len());
    (s_1idx..=end)
        .map(|ln_no| {
            let text = lines[ln_no - 1];
            if hashline {
                format_hashline(ln_no, text)
            } else {
                format!("{ln_no:4}: {text}")
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn decode_source_text(raw_b: &[u8], label: &str) -> Result<(String, SourceEncoding), String> {
    let (text, enc) = if let Some(rest) = raw_b.strip_prefix(b"\xEF\xBB\xBF") {
        (
            std::str::from_utf8(rest)
                .map_err(|e| format!("`{label}` is not valid UTF-8: {e}"))?
                .to_string(),
            SourceEncoding::Utf8Bom,
        )
    } else if let Some(rest) = raw_b.strip_prefix(b"\xFF\xFE") {
        if rest.len() % 2 != 0 {
            return Err(format!("`{label}` has truncated UTF-16LE byte length"));
        }
        let units: Vec<u16> = rest
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        (
            char::decode_utf16(units)
                .collect::<Result<String, _>>()
                .map_err(|e| format!("`{label}` invalid UTF-16LE: {e}"))?,
            SourceEncoding::Utf16LeBom,
        )
    } else if let Some(rest) = raw_b.strip_prefix(b"\xFE\xFF") {
        if rest.len() % 2 != 0 {
            return Err(format!("`{label}` has truncated UTF-16BE byte length"));
        }
        let units: Vec<u16> = rest
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        (
            char::decode_utf16(units)
                .collect::<Result<String, _>>()
                .map_err(|e| format!("`{label}` invalid UTF-16BE: {e}"))?,
            SourceEncoding::Utf16BeBom,
        )
    } else {
        if raw_b.contains(&0) {
            return Err(format!(
                "Canonical text encoding required for {label}: unexpected NUL without a UTF-16 BOM"
            ));
        }
        (
            std::str::from_utf8(raw_b)
                .map_err(|e| format!("{label} is not valid UTF-8: {e}. For legacy encodings such as GBK, confirm the encoding and convert a copy to UTF-8 before editing."))?
                .to_string(),
            SourceEncoding::Utf8,
        )
    };
    Ok((text, enc))
}

pub(crate) fn decode_source_bytes_with_encoding(
    raw_b: &[u8],
    label: &str,
) -> Result<(String, &'static str, SourceEncoding), String> {
    let (text, enc) = decode_source_text(raw_b, label)?;
    let nl = if text.contains("\r\n") { "\r\n" } else { "\n" };
    Ok((text.replace("\r\n", "\n"), nl, enc))
}

// An LF-normalized edit cannot tell which old separator belongs to an added
// or deleted line. Keep each original separator by position or stop before writing.
pub(crate) fn encode_edited_source(
    original: &[u8],
    content_lf: &str,
    nl_sep: &str,
    enc: SourceEncoding,
) -> Result<Vec<u8>, String> {
    if content_lf.contains('\0') {
        return Err("NUL in edited source. Verify the text encoding before editing.".into());
    }
    if nl_sep == "\r\n" {
        let (source, _) = decode_source_text(original, "source")?;
        if source
            .split_inclusive('\n')
            .any(|s| s.ends_with('\n') && !s.ends_with("\r\n"))
        {
            if source.matches('\n').count() != content_lf.matches('\n').count()
                || source.ends_with('\n') != content_lf.ends_with('\n')
            {
                return Err("mixed LF/CRLF: changing line count or final newline requires an explicit line-ending decision".into());
            }
            let mut out = String::with_capacity(content_lf.len());
            for (old, new) in source
                .split_inclusive('\n')
                .zip(content_lf.split_inclusive('\n'))
            {
                if old.ends_with("\r\n") {
                    out.push_str(new.strip_suffix('\n').unwrap_or(new));
                    out.push_str("\r\n");
                } else {
                    out.push_str(new);
                }
            }
            return Ok(encode_source_bytes(&out, "\n", enc));
        }
    }
    Ok(encode_source_bytes(content_lf, nl_sep, enc))
}

fn preview_file(
    path: &str,
    before: Option<&[u8]>,
    after: &[u8],
) -> Result<serde_json::Value, String> {
    let (old, _) = decode_source_text(before.unwrap_or_default(), path)?;
    let (new, enc) = decode_source_text(after, path)?;
    let lf = new.matches('\n').count();
    let crlf = new.matches("\r\n").count();
    let endings = match (lf, crlf) {
        (0, _) => "none",
        (_, 0) => "lf",
        (n, m) if n == m => "crlf",
        _ => "mixed",
    };
    let encoding = match enc {
        SourceEncoding::Utf8 | SourceEncoding::Utf8Bom => "utf-8",
        SourceEncoding::Utf16LeBom => "utf-16le",
        SourceEncoding::Utf16BeBom => "utf-16be",
    };
    let first = (old != new).then(|| {
        old.split_inclusive('\n')
            .zip(new.split_inclusive('\n'))
            .take_while(|(a, b)| a == b)
            .count()
            + 1
    });
    Ok(json!({
        "path": path, "created": before.is_none(), "changed": before != Some(after),
        "encoding": encoding, "bom": enc != SourceEncoding::Utf8,
        "line_endings": endings, "first_changed_line": first,
        "bytes_before": before.map_or(0, |v| v.len()), "bytes_after": after.len()
    }))
}

pub(crate) fn decode_source_bytes_clean(
    raw_b: &[u8],
    label: &str,
) -> Result<(String, &'static str), String> {
    decode_source_bytes_with_encoding(raw_b, label).map(|(s, nl, _)| (s, nl))
}

pub fn view_single_file(
    target: &Path,
    symbols: &[String],
    heading: &str,
    line_range: &str,
) -> Result<ViewFileResult, String> {
    view_single_file_ex(target, symbols, heading, line_range, false)
}

pub fn view_single_file_ex(
    target: &Path,
    symbols: &[String],
    heading: &str,
    line_range: &str,
    hashline: bool,
) -> Result<ViewFileResult, String> {
    if !target.exists() {
        return Err(format!(
            "[splice view] file not found: {}",
            target.display()
        ));
    }
    let canon = fs::canonicalize(target).unwrap_or_else(|_| target.to_path_buf());
    let raw_b = fs::read(&canon).map_err(|e| e.to_string())?;
    let raw = decode_source_bytes_clean(&raw_b, &target.to_string_lossy())
        .map(|(s, _)| s)
        .unwrap_or_else(|_| String::from_utf8_lossy(&raw_b).to_string());
    let lines: Vec<&str> = raw.lines().collect();
    let ext = canon
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let mut blocks = Vec::new();

    if !line_range.is_empty() {
        let Some((s_ln, e_ln)) = parse_line_range(line_range, lines.len().max(1)) else {
            return Err(format!(
                "[splice view] invalid --lines '{line_range}' (expected START-END, e.g. 10-45)"
            ));
        };
        blocks.push(ViewBlock {
            selector: format!("L{s_ln}-L{e_ln}"),
            start_line: s_ln,
            end_line: e_ln,
            numbered_source: format_lines(&lines, s_ln, e_ln, hashline),
        });
    } else if !heading.is_empty() {
        let Some((s_ln, e_ln)) = find_md_section_span(&lines, heading) else {
            return Err(format!(
                "[splice view] heading '{heading}' not found in {}",
                target.display()
            ));
        };
        blocks.push(ViewBlock {
            selector: heading.to_string(),
            start_line: s_ln,
            end_line: e_ln,
            numbered_source: format_lines(&lines, s_ln, e_ln, hashline),
        });
    } else if !symbols.is_empty() {
        for sym in symbols {
            let Some(sp) = find_symbol_span(&raw, &ext, sym) else {
                return Err(format!(
                    "[splice view] symbol '{sym}' not found in {}",
                    target.display()
                ));
            };
            blocks.push(ViewBlock {
                selector: sym.clone(),
                start_line: sp.start_line,
                end_line: sp.end_line,
                numbered_source: format_lines(&lines, sp.start_line, sp.end_line, hashline),
            });
        }
    } else if ast::language_for_ext(&ext).is_some()
        && ((ext == "py" && !hashline) || lines.len() > 140)
    {
        let items = scan_symbols(&raw, &ext);
        let outline = items
            .iter()
            .map(|it| {
                let pad = if it.qual.contains('.') { "  " } else { "" };
                format!(
                    "{pad}L{}-L{}: {} {}",
                    it.start_line, it.end_line, it.kind, it.qual
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        blocks.push(ViewBlock {
            selector: "<outline>".to_string(),
            start_line: 1,
            end_line: lines.len(),
            numbered_source: outline,
        });
    } else {
        let cap = lines.len().min(160);
        let sel = if cap == lines.len() {
            "<full>"
        } else {
            "<head>"
        };
        blocks.push(ViewBlock {
            selector: sel.to_string(),
            start_line: 1,
            end_line: cap,
            numbered_source: format_lines(&lines, 1, cap, hashline),
        });
    }

    Ok(ViewFileResult {
        display_path: target.to_string_lossy().to_string(),
        path: canon.to_string_lossy().replace('\\', "/"),
        blocks,
    })
}

pub(crate) fn purge_stale_pyc(py_file: &Path) {
    let Some(parent) = py_file.parent() else {
        return;
    };
    let cache_dir = parent.join("__pycache__");
    if !cache_dir.is_dir() {
        return;
    }
    let stem = format!(
        "{}.",
        py_file.file_stem().and_then(|s| s.to_str()).unwrap_or("")
    );
    if let Ok(rd) = fs::read_dir(&cache_dir) {
        for entry in rd.flatten() {
            let nm = entry.file_name().to_string_lossy().to_string();
            if nm.starts_with(&stem) && (nm.ends_with(".pyc") || nm.ends_with(".pyo")) {
                let _ = fs::remove_file(entry.path());
            }
        }
    }
}

fn restore_backups(backups: &HashMap<PathBuf, Option<Vec<u8>>>) {
    for (p, orig) in backups {
        match orig {
            None => {
                let _ = fs::remove_file(p);
            }
            Some(bytes) => {
                let _ = write_file_atomic(p, bytes).or_else(|_| fs::write(p, bytes));
                if p.extension().and_then(|e| e.to_str()) == Some("py") {
                    purge_stale_pyc(p);
                }
            }
        }
    }
}

fn emit_check_human(payload: &CheckPayload) {
    let mut count_parts = vec![
        format!("{} py", payload.checked_py_files),
        format!("{} ts/js", payload.checked_ts_js_files),
        format!("{} rs/go/c", payload.checked_rs_go_c_files),
    ];
    if payload.checked_cpp_files > 0 {
        count_parts.push(format!("{} cpp", payload.checked_cpp_files));
    }
    if payload.checked_sol_files > 0 {
        count_parts.push(format!("{} sol", payload.checked_sol_files));
    }
    if payload.checked_vy_files > 0 {
        count_parts.push(format!("{} vy", payload.checked_vy_files));
    }
    if payload.checked_move_files > 0 {
        count_parts.push(format!("{} move", payload.checked_move_files));
    }
    let counts = count_parts.join(", ");
    if payload.ok {
        let mut msg =
            format!("[splice check] OK — ({counts}) UTF-8, Tree-sitter AST & local-import clean");
        if let Some(tr) = &payload.test_result {
            msg.push_str(&format!(" + tests PASSED (`{}`)", tr.command));
        }
        println!("{msg} in {} ms", payload.elapsed_ms);
        if let Some(tr) = &payload.test_result {
            if !tr.output.is_empty() {
                let lines: Vec<&str> = tr.output.lines().collect();
                let start = lines.len().saturating_sub(6);
                println!("{}", lines[start..].join("\n"));
            }
        }
    } else {
        println!(
            "[splice check] FAILED ({} issue(s)) in {} ms:\n{}",
            payload.issues.len(),
            payload.elapsed_ms,
            payload
                .issues
                .iter()
                .map(|x| format!("  - {x}"))
                .collect::<Vec<_>>()
                .join("\n")
        );
        if let Some(tr) = &payload.test_result {
            if !tr.ok && !tr.output.is_empty() {
                println!("\n## Failing Test Output\n{}", tr.output);
            }
        }
    }
}

pub fn apply_spec_silent(cwd: &Path, raw_spec: &str) -> i32 {
    apply_spec_inner(
        cwd,
        raw_spec,
        false,
        "",
        false,
        false,
        ApplyMode::Silent,
        false,
    )
}

pub fn apply_spec_str(
    cwd: &Path,
    raw_spec: &str,
    run_tests: bool,
    test_cmd_override: &str,
    rollback_on_test_fail: bool,
    as_json: bool,
) -> i32 {
    apply_spec_str_ex(
        cwd,
        raw_spec,
        run_tests,
        test_cmd_override,
        rollback_on_test_fail,
        as_json,
        false,
    )
}

pub fn apply_spec_str_ex(
    cwd: &Path,
    raw_spec: &str,
    run_tests: bool,
    test_cmd_override: &str,
    rollback_on_test_fail: bool,
    as_json: bool,
    strict_hashline: bool,
) -> i32 {
    apply_spec_inner(
        cwd,
        raw_spec,
        run_tests,
        test_cmd_override,
        rollback_on_test_fail,
        as_json,
        ApplyMode::Apply,
        strict_hashline,
    )
}

fn lexical_normalize_path(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in p.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                if !matches!(
                    out.components().next_back(),
                    Some(std::path::Component::RootDir | std::path::Component::Prefix(_))
                ) {
                    out.pop();
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn resolve_tx_path(cwd_canon: &Path, raw_path: &str) -> PathBuf {
    let rel_p = Path::new(raw_path);
    let joined = if rel_p.is_absolute() {
        rel_p.to_path_buf()
    } else {
        cwd_canon.join(rel_p)
    };
    let clean = lexical_normalize_path(&joined);
    if clean.exists() {
        return fs::canonicalize(&clean).unwrap_or(clean);
    }
    // Canonicalize the deepest existing ancestor so symlinks / Windows drive-letter casing match.
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let mut probe = clean.as_path();
    while let Some(name) = probe.file_name() {
        tail.push(name.to_os_string());
        let Some(parent) = probe.parent() else {
            break;
        };
        if parent.exists() {
            let mut base = fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
            for seg in tail.into_iter().rev() {
                base.push(seg);
            }
            return base;
        }
        probe = parent;
    }
    clean
}

fn tx_path_key(p: &Path) -> String {
    let s = p.to_string_lossy().replace('\\', "/");
    #[cfg(windows)]
    {
        s.to_ascii_lowercase()
    }
    #[cfg(not(windows))]
    {
        s
    }
}

#[derive(PartialEq, Eq)]
enum ApplyMode {
    Apply,
    Silent,
    Preview,
}

#[allow(clippy::too_many_arguments)]
fn apply_spec_inner(
    cwd: &Path,
    raw_spec: &str,
    run_tests: bool,
    test_cmd_override: &str,
    rollback_on_test_fail: bool,
    as_json: bool,
    mode: ApplyMode,
    strict_hashline: bool,
) -> i32 {
    let dry_run = mode == ApplyMode::Preview;
    let t0 = Instant::now();
    let cwd_canon = fs::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf());
    let ops = match parse_edit_spec(raw_spec) {
        Ok(o) if !o.is_empty() => o,
        Ok(_) => {
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "ok": false,
                        "rolled_back": false,
                        "error": "[splice apply] expected a non-empty edit transaction."
                    }))
                    .unwrap_or_default()
                );
            } else {
                eprintln!("[splice apply] expected a non-empty edit transaction.");
            }
            return 1;
        }
        Err(e) => {
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({"ok": false, "rolled_back": false, "error": format!("Spec parse error: {e}")})).unwrap_or_default()
                );
            } else {
                eprintln!("[splice apply] Spec parse error: {e}");
            }
            return 1;
        }
    };

    let mut touched_paths: Vec<PathBuf> = Vec::new();
    let mut key_to_path: HashMap<String, PathBuf> = HashMap::new();
    let mut backups: HashMap<PathBuf, Option<Vec<u8>>> = HashMap::new();
    let mut working_text: HashMap<PathBuf, (String, &'static str)> = HashMap::new();
    let mut file_encodings: HashMap<PathBuf, SourceEncoding> = HashMap::new();
    let mut staged_bytes: HashMap<PathBuf, Vec<u8>> = HashMap::new();
    let mut applied_summary: Vec<serde_json::Value> = Vec::new();
    let mut labels = Vec::new();
    let mut preview = Vec::new();
    let mut write_started = false;

    let tx_res: Result<(), String> = (|| {
        let mut idx = 0usize;
        while idx < ops.len() {
            let item = &ops[idx];
            let resolved = resolve_tx_path(&cwd_canon, &item.path);
            let pkey = tx_path_key(&resolved);
            let p = key_to_path.entry(pkey.clone()).or_insert(resolved).clone();
            if !backups.contains_key(&p) {
                if p.exists() {
                    let raw_b = fs::read(&p).map_err(|e| e.to_string())?;
                    let (clean_lf, nl, enc) =
                        decode_source_bytes_with_encoding(&raw_b, &item.path)?;
                    working_text.insert(p.clone(), (clean_lf, nl));
                    file_encodings.insert(p.clone(), enc);
                    backups.insert(p.clone(), Some(raw_b));
                } else {
                    working_text.insert(p.clone(), (String::new(), "\n"));
                    file_encodings.insert(p.clone(), SourceEncoding::Utf8);
                    backups.insert(p.clone(), None);
                }
                touched_paths.push(p.clone());
                labels.push(item.path.as_str());
            }

            let (cur_lf, nl_sep) = working_text.get(&p).cloned().unwrap();
            let op_kind = if item.op.is_empty() {
                if item.anchor.is_some() {
                    "hashline"
                } else {
                    "replace"
                }
            } else {
                item.op.as_str()
            };

            let is_explicit_hl = op_kind == "hashline"
                || item.anchor.is_some()
                || (strict_hashline && op_kind == "replace");
            let snapshot_lines: Vec<&str> = if is_explicit_hl || (op_kind == "replace" && !item.all)
            {
                let body = cur_lf.strip_suffix('\n').unwrap_or(&cur_lf);
                if body.is_empty() && !cur_lf.ends_with('\n') {
                    Vec::new()
                } else if body.is_empty() {
                    vec![""]
                } else {
                    body.split('\n').collect()
                }
            } else {
                Vec::new()
            };
            let is_opportunistic_hl = !is_explicit_hl
                && op_kind == "replace"
                && !item.all
                && matches!(
                    resolve_hashline_edit(
                        &snapshot_lines,
                        &item
                            .old
                            .trim_start_matches('\u{FEFF}')
                            .replace("\r\n", "\n"),
                        &item
                            .new
                            .trim_start_matches('\u{FEFF}')
                            .replace("\r\n", "\n"),
                    ),
                    HashlineAttempt::Resolved(_)
                );

            if is_explicit_hl || is_opportunistic_hl {
                let mut batch: Vec<(usize, String, String, String)> = Vec::new();
                let mut j = idx;
                while j < ops.len() {
                    let cand = &ops[j];
                    let cand_key = tx_path_key(&resolve_tx_path(&cwd_canon, &cand.path));
                    if cand_key != pkey {
                        break;
                    }
                    let cand_op = if cand.op.is_empty() {
                        if cand.anchor.is_some() {
                            "hashline"
                        } else {
                            "replace"
                        }
                    } else {
                        cand.op.as_str()
                    };
                    let cand_explicit = cand_op == "hashline"
                        || cand.anchor.is_some()
                        || (strict_hashline && cand_op == "replace");
                    let cand_anchor = cand
                        .anchor
                        .as_deref()
                        .unwrap_or(&cand.old)
                        .trim_start_matches('\u{FEFF}')
                        .replace("\r\n", "\n");
                    let cand_new = cand
                        .new
                        .trim_start_matches('\u{FEFF}')
                        .replace("\r\n", "\n");
                    let cand_ok = cand_explicit
                        || (cand_op == "replace"
                            && !cand.all
                            && matches!(
                                resolve_hashline_edit(&snapshot_lines, &cand_anchor, &cand_new),
                                HashlineAttempt::Resolved(_)
                            ));
                    if !cand_ok {
                        break;
                    }
                    batch.push((j, cand.path.clone(), cand_anchor, cand_new));
                    j += 1;
                }
                let pairs: Vec<(&str, &str)> = batch
                    .iter()
                    .map(|(_, _, a, n)| (a.as_str(), n.as_str()))
                    .collect();
                let (updated, spans) = apply_hashline_edits_batch(&cur_lf, &pairs)
                    .map_err(|e| format!("`{}`: {e}", item.path))?;
                working_text.insert(p.clone(), (updated, nl_sep));
                for ((op_i, path_s, _, _), (s_ln, e_ln)) in batch.into_iter().zip(spans) {
                    applied_summary.push(json!({
                        "index": op_i,
                        "path": path_s,
                        "op": "hashline",
                        "lines": format!("L{s_ln}-L{e_ln}"),
                        "matches": 1
                    }));
                }
                idx = j;
                continue;
            }
            match op_kind {
                "write" => {
                    let body = item
                        .content
                        .as_deref()
                        .unwrap_or(&item.new)
                        .trim_start_matches('\u{FEFF}');
                    working_text.insert(p.clone(), (body.replace("\r\n", "\n"), nl_sep));
                    applied_summary.push(json!({"index": idx, "path": item.path, "op": "write"}));
                }
                "append" => {
                    let body = item
                        .content
                        .as_deref()
                        .unwrap_or(&item.new)
                        .trim_start_matches('\u{FEFF}')
                        .replace("\r\n", "\n");
                    let merged = if cur_lf.is_empty() {
                        body
                    } else if cur_lf.ends_with('\n') {
                        format!("{cur_lf}{body}")
                    } else {
                        format!("{cur_lf}\n{body}")
                    };
                    working_text.insert(p.clone(), (merged, nl_sep));
                    applied_summary.push(json!({"index": idx, "path": item.path, "op": "append"}));
                }
                "prepend" => {
                    let body = item
                        .content
                        .as_deref()
                        .unwrap_or(&item.new)
                        .trim_start_matches('\u{FEFF}')
                        .replace("\r\n", "\n");
                    let merged = if cur_lf.is_empty() {
                        body
                    } else if body.ends_with('\n') {
                        format!("{body}{cur_lf}")
                    } else {
                        format!("{body}\n{cur_lf}")
                    };
                    working_text.insert(p.clone(), (merged, nl_sep));
                    applied_summary.push(json!({"index": idx, "path": item.path, "op": "prepend"}));
                }
                "replace" => {
                    let old_lf = item
                        .old
                        .trim_start_matches('\u{FEFF}')
                        .replace("\r\n", "\n");
                    let new_lf = item
                        .new
                        .trim_start_matches('\u{FEFF}')
                        .replace("\r\n", "\n");
                    let (updated, cnt) = replace_crlf_tolerant_with_hint(
                        &cur_lf,
                        &old_lf,
                        &new_lf,
                        item.all,
                        item.line_hint.as_deref(),
                    )
                    .map_err(|e| format!("`{}`: {e}", item.path))?;
                    working_text.insert(p.clone(), (updated, nl_sep));
                    applied_summary.push(
                        json!({"index": idx, "path": item.path, "op": "replace", "matches": cnt}),
                    );
                }
                "replace_symbol" => {
                    let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
                    let sp = find_symbol_span(&cur_lf, ext, &item.symbol).ok_or_else(|| {
                        format!("Symbol `{}` not found in `{}`.", item.symbol, item.path)
                    })?;
                    let indented = dedent_and_reindent(&item.new, sp.indent_col);
                    let src_lines: Vec<&str> = cur_lf.split('\n').collect();
                    let mut updated_lines: Vec<String> = src_lines[..sp.start_line - 1]
                        .iter()
                        .map(|s| (*s).to_string())
                        .collect();
                    updated_lines.extend(indented);
                    if sp.end_line < src_lines.len() {
                        updated_lines
                            .extend(src_lines[sp.end_line..].iter().map(|s| (*s).to_string()));
                    }
                    working_text.insert(p.clone(), (updated_lines.join("\n"), nl_sep));
                    applied_summary.push(json!({
                        "index": idx,
                        "path": item.path,
                        "op": "replace_symbol",
                        "symbol": item.symbol,
                        "lines": format!("L{}-L{}", sp.start_line, sp.end_line)
                    }));
                }
                "insert_after_symbol" => {
                    let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
                    let sp = find_symbol_span(&cur_lf, ext, &item.symbol).ok_or_else(|| {
                        format!("Symbol `{}` not found in `{}`.", item.symbol, item.path)
                    })?;
                    let raw_body = if !item.new.is_empty() {
                        item.new.as_str()
                    } else {
                        item.content.as_deref().unwrap_or("")
                    };
                    let indented = dedent_and_reindent(raw_body, sp.indent_col);
                    let src_lines: Vec<&str> = cur_lf.split('\n').collect();
                    let mut updated_lines: Vec<String> = src_lines[..sp.end_line]
                        .iter()
                        .map(|s| (*s).to_string())
                        .collect();
                    let prev_nonempty = updated_lines
                        .last()
                        .map(|l| !l.trim().is_empty())
                        .unwrap_or(false);
                    let first_nonempty = indented
                        .first()
                        .map(|l| !l.trim().is_empty())
                        .unwrap_or(false);
                    if prev_nonempty && first_nonempty {
                        updated_lines.push(String::new());
                    }
                    updated_lines.extend(indented);
                    if sp.end_line < src_lines.len() {
                        updated_lines
                            .extend(src_lines[sp.end_line..].iter().map(|s| (*s).to_string()));
                    }
                    working_text.insert(p.clone(), (updated_lines.join("\n"), nl_sep));
                    applied_summary.push(json!({
                        "index": idx,
                        "path": item.path,
                        "op": "insert_after_symbol",
                        "symbol": item.symbol,
                        "after_line": sp.end_line
                    }));
                }
                "insert_before_symbol" => {
                    let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
                    let sp = find_symbol_span(&cur_lf, ext, &item.symbol).ok_or_else(|| {
                        format!("Symbol `{}` not found in `{}`.", item.symbol, item.path)
                    })?;
                    let raw_body = if !item.new.is_empty() {
                        item.new.as_str()
                    } else {
                        item.content.as_deref().unwrap_or("")
                    };
                    let indented = dedent_and_reindent(raw_body, sp.indent_col);
                    let src_lines: Vec<&str> = cur_lf.split('\n').collect();
                    let mut updated_lines: Vec<String> = src_lines[..sp.start_line - 1]
                        .iter()
                        .map(|s| (*s).to_string())
                        .collect();
                    let last_ins_nonempty = indented
                        .last()
                        .map(|l| !l.trim().is_empty())
                        .unwrap_or(false);
                    updated_lines.extend(indented);
                    if sp.start_line - 1 < src_lines.len() {
                        let next_nonempty = !src_lines[sp.start_line - 1].trim().is_empty();
                        if last_ins_nonempty && next_nonempty {
                            updated_lines.push(String::new());
                        }
                        updated_lines.extend(
                            src_lines[sp.start_line - 1..]
                                .iter()
                                .map(|s| (*s).to_string()),
                        );
                    }
                    working_text.insert(p.clone(), (updated_lines.join("\n"), nl_sep));
                    applied_summary.push(json!({
                        "index": idx,
                        "path": item.path,
                        "op": "insert_before_symbol",
                        "symbol": item.symbol,
                        "before_line": sp.start_line
                    }));
                }
                "delete_symbol" => {
                    let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
                    let sp = find_symbol_span(&cur_lf, ext, &item.symbol).ok_or_else(|| {
                        format!("Symbol `{}` not found in `{}`.", item.symbol, item.path)
                    })?;
                    let src_lines: Vec<&str> = cur_lf.split('\n').collect();
                    let mut updated_lines: Vec<String> = src_lines[..sp.start_line - 1]
                        .iter()
                        .map(|s| (*s).to_string())
                        .collect();
                    let mut tail_start = sp.end_line;
                    if updated_lines
                        .last()
                        .map(|l| l.trim().is_empty())
                        .unwrap_or(false)
                        && src_lines
                            .get(tail_start)
                            .map(|l| l.trim().is_empty())
                            .unwrap_or(false)
                    {
                        tail_start += 1;
                    }
                    if tail_start < src_lines.len() {
                        updated_lines
                            .extend(src_lines[tail_start..].iter().map(|s| (*s).to_string()));
                    }
                    working_text.insert(p.clone(), (updated_lines.join("\n"), nl_sep));
                    applied_summary.push(json!({
                        "index": idx,
                        "path": item.path,
                        "op": "delete_symbol",
                        "symbol": item.symbol,
                        "lines": format!("L{}-L{}", sp.start_line, sp.end_line)
                    }));
                }
                other => return Err(format!("Unsupported op `{other}` at index {idx}")),
            }
            idx += 1;
        }

        for (p, label) in touched_paths.iter().zip(labels) {
            let (final_lf, nl_sep) = working_text.get(p).unwrap();
            let enc = file_encodings
                .get(p)
                .copied()
                .unwrap_or(SourceEncoding::Utf8);
            let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
            if !fname.ends_with(".d.ts") {
                verify_syntax(final_lf, ext).map_err(|e| format!("in `{fname}`: {e}"))?;
            }
            let original = backups[p].as_deref();
            let staged = encode_edited_source(original.unwrap_or_default(), final_lf, nl_sep, enc)
                .map_err(|err| format!("{label}: {err}"))?;
            if dry_run {
                preview.push(preview_file(label, original, &staged)?);
            } else {
                staged_bytes.insert(p.clone(), staged);
            }
        }

        if dry_run {
            return Ok(());
        }
        for p in &touched_paths {
            if let Some(parent) = p.parent() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            write_started = true;
            write_file_atomic(p, staged_bytes.get(p).unwrap()).map_err(|e| e.to_string())?;
            if p.extension().and_then(|e| e.to_str()) == Some("py") {
                purge_stale_pyc(p);
            }
        }
        Ok(())
    })();

    if let Err(err) = tx_res {
        if write_started {
            restore_backups(&backups);
        }
        if as_json {
            println!(
                "{}",
                serde_json::to_string_pretty(
                    &json!({"ok": false, "dry_run": dry_run, "rolled_back": !dry_run, "error": err})
                )
                .unwrap_or_default()
            );
        } else {
            let status = if dry_run {
                "PREVIEW FAILED"
            } else {
                "ABORTED & ROLLED BACK"
            };
            eprintln!("[splice apply] {status}: {err}");
        }
        return 1;
    }

    if dry_run {
        if as_json {
            println!(
                "{}",
                json!({"ok":true,"dry_run":true,"files_updated":0,"rolled_back":false,
                "files":preview,"ops_planned":applied_summary.len()})
            );
        } else {
            println!(
                "[splice apply] PREVIEW: {} file(s), no writes or tests",
                preview.len()
            );
            for file in preview {
                println!(
                    "  {}: {}{} {}, {} -> {} bytes, first changed line {}",
                    file["path"].as_str().unwrap_or_default(),
                    file["encoding"].as_str().unwrap_or_default(),
                    if file["bom"] == true { " + BOM" } else { "" },
                    file["line_endings"].as_str().unwrap_or_default(),
                    file["bytes_before"],
                    file["bytes_after"],
                    file["first_changed_line"]
                );
            }
        }
        return 0;
    }

    let check_opt = if run_tests || !test_cmd_override.trim().is_empty() {
        let cp = collect_check_payload(&cwd_canon, run_tests, test_cmd_override);
        if !cp.ok && rollback_on_test_fail {
            restore_backups(&backups);
            let elapsed_ms = (t0.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "ok": false,
                        "rolled_back": true,
                        "reason": "post_apply_check_or_test_failed",
                        "ops_attempted": applied_summary,
                        "check": cp,
                        "elapsed_ms": elapsed_ms,
                    }))
                    .unwrap_or_default()
                );
            } else {
                eprintln!(
                    "[splice apply] TEST/CHECK FAILED -> ATOMICALLY ROLLED BACK {} file(s) in {elapsed_ms} ms:\n{}",
                    touched_paths.len(),
                    cp.issues.iter().map(|x| format!("  - {x}")).collect::<Vec<_>>().join("\n")
                );
                if let Some(tr) = &cp.test_result {
                    if !tr.ok && !tr.output.is_empty() {
                        eprintln!("\n## Failing Test Output\n{}", tr.output);
                    }
                }
            }
            return 1;
        }
        Some(cp)
    } else {
        None
    };

    let elapsed_ms = (t0.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
    let overall_ok = check_opt.as_ref().map(|c| c.ok).unwrap_or(true);
    if mode == ApplyMode::Silent {
        return if overall_ok { 0 } else { 1 };
    }
    let blast_hits =
        blast::detect_untouched_blast_radius(&cwd_canon, &touched_paths, &backups, &working_text);
    let contract_warnings = if check_opt.is_none() {
        collect_check_payload(&cwd_canon, false, "").issues
    } else {
        Vec::new()
    };
    if as_json {
        let mut obj = json!({
            "ok": overall_ok,
            "rolled_back": false,
            "files_updated": touched_paths.len(),
            "ops_applied": applied_summary,
            "blast_radius": blast_hits,
            "contract_warnings": contract_warnings,
            "elapsed_ms": elapsed_ms,
        });
        if let Some(cp) = check_opt {
            obj["check"] = serde_json::to_value(cp).unwrap_or_default();
        }
        println!("{}", serde_json::to_string_pretty(&obj).unwrap_or_default());
    } else {
        println!(
            "[splice apply] OK — atomically updated {} file(s) ({} ops, encoding & Tree-sitter AST verified) in {elapsed_ms} ms",
            touched_paths.len(),
            applied_summary.len()
        );
        if !blast_hits.is_empty() {
            println!(
                "[BLAST RADIUS] Modified symbol signature(s) still referenced in {} untouched site(s) — verify callers:",
                blast_hits.len()
            );
            for bh in &blast_hits {
                println!(
                    "  - {}:{} ({}) — {}",
                    bh.file, bh.line, bh.symbol, bh.snippet
                );
            }
        }
        if !contract_warnings.is_empty() {
            println!(
                "[CONTRACT WARNING] {} cross-file import/export/arity mismatch(es) detected — fix before running:",
                contract_warnings.len()
            );
            for cw in contract_warnings.iter().take(8) {
                println!("  - {cw}");
            }
        }
        if let Some(cp) = &check_opt {
            emit_check_human(cp);
        }
    }
    if overall_ok {
        0
    } else {
        1
    }
}

fn push_unique_candidate_path(out: &mut Vec<PathBuf>, base_dir: &Path, raw: &str) {
    let t = raw.trim();
    if t.is_empty() || t.contains('\n') || t.contains('\r') {
        return;
    }
    let p = Path::new(t);
    let resolved = if p.is_absolute() {
        p.to_path_buf()
    } else {
        base_dir.join(p)
    };
    if !out.contains(&resolved) {
        out.push(resolved);
    }
}

fn collect_hook_paths_from_value(v: &serde_json::Value, base_dir: &Path, out: &mut Vec<PathBuf>) {
    let Some(obj) = v.as_object() else {
        return;
    };
    for key in ["file_path", "path", "TargetFile", "Path"] {
        if let Some(s) = obj.get(key).and_then(|x| x.as_str()) {
            push_unique_candidate_path(out, base_dir, s);
        }
    }
    if let Some(arr) = obj.get("paths").and_then(|x| x.as_array()) {
        for item in arr {
            if let Some(s) = item.as_str() {
                push_unique_candidate_path(out, base_dir, s);
            }
        }
    }
    if let Some(edits) = obj.get("edits").and_then(|x| x.as_array()) {
        for ed in edits {
            if let Some(eo) = ed.as_object() {
                for key in ["file_path", "path", "TargetFile", "Path"] {
                    if let Some(s) = eo.get(key).and_then(|x| x.as_str()) {
                        push_unique_candidate_path(out, base_dir, s);
                    }
                }
            }
        }
    }
    for key in ["patch", "input"] {
        if let Some(txt) = obj.get(key).and_then(|x| x.as_str()) {
            for ln in txt.lines() {
                let lt = ln.trim();
                if let Some(rest) = lt
                    .strip_prefix("*** Update File:")
                    .or_else(|| lt.strip_prefix("*** Add File:"))
                {
                    push_unique_candidate_path(out, base_dir, rest);
                }
            }
        }
    }
}

fn is_post_edit_supported_ext(ext: &str) -> bool {
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "py" | "ts"
            | "mts"
            | "cts"
            | "tsx"
            | "js"
            | "jsx"
            | "mjs"
            | "cjs"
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
            | "json"
            | "jsonc"
            | "toml"
    )
}

fn run_post_edit_hook(explicit_root: &Path) -> i32 {
    let mut payload = String::new();
    if !std::io::stdin().is_terminal() {
        let _ = std::io::stdin().read_to_string(&mut payload);
    }
    let trimmed = payload.trim();
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let mut candidates: Vec<PathBuf> = Vec::new();
    let mut mode = "cli";

    if trimmed.starts_with('{') {
        if let Ok(serde_json::Value::Object(map)) =
            serde_json::from_str::<serde_json::Value>(trimmed)
        {
            let hook_cwd = map
                .get("cwd")
                .and_then(|x| x.as_str())
                .filter(|s| !s.trim().is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| cwd.clone());
            if map.contains_key("hookEventName") || map.contains_key("toolCall") {
                mode = "antigravity";
                if let Some(args) = map.get("toolCall").and_then(|tc| tc.get("args")) {
                    collect_hook_paths_from_value(args, &hook_cwd, &mut candidates);
                }
            } else if map.contains_key("hook_event_name") || map.contains_key("tool_input") {
                mode = "claude";
                if let Some(ti) = map.get("tool_input") {
                    collect_hook_paths_from_value(ti, &hook_cwd, &mut candidates);
                }
            }
        }
    } else if !trimmed.is_empty() {
        push_unique_candidate_path(&mut candidates, &cwd, trimmed);
    }
    if candidates.is_empty() && explicit_root.is_file() {
        candidates.push(explicit_root.to_path_buf());
    }

    let mut issues: Vec<String> = Vec::new();
    for path in candidates {
        let Ok(meta) = fs::metadata(&path) else {
            continue;
        };
        if !meta.is_file() || meta.len() >= 2_000_000 {
            continue;
        }
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        if !is_post_edit_supported_ext(ext) {
            continue;
        }
        let Ok(raw) = fs::read(&path) else {
            continue;
        };
        let Ok((text, _)) = decode_source_bytes_clean(&raw, &path.display().to_string()) else {
            issues.push(format!(
                "{}: non-UTF-8/UTF-16 bytes after edit",
                path.display()
            ));
            continue;
        };
        if text.lines().any(|l| {
            l.starts_with("<<<<<<< ") || l.trim_end() == "=======" || l.starts_with(">>>>>>> ")
        }) {
            issues.push(format!(
                "{}: unresolved git conflict marker (`<<<<<<<` / `=======` / `>>>>>>>`)",
                path.display()
            ));
            continue;
        }
        if let Err(err) = verify_syntax(&text, ext) {
            let disp = path.to_string_lossy().replace('\\', "/");
            issues.push(format!("{disp}: {err}"));
        }
    }

    match mode {
        "claude" => {
            if !issues.is_empty() {
                let ctx = format!(
                    "[ap splice check] Syntax issue detected immediately after edit:\n- {}\nFix before proceeding.",
                    issues.join("\n- ")
                );
                println!(
                    "{}",
                    json!({
                        "hookSpecificOutput": {
                            "hookEventName": "PostToolUse",
                            "additionalContext": ctx
                        }
                    })
                );
            }
            0
        }
        "antigravity" => {
            println!("{{}}");
            if !issues.is_empty() {
                eprintln!("[ap splice check] {}", issues.join("; "));
            }
            0
        }
        _ => {
            if issues.is_empty() {
                0
            } else {
                for iss in &issues {
                    eprintln!("[ap splice check] {iss}");
                }
                2
            }
        }
    }
}

pub fn run_cli(args: &[String]) -> i32 {
    let cli = match Cli::try_parse_from(args) {
        Ok(c) => c,
        Err(e) => {
            let code = if e.use_stderr() { 2 } else { 0 };
            let _ = e.print();
            return code;
        }
    };
    match cli.cmd {
        SubCmd::View {
            paths,
            symbols,
            heading,
            lines,
            hashline,
            json: as_json,
        } => {
            let mut results = Vec::new();
            for p in &paths {
                match view_single_file_ex(p, &symbols, &heading, &lines, hashline) {
                    Ok(r) => results.push(r),
                    Err(e) => {
                        emit_err(as_json, &e);
                        return 1;
                    }
                }
            }
            if as_json {
                if results.len() == 1 {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "path": results[0].path,
                            "blocks": results[0].blocks,
                        }))
                        .unwrap_or_default()
                    );
                } else {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "path": results[0].path,
                            "blocks": results[0].blocks,
                            "files": results,
                        }))
                        .unwrap_or_default()
                    );
                }
            } else {
                for r in results {
                    for b in r.blocks {
                        println!(
                            "# {} :: {} [L{}-L{}]\n{}\n",
                            r.display_path, b.selector, b.start_line, b.end_line, b.numbered_source
                        );
                    }
                }
            }
            0
        }
        SubCmd::Apply {
            cwd,
            stdin,
            b64,
            spec,
            unlink_spec,
            dry_run,
            hashline,
            test,
            test_cmd,
            rollback_on_test_fail,
            json: as_json,
        } => {
            let mut spec_file_to_unlink: Option<PathBuf> = None;
            let raw_spec = if stdin {
                let mut s = String::new();
                if let Err(e) = std::io::stdin().read_to_string(&mut s) {
                    emit_err(
                        as_json,
                        &format!("[splice apply] cannot read UTF-8 spec from stdin: {e}"),
                    );
                    return 1;
                }
                s
            } else if let Some(b) = b64 {
                match base64::engine::general_purpose::STANDARD.decode(b.trim()) {
                    Ok(bytes) => match String::from_utf8(bytes) {
                        Ok(text) => text,
                        Err(_) => {
                            emit_err(
                                as_json,
                                "[splice apply] --b64 spec must contain valid UTF-8",
                            );
                            return 1;
                        }
                    },
                    Err(e) => {
                        emit_err(
                            as_json,
                            &format!("[splice apply] invalid --b64 payload: {e}"),
                        );
                        return 1;
                    }
                }
            } else if let Some(sp) = spec {
                let resolved = if sp.is_absolute() {
                    sp
                } else if cwd.join(&sp).exists() {
                    cwd.join(&sp)
                } else {
                    sp
                };
                let s = match fs::read_to_string(&resolved) {
                    Ok(text) => text,
                    Err(e) => {
                        emit_err(
                            as_json,
                            &format!(
                                "[splice apply] cannot read UTF-8 spec {}: {e}",
                                resolved.display()
                            ),
                        );
                        return 1;
                    }
                };
                if unlink_spec {
                    spec_file_to_unlink = Some(resolved);
                }
                s
            } else {
                emit_err(
                    as_json,
                    "[splice apply] must pass one of --stdin, --b64, or --spec",
                );
                return 2;
            };

            let rc = apply_spec_inner(
                &cwd,
                &raw_spec,
                test,
                &test_cmd,
                rollback_on_test_fail,
                as_json,
                if dry_run {
                    ApplyMode::Preview
                } else {
                    ApplyMode::Apply
                },
                hashline,
            );
            if rc == 0 {
                if let Some(sf) = spec_file_to_unlink {
                    let _ = fs::remove_file(sf);
                }
            }
            rc
        }
        SubCmd::Check {
            root,
            test,
            test_cmd,
            hook,
            json: as_json,
        } => {
            if hook {
                return run_post_edit_hook(&root);
            }
            if !root.exists() {
                emit_err(
                    as_json,
                    &format!("[splice check] path not found: {}", root.display()),
                );
                return 1;
            }
            let payload = collect_check_payload(&root, test, &test_cmd);
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&payload).unwrap_or_default()
                );
            } else {
                emit_check_human(&payload);
            }
            if payload.ok {
                0
            } else {
                1
            }
        }
        SubCmd::Rename {
            old_name,
            new_name,
            root,
            dry_run,
            test,
            test_cmd,
            rollback_on_test_fail,
            json: as_json,
        } => {
            let rep = rename::rename_symbol_workspace(
                &root,
                &old_name,
                &new_name,
                dry_run,
                test,
                &test_cmd,
                rollback_on_test_fail,
            );
            if as_json {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
            } else if rep.ok {
                println!("{}", rename::render_rename_human(&rep));
            } else {
                eprintln!("{}", rename::render_rename_human(&rep));
            }
            if rep.ok {
                0
            } else {
                1
            }
        }
        SubCmd::Rewrite {
            pattern,
            replacement,
            root,
            ext,
            no_tests,
            dry_run,
            test,
            test_cmd,
            rollback_on_test_fail,
            json: as_json,
        } => {
            let rep = rewrite::rewrite_pattern_workspace(
                &root,
                &pattern,
                &replacement,
                &ext,
                no_tests,
                dry_run,
                test,
                &test_cmd,
                rollback_on_test_fail,
            );
            if as_json {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
            } else if rep.ok {
                println!("{}", rewrite::render_rewrite_human(&rep));
            } else {
                eprintln!("{}", rewrite::render_rewrite_human(&rep));
            }
            if rep.ok {
                0
            } else {
                1
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multi_op_transaction_merges_aliased_paths_without_clobbering() {
        let dir = std::env::temp_dir().join(format!("ap_splice_alias_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src")).unwrap();
        let fp = dir.join("src/sample.rs");
        fs::write(&fp, "pub fn a() -> i32 { 1 }\npub fn b() -> i32 { 2 }\n").unwrap();

        let alias_second = if cfg!(windows) {
            "src/Sample.rs"
        } else {
            "src/../src/sample.rs"
        };
        let spec = serde_json::json!([
            {"op": "replace", "path": "./src/sample.rs", "old": "pub fn a() -> i32 { 1 }", "new": "pub fn a() -> i32 { 10 }"},
            {"op": "replace", "path": alias_second, "old": "pub fn b() -> i32 { 2 }", "new": "pub fn b() -> i32 { 20 }"}
        ])
        .to_string();

        let rc = apply_spec_silent(&dir, &spec);
        assert_eq!(rc, 0);
        let after = fs::read_to_string(&fp).unwrap();
        assert!(after.contains("10"), "first edit lost: {after}");
        assert!(after.contains("20"), "second edit lost: {after}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn preserves_utf8_bom_utf16_bom_and_crlf_across_apply_rename_rewrite_and_bom_json_check() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir =
            std::env::temp_dir().join(format!("ap_splice_bom_{}_{}", std::process::id(), nanos));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let p_utf8_bom = dir.join("bom.py");
        let p_u16le = dir.join("u16le.py");
        let p_u16be = dir.join("u16be.py");
        let p_json_bom = dir.join("cfg.json");

        let mut u16le_bytes = vec![0xFFu8, 0xFEu8];
        for u in "def old_sym():\r\n    return old_call(1)\r\n".encode_utf16() {
            u16le_bytes.extend_from_slice(&u.to_le_bytes());
        }
        let mut u16be_bytes = vec![0xFEu8, 0xFFu8];
        for u in "def keep_be():\r\n    return 1\r\n".encode_utf16() {
            u16be_bytes.extend_from_slice(&u.to_be_bytes());
        }
        fs::write(
            &p_utf8_bom,
            b"\xEF\xBB\xBFdef old_sym():\r\n    return old_call(1)\r\n",
        )
        .unwrap();
        fs::write(&p_u16le, &u16le_bytes).unwrap();
        fs::write(&p_u16be, &u16be_bytes).unwrap();
        fs::write(&p_json_bom, b"\xEF\xBB\xBF{\"ok\": true}\r\n").unwrap();

        // 1. `apply` preserves UTF-8 BOM, UTF-16LE BOM, UTF-16BE BOM, and CRLF
        let spec = "@@ FILE: bom.py\n<<<\n    return old_call(1)\n===\n    return old_call(2)\n>>>\n\
                    @@ FILE: u16le.py\n<<<\n    return old_call(1)\n===\n    return old_call(2)\n>>>\n\
                    @@ FILE: u16be.py\n<<<\n    return 1\n===\n    return 2\n>>>\n";
        assert_eq!(apply_spec_silent(&dir, spec), 0);
        let b_u8 = fs::read(&p_utf8_bom).unwrap();
        assert!(
            b_u8.starts_with(b"\xEF\xBB\xBF"),
            "UTF-8 BOM lost: {b_u8:?}"
        );
        assert!(b_u8.windows(2).any(|w| w == b"\r\n"), "CRLF lost");
        let b_le = fs::read(&p_u16le).unwrap();
        assert!(b_le.starts_with(b"\xFF\xFE"), "UTF-16LE BOM lost: {b_le:?}");
        let (dec_le, nl_le, enc_le) = decode_source_bytes_with_encoding(&b_le, "u16le.py").unwrap();
        assert_eq!(enc_le, SourceEncoding::Utf16LeBom);
        assert_eq!(nl_le, "\r\n");
        assert!(dec_le.contains("old_call(2)"), "{dec_le}");
        let b_be = fs::read(&p_u16be).unwrap();
        assert!(b_be.starts_with(b"\xFE\xFF"), "UTF-16BE BOM lost: {b_be:?}");
        let (dec_be, nl_be, enc_be) = decode_source_bytes_with_encoding(&b_be, "u16be.py").unwrap();
        assert_eq!(enc_be, SourceEncoding::Utf16BeBom);
        assert_eq!(nl_be, "\r\n");
        assert!(dec_be.contains("return 2"), "{dec_be}");

        // 2. `rename` preserves UTF-8 BOM & UTF-16LE BOM
        let r_rep =
            rename::rename_symbol_workspace(&dir, "old_sym", "new_sym", false, false, "", false);
        assert!(r_rep.ok && r_rep.files_changed == 2, "{r_rep:?}");
        assert!(fs::read(&p_utf8_bom).unwrap().starts_with(b"\xEF\xBB\xBF"));
        assert!(fs::read(&p_u16le).unwrap().starts_with(b"\xFF\xFE"));

        // 3. `rewrite` preserves UTF-8 BOM & UTF-16LE BOM
        let rw_rep = rewrite::rewrite_pattern_workspace(
            &dir,
            "old_call($X)",
            "new_call($X)",
            "py",
            false,
            false,
            false,
            "",
            false,
        );
        assert!(rw_rep.ok && rw_rep.files_changed == 2, "{rw_rep:?}");
        let rw_u8 = fs::read(&p_utf8_bom).unwrap();
        assert!(rw_u8.starts_with(b"\xEF\xBB\xBF"));
        assert!(String::from_utf8_lossy(&rw_u8).contains("new_call(2)"));
        let rw_le = fs::read(&p_u16le).unwrap();
        assert!(rw_le.starts_with(b"\xFF\xFE"));
        let (rw_le_txt, _, _) = decode_source_bytes_with_encoding(&rw_le, "u16le.py").unwrap();
        assert!(rw_le_txt.contains("new_call(2)"), "{rw_le_txt}");

        // 4. `splice check` passes cleanly on UTF-8 BOM JSON + UTF-16LE/BE BOM Python files
        let chk = collect_check_payload(&dir, false, "");
        let _ = fs::remove_dir_all(&dir);
        assert!(
            chk.ok,
            "UTF-8 BOM json & UTF-16 BOM py must pass check: {:?}",
            chk.issues
        );
    }

    #[test]
    fn solidity_erc4626_view_symbol_atomic_replace_and_rename() {
        let dir = std::env::temp_dir().join(format!("ap_splice_sol_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(
            dir.join("foundry.toml"),
            "[profile.default]\nsrc = \"src\"\n",
        )
        .unwrap();

        let vault_path = dir.join("src").join("Vault.sol");
        let sol = r#"// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IVault {
    function deposit(uint256 assets, address receiver) external returns (uint256 shares);
}

contract Vault is IVault {
    uint256 public totalManaged;
    error ZeroShares();

    constructor(uint256 seed) {
        totalManaged = seed;
    }

    function previewDeposit(uint256 assets) public pure returns (uint256) {
        // previewDeposit comment must not be renamed
        return assets;
    }

    function deposit(uint256 assets, address receiver) external returns (uint256 shares) {
        shares = previewDeposit(assets);
        totalManaged += assets;
        if (receiver == address(0)) revert ZeroShares();
    }

    receive() external payable {}
}
"#;
        fs::write(&vault_path, sol).unwrap();

        // 1. Symbol view works for both qualified `Vault.deposit` and bare `deposit` / `receive`
        let v_qual = view_single_file(
            &vault_path,
            &["Vault.deposit".to_string(), "receive".to_string()],
            "",
            "",
        )
        .unwrap();
        assert_eq!(v_qual.blocks.len(), 2);
        assert!(v_qual.blocks[0]
            .numbered_source
            .contains("shares = previewDeposit(assets);"));
        assert!(v_qual.blocks[1]
            .numbered_source
            .contains("receive() external payable"));

        let v_bare = view_single_file(&vault_path, &["deposit".to_string()], "", "").unwrap();
        assert_eq!(v_bare.blocks[0].start_line, v_qual.blocks[0].start_line);

        // 2. Malformed Solidity symbol edit is rejected by Tree-sitter syntax gate without touching disk
        let bad_spec = json!([{
            "op": "replace_symbol",
            "path": "src/Vault.sol",
            "symbol": "Vault.deposit",
            "new": "function deposit(uint256 assets, address receiver) external returns (uint256 shares) {\n    shares = ;\n}"
        }]);
        let bad_rc = apply_spec_str(&dir, &bad_spec.to_string(), false, "", false, true);
        assert_ne!(bad_rc, 0, "malformed Solidity edit must fail syntax gate");
        assert_eq!(fs::read_to_string(&vault_path).unwrap(), sol);

        // 3. Valid atomic `replace_symbol` applies cleanly and passes `splice check`
        let good_spec = json!([{
            "op": "replace_symbol",
            "path": "src/Vault.sol",
            "symbol": "Vault.deposit",
            "new": "function deposit(uint256 assets, address receiver) external returns (uint256 shares) {\n    shares = previewDeposit(assets);\n    if (shares == 0 || receiver == address(0)) revert ZeroShares();\n    totalManaged += assets;\n}"
        }]);
        let good_rc = apply_spec_str(&dir, &good_spec.to_string(), false, "", false, true);
        assert_eq!(
            good_rc, 0,
            "valid Solidity symbol replace failed: rc={good_rc}"
        );
        let updated = fs::read_to_string(&vault_path).unwrap();
        assert!(updated.contains("if (shares == 0 || receiver == address(0)) revert ZeroShares();"));

        // 4. Workspace AST rename renames identifier across `.sol` while skipping comments
        let ren = crate::rename::rename_symbol_workspace(
            &dir,
            "previewDeposit",
            "quoteDepositShares",
            false,
            false,
            "",
            false,
        );
        assert!(ren.ok && ren.total_replacements == 2, "{ren:?}");
        let after_ren = fs::read_to_string(&vault_path).unwrap();
        assert!(after_ren.contains("function quoteDepositShares(uint256 assets)"));
        assert!(after_ren.contains("shares = quoteDepositShares(assets);"));
        assert!(after_ren.contains("// previewDeposit comment must not be renamed"));

        let chk = collect_check_payload(&dir, false, "");
        let _ = fs::remove_dir_all(&dir);
        assert!(chk.ok, "Solidity workspace check failed: {:?}", chk.issues);
    }

    #[test]
    fn vyper_erc4626_view_symbol_atomic_decorator_replace_and_rename() {
        let dir = std::env::temp_dir().join(format!("ap_splice_vy_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src")).unwrap();

        let vault_path = dir.join("src").join("Vault.vy");
        let vy = r#"# pragma version ^0.4.0

interface IVault:
    def deposit(assets: uint256, receiver: address) -> uint256: nonpayable

implements: IVault

total_managed: public(uint256)

@deploy
def __init__(seed: uint256):
    self.total_managed = seed

@internal
@pure
def preview_deposit(assets: uint256) -> uint256:
    # preview_deposit comment must not be renamed
    return assets

@external
@nonreentrant
def deposit(assets: uint256, receiver: address) -> uint256:
    shares: uint256 = self.preview_deposit(assets)
    self.total_managed += assets
    assert receiver != empty(address)
    return shares
"#;
        fs::write(&vault_path, vy).unwrap();

        // 1. Bare `deposit` prefers concrete implementation over `IVault.deposit` and includes `@external` + `@nonreentrant`
        let v_bare = view_single_file(&vault_path, &["deposit".to_string()], "", "").unwrap();
        assert_eq!(v_bare.blocks.len(), 1);
        assert!(v_bare.blocks[0].numbered_source.contains("@external"));
        assert!(v_bare.blocks[0].numbered_source.contains("@nonreentrant"));
        assert!(v_bare.blocks[0]
            .numbered_source
            .contains("shares: uint256 = self.preview_deposit(assets)"));

        let v_iface =
            view_single_file(&vault_path, &["IVault.deposit".to_string()], "", "").unwrap();
        assert_eq!(v_iface.blocks.len(), 1);
        assert!(v_iface.blocks[0].numbered_source.contains("nonpayable"));

        // 2. Malformed Vyper edit is rejected by syntax gate without touching disk
        let bad_spec = json!([{
            "op": "replace_symbol",
            "path": "src/Vault.vy",
            "symbol": "deposit",
            "new": "@external\ndef deposit(assets: uint256, receiver: address) -> uint256:\n    shares: uint256 =\n    return shares"
        }]);
        let bad_rc = apply_spec_str(&dir, &bad_spec.to_string(), false, "", false, true);
        assert_ne!(bad_rc, 0, "malformed Vyper edit must fail syntax gate");
        assert_eq!(fs::read_to_string(&vault_path).unwrap(), vy);

        // 3. Atomic `replace_symbol` replaces decorators + body cleanly with zero orphaned `@external`
        let good_spec = json!([{
            "op": "replace_symbol",
            "path": "src/Vault.vy",
            "symbol": "deposit",
            "new": "@external\n@payable\n@nonreentrant\ndef deposit(assets: uint256, receiver: address) -> uint256:\n    shares: uint256 = self.preview_deposit(assets)\n    assert shares > 0 and receiver != empty(address)\n    self.total_managed += assets\n    return shares"
        }]);
        let good_rc = apply_spec_str(&dir, &good_spec.to_string(), false, "", false, true);
        assert_eq!(
            good_rc, 0,
            "valid Vyper symbol replace failed: rc={good_rc}"
        );
        let updated = fs::read_to_string(&vault_path).unwrap();
        assert_eq!(
            updated.matches("@external").count(),
            1,
            "decorator span must be replaced atomically without duplication: {updated}"
        );
        assert!(updated.contains("assert shares > 0 and receiver != empty(address)"));

        // 4. Workspace AST rename renames identifier across `.vy` while skipping `#` comments
        let ren = crate::rename::rename_symbol_workspace(
            &dir,
            "preview_deposit",
            "quote_deposit_shares",
            false,
            false,
            "",
            false,
        );
        assert!(ren.ok && ren.total_replacements == 2, "{ren:?}");
        let after_ren = fs::read_to_string(&vault_path).unwrap();
        assert!(after_ren.contains("def quote_deposit_shares(assets: uint256)"));
        assert!(after_ren.contains("self.quote_deposit_shares(assets)"));
        assert!(after_ren.contains("# preview_deposit comment must not be renamed"));

        let chk = collect_check_payload(&dir, false, "");
        let _ = fs::remove_dir_all(&dir);
        assert!(chk.ok, "Vyper workspace check failed: {:?}", chk.issues);
        assert_eq!(chk.checked_vy_files, 1);
        assert_eq!(chk.checked_rs_go_c_files, 0);
    }

    #[test]
    fn cpp20_view_symbol_atomic_replace_rename_and_local_include_check() {
        let dir = std::env::temp_dir().join(format!("ap_splice_cpp20_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("include")).unwrap();
        fs::create_dir_all(dir.join("src")).unwrap();

        let hdr = dir.join("include/circuit.hpp");
        let src = dir.join("src/circuit.cpp");
        let sol = dir.join("Vault.sol");
        fs::write(
            &hdr,
            "#ifndef CIRCUIT_HPP\n#define CIRCUIT_HPP\nnamespace qopt {\nclass Circuit {\npublic:\n    Circuit(int n) : n_(n) {}\n    ~Circuit() {}\n    int gate_cost(int k) const;\nprivate:\n    int n_;\n};\n}\n#endif\n",
        )
        .unwrap();
        fs::write(
            &src,
            "#include \"circuit.hpp\"\n#if __has_include(\"optional_accel.hpp\")\n#include \"optional_accel.hpp\"\n#endif\nnamespace qopt {\n// Circuit::gate_cost comment must stay untouched\nint Circuit::gate_cost(int k) const {\n    const char* tag = \"Circuit\";\n    return (tag[0] != 0) ? (n_ * k) : 0;\n}\n}\n",
        )
        .unwrap();
        fs::write(&sol, "pragma solidity ^0.8.24;\ncontract Vault {}\n").unwrap();

        // 1. Symbol view on out-of-line C++ method
        let view = view_single_file(&src, &["Circuit::gate_cost".to_string()], "", "").unwrap();
        assert_eq!(view.blocks.len(), 1);
        assert_eq!(view.blocks[0].start_line, 7);
        assert_eq!(view.blocks[0].end_line, 10);

        // 2. Atomic symbol replacement preserves syntax & passes check
        let spec = "@@ SYMBOL: src/circuit.cpp :: Circuit::gate_cost\n<<<\nint Circuit::gate_cost(int k) const {\n    const char* tag = \"Circuit\";\n    return (tag[0] != 0) ? (n_ * k + 1) : 0;\n}\n>>>\n";
        let code = apply_spec_str(&dir, spec, false, "", false, false);
        assert_eq!(code, 0, "apply failed with exit {code}");
        assert!(fs::read_to_string(&src).unwrap().contains("n_ * k + 1"));

        // 3. AST-exact rename renames class, ctor, dtor & qualified scope, leaving comments/strings untouched
        let ren = rename::rename_symbol_workspace(
            &dir,
            "Circuit",
            "QuantumCircuit",
            false,
            false,
            "",
            false,
        );
        assert!(
            ren.ok && ren.files_changed == 2 && ren.total_replacements == 4,
            "{ren:?}"
        );
        let hdr_after = fs::read_to_string(&hdr).unwrap();
        let src_after = fs::read_to_string(&src).unwrap();
        assert!(hdr_after.contains("class QuantumCircuit"));
        assert!(hdr_after.contains("QuantumCircuit(int n)"));
        assert!(hdr_after.contains("~QuantumCircuit()"));
        assert!(src_after.contains("int QuantumCircuit::gate_cost(int k) const"));
        assert!(src_after.contains("// Circuit::gate_cost comment must stay untouched"));
        assert!(src_after.contains("const char* tag = \"Circuit\";"));

        // 4. Separate language counts + clean local #include + __has_include guard passes
        let chk_ok = collect_check_payload(&dir, false, "");
        assert!(chk_ok.ok, "expected clean C++ check: {:?}", chk_ok.issues);
        assert_eq!(chk_ok.checked_cpp_files, 2);
        assert_eq!(chk_ok.checked_sol_files, 1);
        assert_eq!(chk_ok.checked_rs_go_c_files, 0);

        // 5. Missing local #include, path-traversal outside workspace root, and unguarded sibling inside __has_include block fail check
        let outside_hdr =
            std::env::temp_dir().join(format!("ap_outside_secret_{}.hpp", std::process::id()));
        fs::write(&outside_hdr, "#pragma once\n").unwrap();
        let outside_fname = outside_hdr.file_name().unwrap().to_string_lossy();
        fs::write(
            dir.join("src/broken.cpp"),
            format!(
                "#include \"./does_not_exist.hpp\"\n#include \"../../{outside_fname}\"\n#include \"./proto.pb.h\"\n#if __has_include(\"optional_accel.hpp\")\n#include \"optional_accel.hpp\"\n#include \"./also_missing_in_if.hpp\"\n#endif\nint f() {{ return 0; }}\n"
            ),
        )
        .unwrap();
        let chk_bad = collect_check_payload(&dir, false, "");
        let _ = fs::remove_file(&outside_hdr);
        let _ = fs::remove_dir_all(&dir);
        assert!(!chk_bad.ok, "missing local header must fail check");
        assert!(
            chk_bad
                .issues
                .iter()
                .any(|i| i.contains("Broken local #include \"./does_not_exist.hpp\"")),
            "{:?}",
            chk_bad.issues
        );
        assert!(
            chk_bad
                .issues
                .iter()
                .any(|i| i.contains(&format!("Broken local #include \"../../{outside_fname}\""))),
            "path traversal outside root must never resolve even if host file exists: {:?}",
            chk_bad.issues
        );
        assert!(
            chk_bad
                .issues
                .iter()
                .any(|i| i.contains("Broken local #include \"./also_missing_in_if.hpp\"")),
            "unguarded broken local include inside __has_include block must be caught: {:?}",
            chk_bad.issues
        );
        assert!(
            !chk_bad
                .issues
                .iter()
                .any(|i| i.contains("proto.pb.h") || i.contains("optional_accel.hpp")),
            "generated .pb.h and __has_include-guarded header must not false-positive: {:?}",
            chk_bad.issues
        );
    }

    #[test]
    fn sui_move_view_symbol_atomic_replace_rename_and_check() {
        let dir = std::env::temp_dir().join(format!("ap_splice_sui_move_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let sources_dir = dir.join("sources");
        fs::create_dir_all(&sources_dir).unwrap();
        fs::write(
            dir.join("Move.toml"),
            "[package]\nname = \"fluid_pool\"\nedition = \"2024.beta\"\n\n[addresses]\nfluid_pool = \"0x0\"\n",
        )
        .unwrap();
        let pool_p = sources_dir.join("pool.move");
        fs::write(
            &pool_p,
            r#"module fluid_pool::pool;

public struct Pool has key, store {
    id: UID,
    store: u64,
}

#[allow(lint(self_transfer))]
public entry fun deposit_liquidity(pool: &mut Pool, amount: u64) {
    /* nested /* deposit_liquidity(pool, 0) */ comment */
    let _tag = b"deposit_liquidity";
    pool.store = pool.store + amount;
}
"#,
        )
        .unwrap();

        // 0. Symbol view on Move entry function includes leading #[allow(...)] attribute
        let view = view_single_file(&pool_p, &["deposit_liquidity".to_string()], "", "").unwrap();
        assert_eq!(view.blocks.len(), 1);
        assert_eq!(view.blocks[0].start_line, 8);

        // 1. Malformed Move edit (unclosed nested block comment) is rejected before touching disk
        let bad_spec = "@@ SYMBOL: sources/pool.move :: deposit_liquidity\n<<<\npublic entry fun deposit_liquidity(pool: &mut Pool, amount: u64) {\n    /* outer /* inner */ unclosed\n    pool.store = amount;\n}\n>>>\n";
        let bad_rc = apply_spec_str(&dir, bad_spec, false, "", false, false);
        assert_ne!(bad_rc, 0, "malformed Move edit must fail syntax gate");

        // 2. Valid atomic symbol replacement succeeds and preserves leading attribute
        let good_spec = "@@ SYMBOL: sources/pool.move :: deposit_liquidity\n<<<\n#[allow(lint(self_transfer))]\npublic entry fun deposit_liquidity(pool: &mut Pool, amount: u64) {\n    /* nested /* deposit_liquidity(pool, 0) */ comment */\n    let _tag = b\"deposit_liquidity\";\n    assert!(amount > 0, 1);\n    pool.store = pool.store + amount;\n}\n>>>\n";
        let good_rc = apply_spec_str(&dir, good_spec, false, "", false, false);
        assert_eq!(good_rc, 0);

        // 3. Rename `store` -> `reserve_balance` renames the struct field & uses, while keeping `has key, store` ability intact!
        let rep = crate::rename::rename_symbol_workspace(
            &dir,
            "store",
            "reserve_balance",
            false,
            false,
            "",
            false,
        );
        assert!(rep.ok, "Move rename failed: {:?}", rep.error);
        assert_eq!(rep.total_replacements, 3);
        let updated = fs::read_to_string(&pool_p).unwrap();
        assert!(
            updated.contains("has key, store"),
            "Move `has key, store` ability must NOT be renamed when renaming field `store`: {updated}"
        );
        assert!(updated.contains("reserve_balance: u64"));

        // 4. `splice check` counts `checked_move_files` accurately
        let chk = collect_check_payload(&dir, false, "");
        let _ = fs::remove_dir_all(&dir);
        assert!(chk.ok, "Move check failed: {:?}", chk.issues);
        assert_eq!(chk.checked_move_files, 1);
    }

    #[cfg(unix)]
    #[test]
    fn write_file_atomic_preserves_unix_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("ap_splice_perm_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let fp = dir.join("deploy.sh");
        fs::write(&fp, "#!/bin/sh\necho old\n").unwrap();
        fs::set_permissions(&fp, fs::Permissions::from_mode(0o755)).unwrap();

        write_file_atomic(&fp, b"#!/bin/sh\necho new\n").unwrap();

        assert_eq!(fs::read_to_string(&fp).unwrap(), "#!/bin/sh\necho new\n");
        let mode = fs::metadata(&fp).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755);
        let _ = fs::remove_dir_all(&dir);
    }
}
