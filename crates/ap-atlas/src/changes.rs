use crate::impact::{analyze_symbol_impact, ImpactSite};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::time::Instant;
use tree_sitter::{Language, Node, Parser};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChangedFileStat {
    pub path: String,
    pub added: usize,
    pub deleted: usize,
    pub modified_symbols: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChangesReport {
    pub is_git_repo: bool,
    pub base_ref: String,
    pub elapsed_ms: f64,
    pub files: Vec<ChangedFileStat>,
    pub modified_symbols: Vec<String>,
    pub external_callers: Vec<ImpactSite>,
    pub related_tests: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suggested_test_cmds: Vec<String>,
}

pub(crate) fn lang_for_ext(ext: &str) -> Option<Language> {
    match ext.to_ascii_lowercase().as_str() {
        "py" | "vy" | "vyi" => Some(tree_sitter_python::LANGUAGE.into()),
        "ts" | "mts" | "cts" => Some(tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into()),
        "tsx" => Some(tree_sitter_typescript::LANGUAGE_TSX.into()),
        "js" | "jsx" | "mjs" | "cjs" => Some(tree_sitter_javascript::LANGUAGE.into()),
        "go" => Some(tree_sitter_go::LANGUAGE.into()),
        "rs" | "move" => Some(tree_sitter_rust::LANGUAGE.into()),
        "c" | "h" => Some(tree_sitter_c::LANGUAGE.into()),
        "cpp" | "cc" | "cxx" | "hpp" | "hh" | "hxx" | "ipp" | "tpp" => {
            Some(tree_sitter_cpp::LANGUAGE.into())
        }
        "sol" => Some(tree_sitter_solidity::LANGUAGE.into()),
        _ => None,
    }
}

pub(crate) fn is_vyper_ext(ext: &str) -> bool {
    matches!(
        ext.trim_start_matches('.').to_ascii_lowercase().as_str(),
        "vy" | "vyi"
    )
}

pub(crate) fn is_move_ext(ext: &str) -> bool {
    ext.trim_start_matches('.').eq_ignore_ascii_case("move")
}

pub(crate) fn normalize_move_for_ts(source: &str) -> std::borrow::Cow<'_, str> {
    let b = source.as_bytes();
    let mut out = b.to_vec();
    let n = b.len();
    let mut i = 0usize;

    let is_id_start = |c: u8| c.is_ascii_alphabetic() || c == b'_';
    let is_id_cont = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    let blank_keep_nl = |buf: &mut [u8], lo: usize, hi: usize| {
        for slot in &mut buf[lo..hi] {
            if *slot != b'\n' && *slot != b'\r' {
                *slot = b' ';
            }
        }
    };
    let skip_ws_and_comments = |mut p: usize| -> usize {
        while p < n {
            if matches!(b[p], b' ' | b'\t' | b'\r' | b'\n') {
                p += 1;
            } else if b[p] == b'/' && p + 1 < n && b[p + 1] == b'/' {
                p += 2;
                while p < n && b[p] != b'\n' {
                    p += 1;
                }
            } else if b[p] == b'/' && p + 1 < n && b[p + 1] == b'*' {
                let mut d = 1usize;
                p += 2;
                while p < n && d > 0 {
                    if b[p] == b'/' && p + 1 < n && b[p + 1] == b'*' {
                        d += 1;
                        p += 2;
                    } else if b[p] == b'*' && p + 1 < n && b[p + 1] == b'/' {
                        d -= 1;
                        p += 2;
                    } else {
                        p += 1;
                    }
                }
            } else {
                break;
            }
        }
        p
    };

    while i < n {
        let ch = b[i];
        if ch == b'/' && i + 1 < n && b[i + 1] == b'/' {
            i += 2;
            while i < n && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if ch == b'/' && i + 1 < n && b[i + 1] == b'*' {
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
            continue;
        }
        let str_info = if ch == b'"' {
            Some((i, false))
        } else if (ch == b'b' || ch == b'x')
            && i + 1 < n
            && b[i + 1] == b'"'
            && (i == 0 || (!is_id_cont(b[i - 1]) && b[i - 1] != b'.'))
        {
            if ch == b'x' {
                out[i] = b'b';
            }
            Some((i + 1, ch == b'x'))
        } else {
            None
        };
        if let Some((qp, is_hex)) = str_info {
            i = qp + 1;
            while i < n {
                if !is_hex && b[i] == b'\\' {
                    i = (i + 2).min(n);
                    continue;
                }
                if b[i] == b'"' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if ch == b'`' && i + 1 < n && is_id_start(b[i + 1]) {
            let mut j = i + 2;
            while j < n && is_id_cont(b[j]) {
                j += 1;
            }
            if j < n && b[j] == b'`' {
                out[i] = b'_';
                out[j] = b'_';
                i = j + 1;
                continue;
            }
        }
        if ch == b'$' && i + 1 < n && is_id_start(b[i + 1]) {
            out[i] = b'_';
            i += 1;
            continue;
        }
        if ch == b'@' && i + 1 < n && (b[i + 1].is_ascii_alphanumeric() || b[i + 1] == b'_') {
            out[i] = b' ';
            i += 1;
            continue;
        }
        if ch == b'0'
            && i + 1 < n
            && matches!(b[i + 1], b'x' | b'X')
            && (i == 0 || !is_id_cont(b[i - 1]))
        {
            let start = i;
            i += 2;
            while i < n && (b[i].is_ascii_hexdigit() || b[i] == b'_') {
                i += 1;
            }
            let after = skip_ws_and_comments(i);
            if after + 1 < n && b[after] == b':' && b[after + 1] == b':' {
                out[start] = b'_';
            }
            continue;
        }

        if is_id_start(ch) && (i == 0 || !is_id_cont(b[i - 1])) && (i == 0 || b[i - 1] != b'.') {
            let start = i;
            i += 1;
            while i < n && is_id_cont(b[i]) {
                i += 1;
            }
            let word = &b[start..i];
            let nw = skip_ws_and_comments(i);
            let next_word = if nw < n && is_id_start(b[nw]) {
                let mut e = nw + 1;
                while e < n && is_id_cont(b[e]) {
                    e += 1;
                }
                &b[nw..e]
            } else {
                &b""[..]
            };

            match word {
                b"module" if nw < n && (is_id_start(b[nw]) || b[nw] == b'0' || b[nw] == b'@') => {
                    out[start..i].copy_from_slice(b"mod   ");
                    let mut p = nw;
                    if p < n && b[p] == b'@' {
                        p += 1;
                    }
                    let seg1_start = p;
                    while p < n && (is_id_cont(b[p]) || b[p].is_ascii_hexdigit()) {
                        p += 1;
                    }
                    let c_pos = skip_ws_and_comments(p);
                    if c_pos + 1 < n && b[c_pos] == b':' && b[c_pos + 1] == b':' {
                        let after_cc = skip_ws_and_comments(c_pos + 2);
                        blank_keep_nl(&mut out, seg1_start, after_cc);
                        i = after_cc;
                    }
                }
                b"address" if nw < n && (is_id_start(b[nw]) || b[nw] == b'0' || b[nw] == b'@') => {
                    let mut p = nw;
                    if p < n && b[p] == b'@' {
                        out[p] = b' ';
                        p += 1;
                    }
                    let addr_s = p;
                    while p < n && (is_id_cont(b[p]) || b[p].is_ascii_hexdigit()) {
                        p += 1;
                    }
                    let br = skip_ws_and_comments(p);
                    if br < n && b[br] == b'{' {
                        out[start..i].copy_from_slice(b"mod    ");
                        if addr_s < p && b[addr_s].is_ascii_digit() {
                            out[addr_s] = b'_';
                        }
                        i = p;
                    }
                }
                b"script" if nw < n && b[nw] == b'{' => {
                    out[start..i].copy_from_slice(b"mod _ ");
                }
                b"friend" if nw < n && (is_id_start(b[nw]) || b[nw] == b'0' || b[nw] == b'@') => {
                    out[start..i].copy_from_slice(b"use   ");
                }
                b"use" if next_word == b"fun" => {
                    let fun_end = nw + 3;
                    blank_keep_nl(&mut out, nw, fun_end);
                    let mut scan = fun_end;
                    while scan < n && b[scan] != b';' && b[scan] != b'{' {
                        if scan + 2 <= n
                            && &b[scan..scan + 2] == b"as"
                            && !is_id_cont(b[scan - 1])
                            && (scan + 2 < n && !is_id_cont(b[scan + 2]))
                        {
                            let mut semi = scan + 2;
                            while semi < n && b[semi] != b';' {
                                semi += 1;
                            }
                            blank_keep_nl(&mut out, scan, semi);
                            break;
                        }
                        scan += 1;
                    }
                    i = fun_end;
                }
                b"public" => {
                    if nw < n && b[nw] == b'(' {
                        let inner = skip_ws_and_comments(nw + 1);
                        let mut ie = inner;
                        while ie < n && is_id_cont(b[ie]) {
                            ie += 1;
                        }
                        let close_p = skip_ws_and_comments(ie);
                        if close_p < n && b[close_p] == b')' {
                            match &b[inner..ie] {
                                b"package" => {
                                    out[start..i].copy_from_slice(b"pub   ");
                                    out[inner..ie].copy_from_slice(b"crate  ");
                                    i = close_p + 1;
                                }
                                b"friend" => {
                                    out[start..i].copy_from_slice(b"pub   ");
                                    out[inner..ie].copy_from_slice(b"super ");
                                    i = close_p + 1;
                                }
                                b"script" => {
                                    out[start..start + 3].copy_from_slice(b"pub");
                                    blank_keep_nl(&mut out, start + 3, close_p + 1);
                                    i = close_p + 1;
                                }
                                _ => {}
                            }
                        }
                    } else if matches!(
                        next_word,
                        b"fun"
                            | b"struct"
                            | b"enum"
                            | b"const"
                            | b"use"
                            | b"entry"
                            | b"native"
                            | b"inline"
                            | b"macro"
                    ) {
                        out[start..i].copy_from_slice(b"pub   ");
                    }
                }
                b"entry" if matches!(next_word, b"fun" | b"public" | b"native") => {
                    blank_keep_nl(&mut out, start, i);
                }
                b"native" if matches!(next_word, b"fun" | b"struct" | b"public" | b"entry") => {
                    blank_keep_nl(&mut out, start, i);
                }
                b"inline" if matches!(next_word, b"fun" | b"public") => {
                    blank_keep_nl(&mut out, start, i);
                }
                b"macro" if matches!(next_word, b"fun" | b"public") => {
                    blank_keep_nl(&mut out, start, i);
                }
                b"fun" if nw < n && (is_id_start(b[nw]) || b[nw] == b'`' || b[nw] == b'$') => {
                    out[start..i].copy_from_slice(b"fn ");
                    let mut fn_end = nw + 1;
                    if b[nw] == b'`' {
                        while fn_end < n && b[fn_end] != b'`' {
                            fn_end += 1;
                        }
                        if fn_end < n {
                            fn_end += 1;
                        }
                    } else {
                        while fn_end < n && is_id_cont(b[fn_end]) {
                            fn_end += 1;
                        }
                    }
                    let bang = skip_ws_and_comments(fn_end);
                    if bang < n && b[bang] == b'!' {
                        out[bang] = b' ';
                    }
                }
                b"phantom" if nw < n && (is_id_start(b[nw]) || b[nw] == b'$') => {
                    blank_keep_nl(&mut out, start, i);
                }
                b"has" if matches!(next_word, b"key" | b"store" | b"copy" | b"drop") => {
                    let mut prev_pos = start;
                    while prev_pos > 0 && matches!(b[prev_pos - 1], b' ' | b'\t' | b'\r' | b'\n') {
                        prev_pos -= 1;
                    }
                    let after_brace = prev_pos > 0 && b[prev_pos - 1] == b'}';
                    let mut scan = nw;
                    let mut valid_abilities = true;
                    while scan < n && b[scan] != b'{' && b[scan] != b';' {
                        if matches!(b[scan], b' ' | b'\t' | b'\r' | b'\n' | b',' | b'+') {
                            scan += 1;
                            continue;
                        }
                        if is_id_start(b[scan]) {
                            let ws = scan;
                            scan += 1;
                            while scan < n && is_id_cont(b[scan]) {
                                scan += 1;
                            }
                            if !matches!(&b[ws..scan], b"key" | b"store" | b"copy" | b"drop") {
                                valid_abilities = false;
                                break;
                            }
                            continue;
                        }
                        valid_abilities = false;
                        break;
                    }
                    if valid_abilities && scan < n {
                        let end_blank = if after_brace && b[scan] == b';' {
                            scan + 1
                        } else {
                            scan
                        };
                        blank_keep_nl(&mut out, start, end_blank);
                        i = end_blank;
                    }
                }
                b"acquires" if nw < n && (is_id_start(b[nw]) || b[nw] == b'0' || b[nw] == b'@') => {
                    let mut scan = nw;
                    let mut angle = 0i32;
                    while scan < n {
                        if b[scan] == b'<' {
                            angle += 1;
                        } else if b[scan] == b'>' && angle > 0 {
                            angle -= 1;
                        } else if angle == 0 && (b[scan] == b'{' || b[scan] == b';') {
                            break;
                        }
                        scan += 1;
                    }
                    if scan < n && (b[scan] == b'{' || b[scan] == b';') {
                        blank_keep_nl(&mut out, start, scan);
                        i = scan;
                    }
                }
                b"vector" if nw < n && b[nw] == b'[' => {
                    out[start..i].copy_from_slice(b"vec!  ");
                }
                b"spec" if nw < n => {
                    let mut scan = nw;
                    let mut angle = 0i32;
                    let mut paren = 0i32;
                    while scan < n {
                        match b[scan] {
                            b'<' => angle += 1,
                            b'>' if angle > 0 => angle -= 1,
                            b'(' => paren += 1,
                            b')' => paren = paren.saturating_sub(1),
                            b'{' if angle == 0 && paren == 0 => break,
                            b';' if angle == 0 && paren == 0 => break,
                            _ => {}
                        }
                        scan += 1;
                    }
                    if scan < n && b[scan] == b'{' && scan > i {
                        out[i] = b'!';
                        blank_keep_nl(&mut out, i + 1, scan);
                        i = scan;
                    }
                }
                _ => {}
            }
            continue;
        }

        i += 1;
    }

    debug_assert_eq!(out.len(), source.len());
    if out.as_slice() == b {
        std::borrow::Cow::Borrowed(source)
    } else {
        std::borrow::Cow::Owned(String::from_utf8(out).unwrap_or_else(|_| source.to_string()))
    }
}

pub(crate) fn normalize_vyper_for_ts(source: &str) -> std::borrow::Cow<'_, str> {
    let b = source.as_bytes();
    let mut out = b.to_vec();
    let n = b.len();
    let mut i = 0usize;
    let mut at_stmt_start = true;
    let mut at_line_start = true;
    let mut line_indent = 0usize;
    let mut delim_depth = 0usize;
    let mut line_continued = false;

    let is_ident_start = |c: u8| c.is_ascii_alphabetic() || c == b'_';
    let is_ident_cont = |c: u8| c.is_ascii_alphanumeric() || c == b'_';

    while i < n {
        let ch = b[i];
        if ch == b'\n' {
            if line_continued {
                line_continued = false;
            } else if delim_depth == 0 {
                at_stmt_start = true;
            }
            at_line_start = true;
            line_indent = 0;
            i += 1;
            continue;
        }
        if ch == b' ' || ch == b'\t' {
            if at_line_start {
                line_indent += 1;
            }
            i += 1;
            continue;
        }
        if ch == b'\r' {
            i += 1;
            continue;
        }
        if ch == b'\\' {
            let mut k = i + 1;
            if k < n && b[k] == b'\r' {
                k += 1;
            }
            if k < n && b[k] == b'\n' {
                line_continued = true;
                at_stmt_start = false;
                at_line_start = false;
                i += 1;
                continue;
            }
            at_stmt_start = false;
            at_line_start = false;
            i += 1;
            continue;
        }
        if ch == b'#' {
            while i < n && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        let str_quote_pos = if ch == b'"' || ch == b'\'' {
            Some(i)
        } else if matches!(ch, b'b' | b'B' | b'r' | b'R' | b'x' | b'X')
            && (i == 0 || (!is_ident_cont(b[i - 1]) && b[i - 1] != b'.'))
            && i + 1 < n
            && (b[i + 1] == b'"' || b[i + 1] == b'\'')
        {
            if ch == b'x' || ch == b'X' {
                out[i] = b'b';
            }
            Some(i + 1)
        } else {
            None
        };
        if let Some(qp) = str_quote_pos {
            at_stmt_start = false;
            at_line_start = false;
            let q = b[qp];
            let triple = qp + 2 < n && b[qp + 1] == q && b[qp + 2] == q;
            i = if triple { qp + 3 } else { qp + 1 };
            while i < n {
                if b[i] == b'\\' {
                    if i + 1 < n && b[i + 1] == b'\r' && i + 2 < n && b[i + 2] == b'\n' {
                        i += 3;
                    } else {
                        i = (i + 2).min(n);
                    }
                    continue;
                }
                if triple {
                    if i + 2 < n && b[i] == q && b[i + 1] == q && b[i + 2] == q {
                        i += 3;
                        break;
                    }
                } else if b[i] == q || b[i] == b'\n' {
                    if b[i] == q {
                        i += 1;
                    }
                    break;
                }
                i += 1;
            }
            continue;
        }

        if is_ident_start(ch)
            && (i == 0 || !is_ident_cont(b[i - 1]))
            && (i == 0 || b[i - 1] != b'.')
        {
            let cur_at_stmt_start = at_stmt_start;
            let cur_line_indent = line_indent;
            at_stmt_start = false;
            at_line_start = false;

            let start = i;
            i += 1;
            while i < n && is_ident_cont(b[i]) {
                i += 1;
            }
            let word = &b[start..i];
            let mut after_ws = i;
            while after_ws < n && (b[after_ws] == b' ' || b[after_ws] == b'\t') {
                after_ws += 1;
            }
            let followed_by_space_ident =
                after_ws > i && after_ws < n && is_ident_start(b[after_ws]);

            if cur_at_stmt_start && delim_depth == 0 && followed_by_space_ident {
                match word {
                    b"interface" | b"struct" | b"event" | b"enum" | b"flag"
                        if cur_line_indent == 0 =>
                    {
                        let mut p = after_ws + 1;
                        while p < n && is_ident_cont(b[p]) {
                            p += 1;
                        }
                        while p < n && (b[p] == b' ' || b[p] == b'\t') {
                            p += 1;
                        }
                        if p < n && b[p] == b':' {
                            match word {
                                b"interface" => out[start..i].copy_from_slice(b"class    "),
                                b"struct" => out[start..i].copy_from_slice(b"class "),
                                b"event" => out[start..i].copy_from_slice(b"class"),
                                b"enum" | b"flag" => out[start..i].copy_from_slice(b"with"),
                                _ => {}
                            }
                        }
                    }
                    b"log" => {
                        let mut p = after_ws + 1;
                        while p < n && is_ident_cont(b[p]) {
                            p += 1;
                        }
                        let next_word = &b[after_ws..p];
                        let is_py_op = matches!(next_word, b"in" | b"and" | b"or" | b"is" | b"not");
                        let mut q = p;
                        while q < n && (b[q] == b' ' || b[q] == b'\t') {
                            q += 1;
                        }
                        if !is_py_op && q < n && (b[q] == b'(' || b[q] == b'.') {
                            out[start..i].copy_from_slice(b"not");
                        }
                    }
                    b"for" => {
                        let mut p = after_ws;
                        while p < n && is_ident_cont(b[p]) {
                            p += 1;
                        }
                        let mut colon_p = p;
                        while colon_p < n && (b[colon_p] == b' ' || b[colon_p] == b'\t') {
                            colon_p += 1;
                        }
                        if colon_p < n && b[colon_p] == b':' {
                            let mut scan = colon_p + 1;
                            let mut brk = 0i32;
                            let mut in_kw_pos = None;
                            while scan < n && b[scan] != b'\n' && b[scan] != b'#' {
                                if b[scan] == b'[' || b[scan] == b'(' {
                                    brk += 1;
                                } else if b[scan] == b']' || b[scan] == b')' {
                                    brk -= 1;
                                } else if brk == 0
                                    && scan + 2 <= n
                                    && &b[scan..scan + 2] == b"in"
                                    && (scan == 0 || b[scan - 1] == b' ' || b[scan - 1] == b'\t')
                                    && (scan + 2 < n
                                        && (b[scan + 2] == b' '
                                            || b[scan + 2] == b'\t'
                                            || b[scan + 2] == b'('))
                                {
                                    in_kw_pos = Some(scan);
                                    break;
                                }
                                scan += 1;
                            }
                            if let Some(in_pos) = in_kw_pos {
                                for slot in &mut out[colon_p..in_pos] {
                                    *slot = b' ';
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
            if matches!(word, b"extcall" | b"staticcall") {
                let mut la = after_ws;
                let mut crossed_sep = after_ws > i;
                loop {
                    if la < n && b[la] == b'\\' {
                        let mut k = la + 1;
                        if k < n && b[k] == b'\r' {
                            k += 1;
                        }
                        if k < n && b[k] == b'\n' {
                            la = k + 1;
                            crossed_sep = true;
                            while la < n && matches!(b[la], b' ' | b'\t' | b'\r') {
                                la += 1;
                            }
                            continue;
                        }
                    }
                    if delim_depth > 0 && la < n {
                        if b[la] == b'#' {
                            while la < n && b[la] != b'\n' {
                                la += 1;
                            }
                            continue;
                        }
                        if matches!(b[la], b'\r' | b'\n' | b' ' | b'\t') {
                            la += 1;
                            crossed_sep = true;
                            continue;
                        }
                    }
                    break;
                }
                let next_is_non_op_ident = if la < n && is_ident_start(b[la]) {
                    let mut p = la + 1;
                    while p < n && is_ident_cont(b[p]) {
                        p += 1;
                    }
                    !matches!(&b[la..p], b"in" | b"and" | b"or" | b"is" | b"not")
                } else {
                    false
                };
                let extcall_ok = la < n
                    && ((crossed_sep && (next_is_non_op_ident || b[la] == b'('))
                        || (!crossed_sep && b[la] == b'('));
                if extcall_ok {
                    if word == b"extcall" {
                        out[start..i].copy_from_slice(b"await  ");
                    } else {
                        out[start..i].copy_from_slice(b"await     ");
                    }
                }
            }
            continue;
        }

        at_line_start = false;
        match ch {
            b'(' | b'[' | b'{' => {
                delim_depth += 1;
                at_stmt_start = false;
            }
            b')' | b']' | b'}' => {
                delim_depth = delim_depth.saturating_sub(1);
                at_stmt_start = false;
            }
            b';' => {
                at_stmt_start = delim_depth == 0;
            }
            _ => {
                at_stmt_start = false;
            }
        }
        i += 1;
    }

    debug_assert_eq!(out.len(), source.len());
    if out.as_slice() == b {
        std::borrow::Cow::Borrowed(source)
    } else {
        std::borrow::Cow::Owned(String::from_utf8(out).unwrap_or_else(|_| source.to_string()))
    }
}

pub(crate) fn parse_with_parser(
    parser: &mut Parser,
    ext: &str,
    source: &str,
) -> Option<tree_sitter::Tree> {
    if is_vyper_ext(ext) {
        let shadow = normalize_vyper_for_ts(source);
        parser.parse(shadow.as_ref(), None)
    } else if is_move_ext(ext) {
        let shadow = normalize_move_for_ts(source);
        parser.parse(shadow.as_ref(), None)
    } else {
        parser.parse(source, None)
    }
}

pub(crate) fn extract_node_name<'a>(node: Node<'a>, src: &'a [u8]) -> Option<&'a str> {
    if node.kind() == "constructor_definition" {
        return Some("constructor");
    }
    if node.kind() == "fallback_receive_definition" {
        let mut cur = node.walk();
        for ch in node.children(&mut cur) {
            if ch.kind() == "receive" || ch.utf8_text(src).ok() == Some("receive") {
                return Some("receive");
            }
            if ch.kind() == "(" || ch.kind() == "parameter" {
                break;
            }
        }
        return Some("fallback");
    }
    if node.kind() == "template_function" {
        if let Some(n) = node.child_by_field_name("name") {
            return extract_node_name(n, src);
        }
    }
    if matches!(
        node.kind(),
        "identifier"
            | "type_identifier"
            | "field_identifier"
            | "namespace_identifier"
            | "nested_namespace_specifier"
            | "destructor_name"
            | "operator_name"
            | "operator_cast"
            | "qualified_identifier"
    ) {
        if let Ok(s) = node.utf8_text(src) {
            let t = s.trim();
            if !t.is_empty() {
                return Some(t);
            }
        }
    }
    if let Some(n) = node.child_by_field_name("name") {
        if let Ok(s) = n.utf8_text(src) {
            let t = s.trim();
            if !t.is_empty() {
                return Some(t);
            }
        }
    }
    if let Some(d) = node.child_by_field_name("declarator") {
        return extract_node_name(d, src);
    }
    if matches!(
        node.kind(),
        "reference_declarator" | "parenthesized_declarator" | "attributed_declarator"
    ) {
        let mut cur = node.walk();
        for ch in node.children(&mut cur) {
            if matches!(
                ch.kind(),
                "&" | "&&" | "(" | ")" | "attribute_declaration" | "attribute_specifier"
            ) {
                continue;
            }
            if let Some(nm) = extract_node_name(ch, src) {
                return Some(nm);
            }
        }
    }
    None
}

pub(crate) fn collect_symbol_spans(node: Node, src: &[u8], out: &mut Vec<(String, usize, usize)>) {
    let k = node.kind();
    let is_decl = matches!(
        k,
        "function_declaration"
            | "function_definition"
            | "function_item"
            | "method_definition"
            | "method_declaration"
            | "class_declaration"
            | "class_definition"
            | "class_specifier"
            | "struct_item"
            | "struct_specifier"
            | "union_specifier"
            | "enum_item"
            | "enum_specifier"
            | "namespace_definition"
            | "alias_declaration"
            | "type_definition"
            | "concept_definition"
            | "trait_item"
            | "interface_declaration"
            | "type_alias_declaration"
            | "type_item"
            | "type_spec"
            | "contract_declaration"
            | "abstract_contract_declaration"
            | "library_declaration"
            | "constructor_definition"
            | "fallback_receive_definition"
            | "modifier_definition"
            | "event_definition"
            | "error_declaration"
            | "struct_declaration"
            | "enum_declaration"
            | "user_defined_type_definition"
            | "user_defined_value_type_definition"
            | "state_variable_declaration"
    );
    let skip_bodyless_cpp_type = matches!(
        k,
        "class_specifier" | "struct_specifier" | "union_specifier" | "enum_specifier"
    ) && node.child_by_field_name("body").is_none();
    if is_decl && !skip_bodyless_cpp_type {
        if let Some(nm) = extract_node_name(node, src) {
            let mut outer = node;
            while let Some(p) = outer.parent() {
                if matches!(p.kind(), "decorated_definition" | "template_declaration") {
                    outer = p;
                } else {
                    break;
                }
            }
            let s = outer.start_position().row + 1;
            let e = (outer.end_position().row + 1).max(s);
            out.push((nm.to_string(), s, e));
        }
    } else if k == "with_statement" {
        let sb = node.start_byte().min(src.len());
        let eb = node.end_byte().min(src.len());
        if let Ok(slice) = std::str::from_utf8(&src[sb..eb]) {
            let rest = slice
                .strip_prefix("enum")
                .or_else(|| slice.strip_prefix("flag"))
                .filter(|r| r.starts_with([' ', '\t']));
            if let Some(after_kw) = rest {
                let ident: String = after_kw
                    .trim_start()
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                if !ident.is_empty() {
                    let s = node.start_position().row + 1;
                    let e = (node.end_position().row + 1).max(s);
                    out.push((ident, s, e));
                }
            }
        }
    }
    let mut walk = node.walk();
    for ch in node.children(&mut walk) {
        collect_symbol_spans(ch, src, out);
    }
}

fn hunk_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^@@\s+-\d+(?:,\d+)?\s+\+(\d+)(?:,(\d+))?\s+@@").unwrap())
}

fn is_py_test_rel(norm: &str) -> bool {
    let fname = norm.rsplit('/').next().unwrap_or(norm);
    norm.ends_with(".py") && (fname.starts_with("test_") || fname.ends_with("_test.py"))
}

fn is_jsts_test_rel(norm: &str) -> bool {
    let fname = norm.rsplit('/').next().unwrap_or(norm);
    (fname.contains(".test.") || fname.contains(".spec."))
        && matches!(
            fname.rsplit('.').next().unwrap_or(""),
            "js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx" | "mts" | "cts"
        )
}

fn push_unique(out: &mut Vec<String>, cmd: String) {
    if !cmd.is_empty() && !out.iter().any(|existing| existing == &cmd) {
        out.push(cmd);
    }
}

pub fn build_suggested_test_cmds(
    root: &Path,
    related_tests: &[String],
    files: &[ChangedFileStat],
) -> Vec<String> {
    let mut all_paths: Vec<String> = Vec::new();
    let mut seen_paths: HashSet<String> = HashSet::new();
    for t in related_tests {
        let norm = t.replace('\\', "/");
        if seen_paths.insert(norm.clone()) {
            all_paths.push(norm);
        }
    }
    for f in files {
        let norm = f.path.replace('\\', "/");
        let low = norm.to_ascii_lowercase();
        let is_test = is_py_test_rel(&low)
            || is_jsts_test_rel(&low)
            || low.ends_with("_test.go")
            || low.ends_with("_test.cpp")
            || low.ends_with("_test.cc")
            || low.ends_with("_test.cxx")
            || low.ends_with(".t.sol")
            || low.ends_with(".t.vy")
            || (low.starts_with("tests/") && low.ends_with(".rs"));
        if is_test && seen_paths.insert(norm.clone()) {
            all_paths.push(norm);
        }
    }

    let mut py_tests: Vec<String> = Vec::new();
    let mut rust_int_tests: Vec<String> = Vec::new();
    let mut rust_crates: Vec<String> = Vec::new();
    let mut jsts_tests: Vec<String> = Vec::new();
    let mut go_dirs: Vec<String> = Vec::new();

    for p in &all_paths {
        let low = p.to_ascii_lowercase();
        if is_py_test_rel(&low) && py_tests.len() < 6 {
            py_tests.push(p.clone());
        } else if low.starts_with("tests/") && low.ends_with(".rs") && rust_int_tests.len() < 4 {
            if let Some(stem) = Path::new(p).file_stem().and_then(|s| s.to_str()) {
                rust_int_tests.push(stem.to_string());
            }
        } else if is_jsts_test_rel(&low) && jsts_tests.len() < 6 {
            jsts_tests.push(p.clone());
        } else if low.ends_with("_test.go") && go_dirs.len() < 4 {
            let dir = Path::new(p)
                .parent()
                .map(|d| d.to_string_lossy().replace('\\', "/"))
                .unwrap_or_default();
            let pkg = if dir.is_empty() || dir == "." {
                ".".to_string()
            } else {
                format!("./{dir}...")
            };
            if !go_dirs.contains(&pkg) {
                go_dirs.push(pkg);
            }
        }
    }

    for f in files {
        let norm = f.path.replace('\\', "/");
        if let Some(rest) = norm.strip_prefix("crates/") {
            if let Some(crate_dir) = rest.split('/').next() {
                if !crate_dir.is_empty()
                    && root
                        .join("crates")
                        .join(crate_dir)
                        .join("Cargo.toml")
                        .is_file()
                    && !rust_crates.contains(&crate_dir.to_string())
                    && rust_crates.len() < 3
                {
                    rust_crates.push(crate_dir.to_string());
                }
            }
        }
    }

    let mut cmds: Vec<String> = Vec::new();
    if !py_tests.is_empty() {
        push_unique(&mut cmds, format!("pytest -q {}", py_tests.join(" ")));
    }
    for stem in rust_int_tests {
        push_unique(&mut cmds, format!("cargo test --test {stem}"));
    }
    for krate in rust_crates {
        push_unique(&mut cmds, format!("cargo test -p {krate}"));
    }
    if !jsts_tests.is_empty() {
        let pkg_json = fs::read_to_string(root.join("package.json")).unwrap_or_default();
        let pkg_low = pkg_json.to_ascii_lowercase();
        let runner = if pkg_low.contains("\"vitest\"") {
            "npx vitest run"
        } else if pkg_low.contains("\"jest\"") {
            "npx jest"
        } else {
            "node --test"
        };
        push_unique(&mut cmds, format!("{runner} {}", jsts_tests.join(" ")));
    }
    for pkg in go_dirs {
        push_unique(&mut cmds, format!("go test {pkg}"));
    }
    if root.join("foundry.toml").is_file()
        && (all_paths
            .iter()
            .any(|p| p.to_ascii_lowercase().ends_with(".sol"))
            || files
                .iter()
                .any(|f| f.path.to_ascii_lowercase().ends_with(".sol")))
    {
        push_unique(&mut cmds, "forge test".to_string());
    }
    if root.join("moccasin.toml").is_file()
        && (all_paths.iter().any(|p| {
            let l = p.to_ascii_lowercase();
            l.ends_with(".vy") || l.ends_with(".vyi")
        }) || files.iter().any(|f| {
            let l = f.path.to_ascii_lowercase();
            l.ends_with(".vy") || l.ends_with(".vyi")
        }))
    {
        push_unique(&mut cmds, "mox test".to_string());
    }
    if root.join("Move.toml").is_file()
        && (all_paths
            .iter()
            .any(|p| p.to_ascii_lowercase().ends_with(".move"))
            || files
                .iter()
                .any(|f| f.path.to_ascii_lowercase().ends_with(".move")))
    {
        push_unique(&mut cmds, "sui move test".to_string());
    }
    if root.join("CMakeLists.txt").is_file()
        && (all_paths.iter().any(|p| {
            Path::new(p)
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(crate::is_cpp_ext)
        }) || files.iter().any(|f| {
            Path::new(&f.path)
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(crate::is_cpp_ext)
        }))
    {
        push_unique(
            &mut cmds,
            "ctest --test-dir build --output-on-failure".to_string(),
        );
    }
    cmds
}

pub(crate) fn find_git_root_fast(start: &Path) -> Option<PathBuf> {
    if std::env::var_os("GIT_DIR").is_some() {
        return None;
    }
    let canon = fs::canonicalize(start).unwrap_or_else(|_| start.to_path_buf());
    for anc in canon.ancestors() {
        let dot_git = anc.join(".git");
        if dot_git.is_dir() {
            return Some(anc.to_path_buf());
        }
        if dot_git.is_file() {
            // Worktree or submodule `.git` file: fall back to `git rev-parse --show-toplevel`
            return None;
        }
    }
    None
}

fn has_git_ancestor(start: &Path) -> bool {
    if std::env::var_os("GIT_DIR").is_some() {
        return true;
    }
    let canon = fs::canonicalize(start).unwrap_or_else(|_| start.to_path_buf());
    canon.ancestors().any(|anc| anc.join(".git").exists())
}

pub fn analyze_git_changes(
    root: &Path,
    base_opt: Option<&str>,
    skip_dirs: &'static [&'static str],
) -> ChangesReport {
    let t0 = Instant::now();
    let base_ref = base_opt
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("HEAD")
        .to_string();

    if !has_git_ancestor(root) {
        return ChangesReport {
            is_git_repo: false,
            base_ref,
            elapsed_ms: (t0.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0,
            files: Vec::new(),
            modified_symbols: Vec::new(),
            external_callers: Vec::new(),
            related_tests: Vec::new(),
            suggested_test_cmds: Vec::new(),
        };
    }

    let first_diff = Command::new("git")
        .args(["diff", "-U0", &base_ref])
        .current_dir(root)
        .output()
        .ok();
    let diff_out = match first_diff {
        Some(o) if o.status.success() => Some(o),
        Some(o) => {
            let err_s = String::from_utf8_lossy(&o.stderr).to_ascii_lowercase();
            if err_s.contains("not a git repository") {
                return ChangesReport {
                    is_git_repo: false,
                    base_ref,
                    elapsed_ms: (t0.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0,
                    files: Vec::new(),
                    modified_symbols: Vec::new(),
                    external_callers: Vec::new(),
                    related_tests: Vec::new(),
                    suggested_test_cmds: Vec::new(),
                };
            }
            Command::new("git")
                .args(["diff", "-U0"])
                .current_dir(root)
                .output()
                .ok()
        }
        None => None,
    };
    if let Some(ref o) = diff_out {
        if !o.status.success()
            && String::from_utf8_lossy(&o.stderr)
                .to_ascii_lowercase()
                .contains("not a git repository")
        {
            return ChangesReport {
                is_git_repo: false,
                base_ref,
                elapsed_ms: (t0.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0,
                files: Vec::new(),
                modified_symbols: Vec::new(),
                external_callers: Vec::new(),
                related_tests: Vec::new(),
                suggested_test_cmds: Vec::new(),
            };
        }
    }
    let diff_txt = diff_out
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default();

    let mut per_file_add: BTreeMap<String, usize> = BTreeMap::new();
    let mut per_file_del: BTreeMap<String, usize> = BTreeMap::new();
    let mut per_file_ranges: BTreeMap<String, Vec<(usize, usize)>> = BTreeMap::new();
    let mut cur_file = String::new();
    let hre = hunk_re();

    for ln in diff_txt.lines() {
        if let Some(rest) = ln.strip_prefix("+++ b/") {
            cur_file = rest.trim().to_string();
            per_file_add.entry(cur_file.clone()).or_insert(0);
            per_file_del.entry(cur_file.clone()).or_insert(0);
            per_file_ranges.entry(cur_file.clone()).or_default();
            continue;
        }
        if cur_file.is_empty() {
            continue;
        }
        if let Some(cap) = hre.captures(ln) {
            let start: usize = cap[1].parse().unwrap_or(1).max(1);
            let count: usize = cap
                .get(2)
                .and_then(|m| m.as_str().parse().ok())
                .unwrap_or(1);
            let end = if count == 0 { start } else { start + count - 1 };
            per_file_ranges
                .entry(cur_file.clone())
                .or_default()
                .push((start, end));
            continue;
        }
        if ln.starts_with("+++") || ln.starts_with("---") {
            continue;
        }
        if ln.starts_with('+') {
            *per_file_add.entry(cur_file.clone()).or_insert(0) += 1;
        } else if ln.starts_with('-') {
            *per_file_del.entry(cur_file.clone()).or_insert(0) += 1;
        }
    }

    let entries: Vec<(&String, &Vec<(usize, usize)>)> = per_file_ranges.iter().collect();
    let changed_path_set: HashSet<String> = per_file_ranges.keys().cloned().collect();
    let parse_one = |rel: &String,
                     ranges: &Vec<(usize, usize)>,
                     parsers: &mut HashMap<String, Parser>|
     -> (ChangedFileStat, Vec<String>) {
        let full_p = root.join(rel);
        let mut syms_here: Vec<String> = Vec::new();
        if full_p.is_file() {
            let ext = full_p.extension().and_then(|e| e.to_str()).unwrap_or("");
            if let Some(lang) = lang_for_ext(ext) {
                if let Ok(bytes) = fs::read(&full_p) {
                    let body = String::from_utf8_lossy(&bytes);
                    let parser = parsers.entry(ext.to_ascii_lowercase()).or_insert_with(|| {
                        let mut pr = Parser::new();
                        let _ = pr.set_language(&lang);
                        pr
                    });
                    if let Some(tree) = parse_with_parser(parser, ext, body.as_ref()) {
                        let mut spans = Vec::new();
                        collect_symbol_spans(tree.root_node(), body.as_bytes(), &mut spans);
                        let mut seen_local = HashSet::new();
                        for (nm, s, e) in spans {
                            let overlaps = ranges.iter().any(|&(rs, re)| rs <= e && re >= s);
                            if overlaps
                                && nm.len() >= 2
                                && !matches!(nm.as_str(), "main" | "new" | "default" | "run")
                                && seen_local.insert(nm.clone())
                            {
                                syms_here.push(nm);
                            }
                        }
                    }
                }
            }
        }
        let stat = ChangedFileStat {
            path: rel.clone(),
            added: *per_file_add.get(rel).unwrap_or(&0),
            deleted: *per_file_del.get(rel).unwrap_or(&0),
            modified_symbols: syms_here.clone(),
        };
        (stat, syms_here)
    };

    let mut file_stats: Vec<ChangedFileStat> = Vec::with_capacity(entries.len());
    let mut all_syms: BTreeSet<String> = BTreeSet::new();
    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .min(entries.len().max(1));
    if workers <= 1 || entries.len() <= 2 {
        let mut parsers: HashMap<String, Parser> = HashMap::new();
        for (rel, ranges) in &entries {
            let (stat, syms) = parse_one(rel, ranges, &mut parsers);
            all_syms.extend(syms);
            file_stats.push(stat);
        }
    } else {
        let chunk_sz = entries.len().div_ceil(workers);
        let chunks: Vec<_> = entries.chunks(chunk_sz).collect();
        let results: Vec<Vec<(ChangedFileStat, Vec<String>)>> = std::thread::scope(|s| {
            let handles: Vec<_> = chunks
                .into_iter()
                .map(|chunk| {
                    s.spawn(move || {
                        let mut parsers: HashMap<String, Parser> = HashMap::new();
                        chunk
                            .iter()
                            .map(|(rel, ranges)| parse_one(rel, ranges, &mut parsers))
                            .collect::<Vec<_>>()
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().unwrap_or_default())
                .collect()
        });
        for part in results {
            for (stat, syms) in part {
                all_syms.extend(syms);
                file_stats.push(stat);
            }
        }
    }

    let modified_symbols: Vec<String> = all_syms.into_iter().take(24).collect();
    let mut external_callers: Vec<ImpactSite> = Vec::new();
    let mut related_test_set: BTreeSet<String> = BTreeSet::new();

    if !modified_symbols.is_empty() {
        let imp = analyze_symbol_impact(root, &modified_symbols, skip_dirs);
        for c in imp.callers_and_refs {
            if !changed_path_set.contains(&c.file) {
                external_callers.push(c);
            }
        }
        for t in imp.test_refs {
            related_test_set.insert(t.file);
        }
    }

    let related_tests: Vec<String> = related_test_set.into_iter().collect();
    let suggested_test_cmds = build_suggested_test_cmds(root, &related_tests, &file_stats);
    let elapsed_ms = (t0.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
    ChangesReport {
        is_git_repo: true,
        base_ref,
        elapsed_ms,
        files: file_stats,
        modified_symbols,
        external_callers,
        related_tests,
        suggested_test_cmds,
    }
}

pub fn render_changes_md(rep: &ChangesReport) -> String {
    if !rep.is_git_repo {
        return "[atlas changes] Not a git repository (skipped).".to_string();
    }
    if rep.files.is_empty() {
        return format!(
            "# CHANGE IMPACT BRIEF (base=`{}` | 0 modified files | {}ms)\nWorking tree is clean.",
            rep.base_ref, rep.elapsed_ms
        );
    }
    let mut out = vec![format!(
        "# CHANGE IMPACT BRIEF (base=`{}` | {} file(s), {} modified AST symbol(s) in {}ms)",
        rep.base_ref,
        rep.files.len(),
        rep.modified_symbols.len(),
        rep.elapsed_ms
    )];
    out.push("\n## Modified Files & AST Symbols".to_string());
    for f in rep.files.iter().take(25) {
        let sym_txt = if f.modified_symbols.is_empty() {
            String::new()
        } else {
            format!(" -> `{}`", f.modified_symbols.join("`, `"))
        };
        out.push(format!(
            "- `{}` (+{}/-{}){sym_txt}",
            f.path, f.added, f.deleted
        ));
    }
    if !rep.external_callers.is_empty() {
        out.push(format!(
            "\n## Untouched Downstream Callers to Verify ({})",
            rep.external_callers.len()
        ));
        for c in rep.external_callers.iter().take(25) {
            out.push(format!(
                "- `{}:{}` [{} `{}`] — `{}`",
                c.file, c.line, c.kind, c.symbol, c.snippet
            ));
        }
    }
    if !rep.related_tests.is_empty() {
        out.push(format!(
            "\n## Related Test Files ({})",
            rep.related_tests.len()
        ));
        for t in rep.related_tests.iter().take(15) {
            out.push(format!("- `{t}`"));
        }
    }
    if !rep.suggested_test_cmds.is_empty() {
        out.push(format!(
            "\n## Suggested Selective Test Commands ({})",
            rep.suggested_test_cmds.len()
        ));
        for cmd in &rep.suggested_test_cmds {
            out.push(format!("- `{cmd}`"));
        }
    }
    out.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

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
        let d = std::env::temp_dir().join(format!("ap_atlas_changes_{label}_{n}"));
        fs::create_dir_all(&d).unwrap();
        TempDirClean(d)
    }

    #[test]
    fn suggested_test_cmds_covers_py_rust_jsts_and_go() {
        let td = mk_tmp("selective");
        fs::create_dir_all(td.0.join("crates/ap-demo")).unwrap();
        fs::write(
            td.0.join("crates/ap-demo/Cargo.toml"),
            "[package]\nname = \"ap-demo\"\n",
        )
        .unwrap();
        fs::write(
            td.0.join("package.json"),
            r#"{"name":"web","devDependencies":{"vitest":"^2.0.0"}}"#,
        )
        .unwrap();

        let files = vec![
            ChangedFileStat {
                path: "crates/ap-demo/src/lib.rs".into(),
                added: 4,
                deleted: 1,
                modified_symbols: vec!["solve".into()],
            },
            ChangedFileStat {
                path: "tests/integration_primitives.rs".into(),
                added: 10,
                deleted: 0,
                modified_symbols: vec![],
            },
        ];
        let related = vec![
            "tests/test_billing.py".into(),
            "web/auth.test.ts".into(),
            "pkg/cache/store_test.go".into(),
        ];

        let cmds = build_suggested_test_cmds(&td.0, &related, &files);
        assert!(
            cmds.iter().any(|c| c == "pytest -q tests/test_billing.py"),
            "{cmds:?}"
        );
        assert!(
            cmds.iter()
                .any(|c| c == "cargo test --test integration_primitives"),
            "{cmds:?}"
        );
        assert!(
            cmds.iter().any(|c| c == "cargo test -p ap-demo"),
            "{cmds:?}"
        );
        assert!(
            cmds.iter().any(|c| c == "npx vitest run web/auth.test.ts"),
            "{cmds:?}"
        );
        assert!(
            cmds.iter().any(|c| c == "go test ./pkg/cache..."),
            "{cmds:?}"
        );

        // Without vitest/jest in package.json, defaults to `node --test`
        fs::remove_file(td.0.join("package.json")).unwrap();
        let cmds_node = build_suggested_test_cmds(&td.0, &["web/auth.test.mjs".into()], &[]);
        assert_eq!(cmds_node, vec!["node --test web/auth.test.mjs"]);
    }

    #[test]
    fn parallel_impact_changes_and_trace_are_deterministic() {
        let td = mk_tmp("det");
        fs::create_dir_all(td.0.join("src")).unwrap();
        fs::create_dir_all(td.0.join("tests")).unwrap();
        fs::write(
            td.0.join("src/core.rs"),
            "pub fn helper_calc(v: i32) -> i32 { v + 1 }\n",
        )
        .unwrap();
        fs::write(
            td.0.join("src/a.rs"),
            "pub fn use_a() -> i32 { helper_calc(1) }\n",
        )
        .unwrap();
        fs::write(
            td.0.join("src/b.rs"),
            "pub fn use_b() -> i32 { helper_calc(2) }\n",
        )
        .unwrap();
        fs::write(
            td.0.join("tests/t.rs"),
            "fn test_calc() { assert_eq!(helper_calc(3), 4); }\n",
        )
        .unwrap();

        let i1 = analyze_symbol_impact(&td.0, &["helper_calc".to_string()], &[]);
        let i2 = analyze_symbol_impact(&td.0, &["helper_calc".to_string()], &[]);
        assert_eq!(i1.definitions.len(), 1);
        assert_eq!(i1.callers_and_refs.len(), 2);
        assert_eq!(i1.test_refs.len(), 1);
        assert_eq!(
            serde_json::to_string(&i1.callers_and_refs).unwrap(),
            serde_json::to_string(&i2.callers_and_refs).unwrap(),
            "parallel impact callers must be deterministically ordered"
        );

        let tr1 = crate::trace::trace_symbol_chain(&td.0, "helper_calc", 3);
        let tr2 = crate::trace::trace_symbol_chain(&td.0, "helper_calc", 3);
        assert_eq!(
            serde_json::to_string(&tr1.upstream_callers).unwrap(),
            serde_json::to_string(&tr2.upstream_callers).unwrap(),
            "parallel trace callers must be deterministically ordered"
        );
    }
}
