use serde::{Deserialize, Serialize};
use tree_sitter::{Language, Node, Parser};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SymbolSpan {
    pub qual: String,
    pub short: String,
    pub kind: String,
    pub start_line: usize,
    pub end_line: usize,
    pub indent_col: usize,
}

pub fn language_for_ext(ext: &str) -> Option<Language> {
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

pub fn is_cpp_ext(ext: &str) -> bool {
    matches!(
        ext.trim_start_matches('.').to_ascii_lowercase().as_str(),
        "cpp" | "cc" | "cxx" | "hpp" | "hh" | "hxx" | "ipp" | "tpp"
    )
}

pub fn is_vyper_ext(ext: &str) -> bool {
    matches!(
        ext.trim_start_matches('.').to_ascii_lowercase().as_str(),
        "vy" | "vyi"
    )
}

pub fn is_move_ext(ext: &str) -> bool {
    ext.trim_start_matches('.').eq_ignore_ascii_case("move")
}

/// Produces a byte-length-invariant Rust-compatible shadow buffer for Move (`.move`, Sui Move 2024
/// & Aptos Move) so `tree-sitter-rust` builds a structural AST whose byte and line/column spans
/// match `source` 1-to-1.
pub fn normalize_move_for_ts(source: &str) -> std::borrow::Cow<'_, str> {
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
        // Line comment
        if ch == b'/' && i + 1 < n && b[i + 1] == b'/' {
            i += 2;
            while i < n && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Nested Move block comment `/* /* ... */ */` (natively supported by `tree-sitter-rust`)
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
        // String `"..."`, byte string `b"..."`, hex string `x"..."`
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
        // Move 2024 restricted backtick identifier `` `type` `` -> `_type_`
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
        // Move 2024 macro parameter `$ident` -> `_ident`
        if ch == b'$' && i + 1 < n && is_id_start(b[i + 1]) {
            out[i] = b'_';
            i += 1;
            continue;
        }
        // Move address literal `@0x1` / `@sui` -> ` 0x1` / ` sui`
        if ch == b'@' && i + 1 < n && (b[i + 1].is_ascii_alphanumeric() || b[i + 1] == b'_') {
            out[i] = b' ';
            i += 1;
            continue;
        }
        // Hex address path segment `0x1::coin` -> `_x1::coin` so Rust parses `scoped_identifier`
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

/// Produces a byte-length-invariant Python-compatible shadow buffer for Vyper (`.vy`/`.vyi`)
/// so `tree-sitter-python` builds an error-free AST whose byte and line/column spans match
/// `source` 1-to-1.
pub fn normalize_vyper_for_ts(source: &str) -> std::borrow::Cow<'_, str> {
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
        // Check string / hex-bytes literal (`x"..."`, `b"..."`, `r"""..."""`, `"..."`, `'...'`)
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
                        // Normalize `for <ident>: <Type> in ` -> `for <ident>         in `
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
        // SAFETY: Only pure ASCII keyword/annotation slices were overwritten with equal-length ASCII bytes.
        std::borrow::Cow::Owned(String::from_utf8(out).unwrap_or_else(|_| source.to_string()))
    }
}

pub fn parse_source_tree(source: &str, ext: &str) -> Option<tree_sitter::Tree> {
    let ext_l = ext.trim_start_matches('.').to_ascii_lowercase();
    let lang = language_for_ext(&ext_l)?;
    let mut parser = Parser::new();
    parser.set_language(&lang).ok()?;
    if is_vyper_ext(&ext_l) {
        let shadow = normalize_vyper_for_ts(source);
        parser.parse(shadow.as_ref(), None)
    } else if is_move_ext(&ext_l) {
        let shadow = normalize_move_for_ts(source);
        parser.parse(shadow.as_ref(), None)
    } else {
        let parse_buf: std::borrow::Cow<'_, [u8]> = if (is_cpp_ext(&ext_l)
            || matches!(ext_l.as_str(), "c" | "h"))
            && source.contains("__has_include")
        {
            std::borrow::Cow::Owned(normalize_cpp_has_include_for_check(source.as_bytes()))
        } else {
            std::borrow::Cow::Borrowed(source.as_bytes())
        };
        let tree = parser.parse(parse_buf.as_ref(), None)?;
        if ext_l == "h" && (tree.root_node().has_error() || source.contains("__cplusplus")) {
            let mut cpp_parser = Parser::new();
            if cpp_parser
                .set_language(&tree_sitter_cpp::LANGUAGE.into())
                .is_ok()
            {
                if let Some(cpp_tree) = cpp_parser.parse(parse_buf.as_ref(), None) {
                    if !cpp_tree.root_node().has_error() {
                        return Some(cpp_tree);
                    }
                }
            }
        }
        Some(tree)
    }
}

fn find_first_error(node: Node) -> Option<Node> {
    if node.is_error() || node.is_missing() {
        return Some(node);
    }
    if !node.has_error() {
        return None;
    }
    let mut cur = node.walk();
    for ch in node.children(&mut cur) {
        if let Some(err) = find_first_error(ch) {
            return Some(err);
        }
    }
    Some(node)
}

fn strip_jsonc_comments(source: &str) -> String {
    let bytes = source.as_bytes();
    let mut out = String::with_capacity(source.len());
    let mut i = 0usize;
    let mut in_str = false;
    while i < bytes.len() {
        if in_str {
            let ch = source[i..].chars().next().unwrap();
            out.push(ch);
            if ch == '\\' && i + 1 < bytes.len() {
                i += 1;
                let nxt = source[i..].chars().next().unwrap();
                out.push(nxt);
                i += nxt.len_utf8();
                continue;
            }
            if ch == '"' {
                in_str = false;
            }
            i += ch.len_utf8();
            continue;
        }
        if bytes[i] == b'"' {
            in_str = true;
            out.push('"');
            i += 1;
        } else if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            i = (i + 2).min(bytes.len());
        } else {
            let ch = source[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn verify_toml_basic(source: &str) -> Result<(), String> {
    let mut bracket_depth: i32 = 0;
    let mut brace_depth: i32 = 0;
    let mut in_ml_basic = false;
    let mut in_ml_lit = false;

    for (idx, raw_ln) in source.lines().enumerate() {
        let ln_no = idx + 1;
        let ln = raw_ln.trim();
        if !in_ml_basic && !in_ml_lit {
            if ln.is_empty() || ln.starts_with('#') {
                continue;
            }
            if ln.starts_with('[') && bracket_depth == 0 && brace_depth == 0 {
                let head = ln.split('#').next().unwrap_or(ln).trim();
                let valid_arr = head.starts_with("[[") && head.ends_with("]]") && head.len() > 4;
                let valid_tbl = !head.starts_with("[[")
                    && head.starts_with('[')
                    && head.ends_with(']')
                    && head.len() > 2;
                if !valid_arr && !valid_tbl {
                    return Err(format!(
                        "Invalid TOML table header at L{ln_no}: `{}`",
                        head.chars().take(60).collect::<String>()
                    ));
                }
                continue;
            }
        }

        let b = raw_ln.as_bytes();
        let mut i = 0usize;
        let mut in_dq = false;
        let mut in_sq = false;
        while i < b.len() {
            if in_ml_basic {
                if b[i..].starts_with(b"\"\"\"") {
                    in_ml_basic = false;
                    i += 3;
                } else if b[i] == b'\\' {
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            }
            if in_ml_lit {
                if b[i..].starts_with(b"'''") {
                    in_ml_lit = false;
                    i += 3;
                } else {
                    i += 1;
                }
                continue;
            }
            if in_dq {
                if b[i] == b'\\' {
                    i += 2;
                } else if b[i] == b'"' {
                    in_dq = false;
                    i += 1;
                } else {
                    i += 1;
                }
                continue;
            }
            if in_sq {
                if b[i] == b'\'' {
                    in_sq = false;
                }
                i += 1;
                continue;
            }
            if b[i] == b'#' {
                break;
            } else if b[i..].starts_with(b"\"\"\"") {
                in_ml_basic = true;
                i += 3;
            } else if b[i..].starts_with(b"'''") {
                in_ml_lit = true;
                i += 3;
            } else if b[i] == b'"' {
                in_dq = true;
                i += 1;
            } else if b[i] == b'\'' {
                in_sq = true;
                i += 1;
            } else {
                match b[i] {
                    b'[' => bracket_depth += 1,
                    b']' => bracket_depth -= 1,
                    b'{' => brace_depth += 1,
                    b'}' => brace_depth -= 1,
                    _ => {}
                }
                if bracket_depth < 0 || brace_depth < 0 {
                    return Err(format!("Unbalanced TOML delimiter at L{ln_no}"));
                }
                i += 1;
            }
        }
        if in_dq || in_sq {
            return Err(format!("Unterminated TOML string literal at L{ln_no}"));
        }
    }
    if in_ml_basic || in_ml_lit {
        return Err("Unterminated multiline TOML string".to_string());
    }
    if bracket_depth != 0 || brace_depth != 0 {
        return Err("Unclosed TOML array or inline table".to_string());
    }
    Ok(())
}

pub fn verify_syntax(source: &str, ext: &str) -> Result<(), String> {
    let ext_l = ext.trim_start_matches('.').to_ascii_lowercase();
    if ext_l == "json" {
        return serde_json::from_str::<serde_json::Value>(source)
            .map(|_| ())
            .map_err(|e| format!("Invalid JSON: {e}"));
    }
    if ext_l == "jsonc" {
        let stripped = strip_jsonc_comments(source);
        return serde_json::from_str::<serde_json::Value>(&stripped)
            .map(|_| ())
            .map_err(|e| format!("Invalid JSONC: {e}"));
    }
    if ext_l == "toml" {
        return verify_toml_basic(source);
    }
    if is_vyper_ext(&ext_l) {
        return verify_vyper_syntax(source);
    }
    if is_move_ext(&ext_l) {
        return verify_move_syntax(source);
    }
    let Some(lang) = language_for_ext(&ext_l) else {
        return Ok(());
    };
    let src_bytes = source.as_bytes();
    let check_buf: std::borrow::Cow<'_, [u8]> = if (is_cpp_ext(&ext_l)
        || matches!(ext_l.as_str(), "c" | "h"))
        && src_bytes
            .windows(b"__has_include".len())
            .any(|w| w == b"__has_include")
    {
        std::borrow::Cow::Owned(normalize_cpp_has_include_for_check(src_bytes))
    } else {
        std::borrow::Cow::Borrowed(src_bytes)
    };
    let mut parser = Parser::new();
    let _ = parser.set_language(&lang);
    let Some(tree) = parser.parse(check_buf.as_ref(), None) else {
        return Ok(());
    };
    let root = tree.root_node();
    if root.has_error() {
        if ext_l == "h" {
            let mut cpp_parser = Parser::new();
            if cpp_parser
                .set_language(&tree_sitter_cpp::LANGUAGE.into())
                .is_ok()
            {
                if let Some(cpp_tree) = cpp_parser.parse(check_buf.as_ref(), None) {
                    if !cpp_tree.root_node().has_error() {
                        return Ok(());
                    }
                }
            }
        }
        if let Some(err_n) = find_first_error(root) {
            let pos = err_n.start_position();
            let raw_snip = check_buf
                .get(err_n.byte_range())
                .map(|b| String::from_utf8_lossy(b))
                .unwrap_or_default();
            let snippet: String = raw_snip
                .lines()
                .next()
                .unwrap_or("")
                .trim()
                .chars()
                .take(60)
                .collect();
            return Err(format!(
                "SyntaxError at L{}:{} near `{}`",
                pos.row + 1,
                pos.column + 1,
                snippet
            ));
        }
        return Err("SyntaxError detected in AST".to_string());
    }
    Ok(())
}

fn is_preproc_if_or_elif_line(chunk: &[u8]) -> bool {
    let mut idx = 0usize;
    while idx < chunk.len() && matches!(chunk[idx], b' ' | b'\t') {
        idx += 1;
    }
    if idx >= chunk.len() || chunk[idx] != b'#' {
        return false;
    }
    idx += 1;
    while idx < chunk.len() && matches!(chunk[idx], b' ' | b'\t') {
        idx += 1;
    }
    let rest = &chunk[idx..];
    if let Some(after) = rest.strip_prefix(b"if") {
        after
            .first()
            .map(|c| !(c.is_ascii_alphanumeric() || *c == b'_'))
            .unwrap_or(true)
    } else if let Some(after) = rest.strip_prefix(b"elif") {
        after
            .first()
            .map(|c| !(c.is_ascii_alphanumeric() || *c == b'_'))
            .unwrap_or(true)
    } else {
        false
    }
}

pub(crate) fn normalize_cpp_has_include_for_check(source: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(source.len());
    const NEEDLE: &[u8] = b"__has_include";
    let mut line_start = 0usize;
    while line_start < source.len() {
        let mut line_end = line_start;
        while line_end < source.len() {
            if source[line_end] == b'\n' {
                let before_nl = if line_end > line_start && source[line_end - 1] == b'\r' {
                    line_end - 1
                } else {
                    line_end
                };
                line_end += 1;
                if before_nl > line_start && source[before_nl - 1] == b'\\' {
                    continue;
                }
                break;
            }
            line_end += 1;
        }
        let chunk = &source[line_start..line_end];
        line_start = line_end;

        let is_preproc_cond =
            is_preproc_if_or_elif_line(chunk) && chunk.windows(NEEDLE.len()).any(|w| w == NEEDLE);
        if !is_preproc_cond {
            out.extend_from_slice(chunk);
            continue;
        }
        let bytes = chunk;
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                let s = i;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                out.extend_from_slice(&bytes[s..i]);
                continue;
            }
            if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
                let s = i;
                i += 2;
                while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                    i += 1;
                }
                i = (i + 2).min(bytes.len());
                out.extend_from_slice(&bytes[s..i]);
                continue;
            }
            let needle_len = if bytes[i..].starts_with(b"__has_include_next") {
                b"__has_include_next".len()
            } else if bytes[i..].starts_with(NEEDLE) {
                NEEDLE.len()
            } else {
                0
            };
            if needle_len > 0
                && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
                && bytes
                    .get(i + needle_len)
                    .map(|c| !(c.is_ascii_alphanumeric() || *c == b'_'))
                    .unwrap_or(true)
            {
                let mut j = i + needle_len;
                while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b'(' {
                    let mut depth = 0usize;
                    let mut in_quotes = false;
                    let mut closed = false;
                    let mut k = j;
                    while k < bytes.len() {
                        let c = bytes[k];
                        if c == b'\n' || c == b'\r' {
                            break;
                        }
                        if in_quotes {
                            if c == b'\\'
                                && k + 1 < bytes.len()
                                && !matches!(bytes[k + 1], b'\n' | b'\r')
                            {
                                k += 2;
                                continue;
                            }
                            if c == b'"' {
                                in_quotes = false;
                            }
                            k += 1;
                            continue;
                        }
                        match c {
                            b'"' => in_quotes = true,
                            b'(' => depth += 1,
                            b')' => {
                                depth = depth.saturating_sub(1);
                                k += 1;
                                if depth == 0 {
                                    closed = true;
                                    break;
                                }
                                continue;
                            }
                            _ => {}
                        }
                        k += 1;
                    }
                    if closed {
                        let span_len = k - i;
                        out.push(b' ');
                        out.push(b'1');
                        out.resize(out.len() + span_len.saturating_sub(2), b' ');
                        i = k;
                        continue;
                    }
                }
            }
            out.push(bytes[i]);
            i += 1;
        }
    }
    out
}

fn node_text<'a>(n: Node<'a>, src: &'a [u8]) -> &'a str {
    n.utf8_text(src).unwrap_or("")
}

fn line_indent(lines: &[&str], zero_idx: usize) -> usize {
    lines
        .get(zero_idx)
        .map(|l| l.chars().take_while(|c| *c == ' ' || *c == '\t').count())
        .unwrap_or(0)
}

fn expand_leading_attrs(lines: &[&str], mut start_zero: usize) -> usize {
    while start_zero > 0 {
        let prev = lines[start_zero - 1].trim_start();
        if prev.starts_with('@')
            || prev.starts_with("#[")
            || (prev.starts_with("[[") && prev.trim_end().ends_with("]]") && !prev.contains('='))
        {
            start_zero -= 1;
        } else {
            break;
        }
    }
    start_zero
}

fn end_line_1idx(node: Node) -> usize {
    let ep = node.end_position();
    if ep.column == 0 && ep.row > node.start_position().row {
        ep.row
    } else {
        ep.row + 1
    }
}

fn find_c_ident<'a>(node: Node<'a>, src: &'a [u8]) -> Option<&'a str> {
    match node.kind() {
        "identifier" | "type_identifier" | "field_identifier" => Some(node_text(node, src)),
        _ => {
            if let Some(d) = node.child_by_field_name("declarator") {
                if let Some(id) = find_c_ident(d, src) {
                    return Some(id);
                }
            }
            let mut c = node.walk();
            for ch in node.children(&mut c) {
                if matches!(ch.kind(), "identifier" | "type_identifier") {
                    return Some(node_text(ch, src));
                }
            }
            None
        }
    }
}

fn strip_cpp_template_args(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut angle_depth = 0usize;
    let mut paren_depth = 0usize;
    for ch in raw.chars() {
        match ch {
            '(' => {
                paren_depth += 1;
                if angle_depth == 0 {
                    out.push(ch);
                }
            }
            ')' => {
                paren_depth = paren_depth.saturating_sub(1);
                if angle_depth == 0 {
                    out.push(ch);
                }
            }
            '<' if paren_depth == 0 => angle_depth += 1,
            '>' if paren_depth == 0 && angle_depth > 0 => angle_depth -= 1,
            c if angle_depth == 0 && !c.is_whitespace() => out.push(c),
            _ => {}
        }
    }
    out
}

fn compact_cpp_ws(raw: &str) -> String {
    raw.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn join_cpp_prefix_and_qual(prefix: &str, rel_qual: &str) -> String {
    if let Some(global_stripped) = rel_qual.strip_prefix("::") {
        return global_stripped.to_string();
    }
    if prefix.is_empty()
        || rel_qual == prefix
        || rel_qual
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with("::"))
    {
        rel_qual.to_string()
    } else {
        format!("{prefix}::{rel_qual}")
    }
}

fn clean_cpp_namespace_name(raw: &str) -> String {
    raw.split("::")
        .filter_map(|seg| {
            let trimmed = seg.trim();
            let stripped = trimmed
                .strip_prefix("inline")
                .filter(|r| r.starts_with(char::is_whitespace))
                .unwrap_or(trimmed);
            let clean: String = stripped.chars().filter(|c| !c.is_whitespace()).collect();
            (!clean.is_empty()).then_some(clean)
        })
        .collect::<Vec<_>>()
        .join("::")
}

fn extract_cpp_type_name(node: Node, src: &[u8]) -> Option<(String, String)> {
    match node.kind() {
        "type_identifier" | "identifier" => {
            let t = node_text(node, src).trim();
            if t.is_empty() {
                None
            } else {
                Some((t.to_string(), t.to_string()))
            }
        }
        "template_type" => {
            let full: String = node_text(node, src)
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            let short = node
                .child_by_field_name("name")
                .map(|n| node_text(n, src).trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| strip_cpp_template_args(&full));
            if short.is_empty() {
                None
            } else {
                Some((full, short))
            }
        }
        "qualified_identifier" => {
            let scope = node
                .child_by_field_name("scope")
                .map(|s| strip_cpp_template_args(node_text(s, src)))
                .unwrap_or_default();
            let (inner_q, inner_s) = node
                .child_by_field_name("name")
                .and_then(|n| extract_cpp_type_name(n, src))?;
            let qual = if scope.is_empty() {
                inner_q
            } else {
                format!("{scope}::{inner_q}")
            };
            Some((qual, inner_s))
        }
        _ => {
            let t = strip_cpp_template_args(node_text(node, src));
            if t.is_empty() {
                None
            } else {
                let short = t.rsplit("::").next().unwrap_or(&t).to_string();
                Some((t, short))
            }
        }
    }
}

fn has_cpp_function_declarator(node: Node) -> bool {
    match node.kind() {
        "function_declarator" => true,
        "pointer_declarator" | "init_declarator" | "array_declarator" => node
            .child_by_field_name("declarator")
            .is_some_and(has_cpp_function_declarator),
        "reference_declarator" | "parenthesized_declarator" | "attributed_declarator" => {
            let mut cur = node.walk();
            let found = node.children(&mut cur).any(has_cpp_function_declarator);
            found
        }
        _ => false,
    }
}

fn extract_cpp_decl_name(node: Node, src: &[u8]) -> Option<(Option<String>, String)> {
    match node.kind() {
        "identifier" | "field_identifier" | "type_identifier" => {
            let t = node_text(node, src).trim();
            if t.is_empty() {
                None
            } else {
                Some((None, t.to_string()))
            }
        }
        "destructor_name" => {
            let t: String = node_text(node, src)
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            if t.is_empty() {
                None
            } else {
                Some((None, t))
            }
        }
        "operator_name" | "operator_cast" => {
            let t = compact_cpp_ws(node_text(node, src));
            if t.is_empty() {
                None
            } else {
                Some((None, t))
            }
        }
        "template_function" => node
            .child_by_field_name("name")
            .and_then(|n| extract_cpp_decl_name(n, src)),
        "qualified_identifier" => {
            let scope = node
                .child_by_field_name("scope")
                .map(|s| strip_cpp_template_args(node_text(s, src)))
                .filter(|s| !s.is_empty());
            let (inner_scope, short) = node
                .child_by_field_name("name")
                .and_then(|n| extract_cpp_decl_name(n, src))?;
            let combined_scope = match (scope, inner_scope) {
                (Some(a), Some(b)) => Some(format!("{a}::{b}")),
                (Some(a), None) => Some(a),
                (None, Some(b)) => Some(b),
                (None, None) => None,
            };
            Some((combined_scope, short))
        }
        "function_declarator" | "pointer_declarator" | "init_declarator" | "array_declarator" => {
            node.child_by_field_name("declarator")
                .and_then(|d| extract_cpp_decl_name(d, src))
        }
        "reference_declarator" | "parenthesized_declarator" | "attributed_declarator" => {
            let mut cur = node.walk();
            for ch in node.children(&mut cur) {
                if matches!(
                    ch.kind(),
                    "&" | "&&" | "(" | ")" | "attribute_declaration" | "attribute_specifier"
                ) {
                    continue;
                }
                if let Some(res) = extract_cpp_decl_name(ch, src) {
                    return Some(res);
                }
            }
            None
        }
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_cpp_node(
    node: Node,
    outer: Node,
    src: &[u8],
    lines: &[&str],
    prefix: &str,
    owner_short: Option<&str>,
    depth: usize,
    items: &mut Vec<SymbolSpan>,
) {
    if depth > 24 {
        return;
    }
    let qual_for = |name: &str| -> String {
        if prefix.is_empty() {
            name.to_string()
        } else {
            format!("{prefix}::{name}")
        }
    };
    let s0 = expand_leading_attrs(lines, outer.start_position().row);
    let end_ln = end_line_1idx(outer);
    let indent = line_indent(lines, s0);

    match node.kind() {
        "template_declaration" => {
            let mut cur = node.walk();
            for ch in node.children(&mut cur) {
                if matches!(
                    ch.kind(),
                    "template_parameter_list" | "requires_clause" | "template" | ";"
                ) {
                    continue;
                }
                scan_cpp_node(ch, outer, src, lines, prefix, owner_short, depth + 1, items);
            }
        }
        "namespace_definition" => {
            let ns_name = node
                .child_by_field_name("name")
                .map(|n| clean_cpp_namespace_name(node_text(n, src)));
            let next_prefix = if let Some(ref nm) = ns_name {
                if !nm.is_empty() {
                    let q = join_cpp_prefix_and_qual(prefix, nm);
                    let short = nm.rsplit("::").next().unwrap_or(nm).to_string();
                    items.push(SymbolSpan {
                        qual: q.clone(),
                        short,
                        kind: "namespace".to_string(),
                        start_line: s0 + 1,
                        end_line: end_ln,
                        indent_col: indent,
                    });
                    q
                } else {
                    prefix.to_string()
                }
            } else {
                prefix.to_string()
            };
            if let Some(body) = node.child_by_field_name("body") {
                scan_cpp_children(body, src, lines, &next_prefix, None, depth + 1, items);
            }
        }
        "class_specifier" | "struct_specifier" | "union_specifier" => {
            let Some(body) = node.child_by_field_name("body") else {
                return;
            };
            let Some((t_qual, t_short)) = node
                .child_by_field_name("name")
                .and_then(|n| extract_cpp_type_name(n, src))
            else {
                return;
            };
            let kind = node.kind().trim_end_matches("_specifier").to_string();
            let full_qual = join_cpp_prefix_and_qual(prefix, &t_qual);
            items.push(SymbolSpan {
                qual: full_qual.clone(),
                short: t_short.clone(),
                kind,
                start_line: s0 + 1,
                end_line: end_ln,
                indent_col: indent,
            });
            let next_prefix = strip_cpp_template_args(&full_qual);
            scan_cpp_children(
                body,
                src,
                lines,
                &next_prefix,
                Some(&t_short),
                depth + 1,
                items,
            );
        }
        "enum_specifier" => {
            if node.child_by_field_name("body").is_none() {
                return;
            }
            if let Some((e_qual, e_short)) = node
                .child_by_field_name("name")
                .and_then(|n| extract_cpp_type_name(n, src))
            {
                let full_qual = join_cpp_prefix_and_qual(prefix, &e_qual);
                items.push(SymbolSpan {
                    qual: full_qual,
                    short: e_short,
                    kind: "enum".to_string(),
                    start_line: s0 + 1,
                    end_line: end_ln,
                    indent_col: indent,
                });
            }
        }
        "function_definition" => {
            let parsed = node
                .child_by_field_name("declarator")
                .and_then(|d| extract_cpp_decl_name(d, src));
            if let Some((opt_scope, short)) = parsed {
                let qual = match &opt_scope {
                    Some(sc) => join_cpp_prefix_and_qual(prefix, &format!("{sc}::{short}")),
                    None => qual_for(&short),
                };
                let is_ctor = owner_short == Some(short.as_str())
                    || opt_scope
                        .as_deref()
                        .and_then(|sc| sc.rsplit("::").next())
                        .is_some_and(|sc_last| sc_last == short);
                let kind = if short.starts_with('~') {
                    "destructor"
                } else if is_ctor {
                    "constructor"
                } else {
                    "fn"
                };
                items.push(SymbolSpan {
                    qual,
                    short,
                    kind: kind.to_string(),
                    start_line: s0 + 1,
                    end_line: end_ln,
                    indent_col: indent,
                });
            }
        }
        "alias_declaration" => {
            if let Some(nn) = node.child_by_field_name("name") {
                let nm = node_text(nn, src).trim().to_string();
                if !nm.is_empty() {
                    items.push(SymbolSpan {
                        qual: qual_for(&nm),
                        short: nm,
                        kind: "using".to_string(),
                        start_line: s0 + 1,
                        end_line: end_ln,
                        indent_col: indent,
                    });
                }
            }
        }
        "type_definition" => {
            if let Some(decl) = node.child_by_field_name("declarator") {
                let nm_opt = extract_cpp_decl_name(decl, src)
                    .map(|(_, s)| s)
                    .or_else(|| find_c_ident(decl, src).map(str::to_string));
                if let Some(nm) = nm_opt {
                    items.push(SymbolSpan {
                        qual: qual_for(&nm),
                        short: nm,
                        kind: "typedef".to_string(),
                        start_line: s0 + 1,
                        end_line: end_ln,
                        indent_col: indent,
                    });
                }
            }
        }
        "concept_definition" => {
            if let Some(nn) = node.child_by_field_name("name") {
                let nm = node_text(nn, src).trim().to_string();
                if !nm.is_empty() {
                    items.push(SymbolSpan {
                        qual: qual_for(&nm),
                        short: nm,
                        kind: "concept".to_string(),
                        start_line: s0 + 1,
                        end_line: end_ln,
                        indent_col: indent,
                    });
                }
            }
        }
        "declaration" | "field_declaration" => {
            if let Some(tn) = node.child_by_field_name("type") {
                if matches!(
                    tn.kind(),
                    "class_specifier" | "struct_specifier" | "union_specifier" | "enum_specifier"
                ) && tn.child_by_field_name("body").is_some()
                {
                    scan_cpp_node(tn, outer, src, lines, prefix, owner_short, depth + 1, items);
                }
            }
            if let Some(decl) = node.child_by_field_name("declarator") {
                if has_cpp_function_declarator(decl) {
                    if let Some((opt_scope, short)) = extract_cpp_decl_name(decl, src) {
                        let qual = match &opt_scope {
                            Some(sc) => join_cpp_prefix_and_qual(prefix, &format!("{sc}::{short}")),
                            None => qual_for(&short),
                        };
                        items.push(SymbolSpan {
                            qual,
                            short,
                            kind: "fn_decl".to_string(),
                            start_line: s0 + 1,
                            end_line: end_ln,
                            indent_col: indent,
                        });
                    }
                }
            }
        }
        "friend_declaration" => {
            let mut cur = node.walk();
            for ch in node.children(&mut cur) {
                if ch.kind() == "function_definition" {
                    scan_cpp_node(ch, outer, src, lines, prefix, owner_short, depth + 1, items);
                }
            }
        }
        "preproc_ifdef"
        | "preproc_if"
        | "preproc_else"
        | "preproc_elif"
        | "preproc_elifdef"
        | "linkage_specification"
        | "export_declaration"
        | "declaration_list"
        | "field_declaration_list" => {
            scan_cpp_children(node, src, lines, prefix, owner_short, depth + 1, items);
        }
        _ => {}
    }
}

fn scan_cpp_children(
    parent: Node,
    src: &[u8],
    lines: &[&str],
    prefix: &str,
    owner_short: Option<&str>,
    depth: usize,
    items: &mut Vec<SymbolSpan>,
) {
    if depth > 24 {
        return;
    }
    let mut cur = parent.walk();
    for ch in parent.children(&mut cur) {
        scan_cpp_node(ch, ch, src, lines, prefix, owner_short, depth, items);
    }
}

fn scan_rust_items(
    parent: Node,
    src: &[u8],
    lines: &[&str],
    prefix: &str,
    depth: usize,
    items: &mut Vec<SymbolSpan>,
) {
    if depth > 16 {
        return;
    }
    let qual_for = |name: &str| -> String {
        if prefix.is_empty() {
            name.to_string()
        } else {
            format!("{prefix}::{name}")
        }
    };
    let mut cur = parent.walk();
    for child in parent.children(&mut cur) {
        let s0 = expand_leading_attrs(lines, child.start_position().row);
        let indent = line_indent(lines, s0);
        match child.kind() {
            "function_item" | "struct_item" | "enum_item" | "trait_item" | "type_item" => {
                if let Some(nn) = child.child_by_field_name("name") {
                    let nm = node_text(nn, src).to_string();
                    let kind = child.kind().trim_end_matches("_item").to_string();
                    items.push(SymbolSpan {
                        qual: qual_for(&nm),
                        short: nm,
                        kind,
                        start_line: s0 + 1,
                        end_line: end_line_1idx(child),
                        indent_col: indent,
                    });
                }
            }
            "impl_item" => {
                let Some(tn) = child.child_by_field_name("type") else {
                    continue;
                };
                let raw_t = node_text(tn, src);
                let owner = raw_t
                    .split('<')
                    .next()
                    .unwrap_or(raw_t)
                    .rsplit("::")
                    .next()
                    .unwrap_or(raw_t)
                    .trim()
                    .to_string();
                if let Some(body) = child.child_by_field_name("body") {
                    let mut bc = body.walk();
                    for sub in body.children(&mut bc) {
                        if sub.kind() == "function_item" {
                            if let Some(mn) = sub.child_by_field_name("name") {
                                let mname = node_text(mn, src).to_string();
                                let ms0 = expand_leading_attrs(lines, sub.start_position().row);
                                let method_qual = format!("{owner}.{mname}");
                                items.push(SymbolSpan {
                                    qual: qual_for(&method_qual),
                                    short: mname,
                                    kind: "fn".to_string(),
                                    start_line: ms0 + 1,
                                    end_line: end_line_1idx(sub),
                                    indent_col: line_indent(lines, ms0),
                                });
                            }
                        }
                    }
                }
            }
            "mod_item" => {
                // Only inline `mod foo { ... }` blocks have a declaration_list body;
                // external `mod foo;` declarations are skipped to avoid outline noise.
                if let (Some(nn), Some(body)) = (
                    child.child_by_field_name("name"),
                    child.child_by_field_name("body"),
                ) {
                    let mname = node_text(nn, src).to_string();
                    let mod_qual = qual_for(&mname);
                    items.push(SymbolSpan {
                        qual: mod_qual.clone(),
                        short: mname,
                        kind: "mod".to_string(),
                        start_line: s0 + 1,
                        end_line: end_line_1idx(child),
                        indent_col: indent,
                    });
                    scan_rust_items(body, src, lines, &mod_qual, depth + 1, items);
                }
            }
            _ => {}
        }
    }
}

fn sol_fallback_or_receive_name<'a>(node: Node<'a>, src: &'a [u8]) -> &'static str {
    let mut cur = node.walk();
    for ch in node.children(&mut cur) {
        if ch.kind() == "receive" || node_text(ch, src) == "receive" {
            return "receive";
        }
        if ch.kind() == "fallback" || node_text(ch, src) == "fallback" {
            return "fallback";
        }
        if ch.kind() == "(" || ch.kind() == "parameter" {
            break;
        }
    }
    "fallback"
}

fn scan_solidity_items(root: Node, src: &[u8], lines: &[&str], items: &mut Vec<SymbolSpan>) {
    let mut cur = root.walk();
    for child in root.children(&mut cur) {
        let s0 = child.start_position().row;
        let indent = line_indent(lines, s0);
        match child.kind() {
            "contract_declaration"
            | "abstract_contract_declaration"
            | "interface_declaration"
            | "library_declaration" => {
                let Some(nn) = child.child_by_field_name("name") else {
                    continue;
                };
                let cname = node_text(nn, src).to_string();
                let kind = match child.kind() {
                    "interface_declaration" => "interface",
                    "library_declaration" => "library",
                    "abstract_contract_declaration" => "abstract_contract",
                    _ => {
                        let mut hc = child.walk();
                        let is_abs = child.children(&mut hc).any(|c| c.kind() == "abstract");
                        if is_abs {
                            "abstract_contract"
                        } else {
                            "contract"
                        }
                    }
                };
                items.push(SymbolSpan {
                    qual: cname.clone(),
                    short: cname.clone(),
                    kind: kind.to_string(),
                    start_line: s0 + 1,
                    end_line: end_line_1idx(child),
                    indent_col: indent,
                });
                if let Some(body) = child.child_by_field_name("body") {
                    let mut bcur = body.walk();
                    for sub in body.children(&mut bcur) {
                        let ms0 = sub.start_position().row;
                        let mindent = line_indent(lines, ms0);
                        let mend = end_line_1idx(sub);
                        match sub.kind() {
                            "function_definition" => {
                                if let Some(mn) = sub.child_by_field_name("name") {
                                    let mname = node_text(mn, src).to_string();
                                    let has_body = sub.child_by_field_name("body").is_some();
                                    items.push(SymbolSpan {
                                        qual: format!("{cname}.{mname}"),
                                        short: mname,
                                        kind: if has_body { "function" } else { "fn_decl" }
                                            .to_string(),
                                        start_line: ms0 + 1,
                                        end_line: mend,
                                        indent_col: mindent,
                                    });
                                }
                            }
                            "constructor_definition" => {
                                items.push(SymbolSpan {
                                    qual: format!("{cname}.constructor"),
                                    short: "constructor".to_string(),
                                    kind: "constructor".to_string(),
                                    start_line: ms0 + 1,
                                    end_line: mend,
                                    indent_col: mindent,
                                });
                            }
                            "fallback_receive_definition" => {
                                let fr = sol_fallback_or_receive_name(sub, src);
                                let has_body = sub.child_by_field_name("body").is_some();
                                items.push(SymbolSpan {
                                    qual: format!("{cname}.{fr}"),
                                    short: fr.to_string(),
                                    kind: if has_body {
                                        fr.to_string()
                                    } else {
                                        format!("{fr}_decl")
                                    },
                                    start_line: ms0 + 1,
                                    end_line: mend,
                                    indent_col: mindent,
                                });
                            }
                            "modifier_definition" => {
                                if let Some(mn) = sub.child_by_field_name("name") {
                                    let mname = node_text(mn, src).to_string();
                                    let has_body = sub.child_by_field_name("body").is_some();
                                    items.push(SymbolSpan {
                                        qual: format!("{cname}.{mname}"),
                                        short: mname,
                                        kind: if has_body {
                                            "modifier"
                                        } else {
                                            "modifier_decl"
                                        }
                                        .to_string(),
                                        start_line: ms0 + 1,
                                        end_line: mend,
                                        indent_col: mindent,
                                    });
                                }
                            }
                            "event_definition"
                            | "error_declaration"
                            | "struct_declaration"
                            | "enum_declaration"
                            | "user_defined_type_definition"
                            | "user_defined_value_type_definition"
                            | "state_variable_declaration" => {
                                if let Some(mn) = sub.child_by_field_name("name") {
                                    let mname = node_text(mn, src).to_string();
                                    let mkind = match sub.kind() {
                                        "event_definition" => "event",
                                        "error_declaration" => "error",
                                        "struct_declaration" => "struct",
                                        "enum_declaration" => "enum",
                                        "state_variable_declaration" => "state_var",
                                        _ => "type",
                                    };
                                    items.push(SymbolSpan {
                                        qual: format!("{cname}.{mname}"),
                                        short: mname,
                                        kind: mkind.to_string(),
                                        start_line: ms0 + 1,
                                        end_line: mend,
                                        indent_col: mindent,
                                    });
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            "function_definition" => {
                if let Some(nn) = child.child_by_field_name("name") {
                    let nm = node_text(nn, src).to_string();
                    let has_body = child.child_by_field_name("body").is_some();
                    items.push(SymbolSpan {
                        qual: nm.clone(),
                        short: nm,
                        kind: if has_body { "function" } else { "fn_decl" }.to_string(),
                        start_line: s0 + 1,
                        end_line: end_line_1idx(child),
                        indent_col: indent,
                    });
                }
            }
            "event_definition"
            | "error_declaration"
            | "struct_declaration"
            | "enum_declaration"
            | "user_defined_type_definition"
            | "user_defined_value_type_definition"
            | "constant_variable_declaration"
            | "state_variable_declaration" => {
                if let Some(nn) = child.child_by_field_name("name") {
                    let nm = node_text(nn, src).to_string();
                    let kind = match child.kind() {
                        "event_definition" => "event",
                        "error_declaration" => "error",
                        "struct_declaration" => "struct",
                        "enum_declaration" => "enum",
                        "constant_variable_declaration" | "state_variable_declaration" => "const",
                        _ => "type",
                    };
                    items.push(SymbolSpan {
                        qual: nm.clone(),
                        short: nm,
                        kind: kind.to_string(),
                        start_line: s0 + 1,
                        end_line: end_line_1idx(child),
                        indent_col: indent,
                    });
                }
            }
            _ => {}
        }
    }
}

pub fn scan_symbols(source: &str, ext: &str) -> Vec<SymbolSpan> {
    let ext_l = ext.trim_start_matches('.').to_ascii_lowercase();
    if is_vyper_ext(&ext_l) {
        return scan_vyper_symbols(source);
    }
    if is_move_ext(&ext_l) {
        return scan_move_symbols(source);
    }
    let Some(lang) = language_for_ext(&ext_l) else {
        return Vec::new();
    };
    let parse_buf: std::borrow::Cow<'_, [u8]> = if (is_cpp_ext(&ext_l)
        || matches!(ext_l.as_str(), "c" | "h"))
        && source.contains("__has_include")
    {
        std::borrow::Cow::Owned(normalize_cpp_has_include_for_check(source.as_bytes()))
    } else {
        std::borrow::Cow::Borrowed(source.as_bytes())
    };
    let mut parser = Parser::new();
    let _ = parser.set_language(&lang);
    let Some(tree) = parser.parse(parse_buf.as_ref(), None) else {
        return Vec::new();
    };
    let src = source.as_bytes();
    let lines: Vec<&str> = source.lines().collect();
    let root = tree.root_node();
    let mut items = Vec::new();

    match ext_l.as_str() {
        "py" => {
            let mut cur = root.walk();
            for child in root.children(&mut cur) {
                let (outer, inner) = if child.kind() == "decorated_definition" {
                    (
                        child,
                        child.child_by_field_name("definition").unwrap_or(child),
                    )
                } else {
                    (child, child)
                };
                match inner.kind() {
                    "function_definition" => {
                        if let Some(nn) = inner.child_by_field_name("name") {
                            let nm = node_text(nn, src).to_string();
                            let s0 = outer.start_position().row;
                            items.push(SymbolSpan {
                                qual: nm.clone(),
                                short: nm,
                                kind: "def".to_string(),
                                start_line: s0 + 1,
                                end_line: end_line_1idx(outer),
                                indent_col: inner.start_position().column,
                            });
                        }
                    }
                    "class_definition" => {
                        let Some(nn) = inner.child_by_field_name("name") else {
                            continue;
                        };
                        let cname = node_text(nn, src).to_string();
                        let s0 = outer.start_position().row;
                        items.push(SymbolSpan {
                            qual: cname.clone(),
                            short: cname.clone(),
                            kind: "class".to_string(),
                            start_line: s0 + 1,
                            end_line: end_line_1idx(outer),
                            indent_col: inner.start_position().column,
                        });
                        if let Some(body) = inner.child_by_field_name("body") {
                            let mut bcur = body.walk();
                            for sub in body.children(&mut bcur) {
                                let (m_outer, m_in) = if sub.kind() == "decorated_definition" {
                                    (sub, sub.child_by_field_name("definition").unwrap_or(sub))
                                } else {
                                    (sub, sub)
                                };
                                if m_in.kind() == "function_definition" {
                                    if let Some(mn) = m_in.child_by_field_name("name") {
                                        let mname = node_text(mn, src).to_string();
                                        items.push(SymbolSpan {
                                            qual: format!("{cname}.{mname}"),
                                            short: mname,
                                            kind: "def".to_string(),
                                            start_line: m_outer.start_position().row + 1,
                                            end_line: end_line_1idx(m_outer),
                                            indent_col: m_in.start_position().column,
                                        });
                                    }
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        "ts" | "tsx" | "mts" | "cts" | "js" | "jsx" | "mjs" | "cjs" => {
            let mut cur = root.walk();
            for child in root.children(&mut cur) {
                let (outer, decl) = if child.kind() == "export_statement" {
                    (
                        child,
                        child.child_by_field_name("declaration").unwrap_or(child),
                    )
                } else {
                    (child, child)
                };
                let s0 = expand_leading_attrs(&lines, outer.start_position().row);
                let indent = line_indent(&lines, s0);
                match decl.kind() {
                    "class_declaration" | "abstract_class_declaration" => {
                        let Some(nn) = decl.child_by_field_name("name") else {
                            continue;
                        };
                        let cname = node_text(nn, src).to_string();
                        items.push(SymbolSpan {
                            qual: cname.clone(),
                            short: cname.clone(),
                            kind: "class".to_string(),
                            start_line: s0 + 1,
                            end_line: end_line_1idx(outer),
                            indent_col: indent,
                        });
                        if let Some(body) = decl.child_by_field_name("body") {
                            let mut bcur = body.walk();
                            for sub in body.children(&mut bcur) {
                                if sub.kind() == "method_definition" {
                                    if let Some(mn) = sub.child_by_field_name("name") {
                                        let mname = node_text(mn, src).to_string();
                                        let ms0 =
                                            expand_leading_attrs(&lines, sub.start_position().row);
                                        items.push(SymbolSpan {
                                            qual: format!("{cname}.{mname}"),
                                            short: mname,
                                            kind: "method".to_string(),
                                            start_line: ms0 + 1,
                                            end_line: end_line_1idx(sub),
                                            indent_col: line_indent(&lines, ms0),
                                        });
                                    }
                                }
                            }
                        }
                    }
                    "function_declaration"
                    | "generator_function_declaration"
                    | "interface_declaration"
                    | "type_alias_declaration"
                    | "enum_declaration" => {
                        if let Some(nn) = decl.child_by_field_name("name") {
                            let nm = node_text(nn, src).to_string();
                            let kind = decl.kind().split('_').next().unwrap_or("fn").to_string();
                            items.push(SymbolSpan {
                                qual: nm.clone(),
                                short: nm,
                                kind,
                                start_line: s0 + 1,
                                end_line: end_line_1idx(outer),
                                indent_col: indent,
                            });
                        }
                    }
                    "lexical_declaration" | "variable_declaration" => {
                        let mut dcur = decl.walk();
                        for vd in decl.children(&mut dcur) {
                            if vd.kind() == "variable_declarator" {
                                if let (Some(nn), Some(vn)) = (
                                    vd.child_by_field_name("name"),
                                    vd.child_by_field_name("value"),
                                ) {
                                    if matches!(
                                        vn.kind(),
                                        "arrow_function" | "function_expression" | "function"
                                    ) {
                                        let nm = node_text(nn, src).to_string();
                                        items.push(SymbolSpan {
                                            qual: nm.clone(),
                                            short: nm,
                                            kind: "const_fn".to_string(),
                                            start_line: s0 + 1,
                                            end_line: end_line_1idx(outer),
                                            indent_col: indent,
                                        });
                                    }
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        "go" => {
            let mut cur = root.walk();
            for child in root.children(&mut cur) {
                let s0 = child.start_position().row;
                let indent = line_indent(&lines, s0);
                match child.kind() {
                    "function_declaration" => {
                        if let Some(nn) = child.child_by_field_name("name") {
                            let nm = node_text(nn, src).to_string();
                            items.push(SymbolSpan {
                                qual: nm.clone(),
                                short: nm,
                                kind: "func".to_string(),
                                start_line: s0 + 1,
                                end_line: end_line_1idx(child),
                                indent_col: indent,
                            });
                        }
                    }
                    "method_declaration" => {
                        let Some(nn) = child.child_by_field_name("name") else {
                            continue;
                        };
                        let mname = node_text(nn, src).to_string();
                        let recv = child
                            .child_by_field_name("receiver")
                            .map(|r| {
                                node_text(r, src)
                                    .trim_matches(|c| c == '(' || c == ')')
                                    .split_whitespace()
                                    .last()
                                    .unwrap_or("")
                                    .trim_start_matches('*')
                                    .to_string()
                            })
                            .unwrap_or_default();
                        let qual = if recv.is_empty() {
                            mname.clone()
                        } else {
                            format!("{recv}.{mname}")
                        };
                        items.push(SymbolSpan {
                            qual,
                            short: mname,
                            kind: "func".to_string(),
                            start_line: s0 + 1,
                            end_line: end_line_1idx(child),
                            indent_col: indent,
                        });
                    }
                    "type_declaration" => {
                        let mut tc = child.walk();
                        for sub in child.children(&mut tc) {
                            if sub.kind() == "type_spec" {
                                if let Some(nn) = sub.child_by_field_name("name") {
                                    let nm = node_text(nn, src).to_string();
                                    items.push(SymbolSpan {
                                        qual: nm.clone(),
                                        short: nm,
                                        kind: "type".to_string(),
                                        start_line: s0 + 1,
                                        end_line: end_line_1idx(child),
                                        indent_col: indent,
                                    });
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        "rs" => {
            scan_rust_items(root, src, &lines, "", 0, &mut items);
        }
        "sol" => {
            scan_solidity_items(root, src, &lines, &mut items);
        }
        "cpp" | "cc" | "cxx" | "hpp" | "hh" | "hxx" | "ipp" | "tpp" => {
            scan_cpp_children(root, src, &lines, "", None, 0, &mut items);
        }
        "c" | "h" => {
            if ext_l == "h" && (root.has_error() || source.contains("__cplusplus")) {
                let mut cpp_parser = Parser::new();
                if cpp_parser
                    .set_language(&tree_sitter_cpp::LANGUAGE.into())
                    .is_ok()
                {
                    if let Some(cpp_tree) = cpp_parser.parse(parse_buf.as_ref(), None) {
                        if !cpp_tree.root_node().has_error() {
                            scan_cpp_children(
                                cpp_tree.root_node(),
                                src,
                                &lines,
                                "",
                                None,
                                0,
                                &mut items,
                            );
                            return items;
                        }
                    }
                }
            }
            let mut cur = root.walk();
            for child in root.children(&mut cur) {
                let s0 = child.start_position().row;
                let indent = line_indent(&lines, s0);
                match child.kind() {
                    "function_definition" => {
                        if let Some(decl) = child.child_by_field_name("declarator") {
                            if let Some(nm) = find_c_ident(decl, src) {
                                items.push(SymbolSpan {
                                    qual: nm.to_string(),
                                    short: nm.to_string(),
                                    kind: "fn".to_string(),
                                    start_line: s0 + 1,
                                    end_line: end_line_1idx(child),
                                    indent_col: indent,
                                });
                            }
                        }
                    }
                    "struct_specifier" | "enum_specifier" => {
                        if let Some(nn) = child.child_by_field_name("name") {
                            let nm = node_text(nn, src).to_string();
                            let kind = child.kind().trim_end_matches("_specifier").to_string();
                            items.push(SymbolSpan {
                                qual: nm.clone(),
                                short: nm,
                                kind,
                                start_line: s0 + 1,
                                end_line: end_line_1idx(child),
                                indent_col: indent,
                            });
                        }
                    }
                    "type_definition" => {
                        if let Some(decl) = child.child_by_field_name("declarator") {
                            if let Some(nm) = find_c_ident(decl, src) {
                                items.push(SymbolSpan {
                                    qual: nm.to_string(),
                                    short: nm.to_string(),
                                    kind: "typedef".to_string(),
                                    start_line: s0 + 1,
                                    end_line: end_line_1idx(child),
                                    indent_col: indent,
                                });
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }
    items
}

fn pick_symbol_match(items: &[SymbolSpan], symbol: &str) -> Option<SymbolSpan> {
    let exact_hits: Vec<&SymbolSpan> = items.iter().filter(|it| it.qual == symbol).collect();
    if exact_hits.len() == 1 {
        return Some(exact_hits[0].clone());
    }
    if exact_hits.len() > 1 {
        if let Some(concrete) = exact_hits.iter().find(|it| !it.kind.ends_with("_decl")) {
            return Some((*concrete).clone());
        }
        return Some(exact_hits[0].clone());
    }
    let suffix = format!("::{symbol}");
    let suffix_hits: Vec<&SymbolSpan> = items
        .iter()
        .filter(|it| it.qual.ends_with(&suffix))
        .collect();
    if suffix_hits.len() == 1 {
        return Some(suffix_hits[0].clone());
    }
    if suffix_hits.len() > 1 {
        let concrete_hits: Vec<&SymbolSpan> = suffix_hits
            .into_iter()
            .filter(|it| !it.kind.ends_with("_decl"))
            .collect();
        if concrete_hits.len() == 1 {
            return Some(concrete_hits[0].clone());
        }
        let non_ctor_hits: Vec<&SymbolSpan> = concrete_hits
            .into_iter()
            .filter(|it| it.kind != "constructor")
            .collect();
        if non_ctor_hits.len() == 1 {
            return Some(non_ctor_hits[0].clone());
        }
    }
    let short_hits: Vec<&SymbolSpan> = items.iter().filter(|it| it.short == symbol).collect();
    if short_hits.len() == 1 {
        return Some(short_hits[0].clone());
    }
    if short_hits.len() > 1 {
        let concrete_hits: Vec<&SymbolSpan> = short_hits
            .into_iter()
            .filter(|it| !it.kind.ends_with("_decl"))
            .collect();
        if concrete_hits.len() == 1 {
            return Some(concrete_hits[0].clone());
        }
        let non_ctor_hits: Vec<&SymbolSpan> = concrete_hits
            .into_iter()
            .filter(|it| it.kind != "constructor")
            .collect();
        if non_ctor_hits.len() == 1 {
            return Some(non_ctor_hits[0].clone());
        }
    }
    None
}

pub fn find_symbol_span(source: &str, ext: &str, symbol: &str) -> Option<SymbolSpan> {
    let items = scan_symbols(source, ext);
    if let Some(hit) = pick_symbol_match(&items, symbol) {
        return Some(hit);
    }
    let ext_clean = ext.trim_start_matches('.');
    if is_move_ext(ext_clean) {
        let trimmed = symbol.trim().trim_end_matches('!');
        if let Some(rest) = trimmed.strip_prefix("spec ") {
            let spec_sym = format!("spec_{}", rest.trim());
            if let Some(hit) = pick_symbol_match(&items, &spec_sym) {
                return Some(hit);
            }
        }
        if trimmed != symbol {
            if let Some(hit) = pick_symbol_match(&items, trimmed) {
                return Some(hit);
            }
        }
    }
    if (is_cpp_ext(ext_clean) || is_move_ext(ext_clean) || ext_clean.eq_ignore_ascii_case("h"))
        && symbol.contains('.')
    {
        let alt = symbol.replace('.', "::");
        return pick_symbol_match(&items, &alt);
    }
    None
}

#[derive(Debug, Clone)]
struct VyTok {
    text: String,
    depth: usize,
    line: usize,
}

#[derive(Debug, Clone)]
struct VyLogicalLine {
    start_line: usize,
    end_line: usize,
    indent: usize,
    tokens: Vec<VyTok>,
}

fn is_vy_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn lex_vyper_source(source: &str) -> (Vec<VyLogicalLine>, Vec<(usize, usize)>, Option<String>) {
    let bytes = source.as_bytes();
    let n = bytes.len();
    let mut i = if source.starts_with('\u{feff}') { 3 } else { 0 };
    let mut line_no = 1usize;
    let mut line_start_byte = i;
    let mut at_phys_line_start = true;
    let mut cur_phys_indent = 0usize;

    let mut delim_stack: Vec<(u8, usize, usize)> = Vec::new();
    let mut cur_ll_start: Option<usize> = None;
    let mut cur_ll_indent = 0usize;
    let mut cur_tokens: Vec<VyTok> = Vec::new();
    let mut logical_lines: Vec<VyLogicalLine> = Vec::new();
    let mut non_code: Vec<(usize, usize)> = Vec::new();
    let mut first_err: Option<String> = None;

    let mut set_err = |msg: String| {
        if first_err.is_none() {
            first_err = Some(msg);
        }
    };

    let flush_ll = |end_ln: usize,
                    cur_ll_start: &mut Option<usize>,
                    cur_ll_indent: &mut usize,
                    cur_tokens: &mut Vec<VyTok>,
                    logical_lines: &mut Vec<VyLogicalLine>| {
        if !cur_tokens.is_empty() {
            let s_ln = cur_ll_start.take().unwrap_or(end_ln);
            logical_lines.push(VyLogicalLine {
                start_line: s_ln,
                end_line: end_ln.max(s_ln),
                indent: *cur_ll_indent,
                tokens: std::mem::take(cur_tokens),
            });
        } else {
            *cur_ll_start = None;
        }
    };

    let is_ident_cont = |c: u8| c.is_ascii_alphanumeric() || c == b'_';

    while i < n {
        if at_phys_line_start {
            cur_phys_indent = 0;
            while i < n && (bytes[i] == b' ' || bytes[i] == b'\t') {
                cur_phys_indent += if bytes[i] == b'\t' { 4 } else { 1 };
                i += 1;
            }
            at_phys_line_start = false;
            if i >= n {
                break;
            }
        }

        let b = bytes[i];
        let col_1idx = (i - line_start_byte) + 1;

        if b == b'\r' {
            i += 1;
            continue;
        }
        if b == b'\n' {
            if delim_stack.is_empty() {
                flush_ll(
                    line_no,
                    &mut cur_ll_start,
                    &mut cur_ll_indent,
                    &mut cur_tokens,
                    &mut logical_lines,
                );
            }
            i += 1;
            line_no += 1;
            line_start_byte = i;
            at_phys_line_start = true;
            continue;
        }
        if b == b' ' || b == b'\t' {
            i += 1;
            continue;
        }
        if b == b'#' {
            let c_start = i;
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            let c_end = if i > c_start && bytes[i - 1] == b'\r' {
                i - 1
            } else {
                i
            };
            if c_start < c_end {
                non_code.push((c_start, c_end));
            }
            continue;
        }
        if b == b'\\' {
            // Explicit line continuation
            let mut k = i + 1;
            while k < n && (bytes[k] == b' ' || bytes[k] == b'\t' || bytes[k] == b'\r') {
                k += 1;
            }
            if k < n && bytes[k] == b'\n' {
                if cur_ll_start.is_none() {
                    cur_ll_start = Some(line_no);
                    cur_ll_indent = cur_phys_indent;
                }
                i = k + 1;
                line_no += 1;
                line_start_byte = i;
                at_phys_line_start = true;
                continue;
            } else {
                set_err(format!(
                    "SyntaxError at L{line_no}:{col_1idx} unexpected character after line continuation"
                ));
                i += 1;
                continue;
            }
        }

        if cur_ll_start.is_none() {
            cur_ll_start = Some(line_no);
            cur_ll_indent = cur_phys_indent;
        }

        // String / docstring / hex-bytes literal (`"""`, `'''`, `"`, `'`, with optional `b`/`r`/`x` prefix)
        let str_quote_idx = if b == b'"' || b == b'\'' {
            Some(i)
        } else if matches!(b, b'b' | b'B' | b'r' | b'R' | b'x' | b'X')
            && i + 1 < n
            && (bytes[i + 1] == b'"' || bytes[i + 1] == b'\'')
        {
            Some(i + 1)
        } else {
            None
        };

        if let Some(qp) = str_quote_idx {
            let s_start = i;
            let s_line = line_no;
            let q = bytes[qp];
            let triple = qp + 2 < n && bytes[qp + 1] == q && bytes[qp + 2] == q;
            i = if triple { qp + 3 } else { qp + 1 };
            let mut closed = false;
            while i < n {
                let c = bytes[i];
                if c == b'\\' {
                    if i + 1 < n {
                        if bytes[i + 1] == b'\n' {
                            line_no += 1;
                            line_start_byte = i + 2;
                            i += 2;
                            continue;
                        } else if bytes[i + 1] == b'\r' && i + 2 < n && bytes[i + 2] == b'\n' {
                            line_no += 1;
                            line_start_byte = i + 3;
                            i += 3;
                            continue;
                        }
                        let nxt_len = source[i + 1..]
                            .chars()
                            .next()
                            .map(char::len_utf8)
                            .unwrap_or(1);
                        i += 1 + nxt_len;
                        continue;
                    }
                    i += 1;
                    break;
                }
                if triple {
                    if i + 2 < n && bytes[i] == q && bytes[i + 1] == q && bytes[i + 2] == q {
                        i += 3;
                        closed = true;
                        break;
                    }
                    if c == b'\n' {
                        line_no += 1;
                        line_start_byte = i + 1;
                    }
                    let ch_len = source[i..].chars().next().map(char::len_utf8).unwrap_or(1);
                    i += ch_len;
                } else {
                    if c == q {
                        i += 1;
                        closed = true;
                        break;
                    }
                    if c == b'\n' {
                        break;
                    }
                    let ch_len = source[i..].chars().next().map(char::len_utf8).unwrap_or(1);
                    i += ch_len;
                }
            }
            if !closed {
                set_err(format!(
                    "SyntaxError at L{s_line}:{col_1idx} unterminated string literal"
                ));
            }
            if s_start < i {
                non_code.push((s_start, i));
            }
            cur_tokens.push(VyTok {
                text: "\"str\"".to_string(),
                depth: delim_stack.len(),
                line: s_line,
            });
            continue;
        }

        // Delimiters
        if matches!(b, b'(' | b'[' | b'{') {
            let depth = delim_stack.len();
            cur_tokens.push(VyTok {
                text: (b as char).to_string(),
                depth,
                line: line_no,
            });
            delim_stack.push((b, line_no, col_1idx));
            i += 1;
            continue;
        }
        if matches!(b, b')' | b']' | b'}') {
            let expected_open = match b {
                b')' => b'(',
                b']' => b'[',
                _ => b'{',
            };
            match delim_stack.pop() {
                Some((open, _, _)) if open == expected_open => {}
                Some((open, o_ln, o_col)) => {
                    set_err(format!(
                        "SyntaxError at L{line_no}:{col_1idx} mismatched `{}` for `{}` opened at L{o_ln}:{o_col}",
                        b as char, open as char
                    ));
                }
                None => {
                    set_err(format!(
                        "SyntaxError at L{line_no}:{col_1idx} unmatched closing `{}`",
                        b as char
                    ));
                }
            }
            cur_tokens.push(VyTok {
                text: (b as char).to_string(),
                depth: delim_stack.len(),
                line: line_no,
            });
            i += 1;
            continue;
        }

        // Identifiers & keywords
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < n && is_ident_cont(bytes[i]) {
                i += 1;
            }
            cur_tokens.push(VyTok {
                text: source[start..i].to_string(),
                depth: delim_stack.len(),
                line: line_no,
            });
            continue;
        }

        // Numeric literals (`10_000`, `0x1234`, `1.5e18`)
        if b.is_ascii_digit() {
            let start = i;
            i += 1;
            while i < n
                && (bytes[i].is_ascii_alphanumeric()
                    || bytes[i] == b'_'
                    || (bytes[i] == b'.' && i + 1 < n && bytes[i + 1].is_ascii_digit()))
            {
                i += 1;
            }
            cur_tokens.push(VyTok {
                text: source[start..i].to_string(),
                depth: delim_stack.len(),
                line: line_no,
            });
            continue;
        }

        // Ellipsis `...` and multi-char operators
        let op_len = if i + 3 <= n
            && matches!(&bytes[i..i + 3], b"..." | b"<<=" | b">>=" | b"//=" | b"**=")
        {
            3
        } else if i + 2 <= n
            && matches!(
                &bytes[i..i + 2],
                b"=="
                    | b"!="
                    | b"<="
                    | b">="
                    | b"->"
                    | b":="
                    | b"**"
                    | b"//"
                    | b"<<"
                    | b">>"
                    | b"+="
                    | b"-="
                    | b"*="
                    | b"/="
                    | b"%="
                    | b"&="
                    | b"|="
                    | b"^="
            )
        {
            2
        } else {
            source[i..].chars().next().map(char::len_utf8).unwrap_or(1)
        };
        let tok_s = &source[i..i + op_len];
        cur_tokens.push(VyTok {
            text: tok_s.to_string(),
            depth: delim_stack.len(),
            line: line_no,
        });
        i += op_len;
    }

    if let Some((open, o_ln, o_col)) = delim_stack.last() {
        set_err(format!(
            "SyntaxError at L{o_ln}:{o_col} unclosed delimiter `{}`",
            *open as char
        ));
    }
    flush_ll(
        line_no,
        &mut cur_ll_start,
        &mut cur_ll_indent,
        &mut cur_tokens,
        &mut logical_lines,
    );

    (logical_lines, merge_byte_ranges(non_code), first_err)
}

fn is_dangling_vyper_tail_op(tok: &str) -> bool {
    matches!(
        tok,
        "=" | "+="
            | "-="
            | "*="
            | "/="
            | "%="
            | "&="
            | "|="
            | "^="
            | "<<="
            | ">>="
            | "//="
            | "**="
            | "+"
            | "-"
            | "*"
            | "/"
            | "//"
            | "%"
            | "**"
            | "=="
            | "!="
            | "<"
            | "<="
            | ">"
            | ">="
            | "->"
            | ":="
            | "."
            | ":"
            | "@"
            | "and"
            | "or"
            | "not"
            | "in"
            | "is"
    )
}

fn is_binary_assign_tok(tok: &str) -> bool {
    matches!(
        tok,
        "=" | "+=" | "-=" | "*=" | "/=" | "%=" | "&=" | "|=" | "^=" | "<<=" | ">>="
    )
}

fn verify_vyper_simple_stmt(tokens: &[VyTok], fallback_ln: usize) -> Result<(), String> {
    if tokens.is_empty() {
        return Err(format!("SyntaxError at L{fallback_ln}: empty statement"));
    }
    let mut start = 0usize;
    for (idx, t) in tokens.iter().enumerate() {
        if t.depth == 0 && t.text == ";" {
            if idx == start {
                return Err(format!(
                    "SyntaxError at L{}: empty statement before `;`",
                    t.line
                ));
            }
            verify_vyper_single_simple_stmt(&tokens[start..idx])?;
            start = idx + 1;
        }
    }
    if start < tokens.len() {
        verify_vyper_single_simple_stmt(&tokens[start..])?;
    }
    Ok(())
}

fn verify_vyper_single_simple_stmt(tokens: &[VyTok]) -> Result<(), String> {
    let ln = tokens[0].line;
    let first = tokens[0].text.as_str();
    if matches!(first, "contract" | "function" | "pragma")
        && tokens[0].depth == 0
        && tokens
            .get(1)
            .is_some_and(|t| is_vy_ident(&t.text) || first == "pragma")
    {
        return Err(format!(
            "SyntaxError at L{ln}: invalid Vyper statement keyword `{first}`"
        ));
    }
    let last_top = tokens
        .iter()
        .rev()
        .find(|t| t.depth == 0)
        .unwrap_or(&tokens[tokens.len() - 1]);
    if last_top.depth == 0 && is_dangling_vyper_tail_op(&last_top.text) {
        return Err(format!(
            "SyntaxError at L{}: incomplete expression after `{}`",
            last_top.line, last_top.text
        ));
    }
    for pair in tokens.windows(2) {
        if pair[0].depth == 0
            && pair[1].depth == 0
            && is_binary_assign_tok(&pair[0].text)
            && is_binary_assign_tok(&pair[1].text)
        {
            return Err(format!(
                "SyntaxError at L{}: unexpected `{}`",
                pair[1].line, pair[1].text
            ));
        }
    }
    if let Some(colon_pos) = tokens.iter().position(|t| t.depth == 0 && t.text == ":") {
        if colon_pos == 0 || colon_pos + 1 >= tokens.len() {
            return Err(format!(
                "SyntaxError at L{ln}: invalid type annotation or directive around `:`"
            ));
        }
    }
    Ok(())
}

fn find_vyper_block_colon_idx(tokens: &[VyTok]) -> Result<Option<usize>, String> {
    if tokens.is_empty() || tokens[0].depth != 0 {
        return Ok(None);
    }
    let ln = tokens[0].line;
    let kw = tokens[0].text.as_str();
    match kw {
        "def" => {
            let Some(name_tok) = tokens.get(1) else {
                return Err(format!(
                    "SyntaxError at L{ln}: missing function name after `def`"
                ));
            };
            if !is_vy_ident(&name_tok.text) {
                return Err(format!(
                    "SyntaxError at L{ln}: invalid function name `{}`",
                    name_tok.text
                ));
            }
            if tokens.get(2).map(|t| t.text.as_str()) != Some("(") {
                return Err(format!(
                    "SyntaxError at L{ln}: expected `(` after `def {}`",
                    name_tok.text
                ));
            }
            let Some(close_paren) = tokens
                .iter()
                .enumerate()
                .skip(3)
                .find(|(_, t)| t.depth == 0 && t.text == ")")
                .map(|(idx, _)| idx)
            else {
                return Err(format!(
                    "SyntaxError at L{ln}: unclosed parameter list in `def {}`",
                    name_tok.text
                ));
            };
            let Some(colon_idx) = tokens
                .iter()
                .enumerate()
                .skip(close_paren + 1)
                .find(|(_, t)| t.depth == 0 && t.text == ":")
                .map(|(idx, _)| idx)
            else {
                return Err(format!(
                    "SyntaxError at L{ln}: missing `:` in `def {}` header",
                    name_tok.text
                ));
            };
            if let Some(arrow_rel) = tokens[close_paren + 1..colon_idx]
                .iter()
                .position(|t| t.depth == 0 && t.text == "->")
            {
                let arrow_idx = close_paren + 1 + arrow_rel;
                if arrow_idx + 1 >= colon_idx {
                    return Err(format!(
                        "SyntaxError at L{ln}: missing return type after `->`"
                    ));
                }
            }
            Ok(Some(colon_idx))
        }
        "interface" | "struct" | "event" | "enum" | "flag" => {
            let Some(name_tok) = tokens.get(1) else {
                return Err(format!("SyntaxError at L{ln}: missing name after `{kw}`"));
            };
            if !is_vy_ident(&name_tok.text) {
                return Err(format!(
                    "SyntaxError at L{ln}: invalid `{kw}` identifier `{}`",
                    name_tok.text
                ));
            }
            let Some(colon_idx) = tokens
                .iter()
                .enumerate()
                .skip(2)
                .find(|(_, t)| t.depth == 0 && t.text == ":")
                .map(|(idx, _)| idx)
            else {
                return Err(format!(
                    "SyntaxError at L{ln}: missing `:` after `{kw} {}`",
                    name_tok.text
                ));
            };
            Ok(Some(colon_idx))
        }
        "for" => {
            let Some(in_idx) = tokens
                .iter()
                .enumerate()
                .skip(1)
                .find(|(_, t)| t.depth == 0 && t.text == "in")
                .map(|(idx, _)| idx)
            else {
                return Err(format!("SyntaxError at L{ln}: missing `in` in `for` loop"));
            };
            if in_idx <= 1 {
                return Err(format!(
                    "SyntaxError at L{ln}: missing loop target in `for`"
                ));
            }
            let Some(colon_idx) = tokens
                .iter()
                .enumerate()
                .skip(in_idx + 1)
                .find(|(_, t)| t.depth == 0 && t.text == ":")
                .map(|(idx, _)| idx)
            else {
                return Err(format!("SyntaxError at L{ln}: missing `:` in `for` loop"));
            };
            if colon_idx == in_idx + 1 {
                return Err(format!(
                    "SyntaxError at L{ln}: missing iterable in `for` loop"
                ));
            }
            Ok(Some(colon_idx))
        }
        "if" | "elif" => {
            let Some(colon_idx) = tokens
                .iter()
                .enumerate()
                .skip(1)
                .find(|(_, t)| t.depth == 0 && t.text == ":")
                .map(|(idx, _)| idx)
            else {
                return Err(format!(
                    "SyntaxError at L{ln}: missing `:` in `{kw}` statement"
                ));
            };
            if colon_idx == 1 {
                return Err(format!(
                    "SyntaxError at L{ln}: missing condition after `{kw}`"
                ));
            }
            Ok(Some(colon_idx))
        }
        "else" => {
            if tokens.get(1).map(|t| (t.depth, t.text.as_str())) != Some((0, ":")) {
                return Err(format!("SyntaxError at L{ln}: expected `:` after `else`"));
            }
            Ok(Some(1))
        }
        _ => Ok(None),
    }
}

fn verify_vyper_syntax(source: &str) -> Result<(), String> {
    let (logical_lines, _, lex_err) = lex_vyper_source(source);
    if let Some(err) = lex_err {
        return Err(err);
    }

    let mut indent_stack: Vec<usize> = vec![0];
    let mut expect_indent = false;
    let mut pending_decorator: Option<(usize, usize)> = None;

    for ll in &logical_lines {
        let ln = ll.start_line;
        let cur_top = *indent_stack.last().unwrap_or(&0);
        if expect_indent {
            if ll.indent <= cur_top {
                return Err(format!("SyntaxError at L{ln}: expected an indented block"));
            }
            indent_stack.push(ll.indent);
            expect_indent = false;
        } else if ll.indent > cur_top {
            return Err(format!("SyntaxError at L{ln}: unexpected indent"));
        } else if ll.indent < cur_top {
            while indent_stack.last().copied().unwrap_or(0) > ll.indent {
                indent_stack.pop();
            }
            if indent_stack.last().copied().unwrap_or(0) != ll.indent {
                return Err(format!(
                    "SyntaxError at L{ln}: unindent does not match any outer indentation level"
                ));
            }
        }

        if ll.tokens[0].depth == 0 && ll.tokens[0].text == "@" {
            let Some(dec_name) = ll.tokens.get(1) else {
                return Err(format!("SyntaxError at L{ln}: empty `@` decorator"));
            };
            if !is_vy_ident(&dec_name.text) {
                return Err(format!(
                    "SyntaxError at L{ln}: invalid decorator name `{}`",
                    dec_name.text
                ));
            }
            if ll.tokens.iter().any(|t| t.depth == 0 && t.text == ":") {
                return Err(format!("SyntaxError at L{ln}: unexpected `:` in decorator"));
            }
            let last_tok = &ll.tokens[ll.tokens.len() - 1];
            if last_tok.depth == 0 && is_dangling_vyper_tail_op(&last_tok.text) {
                return Err(format!(
                    "SyntaxError at L{}: incomplete decorator expression",
                    last_tok.line
                ));
            }
            if let Some((prev_ln, prev_ind)) = pending_decorator {
                if prev_ind != ll.indent {
                    return Err(format!(
                        "SyntaxError at L{ln}: misaligned decorator following L{prev_ln}"
                    ));
                }
            } else {
                pending_decorator = Some((ln, ll.indent));
            }
            continue;
        }

        if let Some((dec_ln, dec_ind)) = pending_decorator.take() {
            if ll.indent != dec_ind || ll.tokens[0].text != "def" {
                return Err(format!(
                    "SyntaxError at L{dec_ln}: decorator must be followed by `def` at matching indentation"
                ));
            }
        }

        if let Some(colon_idx) = find_vyper_block_colon_idx(&ll.tokens)? {
            if colon_idx + 1 == ll.tokens.len() {
                expect_indent = true;
            } else {
                verify_vyper_simple_stmt(&ll.tokens[colon_idx + 1..], ln)?;
                expect_indent = false;
            }
        } else {
            verify_vyper_simple_stmt(&ll.tokens, ln)?;
        }
    }

    if let Some((dec_ln, _)) = pending_decorator {
        return Err(format!(
            "SyntaxError at L{dec_ln}: dangling decorator at end of file"
        ));
    }
    if expect_indent {
        let last_ln = logical_lines.last().map(|l| l.end_line).unwrap_or(1);
        return Err(format!(
            "SyntaxError at L{last_ln}: expected an indented block at end of file"
        ));
    }
    Ok(())
}

fn has_inline_suite_after_colon(tokens: &[VyTok]) -> bool {
    if let Ok(Some(colon_idx)) = find_vyper_block_colon_idx(tokens) {
        return colon_idx + 1 < tokens.len();
    }
    if let Some(colon_idx) = tokens.iter().rposition(|t| t.depth == 0 && t.text == ":") {
        return colon_idx + 1 < tokens.len();
    }
    false
}

fn scan_vyper_symbols(source: &str) -> Vec<SymbolSpan> {
    let (lls, _, _) = lex_vyper_source(source);
    let mut items = Vec::new();
    let mut pending_dec_start: Option<usize> = None;
    let mut idx = 0usize;

    while idx < lls.len() {
        let ll = &lls[idx];
        if ll.indent != 0 {
            idx += 1;
            continue;
        }
        let first = ll.tokens[0].text.as_str();
        if ll.tokens[0].depth == 0 && first == "@" {
            pending_dec_start.get_or_insert(ll.start_line);
            idx += 1;
            continue;
        }

        let dec_start = pending_dec_start.take();
        if matches!(
            first,
            "def" | "interface" | "struct" | "event" | "enum" | "flag"
        ) {
            if let Some(name_tok) = ll.tokens.get(1).filter(|t| is_vy_ident(&t.text)) {
                let name = name_tok.text.clone();
                let start_line = dec_start.unwrap_or(ll.start_line);
                let inline_suite = has_inline_suite_after_colon(&ll.tokens);
                let mut end_line = ll.end_line;
                let mut body_end_idx = idx;
                if !inline_suite {
                    let mut j = idx + 1;
                    while j < lls.len() && lls[j].indent > 0 {
                        end_line = lls[j].end_line;
                        body_end_idx = j;
                        j += 1;
                    }
                }
                items.push(SymbolSpan {
                    qual: name.clone(),
                    short: name.clone(),
                    kind: first.to_string(),
                    start_line,
                    end_line,
                    indent_col: 0,
                });

                if first == "interface" && body_end_idx > idx {
                    let mut m_dec_start: Option<(usize, usize)> = None;
                    let mut m_idx = idx + 1;
                    while m_idx <= body_end_idx {
                        let m_ll = &lls[m_idx];
                        let m_first = m_ll.tokens[0].text.as_str();
                        if m_ll.tokens[0].depth == 0 && m_first == "@" {
                            m_dec_start.get_or_insert((m_ll.start_line, m_ll.indent));
                            m_idx += 1;
                            continue;
                        }
                        let m_dec = m_dec_start.take();
                        if m_first == "def" {
                            if let Some(mn_tok) =
                                m_ll.tokens.get(1).filter(|t| is_vy_ident(&t.text))
                            {
                                let mname = mn_tok.text.clone();
                                let (m_start, m_indent) =
                                    m_dec.unwrap_or((m_ll.start_line, m_ll.indent));
                                let m_inline = has_inline_suite_after_colon(&m_ll.tokens);
                                let mut m_end = m_ll.end_line;
                                if !m_inline {
                                    let mut k = m_idx + 1;
                                    while k <= body_end_idx && lls[k].indent > m_ll.indent {
                                        m_end = lls[k].end_line;
                                        k += 1;
                                    }
                                }
                                items.push(SymbolSpan {
                                    qual: format!("{name}.{mname}"),
                                    short: mname,
                                    kind: "fn_decl".to_string(),
                                    start_line: m_start,
                                    end_line: m_end,
                                    indent_col: m_indent,
                                });
                            }
                        }
                        m_idx += 1;
                    }
                }
            }
        }
        idx += 1;
    }

    items
}

fn collect_vyper_non_code_ranges(source: &str) -> Vec<(usize, usize)> {
    let (_, non_code, _) = lex_vyper_source(source);
    non_code
}

fn collect_vyper_test_block_ranges(source: &str) -> Vec<(usize, usize)> {
    let syms = scan_vyper_symbols(source);
    if syms.is_empty() {
        return Vec::new();
    }
    let mut line_offsets: Vec<(usize, usize)> = Vec::new();
    let mut off = 0usize;
    for raw_ln in source.split('\n') {
        let end_off = (off + raw_ln.len() + 1).min(source.len());
        line_offsets.push((off, end_off));
        off += raw_ln.len() + 1;
    }
    let mut ranges = Vec::new();
    for s in syms {
        if s.kind == "def"
            && (s.short.starts_with("test_") || s.short.starts_with("invariant_"))
            && s.start_line >= 1
            && s.end_line >= s.start_line
            && s.start_line <= line_offsets.len()
        {
            let sb = line_offsets[s.start_line - 1].0;
            let eb = line_offsets[s.end_line.min(line_offsets.len()) - 1].1;
            if sb < eb {
                ranges.push((sb, eb));
            }
        }
    }
    merge_byte_ranges(ranges)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MoveTokKind {
    Ident,
    BacktickIdent,
    MacroVar,
    Number,
    StringLit,
    Label,
    Punct,
}

#[derive(Debug, Clone)]
struct MoveTok {
    kind: MoveTokKind,
    text: String,
    start_byte: usize,
    end_byte: usize,
    line: usize,
    end_line: usize,
    col: usize,
}

fn is_move_ident_start(c: u8) -> bool {
    c.is_ascii_alphabetic() || c == b'_'
}

fn is_move_ident_cont(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

fn lex_move_source(source: &str) -> (Vec<MoveTok>, Vec<(usize, usize)>, Option<String>) {
    let b = source.as_bytes();
    let n = b.len();
    let mut toks = Vec::new();
    let mut non_code = Vec::new();
    let mut first_err: Option<String> = None;
    let mut i = 0usize;
    let mut line = 1usize;
    let mut line_start = 0usize;

    const MULTI_OPS: &[&[u8]] = &[
        b"<==>", b"==>", b"<<=", b">>=", b"::", b"==", b"!=", b"<=", b">=", b"&&", b"||", b"<<",
        b">>", b"->", b"..",
    ];

    while i < n {
        let ch = b[i];
        if ch == b'\n' {
            line += 1;
            i += 1;
            line_start = i;
            continue;
        }
        if matches!(ch, b' ' | b'\t' | b'\r') {
            i += 1;
            continue;
        }
        let col = i.saturating_sub(line_start);

        if ch == b'/' && i + 1 < n && b[i + 1] == b'/' {
            let s = i;
            i += 2;
            while i < n && b[i] != b'\n' {
                i += 1;
            }
            non_code.push((s, i));
            continue;
        }

        if ch == b'/' && i + 1 < n && b[i + 1] == b'*' {
            let s = i;
            let open_line = line;
            let open_col = col;
            let mut depth = 1usize;
            i += 2;
            while i < n && depth > 0 {
                if b[i] == b'\n' {
                    line += 1;
                    i += 1;
                    line_start = i;
                } else if b[i] == b'/' && i + 1 < n && b[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if b[i] == b'*' && i + 1 < n && b[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            non_code.push((s, i));
            if depth > 0 && first_err.is_none() {
                first_err = Some(format!(
                    "SyntaxError at L{open_line}:{}: unclosed Move block comment `/*`",
                    open_col + 1
                ));
            }
            continue;
        }

        if ch == b'*' && i + 1 < n && b[i + 1] == b'/' {
            if first_err.is_none() {
                first_err = Some(format!(
                    "SyntaxError at L{line}:{}: unexpected closing `*/`",
                    col + 1
                ));
            }
            i += 2;
            continue;
        }

        let str_spec = if ch == b'"' {
            Some((i, i, false))
        } else if (ch == b'b' || ch == b'x')
            && i + 1 < n
            && b[i + 1] == b'"'
            && (i == 0 || (!is_move_ident_cont(b[i - 1]) && b[i - 1] != b'.'))
        {
            Some((i, i + 1, ch == b'x'))
        } else {
            None
        };
        if let Some((s, qp, is_hex)) = str_spec {
            let s_line = line;
            let s_col = col;
            i = qp + 1;
            let mut closed = false;
            while i < n {
                if !is_hex && b[i] == b'\\' {
                    if i + 1 < n && b[i + 1] == b'\n' {
                        line += 1;
                        i += 2;
                        line_start = i;
                    } else if i + 2 < n && b[i + 1] == b'\r' && b[i + 2] == b'\n' {
                        line += 1;
                        i += 3;
                        line_start = i;
                    } else {
                        i = (i + 2).min(n);
                    }
                    continue;
                }
                if b[i] == b'"' {
                    i += 1;
                    closed = true;
                    break;
                }
                if b[i] == b'\n' {
                    line += 1;
                    i += 1;
                    line_start = i;
                    continue;
                }
                i += 1;
            }
            non_code.push((s, i));
            toks.push(MoveTok {
                kind: MoveTokKind::StringLit,
                text: source.get(s..i).unwrap_or("").to_string(),
                start_byte: s,
                end_byte: i,
                line: s_line,
                end_line: line,
                col: s_col,
            });
            if !closed && first_err.is_none() {
                first_err = Some(format!(
                    "SyntaxError at L{s_line}:{}: unterminated Move string literal",
                    s_col + 1
                ));
            }
            continue;
        }

        if ch == b'`' {
            let s = i;
            let s_line = line;
            if i + 1 < n && is_move_ident_start(b[i + 1]) {
                let mut j = i + 2;
                while j < n && is_move_ident_cont(b[j]) {
                    j += 1;
                }
                if j < n && b[j] == b'`' {
                    let ident_txt = source[i + 1..j].to_string();
                    i = j + 1;
                    toks.push(MoveTok {
                        kind: MoveTokKind::BacktickIdent,
                        text: ident_txt,
                        start_byte: s,
                        end_byte: i,
                        line: s_line,
                        end_line: line,
                        col,
                    });
                    continue;
                }
            }
            if first_err.is_none() {
                first_err = Some(format!(
                    "SyntaxError at L{line}:{}: unclosed or invalid backtick identifier",
                    col + 1
                ));
            }
            i += 1;
            continue;
        }

        if ch == b'\'' {
            let s = i;
            if i + 1 < n && is_move_ident_start(b[i + 1]) {
                let mut j = i + 2;
                while j < n && is_move_ident_cont(b[j]) {
                    j += 1;
                }
                if j < n && b[j] == b'\'' {
                    if first_err.is_none() {
                        first_err = Some(format!(
                            "SyntaxError at L{line}:{}: single-quoted character literal is invalid in Move (use `b\"...\"`)",
                            col + 1
                        ));
                    }
                    i = j + 1;
                    continue;
                }
                let txt = source[s..j].to_string();
                i = j;
                toks.push(MoveTok {
                    kind: MoveTokKind::Label,
                    text: txt,
                    start_byte: s,
                    end_byte: i,
                    line,
                    end_line: line,
                    col,
                });
                continue;
            }
            if first_err.is_none() {
                first_err = Some(format!(
                    "SyntaxError at L{line}:{}: unexpected `'` in Move source",
                    col + 1
                ));
            }
            i += 1;
            continue;
        }

        if ch == b'$' && i + 1 < n && is_move_ident_start(b[i + 1]) {
            let s = i;
            i += 2;
            while i < n && is_move_ident_cont(b[i]) {
                i += 1;
            }
            toks.push(MoveTok {
                kind: MoveTokKind::MacroVar,
                text: source[s..i].to_string(),
                start_byte: s,
                end_byte: i,
                line,
                end_line: line,
                col,
            });
            continue;
        }

        if ch.is_ascii_digit() {
            let s = i;
            if ch == b'0' && i + 1 < n && matches!(b[i + 1], b'x' | b'X') {
                i += 2;
                while i < n && (b[i].is_ascii_hexdigit() || b[i] == b'_') {
                    i += 1;
                }
                if i < n && b[i] == b'u' {
                    while i < n && is_move_ident_cont(b[i]) {
                        i += 1;
                    }
                }
            } else {
                i += 1;
                while i < n && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                    i += 1;
                }
            }
            toks.push(MoveTok {
                kind: MoveTokKind::Number,
                text: source[s..i].to_string(),
                start_byte: s,
                end_byte: i,
                line,
                end_line: line,
                col,
            });
            continue;
        }

        if is_move_ident_start(ch) {
            let s = i;
            i += 1;
            while i < n && is_move_ident_cont(b[i]) {
                i += 1;
            }
            toks.push(MoveTok {
                kind: MoveTokKind::Ident,
                text: source[s..i].to_string(),
                start_byte: s,
                end_byte: i,
                line,
                end_line: line,
                col,
            });
            continue;
        }

        if let Some(op) = MULTI_OPS.iter().find(|&&op| b[i..].starts_with(op)) {
            let s = i;
            i += op.len();
            toks.push(MoveTok {
                kind: MoveTokKind::Punct,
                text: source[s..i].to_string(),
                start_byte: s,
                end_byte: i,
                line,
                end_line: line,
                col,
            });
            continue;
        }

        let ch_utf8 = source[i..].chars().next().unwrap_or(' ');
        let adv = ch_utf8.len_utf8();
        let s = i;
        i += adv;
        toks.push(MoveTok {
            kind: MoveTokKind::Punct,
            text: source[s..i].to_string(),
            start_byte: s,
            end_byte: i,
            line,
            end_line: line,
            col,
        });
    }

    (toks, merge_byte_ranges(non_code), first_err)
}

fn is_move_any_ident(tok: &MoveTok) -> bool {
    matches!(
        tok.kind,
        MoveTokKind::Ident | MoveTokKind::BacktickIdent | MoveTokKind::MacroVar
    )
}

fn find_move_matching_delim(
    toks: &[MoveTok],
    open_idx: usize,
    end_bound: usize,
    open_s: &str,
    close_s: &str,
) -> Option<usize> {
    if open_idx >= end_bound || toks[open_idx].text != open_s {
        return None;
    }
    let mut depth = 1usize;
    let mut k = open_idx + 1;
    while k < end_bound {
        if toks[k].kind == MoveTokKind::Punct {
            if toks[k].text == open_s {
                depth += 1;
            } else if toks[k].text == close_s {
                depth -= 1;
                if depth == 0 {
                    return Some(k);
                }
            }
        }
        k += 1;
    }
    None
}

pub fn verify_move_syntax(source: &str) -> Result<(), String> {
    let (toks, _, lex_err) = lex_move_source(source);
    if let Some(err) = lex_err {
        return Err(err);
    }

    let mut stack: Vec<(&str, usize, usize)> = Vec::new();
    for tok in &toks {
        if tok.kind != MoveTokKind::Punct {
            continue;
        }
        match tok.text.as_str() {
            "(" | "[" | "{" => stack.push((tok.text.as_str(), tok.line, tok.col + 1)),
            ")" | "]" | "}" => {
                let expected = match tok.text.as_str() {
                    ")" => "(",
                    "]" => "[",
                    "}" => "{",
                    _ => unreachable!(),
                };
                match stack.pop() {
                    Some((open, _, _)) if open == expected => {}
                    Some((open, ol, oc)) => {
                        return Err(format!(
                            "SyntaxError at L{}:{}: mismatched `{}` (opened `{open}` at L{ol}:{oc})",
                            tok.line,
                            tok.col + 1,
                            tok.text
                        ));
                    }
                    None => {
                        return Err(format!(
                            "SyntaxError at L{}:{}: unexpected closing `{}`",
                            tok.line,
                            tok.col + 1,
                            tok.text
                        ));
                    }
                }
            }
            _ => {}
        }
    }
    if let Some((open, ol, oc)) = stack.last() {
        return Err(format!(
            "SyntaxError at L{ol}:{oc}: unclosed `{open}` in Move source"
        ));
    }

    let mut idx = 0usize;
    let mut delim_depth = 0usize;
    let mut in_spec_block_depth: Option<usize> = None;
    while idx < toks.len() {
        let t = &toks[idx];
        if t.kind == MoveTokKind::Punct {
            match t.text.as_str() {
                "(" | "[" | "{" => {
                    delim_depth += 1;
                }
                ")" | "]" | "}" => {
                    if in_spec_block_depth == Some(delim_depth) && t.text == "}" {
                        in_spec_block_depth = None;
                    }
                    delim_depth = delim_depth.saturating_sub(1);
                }
                _ => {}
            }
            idx += 1;
            continue;
        }
        if in_spec_block_depth.is_some() {
            idx += 1;
            continue;
        }
        if t.kind == MoveTokKind::Ident && t.text == "spec" {
            let mut k = idx + 1;
            while k < toks.len() {
                if toks[k].kind == MoveTokKind::Punct && toks[k].text == "{" {
                    delim_depth += 1;
                    in_spec_block_depth = Some(delim_depth);
                    idx = k + 1;
                    break;
                }
                if toks[k].kind == MoveTokKind::Punct && toks[k].text == ";" {
                    idx = k + 1;
                    break;
                }
                k += 1;
            }
            if k >= toks.len() {
                return Err(format!(
                    "SyntaxError at L{}:{}: incomplete `spec` declaration",
                    t.line,
                    t.col + 1
                ));
            }
            continue;
        }
        if t.kind == MoveTokKind::Ident && t.text == "module" && delim_depth <= 1 {
            let mut k = idx + 1;
            if k < toks.len() && toks[k].text == "@" {
                k += 1;
            }
            if k >= toks.len()
                || !(is_move_any_ident(&toks[k]) || toks[k].kind == MoveTokKind::Number)
            {
                return Err(format!(
                    "SyntaxError at L{}:{}: expected module name after `module`",
                    t.line,
                    t.col + 1
                ));
            }
            k += 1;
            if k + 1 < toks.len() && toks[k].text == "::" {
                k += 1;
                if k >= toks.len() || !is_move_any_ident(&toks[k]) {
                    return Err(format!(
                        "SyntaxError at L{}:{}: expected module identifier after `::`",
                        t.line,
                        t.col + 1
                    ));
                }
                k += 1;
            }
            if k >= toks.len() || !matches!(toks[k].text.as_str(), "{" | ";") {
                return Err(format!(
                    "SyntaxError at L{}:{}: expected `{{` or `;` after module path",
                    t.line,
                    t.col + 1
                ));
            }
        }
        if t.kind == MoveTokKind::Ident && t.text == "fun" && delim_depth <= 2 {
            let prev_is_use = idx > 0 && toks[idx - 1].text == "use";
            let prev_is_dot_or_colon = idx > 0 && matches!(toks[idx - 1].text.as_str(), "." | "::");
            if !prev_is_use && !prev_is_dot_or_colon {
                let Some(name_tok) = toks.get(idx + 1) else {
                    return Err(format!(
                        "SyntaxError at L{}:{}: expected function name after `fun`",
                        t.line,
                        t.col + 1
                    ));
                };
                if !is_move_any_ident(name_tok) {
                    return Err(format!(
                        "SyntaxError at L{}:{}: invalid function name `{}` after `fun`",
                        name_tok.line,
                        name_tok.col + 1,
                        name_tok.text
                    ));
                }
                let mut after_name = idx + 2;
                if toks.get(after_name).is_some_and(|tk| tk.text == "!") {
                    after_name += 1;
                }
                if !toks
                    .get(after_name)
                    .is_some_and(|tk| matches!(tk.text.as_str(), "(" | "<"))
                {
                    return Err(format!(
                        "SyntaxError at L{}:{}: expected `(` or `<` after `fun {}`",
                        name_tok.line,
                        name_tok.col + 1,
                        name_tok.text
                    ));
                }
            }
        }
        idx += 1;
    }

    Ok(())
}

fn parse_move_mod_path(
    toks: &[MoveTok],
    start: usize,
    end_bound: usize,
) -> Option<(String, String, usize)> {
    let mut k = start;
    if k < end_bound && toks[k].text == "@" {
        k += 1;
    }
    if k >= end_bound || !(is_move_any_ident(&toks[k]) || toks[k].kind == MoveTokKind::Number) {
        return None;
    }
    let first = toks[k].text.clone();
    k += 1;
    if k + 1 < end_bound && toks[k].text == "::" && is_move_any_ident(&toks[k + 1]) {
        let second = toks[k + 1].text.clone();
        Some((format!("{first}::{second}"), second, k + 2))
    } else {
        Some((first.clone(), first, k))
    }
}

fn consume_move_decl_modifiers(
    toks: &[MoveTok],
    mut idx: usize,
    end_bound: usize,
) -> (usize, bool) {
    let mut is_macro = false;
    while idx < end_bound && toks[idx].kind == MoveTokKind::Ident {
        match toks[idx].text.as_str() {
            "public" => {
                idx += 1;
                if idx < end_bound && toks[idx].text == "(" {
                    if let Some(close_p) = find_move_matching_delim(toks, idx, end_bound, "(", ")")
                    {
                        idx = close_p + 1;
                    }
                }
            }
            "entry" | "native" | "inline" => {
                idx += 1;
            }
            "macro" => {
                is_macro = true;
                idx += 1;
            }
            _ => break,
        }
    }
    (idx, is_macro)
}

fn scan_move_decl_range(
    toks: &[MoveTok],
    start_idx: usize,
    end_bound: usize,
    lines: &[&str],
    initial_prefix: &str,
    items: &mut Vec<SymbolSpan>,
    test_ranges: &mut Vec<(usize, usize)>,
) {
    let mut active_prefix = initial_prefix.to_string();
    let mut pending_attr: Option<(usize, usize, bool)> = None;
    let mut idx = start_idx;

    let make_qual = |prefix: &str, name: &str| -> String {
        if prefix.is_empty() {
            name.to_string()
        } else {
            format!("{prefix}::{name}")
        }
    };

    while idx < end_bound {
        if toks[idx].text == "#" && idx + 1 < end_bound && toks[idx + 1].text == "[" {
            if let Some(close_b) = find_move_matching_delim(toks, idx + 1, end_bound, "[", "]") {
                let mut is_test = false;
                for tk in &toks[idx + 2..close_b] {
                    if matches!(tk.text.as_str(), "test" | "test_only" | "expected_failure") {
                        is_test = true;
                        break;
                    }
                }
                match &mut pending_attr {
                    Some((_, _, prev_test)) => {
                        *prev_test |= is_test;
                    }
                    None => {
                        pending_attr = Some((toks[idx].line, toks[idx].start_byte, is_test));
                    }
                }
                idx = close_b + 1;
                continue;
            }
        }

        let attr_info = pending_attr.take();
        let cur = &toks[idx];

        if cur.kind == MoveTokKind::Ident && cur.text == "address" {
            let mut k = idx + 1;
            if k < end_bound && toks[k].text == "@" {
                k += 1;
            }
            if k < end_bound && (is_move_any_ident(&toks[k]) || toks[k].kind == MoveTokKind::Number)
            {
                let addr_name = toks[k].text.clone();
                let br_idx = k + 1;
                if br_idx < end_bound && toks[br_idx].text == "{" {
                    if let Some(close_br) =
                        find_move_matching_delim(toks, br_idx, end_bound, "{", "}")
                    {
                        if let Some((_, attr_sb, true)) = attr_info {
                            test_ranges.push((attr_sb, toks[close_br].end_byte));
                        }
                        scan_move_decl_range(
                            toks,
                            br_idx + 1,
                            close_br,
                            lines,
                            &addr_name,
                            items,
                            test_ranges,
                        );
                        idx = close_br + 1;
                        continue;
                    }
                }
            }
        }

        if cur.kind == MoveTokKind::Ident && cur.text == "module" {
            if let Some((raw_qual, mod_short, after_path)) =
                parse_move_mod_path(toks, idx + 1, end_bound)
            {
                let mod_qual = if !raw_qual.contains("::") && !initial_prefix.is_empty() {
                    format!("{initial_prefix}::{raw_qual}")
                } else {
                    raw_qual
                };
                let (s_line, attr_sb, is_test_mod) =
                    attr_info.unwrap_or((cur.line, cur.start_byte, false));
                let indent = line_indent(lines, s_line.saturating_sub(1));
                if after_path < end_bound && toks[after_path].text == "{" {
                    let close_br = find_move_matching_delim(toks, after_path, end_bound, "{", "}")
                        .unwrap_or(end_bound - 1);
                    items.push(SymbolSpan {
                        qual: mod_qual.clone(),
                        short: mod_short,
                        kind: "module".to_string(),
                        start_line: s_line,
                        end_line: toks[close_br].end_line,
                        indent_col: indent,
                    });
                    if is_test_mod {
                        test_ranges.push((attr_sb, toks[close_br].end_byte));
                    }
                    scan_move_decl_range(
                        toks,
                        after_path + 1,
                        close_br,
                        lines,
                        &mod_qual,
                        items,
                        test_ranges,
                    );
                    idx = close_br + 1;
                    continue;
                } else if after_path < end_bound && toks[after_path].text == ";" {
                    items.push(SymbolSpan {
                        qual: mod_qual.clone(),
                        short: mod_short,
                        kind: "module".to_string(),
                        start_line: s_line,
                        end_line: toks[after_path].end_line,
                        indent_col: indent,
                    });
                    if is_test_mod && end_bound > idx {
                        test_ranges.push((attr_sb, toks[end_bound - 1].end_byte));
                    }
                    active_prefix = mod_qual;
                    idx = after_path + 1;
                    continue;
                }
            }
        }

        if cur.kind == MoveTokKind::Ident
            && cur.text == "script"
            && idx + 1 < end_bound
            && toks[idx + 1].text == "{"
        {
            if let Some(close_br) = find_move_matching_delim(toks, idx + 1, end_bound, "{", "}") {
                scan_move_decl_range(
                    toks,
                    idx + 2,
                    close_br,
                    lines,
                    &active_prefix,
                    items,
                    test_ranges,
                );
                idx = close_br + 1;
                continue;
            }
        }

        if cur.kind == MoveTokKind::Ident && cur.text == "spec" {
            let (s_line, attr_sb, is_test_spec) =
                attr_info.unwrap_or((cur.line, cur.start_byte, false));
            let indent = line_indent(lines, s_line.saturating_sub(1));
            let spec_short = if idx + 1 < end_bound && toks[idx + 1].kind == MoveTokKind::Ident {
                let kw1 = toks[idx + 1].text.as_str();
                if matches!(kw1, "schema" | "fun" | "struct")
                    && idx + 2 < end_bound
                    && is_move_any_ident(&toks[idx + 2])
                {
                    format!("spec_{}", toks[idx + 2].text)
                } else if kw1 == "module" {
                    "spec_module".to_string()
                } else {
                    format!("spec_{kw1}")
                }
            } else {
                format!("spec_L{s_line}")
            };
            let mut scan = idx + 1;
            let mut end_tok_idx = idx;
            while scan < end_bound {
                if toks[scan].text == "{" {
                    let close_br = find_move_matching_delim(toks, scan, end_bound, "{", "}")
                        .unwrap_or(end_bound - 1);
                    end_tok_idx = close_br;
                    scan = close_br + 1;
                    break;
                }
                if toks[scan].text == ";" {
                    end_tok_idx = scan;
                    scan += 1;
                    break;
                }
                scan += 1;
            }
            items.push(SymbolSpan {
                qual: make_qual(&active_prefix, &spec_short),
                short: spec_short,
                kind: "spec".to_string(),
                start_line: s_line,
                end_line: toks[end_tok_idx].end_line,
                indent_col: indent,
            });
            if is_test_spec {
                test_ranges.push((attr_sb, toks[end_tok_idx].end_byte));
            }
            idx = scan.max(idx + 1);
            continue;
        }

        let (kw_idx, is_macro) = consume_move_decl_modifiers(toks, idx, end_bound);
        if kw_idx < end_bound && toks[kw_idx].kind == MoveTokKind::Ident {
            let kw = toks[kw_idx].text.as_str();

            if matches!(kw, "use" | "friend") {
                let mut scan = kw_idx + 1;
                let mut end_tok = kw_idx;
                while scan < end_bound {
                    if toks[scan].text == "{" {
                        if let Some(cb) = find_move_matching_delim(toks, scan, end_bound, "{", "}")
                        {
                            scan = cb + 1;
                            continue;
                        }
                    }
                    if toks[scan].text == ";" {
                        end_tok = scan;
                        scan += 1;
                        break;
                    }
                    scan += 1;
                }
                if let Some((_, attr_sb, true)) = attr_info {
                    test_ranges.push((attr_sb, toks[end_tok].end_byte));
                }
                idx = scan.max(idx + 1);
                continue;
            }

            if kw == "fun" {
                if let Some(name_tok) = toks.get(kw_idx + 1).filter(|t| is_move_any_ident(t)) {
                    let fn_name = name_tok.text.clone();
                    let (s_line, attr_sb, is_test_fn) =
                        attr_info.unwrap_or((cur.line, cur.start_byte, false));
                    let indent = line_indent(lines, s_line.saturating_sub(1));
                    let mut scan = kw_idx + 2;
                    let mut end_tok = kw_idx + 1;
                    while scan < end_bound {
                        if toks[scan].text == "(" {
                            if let Some(cp) =
                                find_move_matching_delim(toks, scan, end_bound, "(", ")")
                            {
                                end_tok = cp;
                                scan = cp + 1;
                                continue;
                            }
                        }
                        if toks[scan].text == "{" {
                            let cb = find_move_matching_delim(toks, scan, end_bound, "{", "}")
                                .unwrap_or(end_bound - 1);
                            end_tok = cb;
                            scan = cb + 1;
                            break;
                        }
                        if toks[scan].text == ";" {
                            end_tok = scan;
                            scan += 1;
                            break;
                        }
                        scan += 1;
                    }
                    items.push(SymbolSpan {
                        qual: make_qual(&active_prefix, &fn_name),
                        short: fn_name,
                        kind: if is_macro { "macro" } else { "fn" }.to_string(),
                        start_line: s_line,
                        end_line: toks[end_tok].end_line,
                        indent_col: indent,
                    });
                    if is_test_fn {
                        test_ranges.push((attr_sb, toks[end_tok].end_byte));
                    }
                    idx = scan.max(idx + 1);
                    continue;
                }
            }

            if matches!(kw, "struct" | "enum") {
                if let Some(name_tok) = toks.get(kw_idx + 1).filter(|t| is_move_any_ident(t)) {
                    let t_name = name_tok.text.clone();
                    let (s_line, attr_sb, is_test_ty) =
                        attr_info.unwrap_or((cur.line, cur.start_byte, false));
                    let indent = line_indent(lines, s_line.saturating_sub(1));
                    let mut scan = kw_idx + 2;
                    let mut end_tok = kw_idx + 1;
                    while scan < end_bound {
                        if toks[scan].text == "(" {
                            let cp = find_move_matching_delim(toks, scan, end_bound, "(", ")")
                                .unwrap_or(end_bound - 1);
                            end_tok = cp;
                            scan = cp + 1;
                            while scan < end_bound {
                                if toks[scan].text == ";" {
                                    end_tok = scan;
                                    scan += 1;
                                    break;
                                }
                                if toks[scan].text == "{" {
                                    break;
                                }
                                scan += 1;
                            }
                            break;
                        }
                        if toks[scan].text == "{" {
                            let cb = find_move_matching_delim(toks, scan, end_bound, "{", "}")
                                .unwrap_or(end_bound - 1);
                            end_tok = cb;
                            scan = cb + 1;
                            if scan < end_bound && toks[scan].text == "has" {
                                while scan < end_bound {
                                    if toks[scan].text == ";" {
                                        end_tok = scan;
                                        scan += 1;
                                        break;
                                    }
                                    scan += 1;
                                }
                            }
                            break;
                        }
                        if toks[scan].text == ";" {
                            end_tok = scan;
                            scan += 1;
                            break;
                        }
                        scan += 1;
                    }
                    items.push(SymbolSpan {
                        qual: make_qual(&active_prefix, &t_name),
                        short: t_name,
                        kind: kw.to_string(),
                        start_line: s_line,
                        end_line: toks[end_tok].end_line,
                        indent_col: indent,
                    });
                    if is_test_ty {
                        test_ranges.push((attr_sb, toks[end_tok].end_byte));
                    }
                    idx = scan.max(idx + 1);
                    continue;
                }
            }

            if kw == "const" {
                if let Some(name_tok) = toks.get(kw_idx + 1).filter(|t| is_move_any_ident(t)) {
                    let c_name = name_tok.text.clone();
                    let (s_line, attr_sb, is_test_const) =
                        attr_info.unwrap_or((cur.line, cur.start_byte, false));
                    let indent = line_indent(lines, s_line.saturating_sub(1));
                    let mut scan = kw_idx + 2;
                    let mut end_tok = kw_idx + 1;
                    while scan < end_bound {
                        if matches!(toks[scan].text.as_str(), "(" | "[" | "{") {
                            let close_s = match toks[scan].text.as_str() {
                                "(" => ")",
                                "[" => "]",
                                _ => "}",
                            };
                            if let Some(cd) = find_move_matching_delim(
                                toks,
                                scan,
                                end_bound,
                                &toks[scan].text,
                                close_s,
                            ) {
                                end_tok = cd;
                                scan = cd + 1;
                                continue;
                            }
                        }
                        if toks[scan].text == ";" {
                            end_tok = scan;
                            scan += 1;
                            break;
                        }
                        scan += 1;
                    }
                    items.push(SymbolSpan {
                        qual: make_qual(&active_prefix, &c_name),
                        short: c_name,
                        kind: "const".to_string(),
                        start_line: s_line,
                        end_line: toks[end_tok].end_line,
                        indent_col: indent,
                    });
                    if is_test_const {
                        test_ranges.push((attr_sb, toks[end_tok].end_byte));
                    }
                    idx = scan.max(idx + 1);
                    continue;
                }
            }
        }

        if cur.text == "{" {
            if let Some(cb) = find_move_matching_delim(toks, idx, end_bound, "{", "}") {
                idx = cb + 1;
                continue;
            }
        }
        idx += 1;
    }
}

fn scan_move_symbols(source: &str) -> Vec<SymbolSpan> {
    let (toks, _, _) = lex_move_source(source);
    let lines: Vec<&str> = source.lines().collect();
    let mut items = Vec::new();
    let mut unused_tests = Vec::new();
    scan_move_decl_range(
        &toks,
        0,
        toks.len(),
        &lines,
        "",
        &mut items,
        &mut unused_tests,
    );
    items
}

fn collect_move_non_code_ranges(source: &str) -> Vec<(usize, usize)> {
    let (_, ranges, _) = lex_move_source(source);
    ranges
}

fn collect_move_test_block_ranges(source: &str) -> Vec<(usize, usize)> {
    let (toks, _, _) = lex_move_source(source);
    let lines: Vec<&str> = source.lines().collect();
    let mut unused_items = Vec::new();
    let mut test_ranges = Vec::new();
    scan_move_decl_range(
        &toks,
        0,
        toks.len(),
        &lines,
        "",
        &mut unused_items,
        &mut test_ranges,
    );
    merge_byte_ranges(test_ranges)
}

pub(crate) fn collect_move_renameable_ident_spans(
    source: &str,
    old_name: &str,
) -> Vec<(usize, usize, usize)> {
    const MOVE_KEYWORDS: &[&str] = &[
        "abort", "acquires", "address", "as", "break", "const", "continue", "else", "entry",
        "enum", "false", "for", "friend", "fun", "has", "if", "let", "loop", "macro", "match",
        "module", "move", "mut", "native", "phantom", "public", "return", "script", "spec",
        "struct", "true", "type", "use", "while", "Self",
    ];
    if MOVE_KEYWORDS.contains(&old_name) {
        return Vec::new();
    }
    let (toks, _, _) = lex_move_source(source);
    let mut out = Vec::new();
    let mut in_has_abilities = false;
    for (idx, tok) in toks.iter().enumerate() {
        if tok.kind == MoveTokKind::Ident && tok.text == "has" {
            let next_is_ability = toks.get(idx + 1).is_some_and(|n| {
                n.kind == MoveTokKind::Ident
                    && matches!(n.text.as_str(), "key" | "store" | "copy" | "drop")
            });
            if next_is_ability {
                in_has_abilities = true;
                continue;
            }
        }
        if in_has_abilities {
            if matches!(tok.text.as_str(), "," | "+") {
                continue;
            }
            if tok.kind == MoveTokKind::Ident
                && matches!(tok.text.as_str(), "key" | "store" | "copy" | "drop")
            {
                continue;
            }
            in_has_abilities = false;
        }
        match tok.kind {
            MoveTokKind::Ident if tok.text == old_name => {
                out.push((tok.start_byte, tok.end_byte, tok.line));
            }
            MoveTokKind::BacktickIdent if tok.text == old_name => {
                out.push((tok.start_byte + 1, tok.end_byte - 1, tok.line));
            }
            _ => {}
        }
    }
    out
}

fn merge_byte_ranges(mut ranges: Vec<(usize, usize)>) -> Vec<(usize, usize)> {
    if ranges.is_empty() {
        return ranges;
    }
    ranges.sort_unstable();
    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(ranges.len());
    for (s, e) in ranges {
        if let Some(last) = merged.last_mut() {
            if s <= last.1 {
                last.1 = last.1.max(e);
                continue;
            }
        }
        merged.push((s, e));
    }
    merged
}

/// Returns sorted, non-overlapping UTF-8 byte ranges for comments and string literals
/// across Python, Vyper, Move, TypeScript/TSX, JavaScript, Go, Rust, C, C++, and Solidity.
pub fn collect_non_code_ranges(source: &str, ext: &str) -> Vec<(usize, usize)> {
    let ext_l = ext.trim_start_matches('.').to_ascii_lowercase();
    if is_vyper_ext(&ext_l) {
        return collect_vyper_non_code_ranges(source);
    }
    if is_move_ext(&ext_l) {
        return collect_move_non_code_ranges(source);
    }
    let Some(tree) = parse_source_tree(source, &ext_l) else {
        return Vec::new();
    };
    let mut ranges = Vec::new();
    let mut stack = vec![tree.root_node()];
    while let Some(node) = stack.pop() {
        match node.kind() {
            "comment"
            | "line_comment"
            | "block_comment"
            | "string"
            | "string_literal"
            | "raw_string_literal"
            | "raw_byte_string_literal"
            | "interpreted_string_literal"
            | "char_literal"
            | "byte_string_literal"
            | "concatenated_string"
            | "string_fragment"
            | "hex_string_literal"
            | "unicode_string_literal" => {
                let s = node.start_byte();
                let e = node.end_byte();
                if s < e {
                    ranges.push((s, e));
                }
            }
            _ => {
                let mut cur = node.walk();
                for ch in node.children(&mut cur) {
                    stack.push(ch);
                }
            }
        }
    }
    merge_byte_ranges(ranges)
}

/// Returns sorted, non-overlapping UTF-8 byte ranges for inline test modules/functions
/// (e.g. Rust `#[cfg(test)] mod ...` / `#[test] fn ...`, Python `def test_*` / `class Test*`).
pub fn collect_test_block_ranges(source: &str, ext: &str) -> Vec<(usize, usize)> {
    let ext_low = ext.trim_start_matches('.').to_ascii_lowercase();
    if is_vyper_ext(&ext_low) {
        return collect_vyper_test_block_ranges(source);
    }
    if is_move_ext(&ext_low) {
        return collect_move_test_block_ranges(source);
    }
    let Some(lang) = language_for_ext(&ext_low) else {
        return Vec::new();
    };
    let mut parser = Parser::new();
    if parser.set_language(&lang).is_err() {
        return Vec::new();
    }
    let Some(tree) = parser.parse(source, None) else {
        return Vec::new();
    };
    let src = source.as_bytes();
    let mut ranges = Vec::new();
    let mut stack = vec![tree.root_node()];

    if ext_low == "rs" {
        while let Some(node) = stack.pop() {
            let mut cur = node.walk();
            let mut pending_test_attr_start: Option<usize> = None;
            for ch in node.children(&mut cur) {
                match ch.kind() {
                    "attribute_item" => {
                        let txt = node_text(ch, src);
                        let compact: String = txt.chars().filter(|c| !c.is_whitespace()).collect();
                        if compact.contains("cfg(test)")
                            || compact.contains("#[test]")
                            || compact.contains("::test]")
                        {
                            pending_test_attr_start.get_or_insert(ch.start_byte());
                        } else if pending_test_attr_start.is_none() {
                            // Keep unrelated attributes clear unless chained onto an active test attr
                            pending_test_attr_start = None;
                        }
                    }
                    "mod_item" | "function_item" => {
                        if let Some(attr_start) = pending_test_attr_start.take() {
                            ranges.push((attr_start, ch.end_byte()));
                            continue;
                        }
                        if ch.kind() == "mod_item" {
                            stack.push(ch);
                        }
                    }
                    "line_comment" | "block_comment" => {}
                    "declaration_list" => {
                        pending_test_attr_start = None;
                        stack.push(ch);
                    }
                    _ => {
                        pending_test_attr_start = None;
                    }
                }
            }
        }
    } else if ext_low == "py" {
        while let Some(node) = stack.pop() {
            match node.kind() {
                "function_definition" => {
                    let is_test = node
                        .child_by_field_name("name")
                        .map(|n| node_text(n, src).starts_with("test_"))
                        .unwrap_or(false);
                    if is_test {
                        let s = if node.parent().map(|p| p.kind()) == Some("decorated_definition") {
                            node.parent().unwrap().start_byte()
                        } else {
                            node.start_byte()
                        };
                        ranges.push((s, node.end_byte()));
                        continue;
                    }
                }
                "class_definition" => {
                    let is_test_cls = node
                        .child_by_field_name("name")
                        .map(|n| node_text(n, src).starts_with("Test"))
                        .unwrap_or(false);
                    if is_test_cls {
                        let s = if node.parent().map(|p| p.kind()) == Some("decorated_definition") {
                            node.parent().unwrap().start_byte()
                        } else {
                            node.start_byte()
                        };
                        ranges.push((s, node.end_byte()));
                        continue;
                    }
                }
                _ => {}
            }
            let mut cur = node.walk();
            for ch in node.children(&mut cur) {
                stack.push(ch);
            }
        }
    } else if ext_low == "sol" {
        while let Some(node) = stack.pop() {
            match node.kind() {
                "function_definition" => {
                    let is_test = node
                        .child_by_field_name("name")
                        .map(|n| {
                            let nm = node_text(n, src);
                            nm.starts_with("test") || nm.starts_with("invariant_")
                        })
                        .unwrap_or(false);
                    if is_test {
                        ranges.push((node.start_byte(), node.end_byte()));
                        continue;
                    }
                }
                "contract_declaration" | "abstract_contract_declaration" => {
                    let is_test_contract = node
                        .child_by_field_name("name")
                        .map(|n| {
                            let nm = node_text(n, src);
                            nm.ends_with("Test") || nm.starts_with("Test")
                        })
                        .unwrap_or(false);
                    if is_test_contract {
                        ranges.push((node.start_byte(), node.end_byte()));
                        continue;
                    }
                }
                _ => {}
            }
            let mut cur = node.walk();
            for ch in node.children(&mut cur) {
                stack.push(ch);
            }
        }
    } else if is_cpp_ext(&ext_low) {
        while let Some(node) = stack.pop() {
            if node.kind() == "function_definition" {
                let is_test = node
                    .child_by_field_name("declarator")
                    .and_then(|d| extract_cpp_decl_name(d, src))
                    .is_some_and(|(_, nm)| {
                        matches!(
                            nm.as_str(),
                            "TEST"
                                | "TEST_F"
                                | "TEST_P"
                                | "TYPED_TEST"
                                | "TYPED_TEST_P"
                                | "TEST_CASE"
                                | "SCENARIO"
                                | "BOOST_AUTO_TEST_CASE"
                        ) || nm.starts_with("test_")
                    });
                if is_test {
                    ranges.push((node.start_byte(), node.end_byte()));
                    continue;
                }
            }
            let mut cur = node.walk();
            for ch in node.children(&mut cur) {
                stack.push(ch);
            }
        }
    }
    merge_byte_ranges(ranges)
}

/// Returns true when `[start, end)` falls strictly inside any sorted merged range.
pub fn range_is_covered(ranges: &[(usize, usize)], start: usize, end: usize) -> bool {
    if ranges.is_empty() {
        return false;
    }
    let idx = ranges.partition_point(|&(s, _)| s <= start);
    if idx == 0 {
        return false;
    }
    let (s, e) = ranges[idx - 1];
    s <= start && end <= e
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scans_inline_rust_modules_recursively_and_skips_external_mod_decls() {
        let src = r#"pub mod external_only;

#[cfg(windows)]
pub mod engine {
    pub struct Runner;

    impl Runner {
        pub fn run(&self) -> i32 {
            1
        }
    }

    pub mod nested {
        pub fn helper() -> bool {
            true
        }
    }
}
"#;
        let syms = scan_symbols(src, "rs");
        let quals: Vec<(&str, &str)> = syms
            .iter()
            .map(|s| (s.kind.as_str(), s.qual.as_str()))
            .collect();
        assert!(
            !quals.iter().any(|(_, q)| *q == "external_only"),
            "external mod decl should not pollute outline: {quals:?}"
        );
        assert!(quals.contains(&("mod", "engine")), "{quals:?}");
        assert!(quals.contains(&("struct", "engine::Runner")), "{quals:?}");
        assert!(quals.contains(&("fn", "engine::Runner.run")), "{quals:?}");
        assert!(quals.contains(&("mod", "engine::nested")), "{quals:?}");
        assert!(
            quals.contains(&("function", "engine::nested::helper")),
            "{quals:?}"
        );

        // Exact qualified, suffix-qualified, and unique short lookups all resolve
        assert_eq!(
            find_symbol_span(src, "rs", "engine::Runner.run")
                .unwrap()
                .short,
            "run"
        );
        assert_eq!(
            find_symbol_span(src, "rs", "Runner.run").unwrap().qual,
            "engine::Runner.run"
        );
        assert_eq!(
            find_symbol_span(src, "rs", "helper").unwrap().qual,
            "engine::nested::helper"
        );
        assert_eq!(find_symbol_span(src, "rs", "engine").unwrap().kind, "mod");
    }

    #[test]
    fn scans_solidity_erc4626_vault_ast_and_resolves_qualified_and_bare_symbols() {
        let sol = r#"// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import { IERC20 } from "./interfaces/IERC20.sol";

type SharePrice is uint256;
uint256 constant BPS_DENOMINATOR = 10_000;

interface IERC4626 {
    event Deposit(address indexed sender, address indexed owner, uint256 assets, uint256 shares);
    error ZeroAssets();
    function deposit(uint256 assets, address receiver) external returns (uint256 shares);
    function totalAssets() external view returns (uint256);
}

library VaultMath {
    function mulDivDown(uint256 x, uint256 y, uint256 d) internal pure returns (uint256) {
        return (x * y) / d;
    }
}

abstract contract ReentrancyBase {
    uint256 private _locked;
    error ReentrancyLocked();

    modifier nonReentrant() {
        if (_locked != 0) revert ReentrancyLocked();
        _locked = 1;
        _;
        _locked = 0;
    }
}

contract ERC4626Vault is IERC4626, ReentrancyBase {
    enum VaultMode { Active, Paused }

    struct VaultConfig {
        uint16 feeBps;
        uint240 depositCap;
    }

    address public immutable asset;
    VaultConfig public config;
    error ZeroShares();

    constructor(address asset_, uint16 feeBps_) {
        asset = asset_;
        config = VaultConfig({ feeBps: feeBps_, depositCap: type(uint240).max });
    }

    function totalAssets() public view override returns (uint256) {
        return 1_000_000;
    }

    function previewDeposit(uint256 assets) public view returns (uint256) {
        return VaultMath.mulDivDown(assets, BPS_DENOMINATOR - config.feeBps, BPS_DENOMINATOR);
    }

    function deposit(uint256 assets, address receiver)
        external
        override
        nonReentrant
        returns (uint256 shares)
    {
        if (assets == 0) revert ZeroAssets();
        shares = previewDeposit(assets);
        if (shares == 0) revert ZeroShares();
        emit Deposit(msg.sender, receiver, assets, shares);
    }

    receive() external payable {}

    fallback() external payable {}
}
"#;
        assert!(verify_syntax(sol, "sol").is_ok());
        assert!(verify_syntax("contract Broken { function f( }", "sol").is_err());

        // Verify exact tree-sitter-solidity 1.2.13 AST node kinds directly on parsed tree
        let lang = language_for_ext("sol").expect("sol language");
        let mut parser = Parser::new();
        parser.set_language(&lang).unwrap();
        let tree = parser.parse(sol, None).unwrap();
        let mut seen_kinds = std::collections::HashSet::new();
        let mut stack = vec![tree.root_node()];
        while let Some(n) = stack.pop() {
            seen_kinds.insert(n.kind().to_string());
            let mut c = n.walk();
            for ch in n.children(&mut c) {
                stack.push(ch);
            }
        }
        for expected_kind in [
            "import_directive",
            "user_defined_type_definition",
            "constant_variable_declaration",
            "interface_declaration",
            "library_declaration",
            "contract_declaration",
            "enum_declaration",
            "struct_declaration",
            "state_variable_declaration",
            "event_definition",
            "error_declaration",
            "modifier_definition",
            "constructor_definition",
            "function_definition",
            "fallback_receive_definition",
        ] {
            assert!(
                seen_kinds.contains(expected_kind),
                "missing expected Solidity AST node kind `{expected_kind}` in {seen_kinds:?}"
            );
        }

        let syms = scan_symbols(sol, "sol");
        let pairs: Vec<(&str, &str)> = syms
            .iter()
            .map(|s| (s.kind.as_str(), s.qual.as_str()))
            .collect();
        for expected in [
            ("type", "SharePrice"),
            ("const", "BPS_DENOMINATOR"),
            ("interface", "IERC4626"),
            ("fn_decl", "IERC4626.deposit"),
            ("library", "VaultMath"),
            ("function", "VaultMath.mulDivDown"),
            ("abstract_contract", "ReentrancyBase"),
            ("modifier", "ReentrancyBase.nonReentrant"),
            ("contract", "ERC4626Vault"),
            ("enum", "ERC4626Vault.VaultMode"),
            ("struct", "ERC4626Vault.VaultConfig"),
            ("state_var", "ERC4626Vault.asset"),
            ("error", "ERC4626Vault.ZeroShares"),
            ("constructor", "ERC4626Vault.constructor"),
            ("function", "ERC4626Vault.deposit"),
            ("receive", "ERC4626Vault.receive"),
            ("fallback", "ERC4626Vault.fallback"),
        ] {
            assert!(
                pairs.contains(&expected),
                "missing {expected:?} in {pairs:?}"
            );
        }

        // Qualified lookups resolve both interface declarations and contract implementations
        assert_eq!(
            find_symbol_span(sol, "sol", "IERC4626.deposit")
                .unwrap()
                .kind,
            "fn_decl"
        );
        assert_eq!(
            find_symbol_span(sol, "sol", "ERC4626Vault.deposit")
                .unwrap()
                .kind,
            "function"
        );
        assert_eq!(
            find_symbol_span(sol, "sol", "ERC4626Vault.constructor")
                .unwrap()
                .short,
            "constructor"
        );

        // Bare `deposit` prefers the unique concrete implementation over IERC4626's bodyless fn_decl
        assert_eq!(
            find_symbol_span(sol, "sol", "deposit").unwrap().qual,
            "ERC4626Vault.deposit"
        );
        assert_eq!(
            find_symbol_span(sol, "sol", "mulDivDown").unwrap().qual,
            "VaultMath.mulDivDown"
        );
        assert_eq!(
            find_symbol_span(sol, "sol", "nonReentrant").unwrap().qual,
            "ReentrancyBase.nonReentrant"
        );
        assert_eq!(
            find_symbol_span(sol, "sol", "receive").unwrap().qual,
            "ERC4626Vault.receive"
        );
        assert_eq!(
            find_symbol_span(sol, "sol", "fallback").unwrap().qual,
            "ERC4626Vault.fallback"
        );

        let non_code = collect_non_code_ranges(sol, "sol");
        assert!(!non_code.is_empty());
    }

    #[test]
    fn scans_vyper_03_and_04_vault_and_vyi_symbols_decorators_syntax_and_non_code() {
        let vy_04 = r#"# pragma version ^0.4.0
"""
@title Yearn-Style ERC-4626 Vault
@notice Vyper 0.4 contract exercising modules, flags, structs, events, interfaces & extcall
"""
from ethereum.ercs import IERC20
import ownable

uses: ownable
exports: ownable.__interface__

interface IERC4626:
    def deposit(assets: uint256, receiver: address) -> uint256: nonpayable
    def totalAssets() -> uint256: view

implements: IERC4626

flag VaultRoles:
    STRATEGY_MANAGER
    DEBT_ALLOCATOR

enum VaultMode:
    ACTIVE
    PAUSED

struct VaultConfig:
    fee_bps: uint256
    deposit_cap: uint256

event Deposit:
    sender: indexed(address)
    owner: indexed(address)
    assets: uint256
    shares: uint256

ASSET: public(immutable(address))
config: public(VaultConfig)
balances: public(HashMap[address, uint256])

@deploy
def __init__(asset_: address, fee_bps_: uint256):
    ownable.__init__()
    ASSET = asset_
    self.config = VaultConfig(fee_bps=fee_bps_, deposit_cap=max_value(uint256))

@internal
@view
def _preview_deposit(assets: uint256) -> uint256:
    # inline comment inside body
    fee: uint256 = (assets * self.config.fee_bps) // 10_000
    return assets - fee

@external
@nonreentrant
def deposit(
    assets: uint256,
    receiver: address = msg.sender,
) -> uint256:
    assert assets > 0, "zero assets"
    shares: uint256 = self._preview_deposit(assets)
    for i: uint256 in range(2):
        if i == 1:
            self.balances[receiver] += shares
    ok: bool = extcall IERC20(ASSET).transferFrom(msg.sender, self, assets, default_return_value=True)
    assert ok
    cur_bal: uint256 = staticcall IERC20(ASSET).balanceOf(self)
    assert cur_bal >= assets
    log Deposit(sender=msg.sender, owner=receiver, assets=assets, shares=shares)
    return shares

@external
@payable
@raw_return
def __default__() -> Bytes[32]:
    return x"0001"
"#;

        let vy_03 = r#"# @version ^0.3.10
interface IOracle:
    def latestAnswer() -> int128: view

event Rebalanced:
    caller: indexed(address)
    delta: uint256

@external
@nonreentrant("lock")
def rebalance(oracle: address) -> int128:
    '''Single-quoted docstring in Vyper 0.3'''
    ans: int128 = IOracle(oracle).latestAnswer()
    log Rebalanced(msg.sender, convert(ans, uint256))
    return ans
"#;

        let vyi = r#"# pragma version ^0.4.0
struct ShareSnapshot:
    price: uint256

event SnapshotTaken:
    epoch: indexed(uint256)

@external
@view
def convertToShares(assets: uint256) -> uint256:
    ...
"#;

        assert!(
            verify_syntax(vy_04, "vy").is_ok(),
            "{:?}",
            verify_syntax(vy_04, "vy")
        );
        assert!(
            verify_syntax(vy_03, "vy").is_ok(),
            "{:?}",
            verify_syntax(vy_03, "vy")
        );
        assert!(
            verify_syntax(vyi, "vyi").is_ok(),
            "{:?}",
            verify_syntax(vyi, "vyi")
        );

        // Broken syntax cases must fail cleanly
        assert!(verify_syntax("def broken(x: uint256\n    return x\n", "vy").is_err());
        assert!(verify_syntax("def broken(x: uint256) -> uint256\n    return x\n", "vy").is_err());
        assert!(verify_syntax("def broken(x: uint256) -> uint256:\nreturn x\n", "vy").is_err());
        assert!(verify_syntax(
            "def broken(x: uint256) -> uint256:\n    y: uint256 =\n",
            "vy"
        )
        .is_err());
        assert!(
            verify_syntax("def broken():\n        x: uint256 = 1\n    return\n", "vy").is_err()
        );
        assert!(verify_syntax("\"\"\"unterminated docstring\n", "vy").is_err());
        assert!(verify_syntax("@external\nx: public(uint256)\n", "vy").is_err());

        // Normalized tree-sitter parse must produce 0 ERROR nodes
        let tree = parse_source_tree(vy_04, "vy").expect("vy tree");
        assert!(
            !tree.root_node().has_error(),
            "unexpected TS error in normalized Vyper AST"
        );

        let syms = scan_symbols(vy_04, "vy");
        let pairs: Vec<(&str, &str)> = syms
            .iter()
            .map(|s| (s.kind.as_str(), s.qual.as_str()))
            .collect();
        for expected in [
            ("interface", "IERC4626"),
            ("fn_decl", "IERC4626.deposit"),
            ("fn_decl", "IERC4626.totalAssets"),
            ("flag", "VaultRoles"),
            ("enum", "VaultMode"),
            ("struct", "VaultConfig"),
            ("event", "Deposit"),
            ("def", "__init__"),
            ("def", "_preview_deposit"),
            ("def", "deposit"),
            ("def", "__default__"),
        ] {
            assert!(
                pairs.contains(&expected),
                "missing {expected:?} in {pairs:?}"
            );
        }

        // Verify leading decorators (`@external`, `@nonreentrant`) are included in `def` span!
        let dep_span = find_symbol_span(vy_04, "vy", "deposit").expect("concrete deposit");
        assert_eq!(dep_span.kind, "def");
        let lines_04: Vec<&str> = vy_04.lines().collect();
        assert_eq!(lines_04[dep_span.start_line - 1].trim(), "@external");
        assert_eq!(lines_04[dep_span.start_line].trim(), "@nonreentrant");
        assert!(lines_04[dep_span.end_line - 1].contains("return shares"));

        // Qualified interface lookup vs bare concrete preference + bare interface-only lookup
        assert_eq!(
            find_symbol_span(vy_04, "vy", "IERC4626.deposit")
                .unwrap()
                .kind,
            "fn_decl"
        );
        assert_eq!(
            find_symbol_span(vy_04, "vy", "totalAssets").unwrap().qual,
            "IERC4626.totalAssets"
        );

        // `.vyi` interface file spans include `@external` decorator
        let vyi_span = find_symbol_span(vyi, "vyi", "convertToShares").expect("vyi def");
        let vyi_lines: Vec<&str> = vyi.lines().collect();
        assert_eq!(vyi_lines[vyi_span.start_line - 1].trim(), "@external");

        // Non-code ranges cover `#` comments and `"""` / `'''` docstrings
        let nc_04 = collect_non_code_ranges(vy_04, "vy");
        let doc_pos = vy_04.find("@title Yearn-Style").unwrap();
        let cmt_pos = vy_04.find("# inline comment").unwrap();
        assert!(range_is_covered(&nc_04, doc_pos, doc_pos + 10));
        assert!(range_is_covered(&nc_04, cmt_pos, cmt_pos + 16));

        let nc_03 = collect_non_code_ranges(vy_03, "vy");
        let sq_doc_pos = vy_03.find("Single-quoted docstring").unwrap();
        assert!(range_is_covered(&nc_03, sq_doc_pos, sq_doc_pos + 15));
    }

    #[test]
    fn vyper_p1_regressions_multiline_norm_contract_var_and_raw_string_escapes() {
        // P1-1: multiline parenthesized expressions & explicit `\` continuations must NOT
        // corrupt `flag in mask` / `event in seen` / `log and ok`, while cross-newline `extcall`
        // / `staticcall` and module `log erc20.Transfer(...)` MUST still normalize cleanly.
        let vy_p1_1 = r#"# pragma version ^0.4.0
flag VaultRoles:
    ADMIN

@external
@view
def has_role(flag: VaultRoles, mask: VaultRoles, event: uint256, seen: DynArray[uint256, 4], log: bool, ok: bool) -> bool:
    a: bool = (
        flag in mask
    )
    b: bool = \
        event in seen
    c: bool = (
        log and ok
    )
    bal: uint256 = (
        staticcall
        IERC20(msg.sender).balanceOf(self)
    )
    sent: bool = extcall \
        IERC20(msg.sender).transfer(self, bal)
    return a and b and c and sent
"#;
        let norm = normalize_vyper_for_ts(vy_p1_1);
        assert_eq!(norm.len(), vy_p1_1.len());
        assert!(
            norm.contains("flag in mask"),
            "must not rewrite `flag in mask` inside parens: {norm}"
        );
        assert!(
            norm.contains("event in seen"),
            "must not rewrite `event in seen` after `\\` continuation: {norm}"
        );
        assert!(
            norm.contains("log and ok"),
            "must not rewrite `log and ok`: {norm}"
        );
        assert!(
            !norm.contains("staticcall") && !norm.contains("extcall"),
            "cross-newline staticcall/extcall must normalize to await: {norm}"
        );
        assert!(
            verify_syntax(vy_p1_1, "vy").is_ok(),
            "{:?}",
            verify_syntax(vy_p1_1, "vy")
        );
        let tree = parse_source_tree(vy_p1_1, "vy").expect("vy tree");
        assert!(
            !tree.root_node().has_error(),
            "multiline Vyper expression must produce 0 TS ERROR nodes"
        );

        // P1-2: `contract` & `function` as Vyper variable names must pass syntax check,
        // while Solidity `contract Foo {` / `function f()` / `pragma solidity` must fail.
        let vy_p1_2 = r#"# pragma version ^0.4.0
contract: public(address)

@external
def deploy(bp: address) -> address:
    contract: address = create_from_blueprint(bp)
    self.contract = contract
    return contract
"#;
        assert!(
            verify_syntax(vy_p1_2, "vy").is_ok(),
            "valid Vyper `contract` variable must pass: {:?}",
            verify_syntax(vy_p1_2, "vy")
        );
        assert!(verify_syntax("contract Foo:\n    pass\n", "vy").is_err());
        assert!(verify_syntax("function deposit():\n    pass\n", "vy").is_err());
        assert!(verify_syntax("pragma solidity ^0.8.24\n", "vy").is_err());

        // P1-3: raw string `r"a\"b"` & `r"a\"#b"` must skip `\"` without false unterminated error
        // or bogus `#` comment split swallowing trailing code, and preserve line counts across `\\\n` / `\\\r\n`.
        let vy_p1_3 = concat!(
            "# pragma version ^0.4.0\n",
            "s1: constant(String[16]) = r\"a\\\"b\"\n",
            "s2: constant(String[16]) = r\"a\\\"#b\"; after_raw: uint256 = 1\n",
            "s3: constant(String[16]) = r\"a\\\\\"\n",
            "s4: constant(String[32]) = r\"line1\\\nline2\"\n",
            "s5: constant(String[32]) = r\"line3\\\r\nline4\"\n",
            "# real trailing comment\n",
        );
        assert!(
            verify_syntax(vy_p1_3, "vy").is_ok(),
            "raw string escapes must pass verify_syntax: {:?}",
            verify_syntax(vy_p1_3, "vy")
        );
        let nc = collect_non_code_ranges(vy_p1_3, "vy");
        let real_cmt = vy_p1_3.find("# real trailing comment").unwrap();
        assert!(range_is_covered(&nc, real_cmt, real_cmt + 10));
        // Code AFTER `r"a\"#b"` on the same line must remain real code (NOT swallowed by bogus `#b` comment)!
        let after_raw = vy_p1_3.find("after_raw").unwrap();
        assert!(
            !range_is_covered(&nc, after_raw, after_raw + 9),
            "`after_raw` following `r\"a\\\"#b\"` must not be swallowed into a comment range"
        );
        assert!(verify_syntax("bad: String[8] = r\"a\\\"\n", "vy").is_err());
    }

    #[test]
    fn scans_cpp20_templates_namespaces_out_of_line_methods_headers_and_non_code() {
        let hpp = r#"#ifndef VQCC_OPTIMIZER_HPP
#define VQCC_OPTIMIZER_HPP

#include <cstdint>
#include <vector>

namespace vqcc::gf2 {

template <typename T>
concept Additive = requires(T a, T b) { a + b; };

using GateId = std::uint32_t;
typedef unsigned long long BitMask;

enum class GateKind { X, CX, CCX };

struct Metrics {
    int toffoli_count;
};

template <typename T>
class BaseCircuit {
public:
    virtual ~BaseCircuit() = default;
    virtual T evaluate(GateId id) const = 0;
};

template <typename T>
class TowerOptimizer : public BaseCircuit<T> {
public:
    TowerOptimizer(int depth) : depth_(depth) {}
    ~TowerOptimizer() override {}
    [[nodiscard]]
    T evaluate(GateId id) const override {
        const char* raw_trap = R"raw(class FakeInRaw { void ghost() {} };)raw";
        return static_cast<T>(id + depth_ + (raw_trap != nullptr ? 0 : 1));
    }
    int prune(int limit);
private:
    int depth_;
};

template <typename T>
int TowerOptimizer<T>::prune(int limit) {
    return limit > depth_ ? depth_ : limit;
}

TEST_F(TowerTest, VerifiesDepth) {
    int ok = 1;
    (void)ok;
}

} // namespace vqcc::gf2

#endif
"#;
        for ext in ["cpp", "cc", "cxx", "hpp", "hh", "hxx", "ipp", "tpp"] {
            assert!(
                language_for_ext(ext).is_some(),
                "expected tree-sitter-cpp for .{ext}"
            );
        }
        assert!(
            verify_syntax(hpp, "hpp").is_ok(),
            "{:?}",
            verify_syntax(hpp, "hpp")
        );
        assert!(verify_syntax("class Broken { int x( ; };", "cpp").is_err());

        let syms = scan_symbols(hpp, "hpp");
        let quals: Vec<(&str, &str)> = syms
            .iter()
            .map(|s| (s.kind.as_str(), s.qual.as_str()))
            .collect();
        assert!(
            quals.contains(&("namespace", "vqcc::gf2")),
            "missing nested namespace: {quals:?}"
        );
        assert!(
            quals.contains(&("concept", "vqcc::gf2::Additive")),
            "missing C++20 concept: {quals:?}"
        );
        assert!(
            quals.contains(&("using", "vqcc::gf2::GateId")),
            "missing using alias: {quals:?}"
        );
        assert!(
            quals.contains(&("typedef", "vqcc::gf2::BitMask")),
            "missing typedef: {quals:?}"
        );
        assert!(
            quals.contains(&("enum", "vqcc::gf2::GateKind")),
            "missing enum class: {quals:?}"
        );
        assert!(
            quals.contains(&("struct", "vqcc::gf2::Metrics")),
            "missing struct: {quals:?}"
        );
        assert!(
            quals.contains(&("class", "vqcc::gf2::TowerOptimizer")),
            "missing template class: {quals:?}"
        );
        assert!(
            quals.contains(&("constructor", "vqcc::gf2::TowerOptimizer::TowerOptimizer")),
            "missing constructor: {quals:?}"
        );
        assert!(
            quals.contains(&("destructor", "vqcc::gf2::TowerOptimizer::~TowerOptimizer")),
            "missing destructor: {quals:?}"
        );
        assert!(
            quals.contains(&("fn", "vqcc::gf2::TowerOptimizer::evaluate")),
            "missing in-class method: {quals:?}"
        );
        assert!(
            quals.contains(&("fn_decl", "vqcc::gf2::TowerOptimizer::prune")),
            "missing header method decl: {quals:?}"
        );
        assert!(
            quals
                .iter()
                .filter(|&&(k, q)| k == "fn" && q == "vqcc::gf2::TowerOptimizer::prune")
                .count()
                == 1,
            "missing namespace-qualified out-of-line template method def: {quals:?}"
        );
        assert!(
            !quals.iter().any(|(_, q)| q.contains("FakeInRaw")),
            "raw string literal must never emit symbols: {quals:?}"
        );

        // Template span starts on `template <typename T>` line
        let cls_span = find_symbol_span(hpp, "hpp", "TowerOptimizer").unwrap();
        let cls_first = hpp.lines().nth(cls_span.start_line - 1).unwrap().trim();
        assert!(
            cls_first.starts_with("template <typename T>"),
            "template class span must start at template header, got `{cls_first}`"
        );

        // Concrete out-of-line definition wins over header declaration on bare `prune`,
        // while qualified/dot lookup resolves cleanly.
        let prune_concrete = find_symbol_span(hpp, "hpp", "prune").unwrap();
        assert_eq!(prune_concrete.kind, "fn");
        assert_eq!(prune_concrete.qual, "vqcc::gf2::TowerOptimizer::prune");
        let prune_full = find_symbol_span(hpp, "hpp", "vqcc::gf2::TowerOptimizer::prune").unwrap();
        assert_eq!(prune_full.kind, "fn");
        assert_eq!(prune_full.start_line, prune_concrete.start_line);
        assert_eq!(
            find_symbol_span(hpp, "hpp", "TowerOptimizer.evaluate")
                .unwrap()
                .qual,
            "vqcc::gf2::TowerOptimizer::evaluate"
        );

        // Attribute line `[[nodiscard]]` is included in method span
        let eval_span = find_symbol_span(hpp, "hpp", "TowerOptimizer::evaluate").unwrap();
        let eval_first = hpp.lines().nth(eval_span.start_line - 1).unwrap().trim();
        assert_eq!(eval_first, "[[nodiscard]]");

        // Raw string literal is covered as non-code, and TEST_F is covered as test block
        let nc = collect_non_code_ranges(hpp, "hpp");
        let fake_off = hpp.find("FakeInRaw").unwrap();
        assert!(range_is_covered(&nc, fake_off, fake_off + 9));
        let tb = collect_test_block_ranges(hpp, "hpp");
        let test_off = hpp.find("VerifiesDepth").unwrap();
        assert!(range_is_covered(&tb, test_off, test_off + 13));

        // Regression: UTF-8 multi-byte comment on `#if __has_include(...)` line, `namespace a::inline b`,
        // parenthesized template expression `Box<(N > 0)>::eval`, and `.h` C++ / `__cplusplus` headers
        let edge_h = "#if __has_include(\"café_opt.hpp\") // café résumé\n#endif\n#ifdef __cplusplus\nnamespace api::inline v2 {\ntemplate <int N>\nstruct Box { int eval(); };\ntemplate <int N>\nint Box<(N > 0 ? N : 1)>::eval() { return N; }\n}\n#endif\n";
        assert!(
            verify_syntax(edge_h, "h").is_ok(),
            "{:?}",
            verify_syntax(edge_h, "h")
        );
        let h_syms = scan_symbols(edge_h, "h");
        let h_quals: Vec<(&str, &str)> = h_syms
            .iter()
            .map(|s| (s.kind.as_str(), s.qual.as_str()))
            .collect();
        assert!(
            h_quals.contains(&("namespace", "api::v2")),
            "expected inline namespace normalization in .h: {h_quals:?}"
        );
        assert!(
            h_quals
                .iter()
                .filter(|&&(k, q)| k == "fn" && q == "api::v2::Box::eval")
                .count()
                == 1,
            "expected parenthesized template scope Box<(N > 0 ? N : 1)>::eval -> api::v2::Box::eval: {h_quals:?}"
        );
    }

    #[test]
    fn cpp_has_include_byte_normalizer_preserves_token_boundaries_utf8_and_unclosed_parens() {
        // 1. Adjacent token boundaries + multi-byte UTF-8 + quoted `)` inside header name
        let src = "#  if 1&&__has_include   (\"café_(v2).hpp\")&&defined(OK) // résumé 🚀\nint ok = 1;\n#endif\n";
        let norm = normalize_cpp_has_include_for_check(src.as_bytes());
        assert_eq!(
            norm.len(),
            src.len(),
            "byte length must be preserved so AST error columns remain exact"
        );
        let norm_s = std::str::from_utf8(&norm).expect("valid utf-8 output");
        assert!(
            norm_s.contains("1&& 1 ") && norm_s.contains(" &&defined(OK) // résumé 🚀"),
            "must preserve whitespace boundaries around substituted `1` and trailing UTF-8: `{norm_s}`"
        );
        assert!(
            verify_syntax(src, "cpp").is_ok(),
            "valid adjacent __has_include expression must pass verify_syntax: {:?}",
            verify_syntax(src, "cpp")
        );

        // 2. Pure raw non-UTF-8 bytes outside `__has_include` pass through untouched without UTF-8 panic/fallback
        let mut raw_bytes = b"#elif __has_include(<sys/epoll.h>) // ".to_vec();
        raw_bytes.extend_from_slice(&[0xFF, 0xFE, b'\n']);
        let raw_norm = normalize_cpp_has_include_for_check(&raw_bytes);
        assert_eq!(raw_norm.len(), raw_bytes.len());
        assert!(raw_norm.starts_with(b"#elif  1 "));
        assert!(raw_norm.ends_with(&[0xFF, 0xFE, b'\n']));

        // 3. Unclosed parenthesis before newline must NOT substitute `1` or drop unbalanced tokens
        let unclosed = "#if __has_include(\"missing_paren.hpp\"\nint x = 1;\n#endif\n";
        let unclosed_norm = normalize_cpp_has_include_for_check(unclosed.as_bytes());
        assert_eq!(
            unclosed_norm,
            unclosed.as_bytes(),
            "unclosed __has_include( must remain unchanged so syntax check catches the error"
        );
        assert!(
            verify_syntax(unclosed, "cpp").is_err(),
            "unclosed __has_include( must fail verify_syntax"
        );
    }

    #[test]
    fn scans_sui_move_2024_and_aptos_move_symbols_nested_comments_syntax_and_non_code() {
        let sui_move = r#"/* Outer header comment
   /* Nested Move block comment containing fake syntax:
      module fake::bad { fun ghost() { "unclosed quote
   */
   still inside outer comment */
module fluid_sui::vault;

use sui::coin::{Self, Coin};
use sui::balance::Balance;
public use fun vault_tvl as Vault.tvl;

const EZeroAmount: u64 = 1001;
const POOL_TAG: vector<u8> = b"fluid_v1_\"tag\"";
const MAGIC_HEX: vector<u8> = x"deadbeef01";

public struct AdminCap has key, store {
    id: UID,
}

public struct Vault<phantom CoinType> has key, store {
    id: UID,
    reserve: Balance<CoinType>,
}

public struct FlashReceipt {
    repay_amount: u64,
}

public enum VaultMode has copy, drop, store {
    Live,
    Paused { reason: u8 },
}

public macro fun ensure_positive($val: u64, $err: u64) {
    assert!($val > 0, $err);
}

#[allow(lint(self_transfer))]
public entry fun deposit<CoinType>(
    vault: &mut Vault<CoinType>,
    payment: Coin<CoinType>,
    ctx: &mut TxContext,
) {
    let amt = coin::value(&payment);
    ensure_positive!(amt, EZeroAmount);
    'search: loop {
        if (amt > 0) {
            break 'search;
        };
    };
    let _ = ctx;
}

public(package) fun vault_tvl<CoinType>(vault: &Vault<CoinType>): u64 {
    balance::value(&vault.reserve)
}

native public fun verify_groth16(vk: &vector<u8>, proof: &vector<u8>): bool;

spec deposit {
    aborts_if false;
}

#[test]
#[expected_failure(abort_code = EZeroAmount)]
fun test_zero_deposit_aborts() {
    abort EZeroAmount
}
"#;

        assert!(
            verify_syntax(sui_move, "move").is_ok(),
            "valid Sui Move 2024 must pass verify_syntax: {:?}",
            verify_syntax(sui_move, "move")
        );

        let syms = scan_symbols(sui_move, "move");
        let quals: Vec<&str> = syms.iter().map(|s| s.qual.as_str()).collect();
        for expected in [
            "fluid_sui::vault",
            "fluid_sui::vault::EZeroAmount",
            "fluid_sui::vault::POOL_TAG",
            "fluid_sui::vault::MAGIC_HEX",
            "fluid_sui::vault::AdminCap",
            "fluid_sui::vault::Vault",
            "fluid_sui::vault::FlashReceipt",
            "fluid_sui::vault::VaultMode",
            "fluid_sui::vault::ensure_positive",
            "fluid_sui::vault::deposit",
            "fluid_sui::vault::vault_tvl",
            "fluid_sui::vault::verify_groth16",
            "fluid_sui::vault::spec_deposit",
            "fluid_sui::vault::test_zero_deposit_aborts",
        ] {
            assert!(
                quals.contains(&expected),
                "missing expected Move symbol `{expected}` in {syms:?}"
            );
        }
        assert_eq!(
            syms.iter().filter(|s| s.short == "vault_tvl").count(),
            1,
            "`use fun` alias must not duplicate function symbol: {syms:?}"
        );

        let dep_span = find_symbol_span(sui_move, "move", "deposit").expect("resolve bare deposit");
        assert_eq!(dep_span.kind, "fn");
        let lines: Vec<&str> = sui_move.lines().collect();
        assert!(
            lines[dep_span.start_line - 1]
                .trim_start()
                .starts_with("#[allow"),
            "deposit start_line must include #[allow(...)]: got `{}`",
            lines[dep_span.start_line - 1]
        );
        assert_eq!(
            find_symbol_span(sui_move, "move", "vault::deposit")
                .unwrap()
                .start_line,
            dep_span.start_line
        );
        assert_eq!(
            find_symbol_span(sui_move, "move", "vault.deposit")
                .unwrap()
                .start_line,
            dep_span.start_line
        );
        assert_eq!(
            find_symbol_span(sui_move, "move", "spec deposit")
                .unwrap()
                .kind,
            "spec"
        );
        assert_eq!(
            find_symbol_span(sui_move, "move", "ensure_positive!")
                .unwrap()
                .kind,
            "macro"
        );

        let non_code = collect_non_code_ranges(sui_move, "move");
        let fake_off = sui_move.find("module fake::bad").unwrap();
        let bstr_off = sui_move.find("fluid_v1_").unwrap();
        let xstr_off = sui_move.find("deadbeef01").unwrap();
        let code_off = sui_move.find("coin::value").unwrap();
        assert!(range_is_covered(&non_code, fake_off, fake_off + 16));
        assert!(range_is_covered(&non_code, bstr_off, bstr_off + 8));
        assert!(range_is_covered(&non_code, xstr_off, xstr_off + 10));
        assert!(!range_is_covered(&non_code, code_off, code_off + 11));

        let test_ranges = collect_test_block_ranges(sui_move, "move");
        let test_fn_off = sui_move.find("fun test_zero_deposit_aborts").unwrap();
        assert!(range_is_covered(
            &test_ranges,
            test_fn_off,
            test_fn_off + 20
        ));
        assert!(!range_is_covered(&test_ranges, code_off, code_off + 11));

        let aptos_move = r#"address 0x1 {
    module pool {
        friend 0x1::router;
        struct LiquidityPool has key { value: u64 }
        public(friend) fun withdraw(acc: &signer, amt: u64): u64 acquires LiquidityPool {
            let p = borrow_global_mut<LiquidityPool>(@0x1);
            p.value = p.value - amt;
            amt
        }
    }
}
"#;
        assert!(verify_syntax(aptos_move, "move").is_ok());
        let aptos_syms = scan_symbols(aptos_move, "move");
        assert!(aptos_syms
            .iter()
            .any(|s| s.qual == "0x1::pool" && s.kind == "module"));
        assert!(aptos_syms
            .iter()
            .any(|s| s.qual == "0x1::pool::withdraw" && s.kind == "fn"));

        assert!(verify_syntax("/* outer /* inner */ missing second close", "move").is_err());
        assert!(
            verify_syntax("module a::b;\nconst X: vector<u8> = b\"unclosed;\n", "move").is_err()
        );
        assert!(verify_syntax(
            "module a::b {\n    public fun broken(x: u64 {\n    }\n}\n",
            "move"
        )
        .is_err());
    }
}
