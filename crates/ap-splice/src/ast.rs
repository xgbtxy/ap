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
        "py" => Some(tree_sitter_python::LANGUAGE.into()),
        "ts" | "mts" | "cts" => Some(tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into()),
        "tsx" => Some(tree_sitter_typescript::LANGUAGE_TSX.into()),
        "js" | "jsx" | "mjs" | "cjs" => Some(tree_sitter_javascript::LANGUAGE.into()),
        "go" => Some(tree_sitter_go::LANGUAGE.into()),
        "rs" => Some(tree_sitter_rust::LANGUAGE.into()),
        "c" | "h" => Some(tree_sitter_c::LANGUAGE.into()),
        "sol" => Some(tree_sitter_solidity::LANGUAGE.into()),
        _ => None,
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
    let Some(lang) = language_for_ext(&ext_l) else {
        return Ok(());
    };
    let mut parser = Parser::new();
    let _ = parser.set_language(&lang);
    let Some(tree) = parser.parse(source, None) else {
        return Ok(());
    };
    let root = tree.root_node();
    if root.has_error() {
        if let Some(err_n) = find_first_error(root) {
            let pos = err_n.start_position();
            let snippet: String = err_n
                .utf8_text(source.as_bytes())
                .unwrap_or("")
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
        if prev.starts_with('@') || prev.starts_with("#[") {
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
    let Some(lang) = language_for_ext(&ext_l) else {
        return Vec::new();
    };
    let mut parser = Parser::new();
    let _ = parser.set_language(&lang);
    let Some(tree) = parser.parse(source, None) else {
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
        "c" | "h" => {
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

pub fn find_symbol_span(source: &str, ext: &str, symbol: &str) -> Option<SymbolSpan> {
    let items = scan_symbols(source, ext);
    if let Some(exact) = items.iter().find(|it| it.qual == symbol) {
        return Some(exact.clone());
    }
    let suffix = format!("::{symbol}");
    let suffix_hits: Vec<&SymbolSpan> = items
        .iter()
        .filter(|it| it.qual.ends_with(&suffix))
        .collect();
    if suffix_hits.len() == 1 {
        return Some(suffix_hits[0].clone());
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
    }
    None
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
/// across Python, TypeScript/TSX, JavaScript, Go, Rust, C, and Solidity.
pub fn collect_non_code_ranges(source: &str, ext: &str) -> Vec<(usize, usize)> {
    let Some(lang) = language_for_ext(ext) else {
        return Vec::new();
    };
    let mut parser = Parser::new();
    if parser.set_language(&lang).is_err() {
        return Vec::new();
    }
    let Some(tree) = parser.parse(source, None) else {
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
    let Some(lang) = language_for_ext(ext) else {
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
    let ext_low = ext.to_ascii_lowercase();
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
}
