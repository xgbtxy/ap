//! Safe, unambiguous `PreToolUse` command normalizers for shell tool wrappers.

fn first_unquoted_shell_segment(cmd: &str) -> &str {
    let bytes = cmd.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'\'' => in_single = true,
            b'"' => in_double = true,
            b';' | b'|' | b'&' | b'\n' | b'\r' => return &cmd[..i],
            _ => {}
        }
        i += 1;
    }
    cmd
}

/// Normalize bare `python -c ...` (or `python.exe -c ...`) without `-X utf8` into
/// `python -X utf8 -c ...` so UTF-8 stdio is guaranteed on Windows consoles.
pub fn heal_python_utf8(cmd: &str) -> Option<String> {
    let trimmed = cmd.trim();
    let lo = trimmed.to_ascii_lowercase();
    for prefix in ["python ", "python\t", "python.exe ", "python.exe\t"] {
        if lo.starts_with(prefix) {
            let exe_len = prefix.len() - 1;
            let exe = &trimmed[..exe_len];
            let rest = trimmed[exe_len..].trim_start();
            let rest_lo = rest.to_ascii_lowercase();
            let starts_with_c = rest_lo.starts_with("-c ")
                || rest_lo.starts_with("-c\t")
                || rest_lo.starts_with("-c\"")
                || rest_lo.starts_with("-c'");
            if starts_with_c {
                return Some(format!("{exe} -X utf8 {rest}"));
            }
            break;
        }
    }
    None
}

/// Inject `--noproxy '*'` into single-line `curl ` / `curl.exe ` commands targeting
/// `http://127.0.0.1` when `--noproxy` is absent, preventing local proxy leaks.
pub fn heal_curl_local_noproxy(cmd: &str) -> Option<String> {
    if cmd.contains('\n') || cmd.contains('\r') {
        return None;
    }
    let trimmed = cmd.trim();
    let lo = trimmed.to_ascii_lowercase();
    let exe_len = if lo.starts_with("curl.exe ") || lo.starts_with("curl.exe\t") {
        "curl.exe".len()
    } else if lo.starts_with("curl ") || lo.starts_with("curl\t") {
        "curl".len()
    } else {
        return None;
    };
    let first_seg = first_unquoted_shell_segment(trimmed);
    let seg_lo = first_seg.to_ascii_lowercase();
    if seg_lo.contains("--noproxy") {
        return None;
    }
    if first_seg.split_whitespace().skip(1).any(|t| {
        let tl = t.to_ascii_lowercase();
        matches!(tl.as_str(), "-h" | "--help" | "--version") || t == "-V"
    }) {
        return None;
    }
    let needle = "http://127.0.0.1";
    let seg_bytes = seg_lo.as_bytes();
    let mut targets_loopback = false;
    let mut from = 0usize;
    while let Some(rel) = seg_lo[from..].find(needle) {
        let end = from + rel + needle.len();
        let after_ok = end == seg_bytes.len()
            || matches!(
                seg_bytes[end],
                b':' | b'/' | b'?' | b'#' | b'"' | b'\'' | b' ' | b'\t' | b')'
            );
        if after_ok {
            targets_loopback = true;
            break;
        }
        from = from + rel + 1;
    }
    if !targets_loopback {
        return None;
    }
    let exe = &trimmed[..exe_len];
    let rest = trimmed[exe_len..].trim_start();
    if rest.is_empty() {
        return None;
    }
    Some(format!("{exe} --noproxy '*' {rest}"))
}

/// Pure-Rust zero-dependency RFC 4648 standard Base64 encoder.
pub fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i + 3 <= input.len() {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8) | (input[i + 2] as u32);
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        out.push(TABLE[(n & 0x3F) as usize] as char);
        i += 3;
    }
    let rem = input.len() - i;
    if rem == 1 {
        let n = (input[i] as u32) << 16;
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push('=');
        out.push('=');
    } else if rem == 2 {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8);
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        out.push('=');
    }
    out
}

fn has_pwsh_expansion_or_escape(body: &str) -> bool {
    let bytes = body.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i] == b'`' {
            return true;
        }
        if bytes[i] == b'$' {
            if let Some(&next) = bytes.get(i + 1) {
                if next.is_ascii_alphabetic()
                    || matches!(next, b'_' | b'(' | b'{' | b'?' | b'^' | b'$')
                {
                    return true;
                }
            }
        }
    }
    false
}

fn has_unsafe_prefix_value_char(s: &str) -> bool {
    s.bytes().any(|b| {
        matches!(
            b,
            b'|' | b'>'
                | b'<'
                | b';'
                | b'&'
                | b'$'
                | b'%'
                | b'!'
                | b'*'
                | b'?'
                | b'['
                | b']'
                | b'{'
                | b'}'
                | b'('
                | b')'
                | b'"'
                | b'\''
                | b'`'
                | b'\n'
                | b'\r'
        )
    })
}

fn is_simple_env_assign_prefix(seg: &str) -> bool {
    let trimmed = seg.trim();
    if trimmed.is_empty() {
        return false;
    }
    let Some(rest) = trimmed
        .strip_prefix("$env:")
        .or_else(|| trimmed.strip_prefix("$ENV:"))
    else {
        return false;
    };
    let Some((var, val)) = rest.split_once('=') else {
        return false;
    };
    let var = var.trim();
    let val = val.trim();
    !var.is_empty()
        && var.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !val.is_empty()
        && val.len() <= 256
        && !has_unsafe_prefix_value_char(val)
}

fn is_simple_cd_prefix(seg: &str) -> bool {
    let trimmed = seg.trim();
    if trimmed.is_empty() || has_unsafe_prefix_value_char(trimmed) {
        return false;
    }
    let mut parts = trimmed.split_whitespace();
    let Some(first) = parts.next() else {
        return false;
    };
    if parts.next().is_none() {
        return false;
    }
    if first.contains('/') || first.contains('\\') {
        return false;
    }
    let base = first.to_ascii_lowercase();
    matches!(
        base.as_str(),
        "cd" | "set-location" | "sl" | "push-location" | "pushd"
    )
}

fn is_simple_cd_or_env_prefix(seg: &str) -> bool {
    is_simple_cd_prefix(seg) || is_simple_env_assign_prefix(seg)
}

/// Advances past quotes/escapes (`''`, `` `x ``, `""`, `\"`/`\\`) while inside quotes or entering quotes.
/// Returns `Some(next_index)` if `bytes[i]` was consumed as quote syntax/interior, or `None` when
/// currently unquoted and `bytes[i]` is a non-quote character.
fn skip_quoted_byte(
    bytes: &[u8],
    i: usize,
    in_single: &mut bool,
    in_double: &mut bool,
) -> Option<usize> {
    let b = bytes[i];
    if *in_single {
        if b == b'\'' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                return Some(i + 2);
            }
            *in_single = false;
        }
        return Some(i + 1);
    }
    if *in_double {
        if b == b'`' && i + 1 < bytes.len() {
            return Some(i + 2);
        }
        if b == b'\\' && i + 1 < bytes.len() && matches!(bytes[i + 1], b'"' | b'\\') {
            return Some(i + 2);
        }
        if b == b'"' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                return Some(i + 2);
            }
            *in_double = false;
        }
        return Some(i + 1);
    }
    if b == b'\'' {
        *in_single = true;
        return Some(i + 1);
    }
    if b == b'"' {
        *in_double = true;
        return Some(i + 1);
    }
    None
}

fn split_single_top_level_prefix_chain(trimmed: &str) -> Option<(&str, &str, &str)> {
    let bytes = trimmed.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(next_i) = skip_quoted_byte(bytes, i, &mut in_single, &mut in_double) {
            i = next_i;
            continue;
        }
        let c = bytes[i];
        if c == b';' {
            let lhs = trimmed[..i].trim_end();
            let rhs = trimmed[i + 1..].trim();
            if !lhs.is_empty() && !rhs.is_empty() {
                return Some((lhs, ";", rhs));
            }
            return None;
        }
        if c == b'&' && bytes.get(i + 1) == Some(&b'&') {
            let lhs = trimmed[..i].trim_end();
            let rhs = trimmed[i + 2..].trim();
            if !lhs.is_empty() && !rhs.is_empty() {
                return Some((lhs, " &&", rhs));
            }
            return None;
        }
        i += 1;
    }
    None
}

fn find_last_unquoted_single_pipe(cmd: &str) -> Option<usize> {
    let bytes = cmd.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut last_pipe: Option<usize> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(next_i) = skip_quoted_byte(bytes, i, &mut in_single, &mut in_double) {
            i = next_i;
            continue;
        }
        if bytes[i] == b'|' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'|' {
                i += 2;
                continue;
            }
            if i > 0 && bytes[i - 1] == b'|' {
                i += 1;
                continue;
            }
            last_pipe = Some(i);
        }
        i += 1;
    }
    last_pipe
}

fn find_last_unquoted_top_level_semicolon(cmd: &str) -> Option<usize> {
    let bytes = cmd.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut paren_depth: usize = 0;
    let mut brace_depth: usize = 0;
    let mut bracket_depth: usize = 0;
    let mut last_semi: Option<usize> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(next_i) = skip_quoted_byte(bytes, i, &mut in_single, &mut in_double) {
            i = next_i;
            continue;
        }
        match bytes[i] {
            b'(' => paren_depth += 1,
            b')' => paren_depth = paren_depth.saturating_sub(1),
            b'{' => brace_depth += 1,
            b'}' => brace_depth = brace_depth.saturating_sub(1),
            b'[' => bracket_depth += 1,
            b']' => bracket_depth = bracket_depth.saturating_sub(1),
            b';' if paren_depth == 0 && brace_depth == 0 && bracket_depth == 0 => {
                last_semi = Some(i);
            }
            _ => {}
        }
        i += 1;
    }
    last_semi
}

fn heal_pwsh_python_c_b64_single(cmd: &str) -> Option<String> {
    const MAX_PY_BODY_BYTES: usize = 8_192;
    let trimmed = cmd.trim();
    if trimmed.is_empty() || trimmed.contains("@'") || trimmed.contains("@\"") {
        return None;
    }
    let lo = trimmed.to_ascii_lowercase();
    let (exe_norm, after_exe) = if lo.starts_with("python3.exe ") || lo.starts_with("python3.exe\t")
    {
        (
            &trimmed[.."python3.exe".len()],
            &trimmed["python3.exe".len()..],
        )
    } else if lo.starts_with("python3 ") || lo.starts_with("python3\t") {
        (&trimmed[.."python3".len()], &trimmed["python3".len()..])
    } else if lo.starts_with("python.exe ") || lo.starts_with("python.exe\t") {
        (
            &trimmed[.."python.exe".len()],
            &trimmed["python.exe".len()..],
        )
    } else if lo.starts_with("python ") || lo.starts_with("python\t") {
        (&trimmed[.."python".len()], &trimmed["python".len()..])
    } else {
        return None;
    };

    let mut rest = after_exe.trim_start();
    let mut extra_flags: Vec<&str> = Vec::new();
    let mut found_c = false;
    for _ in 0..10 {
        let rlo = rest.to_ascii_lowercase();
        if rest.starts_with("-c ")
            || rest.starts_with("-c\t")
            || rest.starts_with("-c\"")
            || rest.starts_with("-c'")
        {
            rest = rest[2..].trim_start();
            found_c = true;
            break;
        } else if rlo.starts_with("-x utf8 ") || rlo.starts_with("-x utf8\t") {
            rest = rest[7..].trim_start();
        } else if rlo.starts_with("-xutf8 ") || rlo.starts_with("-xutf8\t") {
            rest = rest[6..].trim_start();
        } else {
            let flag_tok = rest.find([' ', '\t']).map(|idx| &rest[..idx]).unwrap_or("");
            if matches!(
                flag_tok,
                "-u" | "-B" | "-E" | "-s" | "-S" | "-O" | "-OO" | "-I" | "-b"
            ) {
                extra_flags.push(flag_tok);
                rest = rest[flag_tok.len()..].trim_start();
            } else {
                return None;
            }
        }
    }
    if !found_c || (!rest.starts_with('"') && !rest.starts_with('\'')) {
        return None;
    }

    let bytes = rest.as_bytes();
    let mut body = String::with_capacity(rest.len());
    if rest.starts_with('"') {
        let mut i = 1usize;
        let mut had_escaped_quote = false;
        let mut closed = false;
        while i < bytes.len() {
            if bytes[i] == b'\\' && i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                body.push('"');
                had_escaped_quote = true;
                i += 2;
                continue;
            }
            if bytes[i] == b'"' {
                if i + 1 != bytes.len() {
                    return None;
                }
                closed = true;
                break;
            }
            let ch = rest[i..].chars().next()?;
            body.push(ch);
            i += ch.len_utf8();
        }
        if !closed || body.is_empty() || body.len() > MAX_PY_BODY_BYTES {
            return None;
        }
        // Idempotency guard: never double-wrap an already-encoded base64 exec one-liner.
        if body.starts_with("import base64;exec(base64.b64decode('")
            && body.ends_with("').decode('utf-8'))")
        {
            return None;
        }
        let is_multiline_quoted = (body.contains('\n') || body.contains('\r'))
            && (body.contains('"') || body.contains('\''));
        let single_quote_count = body.bytes().filter(|&b| b == b'\'').count();
        let is_heavy_nested_single = body.contains('\'')
            && (body.contains("f'")
                || body.contains("f\"")
                || body.contains("\"\"")
                || (single_quote_count >= 4 && body.len() > 70));
        if !had_escaped_quote && !is_multiline_quoted && !is_heavy_nested_single {
            return None;
        }
        if has_pwsh_expansion_or_escape(&body) {
            return None;
        }
    } else {
        // PowerShell single-quoted `python [flags] -c '...'` active healer.
        // Inside pwsh `'...'`, ONLY `''` represents literal `'`; `$var` & backticks are literal,
        // while unescaped `"` is stripped by Windows CreateProcess argv parsing unless base64-encoded.
        let mut i = 1usize;
        let mut had_doubled_single = false;
        let mut closed = false;
        while i < bytes.len() {
            if bytes[i] == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    body.push('\'');
                    had_doubled_single = true;
                    i += 2;
                    continue;
                }
                if i + 1 != bytes.len() {
                    return None;
                }
                closed = true;
                break;
            }
            let ch = rest[i..].chars().next()?;
            body.push(ch);
            i += ch.len_utf8();
        }
        if !closed || body.is_empty() || body.len() > MAX_PY_BODY_BYTES {
            return None;
        }
        // Idempotency guard: never double-wrap an already-encoded base64 exec one-liner.
        if body.starts_with("import base64;exec(base64.b64decode('")
            && body.ends_with("').decode('utf-8'))")
        {
            return None;
        }
        let risky_single =
            body.contains('"') || body.contains('\n') || body.contains('\r') || had_doubled_single;
        if !risky_single {
            return None;
        }
    }

    let b64 = encode_base64(body.as_bytes());
    let flags_str = if extra_flags.is_empty() {
        String::new()
    } else {
        format!(" {}", extra_flags.join(" "))
    };
    Some(format!(
        "{exe_norm} -X utf8{flags_str} -c \"import base64;exec(base64.b64decode('{b64}').decode('utf-8'))\""
    ))
}

fn heal_pwsh_python_c_b64_tail(segment: &str) -> Option<String> {
    let seg = segment.trim();
    if let Some(h) = heal_pwsh_python_c_b64_single(seg) {
        return Some(h);
    }
    if let Some(after_sieve) = seg.strip_prefix("ap sieve run -- ") {
        if let Some(healed_inner) = heal_pwsh_python_c_b64_single(after_sieve) {
            return Some(format!("ap sieve run -- {healed_inner}"));
        }
    }
    let pipe_idx = find_last_unquoted_single_pipe(seg)?;
    let lhs = seg[..pipe_idx].trim_end();
    let rhs = seg[pipe_idx + 1..].trim();
    if lhs.is_empty() || rhs.is_empty() {
        return None;
    }
    let healed_rhs = heal_pwsh_python_c_b64_single(rhs)?;
    Some(format!("{lhs} | {healed_rhs}"))
}

/// Pipe-tail, compound `;`-tail, prefix-chain, and PowerShell single-quote-aware healer for
/// risky `python [flags] -c "..."` / `'...'` into a shell-quoting-proof UTF-8 base64 exec
/// one-liner while skipping double-quoted `$var`/backticks, heredocs, trailing chains, and
/// benign commands.
pub fn heal_pwsh_python_c_b64(cmd: &str) -> Option<String> {
    let trimmed = cmd.trim();
    if trimmed.is_empty() || trimmed.contains("@'") || trimmed.contains("@\"") {
        return None;
    }
    if let Some(h) = heal_pwsh_python_c_b64_single(trimmed) {
        return Some(h);
    }
    if let Some(after_sieve) = trimmed.strip_prefix("ap sieve run -- ") {
        if let Some(healed_inner) = heal_pwsh_python_c_b64_single(after_sieve) {
            return Some(format!("ap sieve run -- {healed_inner}"));
        }
    }
    if let Some((prefix, sep, rhs)) = split_single_top_level_prefix_chain(trimmed) {
        if is_simple_cd_or_env_prefix(prefix) {
            if let Some(healed_rhs) = heal_pwsh_python_c_b64_tail(rhs) {
                return Some(format!("{prefix}{sep} {healed_rhs}"));
            }
        }
    }
    if let Some(semi_idx) = find_last_unquoted_top_level_semicolon(trimmed) {
        let lhs = trimmed[..semi_idx].trim_end();
        let rhs = trimmed[semi_idx + 1..].trim();
        if !lhs.is_empty() && !lhs.ends_with('`') {
            if rhs.is_empty() {
                if let Some(healed_lhs) = heal_pwsh_python_c_b64_single(lhs) {
                    return Some(healed_lhs);
                }
            } else if let Some(healed_rhs) = heal_pwsh_python_c_b64_tail(rhs) {
                return Some(format!("{lhs}; {healed_rhs}"));
            }
        }
    }
    let pipe_idx = find_last_unquoted_single_pipe(trimmed)?;
    let lhs = trimmed[..pipe_idx].trim_end();
    let rhs = trimmed[pipe_idx + 1..].trim();
    if lhs.is_empty() || rhs.is_empty() {
        return None;
    }
    let healed_rhs = heal_pwsh_python_c_b64_single(rhs)?;
    Some(format!("{lhs} | {healed_rhs}"))
}

/// Applies safe, deterministic command healers in priority order, returning `(rule_name, healed_cmd)`.
pub fn heal_command(cmd: &str) -> Option<(&'static str, String)> {
    if let Some(healed) = heal_pwsh_python_c_b64(cmd) {
        return Some(("pwsh_python_c_b64", healed));
    }
    if let Some(healed) = heal_python_utf8(cmd) {
        return Some(("python_utf8", healed));
    }
    if let Some(healed) = heal_curl_local_noproxy(cmd) {
        return Some(("curl_local_noproxy", healed));
    }
    None
}

fn decode_base64_bytes(b64: &str) -> Option<Vec<u8>> {
    let clean: Vec<u8> = b64.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if clean.is_empty() {
        return None;
    }
    let val = |b: u8| -> Option<u32> {
        match b {
            b'A'..=b'Z' => Some((b - b'A') as u32),
            b'a'..=b'z' => Some((b - b'a' + 26) as u32),
            b'0'..=b'9' => Some((b - b'0' + 52) as u32),
            b'+' | b'-' => Some(62),
            b'/' | b'_' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity(clean.len() * 3 / 4);
    let mut i = 0usize;
    while i < clean.len() {
        let b0 = clean[i];
        let b1 = *clean.get(i + 1)?;
        if b0 == b'=' || b1 == b'=' {
            break;
        }
        let v0 = val(b0)?;
        let v1 = val(b1)?;
        let b2 = clean.get(i + 2).copied().unwrap_or(b'=');
        let b3 = clean.get(i + 3).copied().unwrap_or(b'=');
        if b2 == b'=' {
            out.push(((v0 << 2) | (v1 >> 4)) as u8);
            break;
        }
        let v2 = val(b2)?;
        if b3 == b'=' {
            let n = (v0 << 18) | (v1 << 12) | (v2 << 6);
            out.push((n >> 16) as u8);
            out.push(((n >> 8) & 0xFF) as u8);
            break;
        }
        let v3 = val(b3)?;
        let n = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
        out.push((n >> 16) as u8);
        out.push(((n >> 8) & 0xFF) as u8);
        out.push((n & 0xFF) as u8);
        i += 4;
    }
    Some(out)
}

/// Decode a PowerShell `-EncodedCommand` UTF-16LE base64 payload.
pub fn decode_pwsh_encoded_command(b64: &str) -> Option<String> {
    let raw = decode_base64_bytes(b64.trim_matches(|c| matches!(c, '"' | '\'')))?;
    if raw.len() >= 2 && raw.len() % 2 == 0 {
        let units: Vec<u16> = raw
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let s = String::from_utf16_lossy(&units);
        if !s.trim().is_empty() {
            return Some(s);
        }
    }
    None
}

/// True for PowerShell `-EncodedCommand` and its accepted prefix abbreviations (`-e`, `-ec`, `-en*`).
pub fn is_pwsh_encoded_flag(tok: &str) -> bool {
    let lo = tok.to_ascii_lowercase();
    lo == "-e" || lo == "-ec" || (lo.starts_with("-en") && "-encodedcommand".starts_with(&lo))
}

/// Extract and decode all PowerShell `-EncodedCommand` payloads found in a command string.
pub fn extract_pwsh_encoded_commands(cmd: &str) -> Vec<String> {
    let mut out = Vec::new();
    let toks: Vec<&str> = cmd.split_whitespace().collect();
    for i in 0..toks.len() {
        let t = toks[i].trim_matches(|c| matches!(c, '"' | '\'' | ';' | '(' | ')'));
        if is_pwsh_encoded_flag(t) {
            if let Some(next) = toks.get(i + 1) {
                if let Some(decoded) = decode_pwsh_encoded_command(next) {
                    out.push(decoded);
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_rfc4648_base64_vectors() {
        assert_eq!(encode_base64(b""), "");
        assert_eq!(encode_base64(b"f"), "Zg==");
        assert_eq!(encode_base64(b"fo"), "Zm8=");
        assert_eq!(encode_base64(b"foo"), "Zm9v");
        assert_eq!(encode_base64(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn heals_risky_python_c_to_base64_and_skips_unsafe_or_benign_cases() {
        let healed =
            heal_pwsh_python_c_b64(r#"python -c "import json; print(json.dumps({\"ok\": True}))""#)
                .expect("should heal nested-quote python -c");
        assert!(healed.starts_with("python -X utf8 -c \"import base64;exec(base64.b64decode('"));
        assert!(healed.ends_with("').decode('utf-8'))\""));
        // Idempotent: already-healed command returns None
        assert_eq!(heal_pwsh_python_c_b64(&healed), None);
        // Preserves python3 executable and -u flag
        let py3 = heal_pwsh_python_c_b64(r#"python3 -u -c "print(\"hi\")""#).unwrap();
        assert!(py3.starts_with("python3 -X utf8 -u -c \"import base64;"));
        // Skips shell variable expansion, pipes/chains, and benign single-line scripts
        assert_eq!(
            heal_pwsh_python_c_b64(r#"python -c "print(\"$env:PATH\")""#),
            None
        );
        assert_eq!(
            heal_pwsh_python_c_b64(r#"python -c "print(\"hi\")" | head"#),
            None
        );
        assert_eq!(heal_pwsh_python_c_b64("python -c \"print('ok')\""), None);
        // heal_command routes risky to pwsh_python_c_b64 and benign to python_utf8
        assert_eq!(
            heal_command(r#"python -c "print(\"hi\")""#).unwrap().0,
            "pwsh_python_c_b64"
        );
        assert_eq!(
            heal_command("python -c \"print('ok')\"").unwrap().0,
            "python_utf8"
        );
    }

    #[test]
    fn heals_python_utf8_and_skips_already_utf8() {
        assert_eq!(
            heal_python_utf8("python -c \"print('ok')\""),
            Some("python -X utf8 -c \"print('ok')\"".to_string())
        );
        assert_eq!(
            heal_python_utf8("python.exe -c'print(1)'"),
            Some("python.exe -X utf8 -c'print(1)'".to_string())
        );
        assert_eq!(heal_python_utf8("python -X utf8 -c \"print(1)\""), None);
        assert_eq!(heal_python_utf8("python script.py"), None);
    }

    #[test]
    fn heals_curl_loopback_without_false_positives() {
        assert_eq!(
            heal_curl_local_noproxy("curl -s http://127.0.0.1:8080/health"),
            Some("curl --noproxy '*' -s http://127.0.0.1:8080/health".to_string())
        );
        assert_eq!(
            heal_curl_local_noproxy("curl.exe --noproxy '*' http://127.0.0.1:8080"),
            None
        );
        assert_eq!(heal_curl_local_noproxy("curl -s https://example.com"), None);
        assert_eq!(
            heal_curl_local_noproxy("curl -s http://127.0.0.10:8080"),
            None
        );
        assert_eq!(
            heal_curl_local_noproxy("curl --help http://127.0.0.1"),
            None
        );
    }

    #[test]
    fn heals_pwsh_single_quoted_compound_semicolon_and_pipe_tails() {
        // Single-quoted body containing double quotes and literal `$` -> Base64-healed safely
        let sq = r#"python -X utf8 -c 'import re; print(re.sub(r"\s+", " ", "a  $b"))'"#;
        let healed_sq =
            heal_pwsh_python_c_b64(sq).expect("single-quoted with double quotes must heal");
        assert!(healed_sq.starts_with("python -X utf8 -c \"import base64;exec(base64.b64decode('"));
        assert_eq!(heal_pwsh_python_c_b64(&healed_sq), None);

        // Simple single-quoted without double quotes/newlines/'' stays untouched
        assert_eq!(heal_pwsh_python_c_b64("python -c 'print(123)'"), None);

        // Compound `;` chain whose final statement is a risky single-quoted python -c
        let compound =
            r#"Write-Host "PRE"; python -X utf8 -c 'import json; print(json.dumps({"ok": True}))'"#;
        let healed_c = heal_pwsh_python_c_b64(compound).expect("compound semicolon tail must heal");
        assert!(healed_c.starts_with(r#"Write-Host "PRE"; python -X utf8 -c "import base64;"#));

        // Safe prefix chain + pipe tail + ap sieve run
        let prefixed = r#"cd /tmp && python -c "print(\"hi\")""#;
        let healed_pref = heal_pwsh_python_c_b64(prefixed).expect("cd prefix chain must heal");
        assert!(healed_pref.starts_with("cd /tmp && python -X utf8 -c \"import base64;"));

        let piped = r#"echo hi | python -c "print(\"hi\")""#;
        let healed_piped = heal_pwsh_python_c_b64(piped).expect("pipe tail must heal");
        assert!(healed_piped.starts_with("echo hi | python -X utf8 -c \"import base64;"));

        let sieved = r#"ap sieve run -- python -c 'print("sieved")'"#;
        let healed_sieve = heal_pwsh_python_c_b64(sieved).expect("ap sieve tail must heal");
        assert!(healed_sieve.starts_with("ap sieve run -- python -X utf8 -c \"import base64;"));

        // Non-tail risky python -c with unknown trailing command or path-prefixed cd stays untouched
        assert_eq!(
            heal_pwsh_python_c_b64(r#"python -c 'print("a")'; Write-Host done"#),
            None
        );
        assert_eq!(
            heal_pwsh_python_c_b64(r#"evil/cd /tmp && python -c 'print("a")'"#),
            None
        );
        assert_eq!(
            heal_pwsh_python_c_b64(r#"cd /tmp/$FOO && python -c 'print("a")'"#),
            None
        );
        assert_eq!(
            heal_pwsh_python_c_b64(r#"cd *.rs && python -c 'print("a")'"#),
            None
        );
        assert_eq!(
            heal_pwsh_python_c_b64(r#"$env:FOO=$HOME && python -c 'print("a")'"#),
            None
        );

        let env_pref = r#"$env:PYTHONIOENCODING=utf-8; python -c 'print("env")'"#;
        let healed_env = heal_pwsh_python_c_b64(env_pref).expect("clean env prefix must heal");
        assert!(healed_env
            .starts_with(r#"$env:PYTHONIOENCODING=utf-8; python -X utf8 -c "import base64;"#));

        // Backtick-escaped and doubled quotes inside double quotes do not mis-split `;` or `|`
        let pwsh_quoted = r#"Write-Host "a`"b; c""d|e"; python -c 'print("q")'"#;
        let healed_pq =
            heal_pwsh_python_c_b64(pwsh_quoted).expect("pwsh escaped quotes must heal tail only");
        assert!(healed_pq
            .starts_with(r#"Write-Host "a`"b; c""d|e"; python -X utf8 -c "import base64;"#));
    }

    #[test]
    fn heals_python_pre_c_flags_and_regex_dollars_while_skipping_real_pwsh_expansions() {
        // (a) Preserves exact case of -B, -E, -s, -S, -O, -I flags before -c (including alongside -X utf8)
        let all_flags =
            r#"python -B -E -s -S -O -I -X utf8 -c "import json; print(json.dumps({\"ok\": 1}))""#;
        let healed_flags =
            heal_pwsh_python_c_b64(all_flags).expect("all pre -c flags must be accepted");
        assert!(
            healed_flags.starts_with(
                "python -X utf8 -B -E -s -S -O -I -c \"import base64;exec(base64.b64decode('"
            ),
            "unexpected healed output: {healed_flags}"
        );

        for flag in ["-B", "-E", "-s", "-S", "-O", "-I"] {
            let cmd = format!(r#"python {flag} -c "print(\"flag_ok\")""#);
            let h = heal_pwsh_python_c_b64(&cmd)
                .unwrap_or_else(|| panic!("flag {flag} before -c must heal"));
            let expected_prefix = format!("python -X utf8 {flag} -c \"import base64;");
            assert!(
                h.starts_with(&expected_prefix),
                "flag {flag} case/order mismatch: {h}"
            );
        }

        // (b) Double-quoted Python regexes containing `\$`, `$'`, `$"`, `$)` must NOT be skipped
        let regex_cases = [
            r#"python -c "import re; print(bool(re.search(r\"\\$\", \"price$\")))""#,
            r#"python -c "import re; print(bool(re.search(r\"end\$\", \"end$\")))""#,
            r#"python -c "import re; print(bool(re.search(r'end$', \"line_end\")))""#,
            r#"python -c "import re; print(bool(re.search(r\"end$\", \"line_end\")))""#,
            r#"python -c "import re; print(bool(re.search(r\"(foo|bar$)\", \"bar\")))""#,
            r#"python -c "import re; print(bool(re.search(r\"\\$\\d+\", \"$42\")))""#,
        ];
        for rc in regex_cases {
            assert!(
                heal_pwsh_python_c_b64(rc).is_some(),
                "regex dollar pattern should heal without false skip: {rc}"
            );
        }

        // Real PowerShell variable / subexpression expansions in double quotes must still be skipped
        let pwsh_vars = [
            r#"python -c "print(\"$foo\")""#,
            r#"python -c "print(\"$Bar\")""#,
            r#"python -c "print(\"$_item\")""#,
            r#"python -c "print(\"$_\")""#,
            r#"python -c "print(\"${env:TEMP}\")""#,
            r#"python -c "print(\"$(Get-Date)\")""#,
            r#"python -c "print(\"$?\")""#,
            r#"python -c "print(\"$^\")""#,
            r#"python -c "print(\"$$\")""#,
        ];
        for pv in pwsh_vars {
            assert_eq!(
                heal_pwsh_python_c_b64(pv),
                None,
                "real PowerShell variable/subexpression must skip healing: {pv}"
            );
        }
    }
}
