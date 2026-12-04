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

fn has_shell_var_or_backtick(body: &str) -> bool {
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

/// Actively heals standalone risky `python [flags] -c "<code with \" or multiline quotes>"`
/// into a shell-quoting-proof UTF-8 base64 exec one-liner while skipping pipes/chains,
/// `$var` expansions, backticks, heredocs, and benign single-line commands.
pub fn heal_pwsh_python_c_b64(cmd: &str) -> Option<String> {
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
    for _ in 0..6 {
        let rlo = rest.to_ascii_lowercase();
        if rlo.starts_with("-c ") || rlo.starts_with("-c\t") || rlo.starts_with("-c\"") {
            rest = rest[2..].trim_start();
            found_c = true;
            break;
        } else if rlo.starts_with("-x utf8 ") || rlo.starts_with("-x utf8\t") {
            rest = rest[7..].trim_start();
        } else if rlo.starts_with("-xutf8 ") || rlo.starts_with("-xutf8\t") {
            rest = rest[6..].trim_start();
        } else if rlo.starts_with("-u ") || rlo.starts_with("-u\t") {
            extra_flags.push("-u");
            rest = rest[2..].trim_start();
        } else if rlo.starts_with("-b ") || rlo.starts_with("-b\t") {
            extra_flags.push("-B");
            rest = rest[2..].trim_start();
        } else if rlo.starts_with("-e ") || rlo.starts_with("-e\t") {
            extra_flags.push("-E");
            rest = rest[2..].trim_start();
        } else if rlo.starts_with("-s ") || rlo.starts_with("-s\t") {
            extra_flags.push("-s");
            rest = rest[2..].trim_start();
        } else if rlo.starts_with("-o ") || rlo.starts_with("-o\t") {
            extra_flags.push("-O");
            rest = rest[2..].trim_start();
        } else {
            return None;
        }
    }
    if !found_c || !rest.starts_with('"') {
        return None;
    }

    let bytes = rest.as_bytes();
    let mut i = 1usize;
    let mut body = String::with_capacity(rest.len());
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
    let is_multiline_quoted =
        (body.contains('\n') || body.contains('\r')) && (body.contains('"') || body.contains('\''));
    if !had_escaped_quote && !is_multiline_quoted {
        return None;
    }
    if has_shell_var_or_backtick(&body) {
        return None;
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
}
