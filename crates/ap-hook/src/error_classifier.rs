//! Deterministic, zero-regex `PostToolUse` error taxonomy & benign search exit-1 classifier.
//!
//! 1. **Benign search exit-1 filter**: Search tools (`rg`, `grep`, `findstr`, `Select-String`)
//!    return exit code `1` when a query matches zero lines. Filtering clean empty searches
//!    prevents false error telemetry and spurious recovery nudges.
//! 2. **16-class `err_class` taxonomy**: Maps raw tool stderr/error strings in sub-millisecond
//!    time to actionable classes (`hook_denied`, `timeout`, `rate_limit_quota`, `import`,
//!    `json_parse`, `quoting`, `patch`, `git_conflict`, `auth_401_403`, `network_tls`,
//!    `permission`, `file_not_found`, `oom`, `syntax`, `exit_nonzero`, `other`).

fn split_unquoted_statements(cmd: &str) -> Vec<&str> {
    let bytes = cmd.as_bytes();
    let mut parts = Vec::new();
    let mut start = 0usize;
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
            b';' | b'\n' | b'\r' => {
                let seg = cmd[start..i].trim();
                if !seg.is_empty() {
                    parts.push(seg);
                }
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    let tail = cmd[start..].trim();
    if !tail.is_empty() {
        parts.push(tail);
    }
    parts
}

fn split_unquoted_logical_branches(stmt: &str) -> Vec<&str> {
    let bytes = stmt.as_bytes();
    let mut parts = Vec::new();
    let mut start = 0usize;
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
            b'\'' => {
                in_single = true;
                i += 1;
            }
            b'"' => {
                in_double = true;
                i += 1;
            }
            b'&' if i + 1 < bytes.len() && bytes[i + 1] == b'&' => {
                let seg = stmt[start..i].trim();
                if !seg.is_empty() {
                    parts.push(seg);
                }
                start = i + 2;
                i += 2;
            }
            b'|' if i + 1 < bytes.len() && bytes[i + 1] == b'|' => {
                let seg = stmt[start..i].trim();
                if !seg.is_empty() {
                    parts.push(seg);
                }
                start = i + 2;
                i += 2;
            }
            _ => i += 1,
        }
    }
    let tail = stmt[start..].trim();
    if !tail.is_empty() {
        parts.push(tail);
    }
    parts
}

fn split_unquoted_pipeline(branch: &str) -> Vec<&str> {
    let bytes = branch.as_bytes();
    let mut parts = Vec::new();
    let mut start = 0usize;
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
            b'\'' => {
                in_single = true;
                i += 1;
            }
            b'"' => {
                in_double = true;
                i += 1;
            }
            b'|' if i + 1 >= bytes.len() || bytes[i + 1] != b'|' => {
                let seg = branch[start..i].trim();
                if !seg.is_empty() {
                    parts.push(seg);
                }
                start = i + 1;
                i += 1;
            }
            _ => i += 1,
        }
    }
    let tail = branch[start..].trim();
    if !tail.is_empty() {
        parts.push(tail);
    }
    parts
}

fn tokenize_shell_stage(stage: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = stage.chars().peekable();
    while let Some(c) = chars.next() {
        if in_single {
            if c == '\'' {
                in_single = false;
            } else {
                cur.push(c);
            }
            continue;
        }
        if in_double {
            if c == '\\' {
                if let Some(&next) = chars.peek() {
                    if next == '"' || next == '\\' {
                        cur.push(next);
                        chars.next();
                        continue;
                    }
                }
            }
            if c == '"' {
                in_double = false;
            } else {
                cur.push(c);
            }
            continue;
        }
        match c {
            '\'' => in_single = true,
            '"' => in_double = true,
            ch if ch.is_ascii_whitespace() => {
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(c),
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

fn is_posix_env_assignment(tok: &str) -> bool {
    if let Some((lhs, _)) = tok.split_once('=') {
        !lhs.is_empty()
            && lhs.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            && !lhs.as_bytes()[0].is_ascii_digit()
    } else {
        false
    }
}

fn normalize_command_basename(raw: &str) -> String {
    let trimmed = raw
        .trim()
        .trim_start_matches(['@', '(', '!', '&'])
        .trim_matches(['"', '\''])
        .trim_end_matches([')', ';']);
    let base = trimmed
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    for ext in [".exe", ".cmd", ".bat"] {
        if let Some(stripped) = base.strip_suffix(ext) {
            return stripped.to_string();
        }
    }
    base
}

fn extract_stage_command_name(stage: &str) -> Option<String> {
    let tokens = tokenize_shell_stage(stage);
    let mut i = 0usize;
    while i < tokens.len() {
        let raw = tokens[i].as_str();
        let stripped = raw.trim_start_matches(['@', '(']);
        if stripped.is_empty() || matches!(stripped, "&" | "." | "!") {
            i += 1;
            continue;
        }
        if is_posix_env_assignment(stripped) {
            i += 1;
            continue;
        }
        let exe = normalize_command_basename(stripped);
        if exe.is_empty() {
            i += 1;
            continue;
        }
        match exe.as_str() {
            "env" => {
                i += 1;
                while i < tokens.len() {
                    let t = tokens[i].as_str();
                    if t == "-u" && i + 1 < tokens.len() {
                        i += 2;
                    } else if t.starts_with('-') || is_posix_env_assignment(t) {
                        i += 1;
                    } else {
                        break;
                    }
                }
                continue;
            }
            "command" | "nohup" | "time" => {
                i += 1;
                while i < tokens.len() && tokens[i].starts_with('-') {
                    i += 1;
                }
                continue;
            }
            "timeout" => {
                i += 1;
                while i < tokens.len() && tokens[i].starts_with('-') {
                    i += 1;
                }
                if i < tokens.len() {
                    i += 1;
                }
                continue;
            }
            "ap" => {
                if tokens
                    .get(i + 1)
                    .is_some_and(|s| s.eq_ignore_ascii_case("sieve"))
                    && tokens
                        .get(i + 2)
                        .is_some_and(|s| s.eq_ignore_ascii_case("run"))
                {
                    if let Some(rel) = tokens[i + 3..].iter().position(|t| t == "--") {
                        i = i + 3 + rel + 1;
                        continue;
                    }
                }
                return Some(exe);
            }
            _ => return Some(exe),
        }
    }
    None
}

fn is_search_tool_name(exe: &str) -> bool {
    matches!(exe, "rg" | "grep" | "findstr" | "select-string")
}

fn is_benign_pipe_filter_name(exe: &str) -> bool {
    matches!(
        exe,
        "head"
            | "tail"
            | "select-object"
            | "select"
            | "where-object"
            | "where"
            | "sort"
            | "sort-object"
            | "uniq"
            | "measure-object"
            | "measure"
            | "out-string"
            | "format-table"
            | "ft"
            | "tee"
            | "more"
    )
}

fn command_invokes_search_tool(cmd: &str) -> bool {
    let Some(last_stmt) = split_unquoted_statements(cmd).into_iter().last() else {
        return false;
    };
    let Some(last_branch) = split_unquoted_logical_branches(last_stmt)
        .into_iter()
        .last()
    else {
        return false;
    };
    let stages: Vec<String> = split_unquoted_pipeline(last_branch)
        .into_iter()
        .filter_map(extract_stage_command_name)
        .collect();
    if stages.is_empty() {
        return false;
    }
    if stages.last().is_some_and(|exe| is_search_tool_name(exe)) {
        return true;
    }
    for (idx, exe) in stages.iter().enumerate() {
        if is_search_tool_name(exe)
            && stages[idx + 1..]
                .iter()
                .all(|downstream| is_benign_pipe_filter_name(downstream))
        {
            return true;
        }
    }
    false
}

/// Returns `true` ONLY when `exit_code == 1` AND `cmd` invokes `rg`, `grep`, `findstr`,
/// or `Select-String` AND `output` does NOT contain real syntax/permission/IO error markers.
pub fn is_benign_search_no_match(cmd: &str, exit_code: i32, output: &str) -> bool {
    if exit_code != 1 {
        return false;
    }
    if !command_invokes_search_tool(cmd) {
        return false;
    }
    let lo = output.to_ascii_lowercase();
    const REAL_ERROR_MARKERS: &[&str] = &[
        "error:",
        "permission denied",
        "no such file",
        "cannot open",
        "invalid regex",
        "not recognized",
        "exception",
        "parsererror",
        "access is denied",
        "cannot find path",
        "cannot find the path",
        "cannot find the file",
        "syntaxerror",
        "missing the terminator",
        "unexpected token",
        "timed out",
        "deadline exceeded",
        "unrecognized option",
        "invalid option",
        "unexpected argument",
        "unknown flag",
        "is a directory",
        "i/o error",
        "input/output error",
        "os error",
        "failed to ",
    ];
    !REAL_ERROR_MARKERS.iter().any(|m| lo.contains(m))
}

/// Detects cross-shell quoting or tokenization syntax errors (PowerShell, Bash, Python, Node).
pub fn is_quoting_error_text(text: &str) -> bool {
    let lo = text.to_ascii_lowercase();
    lo.contains("syntaxerror:")
        || lo.contains("syntaxerror\n")
        || lo.contains("syntaxerror\r")
        || lo.ends_with("syntaxerror")
        || lo.contains("parsererror")
        || lo.contains("missing the terminator")
        || lo.contains("missing end of string")
        || lo.contains("missingendcurlybrace")
        || lo.contains("missingendparenthesis")
        || lo.contains("missingclosing")
        || lo.contains("eol while scanning string literal")
        || lo.contains("unterminated")
        || lo.contains("unexpected token")
        || lo.contains("quoting")
        || lo.contains("bad substitution")
        || lo.contains("not recognized as the name of a cmdlet")
}

fn contains_ascii_word(haystack: &str, word: &str) -> bool {
    let hb = haystack.as_bytes();
    let wb = word.len();
    let mut from = 0usize;
    while let Some(rel) = haystack[from..].find(word) {
        let idx = from + rel;
        let end = idx + wb;
        let before_ok = idx == 0 || !(hb[idx - 1].is_ascii_alphanumeric() || hb[idx - 1] == b'_');
        let after_ok = end == hb.len() || !(hb[end].is_ascii_alphanumeric() || hb[end] == b'_');
        if before_ok && after_ok {
            return true;
        }
        from = idx + 1;
    }
    false
}

/// Deterministic 16-class `PostToolUse` error taxonomy (`hook_denied`, `timeout`,
/// `rate_limit_quota`, `import`, `json_parse`, `quoting`, `patch`, `git_conflict`,
/// `auth_401_403`, `network_tls`, `permission`, `file_not_found`, `oom`, `syntax`,
/// `exit_nonzero`, `other`).
pub fn classify_post_tool_error(tool_name: &str, err: &str) -> &'static str {
    let lo = err.to_ascii_lowercase();
    if lo.contains("denied by pre-tool hook") || lo.contains("[ap-hook ") {
        return "hook_denied";
    }
    if lo.contains("timed out")
        || lo.contains("timeout")
        || lo.contains("deadline exceeded")
        || lo.contains("exceeded time limit")
        || lo.contains("etimedout")
        || lo.contains("esockettimedout")
    {
        return "timeout";
    }
    if lo.contains("http 429")
        || lo.contains("http/1.1 429")
        || lo.contains("http/2 429")
        || lo.contains("status 429")
        || lo.contains("status code 429")
        || lo.contains("429 too many requests")
        || lo.contains("too many requests")
        || lo.contains("rate limit")
        || lo.contains("rate_limit")
        || lo.contains("quota exceeded")
        || lo.contains("resource_exhausted")
        || lo.contains("retry-after")
    {
        return "rate_limit_quota";
    }
    if lo.contains("modulenotfounderror")
        || lo.contains("importerror")
        || lo.contains("no module named")
        || lo.contains("cannot find module")
        || lo.contains("err_module_not_found")
    {
        return "import";
    }
    if lo.contains("jsondecodeerror")
        || lo.contains("json.decoder")
        || lo.contains("unexpected end of json")
        || lo.contains("in json at position")
        || lo.contains("convertfrom-json")
        || lo.contains("serde_json")
        || lo.contains("invalid json")
        || lo.contains("failed to parse json")
        || lo.contains("malformed json")
        || lo.contains("eof while parsing")
        || lo.contains("expected value at line")
        || lo.contains("json parse")
    {
        return "json_parse";
    }
    if is_quoting_error_text(err) {
        return "quoting";
    }
    if tool_name == "edit_file"
        || lo.contains("target not found")
        || lo.contains("target text not found")
        || lo.contains("could not find target")
        || lo.contains("exact match")
        || lo.contains("failed to edit")
        || lo.contains("patch")
    {
        return "patch";
    }
    if lo.contains("merge conflict")
        || lo.contains("conflict (content)")
        || lo.contains("automatic merge failed")
        || lo.contains("fix conflicts and then commit")
        || lo.contains("unmerged paths")
        || lo.contains("could not apply")
        || lo.contains("rebase --abort")
        || lo.contains("both modified:")
        || lo.contains("cannot pull with rebase")
        || lo.contains("non-fast-forward")
        || lo.contains("failed to push some refs")
        || lo.contains("<<<<<<<")
    {
        return "git_conflict";
    }
    if lo.contains("http 401")
        || lo.contains("http 403")
        || lo.contains("http/1.1 401")
        || lo.contains("http/1.1 403")
        || lo.contains("http/2 401")
        || lo.contains("http/2 403")
        || lo.contains("status 401")
        || lo.contains("status 403")
        || lo.contains("status code 401")
        || lo.contains("status code 403")
        || lo.contains("401 unauthorized")
        || lo.contains("403 forbidden")
        || lo.contains("unauthorized")
        || lo.contains("forbidden")
        || lo.contains("authentication failed")
        || lo.contains("invalid token")
        || lo.contains("invalid api key")
        || lo.contains("bad credentials")
        || lo.contains("permission denied (publickey)")
        || lo.contains("could not read username")
        || lo.contains("access_denied")
    {
        return "auth_401_403";
    }
    if lo.contains("certificate verify failed")
        || lo.contains("self-signed certificate")
        || lo.contains("unable to get local issuer certificate")
        || lo.contains("sslerror")
        || lo.contains("ssl:")
        || lo.contains("tls:")
        || lo.contains("tls handshake")
        || lo.contains("schannel")
        || lo.contains("econnrefused")
        || lo.contains("econnreset")
        || contains_ascii_word(&lo, "enotfound")
        || lo.contains("ehostunreach")
        || lo.contains("enetunreach")
        || lo.contains("connection refused")
        || lo.contains("connection reset")
        || lo.contains("could not resolve host")
        || lo.contains("getaddrinfo")
        || lo.contains("name or service not known")
        || lo.contains("proxyconnect")
        || lo.contains("proxy error")
        || lo.contains("failed to connect")
        || lo.contains("network is unreachable")
        || lo.contains("socket hang up")
        || lo.contains("connectionerror")
        || lo.contains("urlopen error")
        || lo.contains("curl: (")
    {
        return "network_tls";
    }
    if lo.contains("permission denied")
        || lo.contains("access is denied")
        || lo.contains("operation not permitted")
        || contains_ascii_word(&lo, "eacces")
        || contains_ascii_word(&lo, "eperm")
        || lo.contains("os error 5")
        || lo.contains("os error 13")
        || lo.contains("read-only file system")
    {
        return "permission";
    }
    if lo.contains("no such file")
        || lo.contains("filenotfounderror")
        || lo.contains("enoent")
        || lo.contains("cannot find path")
        || lo.contains("cannot find the path")
        || lo.contains("cannot find the file")
        || lo.contains("the system cannot find the file")
        || lo.contains("the system cannot find the path")
        || lo.contains("could not find file")
        || lo.contains("can't open file")
        || lo.contains("can not open file")
        || lo.contains("os error 2")
        || lo.contains("os error 3")
        || lo.contains("itemnotfoundexception")
        || lo.contains("pathnotfound")
        || lo.contains("file not found")
        || lo.contains("file does not exist")
        || lo.contains("path does not exist")
        || lo.contains("does not exist")
        || lo.contains("is a directory")
    {
        return "file_not_found";
    }
    if lo.contains("out of memory")
        || lo.contains("cannot allocate memory")
        || lo.contains("oomkilled")
        || contains_ascii_word(&lo, "enomem")
        || (lo.contains("memory allocation") && lo.contains("failed"))
    {
        return "oom";
    }
    if lo.contains("error[e0")
        || lo.contains("error ts")
        || lo.contains("indentationerror")
        || lo.contains("taberror")
        || lo.contains("invalid syntax")
        || lo.contains("syntax error")
        || lo.contains("parse error")
        || lo.contains("parsing error")
        || lo.contains("unexpected eof")
        || lo.contains("unclosed delimiter")
        || lo.contains("mismatched closing delimiter")
        || lo.contains("cannot parse")
        || lo.contains("toml parse error")
        || lo.contains("scannererror")
        || lo.contains("could not compile")
        || lo.contains("compilation failed")
        || lo.contains("expected ';'")
    {
        return "syntax";
    }
    if lo.contains("exited with")
        || lo.contains("exit status")
        || lo.contains("exit code")
        || lo.contains("returned non-zero")
    {
        return "exit_nonzero";
    }
    "other"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_all_sixteen_error_classes() {
        assert_eq!(
            classify_post_tool_error("run_command", "denied by pre-tool hook: [ap-hook lease]"),
            "hook_denied"
        );
        assert_eq!(
            classify_post_tool_error("run_command", "request timed out after 30s"),
            "timeout"
        );
        assert_eq!(
            classify_post_tool_error(
                "run_command",
                "HTTP/2 429 Too Many Requests (Retry-After: 5)"
            ),
            "rate_limit_quota"
        );
        assert_eq!(
            classify_post_tool_error("run_command", "ModuleNotFoundError: No module named 'foo'"),
            "import"
        );
        assert_eq!(
            classify_post_tool_error(
                "run_command",
                "json.decoder.JSONDecodeError: Expecting value"
            ),
            "json_parse"
        );
        assert_eq!(
            classify_post_tool_error("run_command", "ParserError: missing the terminator"),
            "quoting"
        );
        assert_eq!(
            classify_post_tool_error("edit_file", "target text not found"),
            "patch"
        );
        assert_eq!(
            classify_post_tool_error(
                "run_command",
                "CONFLICT (content): Merge conflict in src/lib.rs"
            ),
            "git_conflict"
        );
        assert_eq!(
            classify_post_tool_error("run_command", "HTTP 401 Unauthorized: bad credentials"),
            "auth_401_403"
        );
        assert_eq!(
            classify_post_tool_error(
                "run_command",
                "git@github.com: Permission denied (publickey)."
            ),
            "auth_401_403"
        );
        assert_eq!(
            classify_post_tool_error("run_command", "curl: (7) Failed to connect: ECONNREFUSED"),
            "network_tls"
        );
        assert_eq!(
            classify_post_tool_error(
                "run_command",
                "open /etc/shadow: Permission denied (os error 13)"
            ),
            "permission"
        );
        assert_eq!(
            classify_post_tool_error(
                "run_command",
                "FileNotFoundError: No such file or directory"
            ),
            "file_not_found"
        );
        assert_eq!(
            classify_post_tool_error("run_command", "FATAL ERROR: JavaScript heap out of memory"),
            "oom"
        );
        assert_eq!(
            classify_post_tool_error(
                "run_command",
                "error[E0425]: cannot find value; could not compile"
            ),
            "syntax"
        );
        assert_eq!(
            classify_post_tool_error("run_command", "Command exited with exit code 2"),
            "exit_nonzero"
        );
        assert_eq!(
            classify_post_tool_error("run_command", "completely novel diagnostic text"),
            "other"
        );
    }

    #[test]
    fn benign_search_no_match_distinguishes_empty_matches_from_real_errors() {
        assert!(is_benign_search_no_match("rg needle src/", 1, ""));
        assert!(is_benign_search_no_match(
            "ap sieve run -- rg needle src/ | head -n 20",
            1,
            ""
        ));
        assert!(is_benign_search_no_match(
            "cd app && grep -rn foo . | sort | uniq",
            1,
            ""
        ));
        // Real error on exit 1 must NOT be suppressed
        assert!(!is_benign_search_no_match(
            "rg '(' src/",
            1,
            "error: invalid regex"
        ));
        // Non-1 exit codes are never benign search empty results
        assert!(!is_benign_search_no_match("rg needle src/", 2, ""));
        // Non-search commands are never benign
        assert!(!is_benign_search_no_match("cargo test", 1, ""));
        // Word boundary test: "notfound" inside another word must not trigger ENOTFOUND
        assert_eq!(
            classify_post_tool_error("run_command", "custom_enotfound_suffix"),
            "other"
        );
    }
}
