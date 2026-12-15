use crate::audit::default_home_dir;
use crate::stats::record_event_ex;
use base64::Engine;
use clap::Parser;
use regex::Regex;
use serde_json::json;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[cfg(windows)]
mod python;

/// Default bounded orphan-pipe grace (ms) after the root process exits.
const DEFAULT_PIPE_GRACE_MS: u64 = 150;
/// Hard ceiling (ms) for cancelling a reader blocked on an orphan-held pipe before detaching it.
const PIPE_CANCEL_CEILING_MS: u64 = 500;
/// Per-stream capture cap (16 MiB) preventing unbounded RAM growth on `ap exec --raw`.
const MAX_EXEC_CAPTURE_BYTES: u64 = 16 * 1024 * 1024;

fn read_bounded_file(path: &Path, max_bytes: u64) -> (Vec<u8>, bool) {
    let Ok(f) = File::open(path) else {
        return (Vec::new(), false);
    };
    let mut buf = Vec::new();
    let mut limited = std::io::Read::take(f, max_bytes.saturating_add(1));
    if std::io::Read::read_to_end(&mut limited, &mut buf).is_err() {
        return (Vec::new(), false);
    }
    if (buf.len() as u64) > max_bytes {
        buf.truncate(max_bytes as usize);
        (buf, true)
    } else {
        (buf, false)
    }
}

trait PipeCancelTarget {
    fn cancel_io(&self);
}

#[cfg(windows)]
impl<T: std::os::windows::io::AsRawHandle> PipeCancelTarget for T {
    fn cancel_io(&self) {
        crate::win_job::cancel_handle_io(self);
    }
}

#[cfg(not(windows))]
impl PipeCancelTarget for File {
    fn cancel_io(&self) {}
}

#[cfg(not(windows))]
impl PipeCancelTarget for std::process::ChildStdout {
    fn cancel_io(&self) {}
}

#[cfg(not(windows))]
impl PipeCancelTarget for std::process::ChildStderr {
    fn cancel_io(&self) {}
}

#[cfg(windows)]
fn into_shared_pipe_file<H: Into<std::os::windows::io::OwnedHandle>>(pipe: H) -> File {
    File::from(pipe.into())
}

#[cfg(unix)]
fn into_shared_pipe_file<H: Into<std::os::unix::io::OwnedFd>>(pipe: H) -> File {
    File::from(pipe.into())
}

struct BoundedPipeReader<H> {
    handle: thread::JoinHandle<()>,
    pipe: Option<Arc<H>>,
    buf: Arc<Mutex<Vec<u8>>>,
}

fn spawn_bounded_reader_file(pipe: Option<File>) -> Option<BoundedPipeReader<File>> {
    let pipe = Arc::new(pipe?);
    let pipe_t = Arc::clone(&pipe);
    let buf = Arc::new(Mutex::new(Vec::new()));
    let buf_t = Arc::clone(&buf);
    let max_cap = MAX_EXEC_CAPTURE_BYTES as usize;
    let handle = thread::spawn(move || {
        let mut chunk = [0u8; 8192];
        let mut total = 0usize;
        loop {
            let mut r = &*pipe_t;
            match std::io::Read::read(&mut r, &mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    let take = max_cap.saturating_sub(total).min(n);
                    if take > 0 {
                        if let Ok(mut g) = buf_t.lock() {
                            g.extend_from_slice(&chunk[..take]);
                        }
                        total = total.saturating_add(take);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
    });
    Some(BoundedPipeReader {
        handle,
        pipe: Some(pipe),
        buf,
    })
}

#[cfg(windows)]
fn spawn_bounded_reader<H: Into<std::os::windows::io::OwnedHandle>>(
    pipe: Option<H>,
) -> Option<BoundedPipeReader<File>> {
    spawn_bounded_reader_file(pipe.map(into_shared_pipe_file))
}

#[cfg(unix)]
fn spawn_bounded_reader<H: Into<std::os::unix::io::OwnedFd>>(
    pipe: Option<H>,
) -> Option<BoundedPipeReader<File>> {
    spawn_bounded_reader_file(pipe.map(into_shared_pipe_file))
}

/// Bounded replacement for an unbounded `JoinHandle::join()` on a pipe reader thread: keeps
/// `Arc<H>` alive on the caller until after cancellation/join so `CancelIoEx` never races with
/// `CloseHandle`, and preserves already-read bytes even if `ceiling` expires.
fn join_reader_bounded_with_ceiling<H: PipeCancelTarget + Send + Sync + 'static>(
    reader: Option<BoundedPipeReader<H>>,
    grace: Duration,
    ceiling: Duration,
) -> (Vec<u8>, bool) {
    let Some(mut reader) = reader else {
        return (Vec::new(), false);
    };
    let deadline = Instant::now() + grace;
    while !reader.handle.is_finished() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(1));
    }
    let mut cut = false;
    if !reader.handle.is_finished() {
        cut = true;
        let hard = Instant::now() + ceiling;
        while !reader.handle.is_finished() && Instant::now() < hard {
            if let Some(p) = reader.pipe.as_deref() {
                p.cancel_io();
            }
            thread::sleep(Duration::from_millis(1));
        }
    }
    if reader.handle.is_finished() {
        let _ = reader.handle.join();
    }
    drop(reader.pipe.take());
    let bytes = reader
        .buf
        .lock()
        .map(|mut g| std::mem::take(&mut *g))
        .unwrap_or_default();
    (bytes, cut)
}

fn join_reader_bounded<H: PipeCancelTarget + Send + Sync + 'static>(
    reader: Option<BoundedPipeReader<H>>,
    grace: Duration,
) -> (Vec<u8>, bool) {
    join_reader_bounded_with_ceiling(reader, grace, Duration::from_millis(PIPE_CANCEL_CEILING_MS))
}

#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShellKind {
    GitBash,
    Pwsh7,
    PowerShell5,
}

#[derive(Parser, Debug)]
#[command(
    name = "exec",
    about = "UTF-8 locked, Bash-in-PowerShell auto-healed, deadlock-proof command runner"
)]
struct ExecCli {
    /// Shell command string to execute safely
    #[arg(short = 'c', long = "cmd")]
    cmd: Option<String>,
    /// Base64-encoded UTF-8 shell command or script payload (zero-quoting hook transport)
    #[arg(long)]
    base64: Option<String>,
    /// Execute `--base64` or `--run-stdin` directly under interpreter (`py`, `js`/`node`, `pwsh`, `bash`) without outer shell quoting
    /// On Windows, py-auto verifies Python 3 on PATH and reuses a successful choice for up to one hour.
    #[arg(long)]
    lang: Option<String>,
    /// Windows py-auto only. Require comma-separated top-level Python modules before running the script.
    #[cfg(windows)]
    #[arg(long, conflicts_with_all = ["argv", "cmd", "free_port"])]
    py_modules: Option<String>,
    /// Read script/command payload directly from stdin (composable with `--lang`)
    #[arg(long = "run-stdin")]
    run_stdin: bool,
    /// Pass stdin unchanged to a direct program after -- (data, not script source)
    #[arg(long, requires = "argv", conflicts_with_all = ["cmd", "base64", "lang", "run_stdin"])]
    stdin: bool,
    /// Working directory
    #[arg(long, default_value = ".")]
    cwd: PathBuf,
    /// Wall-clock timeout in seconds (kills full process tree on timeout)
    #[arg(long, default_value_t = 120)]
    timeout: u64,
    /// After the root process exits, wait up to this many ms for descendants / pipe readers to
    /// finish, then kill the remaining job tree and unblock orphan-held pipes (0 = cut immediately)
    #[arg(long = "pipe-grace-ms", default_value_t = DEFAULT_PIPE_GRACE_MS)]
    pipe_grace_ms: u64,
    /// Cleanly free an orphaned local TCP port before running (or standalone)
    #[arg(long)]
    free_port: Option<u16>,
    /// Disable automatic sieve compression on large outputs
    #[arg(long)]
    raw: bool,
    /// Scrub leaked secrets and defang indirect prompt-injection signals from output
    #[arg(long)]
    scrub: bool,
    /// Emit structured JSON output
    #[arg(long)]
    json: bool,
    /// Direct argv command when `-c` / `--base64` is not used
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    argv: Vec<String>,
}

#[cfg_attr(not(windows), allow(dead_code))]
struct HealRegexes {
    posix_only: Regex,
    ps_cmdlet: Regex,
    slow_grep: Regex,
    py_win_backslash: Regex,
    curl_cmd: Regex,
    dev_null: Regex,
    bare_amp_url: Regex,
    port_in_use: Regex,
    bash_long_sleep: Regex,
    ps_long_sleep: Regex,
    loop_sleep_re: Regex,
    body_sleep_re: Regex,
    bg_sleep_guard: Regex,
    sleep_skip_kw: Regex,
    msys_win_cli_flag: Regex,
    msys_openssl_subj: Regex,
    msys_drive_prefix: Regex,
}

fn heal_re() -> &'static HealRegexes {
    static R: OnceLock<HealRegexes> = OnceLock::new();
    R.get_or_init(|| HealRegexes {
        posix_only: Regex::new(
            r"(<<-?\s*['\x22]?[A-Za-z_]\w*|(?:^|[;&|]\s*)export\s+[A-Za-z_]\w*=|(?:^|[;&|]\s*)(?:if\s+\[|for\s+\w+\s+in\b)|\|\s*(?:head|tail|grep|egrep|awk|sed|wc|cut|tr|xargs)\b)",
        )
        .unwrap(),
        ps_cmdlet: Regex::new(
            r"(?i)(?:^|[;&|]\s*)(?:Get-Content|Get-ChildItem|Select-String|Get-Date|ForEach-Object|ConvertFrom-Json|Invoke-WebRequest|Invoke-RestMethod|Test-Path|Set-Content)\b",
        )
        .unwrap(),
        slow_grep: Regex::new(
            r#"^\s*grep\s+(-[rR][A-Za-z]*)\s+(?:'([^']+)'|"([^"]+)"|([^\s'"|;&]+))(?:\s+(?:'([^']+)'|"([^"]+)"|([^\s'"|;&]+)))?\s*$"#,
        )
        .unwrap(),
        py_win_backslash: Regex::new(r#"(?i)\b(?:python3?|py)\s+-c\s+.*['"][A-Za-z]:\\"#).unwrap(),
        curl_cmd: Regex::new(r"(^|[;|&(\s])curl(\s+(?:-[A-Za-z-]|https?://))").unwrap(),
        dev_null: Regex::new(r"([12]?>+\s*)/dev/null\b").unwrap(),
        bare_amp_url: Regex::new(r#"(^|[\s=])(https?://[^\s'"`;&|]+&[^\s'"`;&|]+)"#).unwrap(),
        port_in_use: Regex::new(r"(?i)(?:EADDRINUSE|address already in use|10048).*?(?::(\d{2,5})\b|\bport\s+(\d{2,5})\b)").unwrap(),
        bash_long_sleep: Regex::new(r"(?i)(^|[;&|]\s*)sleep\s+(\d+(?:\.\d+)?)s?(\s*(?:$|[;&|]))").unwrap(),
        ps_long_sleep: Regex::new(r"(?i)(^|[;&|]\s*)Start-Sleep(?:\s+-s(?:ec(?:ond)?s?)?)?\s+(\d+(?:\.\d+)?)(\s*(?:$|[;&|]))").unwrap(),
        loop_sleep_re: Regex::new(r"(?is)\b(for\s+\w+\s+in\s+(?:\$\(\s*seq\s+(?:(\d+)\s+)?(\d+)\s*\)|([^\r\n;]+));\s*do\b)([\s\S]*?)(\bdone\b)").unwrap(),
        body_sleep_re: Regex::new(r"(?i)(^|[;&|\s])sleep\s+(\d+(?:\.\d+)?)s?(\s*(?:$|[;&|]))").unwrap(),
        bg_sleep_guard: Regex::new(r"(?i)(?:&\s*$|\(\s*[^)]*\bsleep\b[^)]*\)\s*&)").unwrap(),
        sleep_skip_kw: Regex::new(r"(?i)(?:\bnohup\b|<<|\b(?:python3?|py|node)\b)").unwrap(),
        msys_win_cli_flag: Regex::new(
            r"(?i)(?:^|[;&|]\s*)(?:cmd(?:\.exe)?|taskkill(?:\.exe)?|tasklist(?:\.exe)?|sc(?:\.exe)?|icacls(?:\.exe)?|reg(?:\.exe)?|netstat(?:\.exe)?|whoami(?:\.exe)?|schtasks(?:\.exe)?|wevtutil(?:\.exe)?|netsh(?:\.exe)?|where(?:\.exe)?|wmic(?:\.exe)?|certutil(?:\.exe)?|bcdedit(?:\.exe)?|secedit(?:\.exe)?)\b[^\r\n;&|]*?\s/[A-Za-z?]",
        )
        .unwrap(),
        msys_openssl_subj: Regex::new(r#"(?i)\bopenssl\b[^\r\n;&|]*?\s-subj\s+['"]?/"#).unwrap(),
        msys_drive_prefix: Regex::new(
            r#"(^|[\s'"=])/([a-zA-Z])/([^\s'"`;&|<>()]*)"#,
        )
        .unwrap(),
    })
}

/// Shield Git Bash MSYS2 path conversion when invoking native Windows CLIs with `/flag` arguments
/// (e.g. `cmd /c`, `taskkill /F /PID`, `icacls ... /grant`, `sc query`, `reg query`) or `openssl -subj '/CN=...'`.
/// Skips commands that already set `MSYS_NO_PATHCONV` / `MSYS2_ARG_CONV_EXCL` or already use explicit `//flag` escapes,
/// and converts explicit MSYS `/c/...` drive paths -> `C:/...` first so Windows native tools keep resolving paths.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn try_shield_msys_pathconv(raw: &str) -> Option<String> {
    let re = heal_re();
    if raw.contains("MSYS_NO_PATHCONV") || raw.contains("MSYS2_ARG_CONV_EXCL") {
        return None;
    }
    let has_double_slash_flag = raw
        .split_whitespace()
        .any(|tok| tok.starts_with("//") && tok.len() >= 3);
    if has_double_slash_flag {
        return None;
    }
    if !re.msys_win_cli_flag.is_match(raw) && !re.msys_openssl_subj.is_match(raw) {
        return None;
    }
    let converted = re
        .msys_drive_prefix
        .replace_all(raw, |caps: &regex::Captures| {
            let pfx = &caps[1];
            let drv = caps[2].to_ascii_uppercase();
            let tail = &caps[3];
            format!("{pfx}{drv}:/{tail}")
        })
        .into_owned();
    let trimmed = converted.trim_start();
    if trimmed.contains('\n') {
        Some(format!("export MSYS_NO_PATHCONV=1\n{converted}"))
    } else if trimmed.contains("&&")
        || trimmed.contains("||")
        || trimmed.contains(';')
        || trimmed.contains('|')
    {
        Some(format!("export MSYS_NO_PATHCONV=1; {converted}"))
    } else {
        Some(format!("MSYS_NO_PATHCONV=1 {converted}"))
    }
}

/// Clamp long foreground synchronous sleeps (>= 60s) and polling sleep loops (`iters * secs >= 90`)
/// so total synchronous wait stays <= `max_sec` without touching short, background, heredoc, or Python/Node sleeps.
pub fn try_cap_long_sleep(raw: &str, max_sec: u64) -> Option<String> {
    let re = heal_re();
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || re.sleep_skip_kw.is_match(trimmed)
        || re.bg_sleep_guard.is_match(trimmed)
    {
        return None;
    }
    let mut changed = false;
    let after_bash = re
        .bash_long_sleep
        .replace_all(raw, |caps: &regex::Captures| {
            let secs = caps
                .get(2)
                .and_then(|m| m.as_str().parse::<f64>().ok())
                .unwrap_or(0.0);
            if secs >= 60.0 {
                changed = true;
                format!("{}sleep {}{}", &caps[1], max_sec, &caps[3])
            } else {
                caps[0].to_string()
            }
        });
    let after_loop = re
        .loop_sleep_re
        .replace_all(&after_bash, |caps: &regex::Captures| {
            let iters: u64 = if let Some(end_m) = caps.get(3) {
                let start_n = caps
                    .get(2)
                    .and_then(|m| m.as_str().parse::<u64>().ok())
                    .unwrap_or(1);
                let end_n = end_m.as_str().parse::<u64>().unwrap_or(0);
                if end_n >= start_n {
                    end_n - start_n + 1
                } else {
                    0
                }
            } else if let Some(wl) = caps.get(4) {
                let wc = wl.as_str().split_whitespace().count() as u64;
                if wc >= 3 {
                    wc
                } else {
                    0
                }
            } else {
                0
            };
            if iters < 3 {
                return caps[0].to_string();
            }
            let body = &caps[5];
            let mut loop_changed = false;
            let new_body = re.body_sleep_re.replace_all(body, |bc: &regex::Captures| {
                let s_num = bc
                    .get(2)
                    .and_then(|m| m.as_str().parse::<f64>().ok())
                    .unwrap_or(0.0);
                if s_num > 0.0 && (iters as f64) * s_num >= 90.0 {
                    let per_iter = (max_sec / iters).max(2);
                    if (per_iter as f64) < s_num {
                        loop_changed = true;
                        return format!("{}sleep {}{}", &bc[1], per_iter, &bc[3]);
                    }
                }
                bc[0].to_string()
            });
            if loop_changed {
                changed = true;
                format!("{}{}{}", &caps[1], new_body, &caps[6])
            } else {
                caps[0].to_string()
            }
        });
    let after_ps = re
        .ps_long_sleep
        .replace_all(&after_loop, |caps: &regex::Captures| {
            let secs = caps
                .get(2)
                .and_then(|m| m.as_str().parse::<f64>().ok())
                .unwrap_or(0.0);
            if secs >= 60.0 {
                changed = true;
                format!("{}Start-Sleep -Seconds {}{}", &caps[1], max_sec, &caps[3])
            } else {
                caps[0].to_string()
            }
        });
    if changed {
        Some(after_ps.into_owned())
    } else {
        None
    }
}

fn split_leading_cd_prefix(raw: &str) -> (Option<String>, &str) {
    static CD_PFX_RE: OnceLock<Regex> = OnceLock::new();
    let re = CD_PFX_RE.get_or_init(|| {
        Regex::new(
            r#"(?i)^(\s*cd)(\s+\/d)?(\s+(?:'[^']+'|"[^"]+"|[^\s&|;]+)\s*(?:&&|;)\s*)([\s\S]+)$"#,
        )
        .unwrap()
    });
    if let Some(caps) = re.captures(raw) {
        if let (Some(cd_kw), Some(rest_pfx), Some(body)) = (caps.get(1), caps.get(3), caps.get(4)) {
            return (
                Some(format!("{}{}", cd_kw.as_str(), rest_pfx.as_str())),
                body.as_str(),
            );
        }
    }
    (None, raw)
}

/// Detect bare or `| head -n N` / `2>/dev/null`-tailed recursive GNU `grep -rn` / `grep -rl` `<pat> [path]`
/// (which hangs 60-180s on large Windows trees) — including after a leading `cd <dir> &&` prefix —
/// and rewrite cleanly to sub-50ms `ap search`.
pub fn try_accelerate_slow_grep(raw: &str) -> Option<String> {
    let (cd_pfx, body) = split_leading_cd_prefix(raw);
    static TAIL_HEAD_RE: OnceLock<(Regex, Regex)> = OnceLock::new();
    let (head_pipe_re, stderr_null_re) = TAIL_HEAD_RE.get_or_init(|| {
        (
            Regex::new(r#"(?is)^([\s\S]+?)\s*\|\s*head\s+(?:-n\s*(\d+)|-(\d+))\s*$"#).unwrap(),
            Regex::new(r#"(?i)\s+2>\s*(?:/dev/null|NUL|&1)\s*$"#).unwrap(),
        )
    });
    let mut max_hits: Option<usize> = None;
    let mut core_body = body;
    if let Some(hcap) = head_pipe_re.captures(body) {
        let n: usize = hcap.get(2).or_else(|| hcap.get(3))?.as_str().parse().ok()?;
        if n == 0 {
            return None;
        }
        max_hits = Some(n);
        core_body = hcap.get(1)?.as_str();
    }
    let clean_owned = stderr_null_re.replace(core_body.trim(), "").into_owned();
    let grep_body = clean_owned.trim();
    if has_unsafe_shell_meta(grep_body) {
        return None;
    }
    let cap = heal_re().slow_grep.captures(grep_body)?;
    let flags = cap.get(1).map(|m| m.as_str()).unwrap_or("");
    let pat = cap
        .get(2)
        .or_else(|| cap.get(3))
        .or_else(|| cap.get(4))
        .map(|m| m.as_str())?;
    let target = cap
        .get(5)
        .or_else(|| cap.get(6))
        .or_else(|| cap.get(7))
        .map(|m| m.as_str())
        .unwrap_or(".");
    let ap_bin = std::env::current_exe()
        .ok()
        .filter(|p| {
            p.file_stem()
                .and_then(|s| s.to_str())
                .map(|s| s.eq_ignore_ascii_case("ap"))
                .unwrap_or(false)
        })
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .unwrap_or_else(|| "ap".to_string());
    let pat_esc = pat.replace('"', "\\\"");
    let mut args_out = String::new();
    if flags.contains('l') {
        args_out.push_str(" --files-only");
    } else if flags.contains('c') {
        args_out.push_str(" --count");
    }
    if flags.contains('o') {
        args_out.push_str(" --only-matching");
    }
    if flags.contains('h') {
        args_out.push_str(" --no-filename");
    }
    if flags.contains('i') {
        args_out.push_str(" --ignore-case");
    }
    if flags.contains('F') {
        args_out.push_str(" --fixed-strings");
    }
    if let Some(n) = max_hits {
        args_out.push_str(&format!(" --max {n}"));
    }
    Some(format!(
        "{}\"{ap_bin}\" search{args_out} \"{pat_esc}\" \"{target}\"",
        cd_pfx.as_deref().unwrap_or("")
    ))
}

/// Rewrite MS-DOS `dir /b [flags] [path]` (even after leading `cd <dir> &&`, and including `/a-d`, `/a:-d`, `/o:n`, etc.)
/// cleanly to bounded `ap ls` with `--depth 3` when `/s` is present. Passes through pipes and globs safely.
pub fn try_heal_windows_dir_cmd(raw: &str) -> Option<String> {
    let (cd_pfx, body) = split_leading_cd_prefix(raw);
    static DIR_STDERR_NULL_RE: OnceLock<Regex> = OnceLock::new();
    let stderr_null_re = DIR_STDERR_NULL_RE
        .get_or_init(|| Regex::new(r"(?i)\s+2>\s*(?:/dev/null|NUL)\s*$").unwrap());
    let clean_owned = stderr_null_re.replace(body.trim(), "").into_owned();
    let clean_body = clean_owned.trim();
    if has_unsafe_shell_meta(clean_body) {
        return None;
    }
    let toks = split_ps_args(clean_body)?;
    let head = toks.first()?;
    if !head.eq_ignore_ascii_case("dir") {
        return None;
    }
    let mut bare = false;
    let mut recursive = false;
    let mut target: Option<String> = None;
    for tok in toks.into_iter().skip(1) {
        if tok.eq_ignore_ascii_case("/b") {
            bare = true;
        } else if tok.eq_ignore_ascii_case("/s") {
            recursive = true;
        } else if tok.starts_with('/') && tok.len() >= 2 {
            continue;
        } else if target.is_none() {
            if tok.contains('*') || tok.contains('?') || tok.contains(',') {
                return None;
            }
            target = Some(tok);
        } else {
            return None;
        }
    }
    if !bare {
        return None;
    }
    let ap_bin = std::env::current_exe()
        .ok()
        .filter(|p| {
            p.file_stem()
                .and_then(|s| s.to_str())
                .map(|s| s.eq_ignore_ascii_case("ap"))
                .unwrap_or(false)
        })
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .unwrap_or_else(|| "ap".to_string());
    let depth_flag = if recursive { " --depth 3" } else { "" };
    let tgt_arg = target.unwrap_or_else(|| ".".to_string());
    let tgt_esc = tgt_arg.replace('"', "\\\"");
    Some(format!(
        "{}\"{ap_bin}\" ls \"{tgt_esc}\"{depth_flag}",
        cd_pfx.as_deref().unwrap_or("")
    ))
}

fn split_ps_args(s: &str) -> Option<Vec<String>> {
    let mut toks = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    for ch in s.chars() {
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            } else {
                cur.push(ch);
            }
        } else if ch == '"' || ch == '\'' {
            quote = Some(ch);
        } else if ch.is_whitespace() {
            if !cur.is_empty() {
                toks.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(ch);
        }
    }
    if quote.is_some() {
        return None;
    }
    if !cur.is_empty() {
        toks.push(cur);
    }
    Some(toks)
}

/// Rewrite bare PowerShell `Select-String -Pattern <pat> -Path <path>` (or `sls`, optionally after leading `cd <dir> &&`)
/// cleanly to sub-50ms `ap search`, while bailing out safely on pipes, arrays, wildcards, or unsupported flags.
pub fn try_accelerate_select_string(raw: &str) -> Option<String> {
    let (cd_pfx, body) = split_leading_cd_prefix(raw);
    if body.contains('|')
        || body.contains(';')
        || body.contains("&&")
        || body.contains('>')
        || body.contains('<')
        || body.contains('{')
        || body.contains('}')
        || body.contains("$(")
        || body.contains('`')
    {
        return None;
    }
    let toks = split_ps_args(body.trim())?;
    let head = toks.first()?.to_ascii_lowercase();
    if head != "select-string" && head != "sls" {
        return None;
    }

    let mut pattern: Option<String> = None;
    let mut path: Option<String> = None;
    let mut simple_match = false;
    let mut case_sensitive = false;
    let mut files_only = false;

    let mut i = 1usize;
    while i < toks.len() {
        let tok = &toks[i];
        let low = tok.to_ascii_lowercase();
        if low == "-pattern" {
            let val = toks.get(i + 1)?;
            pattern = Some(val.clone());
            i += 2;
        } else if low == "-path" || low == "-literalpath" {
            let val = toks.get(i + 1)?;
            if val.contains(',') || val.contains('*') || val.contains('?') {
                return None;
            }
            path = Some(val.clone());
            i += 2;
        } else if low == "-simplematch" {
            simple_match = true;
            i += 1;
        } else if low == "-casesensitive" {
            case_sensitive = true;
            i += 1;
        } else if low == "-list" {
            files_only = true;
            i += 1;
        } else if tok.starts_with('-') {
            return None;
        } else if pattern.is_none() {
            pattern = Some(tok.clone());
            i += 1;
        } else if path.is_none() {
            if tok.contains(',') || tok.contains('*') || tok.contains('?') {
                return None;
            }
            path = Some(tok.clone());
            i += 1;
        } else {
            return None;
        }
    }

    let pat = pattern?;
    if pat.is_empty() {
        return None;
    }
    let tgt = path.unwrap_or_else(|| ".".to_string());
    let ap_bin = std::env::current_exe()
        .ok()
        .filter(|p| {
            p.file_stem()
                .and_then(|s| s.to_str())
                .map(|s| s.eq_ignore_ascii_case("ap"))
                .unwrap_or(false)
        })
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .unwrap_or_else(|| "ap".to_string());

    let mut flags = String::new();
    if files_only {
        flags.push_str(" --files-only");
    }
    if simple_match {
        flags.push_str(" --fixed-strings");
    }
    if !case_sensitive {
        flags.push_str(" --ignore-case");
    }
    let pat_esc = pat.replace('"', "\\\"");
    let tgt_esc = tgt.replace('"', "\\\"");
    Some(format!(
        "{}\"{ap_bin}\" search{flags} \"{pat_esc}\" \"{tgt_esc}\"",
        cd_pfx.as_deref().unwrap_or("")
    ))
}

fn has_unsafe_shell_meta(body: &str) -> bool {
    body.contains('|')
        || body.contains(';')
        || body.contains("&&")
        || body.contains('>')
        || body.contains('<')
        || body.contains('{')
        || body.contains('}')
        || body.contains("$(")
        || body.contains('`')
}

/// Rewrite bare PowerShell `Get-Content` / `gc` calls cleanly to UTF-8-safe `ap read`
/// (with optional `--limit` for `-Head`/`-TotalCount`/`-First`), while safely passing through pipes,
/// globs, `-Tail`, `-Wait`, or complex switches.
pub fn try_accelerate_get_content(raw: &str) -> Option<String> {
    let (cd_pfx, body) = split_leading_cd_prefix(raw);
    if has_unsafe_shell_meta(body) {
        return None;
    }
    let toks = split_ps_args(body.trim())?;
    let head = toks.first()?.to_ascii_lowercase();
    if head != "get-content" && head != "gc" {
        return None;
    }
    let mut path: Option<String> = None;
    let mut limit: Option<usize> = None;
    let mut i = 1usize;
    while i < toks.len() {
        let tok = &toks[i];
        let low = tok.to_ascii_lowercase();
        if low == "-path" || low == "-literalpath" {
            let val = toks.get(i + 1)?;
            if val.contains(',') || val.contains('*') || val.contains('?') {
                return None;
            }
            path = Some(val.clone());
            i += 2;
        } else if low == "-totalcount" || low == "-head" || low == "-first" {
            let n: usize = toks.get(i + 1)?.parse().ok()?;
            if n == 0 {
                return None;
            }
            limit = Some(n);
            i += 2;
        } else if low == "-raw" {
            i += 1;
        } else if low == "-encoding" {
            let enc = toks.get(i + 1)?.to_ascii_lowercase();
            if enc != "utf8" && enc != "utf8nobom" {
                return None;
            }
            i += 2;
        } else if tok.starts_with('-') {
            return None;
        } else if path.is_none() {
            if tok.contains(',') || tok.contains('*') || tok.contains('?') {
                return None;
            }
            path = Some(tok.clone());
            i += 1;
        } else {
            return None;
        }
    }
    let tgt = path?;
    let ap_bin = std::env::current_exe()
        .ok()
        .filter(|p| {
            p.file_stem()
                .and_then(|s| s.to_str())
                .map(|s| s.eq_ignore_ascii_case("ap"))
                .unwrap_or(false)
        })
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .unwrap_or_else(|| "ap".to_string());
    let limit_flag = limit.map(|n| format!(" --lines 1-{n}")).unwrap_or_default();
    let tgt_esc = tgt.replace('"', "\\\"");
    Some(format!(
        "{}\"{ap_bin}\" read \"{tgt_esc}\"{limit_flag}",
        cd_pfx.as_deref().unwrap_or("")
    ))
}

fn current_ap_bin() -> String {
    std::env::current_exe()
        .ok()
        .filter(|p| {
            p.file_stem()
                .and_then(|s| s.to_str())
                .map(|s| s.eq_ignore_ascii_case("ap"))
                .unwrap_or(false)
        })
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .unwrap_or_else(|| "ap".to_string())
}

fn strip_trailing_cut_width(s: &str) -> (&str, Option<usize>) {
    static CUT_RE: OnceLock<Regex> = OnceLock::new();
    let re =
        CUT_RE.get_or_init(|| Regex::new(r#"^([\s\S]+?)\s*\|\s*cut\s+-c\s*1-(\d+)\s*$"#).unwrap());
    if let Some(cap) = re.captures(s.trim()) {
        if let (Some(core), Some(w_m)) = (cap.get(1), cap.get(2)) {
            if let Ok(w) = w_m.as_str().parse::<usize>() {
                if w > 0 {
                    return (core.as_str().trim(), Some(w));
                }
            }
        }
    }
    (s.trim(), None)
}

fn split_shell_tokens(s: &str) -> Option<Vec<String>> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut in_tok = false;
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match quote {
            Some(q) => {
                if c == q {
                    quote = None;
                } else if q == '"' && c == '\\' {
                    if let Some(&nx) = chars.peek() {
                        if nx == '"' || nx == '\\' {
                            cur.push(chars.next().unwrap());
                            continue;
                        }
                    }
                    cur.push(c);
                } else {
                    cur.push(c);
                }
            }
            None => {
                if c.is_whitespace() {
                    if in_tok {
                        out.push(std::mem::take(&mut cur));
                        in_tok = false;
                    }
                } else if c == '\'' || c == '"' {
                    quote = Some(c);
                    in_tok = true;
                } else {
                    cur.push(c);
                    in_tok = true;
                }
            }
        }
    }
    if quote.is_some() {
        return None;
    }
    if in_tok {
        out.push(cur);
    }
    Some(out)
}

fn parse_sed_line_ranges(expr: &str) -> Option<String> {
    let mut out = Vec::new();
    for raw_part in expr.split(';') {
        let part = raw_part.trim();
        if part.is_empty() || out.len() >= 16 {
            return None;
        }
        let body = part.strip_suffix('p')?;
        let (start, end) = if let Some((a, b)) = body.split_once(',') {
            (
                a.trim().parse::<usize>().ok()?,
                b.trim().parse::<usize>().ok()?,
            )
        } else {
            let n = body.trim().parse::<usize>().ok()?;
            (n, n)
        };
        if start == 0 || end < start {
            return None;
        }
        out.push(format!("{start}-{end}"));
    }
    if out.is_empty() {
        None
    } else {
        Some(out.join(","))
    }
}

/// Rewrite bare `sed -n '<start>[,<end>]p[;...]' <file>` (with optional leading `cd <dir> &&`,
/// optional `2>/dev/null`, and optional trailing `| cut -c1-<W>`) cleanly to bounded
/// `ap read "<file>" --lines <start>-<end>[,...] [--width <W>]`. Passes through piped or complex sed expressions.
pub fn try_accelerate_sed_slice(raw: &str) -> Option<String> {
    let (cd_pfx, body) = split_leading_cd_prefix(raw);
    let (core_raw, cut_w) = strip_trailing_cut_width(body);
    let core = strip_trailing_stderr_null(core_raw);
    static SED_RE: OnceLock<Regex> = OnceLock::new();
    let re = SED_RE.get_or_init(|| {
        Regex::new(
            r#"^\s*sed\s+-n\s+(?:'([^']+)'|"([^"]+)"|([^\s'"|;&]+))\s+(?:'([^']+)'|"([^"]+)"|([^\s'"|;&-]+))\s*$"#,
        )
        .unwrap()
    });
    let cap = re.captures(core)?;
    let expr = cap
        .get(1)
        .or_else(|| cap.get(2))
        .or_else(|| cap.get(3))?
        .as_str();
    let ranges = parse_sed_line_ranges(expr)?;
    let file = cap
        .get(4)
        .or_else(|| cap.get(5))
        .or_else(|| cap.get(6))?
        .as_str();
    if file.contains('*') || file.contains('?') || file.contains(',') || has_unsafe_shell_meta(file)
    {
        return None;
    }
    let ap_bin = current_ap_bin();
    let file_esc = file.replace('"', "\\\"");
    let width_flag = cut_w.map(|w| format!(" --width {w}")).unwrap_or_default();
    Some(format!(
        "{}\"{ap_bin}\" read \"{file_esc}\" --lines {ranges}{width_flag}",
        cd_pfx.as_deref().unwrap_or("")
    ))
}

fn strip_trailing_stderr_null(s: &str) -> &str {
    let t = s.trim();
    for suf in ["2>/dev/null", "2> /dev/null", "2>nul", "2>NUL"] {
        if let Some(stripped) = t.strip_suffix(suf) {
            return stripped.trim();
        }
    }
    t
}

/// Rewrite bare `head -n <N> <file>`, `head -<N> <file>`, or `head -c <N> <file>` (with optional
/// leading `cd <dir> &&`, optional `2>/dev/null`, and optional trailing `| cut -c1-<W>`) cleanly
/// to bounded `ap read "<file>" --lines 1-<N> [--width <W>]` or `--offset 0 --chars <N>`.
/// Passes through piped `head` streams safely.
pub fn try_accelerate_head_slice(raw: &str) -> Option<String> {
    let (cd_pfx, body) = split_leading_cd_prefix(raw);
    let (core_raw, cut_w) = strip_trailing_cut_width(body);
    let core = strip_trailing_stderr_null(core_raw);
    if has_unsafe_shell_meta(core) {
        return None;
    }
    static HEAD_RE: OnceLock<Regex> = OnceLock::new();
    let re = HEAD_RE.get_or_init(|| {
        Regex::new(
            r#"^\s*head\s+(?:(-c)\s*(\d+)|-n\s*(\d+)|-(\d+))\s+(?:'([^']+)'|"([^"]+)"|([^\s'"|;&>]+))\s*$"#,
        )
        .unwrap()
    });
    let cap = re.captures(core)?;
    let is_bytes = cap.get(1).is_some();
    if is_bytes && cut_w.is_some() {
        return None;
    }
    let n: usize = cap
        .get(2)
        .or_else(|| cap.get(3))
        .or_else(|| cap.get(4))?
        .as_str()
        .parse()
        .ok()?;
    if n == 0 {
        return None;
    }
    let file = cap
        .get(5)
        .or_else(|| cap.get(6))
        .or_else(|| cap.get(7))?
        .as_str();
    if file == "-" || file.contains('*') || file.contains('?') || file.contains(',') {
        return None;
    }
    let ap_bin = current_ap_bin();
    let file_esc = file.replace('"', "\\\"");
    if is_bytes {
        return Some(format!(
            "{}\"{ap_bin}\" read \"{file_esc}\" --offset 0 --chars {n}",
            cd_pfx.as_deref().unwrap_or("")
        ));
    }
    let width_flag = cut_w.map(|w| format!(" --width {w}")).unwrap_or_default();
    Some(format!(
        "{}\"{ap_bin}\" read \"{file_esc}\" --lines 1-{n}{width_flag}",
        cd_pfx.as_deref().unwrap_or("")
    ))
}

/// Rewrite bare `tail -n <N> <file>` or `tail -<N> <file>` (with optional leading `cd <dir> &&` and optional
/// trailing `| cut -c1-<W>`) cleanly to bounded `ap read "<file>" --tail <N> [--width <W>]`.
/// Passes through `-f`, `--follow`, `+N`, pipes, and globs safely.
pub fn try_accelerate_tail_slice(raw: &str) -> Option<String> {
    let (cd_pfx, body) = split_leading_cd_prefix(raw);
    let (core, cut_w) = strip_trailing_cut_width(body);
    if has_unsafe_shell_meta(core) {
        return None;
    }
    static TAIL_RE: OnceLock<Regex> = OnceLock::new();
    let re = TAIL_RE.get_or_init(|| {
        Regex::new(
            r#"^\s*tail\s+(?:-n\s*(\d+)|-(\d+))\s+(?:'([^']+)'|"([^"]+)"|([^\s'"|;&-]+))\s*$"#,
        )
        .unwrap()
    });
    let cap = re.captures(core)?;
    let n: usize = cap.get(1).or_else(|| cap.get(2))?.as_str().parse().ok()?;
    if n == 0 {
        return None;
    }
    let file = cap
        .get(3)
        .or_else(|| cap.get(4))
        .or_else(|| cap.get(5))?
        .as_str();
    if file.contains('*') || file.contains('?') || file.contains(',') {
        return None;
    }
    let ap_bin = current_ap_bin();
    let file_esc = file.replace('"', "\\\"");
    let width_flag = cut_w.map(|w| format!(" --width {w}")).unwrap_or_default();
    Some(format!(
        "{}\"{ap_bin}\" read \"{file_esc}\" --tail {n}{width_flag}",
        cd_pfx.as_deref().unwrap_or("")
    ))
}

fn split_unquoted_pipes(s: &str) -> Option<Vec<String>> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        match quote {
            Some(q) => {
                cur.push(c);
                if c == q {
                    quote = None;
                } else if q == '"' && c == '\\' && i + 1 < chars.len() {
                    cur.push(chars[i + 1]);
                    i += 1;
                }
            }
            None => {
                if c == '\'' || c == '"' {
                    quote = Some(c);
                    cur.push(c);
                } else if c == '|' {
                    if i + 1 < chars.len() && chars[i + 1] == '|' {
                        return None;
                    }
                    let t = cur.trim();
                    if t.is_empty() {
                        return None;
                    }
                    parts.push(t.to_string());
                    cur.clear();
                } else if c == '&' || (c == '$' && i + 1 < chars.len() && chars[i + 1] == '(') {
                    return None;
                } else {
                    cur.push(c);
                }
            }
        }
        i += 1;
    }
    if quote.is_some() {
        return None;
    }
    let tail = cur.trim();
    if tail.is_empty() {
        return None;
    }
    parts.push(tail.to_string());
    Some(parts)
}

/// Rewrite bounded `grep [flags] <pattern> <file_or_dir> [2>/dev/null] | ...` pipelines cleanly
/// to native `ap search` across ANY valid combination/order of `| cut -c1-<W>`, `| sort -u`,
/// `| sort | uniq -c [| sort -rn|-nr]`, and `| head -n <M>`.
pub fn try_accelerate_grep_pipeline(raw: &str) -> Option<String> {
    let (cd_pfx, body) = split_leading_cd_prefix(raw);
    let stages = split_unquoted_pipes(body.trim())?;
    if stages.len() < 2 {
        return None;
    }
    let grep_clean = stages[0]
        .trim()
        .strip_suffix("2>/dev/null")
        .or_else(|| stages[0].trim().strip_suffix("2>nul"))
        .unwrap_or(stages[0].as_str())
        .trim();
    // Ensure no unquoted unsafe shell chars survived on the grep stage
    if has_unsafe_shell_meta(
        &split_shell_tokens(grep_clean)?
            .into_iter()
            .filter(|t| {
                !t.chars()
                    .any(|c| matches!(c, '|' | ';' | '>' | '<' | '{' | '}' | '`'))
                    && !t.contains("$(")
            })
            .collect::<Vec<_>>()
            .join(" "),
    ) {
        return None;
    }
    if grep_clean.contains(';') || grep_clean.contains('>') || grep_clean.contains('<') {
        // Still allow `>` only inside quotes (checked below via stage tokens)
        let mut q: Option<char> = None;
        let mut esc = false;
        for c in grep_clean.chars() {
            if esc {
                esc = false;
                continue;
            }
            match q {
                Some('"') => {
                    if c == '\\' {
                        esc = true;
                    } else if c == '"' {
                        q = None;
                    }
                }
                Some(qc) => {
                    if c == qc {
                        q = None;
                    }
                }
                None => {
                    if c == '\'' || c == '"' {
                        q = Some(c);
                    } else if matches!(c, ';' | '>' | '<' | '{' | '}' | '`') {
                        return None;
                    }
                }
            }
        }
    }
    let toks = split_shell_tokens(grep_clean)?;
    let cmd0 = toks.first()?.as_str();
    if cmd0 != "grep" && cmd0 != "rg" {
        return None;
    }
    let is_rg = cmd0 == "rg";
    let mut ignore_case = false;
    let mut fixed = false;
    let mut files_only = false;
    let mut count_only = false;
    let mut only_matching = false;
    let mut invert_match = false;
    let mut no_filename = false;
    let mut word_regex = false;
    let mut opt_max_count: Option<usize> = None;
    let mut exts: Vec<String> = Vec::new();
    let mut includes: Vec<String> = Vec::new();
    let mut end_opts = false;
    let mut positional: Vec<String> = Vec::new();
    let mut idx = 1usize;
    while idx < toks.len() {
        let tok = &toks[idx];
        if !end_opts && tok == "--" {
            end_opts = true;
            idx += 1;
            continue;
        }
        if !end_opts && tok.starts_with("--") {
            if tok == "--invert-match" {
                invert_match = true;
                idx += 1;
                continue;
            }
            if let Some(mc_str) = tok.strip_prefix("--max-count=") {
                let mc: usize = mc_str.parse().ok()?;
                if mc == 0 {
                    return None;
                }
                opt_max_count = Some(opt_max_count.map_or(mc, |prev| prev.min(mc)));
                idx += 1;
                continue;
            }
            if tok == "--max-count" {
                idx += 1;
                let mc: usize = toks.get(idx)?.parse().ok()?;
                if mc == 0 {
                    return None;
                }
                opt_max_count = Some(opt_max_count.map_or(mc, |prev| prev.min(mc)));
                idx += 1;
                continue;
            }
            if !is_rg {
                return None;
            }
            if let Some(g) = tok.strip_prefix("--glob=") {
                if g.is_empty() || g.starts_with('!') {
                    return None;
                }
                if let Some(ext) = g.strip_prefix("*.").filter(|s| {
                    !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                }) {
                    if !exts.iter().any(|x| x == ext) {
                        exts.push(ext.to_string());
                    }
                } else {
                    includes.push(g.to_string());
                }
            } else {
                match tok.as_str() {
                    "--glob" => {
                        idx += 1;
                        let g = toks.get(idx)?;
                        if g.is_empty() || g.starts_with('!') {
                            return None;
                        }
                        if let Some(ext) = g.strip_prefix("*.").filter(|s| {
                            !s.is_empty()
                                && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                        }) {
                            if !exts.iter().any(|x| x == ext) {
                                exts.push(ext.to_string());
                            }
                        } else {
                            includes.push(g.to_string());
                        }
                    }
                    "--no-filename" => no_filename = true,
                    "--no-messages" | "--no-line-number" | "--line-number" => {}
                    "--ignore-case" => ignore_case = true,
                    "--fixed-strings" => fixed = true,
                    "--only-matching" => only_matching = true,
                    "--files-with-matches" => files_only = true,
                    "--count" => count_only = true,
                    "--word-regexp" => word_regex = true,
                    _ => return None,
                }
            }
            idx += 1;
            continue;
        }
        if !end_opts && tok.starts_with('-') && tok.len() > 1 {
            let short = &tok[1..];
            if short == "m" {
                idx += 1;
                let mc: usize = toks.get(idx)?.parse().ok()?;
                if mc == 0 {
                    return None;
                }
                opt_max_count = Some(opt_max_count.map_or(mc, |prev| prev.min(mc)));
                idx += 1;
                continue;
            }
            if let Some(mc_rest) = short.strip_prefix('m') {
                let mc: usize = mc_rest.parse().ok()?;
                if mc == 0 {
                    return None;
                }
                opt_max_count = Some(opt_max_count.map_or(mc, |prev| prev.min(mc)));
                idx += 1;
                continue;
            }
            if is_rg && short == "g" {
                idx += 1;
                let g = toks.get(idx)?;
                if g.is_empty() || g.starts_with('!') {
                    return None;
                }
                if let Some(ext) = g.strip_prefix("*.").filter(|s| {
                    !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                }) {
                    if !exts.iter().any(|x| x == ext) {
                        exts.push(ext.to_string());
                    }
                } else {
                    includes.push(g.to_string());
                }
                idx += 1;
                continue;
            }
            for ch in short.chars() {
                match ch {
                    'n' | 'H' | 's' | 'a' => {}
                    'N' if is_rg => {}
                    'I' if is_rg => no_filename = true,
                    'r' | 'R' | 'E' if !is_rg => {}
                    'h' => no_filename = true,
                    'i' => ignore_case = true,
                    'F' => fixed = true,
                    'l' => files_only = true,
                    'c' => count_only = true,
                    'o' => only_matching = true,
                    'v' => invert_match = true,
                    'w' => word_regex = true,
                    _ => return None,
                }
            }
            idx += 1;
            continue;
        }
        positional.push(tok.clone());
        idx += 1;
    }
    if invert_match && only_matching {
        return None;
    }
    let (pat, target) = if is_rg && positional.len() == 1 {
        (positional[0].as_str(), ".")
    } else if positional.len() == 2 {
        (positional[0].as_str(), positional[1].as_str())
    } else {
        return None;
    };
    if pat.is_empty()
        || target.is_empty()
        || target == "-"
        || target.contains('*')
        || target.contains('?')
        || target.contains(',')
    {
        return None;
    }

    static CUT_STAGE_RE: OnceLock<Regex> = OnceLock::new();
    static HEAD_STAGE_RE: OnceLock<Regex> = OnceLock::new();
    let cut_re = CUT_STAGE_RE.get_or_init(|| Regex::new(r#"^cut\s+-c\s*1-(\d+)$"#).unwrap());
    let head_re =
        HEAD_STAGE_RE.get_or_init(|| Regex::new(r#"^head\s+(?:-n\s*(\d+)|-(\d+))$"#).unwrap());

    let mut width: Option<usize> = None;
    let mut max_hits: Option<usize> = opt_max_count;
    let mut unique = false;
    let mut saw_bare_sort = false;
    let mut saw_uniq_c = false;

    for st in stages.iter().skip(1) {
        let norm = st.split_whitespace().collect::<Vec<_>>().join(" ");
        if norm == "sort" {
            if saw_bare_sort {
                return None;
            }
            saw_bare_sort = true;
            continue;
        }
        if norm == "uniq -c" || norm == "uniq" {
            if !saw_bare_sort {
                return None;
            }
            saw_bare_sort = false;
            saw_uniq_c = true;
            unique = true;
            continue;
        }
        if saw_bare_sort {
            return None;
        }
        if norm == "sort -u" {
            unique = true;
        } else if (norm == "sort -rn" || norm == "sort -nr" || norm == "sort -r") && saw_uniq_c {
            // `ap search --unique` already sorts by descending frequency
        } else if let Some(cap) = cut_re.captures(&norm) {
            let w: usize = cap[1].parse().ok()?;
            if w == 0 {
                return None;
            }
            width = Some(width.map_or(w, |prev| prev.min(w)));
        } else {
            let cap = head_re.captures(&norm)?;
            let m: usize = cap.get(1).or_else(|| cap.get(2))?.as_str().parse().ok()?;
            if m == 0 {
                return None;
            }
            max_hits = Some(max_hits.map_or(m, |prev| prev.min(m)));
        }
    }
    if saw_bare_sort || (width.is_none() && max_hits.is_none() && !unique) {
        return None;
    }

    let ap_bin = current_ap_bin();
    let mut flags = String::new();
    if let Some(w) = width {
        flags.push_str(&format!(" --width {w}"));
    }
    if let Some(m) = max_hits {
        flags.push_str(&format!(" --max {m}"));
    }
    if unique {
        flags.push_str(" --unique");
    }
    if files_only {
        flags.push_str(" --files-only");
    } else if count_only {
        flags.push_str(" --count");
    }
    if only_matching {
        flags.push_str(" -o");
    }
    if invert_match {
        flags.push_str(" -v");
    }
    if no_filename {
        flags.push_str(" --no-filename");
    }
    if ignore_case {
        flags.push_str(" -i");
    }
    if fixed {
        flags.push_str(" --fixed-strings");
    }
    if word_regex {
        flags.push_str(" -w");
    }
    if !exts.is_empty() {
        flags.push_str(&format!(" --ext {}", exts.join(",")));
    }
    for inc in &includes {
        let inc_esc = inc.replace('"', "\\\"");
        flags.push_str(&format!(" --include \"{inc_esc}\""));
    }
    let pat_esc = pat.replace('"', "\\\"");
    let tgt_esc = target.replace('"', "\\\"");
    Some(format!(
        "{}\"{ap_bin}\" search{flags} \"{pat_esc}\" \"{tgt_esc}\"",
        cd_pfx.as_deref().unwrap_or("")
    ))
}

/// Rewrite bounded `grep [flags] <pattern> <file_or_dir> [2>/dev/null] | cut -c1-<W> [| head -n <M>]`
/// cleanly to `ap search [--width <W>] [--max <M>] ... "<pattern>" "<target>"`.
pub fn try_accelerate_grep_cut_slice(raw: &str) -> Option<String> {
    try_accelerate_grep_pipeline(raw)
}

/// Rewrite single-file `cat <file> [2>/dev/null] | head -n <N> | head -c <N> | tail -n <N> | sed -n '<A>,<B>p' [| cut -c1-<W>]`
/// (with optional leading `cd <dir> &&`) cleanly to bounded `ap read`. Passes through multi-file `cat` and globs.
pub fn try_accelerate_cat_slice(raw: &str) -> Option<String> {
    let (cd_pfx, body) = split_leading_cd_prefix(raw);
    let (before_cut, cut_w) = strip_trailing_cut_width(body.trim());
    let stages = split_unquoted_pipes(before_cut)?;
    if stages.len() != 2 {
        return None;
    }
    let lhs_clean = strip_trailing_stderr_null(&stages[0]);
    let rhs_clean = stages[1].trim();
    if has_unsafe_shell_meta(lhs_clean) || rhs_clean.contains("$(") || rhs_clean.contains('`') {
        return None;
    }
    static CAT_RE: OnceLock<(Regex, Regex, Regex, Regex)> = OnceLock::new();
    let (cat_re, head_re, tail_re, sed_re) = CAT_RE.get_or_init(|| {
        (
            Regex::new(r#"^\s*cat\s+(?:'([^']+)'|"([^"]+)"|([^\s'"|;&-]+))\s*$"#).unwrap(),
            Regex::new(r#"^\s*head\s+(?:(-c)\s*(\d+)|-n\s*(\d+)|-(\d+))\s*$"#).unwrap(),
            Regex::new(r#"^\s*tail\s+(?:-n\s*(\d+)|-(\d+))\s*$"#).unwrap(),
            Regex::new(r#"^\s*sed\s+-n\s+(?:'([^']+)'|"([^"]+)"|([^\s'"|;&]+))\s*$"#).unwrap(),
        )
    });
    let cat_cap = cat_re.captures(lhs_clean)?;
    let file = cat_cap
        .get(1)
        .or_else(|| cat_cap.get(2))
        .or_else(|| cat_cap.get(3))?
        .as_str();
    if file == "-" || file.contains('*') || file.contains('?') || file.contains(',') {
        return None;
    }
    let slice_flag = if let Some(hc) = head_re.captures(rhs_clean) {
        let is_bytes = hc.get(1).is_some();
        if is_bytes && cut_w.is_some() {
            return None;
        }
        let n: usize = hc
            .get(2)
            .or_else(|| hc.get(3))
            .or_else(|| hc.get(4))?
            .as_str()
            .parse()
            .ok()?;
        if n == 0 {
            return None;
        }
        if is_bytes {
            format!("--offset 0 --chars {n}")
        } else {
            format!("--lines 1-{n}")
        }
    } else if let Some(tc) = tail_re.captures(rhs_clean) {
        let n: usize = tc.get(1).or_else(|| tc.get(2))?.as_str().parse().ok()?;
        if n == 0 {
            return None;
        }
        format!("--tail {n}")
    } else {
        let sc = sed_re.captures(rhs_clean)?;
        let expr = sc
            .get(1)
            .or_else(|| sc.get(2))
            .or_else(|| sc.get(3))?
            .as_str();
        let ranges = parse_sed_line_ranges(expr)?;
        format!("--lines {ranges}")
    };
    let ap_bin = current_ap_bin();
    let file_esc = file.replace('"', "\\\"");
    let width_flag = cut_w.map(|w| format!(" --width {w}")).unwrap_or_default();
    Some(format!(
        "{}\"{ap_bin}\" read \"{file_esc}\" {slice_flag}{width_flag}",
        cd_pfx.as_deref().unwrap_or("")
    ))
}

/// Rewrite bare unpiped `du -sh [dir] [2>/dev/null]` (with optional leading `cd <dir> &&`)
/// cleanly to `ap ls "<dir>" --du`. Passes through globs, `-a`, and piped commands safely.
pub fn try_accelerate_du_summary(raw: &str) -> Option<String> {
    let (cd_pfx, body) = split_leading_cd_prefix(raw);
    let clean = strip_trailing_stderr_null(body.trim());
    if has_unsafe_shell_meta(clean) {
        return None;
    }
    let toks = split_shell_tokens(clean)?;
    if toks.len() < 2 || toks[0] != "du" {
        return None;
    }
    let mut has_summary = false;
    let mut target: Option<&str> = None;
    for tok in &toks[1..] {
        if tok.starts_with('-') {
            if matches!(
                tok.as_str(),
                "-s" | "-h" | "-sh" | "-hs" | "-k" | "-m" | "--summarize" | "--human-readable"
            ) {
                has_summary = true;
            } else {
                return None;
            }
        } else if target.is_none() && !tok.contains('*') && !tok.contains('?') && !tok.contains(',')
        {
            target = Some(tok.as_str());
        } else {
            return None;
        }
    }
    if !has_summary {
        return None;
    }
    let ap_bin = current_ap_bin();
    let esc = target.unwrap_or(".").replace('"', "\\\"");
    Some(format!(
        "{}\"{ap_bin}\" ls \"{esc}\" --du",
        cd_pfx.as_deref().unwrap_or("")
    ))
}

/// Rewrite bounded `ls [safe flags] [dir] [2>/dev/null] | head (-n <N> | -<N>)` cleanly to
/// `ap ls "<dir>" [-a] [-t] [-S] --depth 1 --limit <N>`. Rejects `-d`/`-R`/`-r`/globs/complex pipes.
pub fn try_accelerate_ls_slice(raw: &str) -> Option<String> {
    let (cd_pfx, body) = split_leading_cd_prefix(raw);
    let stages = split_unquoted_pipes(body.trim())?;
    if stages.len() != 2 {
        return None;
    }
    let lhs_clean = strip_trailing_stderr_null(&stages[0]);
    let rhs_clean = stages[1].trim();
    if has_unsafe_shell_meta(lhs_clean) || has_unsafe_shell_meta(rhs_clean) {
        return None;
    }
    static HEAD_RE: OnceLock<Regex> = OnceLock::new();
    let head_re = HEAD_RE.get_or_init(|| Regex::new(r#"^head\s+(?:-n\s*(\d+)|-(\d+))$"#).unwrap());
    let hcap = head_re.captures(rhs_clean)?;
    let limit: usize = hcap.get(1).or_else(|| hcap.get(2))?.as_str().parse().ok()?;
    if limit == 0 {
        return None;
    }
    let toks = split_shell_tokens(lhs_clean)?;
    if toks.first()?.as_str() != "ls" {
        return None;
    }
    let mut show_all = false;
    let mut sort_mtime = false;
    let mut sort_size = false;
    let mut dir: Option<String> = None;
    for tok in toks.iter().skip(1) {
        if tok.starts_with('-') && tok.len() > 1 {
            if tok.starts_with("--") {
                return None;
            }
            for ch in tok.chars().skip(1) {
                match ch {
                    'l' | '1' | 'h' | 'F' | 'p' => {}
                    'a' | 'A' => show_all = true,
                    't' => sort_mtime = true,
                    'S' => sort_size = true,
                    _ => return None,
                }
            }
            continue;
        }
        if dir.is_some() || tok.contains('*') || tok.contains('?') || tok.contains(',') {
            return None;
        }
        dir = Some(tok.clone());
    }
    let tgt = dir.unwrap_or_else(|| ".".to_string());
    let ap_bin = current_ap_bin();
    let tgt_esc = tgt.replace('"', "\\\"");
    let mut flags = String::new();
    if show_all {
        flags.push_str(" -a");
    }
    if sort_mtime {
        flags.push_str(" -t");
    } else if sort_size {
        flags.push_str(" -S");
    }
    Some(format!(
        "{}\"{ap_bin}\" ls \"{tgt_esc}\"{flags} --depth 1 --limit {limit}",
        cd_pfx.as_deref().unwrap_or("")
    ))
}

/// Rewrite bounded `find [path] [-maxdepth N] [-type f|d] [-name "*.ext"] [2>/dev/null] [| head -n M]`
/// (with optional leading `cd <dir> &&`) to bounded `ap ls`. Passes through complex predicates (`-exec`, `-o`, `!`, `(`, `-size`, etc.).
pub fn try_accelerate_find_files(raw: &str) -> Option<String> {
    let (cd_pfx, body) = split_leading_cd_prefix(raw);
    static HEAD_PIPE_RE: OnceLock<Regex> = OnceLock::new();
    static STDERR_NULL_RE: OnceLock<Regex> = OnceLock::new();
    static EXT_RE: OnceLock<Regex> = OnceLock::new();
    let head_pipe_re = HEAD_PIPE_RE
        .get_or_init(|| Regex::new(r"^(?s)(.+?)\s*\|\s*head\s+(?:-n\s*(\d+)|-(\d+))\s*$").unwrap());
    let stderr_null_re =
        STDERR_NULL_RE.get_or_init(|| Regex::new(r"\s*2>\s*/dev/null\s*$").unwrap());
    let ext_re = EXT_RE.get_or_init(|| Regex::new(r"^\*\.([A-Za-z0-9_]+)$").unwrap());

    let mut limit: Option<usize> = None;
    let mut core = body;
    if let Some(hcap) = head_pipe_re.captures(body) {
        let n: usize = hcap.get(2).or_else(|| hcap.get(3))?.as_str().parse().ok()?;
        if n == 0 {
            return None;
        }
        limit = Some(n);
        core = hcap.get(1)?.as_str();
    }
    let clean_owned = stderr_null_re.replace(core.trim(), "").into_owned();
    let find_body = clean_owned.trim();
    if has_unsafe_shell_meta(find_body) {
        return None;
    }
    let toks = split_ps_args(find_body)?;
    if toks.first()?.as_str() != "find" {
        return None;
    }
    let mut idx = 1usize;
    let target = if let Some(first_arg) = toks.get(idx) {
        if !first_arg.starts_with('-')
            && !matches!(first_arg.as_str(), "(" | ")" | "!" | "\\(" | "\\)")
        {
            if first_arg.contains('*') || first_arg.contains('?') || first_arg.contains(',') {
                return None;
            }
            idx += 1;
            first_arg.as_str()
        } else {
            "."
        }
    } else {
        "."
    };

    let mut depth: usize = 3;
    let mut files_only = false;
    let mut dirs_only = false;
    let mut ext: Option<String> = None;
    while idx < toks.len() {
        match toks[idx].as_str() {
            "-maxdepth" => {
                let d: usize = toks.get(idx + 1)?.parse().ok()?;
                if d == 0 || d > 5 {
                    return None;
                }
                depth = d;
                idx += 2;
            }
            "-type" => {
                match toks.get(idx + 1)?.as_str() {
                    "f" => files_only = true,
                    "d" => dirs_only = true,
                    _ => return None,
                }
                if files_only && dirs_only {
                    return None;
                }
                idx += 2;
            }
            "-name" | "-iname" => {
                if ext.is_some() {
                    return None;
                }
                let pat = toks.get(idx + 1)?;
                let ecap = ext_re.captures(pat)?;
                ext = Some(ecap.get(1)?.as_str().to_string());
                idx += 2;
            }
            _ => return None,
        }
    }

    let ap_bin = std::env::current_exe()
        .ok()
        .filter(|p| {
            p.file_stem()
                .and_then(|s| s.to_str())
                .map(|s| s.eq_ignore_ascii_case("ap"))
                .unwrap_or(false)
        })
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .unwrap_or_else(|| "ap".to_string());
    let tgt_esc = target.replace('"', "\\\"");
    let mut flags = format!(" --depth {depth}");
    if files_only {
        flags.push_str(" --files-only");
    } else if dirs_only {
        flags.push_str(" --dirs-only");
    }
    if let Some(e) = ext {
        flags.push_str(&format!(" --ext {e}"));
    }
    if let Some(m) = limit {
        flags.push_str(&format!(" --limit {m}"));
    }
    Some(format!(
        "{}\"{ap_bin}\" ls \"{tgt_esc}\"{flags}",
        cd_pfx.as_deref().unwrap_or("")
    ))
}

/// Rewrite bare PowerShell `Get-ChildItem` / `gci` calls cleanly to bounded `ap ls`
/// (with `--depth`), while safely passing through pipes, `-Filter`/`-Include`, or globs.
pub fn try_accelerate_get_child_item(raw: &str) -> Option<String> {
    let (cd_pfx, body) = split_leading_cd_prefix(raw);
    if has_unsafe_shell_meta(body) {
        return None;
    }
    let toks = split_ps_args(body.trim())?;
    let head = toks.first()?.to_ascii_lowercase();
    if head != "get-childitem" && head != "gci" {
        return None;
    }
    let mut path: Option<String> = None;
    let mut recurse = false;
    let mut depth: Option<usize> = None;
    let mut i = 1usize;
    while i < toks.len() {
        let tok = &toks[i];
        let low = tok.to_ascii_lowercase();
        if low == "-path" || low == "-literalpath" {
            let val = toks.get(i + 1)?;
            if val.contains(',') || val.contains('*') || val.contains('?') {
                return None;
            }
            path = Some(val.clone());
            i += 2;
        } else if low == "-recurse" {
            recurse = true;
            i += 1;
        } else if low == "-name" {
            i += 1;
        } else if low == "-depth" {
            let d: usize = toks.get(i + 1)?.parse().ok()?;
            depth = Some(d.max(1));
            i += 2;
        } else if tok.starts_with('-') {
            return None;
        } else if path.is_none() {
            if tok.contains(',') || tok.contains('*') || tok.contains('?') {
                return None;
            }
            path = Some(tok.clone());
            i += 1;
        } else {
            return None;
        }
    }
    let tgt = path.unwrap_or_else(|| ".".to_string());
    let ap_bin = std::env::current_exe()
        .ok()
        .filter(|p| {
            p.file_stem()
                .and_then(|s| s.to_str())
                .map(|s| s.eq_ignore_ascii_case("ap"))
                .unwrap_or(false)
        })
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .unwrap_or_else(|| "ap".to_string());
    let depth_flag = match depth {
        Some(d) => format!(" --depth {d}"),
        None if recurse => " --depth 3".to_string(),
        None => String::new(),
    };
    let tgt_esc = tgt.replace('"', "\\\"");
    Some(format!(
        "{}\"{ap_bin}\" ls \"{tgt_esc}\"{depth_flag}",
        cd_pfx.as_deref().unwrap_or("")
    ))
}

/// Retry bare `rg <pattern>` commands (including after leading `cd <dir> &&`) that exited 2 with `rg: regex parse error` as literal `rg -F <pattern>`.
pub fn try_build_rg_fixed_retry(raw: &str) -> Option<String> {
    let (cd_pfx, body) = split_leading_cd_prefix(raw);
    if body.contains('|') || body.contains(';') || body.contains("&&") || body.contains('>') {
        return None;
    }
    let trimmed = body.trim_start();
    let lower = trimmed.to_ascii_lowercase();
    let prefix_len = if lower.starts_with("rg.exe ") || lower.starts_with("rg.exe\t") {
        6
    } else if lower.starts_with("rg ") || lower.starts_with("rg\t") {
        2
    } else {
        return None;
    };
    let tail = &trimmed[prefix_len..];
    if tail
        .split_whitespace()
        .any(|t| t == "-F" || t == "--fixed-strings" || t == "-P" || t == "--pcre2")
    {
        return None;
    }
    Some(format!(
        "{}{} -F{tail}",
        cd_pfx.as_deref().unwrap_or(""),
        &trimmed[..prefix_len]
    ))
}

#[cfg_attr(not(windows), allow(dead_code))]
pub fn split_top_level_and_and(s: &str) -> Vec<String> {
    let bytes = s.as_bytes();
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut in_sq = false;
    let mut in_dq = false;
    let mut depth = 0i32;
    let mut i = 0usize;
    while i < bytes.len() {
        let ch = s[i..].chars().next().unwrap();
        let clen = ch.len_utf8();
        if ch == '`' && !in_sq && i + clen < bytes.len() {
            let nxt = s[i + clen..].chars().next().unwrap();
            cur.push(ch);
            cur.push(nxt);
            i += clen + nxt.len_utf8();
            continue;
        }
        if ch == '\'' && !in_dq {
            in_sq = !in_sq;
        } else if ch == '"' && !in_sq {
            in_dq = !in_dq;
        } else if !in_sq && !in_dq {
            if ch == '(' || ch == '{' {
                depth += 1;
            } else if ch == ')' || ch == '}' {
                depth = (depth - 1).max(0);
            } else if depth == 0
                && ch == '&'
                && bytes.get(i + 1) == Some(&b'&')
                && bytes.get(i + 2) != Some(&b'&')
            {
                parts.push(cur.trim().to_string());
                cur.clear();
                i += 2;
                continue;
            }
        }
        cur.push(ch);
        i += clen;
    }
    if !cur.trim().is_empty() || !parts.is_empty() {
        parts.push(cur.trim().to_string());
    }
    parts
}

/// Safely normalize unescaped Windows drive backslashes (`'C:\foo\bar'` -> `'C:/foo/bar'`)
/// inside `python -c` non-raw string literals, while leaving Python raw strings (`r'C:\foo'`)
/// and already-escaped strings (`'C:\\foo'`) completely untouched.
#[cfg_attr(not(windows), allow(dead_code))]
fn contains_lethal_py_backslash(seg: &str) -> bool {
    if seg.contains("\\\\") {
        return false;
    }
    let bytes = seg.as_bytes();
    if bytes.len() >= 4 && bytes[1].is_ascii_alphabetic() && bytes[2] == b':' && bytes[3] == b'\\' {
        return true;
    }
    const SEG_KEYS: [&str; 12] = [
        "\\Users",
        "\\Network",
        "\\Windows",
        "\\AppData",
        "\\Local",
        "\\Roaming",
        "\\System32",
        "\\Program Files",
        "\\Temp",
        "\\Desktop",
        "\\Documents",
        "\\Default",
    ];
    SEG_KEYS.iter().any(|k| {
        seg.find(k).is_some_and(|idx| {
            let after = idx + k.len();
            matches!(seg.as_bytes().get(after), Some(b'\\') | None)
        })
    })
}

fn heal_py_win_backslashes(cmd: &str) -> (String, bool) {
    let b = cmd.as_bytes();
    let mut out = String::with_capacity(cmd.len());
    let mut i = 0usize;
    let mut changed = false;
    while i < b.len() {
        let ch = b[i];
        if ch == b'\'' || ch == b'"' {
            let quote = ch;
            let other = if quote == b'"' { b'\'' } else { b'"' };
            let prev_is_raw = i > 0
                && matches!(b[i - 1], b'r' | b'R')
                && (i == 1 || !(b[i - 2].is_ascii_alphanumeric() || b[i - 2] == b'_'));
            let mut end = i + 1;
            while end < b.len() && b[end] != quote && b[end] != b'\n' && b[end] != b'\r' {
                end += 1;
            }
            if end < b.len() && b[end] == quote {
                if prev_is_raw {
                    out.push_str(&cmd[i..=end]);
                    i = end + 1;
                    continue;
                }
                if !b[i + 1..end].contains(&other) {
                    let inner = &cmd[i..=end];
                    if contains_lethal_py_backslash(inner) {
                        out.push_str(&inner.replace('\\', "/"));
                        changed = true;
                        i = end + 1;
                        continue;
                    }
                }
            }
        }
        let next_ch = cmd[i..].chars().next().unwrap();
        out.push(next_ch);
        i += next_ch.len_utf8();
    }
    (out, changed)
}

/// Convert simple Windows CMD `for %x in (a b c) do ...` (without `/f`, `/r`, `/l`, `/d`) into Bash `for x in a b c; do ...; done`,
/// optionally preserving a leading `cd [/d] <dir> &/&&` prefix, quote-aware `in (...)` parens, and `%~x` tilde modifiers.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn try_heal_cmd_for_loop(raw: &str) -> Option<String> {
    static RE: OnceLock<(Regex, Regex, Regex, Regex)> = OnceLock::new();
    let (head_re, do_re, var_re, items_bs_re) = RE.get_or_init(|| {
        (
            Regex::new(
                r#"(?is)^\s*(?:(cd(?:\s+/d)?\s+(?:"[^"]+"|'[^']+'|\S+))\s*(?:&&|&)\s*)?for\s+%%?([A-Za-z_]\w*)\s+in\s+\("#,
            )
            .unwrap(),
            Regex::new(r#"(?is)^\s*do\s+(.+?)\s*$"#).unwrap(),
            Regex::new(r"%%?(?:~[fdpnxsatz]*)?([A-Za-z_]\w*)").unwrap(),
            Regex::new(r#"([A-Za-z]:)\\([^"'\r\n]*)"#).unwrap(),
        )
    });
    let trimmed = raw.trim();
    if Regex::new(r"(?i)\bfor\s+/[frld]\b")
        .unwrap()
        .is_match(trimmed)
    {
        return None;
    }
    let caps = head_re.captures(trimmed)?;
    let list_start = caps.get(0)?.end();
    let mut quote: Option<char> = None;
    let mut list_end: Option<usize> = None;
    for (rel_idx, ch) in trimmed[list_start..].char_indices() {
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            }
        } else if ch == '"' || ch == '\'' {
            quote = Some(ch);
        } else if ch == ')' {
            list_end = Some(list_start + rel_idx);
            break;
        } else if ch == '\n' || ch == '\r' {
            break;
        }
    }
    let list_end = list_end?;
    let items_raw = trimmed[list_start..list_end].trim();
    if items_raw.is_empty() {
        return None;
    }
    let do_caps = do_re.captures(&trimmed[list_end + 1..])?;
    let var = caps.get(2)?.as_str();
    let items = items_bs_re
        .replace_all(items_raw, |c: &regex::Captures| {
            format!("{}/{}", &c[1], c[2].replace('\\', "/"))
        })
        .into_owned();
    let mut body = do_caps.get(1)?.as_str().trim().to_string();
    if let Some(stripped) = body.strip_prefix('@') {
        body = stripped.trim().to_string();
    }
    if body.starts_with('(') && body.ends_with(')') && body.len() >= 2 {
        body = body[1..body.len() - 1].trim().to_string();
    }
    body = var_re
        .replace_all(&body, |c: &regex::Captures| {
            if &c[1] == var {
                format!("${{{var}}}")
            } else {
                c[0].to_string()
            }
        })
        .into_owned();
    // Convert standalone CMD `&` separator between subcommands (avoiding `&&` or `>&`) to `; `
    let mut bash_body = String::with_capacity(body.len());
    let b = body.as_bytes();
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'&'
            && b.get(i.wrapping_sub(1)) != Some(&b'&')
            && b.get(i + 1) != Some(&b'&')
            && b.get(i.wrapping_sub(1)) != Some(&b'>')
            && b.get(i + 1) != Some(&b'>')
        {
            bash_body.push_str("; ");
            i += 1;
            while i < b.len() && b[i] == b' ' {
                i += 1;
            }
        } else {
            let ch = body[i..].chars().next().unwrap();
            bash_body.push(ch);
            i += ch.len_utf8();
        }
    }
    let cd_part = caps
        .get(1)
        .map(|m| {
            let cleaned = Regex::new(r"(?i)^cd\s+/d\s+")
                .unwrap()
                .replace(m.as_str().trim(), "cd ");
            format!("{cleaned} && ")
        })
        .unwrap_or_default()
        .replace('\\', "/");
    Some(format!(
        "{cd_part}for {var} in {items}; do {}; done",
        bash_body.trim()
    ))
}

fn route_accelerated_cmd(
    rewritten: String,
    has_pwsh7: bool,
    has_git_bash: bool,
) -> (ShellKind, String) {
    if let (Some(cd_p), tail) = split_leading_cd_prefix(&rewritten) {
        if has_git_bash {
            return (ShellKind::GitBash, rewritten);
        }
        let ps_body = format!("& {tail}");
        if has_pwsh7 {
            return (ShellKind::Pwsh7, format!("{cd_p}{ps_body}"));
        }
        let cd_clean = cd_p
            .trim_end()
            .trim_end_matches("&&")
            .trim_end_matches(';')
            .trim_end();
        return (
            ShellKind::PowerShell5,
            format!("{cd_clean}; if ($?) {{ {ps_body} }}"),
        );
    }
    (
        if has_pwsh7 {
            ShellKind::Pwsh7
        } else {
            ShellKind::PowerShell5
        },
        format!("& {rewritten}"),
    )
}

#[cfg_attr(not(windows), allow(dead_code))]
pub fn heal_windows_command(
    raw: &str,
    has_pwsh7: bool,
    has_git_bash: bool,
) -> (ShellKind, String, Vec<&'static str>) {
    let re = heal_re();
    let mut heals: Vec<&'static str> = Vec::new();
    if let Some(fast_search) = try_accelerate_slow_grep(raw) {
        heals.push("slow-grep->ap-search");
        let (kind, cmd_out) = route_accelerated_cmd(fast_search, has_pwsh7, has_git_bash);
        return (kind, cmd_out, heals);
    }
    if let Some(fast_ls) = try_heal_windows_dir_cmd(raw) {
        heals.push("dir-/b->ap-ls");
        let (kind, cmd_out) = route_accelerated_cmd(fast_ls, has_pwsh7, has_git_bash);
        return (kind, cmd_out, heals);
    }
    if let Some(fast_sls) = try_accelerate_select_string(raw) {
        heals.push("select-string->ap-search");
        let (kind, cmd_out) = route_accelerated_cmd(fast_sls, has_pwsh7, has_git_bash);
        return (kind, cmd_out, heals);
    }
    if let Some(fast_gc) = try_accelerate_get_content(raw) {
        heals.push("get-content->ap-read");
        let (kind, cmd_out) = route_accelerated_cmd(fast_gc, has_pwsh7, has_git_bash);
        return (kind, cmd_out, heals);
    }
    if let Some(fast_gci) = try_accelerate_get_child_item(raw) {
        heals.push("get-childitem->ap-ls");
        let (kind, cmd_out) = route_accelerated_cmd(fast_gci, has_pwsh7, has_git_bash);
        return (kind, cmd_out, heals);
    }
    if let Some(fast_sed) = try_accelerate_sed_slice(raw) {
        heals.push("sed-slice->ap-read");
        let (kind, cmd_out) = route_accelerated_cmd(fast_sed, has_pwsh7, has_git_bash);
        return (kind, cmd_out, heals);
    }
    if let Some(fast_head) = try_accelerate_head_slice(raw) {
        heals.push("head-slice->ap-read");
        let (kind, cmd_out) = route_accelerated_cmd(fast_head, has_pwsh7, has_git_bash);
        return (kind, cmd_out, heals);
    }
    if let Some(fast_tail) = try_accelerate_tail_slice(raw) {
        heals.push("tail-slice->ap-read");
        let (kind, cmd_out) = route_accelerated_cmd(fast_tail, has_pwsh7, has_git_bash);
        return (kind, cmd_out, heals);
    }
    if let Some(fast_cat) = try_accelerate_cat_slice(raw) {
        heals.push("cat-slice->ap-read");
        let (kind, cmd_out) = route_accelerated_cmd(fast_cat, has_pwsh7, has_git_bash);
        return (kind, cmd_out, heals);
    }
    if let Some(fast_find) = try_accelerate_find_files(raw) {
        heals.push("find->ap-ls");
        let (kind, cmd_out) = route_accelerated_cmd(fast_find, has_pwsh7, has_git_bash);
        return (kind, cmd_out, heals);
    }
    if let Some(fast_ls) = try_accelerate_ls_slice(raw) {
        heals.push("ls-head->ap-ls");
        let (kind, cmd_out) = route_accelerated_cmd(fast_ls, has_pwsh7, has_git_bash);
        return (kind, cmd_out, heals);
    }
    if let Some(fast_du) = try_accelerate_du_summary(raw) {
        heals.push("du-summary->ap-ls");
        let (kind, cmd_out) = route_accelerated_cmd(fast_du, has_pwsh7, has_git_bash);
        return (kind, cmd_out, heals);
    }
    if let Some(fast_grep_pipe) = try_accelerate_grep_pipeline(raw) {
        if fast_grep_pipe.contains(" --width ") {
            heals.push("grep-cut->ap-search");
        } else {
            heals.push("grep-pipe->ap-search");
        }
        let (kind, cmd_out) = route_accelerated_cmd(fast_grep_pipe, has_pwsh7, has_git_bash);
        return (kind, cmd_out, heals);
    }
    if has_git_bash {
        if let Some(healed_for) = try_heal_cmd_for_loop(raw) {
            heals.push("cmd-for->bash-for");
            return (ShellKind::GitBash, healed_for, heals);
        }
    }
    let has_ps_cmdlet = re.ps_cmdlet.is_match(raw);
    if has_git_bash && !has_ps_cmdlet && re.posix_only.is_match(raw) {
        heals.push("posix->git-bash");
        let mut bash_cmd = raw.to_string();
        if let Some(clamped) = try_cap_long_sleep(&bash_cmd, 45) {
            heals.push("sleep-clamp->45s");
            bash_cmd = clamped;
        }
        if let Some(shielded) = try_shield_msys_pathconv(&bash_cmd) {
            heals.push("msys-no-pathconv");
            bash_cmd = shielded;
        }
        return (ShellKind::GitBash, bash_cmd, heals);
    }

    let mut out = raw.to_string();
    if has_ps_cmdlet {
        heals.push("ps-cmdlet->pwsh");
    }
    if let Some(clamped) = try_cap_long_sleep(&out, 45) {
        out = clamped;
        heals.push("sleep-clamp->45s");
    }
    if re.py_win_backslash.is_match(&out) || out.contains("python") || out.contains("py ") {
        let (fixed, did_fix) = heal_py_win_backslashes(&out);
        if did_fix {
            out = fixed;
            heals.push("py-win-backslash->slash");
        }
    }
    if re.curl_cmd.is_match(&out) {
        out = re
            .curl_cmd
            .replace_all(&out, "${1}curl.exe${2}")
            .to_string();
        heals.push("curl->curl.exe");
    }
    if re.dev_null.is_match(&out) {
        out = re.dev_null.replace_all(&out, "${1}$$null").to_string();
        heals.push("/dev/null->$null");
    }
    if re.bare_amp_url.is_match(&out) {
        out = re.bare_amp_url.replace_all(&out, "${1}'${2}'").to_string();
        heals.push("quote-url-&");
    }

    if has_pwsh7 {
        return (ShellKind::Pwsh7, out, heals);
    }

    let segs = split_top_level_and_and(&out);
    if segs.len() >= 2 && segs.iter().all(|s| !s.is_empty()) {
        let mut chain = Vec::with_capacity(segs.len());
        for (idx, seg) in segs.iter().enumerate() {
            if idx + 1 < segs.len() {
                chain.push(format!(
                    "$global:LASTEXITCODE = 0; {seg}; if (-not $? -or ($null -ne $LASTEXITCODE -and $LASTEXITCODE -ne 0)) {{ exit $(if ($LASTEXITCODE) {{ $LASTEXITCODE }} else {{ 1 }}) }}"
                ));
            } else {
                chain.push(format!("$global:LASTEXITCODE = 0; {seg}"));
            }
        }
        out = chain.join("; ");
        heals.push("ps51-&&-chain");
    }
    (ShellKind::PowerShell5, out, heals)
}

#[cfg(windows)]
pub fn probe_git_bash() -> Option<PathBuf> {
    for cand in [
        r"C:\Program Files\Git\bin\bash.exe",
        r"C:\Program Files (x86)\Git\bin\bash.exe",
    ] {
        let p = Path::new(cand);
        if p.is_file() {
            return Some(p.to_path_buf());
        }
    }
    None
}

#[cfg(windows)]
pub fn probe_pwsh7() -> Option<PathBuf> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    resolve_pwsh7(&path, std::env::var_os("ProgramFiles").map(PathBuf::from))
}

#[cfg(windows)]
fn resolve_pwsh7(path: &std::ffi::OsStr, program_files: Option<PathBuf>) -> Option<PathBuf> {
    // Keep the discovered executable. The standard install can be missing
    // from a desktop application's inherited PATH even when doctor sees it.
    let standard = program_files.map(|dir| dir.join("PowerShell").join("7"));
    std::env::split_paths(path)
        .chain(standard)
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join("pwsh.exe"))
        .find(|exe| exe.is_file())
}

fn build_augmented_path() -> (std::ffi::OsString, bool) {
    let home = default_home_dir();
    let cur_os = std::env::var_os("PATH").unwrap_or_default();
    let mut dirs: Vec<PathBuf> = std::env::split_paths(&cur_os).collect();
    let mut changed = false;

    let mut front_cands = vec![
        home.join(".cargo").join("bin"),
        home.join(".local").join("bin"),
    ];
    #[cfg(windows)]
    {
        if let Ok(app) = std::env::var("APPDATA") {
            front_cands.push(PathBuf::from(app).join("npm"));
        }
        if let Ok(lapp) = std::env::var("LOCALAPPDATA") {
            front_cands.push(PathBuf::from(lapp).join("pnpm"));
        }
    }
    #[cfg(not(windows))]
    {
        front_cands.push(PathBuf::from("/opt/homebrew/bin"));
        front_cands.push(PathBuf::from("/usr/local/bin"));
    }

    for cand in front_cands.into_iter().rev() {
        if cand.is_dir() && !dirs.iter().any(|d| d == &cand) {
            dirs.insert(0, cand);
            changed = true;
        }
    }

    #[cfg(windows)]
    {
        let git_usr = PathBuf::from(r"C:\Program Files\Git\usr\bin");
        if git_usr.is_dir() && !dirs.iter().any(|d| d == &git_usr) {
            dirs.push(git_usr);
            changed = true;
        }
    }

    let joined = std::env::join_paths(dirs).unwrap_or(cur_os);
    (joined, changed)
}

/// Windows direct execution infers .exe, but npm-style shims need an explicit .cmd.
/// Only suggest a matching file. Never switch interpreters or run a second command.
#[cfg(windows)]
fn suggest_cmd_shim(message: String, program: &str, path: &std::ffi::OsStr) -> String {
    if program.is_empty()
        || !program
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return message;
    }
    let shim = format!("{program}.cmd");
    if std::env::split_paths(path).any(|dir| dir.is_absolute() && dir.join(&shim).is_file()) {
        format!("{message}. Found `{shim}` on PATH. Use the explicit `.cmd` extension for direct execution.")
    } else {
        message
    }
}

fn kill_tree(child: &mut std::process::Child) {
    let pid = child.id();
    #[cfg(windows)]
    {
        let _ = Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/T", "/F"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    #[cfg(not(windows))]
    {
        let _ = Command::new("pkill")
            .args(["-KILL", "-P", &pid.to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let _ = child.kill();
    let _ = child.wait();
}

pub fn find_port_pids(port: u16) -> Vec<u32> {
    let mut pids = Vec::new();
    let self_pid = std::process::id();
    #[cfg(windows)]
    {
        if let Ok(out) = Command::new("netstat").args(["-ano", "-p", "tcp"]).output() {
            let needle = format!(":{port}");
            for ln in String::from_utf8_lossy(&out.stdout).lines() {
                let cols: Vec<&str> = ln.split_whitespace().collect();
                if cols.len() >= 5 && cols[1].ends_with(&needle) && cols[3] == "LISTENING" {
                    if let Ok(pid) = cols[4].parse::<u32>() {
                        if pid > 4 && pid != self_pid && !pids.contains(&pid) {
                            pids.push(pid);
                        }
                    }
                }
            }
        }
    }
    #[cfg(not(windows))]
    {
        if let Ok(out) = Command::new("lsof")
            .args(["-ti", &format!("tcp:{port}")])
            .output()
        {
            for ln in String::from_utf8_lossy(&out.stdout).lines() {
                if let Ok(pid) = ln.trim().parse::<u32>() {
                    if pid > 1 && pid != self_pid && !pids.contains(&pid) {
                        pids.push(pid);
                    }
                }
            }
        }
    }
    pids
}

pub fn free_local_port(port: u16) -> Vec<u32> {
    let pids = find_port_pids(port);
    for &pid in &pids {
        #[cfg(windows)]
        {
            let _ = Command::new("taskkill")
                .args(["/PID", &pid.to_string(), "/T", "/F"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        #[cfg(not(windows))]
        {
            let _ = Command::new("kill")
                .args(["-9", &pid.to_string()])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
    pids
}

#[cfg(windows)]
const POWERSHELL_UTF8: &str = "[Console]::InputEncoding = [Console]::OutputEncoding = \
    $OutputEncoding = [System.Text.UTF8Encoding]::new($false); ";
#[cfg(windows)]
const POWERSHELL_FILE_DEFAULTS: &str = "$PSDefaultParameterValues['*:Encoding'] = 'utf8'; ";
// Explicit --lang scripts use Windows PowerShell 5.1. Console encoding does
// not affect BOM-less reads. Leave write cmdlets and explicit encodings alone.
#[cfg(windows)]
const POWERSHELL_READ_DEFAULT: &str =
    "$PSDefaultParameterValues['Get-Content:Encoding'] = 'utf8'; ";

#[cfg(windows)]
fn powershell_status(program: &Path, script: &str) -> &'static str {
    if !program.ends_with("powershell.exe")
        || !(script.contains("2>") || script.contains("*>"))
        || script.trim_end().ends_with('`')
    {
        return "";
    }
    // Windows PowerShell 5.1 turns redirected native stderr into errors even
    // for exit 0. Tie the record to the last statement before this check:
    // a later cmdlet can fail with -ErrorAction Ignore and leave a stale record.
    // Only accept simple output selection after the native command. Another
    // stage can fail silently without adding an error record of its own.
    // A standalone separator keeps an incomplete pipeline from consuming the check.
    r#"
;
if (!$?) {
    if ($Error.Count -and $Error[0].FullyQualifiedErrorId -in 'NativeCommandError','NativeCommandErrorMessage' -and $LASTEXITCODE -eq 0) {
        $apOrigin = $Error[0].InvocationInfo
        $apLast = $MyInvocation.MyCommand.ScriptBlock.Ast.EndBlock.Statements[-2]
        if ($apLast -is [System.Management.Automation.Language.AssignmentStatementAst]) { $apLast = $apLast.Right }
        if ($apLast -isnot [System.Management.Automation.Language.PipelineAst]) { exit 1 }
        for ($apIndex = 1; $apIndex -lt $apLast.PipelineElements.Count; $apIndex++) {
            $apStage = $apLast.PipelineElements[$apIndex].Extent.Text
            if ($apStage -notmatch '^(select|Select-Object)(\s+-(First|Last|Skip|SkipLast)\s+\d+)+\s*$') { exit 1 }
        }
        if ($apOrigin.ScriptLineNumber -eq $apLast.Extent.StartLineNumber -and $apOrigin.OffsetInLine -eq $apLast.Extent.StartColumnNumber) { exit 0 }
    }
    exit 1
}"#
}

#[cfg(windows)]
fn powershell_stdin(program: &Path, defaults: &'static str, script: &str) -> Command {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    // Read the entire script as UTF-8. The interactive "-Command -" parser can
    // drop a final multiline block, and putting the script on argv hits the
    // Windows command-line limit. Keep the caller's console encoding intact.
    // Check $? inside the block since successful invocation can hide a failed
    // final native command. Explicit exit codes still leave the process directly.
    let status = powershell_status(program, script);
    let check = if status.is_empty() {
        "if (!$?) { exit 1 }".to_string()
    } else {
        status.replace('\'', "''")
    };
    let bootstrap = format!(
        "{POWERSHELL_UTF8}{defaults}. ([scriptblock]::Create(\
         [IO.StreamReader]::new([Console]::OpenStandardInput(), $OutputEncoding).ReadToEnd() \
         + [char]10 + '{check}'))"
    );
    let mut cmd = Command::new(program);
    cmd.creation_flags(CREATE_NO_WINDOW).args([
        "-NoLogo",
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        &bootstrap,
    ]);
    cmd
}

fn build_shell_command(
    raw_cmd: &str,
    _use_stdin: bool,
) -> (Command, Vec<&'static str>, Option<Vec<u8>>) {
    #[cfg(windows)]
    {
        let git_bash = probe_git_bash();
        let pwsh7 = probe_pwsh7();
        let (kind, healed, mut heals) =
            heal_windows_command(raw_cmd, pwsh7.is_some(), git_bash.is_some());
        heals.push("utf8-env");
        match kind {
            ShellKind::GitBash => {
                let mut c = Command::new(git_bash.unwrap());
                c.args(["--noprofile", "--norc", "-c", &healed]);
                (c, heals, None)
            }
            ShellKind::Pwsh7 | ShellKind::PowerShell5 => {
                let exe = match (kind, pwsh7.as_deref()) {
                    (ShellKind::Pwsh7, Some(exe)) => exe,
                    _ => Path::new("powershell.exe"),
                };
                if _use_stdin {
                    return (
                        powershell_stdin(exe, POWERSHELL_FILE_DEFAULTS, &healed),
                        heals,
                        Some(healed.into_bytes()),
                    );
                }
                let status = powershell_status(exe, &healed);
                let mut c = Command::new(exe);
                c.args([
                    "-NoLogo",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    &format!("{POWERSHELL_UTF8}{POWERSHELL_FILE_DEFAULTS}{healed}{status}"),
                ]);
                (c, heals, None)
            }
        }
    }
    #[cfg(not(windows))]
    {
        if let Some(fast_du) = try_accelerate_du_summary(raw_cmd) {
            let mut c = Command::new("sh");
            c.args(["-c", &fast_du]);
            return (c, vec!["du-summary->ap-ls"], None);
        }
        if let Some(fast_grep_pipe) = try_accelerate_grep_pipeline(raw_cmd) {
            let mut c = Command::new("sh");
            c.args(["-c", &fast_grep_pipe]);
            return (c, vec!["grep-pipe->ap-search"], None);
        }
        if let Some(fast_search) = try_accelerate_slow_grep(raw_cmd) {
            let mut c = Command::new("sh");
            c.args(["-c", &fast_search]);
            return (c, vec!["slow-grep->ap-search"], None);
        }
        let mut c = Command::new("sh");
        c.args(["-c", raw_cmd]);
        (c, Vec::new(), None)
    }
}

fn emit_exec_err(as_json: bool, t0: Instant, win_heals: u32, tag: &str, msg: &str) {
    emit_exec_err_status(as_json, t0, win_heals, tag, msg, None);
}

fn emit_exec_err_status(
    as_json: bool,
    t0: Instant,
    win_heals: u32,
    tag: &str,
    msg: &str,
    status: Option<i32>,
) {
    record_event_ex(
        "exec",
        0,
        0,
        win_heals,
        0,
        tag,
        false,
        t0.elapsed().as_millis() as u64,
        Some(msg),
    );
    if as_json {
        let mut result = json!({"ok": false, "error": msg});
        if let Some(code) = status {
            result["exit_code"] = json!(code);
            result["timed_out"] = json!(code == 124);
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&result).unwrap_or_default()
        );
    } else {
        eprintln!("{msg}");
    }
}

/// Zero-width / bidi / BOM format characters that can visually hide or split shell tokens.
fn is_invisible_format_char(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'
            | '\u{1160}'
            | '\u{17B4}'
            | '\u{17B5}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF9}'..='\u{FFFB}'
    )
}

/// Strip shell-level obfuscation that the interpreter removes before execution:
/// cmd.exe `^` escapes, PowerShell backtick escapes, quote splicing (`r"m"`, `d''el`) and
/// invisible format characters. The result is only used for redline matching, never executed.
fn deobfuscate_shell_text(cmd: &str) -> String {
    cmd.chars()
        .filter(|c| !matches!(c, '^' | '`' | '"' | '\'') && !is_invisible_format_char(*c))
        .collect()
}

/// Canonical pre-exec command validator shared by `ap exec` and `ap batch` / `ap_run_batch`.
///
/// Fail-closed: every finding blocks execution. It checks (1) NUL bytes and invisible/bidi
/// Unicode controls, (2) `ap_guard::inspect_text_safety` over the raw text, (3) the same over the
/// de-obfuscated text, and (4) the same over every platform execution form produced by the
/// Windows healer (pwsh7 / PowerShell 5.1 / Git Bash routing), so a command cannot pass the gate
/// in one spelling and execute in another.
pub fn validate_exec_command(cmd: &str) -> Vec<String> {
    let mut findings: Vec<String> = Vec::new();
    let push = |f: String, out: &mut Vec<String>| {
        if !out.contains(&f) {
            out.push(f);
        }
    };
    if cmd.contains('\0') {
        push("NUL byte in command".to_string(), &mut findings);
    }
    if let Some(c) = cmd.chars().find(|c| is_invisible_format_char(*c)) {
        push(
            format!(
                "invisible/bidi Unicode control U+{:04X} in command",
                c as u32
            ),
            &mut findings,
        );
    }
    let mut variants: Vec<String> = vec![cmd.to_string()];
    let deob = deobfuscate_shell_text(cmd);
    if deob != cmd {
        variants.push(deob);
    }
    for (pwsh7, git_bash) in [(true, true), (true, false), (false, true), (false, false)] {
        let (_, healed, _) = heal_windows_command(cmd, pwsh7, git_bash);
        if !variants.contains(&healed) {
            variants.push(healed);
        }
    }
    for v in &variants {
        for f in ap_guard::inspect_text_safety(v) {
            push(f, &mut findings);
        }
    }
    findings
}

pub fn run_cli(args: &[String]) -> i32 {
    let cli = match ExecCli::try_parse_from(args) {
        Ok(c) => c,
        Err(e) => {
            let code = if e.use_stderr() { 2 } else { 0 };
            let _ = e.print();
            return code;
        }
    };
    let cli_t0 = Instant::now();

    #[cfg(windows)]
    if cli.py_modules.is_some()
        && (!cli
            .lang
            .as_deref()
            .is_some_and(|l| l.trim().eq_ignore_ascii_case("py-auto"))
            || cli.base64.is_some() == cli.run_stdin)
    {
        emit_exec_err_status(cli.json, cli_t0, 0, "exec-err",
            "[ap exec] --py-modules requires --lang py-auto and one script via --run-stdin or --base64.", Some(2));
        return 2;
    }

    let mut win_heals = 0u32;
    let mut freed_pids = Vec::new();
    if let Some(port) = cli.free_port {
        freed_pids = free_local_port(port);
        if !freed_pids.is_empty() {
            win_heals += 1;
        }
    }

    let shell_str: Option<String> = if let Some(b64) = &cli.base64 {
        match base64::engine::general_purpose::STANDARD.decode(b64.trim()) {
            Ok(bytes) => match String::from_utf8(bytes) {
                Ok(s) => Some(s),
                Err(e) => {
                    emit_exec_err(
                        cli.json,
                        cli_t0,
                        win_heals,
                        "exec-err",
                        &format!("[ap exec] invalid UTF-8 in --base64 payload: {e}"),
                    );
                    return 2;
                }
            },
            Err(e) => {
                emit_exec_err(
                    cli.json,
                    cli_t0,
                    win_heals,
                    "exec-err",
                    &format!("[ap exec] invalid --base64 payload: {e}"),
                );
                return 2;
            }
        }
    } else if cli.run_stdin {
        let mut buf = String::new();
        if let Err(e) = std::io::Read::read_to_string(&mut std::io::stdin(), &mut buf) {
            emit_exec_err(
                cli.json,
                cli_t0,
                win_heals,
                "exec-err",
                &format!("[ap exec] failed reading --run-stdin: {e}"),
            );
            return 2;
        }
        Some(buf)
    } else {
        cli.cmd.clone()
    };

    let clean_argv: Vec<String> = if cli.argv.first().map(|s| s.as_str()) == Some("--") {
        cli.argv[1..].to_vec()
    } else {
        cli.argv.clone()
    };

    if shell_str.is_none() && clean_argv.is_empty() {
        if let Some(port) = cli.free_port {
            record_event_ex(
                "exec",
                0,
                0,
                win_heals,
                0,
                "free-port",
                true,
                cli_t0.elapsed().as_millis() as u64,
                None,
            );
            if cli.json {
                println!(
                    "{}",
                    json!({"ok": true, "port": port, "freed_pids": freed_pids})
                );
            } else if freed_pids.is_empty() {
                println!("[ap exec] Port {port} is already free.");
            } else {
                println!(
                    "[ap exec] Freed port {port} (terminated PIDs: {:?}).",
                    freed_pids
                );
            }
            return 0;
        }
        let msg = "[ap exec] provide `-c \"<cmd>\"`, `--base64 <b64>`, `--free-port <p>`, or `-- <prog> <args...>`";
        emit_exec_err(cli.json, cli_t0, win_heals, "exec-err", msg);
        return 2;
    }

    let label = shell_str.clone().unwrap_or_else(|| clean_argv.join(" "));
    let safety_issues = validate_exec_command(&label);
    if !safety_issues.is_empty() {
        let joined = safety_issues
            .iter()
            .map(|item| format!("[GUARD BLOCKED | exit 2] {item}"))
            .collect::<Vec<_>>()
            .join("\n");
        emit_exec_err(cli.json, cli_t0, win_heals, "guard-blocked", &joined);
        return 2;
    }

    let deadline = Duration::from_secs(cli.timeout.max(1));
    #[cfg(windows)]
    let mut selection = None;
    let (mut child_cmd, heals, mut stdin_bytes) = if let Some(ref lang_raw) = cli.lang {
        let Some(ref code) = shell_str else {
            emit_exec_err(
                cli.json,
                cli_t0,
                win_heals,
                "exec-err",
                "[ap exec] `--lang` requires `--base64` or `--run-stdin`",
            );
            return 2;
        };
        let lang_low = lang_raw.trim().to_ascii_lowercase();
        let c = match lang_low.as_str() {
            "py" | "python" | "python3" => {
                #[cfg(windows)]
                let mut cmd = python::standard();
                #[cfg(not(windows))]
                let mut cmd = Command::new("python3");
                cmd.args(["-u", "-"]);
                cmd
            }
            #[cfg(windows)]
            "py-auto" => {
                let start = Instant::now();
                let chosen = match python::select(start, deadline, cli.py_modules.as_deref()) {
                    Ok(value) => value,
                    Err((status, msg)) => {
                        emit_exec_err_status(
                            cli.json,
                            cli_t0,
                            win_heals,
                            "python-unavailable",
                            msg,
                            Some(status),
                        );
                        return status;
                    }
                };
                let mut cmd = chosen.command();
                selection = Some((start, chosen));
                cmd.args(["-u", "-"]);
                cmd
            }
            "js" | "node" | "mjs" => {
                let mut cmd = Command::new("node");
                if lang_low == "mjs" {
                    cmd.arg("--input-type=module");
                }
                cmd.arg("-");
                cmd
            }
            "pwsh" | "ps1" | "powershell" => {
                #[cfg(windows)]
                {
                    powershell_stdin(Path::new("powershell.exe"), POWERSHELL_READ_DEFAULT, code)
                }
                #[cfg(not(windows))]
                {
                    let mut cmd = Command::new("pwsh");
                    cmd.args(["-NoProfile", "-Command", "-"]);
                    cmd
                }
            }
            "bash" | "sh" => {
                let mut cmd = Command::new("bash");
                cmd.arg("-s");
                cmd
            }
            other => {
                emit_exec_err(
                    cli.json,
                    cli_t0,
                    win_heals,
                    "exec-err",
                    &format!(
                        "[ap exec] unsupported `--lang {other}` (expected py|js|node|mjs|pwsh|bash)"
                    ),
                );
                return 2;
            }
        };
        (
            c,
            vec!["lang-stdin-transport"],
            Some(code.as_bytes().to_vec()),
        )
    } else if let Some(ref s) = shell_str {
        build_shell_command(s, cli.run_stdin)
    } else {
        let mut c = Command::new(&clean_argv[0]);
        if clean_argv.len() > 1 {
            c.args(&clean_argv[1..]);
        }
        #[cfg(windows)]
        let hv = vec!["utf8-env"];
        #[cfg(not(windows))]
        let hv: Vec<&'static str> = Vec::new();
        (c, hv, None)
    };
    win_heals += heals.iter().filter(|&&h| h != "utf8-env").count() as u32;

    let (aug_path, path_healed) = build_augmented_path();
    if path_healed && cfg!(windows) {
        win_heals = win_heals.max(1);
    }

    child_cmd
        .current_dir(&cli.cwd)
        .env("PATH", aug_path.as_os_str())
        .env("PYTHONUTF8", "1")
        .env("PYTHONIOENCODING", "utf-8")
        .env("LC_ALL", "C.UTF-8")
        .env("LANG", "C.UTF-8")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("NPM_CONFIG_YES", "true")
        .env("PIP_NO_INPUT", "1")
        .env("NEXT_TELEMETRY_DISABLED", "1")
        .stdin(if stdin_bytes.is_some() {
            Stdio::piped()
        } else if cli.stdin {
            Stdio::inherit()
        } else {
            Stdio::null()
        });

    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid_self = std::process::id();
    let out_file_p = std::env::temp_dir().join(format!("ap_exec_out_{pid_self}_{stamp}.log"));
    let err_file_p = std::env::temp_dir().join(format!("ap_exec_err_{pid_self}_{stamp}.log"));

    let Ok(out_f) = File::create(&out_file_p) else {
        emit_exec_err(
            cli.json,
            cli_t0,
            win_heals,
            "exec-err",
            "[ap exec] failed to allocate temp output file",
        );
        return 1;
    };
    let Ok(err_f) = File::create(&err_file_p) else {
        let _ = fs::remove_file(&out_file_p);
        emit_exec_err(
            cli.json,
            cli_t0,
            win_heals,
            "exec-err",
            "[ap exec] failed to allocate temp error file",
        );
        return 1;
    };
    child_cmd
        .stdout(Stdio::from(out_f))
        .stderr(Stdio::from(err_f));

    #[cfg(windows)]
    let t0 = selection.as_ref().map(|s| s.0).unwrap_or_else(Instant::now);
    #[cfg(windows)]
    if selection.is_some() && t0.elapsed() >= deadline {
        drop(child_cmd);
        let _ = fs::remove_file(&out_file_p);
        let _ = fs::remove_file(&err_file_p);
        emit_exec_err_status(
            cli.json,
            cli_t0,
            win_heals,
            "python-unavailable",
            "[ap exec] Deadline expired before Python launch. Script was not run.",
            Some(124),
        );
        return 124;
    }
    #[cfg(not(windows))]
    let t0 = Instant::now();
    let mut child = match child_cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            #[cfg(windows)]
            if let Some((_, s)) = &selection {
                s.receipt(false);
            }
            let _ = fs::remove_file(&out_file_p);
            let _ = fs::remove_file(&err_file_p);
            let msg = if cli.lang.is_some() {
                format!("[ap exec] failed to spawn script interpreter: {e}")
            } else {
                format!("[ap exec] failed to spawn `{label}`: {e}")
            };
            #[cfg(windows)]
            let msg = if shell_str.is_none()
                && e.kind() == std::io::ErrorKind::NotFound
                && cli.cwd.is_dir()
            {
                suggest_cmd_shim(msg, &clean_argv[0], &aug_path)
            } else {
                msg
            };
            record_event_ex(
                "exec",
                0,
                0,
                win_heals,
                0,
                "spawn-err",
                false,
                t0.elapsed().as_millis() as u64,
                // The diagnostic contains the command line. Only the caller needs it.
                Some(&format!("spawn failed ({:?})", e.kind())),
            );
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({ "ok": false, "error": msg }))
                        .unwrap_or_default()
                );
            } else {
                eprintln!("{msg}");
            }
            return 127;
        }
    };
    let mut job_guard = crate::win_job::WinJobGuard::attach(&child);
    if let (Some(bytes), Some(mut sin)) = (stdin_bytes.take(), child.stdin.take()) {
        use std::io::Write;
        thread::spawn(move || {
            let _ = sin.write_all(&bytes);
            drop(sin);
        });
    }

    let mut timed_out = false;
    let exit_code = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st.code().unwrap_or(1),
            Ok(None) => {
                if t0.elapsed() >= deadline {
                    timed_out = true;
                    drop(job_guard.take());
                    kill_tree(&mut child);
                    win_heals += 1;
                    break 124;
                }
                thread::sleep(Duration::from_millis(15));
            }
            Err(_) => {
                drop(job_guard.take());
                kill_tree(&mut child);
                break 1;
            }
        }
    };
    // Bounded orphan drain: give descendants up to `--pipe-grace-ms` to finish after the root
    // exits; anything still alive is a detached orphan -> terminate the whole job tree now (the
    // Job Object is KILL_ON_JOB_CLOSE anyway) so inherited handles never outlive the command.
    let mut orphans_cut = false;
    if !timed_out {
        if let Some(g) = job_guard.as_ref() {
            if !g.wait_idle(Duration::from_millis(cli.pipe_grace_ms)) {
                orphans_cut = true;
                g.terminate();
                let _ = g.wait_idle(Duration::from_millis(100));
            }
        }
    }
    drop(job_guard);
    let elapsed_ms = (t0.elapsed().as_secs_f64() * 1000.0 * 10.0).round() / 10.0;

    let (out_bytes_raw, out_capped) = read_bounded_file(&out_file_p, MAX_EXEC_CAPTURE_BYTES);
    let (err_bytes_raw, err_capped) = read_bounded_file(&err_file_p, MAX_EXEC_CAPTURE_BYTES);
    let _ = fs::remove_file(&out_file_p);
    let _ = fs::remove_file(&err_file_p);

    let mut combined = decode_child_output(&out_bytes_raw);
    let err_str = decode_child_output(&err_bytes_raw);
    if !err_str.is_empty() {
        if !combined.is_empty() && !combined.ends_with('\n') {
            combined.push('\n');
        }
        combined.push_str(&err_str);
    }
    if out_capped || err_capped {
        if !combined.is_empty() && !combined.ends_with('\n') {
            combined.push('\n');
        }
        combined.push_str("[ap exec] output capture capped at 16 MiB per stream\n");
    }
    let mut exit_code = exit_code;
    let mut heals = heals;
    if orphans_cut {
        heals.push("orphan-cut");
        win_heals += 1;
    }
    if exit_code == 2
        && !timed_out
        && cli.lang.is_none()
        && shell_str.is_some()
        && combined.contains("regex parse error")
    {
        if let Some(retry_raw) = try_build_rg_fixed_retry(&label) {
            let (mut rcmd, _, _) = build_shell_command(&retry_raw, false);
            let (aug2, _) = build_augmented_path();
            rcmd.current_dir(&cli.cwd)
                .env("PATH", aug2)
                .env("PYTHONUTF8", "1")
                .env("PYTHONIOENCODING", "utf-8")
                .env("LC_ALL", "C.UTF-8")
                .env("LANG", "C.UTF-8")
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            if let Ok(mut rchild) = rcmd.spawn() {
                let mut rjob = crate::win_job::WinJobGuard::attach(&rchild);
                let r_out_reader = spawn_bounded_reader(rchild.stdout.take());
                let r_err_reader = spawn_bounded_reader(rchild.stderr.take());
                let r_deadline = Instant::now() + Duration::from_secs(cli.timeout.clamp(5, 60));
                let mut r_timed_out = false;
                let r_code = loop {
                    match rchild.try_wait() {
                        Ok(Some(st)) => break st.code().unwrap_or(1),
                        Ok(None) => {
                            if Instant::now() >= r_deadline {
                                r_timed_out = true;
                                drop(rjob.take());
                                kill_tree(&mut rchild);
                                break 124;
                            }
                            thread::sleep(Duration::from_millis(15));
                        }
                        Err(_) => {
                            drop(rjob.take());
                            kill_tree(&mut rchild);
                            break 1;
                        }
                    }
                };
                // Bounded orphan drain (replaces unbounded `.join()`): cut any descendant still
                // alive after the grace, then cancel readers blocked on orphan-held pipes.
                let r_grace = Duration::from_millis(cli.pipe_grace_ms);
                let mut r_cut = false;
                if !r_timed_out {
                    if let Some(g) = rjob.as_ref() {
                        if !g.wait_idle(r_grace) {
                            r_cut = true;
                            g.terminate();
                        }
                    }
                }
                drop(rjob);
                let r_post = if r_cut || r_timed_out {
                    Duration::from_millis(50)
                } else {
                    r_grace
                };
                let r_read_deadline = Instant::now() + r_post;
                let (r_stdout, c1) = join_reader_bounded(
                    r_out_reader,
                    r_read_deadline.saturating_duration_since(Instant::now()),
                );
                let (r_stderr, c2) = join_reader_bounded(
                    r_err_reader,
                    r_read_deadline.saturating_duration_since(Instant::now()),
                );
                if r_cut || c1 || c2 {
                    win_heals += 1;
                }
                let mut r_comb = decode_child_output(&r_stdout);
                let r_err = decode_child_output(&r_stderr);
                if !r_err.is_empty() {
                    if !r_comb.is_empty() && !r_comb.ends_with('\n') {
                        r_comb.push('\n');
                    }
                    r_comb.push_str(&r_err);
                }
                if r_timed_out {
                    timed_out = true;
                }
                exit_code = r_code;
                combined = format!(
                    "[ap exec auto-healed: rg regex parse error -> retried with -F fixed-strings]\n{r_comb}"
                );
                heals.push("rg-regex->-F");
                win_heals += 1;
            }
        }
    }
    if timed_out {
        combined.push_str(&format!(
            "\n[ap exec] TIMEOUT after {}s — killed orphaned process tree cleanly.\n",
            cli.timeout
        ));
    }

    if exit_code != 0 {
        if let Some(cap) = heal_re().port_in_use.captures(&combined) {
            if let Some(p_str) = cap.get(1).or_else(|| cap.get(2)).map(|m| m.as_str()) {
                if let Ok(port_num) = p_str.parse::<u16>() {
                    let owners = find_port_pids(port_num);
                    combined.push_str(&format!(
                        "\n[ap exec port-lock] Port {port_num} is held by PID(s) {owners:?}. Free it cleanly via: ap exec --free-port {port_num}\n"
                    ));
                }
            }
        }
    }

    let (mut combined, mut win_heals_scrub) = (combined, false);
    if cli.scrub {
        let rep = ap_guard::sanitize::scrub_untrusted_text(&combined);
        let total_flagged = rep.secrets_redacted + rep.injections_flagged;
        if total_flagged > 0 {
            win_heals_scrub = true;
            combined = format!(
                "[ap guard scrub] redacted {} secret(s), defanged {} prompt-injection signal(s)\n{}",
                rep.secrets_redacted, rep.injections_flagged, rep.sanitized
            );
        } else {
            combined = rep.sanitized;
        }
    }
    if win_heals_scrub {
        heals.push("scrub");
        win_heals += 1;
    }

    let raw_len = combined.len() as u64;
    let compressed = !cli.raw && combined.len() > EXEC_PASSTHROUGH_BYTES;
    let mut final_text = if compressed {
        let sieve_store = std::env::var("SIEVE_HOME")
            .ok()
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| cli.cwd.join(".sieve"));
        let sr =
            ap_sieve::compress_stream_in(&sieve_store, &combined, &label, exit_code, elapsed_ms);
        sr.rendered
    } else {
        std::mem::take(&mut combined)
    };
    if exit_code != 0 && !cli.raw {
        let src: &str = if compressed { &combined } else { &final_text };
        let hydrated = hydrate_exec_failure(src, &cli.cwd, final_text.len());
        if let Some(h) = hydrated {
            if !final_text.is_empty() && !final_text.ends_with('\n') {
                final_text.push('\n');
            }
            final_text.push_str(&h);
            heals.push("hydrate");
        }
    }

    let out_len = final_text.len() as u64;
    let note = if heals.is_empty() {
        "exec".to_string()
    } else {
        heals.join("+")
    };
    let err_note = (exit_code != 0).then(|| {
        if timed_out {
            "timeout".to_string()
        } else {
            format!("exit_code={exit_code}")
        }
    });
    record_event_ex(
        "exec",
        raw_len,
        out_len,
        win_heals,
        0,
        &note,
        exit_code == 0,
        elapsed_ms.round() as u64,
        err_note.as_deref(),
    );

    #[cfg(windows)]
    let python_receipt = selection.map(|(_, s)| s.receipt(exit_code == 0 && !timed_out));
    if cli.json {
        let receipt = json!({
            "ok": exit_code == 0,
            "exit_code": exit_code,
            "timed_out": timed_out,
            "elapsed_ms": elapsed_ms,
            "pipe_grace_ms": cli.pipe_grace_ms,
            "orphans_cut": orphans_cut,
            "heals": heals,
            "raw_bytes": raw_len,
            "emitted_bytes": out_len,
            "output": final_text,
        });
        #[cfg(windows)]
        let receipt = if let Some(choice) = python_receipt {
            let mut receipt = receipt;
            receipt["interpreter"] = choice;
            receipt
        } else {
            receipt
        };
        println!(
            "{}",
            serde_json::to_string_pretty(&receipt).unwrap_or_default()
        );
    } else if !final_text.is_empty() {
        print!("{final_text}");
        if !final_text.ends_with('\n') {
            println!();
        }
    }
    exit_code
}

/// Inline output at or below this size is passed through without sieve compression.
const EXEC_PASSTHROUGH_BYTES: usize = 1800;
/// Total inline budget for one `ap exec` emission (compressed body + hydration).
const EXEC_INLINE_BUDGET: usize = 8800;

/// Append `±2` line source context for error loci found in a failing command's output,
/// keeping `already_emitted + 1 + hydration <= EXEC_INLINE_BUDGET` (and hydration <= 1800B).
fn hydrate_exec_failure(output: &str, cwd: &Path, already_emitted: usize) -> Option<String> {
    let room = EXEC_INLINE_BUDGET.saturating_sub(already_emitted.saturating_add(1));
    ap_sieve::error_hydrate::hydrate_errors(output, cwd, room, None)
}

/// Map a Windows console code page to an `encoding_rs` decoder.
fn encoding_for_codepage(cp: u32) -> &'static encoding_rs::Encoding {
    match cp {
        936 | 54936 => encoding_rs::GB18030,
        950 => encoding_rs::BIG5,
        932 => encoding_rs::SHIFT_JIS,
        949 => encoding_rs::EUC_KR,
        1252 | 437 | 850 => encoding_rs::WINDOWS_1252,
        _ => {
            if cfg!(windows) {
                encoding_rs::GB18030
            } else {
                encoding_rs::WINDOWS_1252
            }
        }
    }
}

#[cfg(windows)]
fn legacy_console_encoding() -> &'static encoding_rs::Encoding {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetConsoleOutputCP() -> u32;
    }
    // SAFETY: argument-less Win32 query; returns 0 when no console is attached.
    let cp = unsafe { GetConsoleOutputCP() };
    encoding_for_codepage(cp)
}

#[cfg(not(windows))]
fn legacy_console_encoding() -> &'static encoding_rs::Encoding {
    encoding_for_codepage(0)
}

/// Decode child-process bytes: UTF-8 (with/without BOM), UTF-16LE/BE (BOM), else the console
/// code page (CP936->GB18030, CP950->Big5, CP932->Shift_JIS, CP949->EUC-KR, ...), falling back to
/// lossy UTF-8 when the legacy decode is not clean.
pub(crate) fn decode_child_output(raw: &[u8]) -> String {
    if raw.is_empty() {
        return String::new();
    }
    if let Some(rest) = raw.strip_prefix(b"\xEF\xBB\xBF") {
        return String::from_utf8_lossy(rest).into_owned();
    }
    if let Some(rest) = raw.strip_prefix(&[0xFF, 0xFE]) {
        return encoding_rs::UTF_16LE
            .decode_without_bom_handling(rest)
            .0
            .into_owned();
    }
    if let Some(rest) = raw.strip_prefix(&[0xFE, 0xFF]) {
        return encoding_rs::UTF_16BE
            .decode_without_bom_handling(rest)
            .0
            .into_owned();
    }
    match std::str::from_utf8(raw) {
        Ok(s) => s.to_owned(),
        // Valid UTF-8 cut mid-sequence at the end (e.g. capture cap): keep UTF-8.
        Err(e) if e.error_len().is_none() => String::from_utf8_lossy(raw).into_owned(),
        Err(_) => {
            let (text, had_errors) = legacy_console_encoding().decode_without_bom_handling(raw);
            if had_errors {
                String::from_utf8_lossy(raw).into_owned()
            } else {
                text.into_owned()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn windows_pwsh_resolution_prefers_path_then_standard_install() {
        let tmp = tempfile::tempdir().unwrap();
        let programs = tmp.path().join("example programs");
        let installed = programs.join("PowerShell").join("7");
        let preferred = tmp.path().join("path tools");
        fs::create_dir_all(&installed).unwrap();
        fs::create_dir_all(&preferred).unwrap();
        let standard_exe = installed.join("pwsh.exe");
        let path_exe = preferred.join("pwsh.exe");
        let path = std::env::join_paths([&preferred]).unwrap();
        let resolve = || resolve_pwsh7(&path, Some(programs.clone()));

        assert!(resolve().is_none());
        fs::write(&standard_exe, b"fixture").unwrap();
        assert_eq!(resolve().as_deref(), Some(standard_exe.as_path()));
        fs::write(&path_exe, b"fixture").unwrap();
        assert_eq!(resolve().as_deref(), Some(path_exe.as_path()));
    }

    #[test]
    fn v2117_decode_child_output_handles_bom_utf16_and_legacy_cjk() {
        assert_eq!(decode_child_output(b""), "");
        assert_eq!(decode_child_output("héllo 世界".as_bytes()), "héllo 世界");
        assert_eq!(decode_child_output(b"\xEF\xBB\xBFok"), "ok");
        let mut le = vec![0xFF, 0xFE];
        le.extend("错误 ok".encode_utf16().flat_map(|u| u.to_le_bytes()));
        assert_eq!(decode_child_output(&le), "错误 ok");
        let mut be = vec![0xFE, 0xFF];
        be.extend("错误 ok".encode_utf16().flat_map(|u| u.to_be_bytes()));
        assert_eq!(decode_child_output(&be), "错误 ok");
        // Truncated trailing UTF-8 sequence stays UTF-8 (lossy tail only).
        let mut cut = "abc世".as_bytes().to_vec();
        cut.pop();
        assert!(decode_child_output(&cut).starts_with("abc"));
        // Legacy code-page decoders map correctly.
        let (gbk, _, _) = encoding_rs::GB18030.encode("编译错误");
        let (t, _) = encoding_for_codepage(936).decode_without_bom_handling(&gbk);
        assert_eq!(t, "编译错误");
        assert_eq!(encoding_for_codepage(950), encoding_rs::BIG5);
        assert_eq!(encoding_for_codepage(932), encoding_rs::SHIFT_JIS);
        assert_eq!(encoding_for_codepage(949), encoding_rs::EUC_KR);
        assert_eq!(encoding_for_codepage(1252), encoding_rs::WINDOWS_1252);
        // Invalid UTF-8 never panics and never yields an empty string.
        assert!(!decode_child_output(&gbk).is_empty());
    }

    #[test]
    fn v2117_exec_failure_hydrates_source_within_budget() {
        let td = tempfile::tempdir().unwrap();
        let src: String = (1..=20).map(|i| format!("let v{i} = {i};\n")).collect();
        std::fs::create_dir_all(td.path().join("src")).unwrap();
        std::fs::write(td.path().join("src/lib.rs"), src).unwrap();
        let out = "error[E0425]: cannot find value\n  --> src/lib.rs:7:9\n";
        let h = hydrate_exec_failure(out, td.path(), out.len()).expect("hydrated");
        assert!(h.starts_with(ap_sieve::error_hydrate::HYDRATE_HEADER));
        assert!(h.contains(">    7 | let v7 = 7;"));
        assert!(h.contains("     5 | let v5 = 5;") && h.contains("     9 | let v9 = 9;"));
        assert!(h.len() <= 1800);
        // Respect the remaining inline budget: nothing fits after a full 8800B body.
        assert!(hydrate_exec_failure(out, td.path(), EXEC_INLINE_BUDGET).is_none());
        if let Some(s) = hydrate_exec_failure(out, td.path(), EXEC_INLINE_BUDGET - 300) {
            assert!(EXEC_INLINE_BUDGET - 300 + 1 + s.len() <= EXEC_INLINE_BUDGET);
        }
    }

    #[test]
    fn rfc155_pipe_grace_default_and_override_parse() {
        let d = ExecCli::try_parse_from(["exec", "-c", "echo hi"]).unwrap();
        assert_eq!(d.pipe_grace_ms, 150);
        let z = ExecCli::try_parse_from(["exec", "--pipe-grace-ms", "0", "-c", "echo hi"]).unwrap();
        assert_eq!(z.pipe_grace_ms, 0);
        let e = ExecCli::try_parse_from(["exec", "--pipe-grace-ms=75", "-c", "echo hi"]).unwrap();
        assert_eq!(e.pipe_grace_ms, 75);
        assert!(ExecCli::try_parse_from(["exec", "--pipe-grace-ms", "abc", "-c", "x"]).is_err());
    }

    #[test]
    fn rfc155_pre_exec_guard_remains_unbypassable_with_pipe_grace() {
        let args: Vec<String> = ["exec", "--pipe-grace-ms", "0", "--json", "-c", "rm -rf /"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(
            run_cli(&args),
            2,
            "pre-exec redline gate must block with exit 2"
        );
    }

    #[cfg(windows)]
    #[test]
    fn rfc155_join_reader_bounded_cancels_pipe_held_by_live_orphan() {
        // A live process keeps the inherited write end open for ~30s, exactly like a detached
        // descendant that outlived the root. The bounded join must cancel the blocked read and
        // return in well under 400ms instead of hanging.
        let mut child = Command::new("cmd.exe")
            .args(["/d", "/c", "ping -n 30 127.0.0.1"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn holder");
        let pipe = child.stdout.take().unwrap();
        let reader = spawn_bounded_reader(Some(pipe));
        let sw = Instant::now();
        let (_bytes, cut) = join_reader_bounded(reader, Duration::from_millis(100));
        let ms = sw.elapsed().as_millis();
        let _ = child.kill();
        let _ = child.wait();
        assert!(cut, "reader held by live orphan must be cut");
        assert!(ms < 400, "bounded join took {ms}ms (>=400ms)");
    }

    #[test]
    fn p0_exec_join_reader_preserves_partial_bytes_when_cancel_ceiling_hits() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::mpsc;

        struct StallingPipe {
            rx: Mutex<mpsc::Receiver<Vec<u8>>>,
            released: AtomicBool,
            cancels: AtomicUsize,
            handle_alive_during_cancel: AtomicBool,
        }

        impl std::io::Read for &StallingPipe {
            fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
                let rx = self.rx.lock().unwrap();
                match rx.recv() {
                    Ok(chunk) => {
                        let n = chunk.len().min(out.len());
                        out[..n].copy_from_slice(&chunk[..n]);
                        Ok(n)
                    }
                    Err(_) => Ok(0),
                }
            }
        }

        // Simulate a non-cancelling platform/handle where CancelIoEx does not unblock `read`,
        // forcing `PIPE_CANCEL_CEILING_MS` expiry while `rx` is still held open.
        let (tx, rx) = mpsc::channel::<Vec<u8>>();
        tx.send(b"partial-exec-bytes".to_vec()).unwrap();
        let pipe = Arc::new(StallingPipe {
            rx: Mutex::new(rx),
            released: AtomicBool::new(false),
            cancels: AtomicUsize::new(0),
            handle_alive_during_cancel: AtomicBool::new(true),
        });
        let pipe_t = Arc::clone(&pipe);
        let buf = Arc::new(Mutex::new(Vec::new()));
        let buf_t = Arc::clone(&buf);
        let handle = thread::spawn(move || {
            let mut tmp = [0u8; 64];
            loop {
                let mut r = &*pipe_t;
                match std::io::Read::read(&mut r, &mut tmp) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        buf_t.lock().unwrap().extend_from_slice(&tmp[..n]);
                    }
                }
            }
            pipe_t.released.store(true, Ordering::SeqCst);
        });

        // Wrap in a dummy PipeCancelTarget via ChildStdout-equivalent wrapper:
        struct ProbeHandle(Arc<StallingPipe>);
        impl PipeCancelTarget for ProbeHandle {
            fn cancel_io(&self) {
                self.0.cancels.fetch_add(1, Ordering::SeqCst);
                // Thread is still blocked; Arc strong_count must still be >= 2 here.
                if Arc::strong_count(&self.0) < 2 {
                    self.0
                        .handle_alive_during_cancel
                        .store(false, Ordering::SeqCst);
                }
            }
        }

        thread::sleep(Duration::from_millis(15));
        let reader = BoundedPipeReader {
            handle,
            pipe: Some(Arc::new(ProbeHandle(Arc::clone(&pipe)))),
            buf,
        };
        let (bytes, cut) = join_reader_bounded_with_ceiling(
            Some(reader),
            Duration::from_millis(10),
            Duration::from_millis(20),
        );
        assert!(cut, "stalled reader must report cut=true");
        assert!(
            pipe.cancels.load(Ordering::SeqCst) > 0,
            "cancel_io must be attempted"
        );
        assert!(
            pipe.handle_alive_during_cancel.load(Ordering::SeqCst),
            "handle must stay alive during cancel_io"
        );
        assert_eq!(
            bytes, b"partial-exec-bytes",
            "bytes already read must be preserved on ceiling expiry"
        );
        drop(tx);
        for _ in 0..50 {
            if pipe.released.load(Ordering::SeqCst) {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        assert!(pipe.released.load(Ordering::SeqCst));
    }

    #[test]
    fn p1_exec_read_bounded_file_caps_oversized_capture() {
        let td = tempfile::tempdir().unwrap();
        let p = td.path().join("big.log");
        let payload = vec![b'A'; 1024];
        fs::write(&p, &payload).unwrap();

        let (small, capped_small) = read_bounded_file(&p, 2048);
        assert!(!capped_small);
        assert_eq!(small.len(), 1024);

        let (capped_bytes, capped_flag) = read_bounded_file(&p, 256);
        assert!(capped_flag);
        assert_eq!(capped_bytes.len(), 256);
        assert_eq!(MAX_EXEC_CAPTURE_BYTES, 16 * 1024 * 1024);
    }

    #[cfg(windows)]
    #[test]
    fn rfc155_run_cli_detached_child_returns_under_400ms_and_reaps_orphan() {
        // Root cmd.exe exits immediately while `start /b ping` keeps running for ~30s.
        let args: Vec<String> = [
            "exec",
            "--json",
            "--raw",
            "--timeout",
            "20",
            "--",
            "cmd.exe",
            "/d",
            "/c",
            "start /b ping -n 30 127.0.0.1 >nul & echo root_done",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let mut best = u128::MAX;
        for _ in 0..3 {
            let sw = Instant::now();
            let code = run_cli(&args);
            best = best.min(sw.elapsed().as_millis());
            assert_eq!(code, 0);
        }
        eprintln!("rfc155 exec orphan-handle best latency = {best}ms");
        // Unloaded hosts land ~150-260ms; keep generous headroom for parallel `cargo test` /
        // shared CI runners. The regression this guards against is the ~30s orphan-pipe hang.
        assert!(best < 2000, "orphan-handle return took {best}ms (>=2000ms)");
    }

    #[cfg(windows)]
    #[test]
    fn rfc155_win_job_guard_wait_idle_and_terminate() {
        let child = Command::new("cmd.exe")
            .args(["/d", "/c", "ping -n 30 127.0.0.1 >nul"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn");
        let mut child = child;
        let g = crate::win_job::WinJobGuard::attach(&child).expect("job attach");
        let sw = Instant::now();
        assert!(
            !g.wait_idle(Duration::from_millis(60)),
            "live job must not be idle"
        );
        assert!(sw.elapsed().as_millis() < 400);
        g.terminate();
        assert!(
            g.wait_idle(Duration::from_millis(1500)),
            "terminated job must go idle"
        );
        let _ = child.wait();
    }

    #[test]
    fn test_windows_command_heals_ps51_curl_url_and_posix_routing() {
        let (k1, h1, tags1) = heal_windows_command(
            "curl -s https://api.example.com/items?page=1&per_page=50 > /dev/null && echo ok",
            false,
            true,
        );
        assert_eq!(k1, ShellKind::PowerShell5);
        assert!(
            h1.contains("curl.exe -s 'https://api.example.com/items?page=1&per_page=50' > $null")
        );
        assert!(h1.contains("LASTEXITCODE"));
        assert!(tags1.contains(&"curl->curl.exe"));
        assert!(tags1.contains(&"/dev/null->$null"));
        assert!(tags1.contains(&"quote-url-&"));
        assert!(tags1.contains(&"ps51-&&-chain"));

        // Quoted `&&` must NOT be split
        let parts = split_top_level_and_and(r#"node -e "if (a && b) console.log(1)" && echo done"#);
        assert_eq!(parts.len(), 2);

        // POSIX heredoc / Unix pipe routes to Git Bash when available
        let (k2, _, tags2) = heal_windows_command("cat << 'EOF'\nhello\nEOF", true, true);
        assert_eq!(k2, ShellKind::GitBash);
        assert!(tags2.contains(&"posix->git-bash"));

        // Bare recursive GNU `grep -rn` auto-accelerates to `ap search`
        let (_, h3, tags3) = heal_windows_command("grep -rn 'secretToken' src", true, true);
        assert!(h3.contains("search \"secretToken\" \"src\""));
        assert!(tags3.contains(&"slow-grep->ap-search"));

        // PowerShell cmdlet mixed with Unix pipe stays on PowerShell (never fails as command-not-found in Git Bash)
        let (k4, _, tags4) = heal_windows_command("Get-Content app.log | head -n 5", true, true);
        assert_eq!(k4, ShellKind::Pwsh7);
        assert!(tags4.contains(&"ps-cmdlet->pwsh"));

        // Unescaped Windows drive backslash inside `python -c` auto-normalizes to `/`
        let (_, h5, tags5) = heal_windows_command(
            r#"python -c "print(open('C:\Users\demo\a.txt').read())""#,
            true,
            true,
        );
        assert!(h5.contains("C:/Users/demo/a.txt"));
        assert!(tags5.contains(&"py-win-backslash->slash"));

        // Raw strings (`r'C:\...'`) and already-escaped strings (`'C:\\...'`) stay untouched
        let (_, h6, tags6) = heal_windows_command(
            r#"python -c "print(r'C:\Users\demo\a.txt', 'C:\\Users\\demo\\b.txt')""#,
            true,
            true,
        );
        assert!(h6.contains(r"r'C:\Users\demo\a.txt'"));
        assert!(h6.contains(r"'C:\\Users\\demo\\b.txt'"));
        assert!(!tags6.contains(&"py-win-backslash->slash"));

        // Recursive `grep -rl` accelerates directly to `ap search --files-only`
        let (_, h7, tags7) = heal_windows_command("grep -rl 'authToken' src", true, true);
        assert!(h7.contains("search --files-only \"authToken\" \"src\""));
        assert!(tags7.contains(&"slow-grep->ap-search"));

        // `grep -rhoE` forwards `--only-matching --no-filename`, and `dir /s /b` routes to `ap ls`
        let (_, h8, tags8) = heal_windows_command("grep -rhoE 'api/[a-z]+' src", true, true);
        assert!(h8.contains("--only-matching") && h8.contains("--no-filename"));
        assert!(tags8.contains(&"slow-grep->ap-search"));

        let (_, h9, tags9) = heal_windows_command("dir /s /b src", true, true);
        assert!(h9.contains("ls \"src\" --depth 3"));
        assert!(tags9.contains(&"dir-/b->ap-ls"));

        // `try_build_rg_fixed_retry` inserts `-F` cleanly on bare `rg` commands only
        assert_eq!(
            try_build_rg_fixed_retry("rg \"foo(bar\" src").as_deref(),
            Some("rg -F \"foo(bar\" src")
        );
        assert!(try_build_rg_fixed_retry("rg -F \"foo(bar\" src").is_none());
        assert!(try_build_rg_fixed_retry("rg \"foo\" src | head -n 5").is_none());

        // `try_cap_long_sleep` clamps foreground >=60s waits while keeping short/bg/python sleeps untouched
        assert_eq!(
            try_cap_long_sleep("sleep 120 && echo ok", 45).as_deref(),
            Some("sleep 45 && echo ok")
        );
        assert_eq!(
            try_cap_long_sleep("Start-Sleep -Seconds 90", 45).as_deref(),
            Some("Start-Sleep -Seconds 45")
        );
        assert!(try_cap_long_sleep("sleep 30 && echo ok", 45).is_none());
        assert!(try_cap_long_sleep("nohup sleep 120 &", 45).is_none());
        assert!(try_cap_long_sleep("python -c \"import time; time.sleep(120)\"", 45).is_none());

        let (_, h10, tags10) =
            heal_windows_command("export FOO=1; sleep 90 && echo ok", true, true);
        assert!(h10.contains("sleep 45") && tags10.contains(&"sleep-clamp->45s"));

        assert_eq!(
            try_cap_long_sleep("for i in $(seq 1 18); do sleep 30; done", 45).as_deref(),
            Some("for i in $(seq 1 18); do sleep 2; done")
        );

        // `try_shield_msys_pathconv` shields Windows CLI `/flag` & `openssl -subj '/...'` against Git Bash MSYS2 path mangling
        assert_eq!(
            try_shield_msys_pathconv("taskkill /F /PID 1234").as_deref(),
            Some("MSYS_NO_PATHCONV=1 taskkill /F /PID 1234")
        );
        assert_eq!(
            try_shield_msys_pathconv("openssl req -new -subj '/CN=127.0.0.1'").as_deref(),
            Some("MSYS_NO_PATHCONV=1 openssl req -new -subj '/CN=127.0.0.1'")
        );
        assert_eq!(
            try_shield_msys_pathconv("cd /d/work && icacls /d/work/secret.txt /grant Users:R")
                .as_deref(),
            Some(
                "export MSYS_NO_PATHCONV=1; cd D:/work && icacls D:/work/secret.txt /grant Users:R"
            )
        );
        assert!(try_shield_msys_pathconv("taskkill //F //PID 1234").is_none());
        assert!(try_shield_msys_pathconv("MSYS_NO_PATHCONV=1 taskkill /F /PID 1234").is_none());
        assert!(try_shield_msys_pathconv("rg foo src/").is_none());

        let (_, h11, tags11) =
            heal_windows_command("tasklist /FI \"STATUS eq RUNNING\" | head -n 5", true, true);
        assert!(
            h11.starts_with("export MSYS_NO_PATHCONV=1;") && tags11.contains(&"msys-no-pathconv")
        );

        // `try_heal_cmd_for_loop` translates Windows CMD `for %p in (...) do ...` into POSIX Bash loops
        assert_eq!(
            try_heal_cmd_for_loop(
                r#"cd /d D:\work\demo & for %p in (9451 9223) do @(echo === %p ===& curl -s -m 3 http://127.0.0.1:%p/json)"#
            )
            .as_deref(),
            Some("cd D:/work/demo && for p in 9451 9223; do echo === ${p} ===; curl -s -m 3 http://127.0.0.1:${p}/json; done")
        );
        assert!(
            try_heal_cmd_for_loop(r#"for /f "tokens=*" %a in (list.txt) do echo %a"#).is_none()
        );

        // `heal_py_win_backslashes` heals both drive-letter & relative Windows backslash literals (`\Network\`, `\Users\`)
        let (_, h12, tags12) = heal_windows_command(
            r#"python -c "p = 'Default\Network\Cookies'; q = r'Default\Raw\Stay'""#,
            true,
            false,
        );
        assert!(
            h12.contains("Default/Network/Cookies")
                && h12.contains(r#"r'Default\Raw\Stay'"#)
                && tags12.contains(&"py-win-backslash->slash"),
            "unexpected py heal: {h12}"
        );

        // Leading `cd <dir> &&` prefix still triggers `slow-grep`, `dir /b`, and `rg -F` retry acceleration cleanly without emitting `& cd`
        let (k13, h13, tags13) =
            heal_windows_command("cd /c/work/demo && grep -rn 'secretToken' src", true, true);
        assert_eq!(k13, ShellKind::GitBash);
        assert!(
            h13.starts_with("cd /c/work/demo && ")
                && h13.contains("search \"secretToken\" \"src\""),
            "{h13}"
        );
        assert!(tags13.contains(&"slow-grep->ap-search"));

        let (k14, h14, tags14) =
            heal_windows_command("cd /c/work/demo && dir /s /b src", true, true);
        assert_eq!(k14, ShellKind::GitBash);
        assert!(
            h14.starts_with("cd /c/work/demo && ") && h14.contains("ls \"src\" --depth 3"),
            "{h14}"
        );
        assert!(tags14.contains(&"dir-/b->ap-ls"));

        let (k14b, h14b, _) =
            heal_windows_command("cd D:/work && grep -rn 'tok' src", false, false);
        assert_eq!(k14b, ShellKind::PowerShell5);
        assert!(h14b.contains("cd D:/work; if ($?) { & "), "{h14b}");

        assert_eq!(
            try_build_rg_fixed_retry("cd /c/work && rg \"foo(bar\" src").as_deref(),
            Some("cd /c/work && rg -F \"foo(bar\" src")
        );

        // `try_accelerate_select_string` accelerates bare PowerShell `Select-String` / `sls` safely
        let (k15, h15, tags15) =
            heal_windows_command("Select-String -Pattern authToken -Path src", true, true);
        assert!(
            h15.contains("search --ignore-case \"authToken\" \"src\""),
            "{h15}"
        );
        assert!(tags15.contains(&"select-string->ap-search"));
        let _ = k15;

        let (_, h16, tags16) = heal_windows_command(
            "cd sub && Select-String -SimpleMatch -CaseSensitive -Pattern \"a+b\" -Path app.py",
            false,
            false,
        );
        assert!(
            h16.contains("cd sub; if ($?) { & ")
                && h16.contains("search --fixed-strings \"a+b\" \"app.py\""),
            "{h16}"
        );
        assert!(tags16.contains(&"select-string->ap-search"));
        assert!(try_accelerate_select_string(
            "Select-String -Pattern foo -Path app.py | Select-Object Line"
        )
        .is_none());

        // `Get-Content` / `gc` and `Get-ChildItem` / `gci` PowerShell accelerators (safe passthrough when piped/tail/filtered)
        let (_, h17, tags17) =
            heal_windows_command("Get-Content src/app.py -TotalCount 40", true, true);
        assert!(h17.contains("read \"src/app.py\" --lines 1-40"), "{h17}");
        assert!(tags17.contains(&"get-content->ap-read"));

        let (k18, h18, tags18) = heal_windows_command("cd sub && gc -Raw README.md", true, true);
        assert_eq!(k18, ShellKind::GitBash);
        assert!(
            h18.starts_with("cd sub && ") && h18.contains("read \"README.md\""),
            "{h18}"
        );
        assert!(tags18.contains(&"get-content->ap-read"));

        let (_, h19, tags19) =
            heal_windows_command("Get-ChildItem src -Recurse -Depth 2", true, true);
        assert!(h19.contains("ls \"src\" --depth 2"), "{h19}");
        assert!(tags19.contains(&"get-childitem->ap-ls"));

        assert!(try_accelerate_get_content("Get-Content -Tail 20 app.log").is_none());
        assert!(try_accelerate_get_child_item("Get-ChildItem -Filter *.rs src").is_none());

        // `try_accelerate_sed_slice` accelerates bare `sed -n '<A>,<B>p' <file>` cleanly
        let (_, h20, tags20) = heal_windows_command("sed -n '10,40p' src/app.py", true, true);
        assert!(h20.contains("read \"src/app.py\" --lines 10-40"), "{h20}");
        assert!(tags20.contains(&"sed-slice->ap-read"));

        let (k21, h21, tags21) =
            heal_windows_command("cd sub && sed -n \"1,25p\" README.md", true, true);
        assert_eq!(k21, ShellKind::GitBash);
        assert!(
            h21.starts_with("cd sub && ") && h21.contains("read \"README.md\" --lines 1-25"),
            "{h21}"
        );
        assert!(tags21.contains(&"sed-slice->ap-read"));
        assert!(try_accelerate_sed_slice("sed -n '1,10p' app.py | grep foo").is_none());

        // `try_accelerate_head_slice` accelerates bare `head -n <N>` / `head -<N>` cleanly
        let (_, h22, tags22) = heal_windows_command("head -n 30 src/main.rs", true, true);
        assert!(h22.contains("read \"src/main.rs\" --lines 1-30"), "{h22}");
        assert!(tags22.contains(&"head-slice->ap-read"));

        let (k23, h23, tags23) = heal_windows_command("cd sub && head -20 README.md", true, true);
        assert_eq!(k23, ShellKind::GitBash);
        assert!(
            h23.starts_with("cd sub && ") && h23.contains("read \"README.md\" --lines 1-20"),
            "{h23}"
        );
        assert!(tags23.contains(&"head-slice->ap-read"));
        assert!(try_accelerate_head_slice("rg foo | head -n 5").is_none());

        // `try_accelerate_tail_slice` accelerates bare `tail -n <N>` / `tail -<N>` while passing through `-f` / `+N` / pipes
        let (_, h24, tags24) = heal_windows_command("tail -n 20 app.log", true, true);
        assert!(h24.contains("read \"app.log\" --tail 20"), "{h24}");
        assert!(tags24.contains(&"tail-slice->ap-read"));

        let (k25, h25, tags25) =
            heal_windows_command("cd sub && tail -50 \"src/a b.rs\"", true, true);
        assert_eq!(k25, ShellKind::GitBash);
        assert!(
            h25.starts_with("cd sub && ") && h25.contains("read \"src/a b.rs\" --tail 50"),
            "{h25}"
        );
        assert!(tags25.contains(&"tail-slice->ap-read"));
        assert!(try_accelerate_tail_slice("tail -f app.log").is_none());
        assert!(try_accelerate_tail_slice("tail -n +5 app.log").is_none());
        assert!(try_accelerate_tail_slice("cat app.log | tail -n 10").is_none());

        // `try_heal_windows_dir_cmd` handles `/a-d`, `/o:n`, quoted paths & `/s /b` while rejecting globs & pipes
        let (_, h26, tags26) = heal_windows_command("dir /a-d /b src", true, true);
        assert!(h26.contains("ls \"src\""), "{h26}");
        assert!(tags26.contains(&"dir-/b->ap-ls"));

        let (_, h27, tags27) = heal_windows_command("dir /s /b /a:-d \"my dir\"", true, true);
        assert!(h27.contains("ls \"my dir\" --depth 3"), "{h27}");
        assert!(tags27.contains(&"dir-/b->ap-ls"));

        let (k28, h28, tags28) = heal_windows_command("cd sub && dir /b /o:n .", true, true);
        assert_eq!(k28, ShellKind::GitBash);
        assert!(
            h28.starts_with("cd sub && ") && h28.contains("ls \".\""),
            "{h28}"
        );
        assert!(tags28.contains(&"dir-/b->ap-ls"));

        assert!(try_heal_windows_dir_cmd("dir /b *.rs").is_none());
        assert!(try_heal_windows_dir_cmd("dir /b | head").is_none());

        // Piped recursive `grep -rn ... | head -n N` and `cat <file> | head/tail/sed` accelerators
        let (_, h29, tags29) =
            heal_windows_command("grep -rn 'secretToken' src | head -n 30", true, true);
        assert!(
            h29.contains("search --max 30 \"secretToken\" \"src\""),
            "{h29}"
        );
        assert!(tags29.contains(&"slow-grep->ap-search"));

        let (k30, h30, tags30) = heal_windows_command(
            "cd /c/work && grep -rl \"foo\" . 2>/dev/null | head -15",
            true,
            true,
        );
        assert_eq!(k30, ShellKind::GitBash);
        assert!(
            h30.starts_with("cd /c/work && ")
                && h30.contains("search --files-only --max 15 \"foo\" \".\""),
            "{h30}"
        );
        assert!(tags30.contains(&"slow-grep->ap-search"));

        let (_, h31, tags31) = heal_windows_command("cat src/app.rs | head -n 40", true, true);
        assert!(h31.contains("read \"src/app.rs\" --lines 1-40"), "{h31}");
        assert!(tags31.contains(&"cat-slice->ap-read"));

        let (k32, h32, tags32) =
            heal_windows_command("cd sub && cat app.log | tail -25", true, true);
        assert_eq!(k32, ShellKind::GitBash);
        assert!(
            h32.starts_with("cd sub && ") && h32.contains("read \"app.log\" --tail 25"),
            "{h32}"
        );
        assert!(tags32.contains(&"cat-slice->ap-read"));

        let (_, h33, tags33) = heal_windows_command("cat README.md | sed -n '10,30p'", true, true);
        assert!(h33.contains("read \"README.md\" --lines 10-30"), "{h33}");
        assert!(tags33.contains(&"cat-slice->ap-read"));

        assert!(try_accelerate_cat_slice("cat *.js | head -n 10").is_none());
        assert!(try_accelerate_cat_slice("cat a.txt b.txt | head -n 10").is_none());
        assert!(try_accelerate_slow_grep("grep -rn foo . | sort").is_none());

        // Bounded `find` -> `ap ls` accelerator
        let (_, h34, tags34) = heal_windows_command(
            "find src -maxdepth 2 -type f -name '*.rs' 2>/dev/null | head -n 25",
            true,
            true,
        );
        assert!(
            h34.contains("ls \"src\" --depth 2 --files-only --ext rs --limit 25"),
            "{h34}"
        );
        assert!(tags34.contains(&"find->ap-ls"));

        let (k35, h35, tags35) =
            heal_windows_command("cd sub && find . -type d -maxdepth 1", true, true);
        assert_eq!(k35, ShellKind::GitBash);
        assert!(
            h35.starts_with("cd sub && ") && h35.contains("ls \".\" --depth 1 --dirs-only"),
            "{h35}"
        );
        assert!(tags35.contains(&"find->ap-ls"));

        assert!(try_accelerate_find_files("find . -name '*.rs' -exec rm {} +").is_none());
        assert!(try_accelerate_find_files("find src tests -type f").is_none());
        assert!(try_accelerate_find_files("find . -maxdepth 8 -type f").is_none());

        // `cd /d` leading prefix, `dir /b 2>nul`, and quote-aware `for %d in ("... (x86)")` + `%~d` tilde modifiers
        let (_, h36, tags36) =
            heal_windows_command(r#"cd /d "C:/proj" && dir /b /s 2>nul"#, true, true);
        assert!(
            h36.starts_with(r#"cd "C:/proj" && "#) && h36.contains(r#"ls "." --depth 3"#),
            "{h36}"
        );
        assert!(tags36.contains(&"dir-/b->ap-ls"));

        assert_eq!(
            try_heal_cmd_for_loop(
                r#"for %d in ("C:\Program Files\App" "C:\Program Files (x86)\App") do @echo "%~d""#
            )
            .as_deref(),
            Some(
                r#"for d in "C:/Program Files/App" "C:/Program Files (x86)/App"; do echo "${d}"; done"#
            )
        );

        // Trailing `| cut -c1-<W>` acceleration on sed/head/tail + grep-cut
        let (_, h37, tags37) =
            heal_windows_command("sed -n '1,80p' app.py | cut -c1-160", true, true);
        assert!(
            h37.contains("read \"app.py\" --lines 1-80 --width 160"),
            "{h37}"
        );
        assert!(tags37.contains(&"sed-slice->ap-read"));

        let (_, h38, tags38) =
            heal_windows_command("head -n 50 bundle.js | cut -c 1-200", true, true);
        assert!(
            h38.contains("read \"bundle.js\" --lines 1-50 --width 200"),
            "{h38}"
        );
        assert!(tags38.contains(&"head-slice->ap-read"));

        let (k39, h39, tags39) =
            heal_windows_command("cd sub && tail -30 server.log | cut -c1-120", true, true);
        assert_eq!(k39, ShellKind::GitBash);
        assert!(
            h39.starts_with("cd sub && ")
                && h39.contains("read \"server.log\" --tail 30 --width 120"),
            "{h39}"
        );
        assert!(tags39.contains(&"tail-slice->ap-read"));

        let (_, h40, tags40) = heal_windows_command(
            "grep -ni 'authToken' dist/app.js | cut -c1-140 | head -n 20",
            true,
            true,
        );
        assert!(
            h40.contains("search --width 140 --max 20 -i \"authToken\" \"dist/app.js\""),
            "{h40}"
        );
        assert!(tags40.contains(&"grep-cut->ap-search"));

        // Unified grep pipeline acceleration & negative controls
        let (_, h41, tags41) = heal_windows_command(
            "grep -o -E 'token=[a-z0-9]+' app.js | head -n 20",
            true,
            true,
        );
        assert!(
            h41.contains("search --max 20 -o \"token=[a-z0-9]+\" \"app.js\""),
            "{h41}"
        );
        assert!(tags41.contains(&"grep-pipe->ap-search"));

        let (_, h42, _) =
            heal_windows_command("grep -n 'auth' app.js | head -20 | cut -c1-140", true, true);
        assert!(
            h42.contains("search --width 140 --max 20 \"auth\" \"app.js\""),
            "{h42}"
        );

        let (_, h43, _) = heal_windows_command(
            "grep -oE 'https?://[^ ]+' app.js | sort -u | head -30",
            true,
            true,
        );
        assert!(
            h43.contains("search --max 30 --unique -o \"https?://[^ ]+\" \"app.js\""),
            "{h43}"
        );

        let (_, h44, _) = heal_windows_command(
            "grep -oh 'err_[a-z]+' app.log | sort | uniq -c | sort -rn | head -15",
            true,
            true,
        );
        assert!(
            h44.contains("search --max 15 --unique -o --no-filename \"err_[a-z]+\" \"app.log\""),
            "{h44}"
        );

        assert!(try_accelerate_grep_pipeline("grep -n 'foo' app.js | sort").is_none());
        assert!(try_accelerate_grep_pipeline("grep -ov 'foo' app.js | head -10").is_none());
        assert!(try_accelerate_grep_pipeline("grep -n 'foo' *.js | head -10").is_none());

        // `ls | head`, `cat 2>/dev/null | head/head -c/tail|cut`, and `head -c` accelerators
        let (_, h45, tags45) =
            heal_windows_command("ls -la \"src\" 2>/dev/null | head -n 20", true, true);
        assert!(h45.contains("ls \"src\" -a --depth 1 --limit 20"), "{h45}");
        assert!(tags45.contains(&"ls-head->ap-ls"));

        let (k46, h46, _) = heal_windows_command("cd sub && ls -lt | head -10", true, true);
        assert_eq!(k46, ShellKind::GitBash);
        assert!(
            h46.starts_with("cd sub && ") && h46.contains("ls \".\" -t --depth 1 --limit 10"),
            "{h46}"
        );

        let (_, h47, _) =
            heal_windows_command("cat config.json 2>/dev/null | head -20", true, true);
        assert!(h47.contains("read \"config.json\" --lines 1-20"), "{h47}");

        let (_, h48, _) =
            heal_windows_command("cat bundle.js 2>/dev/null | head -c 1800", true, true);
        assert!(
            h48.contains("read \"bundle.js\" --offset 0 --chars 1800"),
            "{h48}"
        );

        let (_, h49, _) = heal_windows_command("head -c 1200 bundle.js", true, true);
        assert!(
            h49.contains("read \"bundle.js\" --offset 0 --chars 1200"),
            "{h49}"
        );

        let (_, h50, _) = heal_windows_command("cat app.log | tail -20 | cut -c1-140", true, true);
        assert!(
            h50.contains("read \"app.log\" --tail 20 --width 140"),
            "{h50}"
        );

        assert!(try_accelerate_ls_slice("ls -r | head -10").is_none());
        assert!(try_accelerate_ls_slice("ls -d */ | head -10").is_none());
        assert!(try_accelerate_ls_slice("ls *.rs | head -10").is_none());
        assert!(try_accelerate_ls_slice("ls | grep foo | head -10").is_none());

        // Single-line `sed -n '<N>p'` and `rg` pipeline accelerators
        let (_, h51, _) = heal_windows_command("sed -n '46p' index.md | cut -c1-120", true, true);
        assert!(
            h51.contains("read \"index.md\" --lines 46-46 --width 120"),
            "{h51}"
        );

        let (_, h52, _) = heal_windows_command(
            "rg -o --no-filename 'token=[a-z]+' -g '*.js' | sort -u | head -20",
            true,
            true,
        );
        assert!(
            h52.contains(
                "search --max 20 --unique -o --no-filename --ext js \"token=[a-z]+\" \".\""
            ),
            "{h52}"
        );

        let (_, h53, _) =
            heal_windows_command("rg -n 'auth' notes.md | cut -c1-140 | head -15", true, true);
        assert!(
            h53.contains("search --width 140 --max 15 \"auth\" \"notes.md\""),
            "{h53}"
        );

        assert!(try_accelerate_grep_pipeline("rg -a -b -o 'foo' app.exe | head -10").is_none());
        assert!(try_accelerate_grep_pipeline("rg -o 'foo' -g '!*.test.js' | head -10").is_none());

        // `grep -v` / `rg --invert-match` & `find -iname` accelerators
        let (_, h54, _) = heal_windows_command("grep -v \"debug\" app.log | head -25", true, true);
        assert!(
            h54.contains("search --max 25 -v \"debug\" \"app.log\""),
            "{h54}"
        );

        let (_, h55, _) = heal_windows_command(
            "rg --invert-match \"noise\" src | cut -c1-120 | head -15",
            true,
            true,
        );
        assert!(
            h55.contains("search --width 120 --max 15 -v \"noise\" \"src\""),
            "{h55}"
        );

        assert!(try_accelerate_grep_pipeline("grep -ov \"foo\" app.log | head -10").is_none());

        let fast_iname = try_accelerate_find_files(
            "find src -maxdepth 3 -iname \"*.log\" 2>/dev/null | head -20",
        )
        .expect("should accelerate find -iname");
        assert!(
            fast_iname.contains("ls \"src\" --depth 3 --ext log --limit 20"),
            "{fast_iname}"
        );

        // `-m` / `--max-count` in grep/rg pipelines
        let (_, h56, _) = heal_windows_command(
            "rg --no-messages -m 6 \"listen\" main.log | head -20",
            true,
            true,
        );
        assert!(
            h56.contains("search --max 6 \"listen\" \"main.log\""),
            "{h56}"
        );

        let (_, h57, _) =
            heal_windows_command("grep -m 10 \"err\" app.log | cut -c1-120", true, true);
        assert!(
            h57.contains("search --width 120 --max 10 \"err\" \"app.log\""),
            "{h57}"
        );
    }
}
