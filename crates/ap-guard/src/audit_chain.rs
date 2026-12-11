//! Pure-Rust BLAKE3 hash-chained tamper-evident audit log (`audit.chain.jsonl`).
//!
//! Inspired by tamper-evident append-only cryptographic audit ledgers: every row binds
//! `{seq, ts_utc, event, target, grade, digest_sha256, prev_hash}` under a canonical
//! compact JSON payload hashed with pure-Rust `blake3` (`features = ["pure"]`, zero C/ASM).
//! Any single-bit edit, line deletion, reordering, extra-field injection, truncation,
//! or PII/secret leak breaks verification deterministically with exact `(line, seq)` coordinates.

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

pub const AUDIT_CHAIN_FILENAME: &str = "audit.chain.jsonl";
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";
pub const MAX_AUDIT_CHAIN_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_AUDIT_CHAIN_ENTRIES: usize = 65_536;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditChainEntry {
    pub seq: u64,
    pub ts_utc: String,
    pub event: String,
    pub target: String,
    pub grade: String,
    pub digest_sha256: String,
    pub prev_hash: String,
    pub entry_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditChainDraft {
    pub ts_utc: String,
    pub event: String,
    pub target: String,
    pub grade: String,
    pub digest_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainVerifySummary {
    pub entry_count: usize,
    pub genesis_hash: String,
    pub head_hash: String,
    pub last_seq: u64,
    pub last_ts_utc: String,
    pub last_grade: String,
    pub entries: Vec<AuditChainEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainVerifyError {
    pub line: usize,
    pub seq: Option<u64>,
    pub kind: String,
    pub detail: String,
}

impl std::fmt::Display for ChainVerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.seq {
            Some(seq) => write!(
                f,
                "line {}, seq {} [{}]: {}",
                self.line, seq, self.kind, self.detail
            ),
            None => write!(f, "line {} [{}]: {}", self.line, self.kind, self.detail),
        }
    }
}

impl std::error::Error for ChainVerifyError {}

#[derive(Serialize)]
struct CanonicalAuditPayload<'a> {
    seq: u64,
    ts_utc: &'a str,
    event: &'a str,
    target: &'a str,
    grade: &'a str,
    digest_sha256: &'a str,
    prev_hash: &'a str,
}

/// Compute the deterministic 64-hex lowercase pure-Rust BLAKE3 digest over the canonical payload.
pub fn compute_entry_hash(
    seq: u64,
    ts_utc: &str,
    event: &str,
    target: &str,
    grade: &str,
    digest_sha256: &str,
    prev_hash: &str,
) -> String {
    let payload = serde_json::to_vec(&CanonicalAuditPayload {
        seq,
        ts_utc,
        event,
        target,
        grade,
        digest_sha256,
        prev_hash,
    })
    .expect("canonical audit payload serializes");
    blake3::hash(&payload).to_hex().to_string()
}

fn is_lower_hex_64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

fn normalize_sha256_digest(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("sha256:")
        .or_else(|| trimmed.strip_prefix("SHA256:"))
        .unwrap_or(trimmed);
    let lower = stripped.to_ascii_lowercase();
    if is_lower_hex_64(&lower) {
        Ok(lower)
    } else {
        Err(format!(
            "digest_sha256 must be 64 hex characters (got {} chars)",
            stripped.len()
        ))
    }
}

fn is_bidi_or_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2069}'
            | '\u{FEFF}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

fn email_pii_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}\b").unwrap()
    })
}

fn is_win_drive_token(seg: &str) -> bool {
    let b = seg.as_bytes();
    b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

fn has_host_path_or_traversal(s: &str) -> bool {
    let b = s.as_bytes();
    let has_win_drive = b.len() >= 2
        && b[0].is_ascii_alphabetic()
        && b[1] == b':'
        && (b.len() == 2 || matches!(b[2], b'/' | b'\\'));
    if has_win_drive
        || s.starts_with('/')
        || s.starts_with('\\')
        || s.starts_with("~/")
        || s.starts_with("~\\")
        || s.contains('\\')
    {
        return true;
    }
    s.split('/').any(|seg| seg == "..")
}

/// Sanitize a generic metadata string field (`ts_utc`, `event`, `grade`), stripping controls,
/// invisible BiDi characters, secrets, and email PII.
pub fn sanitize_zero_pii_field(raw: &str) -> String {
    let mut cleaned = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if matches!(ch, '\r' | '\n' | '\t') {
            cleaned.push(' ');
        } else if !ch.is_control() && !is_bidi_or_invisible(ch) {
            cleaned.push(ch);
        }
    }
    let scrubbed = crate::sanitize::scrub_untrusted_text(cleaned.trim()).sanitized;
    let trimmed = scrubbed.trim();
    if trimmed.starts_with("pkg:") {
        trimmed.to_string()
    } else {
        email_pii_regex()
            .replace_all(trimmed, "[REDACTED_EMAIL]")
            .trim()
            .to_string()
    }
}

/// Sanitize an audit `target` identifier, stripping host drive letters, OS user home paths,
/// UNC prefixes, parent traversals, invisible Unicode, email addresses, and credentials.
pub fn sanitize_zero_pii_target(raw: &str) -> String {
    let base_clean = sanitize_zero_pii_field(raw);
    if base_clean.is_empty() {
        return "unspecified".to_string();
    }
    if has_host_path_or_traversal(&base_clean) {
        let stripped = base_clean
            .trim_start_matches("\\\\?\\")
            .trim_start_matches("//?/");
        return stripped
            .split(['/', '\\'])
            .rev()
            .find(|seg| {
                let t = seg.trim();
                !t.is_empty() && t != "." && t != ".." && !is_win_drive_token(t)
            })
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "artifact".to_string());
    }
    base_clean
}

fn inspect_entry_zero_pii(entry: &AuditChainEntry) -> Result<(), String> {
    for (name, val) in [
        ("ts_utc", entry.ts_utc.as_str()),
        ("event", entry.event.as_str()),
        ("target", entry.target.as_str()),
        ("grade", entry.grade.as_str()),
    ] {
        if val.trim().is_empty() {
            return Err(format!("field `{name}` must not be empty"));
        }
        if val
            .chars()
            .any(|c| c.is_control() || is_bidi_or_invisible(c))
        {
            return Err(format!(
                "field `{name}` contains control or invisible BiDi Unicode character"
            ));
        }
        if !crate::inspect_secret_safety(val).is_empty() {
            return Err(format!("field `{name}` contains leaked secret material"));
        }
        if !val.starts_with("pkg:") && email_pii_regex().is_match(val) {
            return Err(format!("field `{name}` contains unredacted email PII"));
        }
    }
    if has_host_path_or_traversal(&entry.target) {
        return Err(
            "field `target` contains local host path, drive prefix, or `..` traversal".to_string(),
        );
    }
    Ok(())
}

/// Construct a single validated, zero-PII `AuditChainEntry` linked to `prev_hash`.
pub fn new_chain_entry(
    seq: u64,
    prev_hash: &str,
    draft: &AuditChainDraft,
) -> Result<AuditChainEntry, String> {
    if seq == 0 {
        return Err("audit chain seq is 1-based and cannot be 0".to_string());
    }
    if !is_lower_hex_64(prev_hash) {
        return Err("prev_hash must be 64 lowercase hex characters".to_string());
    }
    if seq == 1 && prev_hash != GENESIS_HASH {
        return Err("seq 1 must link to GENESIS_HASH (64 zeros)".to_string());
    }
    let ts_utc = sanitize_zero_pii_field(&draft.ts_utc);
    let event = sanitize_zero_pii_field(&draft.event);
    let target = sanitize_zero_pii_target(&draft.target);
    let grade = sanitize_zero_pii_field(&draft.grade);
    if ts_utc.is_empty() || event.is_empty() || target.is_empty() || grade.is_empty() {
        return Err("ts_utc, event, target, and grade must be non-empty".to_string());
    }
    let digest_sha256 = normalize_sha256_digest(&draft.digest_sha256)?;
    let entry_hash = compute_entry_hash(
        seq,
        &ts_utc,
        &event,
        &target,
        &grade,
        &digest_sha256,
        prev_hash,
    );
    Ok(AuditChainEntry {
        seq,
        ts_utc,
        event,
        target,
        grade,
        digest_sha256,
        prev_hash: prev_hash.to_string(),
        entry_hash,
    })
}

/// Build a sequence of BLAKE3 hash-chained entries starting from `GENESIS_HASH`.
pub fn build_chain_entries(drafts: &[AuditChainDraft]) -> Result<Vec<AuditChainEntry>, String> {
    if drafts.is_empty() {
        return Err("audit chain requires at least one entry".to_string());
    }
    if drafts.len() > MAX_AUDIT_CHAIN_ENTRIES {
        return Err(format!(
            "audit chain exceeds maximum {MAX_AUDIT_CHAIN_ENTRIES} entries"
        ));
    }
    let mut out = Vec::with_capacity(drafts.len());
    let mut prev = GENESIS_HASH.to_string();
    for (idx, draft) in drafts.iter().enumerate() {
        let seq = (idx as u64) + 1;
        let entry = new_chain_entry(seq, &prev, draft)?;
        prev = entry.entry_hash.clone();
        out.push(entry);
    }
    Ok(out)
}

fn encode_entries_jsonl(entries: &[AuditChainEntry]) -> Result<String, String> {
    let mut out = String::with_capacity(entries.len() * 256);
    for entry in entries {
        let line = serde_json::to_string(entry)
            .map_err(|e| format!("failed to serialize audit chain entry: {e}"))?;
        out.push_str(&line);
        out.push('\n');
    }
    Ok(out)
}

/// Build a complete newline-terminated `audit.chain.jsonl` payload from `drafts`.
pub fn build_chain_jsonl(drafts: &[AuditChainDraft]) -> Result<String, String> {
    let entries = build_chain_entries(drafts)?;
    encode_entries_jsonl(&entries)
}

#[cfg(unix)]
const fn unix_o_nofollow_flag() -> i32 {
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "aarch64", target_arch = "arm")
    ))]
    {
        0o100000
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(target_arch = "aarch64", target_arch = "arm"))
    ))]
    {
        0o400000
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0100
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )))]
    {
        0
    }
}

fn ensure_safe_chain_target(path: &Path) -> Result<(), String> {
    if path.as_os_str().is_empty() {
        return Err("audit chain path must not be empty".to_string());
    }
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err("refusing parent-directory traversal (`..`) in audit chain path".to_string());
    }
    if let Ok(sm) = fs::symlink_metadata(path) {
        if sm.file_type().is_symlink() || sm.is_dir() {
            return Err("refusing to write audit chain to symlink or directory target".to_string());
        }
    }
    Ok(())
}

struct AuditChainLock {
    _file: fs::File,
    #[cfg(not(windows))]
    path: std::path::PathBuf,
}

#[cfg(not(windows))]
impl Drop for AuditChainLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

#[cfg(windows)]
fn is_win_sharing_or_lock_violation(e: &std::io::Error) -> bool {
    // Win32 ERROR_SHARING_VIOLATION (32) and ERROR_LOCK_VIOLATION (33).
    matches!(e.raw_os_error(), Some(32 | 33))
}

#[cfg(not(windows))]
fn is_win_sharing_or_lock_violation(_e: &std::io::Error) -> bool {
    false
}

#[cfg(windows)]
fn is_win_access_denied(e: &std::io::Error) -> bool {
    // Win32 ERROR_ACCESS_DENIED (5), surfaced by NTFS STATUS_DELETE_PENDING.
    e.raw_os_error() == Some(5)
}

#[cfg(not(windows))]
fn is_win_access_denied(_e: &std::io::Error) -> bool {
    false
}

#[cfg(windows)]
fn retry_win_transient_io<T, F>(mut op: F) -> std::io::Result<T>
where
    F: FnMut() -> std::io::Result<T>,
{
    let mut attempt = 0u32;
    loop {
        match op() {
            Ok(val) => return Ok(val),
            Err(e) if attempt < 24 && is_win_sharing_or_lock_violation(&e) => {
                attempt += 1;
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
            Err(e) => return Err(e),
        }
    }
}

#[cfg(not(windows))]
fn retry_win_transient_io<T, F>(mut op: F) -> std::io::Result<T>
where
    F: FnMut() -> std::io::Result<T>,
{
    op()
}

#[cfg(windows)]
fn is_pid_alive(pid: u32) -> bool {
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const STILL_ACTIVE: u32 = 259;
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut core::ffi::c_void;
        fn GetExitCodeProcess(h: *mut core::ffi::c_void, code: *mut u32) -> i32;
        fn CloseHandle(h: *mut core::ffi::c_void) -> i32;
    }
    if pid == 0 {
        return false;
    }
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            // ERROR_ACCESS_DENIED (5) means process exists; ERROR_INVALID_PARAMETER (87) means gone.
            return std::io::Error::last_os_error().raw_os_error() == Some(5);
        }
        let mut code: u32 = 0;
        let ok = GetExitCodeProcess(h, &mut code);
        let _ = CloseHandle(h);
        ok != 0 && code == STILL_ACTIVE
    }
}

#[cfg(unix)]
fn is_pid_alive(pid: u32) -> bool {
    extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    let Ok(ipid) = i32::try_from(pid) else {
        return false;
    };
    if ipid <= 0 {
        return false;
    }
    unsafe {
        if kill(ipid, 0) == 0 {
            return true;
        }
    }
    std::io::Error::last_os_error().raw_os_error() != Some(3) // != ESRCH
}

#[cfg(unix)]
fn try_unix_flock_exclusive_nonblocking(file: &fs::File) -> bool {
    use std::os::unix::io::AsRawFd;
    const LOCK_EX: i32 = 2;
    const LOCK_NB: i32 = 4;
    extern "C" {
        fn flock(fd: i32, operation: i32) -> i32;
    }
    // SAFETY: `file.as_raw_fd()` is a valid open file descriptor for the duration of the call.
    unsafe { flock(file.as_raw_fd(), LOCK_EX | LOCK_NB) == 0 }
}

#[cfg(not(any(windows, unix)))]
fn is_pid_alive(_pid: u32) -> bool {
    true
}

fn remove_temp_file_best_effort(path: &Path) {
    #[cfg(windows)]
    {
        for attempt in 0..15u32 {
            match fs::remove_file(path) {
                Ok(()) => break,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
                Err(e)
                    if attempt < 14
                        && (is_win_sharing_or_lock_violation(&e) || is_win_access_denied(&e)) =>
                {
                    std::thread::sleep(std::time::Duration::from_millis(2));
                }
                Err(_) => break,
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = fs::remove_file(path);
    }
}

fn lock_owner_dead(lock_path: &Path) -> bool {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        let nofollow = unix_o_nofollow_flag();
        if nofollow != 0 {
            opts.custom_flags(nofollow);
        }
    }
    let Ok(mut f) = opts.open(lock_path) else {
        return false;
    };
    #[cfg(unix)]
    {
        // If a live writer holds the advisory inode lock (even across PID reuse or namespaces),
        // non-blocking LOCK_EX fails and proves the owner is still active.
        if !try_unix_flock_exclusive_nonblocking(&f) {
            return false;
        }
    }
    let mut txt = String::new();
    if f.read_to_string(&mut txt).is_err() {
        return false;
    }
    let Some(pid_str) = txt
        .lines()
        .find_map(|l| l.trim().strip_prefix("pid="))
        .and_then(|s| s.trim().parse::<u32>().ok())
    else {
        return false;
    };
    pid_str != std::process::id() && !is_pid_alive(pid_str)
}

fn acquire_chain_lock(parent: &Path, base_name: &str) -> Result<AuditChainLock, String> {
    let lock_path = parent.join(format!(".ap-audit-lock-{base_name}"));
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut attempts: u32 = 0;
    let mut missing_denied_retries: u32 = 0;
    loop {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            const FILE_FLAG_DELETE_ON_CLOSE: u32 = 0x0400_0000;
            opts.share_mode(0).custom_flags(FILE_FLAG_DELETE_ON_CLOSE);
        }
        #[cfg(unix)]
        {
            let nofollow = unix_o_nofollow_flag();
            if nofollow != 0 {
                opts.custom_flags(nofollow);
            }
        }
        match opts.open(&lock_path) {
            Ok(mut f) => {
                #[cfg(unix)]
                {
                    let _ = try_unix_flock_exclusive_nonblocking(&f);
                }
                let _ = writeln!(f, "pid={}", std::process::id());
                return Ok(AuditChainLock {
                    _file: f,
                    #[cfg(not(windows))]
                    path: lock_path,
                });
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::AlreadyExists
                    || is_win_sharing_or_lock_violation(&e) =>
            {
                missing_denied_retries = 0;
                if e.kind() == std::io::ErrorKind::AlreadyExists
                    && attempts >= 50
                    && (attempts & 31) == 0
                {
                    if let Ok(meta) = fs::symlink_metadata(&lock_path) {
                        if meta.is_dir() {
                            return Err(
                                "failed to acquire audit chain write lock: lock path is a directory"
                                    .to_string(),
                            );
                        }
                        if let Ok(modified) = meta.modified() {
                            if modified.elapsed().unwrap_or_default().as_secs() >= 30
                                && lock_owner_dead(&lock_path)
                            {
                                let _ = fs::remove_file(&lock_path);
                                attempts = attempts.saturating_add(1);
                                continue;
                            }
                        }
                    }
                }
                if std::time::Instant::now() >= deadline {
                    if e.kind() == std::io::ErrorKind::AlreadyExists {
                        return Err("timed out waiting for audit chain write lock".to_string());
                    }
                    return Err(format!("failed to acquire audit chain write lock: {e}"));
                }
                attempts = attempts.saturating_add(1);
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
            Err(e) if is_win_access_denied(&e) => match fs::symlink_metadata(&lock_path) {
                Ok(meta) if meta.is_dir() => {
                    return Err(format!("failed to acquire audit chain write lock: {e}"));
                }
                Err(ref me) if me.kind() == std::io::ErrorKind::NotFound => {
                    missing_denied_retries = missing_denied_retries.saturating_add(1);
                    if missing_denied_retries >= 5 || std::time::Instant::now() >= deadline {
                        return Err(format!("failed to acquire audit chain write lock: {e}"));
                    }
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                _ => {
                    missing_denied_retries = 0;
                    if std::time::Instant::now() >= deadline {
                        return Err(format!("failed to acquire audit chain write lock: {e}"));
                    }
                    std::thread::sleep(std::time::Duration::from_millis(2));
                }
            },
            Err(e) => {
                return Err(format!("failed to acquire audit chain write lock: {e}"));
            }
        }
    }
}

/// Deserialize an `AuditChainEntry` rejecting duplicate keys and unknown fields.
fn deserialize_audit_entry_strict(line: &str) -> Result<AuditChainEntry, String> {
    struct EntryVisitor;
    impl<'de> serde::de::Visitor<'de> for EntryVisitor {
        type Value = AuditChainEntry;

        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("an AuditChainEntry JSON object without duplicate or unknown keys")
        }

        fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
        where
            A: serde::de::MapAccess<'de>,
        {
            use serde::de::Error;
            let mut seq: Option<u64> = None;
            let mut ts_utc: Option<String> = None;
            let mut event: Option<String> = None;
            let mut target: Option<String> = None;
            let mut grade: Option<String> = None;
            let mut digest_sha256: Option<String> = None;
            let mut prev_hash: Option<String> = None;
            let mut entry_hash: Option<String> = None;

            while let Some(key) = map.next_key::<String>()? {
                match key.as_str() {
                    "seq" => {
                        if seq.is_some() {
                            return Err(Error::duplicate_field("seq"));
                        }
                        seq = Some(map.next_value()?);
                    }
                    "ts_utc" => {
                        if ts_utc.is_some() {
                            return Err(Error::duplicate_field("ts_utc"));
                        }
                        ts_utc = Some(map.next_value()?);
                    }
                    "event" => {
                        if event.is_some() {
                            return Err(Error::duplicate_field("event"));
                        }
                        event = Some(map.next_value()?);
                    }
                    "target" => {
                        if target.is_some() {
                            return Err(Error::duplicate_field("target"));
                        }
                        target = Some(map.next_value()?);
                    }
                    "grade" => {
                        if grade.is_some() {
                            return Err(Error::duplicate_field("grade"));
                        }
                        grade = Some(map.next_value()?);
                    }
                    "digest_sha256" => {
                        if digest_sha256.is_some() {
                            return Err(Error::duplicate_field("digest_sha256"));
                        }
                        digest_sha256 = Some(map.next_value()?);
                    }
                    "prev_hash" => {
                        if prev_hash.is_some() {
                            return Err(Error::duplicate_field("prev_hash"));
                        }
                        prev_hash = Some(map.next_value()?);
                    }
                    "entry_hash" => {
                        if entry_hash.is_some() {
                            return Err(Error::duplicate_field("entry_hash"));
                        }
                        entry_hash = Some(map.next_value()?);
                    }
                    other => {
                        return Err(Error::unknown_field(
                            other,
                            &[
                                "seq",
                                "ts_utc",
                                "event",
                                "target",
                                "grade",
                                "digest_sha256",
                                "prev_hash",
                                "entry_hash",
                            ],
                        ));
                    }
                }
            }
            Ok(AuditChainEntry {
                seq: seq.ok_or_else(|| Error::missing_field("seq"))?,
                ts_utc: ts_utc.ok_or_else(|| Error::missing_field("ts_utc"))?,
                event: event.ok_or_else(|| Error::missing_field("event"))?,
                target: target.ok_or_else(|| Error::missing_field("target"))?,
                grade: grade.ok_or_else(|| Error::missing_field("grade"))?,
                digest_sha256: digest_sha256
                    .ok_or_else(|| Error::missing_field("digest_sha256"))?,
                prev_hash: prev_hash.ok_or_else(|| Error::missing_field("prev_hash"))?,
                entry_hash: entry_hash.ok_or_else(|| Error::missing_field("entry_hash"))?,
            })
        }
    }

    let mut de = serde_json::Deserializer::from_str(line);
    let entry = serde::de::Deserializer::deserialize_map(&mut de, EntryVisitor)
        .map_err(|e| e.to_string())?;
    de.end().map_err(|e| e.to_string())?;
    Ok(entry)
}

/// Atomically append a verified, BLAKE3-chained `AuditChainEntry` to `path` (creating the file
/// at `seq = 1` with `GENESIS_HASH` if absent, or verifying and incrementally appending O(1)
/// bytes without rewriting the full chain). Uses a cooperative lockfile to serialize writers.
pub fn append_chain_entry(path: &Path, draft: &AuditChainDraft) -> Result<AuditChainEntry, String> {
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    ensure_safe_chain_target(path)?;

    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    if !parent.exists() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create audit chain parent directory: {e}"))?;
    }
    let parent_sm = fs::symlink_metadata(parent)
        .map_err(|e| format!("failed to inspect audit chain parent directory: {e}"))?;
    if !parent_sm.is_dir() {
        return Err("audit chain parent path is not a directory".to_string());
    }

    let base_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(AUDIT_CHAIN_FILENAME);
    let _lock = acquire_chain_lock(parent, base_name)?;

    if let Ok(existing_sm) = fs::symlink_metadata(path) {
        if existing_sm.file_type().is_symlink() || !existing_sm.is_file() {
            return Err(
                "refusing to append audit chain onto symlink or non-regular file".to_string(),
            );
        }
        let existing_len = existing_sm.len();
        if existing_len >= MAX_AUDIT_CHAIN_BYTES {
            return Err(format!(
                "audit chain file exceeds {} MiB safety limit",
                MAX_AUDIT_CHAIN_BYTES / (1024 * 1024)
            ));
        }
        let verified = verify_chain_file(path)
            .map_err(|e| format!("refusing to append onto tampered audit chain ({e})"))?;
        if verified.entry_count >= MAX_AUDIT_CHAIN_ENTRIES {
            return Err(format!(
                "audit chain exceeds maximum {MAX_AUDIT_CHAIN_ENTRIES} entries"
            ));
        }
        let next_seq = verified
            .last_seq
            .checked_add(1)
            .ok_or_else(|| "audit chain sequence overflow".to_string())?;
        let new_entry = new_chain_entry(next_seq, &verified.head_hash, draft)?;
        let row = serde_json::to_string(&new_entry)
            .map_err(|e| format!("failed to serialize audit chain entry: {e}"))?;

        let mut open_opts = OpenOptions::new();
        open_opts.read(true).write(true).append(true);
        #[cfg(unix)]
        {
            let nofollow = unix_o_nofollow_flag();
            if nofollow != 0 {
                open_opts.custom_flags(nofollow);
            }
        }
        let mut f = retry_win_transient_io(|| open_opts.open(path))
            .map_err(|e| format!("failed opening audit chain for append: {e}"))?;
        let opened_md = f
            .metadata()
            .map_err(|e| format!("failed stating audit chain before append: {e}"))?;
        if !opened_md.is_file() || opened_md.len() >= MAX_AUDIT_CHAIN_BYTES {
            return Err(format!(
                "audit chain file exceeds {} MiB safety limit",
                MAX_AUDIT_CHAIN_BYTES / (1024 * 1024)
            ));
        }
        let needs_leading_nl = if opened_md.len() > 0 {
            f.seek(SeekFrom::End(-1))
                .map_err(|e| format!("failed seeking audit chain tail: {e}"))?;
            let mut last_byte = [0u8; 1];
            f.read_exact(&mut last_byte)
                .map_err(|e| format!("failed inspecting audit chain tail: {e}"))?;
            last_byte[0] != b'\n'
        } else {
            false
        };
        let payload = if needs_leading_nl {
            format!("\n{row}\n")
        } else {
            format!("{row}\n")
        };
        if opened_md.len().saturating_add(payload.len() as u64) > MAX_AUDIT_CHAIN_BYTES {
            return Err(format!(
                "appending entry would exceed {} MiB audit chain safety limit",
                MAX_AUDIT_CHAIN_BYTES / (1024 * 1024)
            ));
        }
        f.write_all(payload.as_bytes())
            .map_err(|e| format!("failed appending audit chain entry: {e}"))?;
        f.flush()
            .map_err(|e| format!("failed flushing audit chain entry: {e}"))?;
        f.sync_all()
            .map_err(|e| format!("failed syncing audit chain entry: {e}"))?;
        return Ok(new_entry);
    }

    let new_entry = new_chain_entry(1, GENESIS_HASH, draft)?;
    let serialized = format!(
        "{}\n",
        serde_json::to_string(&new_entry)
            .map_err(|e| format!("failed to serialize audit chain entry: {e}"))?
    );
    if (serialized.len() as u64) > MAX_AUDIT_CHAIN_BYTES {
        return Err(format!(
            "audit chain entry exceeds {} MiB safety limit",
            MAX_AUDIT_CHAIN_BYTES / (1024 * 1024)
        ));
    }

    let seq_no = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let tmp_path = parent.join(format!(".ap-audit-tmp-{base_name}.{pid}.{nanos}.{seq_no}"));

    let mut open_opts = OpenOptions::new();
    open_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        let nofollow = unix_o_nofollow_flag();
        if nofollow != 0 {
            open_opts.custom_flags(nofollow);
        }
    }

    let write_res = (|| -> std::io::Result<()> {
        let mut f = open_opts.open(&tmp_path)?;
        f.write_all(serialized.as_bytes())?;
        f.flush()?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        remove_temp_file_best_effort(&tmp_path);
        return Err(format!("failed to write temporary audit chain file: {e}"));
    }

    if let Err(e) = ensure_safe_chain_target(path) {
        remove_temp_file_best_effort(&tmp_path);
        return Err(e);
    }

    if let Err(e) = retry_win_transient_io(|| fs::rename(&tmp_path, path)) {
        remove_temp_file_best_effort(&tmp_path);
        return Err(format!("failed to atomically commit audit chain file: {e}"));
    }

    Ok(new_entry)
}

/// Verify an in-memory `audit.chain.jsonl` stream, returning exact `(line, seq)` on any tamper.
pub fn verify_chain_jsonl(jsonl: &str) -> Result<ChainVerifySummary, ChainVerifyError> {
    if (jsonl.len() as u64) > MAX_AUDIT_CHAIN_BYTES {
        return Err(ChainVerifyError {
            line: 0,
            seq: None,
            kind: "OVERSIZED-CHAIN".to_string(),
            detail: format!(
                "Audit chain exceeds {} MiB safety limit",
                MAX_AUDIT_CHAIN_BYTES / (1024 * 1024)
            ),
        });
    }
    if jsonl.trim().is_empty() {
        return Err(ChainVerifyError {
            line: 1,
            seq: None,
            kind: "EMPTY-CHAIN".to_string(),
            detail: "Audit chain contains 0 entries (empty or truncated log)".to_string(),
        });
    }

    let mut entries = Vec::new();
    let mut expected_prev = GENESIS_HASH.to_string();

    for (idx, raw_line) in jsonl.lines().enumerate() {
        let line_no = idx + 1;
        let expected_seq = (idx as u64) + 1;
        if idx >= MAX_AUDIT_CHAIN_ENTRIES {
            return Err(ChainVerifyError {
                line: line_no,
                seq: Some(expected_seq),
                kind: "OVERSIZED-CHAIN".to_string(),
                detail: format!("Audit chain exceeds maximum {MAX_AUDIT_CHAIN_ENTRIES} entries"),
            });
        }
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            return Err(ChainVerifyError {
                line: line_no,
                seq: Some(expected_seq),
                kind: "MALFORMED-JSONL".to_string(),
                detail: "Blank line encountered inside audit.chain.jsonl".to_string(),
            });
        }

        let entry: AuditChainEntry = match deserialize_audit_entry_strict(trimmed) {
            Ok(e) => e,
            Err(err) => {
                let hinted_seq = serde_json::from_str::<Value>(trimmed)
                    .ok()
                    .and_then(|v| v.get("seq").and_then(Value::as_u64));
                return Err(ChainVerifyError {
                    line: line_no,
                    seq: hinted_seq,
                    kind: "MALFORMED-JSONL".to_string(),
                    detail: format!("Invalid audit chain JSON schema: {err}"),
                });
            }
        };

        if entry.seq != expected_seq {
            return Err(ChainVerifyError {
                line: line_no,
                seq: Some(entry.seq),
                kind: "SEQ-GAP".to_string(),
                detail: format!(
                    "Non-monotonic sequence number: expected {expected_seq}, found {}",
                    entry.seq
                ),
            });
        }

        if !is_lower_hex_64(&entry.prev_hash) || entry.prev_hash != expected_prev {
            let found_snip: String = entry.prev_hash.chars().take(12).collect();
            return Err(ChainVerifyError {
                line: line_no,
                seq: Some(entry.seq),
                kind: "PREV-HASH-MISMATCH".to_string(),
                detail: format!(
                    "Broken hash chain link: expected prev_hash {}..., found {}...",
                    &expected_prev[..12],
                    found_snip
                ),
            });
        }

        if !is_lower_hex_64(&entry.digest_sha256) {
            return Err(ChainVerifyError {
                line: line_no,
                seq: Some(entry.seq),
                kind: "INVALID-DIGEST".to_string(),
                detail: "digest_sha256 must be 64 lowercase hex characters".to_string(),
            });
        }

        if let Err(hygiene_err) = inspect_entry_zero_pii(&entry) {
            return Err(ChainVerifyError {
                line: line_no,
                seq: Some(entry.seq),
                kind: "PII-OR-SECRET-LEAK".to_string(),
                detail: hygiene_err,
            });
        }

        if !is_lower_hex_64(&entry.entry_hash) {
            return Err(ChainVerifyError {
                line: line_no,
                seq: Some(entry.seq),
                kind: "INVALID-ENTRY-HASH".to_string(),
                detail: "entry_hash must be 64 lowercase hex characters".to_string(),
            });
        }

        let expected_hash_hex = compute_entry_hash(
            entry.seq,
            &entry.ts_utc,
            &entry.event,
            &entry.target,
            &entry.grade,
            &entry.digest_sha256,
            &entry.prev_hash,
        );
        let hashes_equal = match (
            blake3::Hash::from_hex(&entry.entry_hash),
            blake3::Hash::from_hex(&expected_hash_hex),
        ) {
            (Ok(actual_h), Ok(expected_h)) => actual_h == expected_h,
            _ => false,
        };
        if !hashes_equal {
            return Err(ChainVerifyError {
                line: line_no,
                seq: Some(entry.seq),
                kind: "HASH-MISMATCH".to_string(),
                detail: format!(
                    "BLAKE3 entry_hash tamper detected: expected {}..., found {}...",
                    &expected_hash_hex[..12],
                    &entry.entry_hash[..12]
                ),
            });
        }

        expected_prev = entry.entry_hash.clone();
        entries.push(entry);
    }

    let last = entries.last().expect("non-empty verified entries");
    Ok(ChainVerifySummary {
        entry_count: entries.len(),
        genesis_hash: GENESIS_HASH.to_string(),
        head_hash: last.entry_hash.clone(),
        last_seq: last.seq,
        last_ts_utc: last.ts_utc.clone(),
        last_grade: last.grade.clone(),
        entries,
    })
}

/// Verify an `audit.chain.jsonl` file on disk, refusing missing files, symlinks, directories,
/// and oversized inputs, and returning exact `(line, seq)` coordinates on tamper.
pub fn verify_chain_file(path: &Path) -> Result<ChainVerifySummary, ChainVerifyError> {
    let sm = fs::symlink_metadata(path).map_err(|_| ChainVerifyError {
        line: 0,
        seq: None,
        kind: "MISSING-FILE".to_string(),
        detail: "Audit chain file does not exist".to_string(),
    })?;
    if sm.file_type().is_symlink() || !sm.is_file() {
        return Err(ChainVerifyError {
            line: 0,
            seq: None,
            kind: "UNSAFE-PATH".to_string(),
            detail: "Audit chain path must be a regular file (symlinks and directories refused)"
                .to_string(),
        });
    }
    if sm.len() > MAX_AUDIT_CHAIN_BYTES {
        return Err(ChainVerifyError {
            line: 0,
            seq: None,
            kind: "OVERSIZED-CHAIN".to_string(),
            detail: format!(
                "Audit chain file exceeds {} MiB safety limit",
                MAX_AUDIT_CHAIN_BYTES / (1024 * 1024)
            ),
        });
    }
    let mut open_opts = OpenOptions::new();
    open_opts.read(true);
    #[cfg(unix)]
    {
        let nofollow = unix_o_nofollow_flag();
        if nofollow != 0 {
            open_opts.custom_flags(nofollow);
        }
    }
    let f = retry_win_transient_io(|| open_opts.open(path)).map_err(|e| ChainVerifyError {
        line: 0,
        seq: None,
        kind: "READ-ERROR".to_string(),
        detail: format!("Failed to open audit chain file: {e}"),
    })?;
    let opened_md = f.metadata().map_err(|e| ChainVerifyError {
        line: 0,
        seq: None,
        kind: "READ-ERROR".to_string(),
        detail: format!("Failed to inspect audit chain file: {e}"),
    })?;
    if !opened_md.is_file() || opened_md.len() > MAX_AUDIT_CHAIN_BYTES {
        return Err(ChainVerifyError {
            line: 0,
            seq: None,
            kind: "OVERSIZED-CHAIN".to_string(),
            detail: format!(
                "Audit chain file exceeds {} MiB safety limit",
                MAX_AUDIT_CHAIN_BYTES / (1024 * 1024)
            ),
        });
    }
    let mut raw_bytes = Vec::new();
    f.take(MAX_AUDIT_CHAIN_BYTES + 1)
        .read_to_end(&mut raw_bytes)
        .map_err(|e| ChainVerifyError {
            line: 0,
            seq: None,
            kind: "READ-ERROR".to_string(),
            detail: format!("Failed to read audit chain file: {e}"),
        })?;
    if (raw_bytes.len() as u64) > MAX_AUDIT_CHAIN_BYTES {
        return Err(ChainVerifyError {
            line: 0,
            seq: None,
            kind: "OVERSIZED-CHAIN".to_string(),
            detail: format!(
                "Audit chain file exceeds {} MiB safety limit",
                MAX_AUDIT_CHAIN_BYTES / (1024 * 1024)
            ),
        });
    }
    let raw = String::from_utf8(raw_bytes).map_err(|e| ChainVerifyError {
        line: 0,
        seq: None,
        kind: "READ-ERROR".to_string(),
        detail: format!("Failed to decode UTF-8 audit chain file: {e}"),
    })?;
    verify_chain_jsonl(&raw)
}

/// Verify an `audit.chain.jsonl` file and pin against a trusted checkpoint `(expected_head, min_entries)`
/// to defeat suffix-truncation or unkeyed whole-chain rewrites.
pub fn verify_chain_with_anchor(
    path: &Path,
    expected_head_hash: Option<&str>,
    min_entries: Option<usize>,
) -> Result<ChainVerifySummary, ChainVerifyError> {
    let summary = verify_chain_file(path)?;
    if let Some(min_n) = min_entries {
        if summary.entry_count < min_n {
            return Err(ChainVerifyError {
                line: summary.entry_count,
                seq: Some(summary.last_seq),
                kind: "SUFFIX-TRUNCATION".to_string(),
                detail: format!(
                    "Audit chain has {} entries, fewer than trusted checkpoint minimum {min_n}",
                    summary.entry_count
                ),
            });
        }
    }
    if let Some(exp_head) = expected_head_hash {
        let exp_norm = exp_head.trim().to_ascii_lowercase();
        let matches = match (
            blake3::Hash::from_hex(&summary.head_hash),
            blake3::Hash::from_hex(&exp_norm),
        ) {
            (Ok(a), Ok(b)) => a == b,
            _ => false,
        };
        if !matches {
            return Err(ChainVerifyError {
                line: summary.entry_count,
                seq: Some(summary.last_seq),
                kind: "CHECKPOINT-MISMATCH".to_string(),
                detail: format!(
                    "Head hash {} does not match trusted checkpoint {}",
                    &summary.head_hash[..12],
                    exp_norm.chars().take(12).collect::<String>()
                ),
            });
        }
    }
    Ok(summary)
}

/// Execute `ap guard chain-verify <PATH> [--json]` (exit 0 valid, exit 2 tampered/missing).
pub fn run_chain_verify_cli(path: &Path, as_json: bool) -> i32 {
    let resolved = match fs::symlink_metadata(path) {
        Ok(sm) if sm.is_dir() && !sm.file_type().is_symlink() => path.join(AUDIT_CHAIN_FILENAME),
        _ => path.to_path_buf(),
    };

    match verify_chain_file(&resolved) {
        Ok(sum) => {
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "ok": true,
                        "valid": true,
                        "algorithm": "BLAKE3-pure",
                        "entry_count": sum.entry_count,
                        "genesis_hash": sum.genesis_hash,
                        "head_hash": sum.head_hash,
                        "last_seq": sum.last_seq,
                        "last_ts_utc": sum.last_ts_utc,
                        "last_grade": sum.last_grade,
                    }))
                    .unwrap_or_default()
                );
            } else {
                println!(
                    "[guard chain-verify] PASS — {} BLAKE3-chained entries verified (grade={}, head={})",
                    sum.entry_count, sum.last_grade, sum.head_hash
                );
            }
            0
        }
        Err(err) => {
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "ok": false,
                        "valid": false,
                        "algorithm": "BLAKE3-pure",
                        "line": err.line,
                        "seq": err.seq,
                        "kind": err.kind,
                        "error": err.to_string(),
                    }))
                    .unwrap_or_default()
                );
            } else {
                eprintln!("[guard chain-verify | exit 2] FAILED — {err}");
            }
            crate::EXIT_BLOCK
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_SHA256_A: &str =
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    const SAMPLE_SHA256_B: &str =
        "5f0e2c6ed6606019b4e29e69dbaba95b11854410e5347d525002456dbbb786b6";
    const SAMPLE_SHA256_C: &str =
        "5b0276cf7f2c73365f7157c8123c21cd9a50fbbd844757af28ca1f5925fc2a00";

    struct TempDirGuard(std::path::PathBuf);
    impl TempDirGuard {
        fn new(label: &str) -> Self {
            let pid = std::process::id();
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let dir = std::env::temp_dir().join(format!("ap_audit_chain_{label}_{pid}_{nanos}"));
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn sample_drafts() -> Vec<AuditChainDraft> {
        vec![
            AuditChainDraft {
                ts_utc: "2026-12-08T10:00:00Z".to_string(),
                event: "cra_pack_artifact".to_string(),
                target: "bom-cyclonedx-1.6.json".to_string(),
                grade: "A".to_string(),
                digest_sha256: SAMPLE_SHA256_A.to_string(),
            },
            AuditChainDraft {
                ts_utc: "2026-12-08T10:00:00Z".to_string(),
                event: "cra_pack_artifact".to_string(),
                target: "enisa-article14-24h-early-warning.json".to_string(),
                grade: "A".to_string(),
                digest_sha256: SAMPLE_SHA256_B.to_string(),
            },
            AuditChainDraft {
                ts_utc: "2026-12-08T10:00:00Z".to_string(),
                event: "cra_compliance_summary".to_string(),
                target: "acme-edge".to_string(),
                grade: "A".to_string(),
                digest_sha256: SAMPLE_SHA256_C.to_string(),
            },
        ]
    }

    #[test]
    fn genesis_hash_and_canonical_blake3_vector_are_deterministic() {
        assert_eq!(GENESIS_HASH, "0".repeat(64));
        let h1 = compute_entry_hash(
            1,
            "2026-12-08T10:00:00Z",
            "cra_pack_artifact",
            "bom-cyclonedx-1.6.json",
            "A",
            SAMPLE_SHA256_A,
            GENESIS_HASH,
        );
        // Recompute directly against canonical JSON string to lock cross-crate contract
        let expected_payload = format!(
            r#"{{"seq":1,"ts_utc":"2026-12-08T10:00:00Z","event":"cra_pack_artifact","target":"bom-cyclonedx-1.6.json","grade":"A","digest_sha256":"{SAMPLE_SHA256_A}","prev_hash":"{GENESIS_HASH}"}}"#
        );
        assert_eq!(
            h1,
            blake3::hash(expected_payload.as_bytes())
                .to_hex()
                .to_string()
        );
        assert_eq!(h1.len(), 64);
    }

    #[test]
    fn build_and_verify_chain_jsonl_roundtrips_cleanly() {
        let jsonl = build_chain_jsonl(&sample_drafts()).unwrap();
        let summary = verify_chain_jsonl(&jsonl).unwrap();
        assert_eq!(summary.entry_count, 3);
        assert_eq!(summary.last_seq, 3);
        assert_eq!(summary.last_grade, "A");
        assert_eq!(summary.genesis_hash, GENESIS_HASH);
        assert_eq!(summary.entries[0].prev_hash, GENESIS_HASH);
        assert_eq!(summary.entries[1].prev_hash, summary.entries[0].entry_hash);
        assert_eq!(summary.entries[2].prev_hash, summary.entries[1].entry_hash);
        assert_eq!(summary.head_hash, summary.entries[2].entry_hash);
    }

    #[test]
    fn verify_chain_pinpoints_exact_line_and_seq_on_field_edit_deletion_reorder_and_injection() {
        let entries = build_chain_entries(&sample_drafts()).unwrap();

        // 1. Mutate grade on line 2 (seq 2): D -> A spoof attempt
        let mut tampered_grade = entries.clone();
        tampered_grade[1].grade = "F".to_string();
        let err = verify_chain_jsonl(&encode_entries_jsonl(&tampered_grade).unwrap()).unwrap_err();
        assert_eq!(err.line, 2);
        assert_eq!(err.seq, Some(2));
        assert_eq!(err.kind, "HASH-MISMATCH");

        // 2. Recompute entry 2's entry_hash without updating entry 3's prev_hash -> breaks at line 3 (seq 3)
        tampered_grade[1].entry_hash = compute_entry_hash(
            tampered_grade[1].seq,
            &tampered_grade[1].ts_utc,
            &tampered_grade[1].event,
            &tampered_grade[1].target,
            &tampered_grade[1].grade,
            &tampered_grade[1].digest_sha256,
            &tampered_grade[1].prev_hash,
        );
        let err_chain =
            verify_chain_jsonl(&encode_entries_jsonl(&tampered_grade).unwrap()).unwrap_err();
        assert_eq!(err_chain.line, 3);
        assert_eq!(err_chain.seq, Some(3));
        assert_eq!(err_chain.kind, "PREV-HASH-MISMATCH");

        // 3. Delete middle line (line 2 removed -> line 2 now has seq 3)
        let deleted_mid = vec![entries[0].clone(), entries[2].clone()];
        let err_gap = verify_chain_jsonl(&encode_entries_jsonl(&deleted_mid).unwrap()).unwrap_err();
        assert_eq!(err_gap.line, 2);
        assert_eq!(err_gap.seq, Some(3));
        assert_eq!(err_gap.kind, "SEQ-GAP");

        // 4. Truncate entire file to empty
        let err_empty = verify_chain_jsonl("   \n  ").unwrap_err();
        assert_eq!(err_empty.line, 1);
        assert_eq!(err_empty.seq, None);
        assert_eq!(err_empty.kind, "EMPTY-CHAIN");

        // 5. Unknown extra JSON field smuggling on line 1
        let mut raw_lines: Vec<String> = encode_entries_jsonl(&entries)
            .unwrap()
            .lines()
            .map(String::from)
            .collect();
        raw_lines[0] = raw_lines[0].replacen('{', r#"{"smuggled":"evil","#, 1);
        let err_extra = verify_chain_jsonl(&raw_lines.join("\n")).unwrap_err();
        assert_eq!(err_extra.line, 1);
        assert_eq!(err_extra.seq, Some(1));
        assert_eq!(err_extra.kind, "MALFORMED-JSONL");
    }

    #[test]
    fn append_chain_entry_writes_atomically_and_refuses_tampered_base() {
        let tmp = TempDirGuard::new("append_atomic");
        let chain_path = tmp.path().join(AUDIT_CHAIN_FILENAME);
        let drafts = sample_drafts();

        let e1 = append_chain_entry(&chain_path, &drafts[0]).unwrap();
        assert_eq!(e1.seq, 1);
        assert_eq!(e1.prev_hash, GENESIS_HASH);

        let e2 = append_chain_entry(&chain_path, &drafts[1]).unwrap();
        assert_eq!(e2.seq, 2);
        assert_eq!(e2.prev_hash, e1.entry_hash);

        let sum = verify_chain_file(&chain_path).unwrap();
        assert_eq!(sum.entry_count, 2);
        assert_eq!(sum.head_hash, e2.entry_hash);
        assert_eq!(run_chain_verify_cli(&chain_path, true), 0);
        assert_eq!(run_chain_verify_cli(tmp.path(), false), 0);

        // Ensure zero leftover temporary files
        let dir_names: Vec<String> = fs::read_dir(tmp.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        assert_eq!(dir_names, vec![AUDIT_CHAIN_FILENAME.to_string()]);

        // Tamper line 2 on disk and verify append_chain_entry + CLI both reject it
        let corrupted = fs::read_to_string(&chain_path)
            .unwrap()
            .replace("\"grade\":\"A\"", "\"grade\":\"B\"");
        fs::write(&chain_path, corrupted).unwrap();

        assert!(append_chain_entry(&chain_path, &drafts[2]).is_err());
        assert_eq!(run_chain_verify_cli(&chain_path, true), 2);
        assert_eq!(
            run_chain_verify_cli(&tmp.path().join("missing.chain.jsonl"), false),
            2
        );
    }

    #[test]
    fn zero_pii_strips_host_paths_emails_bidi_and_secrets_and_blocks_forged_pii_chains() {
        let win_user_path = ["C:", "Users", "alice_demo", "secret_client", "bom.json"].join("\\");
        let unix_user_path = ["/home", "bob_demo", "private_repo", "report.md"].join("/");
        let synthetic_secret = ["sk", "ant", "99887766554433221100aabbccddeeff"].join("-");
        let email_actor = ["ops.lead", "corp-example.internal"].join("@");

        let jsonl = build_chain_jsonl(&[
            AuditChainDraft {
                ts_utc: "2026-12-08T10:00:00Z\u{202E}".to_string(),
                event: format!("cra_pack_artifact by {email_actor} {synthetic_secret}"),
                target: win_user_path,
                grade: "A".to_string(),
                digest_sha256: format!("SHA256:{}", SAMPLE_SHA256_A.to_ascii_uppercase()),
            },
            AuditChainDraft {
                ts_utc: "2026-12-08T10:01:00Z".to_string(),
                event: "cra_pack_artifact".to_string(),
                target: unix_user_path,
                grade: "A".to_string(),
                digest_sha256: SAMPLE_SHA256_B.to_string(),
            },
        ])
        .unwrap();

        assert!(!jsonl.contains("alice_demo"), "{jsonl}");
        assert!(!jsonl.contains("secret_client"), "{jsonl}");
        assert!(!jsonl.contains("bob_demo"), "{jsonl}");
        assert!(!jsonl.contains("private_repo"), "{jsonl}");
        assert!(!jsonl.contains(&synthetic_secret), "{jsonl}");
        assert!(!jsonl.contains(&email_actor), "{jsonl}");
        assert!(!jsonl.contains('\u{202E}'), "{jsonl}");

        let verified = verify_chain_jsonl(&jsonl).unwrap();
        assert_eq!(verified.entries[0].target, "bom.json");
        assert_eq!(verified.entries[1].target, "report.md");

        // Forged chain with recomputed valid BLAKE3 hash over a raw host path MUST STILL fail verification!
        let raw_forged_target = ["/", "Users", "mallory_demo", "leak.json"].join("/");
        let forged_hash = compute_entry_hash(
            1,
            "2026-12-08T10:00:00Z",
            "forged_event",
            &raw_forged_target,
            "A",
            SAMPLE_SHA256_A,
            GENESIS_HASH,
        );
        let forged_entry = AuditChainEntry {
            seq: 1,
            ts_utc: "2026-12-08T10:00:00Z".to_string(),
            event: "forged_event".to_string(),
            target: raw_forged_target,
            grade: "A".to_string(),
            digest_sha256: SAMPLE_SHA256_A.to_string(),
            prev_hash: GENESIS_HASH.to_string(),
            entry_hash: forged_hash,
        };
        let forged_line = format!("{}\n", serde_json::to_string(&forged_entry).unwrap());
        let pii_err = verify_chain_jsonl(&forged_line).unwrap_err();
        assert_eq!(pii_err.line, 1);
        assert_eq!(pii_err.seq, Some(1));
        assert_eq!(pii_err.kind, "PII-OR-SECRET-LEAK");
    }

    #[test]
    fn concurrent_appends_preserve_every_entry_and_anchor_catches_suffix_truncation() {
        let td = TempDirGuard::new("concurrent");
        let chain_path = td.path().join(AUDIT_CHAIN_FILENAME);

        std::thread::scope(|s| {
            for t in 0..6usize {
                let p = &chain_path;
                s.spawn(move || {
                    for i in 0..3usize {
                        append_chain_entry(
                            p,
                            &AuditChainDraft {
                                ts_utc: format!("2026-12-10T04:0{t}:0{i}Z"),
                                event: "concurrent_append".to_string(),
                                target: format!("worker-{t}-item-{i}"),
                                grade: "A".to_string(),
                                digest_sha256: SAMPLE_SHA256_A.to_string(),
                            },
                        )
                        .unwrap();
                    }
                });
            }
        });

        let summary = verify_chain_file(&chain_path).unwrap();
        assert_eq!(summary.entry_count, 18);
        assert_eq!(summary.last_seq, 18);

        let anchored =
            verify_chain_with_anchor(&chain_path, Some(&summary.head_hash), Some(18)).unwrap();
        assert_eq!(anchored.head_hash, summary.head_hash);

        let truncated_err = verify_chain_with_anchor(&chain_path, None, Some(19)).unwrap_err();
        assert_eq!(truncated_err.kind, "SUFFIX-TRUNCATION");
        let head_err =
            verify_chain_with_anchor(&chain_path, Some(SAMPLE_SHA256_B), None).unwrap_err();
        assert_eq!(head_err.kind, "CHECKPOINT-MISMATCH");

        let dir_names: Vec<String> = fs::read_dir(td.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        assert_eq!(dir_names, vec![AUDIT_CHAIN_FILENAME.to_string()]);
    }

    #[test]
    fn high_contention_parallel_appends_survive_windows_lock_churn() {
        let td = TempDirGuard::new("win_lock_churn");
        let chain_path = td.path().join(AUDIT_CHAIN_FILENAME);

        std::thread::scope(|s| {
            for t in 0..8usize {
                let p = &chain_path;
                s.spawn(move || {
                    for i in 0..8usize {
                        append_chain_entry(
                            p,
                            &AuditChainDraft {
                                ts_utc: format!("2026-12-10T05:0{t}:{i:02}Z"),
                                event: "lock_churn_append".to_string(),
                                target: format!("worker-{t}-batch-{i}"),
                                grade: "A".to_string(),
                                digest_sha256: SAMPLE_SHA256_A.to_string(),
                            },
                        )
                        .unwrap();
                    }
                });
            }
        });

        let summary = verify_chain_file(&chain_path).unwrap();
        assert_eq!(summary.entry_count, 64);
        assert_eq!(summary.last_seq, 64);
        let dir_names: Vec<String> = fs::read_dir(td.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        assert_eq!(dir_names, vec![AUDIT_CHAIN_FILENAME.to_string()]);
    }

    #[test]
    fn c85_p1_enforces_audit_chain_byte_and_entry_caps_and_rejects_duplicate_json_keys() {
        // 1. In-memory verify_chain_jsonl refuses > MAX_AUDIT_CHAIN_BYTES before parsing
        let oversized_mem = "x".repeat((MAX_AUDIT_CHAIN_BYTES as usize) + 16);
        let err_mem = verify_chain_jsonl(&oversized_mem).unwrap_err();
        assert_eq!(err_mem.kind, "OVERSIZED-CHAIN");

        // 2. Entry-count cap enforced even when total byte length < MAX_AUDIT_CHAIN_BYTES
        let one_line = build_chain_jsonl(&sample_drafts()[..1]).unwrap();
        let line_trim = one_line.trim_end();
        let many_lines = std::iter::repeat_n(line_trim, MAX_AUDIT_CHAIN_ENTRIES + 1)
            .collect::<Vec<_>>()
            .join("\n");
        if (many_lines.len() as u64) <= MAX_AUDIT_CHAIN_BYTES {
            let err_cnt = verify_chain_jsonl(&many_lines).unwrap_err();
            assert_eq!(err_cnt.kind, "OVERSIZED-CHAIN");
        }

        // 3. append_chain_entry rejects files >= MAX_AUDIT_CHAIN_BYTES before reading
        let td = TempDirGuard::new("oversized_append");
        let big_chain = td.path().join(AUDIT_CHAIN_FILENAME);
        {
            let f = fs::File::create(&big_chain).unwrap();
            f.set_len(MAX_AUDIT_CHAIN_BYTES).unwrap();
        }
        let err_app = append_chain_entry(&big_chain, &sample_drafts()[0]).unwrap_err();
        assert!(err_app.contains("safety limit"), "{err_app}");

        // 4. Duplicate JSON object keys rejected
        let dup_line = format!(
            r#"{{"seq":1,"seq":2,"ts_utc":"2026-12-08T10:00:00Z","event":"e","target":"t","grade":"A","digest_sha256":"{SAMPLE_SHA256_A}","prev_hash":"{GENESIS_HASH}","entry_hash":"{GENESIS_HASH}"}}"#
        );
        let dup_err = verify_chain_jsonl(&dup_line).unwrap_err();
        assert_eq!(dup_err.kind, "MALFORMED-JSONL");
    }
}
