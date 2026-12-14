use clap::{Parser, Subcommand};
use regex::Regex;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub mod error_hydrate;
pub mod spill;

static SIEVE_LOCK_SEQ: AtomicU64 = AtomicU64::new(0);
static SIEVE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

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

fn has_explicit_sieve_home() -> bool {
    std::env::var("SIEVE_HOME")
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false)
}

pub const DEFAULT_MAX_STORE_BYTES: u64 = 18 * 1024 * 1024;
pub const PASSTHROUGH_BYTES: usize = 1200;
pub const DEFAULT_INLINE_BUDGET_BYTES: usize = 8800;
pub const DEFAULT_DIGEST_TTL_SECS: u64 = 3600;
pub const MAX_DIGEST_CACHE_FILE_BYTES: u64 = 32 * 1024 * 1024;
const MAX_DIGEST_QUERY_BYTES: usize = 1024;
const MAX_DIGEST_REGEX_COMPILED_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DigestSectionSpan {
    pub level: usize,
    pub title: String,
    pub start_line: usize,
    pub end_line: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DigestCacheMeta {
    pub key: String,
    pub content_sha256: String,
    pub source: String,
    pub format: String,
    pub created_epoch: u64,
    pub ttl_secs: u64,
    pub raw_bytes: usize,
    pub total_lines: usize,
    pub sections: Vec<DigestSectionSpan>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DigestCacheEntry {
    pub meta: DigestCacheMeta,
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Comparison {
    pub decision: String,
    pub baseline_bytes: usize,
    pub candidate_bytes: Option<usize>,
    pub required: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SieveResult {
    pub id: String,
    pub mode: String,
    pub exit_code: i32,
    pub raw_bytes: usize,
    pub digest_bytes: usize,
    #[serde(default)]
    pub saved_pct: f64,
    pub raw_tokens_est: usize,
    pub digest_tokens_est: usize,
    pub rendered: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comparison: Option<Comparison>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchHit {
    pub id: String,
    pub label: String,
    pub snippet: String,
}

#[derive(Parser, Debug)]
#[command(
    name = "sieve",
    about = "Lossless output compressor & SQLite FTS5 flight recorder"
)]
struct Cli {
    #[command(subcommand)]
    subcmd: SubCmd,
}

#[derive(Subcommand, Debug)]
enum SubCmd {
    /// Run a command and compress its output losslessly
    Run {
        /// Apply a named local tool filter (ap only). Omit to use the standard digest.
        #[arg(long = "mod", value_name = "NAME")]
        tool_mod: Option<String>,
        /// Compare a tool Mod with the standard digest on one run. Pick it only if shorter.
        #[arg(long, value_name = "NAME", conflicts_with = "tool_mod")]
        compare: Option<String>,
        /// Require this literal in both input and candidate. Repeat for more checks.
        #[arg(long, value_name = "TEXT", requires = "compare")]
        keep: Vec<String>,
        #[arg(long)]
        json: bool,
        /// Maximum inline digest byte budget (UTF-8 safe, default: 8800 bytes / <8.8 KB)
        #[arg(long = "inline-budget", default_value_t = DEFAULT_INLINE_BUDGET_BYTES)]
        inline_budget: usize,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        cmd: Vec<String>,
    },
    /// Read stdin and compress losslessly
    Pipe {
        /// Apply a named local tool filter (ap only). Omit to use the standard digest.
        #[arg(long = "mod", value_name = "NAME", conflicts_with_all = ["lines", "section", "query"])]
        tool_mod: Option<String>,
        /// Compare a tool Mod with the standard digest on the same input.
        #[arg(long, value_name = "NAME", conflicts_with_all = ["tool_mod", "lines", "section", "query"])]
        compare: Option<String>,
        /// Require this literal in both input and candidate. Repeat for more checks.
        #[arg(long, value_name = "TEXT", requires = "compare")]
        keep: Vec<String>,
        #[arg(long, default_value = "stdin")]
        label: String,
        /// Maximum inline digest byte budget (UTF-8 safe, default: 8800 bytes / <8.8 KB)
        #[arg(long = "inline-budget", default_value_t = DEFAULT_INLINE_BUDGET_BYTES)]
        inline_budget: usize,
        /// Optional 1-based line range drill-down (`A:B` or `A-B`)
        #[arg(long)]
        lines: Option<String>,
        /// Optional structural section heading drill-down
        #[arg(long, alias = "heading")]
        section: Option<String>,
        /// Optional regex/keyword drill-down filter
        #[arg(short = 'q', long)]
        query: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Retrieve exact raw slices by archive id (or 1h digest cache key)
    Peek {
        id: String,
        #[arg(long)]
        lines: Option<String>,
        #[arg(long, alias = "heading")]
        section: Option<String>,
        #[arg(short = 'q', long, alias = "query")]
        grep: Option<String>,
        /// Accepted for grep `-i` muscle-memory compatibility (sieve grep is already case-insensitive)
        #[arg(short = 'i', long = "ignore-case")]
        _ignore_case: bool,
        #[arg(short = 'C', long, default_value_t = 3)]
        context: usize,
        #[arg(long, default_value_t = 10)]
        max_hits: usize,
        #[arg(long)]
        json_path: Option<String>,
        /// Maximum output characters to return (UTF-8 safe)
        #[arg(long = "max-chars", alias = "max_chars", alias = "chars")]
        max_chars: Option<usize>,
        /// Maximum output byte budget (UTF-8 safe)
        #[arg(long = "inline-budget")]
        inline_budget: Option<usize>,
        /// Starting character offset for paging huge single-line JSON or text outputs
        #[arg(long = "char-offset", alias = "char_offset", default_value_t = 0)]
        char_offset: usize,
        /// Emit raw lines without `L<n>:` prefixes or truncation footers (safe for `| python -c json.load`)
        #[arg(long)]
        raw: bool,
        /// Pretty-print valid JSON before slicing/outputting
        #[arg(long)]
        pretty: bool,
    },
    /// Sub-millisecond SQLite FTS5 full-text search across all archived outputs
    Search {
        query: String,
        #[arg(long, default_value_t = 8)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Bounded maintenance: prune oldest/expired archives & VACUUM SQLite FTS5 store
    Prune {
        /// Maximum retained raw+meta store size per directory in MiB (default: 64)
        #[arg(long = "max-mb", default_value_t = 64)]
        max_mb: u64,
        /// Optional maximum age in hours (archives older than this are removed)
        #[arg(long = "max-age-hours")]
        max_age_hours: Option<u64>,
        /// Run SQLite WAL checkpoint + VACUUM after deleting pruned rows
        #[arg(long)]
        vacuum: bool,
        /// Emit structured JSON summary
        #[arg(long)]
        json: bool,
    },
}

fn log_regexes() -> &'static (Regex, Regex, Regex) {
    static RE: OnceLock<(Regex, Regex, Regex)> = OnceLock::new();
    RE.get_or_init(|| {
        let err_re = Regex::new(
            r#"(?i)(traceback \(most recent call last\)|^\s*file ".*", line \d+|\b(?:error|exception|failed|failure|fatal|panic|assertionerror|typeerror|valueerror|keyerror|syntaxerror|segfault)\b|^E\s+|^FAIL[:\s]|^ERROR[:\s])"#,
        )
        .unwrap();
        let ts_re = Regex::new(r"\b\d{2,4}[-/:]\d{2}[-/:]\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?\b").unwrap();
        let num_re = Regex::new(r"\d+").unwrap();
        (err_re, ts_re, num_re)
    })
}

fn trunc_chars(s: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for (i, ch) in s.chars().enumerate() {
        if i >= max_chars {
            break;
        }
        out.push(ch);
    }
    out
}

fn est_tokens(text: &str) -> usize {
    if text.is_empty() {
        0
    } else {
        text.len().div_ceil(4).max(1)
    }
}

pub fn global_sieve_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .filter(|p| !p.as_os_str().is_empty())
        .map(|h| h.join(".ap").join("sieve"))
}

fn store_dir_readonly(cwd: &Path) -> PathBuf {
    match std::env::var("SIEVE_HOME") {
        Ok(v) if !v.trim().is_empty() => PathBuf::from(v),
        _ => cwd.join(".sieve"),
    }
}

pub fn store_dir(cwd: &Path) -> PathBuf {
    let base = store_dir_readonly(cwd);
    let _ = fs::create_dir_all(&base);
    let gi = base.join(".gitignore");
    if !gi.exists() {
        let _ = fs::write(&gi, "*\n");
    }
    base
}

struct SieveLockGuard {
    lock_path: PathBuf,
    token: String,
}

impl Drop for SieveLockGuard {
    fn drop(&mut self) {
        let owns_lock = fs::read_to_string(&self.lock_path)
            .map(|cur| cur.trim() == self.token)
            .unwrap_or(false);
        if !owns_lock {
            return;
        }
        for attempt in 0..12u64 {
            match fs::remove_file(&self.lock_path) {
                Ok(()) => return,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
                Err(_) if attempt < 11 => {
                    std::thread::sleep(Duration::from_millis(2 + attempt * 2));
                }
                Err(_) => return,
            }
        }
    }
}

fn parse_lock_pid(content: &str) -> Option<u32> {
    content
        .split_whitespace()
        .find_map(|tok| tok.strip_prefix("pid=")?.parse::<u32>().ok())
}

#[cfg(windows)]
fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut core::ffi::c_void;
        fn GetExitCodeProcess(handle: *mut core::ffi::c_void, code: *mut u32) -> i32;
        fn CloseHandle(handle: *mut core::ffi::c_void) -> i32;
    }
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const STILL_ACTIVE: u32 = 259;
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if h.is_null() {
        // ERROR_INVALID_PARAMETER (87) proves the PID does not exist; treat ERROR_ACCESS_DENIED (5)
        // or any other transient failure conservatively as alive so active locks are never stolen.
        return std::io::Error::last_os_error().raw_os_error() != Some(87);
    }
    let mut exit_code: u32 = 0;
    let ok = unsafe { GetExitCodeProcess(h, &mut exit_code) };
    unsafe {
        let _ = CloseHandle(h);
    }
    ok != 0 && exit_code == STILL_ACTIVE
}

#[cfg(unix)]
fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    let rc = unsafe { kill(pid as i32, 0) };
    if rc == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(1)
}

#[cfg(not(any(windows, unix)))]
fn is_pid_alive(_pid: u32) -> bool {
    true
}

fn acquire_sieve_lock(store: &Path) -> Result<SieveLockGuard, String> {
    let _ = fs::create_dir_all(store);
    let lock_path = store.join("index.sqlite.lock");
    let deadline = Instant::now() + Duration::from_secs(12);
    let pid = std::process::id();
    let seq = SIEVE_LOCK_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let token = format!("pid={pid} seq={seq} ns={nanos}");
    let mut attempt = 0u64;
    loop {
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock_path)
        {
            Ok(mut f) => {
                let _ = writeln!(f, "{token}");
                let _ = f.flush();
                return Ok(SieveLockGuard { lock_path, token });
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::AlreadyExists
                    || (cfg!(windows)
                        && (e.kind() == std::io::ErrorKind::PermissionDenied
                            || matches!(e.raw_os_error(), Some(5) | Some(32)))) =>
            {
                if let Ok(meta) = fs::metadata(&lock_path) {
                    if let Ok(mtime) = meta.modified() {
                        if let Ok(age) = SystemTime::now().duration_since(mtime) {
                            let dead_holder = age >= Duration::from_millis(500)
                                && fs::read_to_string(&lock_path)
                                    .ok()
                                    .and_then(|s| parse_lock_pid(&s))
                                    .map(|holder| !is_pid_alive(holder))
                                    .unwrap_or(false);
                            if dead_holder || age >= Duration::from_secs(8) {
                                let _ = fs::remove_file(&lock_path);
                                continue;
                            }
                        }
                    }
                }
                if Instant::now() >= deadline {
                    return Err(format!(
                        "timed out acquiring sieve lock {}",
                        lock_path.display()
                    ));
                }
                attempt = attempt.saturating_add(1);
                let jitter = ((pid as u64).wrapping_mul(31) + attempt * 17) % 19;
                std::thread::sleep(Duration::from_millis(6 + jitter));
            }
            Err(e) => return Err(format!("open sieve lock {}: {e}", lock_path.display())),
        }
    }
}

fn write_file_atomic(dst: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let parent = dst.parent().unwrap_or_else(|| Path::new("."));
    let seq = SIEVE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(
        ".{}.tmp.{}.{}",
        dst.file_name().and_then(|s| s.to_str()).unwrap_or("sieve"),
        std::process::id(),
        seq
    ));
    let mut f = fs::File::create(&tmp)?;
    f.write_all(bytes)?;
    drop(f);
    #[cfg(windows)]
    {
        for attempt in 0..8u64 {
            if fs::rename(&tmp, dst).is_ok() {
                return Ok(());
            }
            if dst.exists() {
                let _ = fs::remove_file(dst);
                if fs::rename(&tmp, dst).is_ok() {
                    return Ok(());
                }
            }
            if attempt < 7 {
                std::thread::sleep(Duration::from_millis(4 + attempt * 3));
            }
        }
        let res = fs::write(dst, bytes);
        let _ = fs::remove_file(&tmp);
        res
    }
    #[cfg(not(windows))]
    {
        let res = fs::rename(&tmp, dst);
        if res.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        res
    }
}

fn open_sieve_db(db_path: &Path) -> rusqlite::Result<Connection> {
    let conn = Connection::open(db_path)?;
    let _ = conn.busy_timeout(Duration::from_millis(8000));
    Ok(conn)
}

fn ensure_chunks_table(conn: &Connection) -> rusqlite::Result<()> {
    let _ = conn.pragma_update(None, "journal_mode", "WAL");
    let _ = conn.pragma_update(None, "synchronous", "NORMAL");
    conn.execute_batch(
        "CREATE VIRTUAL TABLE IF NOT EXISTS chunks USING fts5(id UNINDEXED, label, content);",
    )
}

fn backfilled_cache() -> &'static Mutex<HashMap<PathBuf, u128>> {
    static CACHE: OnceLock<Mutex<HashMap<PathBuf, u128>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn store_dir_mtime_nanos(store: &Path) -> Option<u128> {
    fs::metadata(store)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
}

fn upsert_chunk_tx(
    conn: &Connection,
    item_id: &str,
    label: &str,
    raw_text: &str,
) -> rusqlite::Result<()> {
    let tx = conn.unchecked_transaction()?;
    tx.execute("DELETE FROM chunks WHERE id = ?1", params![item_id])?;
    tx.execute(
        "INSERT INTO chunks(id, label, content) VALUES (?1, ?2, ?3)",
        params![item_id, label, raw_text],
    )?;
    tx.commit()
}

fn index_archive(store: &Path, item_id: &str, label: &str, raw_text: &str) -> Result<(), String> {
    let _lock = acquire_sieve_lock(store)?;
    if !store.join(format!("{item_id}.raw")).is_file() {
        return Ok(());
    }
    let db_path = store.join("index.sqlite");
    let conn = open_sieve_db(&db_path).map_err(|e| format!("open index.sqlite: {e}"))?;
    ensure_chunks_table(&conn).map_err(|e| format!("init chunks fts5: {e}"))?;
    upsert_chunk_tx(&conn, item_id, label, raw_text)
        .map_err(|e| format!("upsert chunk {item_id}: {e}"))?;
    if let Some(mt) = store_dir_mtime_nanos(store) {
        if let Ok(mut guard) = backfilled_cache().lock() {
            guard.insert(store.to_path_buf(), mt);
        }
    }
    Ok(())
}

fn delete_chunk_ids(conn: &Connection, ids: &[String]) {
    for chunk in ids.chunks(64) {
        if chunk.is_empty() {
            continue;
        }
        let placeholders = (1..=chunk.len())
            .map(|i| format!("?{i}"))
            .collect::<Vec<_>>()
            .join(",");
        let sql = format!("DELETE FROM chunks WHERE id IN ({placeholders})");
        if let Ok(mut stmt) = conn.prepare(&sql) {
            let params_iter = chunk.iter().map(|s| s as &dyn rusqlite::ToSql);
            let _ = stmt.execute(rusqlite::params_from_iter(params_iter));
        }
    }
}

fn rebuild_fts_from_surviving(
    conn: &Connection,
    store: &Path,
    surviving_ids: &std::collections::HashSet<String>,
) {
    let _ = conn.execute_batch(
        "DROP TABLE IF EXISTS chunks;\
         CREATE VIRTUAL TABLE chunks USING fts5(id UNINDEXED, label, content);",
    );
    if let Ok(tx) = conn.unchecked_transaction() {
        for id in surviving_ids {
            let raw_p = store.join(format!("{id}.raw"));
            let meta_p = store.join(format!("{id}.meta.json"));
            let label = fs::read_to_string(&meta_p)
                .ok()
                .and_then(|s| serde_json::from_str::<Value>(&s).ok())
                .and_then(|v| v.get("label").and_then(Value::as_str).map(str::to_string))
                .unwrap_or_else(|| "archive".to_string());
            if let Ok(raw_text) = fs::read_to_string(&raw_p) {
                let _ = tx.execute(
                    "INSERT INTO chunks(id, label, content) VALUES (?1, ?2, ?3)",
                    params![id, label, raw_text],
                );
            }
        }
        let _ = tx.commit();
    }
}

fn collect_orphan_chunk_ids(
    conn: &Connection,
    surviving_ids: &std::collections::HashSet<String>,
) -> Vec<String> {
    let mut orphans = Vec::new();
    if let Ok(mut st) = conn.prepare("SELECT id FROM chunks") {
        if let Ok(rows) = st.query_map([], |r| r.get::<_, String>(0)) {
            for id in rows.flatten() {
                if !surviving_ids.contains(&id) {
                    orphans.push(id);
                }
            }
        }
    }
    orphans
}

fn maybe_compact_sieve_db(
    conn: &Connection,
    db_bytes: u64,
    total_raw_bytes: u64,
    min_db_bytes: u64,
) -> bool {
    if db_bytes > min_db_bytes && db_bytes > total_raw_bytes.saturating_mul(2) {
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE); VACUUM;")
            .is_ok()
    } else {
        false
    }
}

fn prune_ring_buffer(store: &Path, max_bytes: u64) {
    let Ok(_lock) = acquire_sieve_lock(store) else {
        return;
    };
    let Ok(rd) = fs::read_dir(store) else { return };
    let mut raw_files: Vec<(u64, u64, String, PathBuf)> = Vec::new();
    let mut total = 0u64;
    for entry in rd.flatten() {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) == Some("raw") {
            let Some(stem) = p.file_stem().and_then(|s| s.to_str()).map(str::to_string) else {
                continue;
            };
            if let Ok(meta) = entry.metadata() {
                let sz = meta.len();
                let mtime = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(0);
                total += sz;
                raw_files.push((mtime, sz, stem, p));
            }
        }
    }
    raw_files.sort_by_key(|x| x.0);
    let mut idx = 0usize;
    let mut removed_ids: Vec<String> = Vec::new();
    // Bound synchronous eviction per hot-path call so huge backlogs drain incrementally without stalling.
    while total > max_bytes && raw_files.len().saturating_sub(idx) > 1 && removed_ids.len() < 32 {
        let (_, sz, ref stem, ref victim) = raw_files[idx];
        let _ = fs::remove_file(victim);
        let _ = fs::remove_file(victim.with_extension("meta.json"));
        removed_ids.push(stem.clone());
        total = total.saturating_sub(sz);
        idx += 1;
    }

    let db_path = store.join("index.sqlite");
    if !db_path.is_file() {
        return;
    }
    let db_bytes = fs::metadata(&db_path).map(|m| m.len()).unwrap_or(0);
    let need_vacuum = db_bytes > 24 * 1024 * 1024 && db_bytes > total.saturating_mul(2);
    if removed_ids.is_empty() && !need_vacuum {
        return;
    }
    // Synchronously delete evicted IDs from FTS5 in <1ms; compact automatically when index.sqlite
    // bloats above 24 MiB and > 2x live .raw bytes under the already-held SieveLockGuard.
    if let Ok(conn) = open_sieve_db(&db_path) {
        if !removed_ids.is_empty() {
            delete_chunk_ids(&conn, &removed_ids);
        }
        if need_vacuum {
            let _ = maybe_compact_sieve_db(&conn, db_bytes, total, 24 * 1024 * 1024);
        }
    }
}

pub fn prune_store(
    store: &Path,
    max_bytes: u64,
    max_age_hours: Option<u64>,
    vacuum: bool,
) -> Value {
    if !store.is_dir() {
        return json!({
            "store": store.display().to_string(),
            "exists": false,
            "removed_entries": 0,
            "freed_bytes": 0,
            "remaining_bytes": 0,
            "vacuumed": false,
        });
    }
    let _lock = match acquire_sieve_lock(store) {
        Ok(g) => g,
        Err(e) => {
            return json!({
                "store": store.display().to_string(),
                "exists": true,
                "error": e,
                "removed_entries": 0,
                "freed_bytes": 0,
                "remaining_bytes": 0,
                "vacuumed": false,
            });
        }
    };
    let Ok(rd) = fs::read_dir(store) else {
        return json!({
            "store": store.display().to_string(),
            "exists": false,
            "removed_entries": 0,
            "freed_bytes": 0,
            "remaining_bytes": 0,
            "vacuumed": false,
        });
    };

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let cutoff_secs = max_age_hours.map(|h| now_secs.saturating_sub(h.saturating_mul(3600)));

    let mut items: Vec<(u64, u64, String, PathBuf)> = Vec::new();
    let mut total_bytes = 0u64;
    for entry in rd.flatten() {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) != Some("raw") {
            continue;
        }
        let Some(stem) = p.file_stem().and_then(|s| s.to_str()).map(str::to_string) else {
            continue;
        };
        let meta_p = store.join(format!("{stem}.meta.json"));
        let Ok(raw_meta) = entry.metadata() else {
            continue;
        };
        let mtime_secs = raw_meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let meta_len = fs::metadata(&meta_p).map(|m| m.len()).unwrap_or(0);
        let entry_bytes = raw_meta.len().saturating_add(meta_len);
        total_bytes = total_bytes.saturating_add(entry_bytes);
        items.push((mtime_secs, entry_bytes, stem, p));
    }

    items.sort_by_key(|x| x.0);
    let mut removed_ids: Vec<String> = Vec::new();
    let mut freed_bytes = 0u64;
    let mut kept_bytes = 0u64;

    let mut remaining: Vec<(u64, u64, String, PathBuf)> = Vec::new();
    for (mt, sz, id, raw_p) in items {
        let expired = cutoff_secs.map(|c| mt < c).unwrap_or(false);
        if expired {
            let _ = fs::remove_file(&raw_p);
            let _ = fs::remove_file(store.join(format!("{id}.meta.json")));
            freed_bytes = freed_bytes.saturating_add(sz);
            removed_ids.push(id);
        } else {
            kept_bytes = kept_bytes.saturating_add(sz);
            remaining.push((mt, sz, id, raw_p));
        }
    }

    let db_path = store.join("index.sqlite");
    let db_bytes_before = fs::metadata(&db_path).map(|m| m.len()).unwrap_or(0);
    let effective_raw_cap = if max_bytes == 0 {
        0
    } else if db_bytes_before > max_bytes && kept_bytes > 0 {
        let ratio_cap = ((kept_bytes as u128 * max_bytes as u128 / db_bytes_before.max(1) as u128)
            * 75
            / 100) as u64;
        max_bytes.min(ratio_cap.max(max_bytes / 4))
    } else {
        max_bytes
    };

    let mut surviving_ids = std::collections::HashSet::new();
    let mut surviving_list: Vec<(u64, String, PathBuf)> = Vec::new();
    // Evict oldest non-expired items until kept_bytes <= effective_raw_cap (guaranteeing index.sqlite <= max_bytes)
    for (_, sz, id, raw_p) in remaining {
        if kept_bytes <= effective_raw_cap && (max_bytes > 0 || effective_raw_cap > 0) {
            surviving_ids.insert(id.clone());
            surviving_list.push((sz, id, raw_p));
            continue;
        }
        let _ = fs::remove_file(&raw_p);
        let _ = fs::remove_file(store.join(format!("{id}.meta.json")));
        kept_bytes = kept_bytes.saturating_sub(sz);
        freed_bytes = freed_bytes.saturating_add(sz);
        removed_ids.push(id);
    }

    let mut vacuumed = false;
    if db_path.is_file() {
        if let Ok(conn) = open_sieve_db(&db_path) {
            let _ = ensure_chunks_table(&conn);
            let orphans = collect_orphan_chunk_ids(&conn, &surviving_ids);
            let total_del = removed_ids.len() + orphans.len();
            if total_del >= 100 {
                // Dropping & rebuilding FTS5 is >50x faster than un-indexing hundreds of docs via UNINDEXED scans.
                rebuild_fts_from_surviving(&conn, store, &surviving_ids);
                vacuumed = conn
                    .execute_batch("PRAGMA wal_checkpoint(TRUNCATE); VACUUM;")
                    .is_ok();
            } else {
                if !removed_ids.is_empty() {
                    delete_chunk_ids(&conn, &removed_ids);
                }
                if !orphans.is_empty() {
                    delete_chunk_ids(&conn, &orphans);
                }
                if vacuum
                    || !orphans.is_empty()
                    || !removed_ids.is_empty()
                    || db_bytes_before > max_bytes.max(1)
                {
                    vacuumed = conn
                        .execute_batch("PRAGMA wal_checkpoint(TRUNCATE); VACUUM;")
                        .is_ok();
                }
            }
            if max_bytes > 0 {
                for _ in 0..2 {
                    let cur_db = fs::metadata(&db_path).map(|m| m.len()).unwrap_or(0);
                    if cur_db <= max_bytes || surviving_list.is_empty() {
                        break;
                    }
                    let trim_n = (surviving_list.len() / 2).max(1);
                    let mut extra_ids = Vec::with_capacity(trim_n);
                    for (sz, id, raw_p) in surviving_list.drain(..trim_n) {
                        let _ = fs::remove_file(&raw_p);
                        let _ = fs::remove_file(store.join(format!("{id}.meta.json")));
                        kept_bytes = kept_bytes.saturating_sub(sz);
                        freed_bytes = freed_bytes.saturating_add(sz);
                        surviving_ids.remove(&id);
                        removed_ids.push(id.clone());
                        extra_ids.push(id);
                    }
                    if extra_ids.len() >= 100 {
                        rebuild_fts_from_surviving(&conn, store, &surviving_ids);
                    } else {
                        delete_chunk_ids(&conn, &extra_ids);
                    }
                    if conn
                        .execute_batch("PRAGMA wal_checkpoint(TRUNCATE); VACUUM;")
                        .is_ok()
                    {
                        vacuumed = true;
                    }
                }
            }
        }
    }
    let db_bytes_after = fs::metadata(&db_path).map(|m| m.len()).unwrap_or(0);

    json!({
        "store": store.display().to_string(),
        "exists": true,
        "before_bytes": total_bytes,
        "removed_entries": removed_ids.len(),
        "freed_bytes": freed_bytes,
        "remaining_bytes": kept_bytes,
        "db_bytes_before": db_bytes_before,
        "db_bytes_after": db_bytes_after,
        "vacuumed": vacuumed,
    })
}

fn archive_stream(
    store: &Path,
    raw_text: &str,
    label: &str,
    exit_code: i32,
    elapsed_ms: f64,
) -> std::io::Result<String> {
    let mut hasher = Sha256::new();
    hasher.update(raw_text.as_bytes());
    let id = format!("{:x}", hasher.finalize())[..10].to_string();
    let raw_path = store.join(format!("{id}.raw"));
    let meta_path = store.join(format!("{id}.meta.json"));
    fs::create_dir_all(store)?;
    write_file_atomic(&raw_path, raw_text.as_bytes())?;
    let raw_lines = raw_text.lines().count();
    let meta = json!({
        "id": id,
        "label": label,
        "exit_code": exit_code,
        "elapsed_ms": (elapsed_ms * 10.0).round() / 10.0,
        "raw_bytes": raw_text.len(),
        "raw_lines": raw_lines,
        "created_epoch": SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0),
    });
    if let Ok(ms) = serde_json::to_string_pretty(&meta) {
        let _ = write_file_atomic(&meta_path, ms.as_bytes());
    }
    if let Err(e) = index_archive(store, &id, label, raw_text) {
        eprintln!("[sieve] warning: failed to index archive {id}: {e}");
    }
    if raw_text.len() >= 16_384 || id.as_bytes().first().copied().unwrap_or(0) % 8 == 0 {
        prune_ring_buffer(store, DEFAULT_MAX_STORE_BYTES);
    }
    Ok(id)
}

fn format_pipe_table(rows: &[Vec<String>], max_rows: usize) -> String {
    if rows.is_empty() {
        return String::new();
    }
    let sample_n = rows.len().min(max_rows + 2);
    let ncols = rows[..sample_n]
        .iter()
        .map(|r| r.len())
        .max()
        .unwrap_or(0)
        .min(10);
    if ncols == 0 {
        return String::new();
    }
    let fmt_row = |r: &[String]| -> String {
        let cells: Vec<String> = (0..ncols)
            .map(|i| {
                let raw = r.get(i).map(String::as_str).unwrap_or("");
                trunc_chars(raw.replace('|', "\\|").trim(), 48)
            })
            .collect();
        format!("| {} |", cells.join(" | "))
    };
    let mut out = vec![
        fmt_row(&rows[0]),
        format!("| {} |", vec!["---"; ncols].join(" | ")),
    ];
    let body = &rows[1..];
    if body.len() <= max_rows {
        for r in body {
            out.push(fmt_row(r));
        }
    } else {
        let head_n = max_rows.saturating_sub(2).max(1);
        for r in &body[..head_n] {
            out.push(fmt_row(r));
        }
        let empty_tail = if ncols > 1 {
            format!(" | {}", vec![""; ncols - 1].join(" | "))
        } else {
            String::new()
        };
        out.push(format!(
            "| ... ({} middle rows omitted){empty_tail} |",
            body.len() - max_rows
        ));
        for r in &body[body.len() - 2..] {
            out.push(fmt_row(r));
        }
    }
    out.join("\n")
}

fn summarize_json(val: &Value) -> String {
    let mut lines = Vec::new();
    match val {
        Value::Object(map) => {
            let keys: Vec<&String> = map.keys().collect();
            let top_preview: Vec<&str> = keys.iter().take(15).map(|s| s.as_str()).collect();
            lines.push(format!(
                "JSON Object ({} top-level keys): {}",
                keys.len(),
                top_preview.join(", ")
            ));
            for k in keys.iter().take(10) {
                let v = &map[*k];
                match v {
                    Value::Array(arr) => {
                        let schema = match arr.first() {
                            Some(Value::Object(o)) => {
                                format!("{:?}", o.keys().take(8).collect::<Vec<_>>())
                            }
                            Some(other) => value_type_name(other).to_string(),
                            None => "empty".to_string(),
                        };
                        lines.push(format!(
                            "  - {k}: Array[{}] (item schema: {schema})",
                            arr.len()
                        ));
                    }
                    Value::Object(sub) => {
                        let sk: Vec<&str> = sub.keys().take(8).map(|s| s.as_str()).collect();
                        lines.push(format!(
                            "  - {k}: Object({} keys: {})",
                            sub.len(),
                            sk.join(", ")
                        ));
                    }
                    _ => {
                        let s = serde_json::to_string(v).unwrap_or_default();
                        lines.push(format!("  - {k}: {}", trunc_chars(&s, 100)));
                    }
                }
            }
            for alert_k in ["error", "errors", "message", "status", "detail", "warnings"] {
                if let Some(av) = map.get(alert_k) {
                    if !av.is_null()
                        && av != &Value::Bool(false)
                        && av != &json!("")
                        && av != &json!([])
                    {
                        let s = serde_json::to_string(av).unwrap_or_default();
                        lines.push(format!("  ! {alert_k}: {}", trunc_chars(&s, 240)));
                    }
                }
            }
        }
        Value::Array(arr) => {
            let schema = match arr.first() {
                Some(Value::Object(o)) => format!("{:?}", o.keys().take(10).collect::<Vec<_>>()),
                Some(other) => value_type_name(other).to_string(),
                None => "empty".to_string(),
            };
            lines.push(format!(
                "JSON Array ({} items, item schema: {schema})",
                arr.len()
            ));
            if let Some(first) = arr.first() {
                let s = serde_json::to_string(first).unwrap_or_default();
                lines.push(format!("  - [0] preview: {}", trunc_chars(&s, 260)));
            }
        }
        _ => {
            let s = serde_json::to_string(val).unwrap_or_default();
            lines.push(format!("JSON Scalar: {}", trunc_chars(&s, 200)));
        }
    }
    lines.join("\n")
}

fn value_type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn try_summarize_jsonl(raw: &str) -> Option<String> {
    let all_lines: Vec<&str> = raw.lines().collect();
    let non_empty: Vec<(usize, &str)> = all_lines
        .iter()
        .enumerate()
        .filter_map(|(i, l)| {
            let t = l.trim();
            if t.is_empty() {
                None
            } else {
                Some((i + 1, t))
            }
        })
        .collect();
    if non_empty.len() < 2 {
        return None;
    }
    let sample_n = non_empty.len().min(40);
    let mut valid = 0usize;
    for &(_, ln) in &non_empty[..sample_n] {
        if ln.starts_with('{') && ln.ends_with('}') {
            if let Ok(Value::Object(_)) = serde_json::from_str::<Value>(ln) {
                valid += 1;
            }
        }
    }
    if valid < ((sample_n * 3) / 4).max(2) {
        return None;
    }

    let mut key_counts: HashMap<String, usize> = HashMap::new();
    let mut type_counts: HashMap<String, usize> = HashMap::new();
    let mut err_records: Vec<String> = Vec::new();
    let mut parsed_count = 0usize;
    let mut first_preview = String::new();
    let mut last_preview = String::new();

    for &(lineno, ln) in &non_empty {
        let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(ln) else {
            continue;
        };
        parsed_count += 1;
        if first_preview.is_empty() {
            first_preview = trunc_chars(ln, 200);
        }
        last_preview = trunc_chars(ln, 200);
        for k in obj.keys() {
            *key_counts.entry(k.clone()).or_insert(0) += 1;
        }
        for tk in ["type", "event", "kind", "level"] {
            if let Some(tv) = obj.get(tk) {
                let tag = match tv {
                    Value::String(s) => Some(format!("{tk}={s}")),
                    Value::Number(n) => Some(format!("{tk}={n}")),
                    _ => None,
                };
                if let Some(t) = tag {
                    *type_counts.entry(t).or_insert(0) += 1;
                    break;
                }
            }
        }
        let is_err = obj
            .get("error")
            .map(|v| !v.is_null() && v != &Value::Bool(false) && v != &json!(""))
            .unwrap_or(false)
            || obj
                .get("errors")
                .map(|v| !v.is_null() && v != &json!([]))
                .unwrap_or(false)
            || obj.get("isError") == Some(&Value::Bool(true))
            || obj.get("ok") == Some(&Value::Bool(false))
            || obj
                .get("level")
                .and_then(Value::as_str)
                .map(|l| {
                    matches!(
                        l.to_ascii_lowercase().as_str(),
                        "error" | "fatal" | "critical"
                    )
                })
                .unwrap_or(false)
            || obj
                .get("status")
                .and_then(Value::as_i64)
                .map(|s| s >= 400)
                .unwrap_or(false);
        if is_err && err_records.len() < 5 {
            err_records.push(format!("  - L{lineno}: {}", trunc_chars(ln, 220)));
        }
    }

    let mut kc_vec: Vec<(String, usize)> = key_counts.into_iter().collect();
    kc_vec.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let top_keys = kc_vec
        .into_iter()
        .take(12)
        .map(|(k, c)| format!("{k}({c})"))
        .collect::<Vec<_>>()
        .join(", ");

    let mut out = vec![format!(
        "JSONL Stream ({parsed_count} records across {} lines) | Schema: {top_keys}",
        all_lines.len()
    )];
    if !type_counts.is_empty() {
        let mut tc_vec: Vec<(String, usize)> = type_counts.into_iter().collect();
        tc_vec.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        let dist = tc_vec
            .into_iter()
            .take(8)
            .map(|(k, v)| format!("{k}: {v}"))
            .collect::<Vec<_>>()
            .join(", ");
        out.push(format!("Distribution: {dist}"));
    }
    if !err_records.is_empty() {
        out.push(format!(
            "High-Signal Error/Alert Records (showing {}):",
            err_records.len()
        ));
        out.extend(err_records);
    }
    if !first_preview.is_empty() {
        out.push(format!(
            "First record (L{}): {first_preview}",
            non_empty[0].0
        ));
    }
    if !last_preview.is_empty() && non_empty.len() > 1 {
        out.push(format!(
            "Last record (L{}): {last_preview}",
            non_empty[non_empty.len() - 1].0
        ));
    }
    Some(out.join("\n"))
}

fn try_summarize_tabular(raw: &str) -> Option<(String, String)> {
    let non_empty: Vec<&str> = raw.lines().filter(|l| !l.trim().is_empty()).collect();
    if non_empty.len() < 4 {
        return None;
    }
    let sample_txt = non_empty[..non_empty.len().min(15)].join("\n");
    for (delim, kind_name) in [(b'\t', "tsv"), (b',', "csv")] {
        if non_empty[0]
            .as_bytes()
            .iter()
            .filter(|&&b| b == delim)
            .count()
            < 2
        {
            continue;
        }
        let mut rdr = csv::ReaderBuilder::new()
            .has_headers(false)
            .delimiter(delim)
            .flexible(true)
            .from_reader(sample_txt.as_bytes());
        let sample_rows: Vec<Vec<String>> = rdr
            .records()
            .flatten()
            .map(|rec| rec.iter().map(String::from).collect())
            .collect();
        if sample_rows.len() < 4 {
            continue;
        }
        let col_n = sample_rows[0].len();
        if col_n < 3
            || sample_rows[0].iter().take(2).any(|c| c.trim().is_empty())
            || sample_rows[0].iter().any(|c| c.chars().count() > 64)
        {
            continue;
        }
        let consistent = sample_rows[1..].iter().filter(|r| r.len() == col_n).count();
        if consistent * 5 < (sample_rows.len() - 1) * 4 {
            continue;
        }
        let mut full_rdr = csv::ReaderBuilder::new()
            .has_headers(false)
            .delimiter(delim)
            .flexible(true)
            .from_reader(raw.as_bytes());
        let all_rows: Vec<Vec<String>> = full_rdr
            .records()
            .flatten()
            .map(|rec| rec.iter().map(String::from).collect::<Vec<_>>())
            .filter(|r| r.iter().any(|c| !c.trim().is_empty()))
            .collect();
        let hdr_cols: Vec<&str> = sample_rows[0].iter().take(10).map(String::as_str).collect();
        let summary = format!(
            "{} Table ({} data rows x {col_n} columns): {}\n{}",
            kind_name.to_uppercase(),
            all_rows.len().saturating_sub(1),
            hdr_cols.join(", "),
            format_pipe_table(&all_rows, 6)
        );
        return Some((kind_name.to_string(), summary));
    }
    None
}

fn decode_basic_entities(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&nbsp;", " ")
}

fn summarize_html(raw: &str) -> String {
    let total_lines = raw.lines().count().max(1);
    let mut skip_depth = 0usize;
    let mut in_title = false;
    let mut heading_tag: Option<(usize, String)> = None;
    let mut title_buf = String::new();
    let mut cur_heading = String::new();
    let mut headings: Vec<(usize, String, String)> = Vec::new();
    let mut text_chunks: Vec<String> = Vec::new();
    let mut link_count = 0usize;
    let mut tables: Vec<Vec<Vec<String>>> = Vec::new();
    let mut cur_table: Option<Vec<Vec<String>>> = None;
    let mut cur_row: Option<Vec<String>> = None;
    let mut cur_cell: Option<String> = None;

    let bytes = raw.as_bytes();
    let mut i = 0usize;
    let mut line_scan_pos = 0usize;
    let mut cur_line = 1usize;
    let advance_line = |scan_pos: &mut usize, line_no: &mut usize, target: usize| {
        let end = target.min(bytes.len());
        if end > *scan_pos {
            *line_no += bytes[*scan_pos..end]
                .iter()
                .filter(|&&b| b == b'\n')
                .count();
            *scan_pos = end;
        }
    };

    while i < bytes.len() {
        advance_line(&mut line_scan_pos, &mut cur_line, i);
        if bytes[i] == b'<' {
            if raw[i..].starts_with("<!--") {
                if let Some(end_c) = raw[i + 4..].find("-->") {
                    i += 4 + end_c + 3;
                    continue;
                }
            }
            if let Some(gt_rel) = raw[i..].find('>') {
                let tag_inner = raw[i + 1..i + gt_rel].trim();
                let is_end = tag_inner.starts_with('/');
                let is_self_close = tag_inner.ends_with('/');
                let clean = tag_inner
                    .trim_start_matches('/')
                    .trim_end_matches('/')
                    .trim();
                let tag_name: String = clean
                    .split(|c: char| c.is_whitespace() || c == '/')
                    .next()
                    .unwrap_or("")
                    .to_ascii_lowercase();

                if !is_end {
                    if matches!(tag_name.as_str(), "script" | "style" | "svg" | "noscript")
                        && !is_self_close
                    {
                        skip_depth += 1;
                    } else if skip_depth == 0 {
                        match tag_name.as_str() {
                            "title" => in_title = true,
                            "h1" | "h2" | "h3" | "h4" => {
                                heading_tag = Some((cur_line, tag_name.to_uppercase()));
                                cur_heading.clear();
                            }
                            "a" => link_count += 1,
                            "table" => cur_table = Some(Vec::new()),
                            "tr" if cur_table.is_some() => cur_row = Some(Vec::new()),
                            "th" | "td" if cur_row.is_some() => cur_cell = Some(String::new()),
                            _ => {}
                        }
                    }
                } else if matches!(tag_name.as_str(), "script" | "style" | "svg" | "noscript") {
                    skip_depth = skip_depth.saturating_sub(1);
                } else if skip_depth == 0 {
                    match tag_name.as_str() {
                        "title" => in_title = false,
                        "h1" | "h2" | "h3" | "h4" => {
                            if let Some((h_line, ht)) = heading_tag.take() {
                                let h =
                                    cur_heading.split_whitespace().collect::<Vec<_>>().join(" ");
                                if !h.is_empty() {
                                    headings.push((h_line, ht, trunc_chars(&h, 100)));
                                }
                            }
                        }
                        "th" | "td" => {
                            if let (Some(cell), Some(row)) = (cur_cell.take(), cur_row.as_mut()) {
                                let c = cell.split_whitespace().collect::<Vec<_>>().join(" ");
                                row.push(trunc_chars(&c, 80));
                            }
                        }
                        "tr" => {
                            if let (Some(row), Some(tbl)) = (cur_row.take(), cur_table.as_mut()) {
                                if row.iter().any(|c| !c.is_empty()) {
                                    tbl.push(row);
                                }
                            }
                        }
                        "table" => {
                            if let Some(tbl) = cur_table.take() {
                                if !tbl.is_empty() {
                                    tables.push(tbl);
                                }
                            }
                        }
                        _ => {}
                    }
                }
                i += gt_rel + 1;
                continue;
            }
        }
        let next_lt = raw[i..].find('<').map(|off| i + off).unwrap_or(raw.len());
        if skip_depth == 0 && next_lt > i {
            let text = decode_basic_entities(&raw[i..next_lt]);
            if in_title {
                title_buf.push_str(&text);
            }
            if heading_tag.is_some() {
                cur_heading.push_str(&text);
            }
            if let Some(cell) = cur_cell.as_mut() {
                cell.push_str(&text);
            } else {
                let cleaned = text.split_whitespace().collect::<Vec<_>>().join(" ");
                if !cleaned.is_empty() {
                    text_chunks.push(cleaned);
                }
            }
        }
        i = next_lt.max(i + 1);
    }

    let title_clean = title_buf.split_whitespace().collect::<Vec<_>>().join(" ");
    let title = if title_clean.is_empty() {
        "(untitled)".to_string()
    } else {
        trunc_chars(&title_clean, 140)
    };
    let body = text_chunks.join(" ");
    let mut out = vec![format!(
        "HTML Document | Title: {title} | Lines: L1..L{total_lines} | Links: {link_count} | Tables: {}",
        tables.len()
    )];
    out.push(format!("Structural Map [L1..L{total_lines}]:"));
    if headings.is_empty() {
        out.push(format!(
            "  - L1..L{total_lines}: Document body ({}B)",
            raw.len()
        ));
    } else {
        for (idx, (start_ln, ht, htxt)) in headings.iter().take(14).enumerate() {
            let end_ln = headings
                .get(idx + 1)
                .map(|nxt| nxt.0.saturating_sub(1).max(*start_ln))
                .unwrap_or(total_lines);
            out.push(format!("  - L{start_ln}..L{end_ln}: {ht}: {htxt}"));
        }
        if headings.len() > 14 {
            out.push(format!(
                "  - ... (+{} more headings through L{total_lines})",
                headings.len() - 14
            ));
        }
    }
    for (idx, tbl) in tables.iter().take(2).enumerate() {
        out.push(format!(
            "Table #{} ({} rows):\n{}",
            idx + 1,
            tbl.len(),
            format_pipe_table(tbl, 5)
        ));
    }
    let body_lead = trunc_chars(&body, 450);
    let ellipsis = if body.chars().count() > 450 {
        "..."
    } else {
        ""
    };
    out.push(format!("Lead text: {body_lead}{ellipsis}"));
    out.join("\n")
}

fn summarize_log(raw: &str) -> String {
    let (err_re, ts_re, num_re) = log_regexes();
    let lines: Vec<&str> = raw.lines().collect();
    let n = lines.len();
    let mut norm_counts: HashMap<String, usize> = HashMap::new();
    let mut error_windows: Vec<(usize, usize)> = Vec::new();

    for (idx, &ln) in lines.iter().enumerate() {
        let norm_head = trunc_chars(ln, 240);
        let norm = ts_re.replace_all(&norm_head, "<TS>").trim().to_string();
        if !norm.is_empty() {
            *norm_counts.entry(norm).or_insert(0) += 1;
        }
        let err_head = trunc_chars(ln, 4096);
        if err_re.is_match(&err_head) {
            let start = idx.saturating_sub(1);
            let end = (idx + 3).min(n.saturating_sub(1));
            if let Some(last) = error_windows.last_mut() {
                if start <= last.1 + 2 {
                    last.1 = last.1.max(end);
                    continue;
                }
            }
            error_windows.push((start, end));
        }
    }

    let mut sections: Vec<String> = Vec::new();
    if n >= 12 {
        let indexed = index_structural_sections(raw);
        sections.push(build_structural_map(raw, &indexed, 10));
    }
    let head: Vec<String> = lines
        .iter()
        .enumerate()
        .take(5)
        .filter(|(_, l)| !l.trim().is_empty())
        .take(4)
        .map(|(i, l)| format!("L{}: {}", i + 1, trunc_chars(l, 140)))
        .collect();
    if !head.is_empty() {
        sections.push(format!("Head:\n  {}", head.join("\n  ")));
    }

    if !error_windows.is_empty() {
        let mut seen_sigs: HashSet<String> = HashSet::new();
        let mut kept_blocks: Vec<String> = Vec::new();
        for &(s, e) in &error_windows {
            let sig_end = (e + 1).min(s + 3);
            let sig = (s..sig_end)
                .map(|k| {
                    let prefix = trunc_chars(lines[k], 240);
                    trunc_chars(&num_re.replace_all(&prefix, "#"), 80)
                })
                .collect::<Vec<_>>()
                .join("\n");
            if !seen_sigs.insert(sig) {
                continue;
            }
            const MAX_BLOCK_LINES: usize = 14;
            let span_len = e.saturating_sub(s) + 1;
            let snippet = if span_len <= MAX_BLOCK_LINES {
                (s..=e)
                    .map(|k| format!("L{}: {}", k + 1, trunc_chars(lines[k], 160)))
                    .collect::<Vec<_>>()
                    .join("\n    ")
            } else {
                let head_n = 10usize;
                let tail_n = 3usize;
                let omitted_mid = span_len.saturating_sub(head_n + tail_n);
                let mut parts: Vec<String> = (s..s + head_n)
                    .map(|k| format!("L{}: {}", k + 1, trunc_chars(lines[k], 160)))
                    .collect();
                parts.push(format!(
                    "... ({omitted_mid} lines omitted in L{}-L{}; inspect via ap sieve peek)",
                    s + head_n + 1,
                    e + 1 - tail_n
                ));
                for (k, line) in lines.iter().enumerate().take(e + 1).skip(e + 1 - tail_n) {
                    parts.push(format!("L{}: {}", k + 1, trunc_chars(line, 160)));
                }
                parts.join("\n    ")
            };
            kept_blocks.push(format!("  [L{}-L{}]\n    {snippet}", s + 1, e + 1));
            if kept_blocks.len() >= 4 {
                break;
            }
        }
        let omitted = error_windows.len().saturating_sub(kept_blocks.len());
        let hdr = if omitted > 0 {
            format!(
                "High-Signal Failure/Error Blocks ({} total, {omitted} similar omitted):",
                error_windows.len()
            )
        } else {
            format!(
                "High-Signal Failure/Error Blocks ({} total):",
                error_windows.len()
            )
        };
        sections.push(format!("{hdr}\n{}", kept_blocks.join("\n")));
    }

    let mut noisy: Vec<(usize, String)> = norm_counts
        .into_iter()
        .filter(|(_, cnt)| *cnt >= 5)
        .map(|(txt, cnt)| (cnt, txt))
        .collect();
    noisy.sort_by_key(|a| std::cmp::Reverse(a.0));
    if !noisy.is_empty() {
        let rep = noisy
            .into_iter()
            .take(3)
            .map(|(cnt, txt)| format!("[x{cnt}] {}", trunc_chars(&txt, 110)))
            .collect::<Vec<_>>()
            .join("\n  ");
        sections.push(format!("Collapsed Repetitions:\n  {rep}"));
    }

    if n > 6 {
        let tail_start = 5.max(n.saturating_sub(5));
        let tail: Vec<String> = (tail_start..n)
            .filter(|&i| !lines[i].trim().is_empty())
            .map(|i| format!("L{}: {}", i + 1, trunc_chars(lines[i], 140)))
            .collect();
        if !tail.is_empty() {
            sections.push(format!("Tail:\n  {}", tail.join("\n  ")));
        }
    }
    sections.join("\n")
}

pub fn strip_ansi(raw: &str) -> Cow<'_, str> {
    if !raw.contains('\x1b') {
        return Cow::Borrowed(raw);
    }
    static ANSI_RE: OnceLock<Regex> = OnceLock::new();
    let re = ANSI_RE.get_or_init(|| {
        Regex::new(r"\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])")
            .unwrap()
    });
    re.replace_all(raw, "")
}

fn try_summarize_diff(clean: &str) -> Option<String> {
    let lines: Vec<&str> = clean.lines().collect();
    if lines.len() < 6 {
        return None;
    }
    let has_git_diff = lines.iter().any(|l| l.starts_with("diff --git "));
    let has_unified = lines.iter().any(|l| l.starts_with("--- "))
        && lines.iter().any(|l| l.starts_with("+++ "))
        && lines.iter().any(|l| l.starts_with("@@ "));
    if !has_git_diff && !has_unified {
        return None;
    }

    struct FileDiffStat {
        path: String,
        added: usize,
        deleted: usize,
        hunks: Vec<String>,
        sample_changes: Vec<String>,
    }

    let mut files: Vec<FileDiffStat> = Vec::new();
    let mut cur: Option<FileDiffStat> = None;

    let flush_cur = |cur_opt: &mut Option<FileDiffStat>, out: &mut Vec<FileDiffStat>| {
        if let Some(f) = cur_opt.take() {
            out.push(f);
        }
    };

    for &ln in &lines {
        if let Some(rest) = ln.strip_prefix("diff --git ") {
            flush_cur(&mut cur, &mut files);
            let path = rest
                .split_whitespace()
                .nth(1)
                .map(|s| s.strip_prefix("b/").unwrap_or(s))
                .unwrap_or(rest)
                .to_string();
            cur = Some(FileDiffStat {
                path,
                added: 0,
                deleted: 0,
                hunks: Vec::new(),
                sample_changes: Vec::new(),
            });
            continue;
        }
        if let Some(rest) = ln.strip_prefix("+++ ") {
            let p = rest
                .split('\t')
                .next()
                .unwrap_or(rest)
                .trim()
                .strip_prefix("b/")
                .unwrap_or(rest.trim())
                .to_string();
            if let Some(ref mut f) = cur {
                if p != "/dev/null" && !p.is_empty() {
                    f.path = p;
                }
            } else if p != "/dev/null" && !p.is_empty() {
                cur = Some(FileDiffStat {
                    path: p,
                    added: 0,
                    deleted: 0,
                    hunks: Vec::new(),
                    sample_changes: Vec::new(),
                });
            }
            continue;
        }
        if ln.starts_with("--- ") {
            continue;
        }
        let Some(ref mut f) = cur else {
            continue;
        };
        if ln.starts_with("@@ ") {
            if f.hunks.len() < 3 {
                let ctx = ln
                    .split("@@")
                    .nth(2)
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                if let Some(c) = ctx {
                    f.hunks.push(trunc_chars(c, 60));
                } else {
                    f.hunks.push(trunc_chars(ln, 48));
                }
            }
        } else if ln.starts_with('+') && !ln.starts_with("+++") {
            f.added += 1;
            if f.sample_changes.len() < 2 && ln.len() > 2 {
                f.sample_changes.push(trunc_chars(ln, 96));
            }
        } else if ln.starts_with('-') && !ln.starts_with("---") {
            f.deleted += 1;
            if f.sample_changes.len() < 2 && ln.len() > 2 {
                f.sample_changes.push(trunc_chars(ln, 96));
            }
        }
    }
    flush_cur(&mut cur, &mut files);
    if files.is_empty() {
        return None;
    }

    let total_added: usize = files.iter().map(|f| f.added).sum();
    let total_deleted: usize = files.iter().map(|f| f.deleted).sum();
    let mut out = vec![format!(
        "Unified Diff Digest ({} file(s), +{total_added}/-{total_deleted} across {} lines):",
        files.len(),
        lines.len()
    )];
    for f in files.iter().take(20) {
        let hunk_txt = if f.hunks.is_empty() {
            String::new()
        } else {
            format!(" | hunks: {}", f.hunks.join(", "))
        };
        out.push(format!(
            "  - {} (+{}/-{}){hunk_txt}",
            f.path, f.added, f.deleted
        ));
        if files.len() <= 8 {
            for s in &f.sample_changes {
                out.push(format!("      {s}"));
            }
        }
    }
    if files.len() > 20 {
        out.push(format!(
            "  ... ({} additional files omitted; use `ap sieve peek`)",
            files.len() - 20
        ));
    }
    Some(out.join("\n"))
}

// Only inspect the first source span. Numbered rows contain user source code,
// while the unnumbered caret row carries the compiler's type comparison.
fn rust_type_comparison(context: &[&str]) -> Option<String> {
    if !context.first()?.trim_start().starts_with("--> ") {
        return None;
    }
    for raw in context.iter().skip(1).take(8) {
        let (gutter, body) = raw.split_once('|')?;
        if !gutter.trim().is_empty() {
            if gutter.trim().bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            return None;
        }
        let label = body.trim_start_matches([' ', '\t', '-', '^']);
        if !body[..body.len() - label.len()].contains('^') {
            continue;
        }
        if let Some((expected, found)) = label
            .trim_end()
            .strip_prefix("expected ")
            .and_then(|types| types.split_once(", found "))
        {
            // A long generic type on one side should not hide the other.
            let short = |ty: &str| {
                let mut text = trunc_chars(ty, 50);
                if text.len() < ty.len() {
                    text.push('…');
                }
                text
            };
            return Some(format!(
                "expected {}, found {}",
                short(expected),
                short(found)
            ));
        }
    }
    None
}

fn try_summarize_compiler(clean: &str) -> Option<String> {
    static COMP_RES: OnceLock<(Regex, Regex, Regex, Regex, Regex, Regex)> = OnceLock::new();
    let (rust_diag, rust_loc, tsc_diag, generic_diag, go_diag, go_msg_kw) =
        COMP_RES.get_or_init(|| {
            (
                Regex::new(r"^(error|warning)(?:\[([A-Za-z0-9_-]+)\])?:\s+(.+)$").unwrap(),
                Regex::new(r"^\s*-->\s+(.+:\d+:\d+)\s*$").unwrap(),
                Regex::new(r"^([^\s(]+)\((\d+),(\d+)\):\s+(error|warning)\s+(TS\d+):\s+(.+)$")
                    .unwrap(),
                Regex::new(
                    r"^([A-Za-z0-9_./\\-]+\.(?:rs|ts|tsx|js|jsx|go|c|cc|cpp|h|hpp|py)):(\d+)(?::(\d+))?:\s*(?:-\s*)?(error|warning)(?:\s+([A-Za-z0-9_-]+))?:\s+(.+)$",
                )
                .unwrap(),
                Regex::new(r"^([A-Za-z0-9_./\\-]+\.go):(\d+):(\d+):\s+(.+)$").unwrap(),
                Regex::new(
                    r"(?i)(?:\bundefined:|cannot use\b|\bsyntax error\b|\bdeclared and not used\b|\bimported and not used\b|\btoo many arguments\b|\bnot enough arguments\b|\bcannot assign\b|\binvalid operation\b|\bmissing return\b|\bredeclared in this block\b|\bhas no field or method\b)",
                )
                .unwrap(),
            )
        });

    let lines: Vec<&str> = clean.lines().collect();
    let mut err_count = 0usize;
    let mut warn_count = 0usize;
    let mut errors: Vec<String> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    let mut seen_err: HashSet<String> = HashSet::new();
    let mut seen_warn: HashSet<String> = HashSet::new();
    // Cargo reports a failed test as an "error:" after the runner summary.
    // Keep the panic digest ahead of build warnings, but preserve real compiler errors.
    let failed_test = clean.contains("test result: FAILED.") && clean.contains(" panicked at ");

    let mut i = 0usize;
    while i < lines.len() {
        let ln = lines[i].trim_end();
        if let Some(cap) = rust_diag.captures(ln) {
            let sev = &cap[1];
            let code = cap.get(2).map(|m| m.as_str()).unwrap_or("");
            let msg = cap[3].trim();
            // Skip cargo roll-up summary lines like "could not compile" or "generated 3 warnings"
            if msg.starts_with("aborting due to")
                || msg.starts_with("could not compile")
                || msg.contains("warnings emitted")
                || (failed_test
                    && code.is_empty()
                    && msg.starts_with("test failed, to rerun pass "))
            {
                i += 1;
                continue;
            }
            let mut loc = String::new();
            for next_ln in lines.iter().skip(i + 1).take(3) {
                if let Some(lc) = rust_loc.captures(next_ln) {
                    loc = lc[1].to_string();
                    break;
                }
            }
            let tag = if code.is_empty() {
                sev.to_string()
            } else {
                format!("{sev}[{code}]")
            };
            let mut entry = if loc.is_empty() {
                format!("{tag}: {}", trunc_chars(msg, 120))
            } else {
                format!("{loc} | {tag}: {}", trunc_chars(msg, 110))
            };
            if code == "E0308" && !loc.is_empty() {
                if let Some(types) = rust_type_comparison(&lines[i + 1..]) {
                    entry.push_str(" | ");
                    entry.push_str(&types);
                }
            }
            let dedup_key = format!("{tag}::{}::{}", loc, trunc_chars(msg, 60));
            if sev == "error" {
                err_count += 1;
                if seen_err.insert(dedup_key) && errors.len() < 14 {
                    errors.push(format!("  - {entry}"));
                }
            } else {
                warn_count += 1;
                if seen_warn.insert(dedup_key) && warnings.len() < 6 {
                    warnings.push(format!("  - {entry}"));
                }
            }
        } else if let Some(cap) = tsc_diag.captures(ln) {
            let loc = format!("{}:{}:{}", &cap[1], &cap[2], &cap[3]);
            let sev = &cap[4];
            let code = &cap[5];
            let msg = cap[6].trim();
            let entry = format!("{loc} | {sev}[{code}]: {}", trunc_chars(msg, 110));
            let dedup_key = format!("{code}::{loc}");
            if sev == "error" {
                err_count += 1;
                if seen_err.insert(dedup_key) && errors.len() < 14 {
                    errors.push(format!("  - {entry}"));
                }
            } else {
                warn_count += 1;
                if seen_warn.insert(dedup_key) && warnings.len() < 6 {
                    warnings.push(format!("  - {entry}"));
                }
            }
        } else if let Some(cap) = generic_diag.captures(ln) {
            let loc = match cap.get(3) {
                Some(col) => format!("{}:{}:{}", &cap[1], &cap[2], col.as_str()),
                None => format!("{}:{}", &cap[1], &cap[2]),
            };
            let sev = &cap[4];
            let code = cap.get(5).map(|m| m.as_str()).unwrap_or("");
            let msg = cap[6].trim();
            let tag = if code.is_empty() {
                sev.to_string()
            } else {
                format!("{sev}[{code}]")
            };
            let entry = format!("{loc} | {tag}: {}", trunc_chars(msg, 110));
            let dedup_key = format!("{tag}::{loc}");
            if sev == "error" {
                err_count += 1;
                if seen_err.insert(dedup_key) && errors.len() < 14 {
                    errors.push(format!("  - {entry}"));
                }
            } else {
                warn_count += 1;
                if seen_warn.insert(dedup_key) && warnings.len() < 6 {
                    warnings.push(format!("  - {entry}"));
                }
            }
        } else if let Some(cap) = go_diag.captures(ln) {
            let msg = cap[4].trim();
            if !msg.starts_with("warning:") && go_msg_kw.is_match(msg) {
                let loc = format!("{}:{}:{}", &cap[1], &cap[2], &cap[3]);
                let entry = format!("{loc} | error[go]: {}", trunc_chars(msg, 110));
                let dedup_key = format!("go::{loc}::{}", trunc_chars(msg, 60));
                err_count += 1;
                if seen_err.insert(dedup_key) && errors.len() < 14 {
                    errors.push(format!("  - {entry}"));
                }
            }
        }
        i += 1;
    }

    let total_diags = err_count + warn_count;
    if err_count == 0 && (total_diags < 2 || failed_test) {
        return None;
    }
    let mut out = vec![format!(
        "Compiler Diagnostics Digest (errors={err_count}, warnings={warn_count} across {} lines):",
        lines.len()
    )];
    if !errors.is_empty() {
        out.push(format!("Root-Cause Errors (showing {}):", errors.len()));
        out.extend(errors);
    }
    if !warnings.is_empty() {
        out.push(format!("Warnings (showing {}):", warnings.len()));
        out.extend(warnings);
    }
    Some(out.join("\n"))
}

fn rust_panic_reason<'a>(header: &str, next: &'a str) -> Option<&'a str> {
    static PANIC: OnceLock<Regex> = OnceLock::new();
    if !header.starts_with("thread '") || next.is_empty() {
        return None;
    }
    let location = PANIC.get_or_init(|| {
        Regex::new(r"^thread '.*'(?: \([0-9]+\))? panicked at .+:[0-9]+:[0-9]+:$").unwrap()
    });
    let boundaries = [
        "note:",
        "stack backtrace:",
        "failures:",
        "---- ",
        "thread '",
        "INFO ",
        "DEBUG ",
        "TRACE ",
    ];
    if !location.is_match(header) || boundaries.iter().any(|prefix| next.starts_with(prefix)) {
        return None;
    }
    let (pass, fail, skip, summary, _, dotnet) = test_patterns();
    (![pass, fail, skip, summary, dotnet]
        .iter()
        .any(|re| re.is_match(next)))
    .then_some(next)
}

#[derive(Default)]
struct PytestCounts {
    passed: usize,
    failed: usize,
    skipped: usize,
    errors: usize,
}

#[derive(Default)]
struct PytestRun<'a> {
    active: bool,
    passed: usize,
    skipped: usize,
    failed: HashSet<&'a str>,
    errors: HashSet<&'a str>,
}

impl PytestRun<'_> {
    fn finish(&mut self, line: &str) -> Option<PytestCounts> {
        if !self.active || !line.contains(" in ") {
            return None;
        }
        let counts = pytest_footer(line)?;
        // A node can appear in both the progress list and short report (-rA).
        // An unrelated footer must never erase a recorded outcome.
        if counts.failed < self.failed.len()
            || counts.errors < self.errors.len()
            || (self.passed > 0 && counts.passed == 0)
            || (self.skipped > 0 && counts.skipped == 0)
        {
            return None;
        }
        *self = Self::default();
        Some(counts)
    }
}

// A parameter ID may itself contain the separator before the failure reason.
fn pytest_short_node(row: &str) -> &str {
    let Some((first, _)) = row.split_once(" - ") else {
        return row;
    };
    if first.contains('[') && !first.ends_with(']') {
        return row.find("] - ").map_or(row, |end| &row[..=end]);
    }
    first
}

// Match a complete pytest terminal summary, including optional long-run duration.
// A log message mentioning a pass count must not replace the observed test rows.
fn pytest_footer(line: &str) -> Option<PytestCounts> {
    let (items, elapsed) = line.trim_matches('=').trim().rsplit_once(" in ")?;
    static DURATION: OnceLock<Regex> = OnceLock::new();
    if !DURATION
        .get_or_init(|| Regex::new(r"^[0-9]+\.[0-9]+s(?: \([0-9]+:[0-9]{2}:[0-9]{2}\))?$").unwrap())
        .is_match(elapsed)
    {
        return None;
    }
    let mut counts = PytestCounts::default();
    for item in items.split(", ") {
        let (n, kind) = item.split_once(' ')?;
        let n = n.parse::<usize>().ok()?;
        let slot = match kind {
            "passed" => &mut counts.passed,
            "failed" => &mut counts.failed,
            "skipped" => &mut counts.skipped,
            "error" | "errors" => &mut counts.errors,
            "warning" | "warnings" | "deselected" | "xfailed" | "xpassed" | "rerun" | "reruns" => {
                continue
            }
            _ => return None,
        };
        if n == 0 || *slot != 0 {
            return None;
        }
        *slot = n;
    }
    Some(counts)
}

fn test_patterns() -> &'static (Regex, Regex, Regex, Regex, Regex, Regex) {
    static TEST_RES: OnceLock<(Regex, Regex, Regex, Regex, Regex, Regex)> = OnceLock::new();
    TEST_RES.get_or_init(|| {
        (
            Regex::new(
                r"(?:^test\s+\S+\s+\.\.\.\s+ok\b|^---\s+PASS:\s+\S+|\bPASSED\b|^PASS\s+\S|^✔\s+|\bok\s+\d+\s+-)",
            )
            .unwrap(),
            Regex::new(
                r"(?:^test\s+(\S+)\s+\.\.\.\s+FAILED\b|^---\s+FAIL:\s+(\S+)|^(?:FAIL|FAILED|ERROR)\s+(\S+)|^✖\s+(.+)|^not ok\s+\d+\s+-\s+(.+)|(?i:^Failed\s+(.+?)\s+\[[^\]]+\]$)|^(\S+\.py::.+?)\s+(?:FAILED|ERROR)(?:\s+\[\s*\d+%\])?$|^(?P<terse>\S+) --- FAILED$)",
            )
            .unwrap(),
            Regex::new(r"(?:^test\s+\S+\s+\.\.\.\s+ignored\b|\bSKIPPED\b|^---\s+SKIP:)").unwrap(),
            Regex::new(
                r"(?:^test result:|^Tests:\s+|\d+\s+passed(?:,\s+\d+\s+failed)?|\d+\s+failed,\s+\d+\s+passed|^FAIL\s+\S+\s+[0-9.]+s)",
            )
            .unwrap(),
            Regex::new(
                r"(?i)(?:panicked at|assert(?:ion)?(?:[.\s:]|$)|expected|actual|received|error message:|stack trace:|AssertionError|TypeError|ValueError|RuntimeError|Error:|^\s*E\s+|^\s*left:|^\s*right:)",
            )
            .unwrap(),
            Regex::new(r"(?i)^(?:Failed|Passed|Skipped)!?\s*-\s*Failed:\s*(\d+)\s*,\s*Passed:\s*(\d+)\s*,\s*Skipped:\s*(\d+)\s*,\s*Total:\s*(\d+)(?:\s*,|\s+-|\s*$)").unwrap(),
        )
    })
}

fn try_summarize_test_output(clean: &str) -> Option<String> {
    let (pass_re, fail_re, skip_re, summary_re, assert_re, dotnet_summary_re) = test_patterns();
    let lines: Vec<&str> = clean.lines().collect();
    let mut passed = 0usize;
    let mut failed_names: Vec<String> = Vec::new();
    let mut failed_seen = HashSet::new();
    let mut skipped = 0usize;
    let mut summary_lines: Vec<String> = Vec::new();
    let mut failure_snippets: Vec<String> = Vec::new();
    // Failure headings, nearby context and Cargo's failures section can overlap.
    // A source line is unique by position, even if another test prints the same text.
    // Count a panic location and its message as one snippet, keeping both line numbers.
    let mut shown = HashSet::new();
    let mut detail = |idx: usize| {
        if !shown.insert(idx) {
            return None;
        }
        let line = lines[idx].trim();
        let mut text = format!("L{}: {}", idx + 1, trunc_chars(line, 150));
        let next = lines.get(idx + 1).map_or("", |s| s.trim());
        if let Some(reason) = rust_panic_reason(line, next) {
            if shown.insert(idx + 1) {
                text.push_str(&format!(
                    "\n      L{}: {}",
                    idx + 2,
                    trunc_chars(reason, 150)
                ));
            }
        }
        Some(text)
    };
    // Each complete VSTest summary represents one run, including retries.
    // Detailed lines can be missing or repeated, so never add them to these totals.
    let mut dotnet_counts = None;
    let mut dotnet_failures = HashSet::new();
    let mut other_failures = HashSet::new();
    let mut pytest_seen = false;
    let mut pytest = PytestRun::default();
    let mut pytest_failed = 0usize;
    let mut pytest_errors = 0usize;
    let mut pytest_progress = Vec::new();
    let mut error_heading = None;
    let mut terse_failure = false;
    let mut rust_run = None;

    for (idx, &ln) in lines.iter().enumerate() {
        let tr = ln.trim();
        if tr.is_empty() {
            continue;
        }
        if let Some(rest) = tr.strip_prefix("running ") {
            rust_run = rest
                .strip_suffix(" tests")
                .or_else(|| rest.strip_suffix(" test"))
                .and_then(|n| n.parse::<usize>().ok())
                .map(|total| (total, passed, skipped));
        }
        // Quiet pytest reports progress in dots, verbose runs list each node.
        // Use one source of counts per completed run and keep incomplete rows.
        let pytest_node = tr.contains(".py::");
        pytest.active |= pytest_node
            || (tr.starts_with("platform ") && tr.contains("pytest-"))
            || (tr.ends_with("%]")
                && tr
                    .split_whitespace()
                    .next()
                    .is_some_and(|s| s.bytes().all(|c| b".FEsxXR".contains(&c))));
        if let Some(counts) = pytest.finish(tr) {
            passed = passed.checked_add(counts.passed)?;
            skipped = skipped.checked_add(counts.skipped)?;
            pytest_failed = pytest_failed.checked_add(counts.failed)?;
            pytest_errors = pytest_errors.checked_add(counts.errors)?;
            if summary_lines.len() < 4 {
                summary_lines.push(format!("  {}", trunc_chars(tr, 140)));
            }
            continue;
        }
        // Collection and fixture errors can have a bare node in the short
        // report. Keep the first exception from the corresponding traceback.
        if tr.starts_with("___") {
            let heading = tr.trim_start_matches('_').trim_start();
            error_heading = (heading.starts_with("ERROR collecting ")
                || heading.starts_with("ERROR at setup of ")
                || heading.starts_with("ERROR at teardown of "))
            .then_some(idx);
        } else if tr.starts_with("===") || tr.starts_with("---") {
            error_heading = None;
        } else if tr.starts_with("E ") && failure_snippets.len() < 8 {
            if let Some(header) = error_heading.take() {
                if let Some(reason) = detail(idx) {
                    let title = detail(header)
                        .map(|s| format!("{s}\n      "))
                        .unwrap_or_default();
                    failure_snippets.push(format!("  - {title}{reason}"));
                }
            }
        }
        if let Some(cap) = fail_re.captures(tr) {
            terse_failure |= cap.name("terse").is_some();
            let name = cap
                .iter()
                .skip(1)
                .flatten()
                .next()
                .map(|m| m.as_str().trim())
                .unwrap_or(tr);
            // Pytest can list the same node in verbose output and the final summary.
            // Keep the full node for identity, including parameter IDs containing spaces.
            let node =
                name.contains(".py::") || (tr.starts_with("ERROR ") && name.ends_with(".py"));
            let name = tr
                .strip_prefix("FAILED ")
                .or_else(|| tr.strip_prefix("ERROR "))
                .filter(|_| node)
                .map(pytest_short_node)
                .unwrap_or(name);
            pytest_seen |= node;
            if node {
                pytest.active = true;
                if tr.starts_with("ERROR ")
                    || tr
                        .strip_prefix(name)
                        .is_some_and(|rest| rest.trim_start().starts_with("ERROR"))
                {
                    pytest.errors.insert(name);
                } else {
                    pytest.failed.insert(name);
                }
            } else if cap.get(6).is_some() {
                dotnet_failures.insert(name);
            } else {
                other_failures.insert(name);
            }
            let nm = trunc_chars(name, 100);
            if failed_seen.insert(name) {
                failed_names.push(nm);
            }
            let progress_row = cap.get(7).is_some();
            if failure_snippets.len() < 8 && (!progress_row || pytest_progress.len() < 8) {
                // A pytest heading may already be visible as an assertion in the
                // previous window. Still look ahead for diagnostics unique to this one.
                let mut block: Vec<_> = detail(idx).into_iter().collect();
                for (k, raw_nxt) in lines
                    .iter()
                    .enumerate()
                    .take((idx + 7).min(lines.len()))
                    .skip(idx + 1)
                {
                    let nxt = raw_nxt.trim();
                    if nxt.is_empty()
                        || pass_re.is_match(nxt)
                        || (node && ["===", "___", "---"].iter().any(|p| nxt.starts_with(p)))
                    {
                        break;
                    }
                    if assert_re.is_match(nxt)
                        || nxt.starts_with("File ")
                        || nxt.starts_with("Traceback")
                        || nxt.starts_with("at ")
                    {
                        if let Some(text) = detail(k) {
                            block.push(text);
                        }
                    }
                }
                if progress_row && block.len() == 1 {
                    // Bare status rows must not crowd actual errors out of the eight slots.
                    pytest_progress.push(format!("  - {}", block[0]));
                } else if !block.is_empty() {
                    failure_snippets.push(format!("  - {}", block.join("\n      ")));
                }
            }
        } else if pass_re.is_match(tr) {
            if pytest_node {
                pytest.passed += 1;
            } else {
                passed = passed.checked_add(1)?;
            }
        } else if skip_re.is_match(tr) {
            if pytest_node || (pytest.active && tr.starts_with("SKIPPED [")) {
                pytest.skipped += 1;
            } else {
                skipped = skipped.checked_add(1)?;
            }
        }
        // Quiet libtest prints dots and "i" for passes and skips.
        // Read those two counts from this run's footer, keeping named failures above.
        if tr.starts_with("test result:") {
            let quiet_failure = std::mem::take(&mut terse_failure);
            let run = rust_run.take();
            static COUNTS: OnceLock<Regex> = OnceLock::new();
            let counts = COUNTS.get_or_init(|| {
                Regex::new(
                    r"^test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored;",
                )
                .unwrap()
            });
            if let Some(cap) = counts.captures(tr) {
                let pass_count = cap[2].parse::<usize>().ok()?;
                let skip_count = cap[4].parse::<usize>().ok()?;
                // A successful terse run has no failure marker. Require a matching
                // suite size and no passes or skips already counted from named rows.
                let quiet_success = &cap[1] == "ok"
                    && &cap[3] == "0"
                    && run == Some((pass_count.checked_add(skip_count)?, passed, skipped));
                if quiet_success || (quiet_failure && &cap[1] == "FAILED") {
                    passed = passed.checked_add(pass_count)?;
                    skipped = skipped.checked_add(skip_count)?;
                }
            }
        }
        if let Some(cap) = dotnet_summary_re.captures(tr) {
            let parse = |i: usize| cap[i].parse::<usize>().ok();
            let (f, p, s, total) = (parse(1)?, parse(2)?, parse(3)?, parse(4)?);
            if f.checked_add(p)?.checked_add(s)? != total {
                return None;
            }
            let (failed, passed, skipped) = dotnet_counts.get_or_insert((0usize, 0usize, 0usize));
            *failed = failed.checked_add(f)?;
            *passed = passed.checked_add(p)?;
            *skipped = skipped.checked_add(s)?;
            if summary_lines.len() < 4 {
                summary_lines.push(format!("  {}", trunc_chars(tr, 140)));
            }
        } else if summary_re.is_match(tr) && summary_lines.len() < 4 {
            summary_lines.push(format!("  {}", trunc_chars(tr, 140)));
        }
    }

    // Also pick up Rust/Cargo `failures:` section assertion/panic lines if not already attached
    if !failed_names.is_empty() && failure_snippets.len() < 8 {
        let mut in_failures_detail = false;
        for (idx, &ln) in lines.iter().enumerate() {
            let tr = ln.trim();
            if tr == "failures:" {
                in_failures_detail = true;
                continue;
            }
            if in_failures_detail && assert_re.is_match(tr) {
                if let Some(text) = detail(idx) {
                    failure_snippets.push(format!("  - {text}"));
                    if failure_snippets.len() >= 8 {
                        break;
                    }
                }
            }
        }
    }

    failure_snippets.extend(pytest_progress.into_iter().take(8 - failure_snippets.len()));
    passed = passed.checked_add(pytest.passed)?;
    skipped = skipped.checked_add(pytest.skipped)?;
    pytest_errors = pytest_errors.checked_add(pytest.errors.len())?;
    let has_runner_signal = pytest_seen
        || !summary_lines.is_empty()
        || passed >= 3
        || (passed >= 1 && !failed_names.is_empty());
    if !has_runner_signal {
        return None;
    }

    let (f, p, s) = dotnet_counts.unwrap_or((dotnet_failures.len(), 0, 0));
    let passed = p.checked_add(passed)?;
    let skipped = s.checked_add(skipped)?;
    let failed_count = f
        .checked_add(other_failures.len())?
        .checked_add(pytest_failed)?
        .checked_add(pytest.failed.len())?;
    let errors = if pytest_errors > 0 {
        format!(", errors={pytest_errors}")
    } else {
        String::new()
    };
    let mut out = vec![format!(
        "Test Runner Digest (passed={passed}, failed={}, skipped={skipped}{errors} across {} lines):",
        failed_count,
        lines.len()
    )];
    if !failed_names.is_empty() {
        let label = if pytest_errors > 0 {
            "Affected Tests"
        } else {
            "Failed Tests"
        };
        out.push(format!(
            "{label} ({}): {}",
            failed_names.len(),
            failed_names
                .iter()
                .take(12)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if !failure_snippets.is_empty() {
        out.push("Failure Details:".to_string());
        out.extend(failure_snippets);
    }
    if !summary_lines.is_empty() {
        out.push("Runner Summary:".to_string());
        out.extend(summary_lines);
    }
    Some(out.join("\n"))
}

// Windows PowerShell writes a BOM with -Encoding UTF8. Ignore one signature
// for parsing only, without changing archive bytes or JSONL line numbers.
fn strip_utf8_bom(text: &str) -> &str {
    text.strip_prefix('\u{feff}').unwrap_or(text)
}

fn strip_wrapper_prefix_for_json(clean: &str) -> &str {
    let mut s = strip_utf8_bom(clean).trim_start();
    loop {
        if let Some(rest) = s.strip_prefix("<console_output>") {
            s = rest.trim_start();
            continue;
        }
        if s.starts_with("==> text ") {
            if let Some(nl) = s.find('\n') {
                if s[..nl].contains(" <==") {
                    s = s[nl + 1..].trim_start();
                    continue;
                }
            }
        }
        if s.starts_with("Script completed") || s.starts_with("Script failed") {
            if let Some(out_idx) = s.find("\nOutput:\n") {
                s = s[out_idx + "\nOutput:\n".len()..].trim_start();
                continue;
            }
        }
        break;
    }
    s
}

fn summarize_partial_json(stripped: &str) -> Option<String> {
    if !stripped.starts_with('{') && !stripped.starts_with('[') {
        return None;
    }
    static KEY_RE: OnceLock<Regex> = OnceLock::new();
    let key_re = KEY_RE
        .get_or_init(|| Regex::new(r#""([A-Za-z0-9_@.\-\u{4e00}-\u{9fff}]{1,48})"\s*:"#).unwrap());
    let mut keys: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let scan_slice = if stripped.len() > 24_000 {
        let mut cut = 24_000;
        while cut > 0 && !stripped.is_char_boundary(cut) {
            cut -= 1;
        }
        &stripped[..cut]
    } else {
        stripped
    };
    for cap in key_re.captures_iter(scan_slice) {
        let k = cap[1].to_string();
        if seen.insert(k.clone()) {
            keys.push(k);
            if keys.len() >= 24 {
                break;
            }
        }
    }
    if keys.is_empty() && stripped.len() < 80 {
        return None;
    }
    let line_cnt = stripped.lines().count();
    let kind_label = if stripped.starts_with('[') {
        "Truncated JSON Array"
    } else {
        "Truncated JSON Object"
    };
    let mut out = vec![format!(
        "{kind_label} ({}B across {line_cnt} lines; keys={}): {}",
        stripped.len(),
        keys.len(),
        if keys.is_empty() {
            "(none)".to_string()
        } else {
            keys.join(", ")
        }
    )];
    static ALERT_RE: OnceLock<Regex> = OnceLock::new();
    let alert_re = ALERT_RE.get_or_init(|| {
        Regex::new(r#""(ok|status|error|errors|workspace_id|action|dedup_risk|verdict)"\s*:\s*("[^"\r\n]{0,120}"|true|false|-?\d+)"#).unwrap()
    });
    let mut alerts: Vec<String> = Vec::new();
    let mut seen_a: HashSet<String> = HashSet::new();
    for cap in alert_re.captures_iter(scan_slice) {
        let pair = format!("{}: {}", &cap[1], &cap[2]);
        if seen_a.insert(pair.clone()) {
            alerts.push(format!("  - {pair}"));
            if alerts.len() >= 8 {
                break;
            }
        }
    }
    if !alerts.is_empty() {
        out.push("Extracted Fields:".to_string());
        out.extend(alerts);
    }
    out.push(format!(
        "Head: {}",
        trunc_chars(stripped, 280).replace('\n', " ")
    ));
    let tail_char_cnt = stripped.chars().count();
    if tail_char_cnt > 320 {
        let tail: String = stripped
            .chars()
            .skip(tail_char_cnt.saturating_sub(200))
            .collect();
        out.push(format!("Tail: ...{}", tail.replace('\n', " ")));
    }
    Some(out.join("\n"))
}

fn parse_line_range(spec: &str) -> Result<(usize, usize), String> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err("empty --lines specification".to_string());
    }
    let sep = if trimmed.contains(':') {
        Some(':')
    } else if trimmed.contains('-') {
        Some('-')
    } else {
        None
    };
    if let Some(delim) = sep {
        let parts: Vec<&str> = trimmed.split(delim).collect();
        if parts.len() != 2 {
            return Err(format!(
                "invalid --lines range '{spec}' (expected N, A-B, or A:B)"
            ));
        }
        let start = parts[0]
            .trim()
            .parse::<usize>()
            .map_err(|_| format!("invalid --lines start in '{spec}'"))?;
        if start == 0 {
            return Err(format!("invalid --lines start 0 in '{spec}' (1-based)"));
        }
        let end = if parts[1].trim().is_empty() {
            usize::MAX
        } else {
            let e = parts[1]
                .trim()
                .parse::<usize>()
                .map_err(|_| format!("invalid --lines end in '{spec}'"))?;
            if e < start {
                return Err(format!(
                    "invalid --lines range '{spec}' (end {e} < start {start})"
                ));
            }
            e
        };
        Ok((start, end))
    } else {
        let line = trimmed
            .parse::<usize>()
            .map_err(|_| format!("invalid --lines value '{spec}' (expected N, A-B, or A:B)"))?;
        if line == 0 {
            return Err(format!("invalid --lines value 0 in '{spec}' (1-based)"));
        }
        Ok((line, line))
    }
}

fn slice_chars_window(
    s: &str,
    char_offset: usize,
    max_chars: Option<usize>,
) -> (String, usize, usize, bool) {
    let total = s.chars().count();
    let start = char_offset.min(total);
    let mut end = total;
    let body: String = match max_chars {
        Some(limit) => {
            let mut buf = String::new();
            let mut taken = 0usize;
            for ch in s.chars().skip(start) {
                if taken >= limit {
                    break;
                }
                buf.push(ch);
                taken += 1;
            }
            end = start + taken;
            buf
        }
        None => s.chars().skip(start).collect(),
    };
    let truncated = start > 0 || end < total;
    (body, start, end, truncated)
}

pub fn floor_utf8_boundary(s: &str, max_bytes: usize) -> usize {
    let mut idx = max_bytes.min(s.len());
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

pub fn enforce_inline_budget(body: &str, footer: &str, inline_budget_bytes: usize) -> String {
    let budget = if inline_budget_bytes == 0 {
        DEFAULT_INLINE_BUDGET_BYTES
    } else {
        inline_budget_bytes
    };
    let full = if footer.is_empty() {
        body.to_string()
    } else if body.is_empty() {
        footer.to_string()
    } else {
        format!("{body}\n{footer}")
    };
    if full.len() <= budget {
        return full;
    }
    if !footer.is_empty() && budget > footer.len() + 48 {
        let notice = format!("\n... [truncated to {budget}B inline budget]\n{footer}");
        if budget > notice.len() {
            let avail = budget - notice.len();
            let mut cut = floor_utf8_boundary(body, avail);
            if let Some(nl_pos) = body[..cut].rfind('\n') {
                if cut.saturating_sub(nl_pos) <= 120 && nl_pos > 0 {
                    cut = nl_pos;
                }
            }
            return format!("{}{notice}", &body[..cut]);
        }
    }
    if budget > 3 {
        let cut = floor_utf8_boundary(&full, budget - 3);
        format!("{}...", &full[..cut])
    } else {
        let cut = floor_utf8_boundary(&full, budget);
        full[..cut].to_string()
    }
}

pub fn index_structural_sections(text: &str) -> Vec<DigestSectionSpan> {
    let lines: Vec<&str> = text.lines().collect();
    let total_lines = lines.len().max(1);
    let mut raw_secs: Vec<(usize, usize, String)> = Vec::new();
    let mut in_fence = false;

    for (idx, &raw_ln) in lines.iter().enumerate() {
        let lineno = idx + 1;
        let trimmed = raw_ln.trim();
        if trimmed.starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence || trimmed.is_empty() {
            continue;
        }
        // 1. Markdown headings: `# .. ###### Title`
        let hashes = trimmed.bytes().take_while(|&b| b == b'#').count();
        if (1..=6).contains(&hashes) && trimmed.as_bytes().get(hashes) == Some(&b' ') {
            let title = trimmed[hashes..].trim();
            if !title.is_empty() {
                raw_secs.push((lineno, hashes, trunc_chars(title, 96)));
                continue;
            }
        }
        // 2. Unified diff file headers
        if let Some(rest) = trimmed.strip_prefix("diff --git ") {
            let path = rest
                .split_whitespace()
                .nth(1)
                .map(|s| s.strip_prefix("b/").unwrap_or(s))
                .unwrap_or(rest);
            raw_secs.push((lineno, 1, format!("diff {}", trunc_chars(path, 88))));
            continue;
        }
        // 3. Inline HTML headings `<h1..h6>...</h1..h6>`
        let low = if trimmed.len() <= 240 {
            trimmed.to_ascii_lowercase()
        } else {
            trunc_chars(trimmed, 240).to_ascii_lowercase()
        };
        if let Some(h_lvl) = ["<h1", "<h2", "<h3", "<h4"]
            .iter()
            .position(|tag| low.contains(tag))
            .map(|p| p + 1)
        {
            if let Some(gt) = trimmed.find('>') {
                let after = &trimmed[gt + 1..];
                let inner = after.split('<').next().unwrap_or("").trim();
                if !inner.is_empty() {
                    raw_secs.push((
                        lineno,
                        h_lvl,
                        trunc_chars(&decode_basic_entities(inner), 96),
                    ));
                    continue;
                }
            }
        }
        // 4. CI / Log section banners
        if (trimmed.starts_with("=== ") && trimmed.len() > 6)
            || (trimmed.starts_with("##[group]") && trimmed.len() > 9)
            || (trimmed.starts_with("[Phase ") && trimmed.contains(']'))
            || (trimmed.starts_with("STEP ") && trimmed.len() > 6)
        {
            let clean_banner = trimmed
                .trim_matches('=')
                .trim_start_matches("##[group]")
                .trim();
            if !clean_banner.is_empty() {
                raw_secs.push((lineno, 2, trunc_chars(clean_banner, 96)));
            }
        }
    }

    // Fallback to top-level code symbols if no document/log headings were found
    if raw_secs.is_empty() && lines.len() >= 10 {
        for (idx, &raw_ln) in lines.iter().enumerate() {
            let trimmed = raw_ln.trim_start();
            if raw_ln.starts_with(' ') || raw_ln.starts_with('\t') {
                continue;
            }
            for kw in [
                "pub fn ",
                "pub async fn ",
                "fn ",
                "pub struct ",
                "struct ",
                "pub enum ",
                "enum ",
                "impl ",
                "impl<",
                "class ",
                "def ",
                "async def ",
                "function ",
                "export function ",
                "export async function ",
                "export class ",
                "func ",
            ] {
                if trimmed.starts_with(kw) {
                    let sig = trimmed.split('{').next().unwrap_or(trimmed).trim();
                    raw_secs.push((idx + 1, 2, trunc_chars(sig, 96)));
                    break;
                }
            }
        }
    }

    let mut spans = Vec::with_capacity(raw_secs.len());
    for i in 0..raw_secs.len() {
        let (start_line, level, ref title) = raw_secs[i];
        let end_line = raw_secs[i + 1..]
            .iter()
            .find(|(_, nxt_lvl, _)| *nxt_lvl <= level)
            .map(|(nxt_start, _, _)| nxt_start.saturating_sub(1).max(start_line))
            .unwrap_or(total_lines);
        spans.push(DigestSectionSpan {
            level,
            title: title.clone(),
            start_line,
            end_line,
        });
    }
    spans
}

pub fn build_structural_map(
    text: &str,
    sections: &[DigestSectionSpan],
    max_items: usize,
) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let total_lines = lines.len().max(1);
    let cap = max_items.max(1);
    let mut out = vec![format!("Structural Map [L1..L{total_lines}]:")];

    if !sections.is_empty() {
        if sections.len() <= cap {
            for s in sections {
                let indent = "  ".repeat(s.level.saturating_sub(1).min(2));
                out.push(format!(
                    "  {indent}- L{}..L{}: {}",
                    s.start_line, s.end_line, s.title
                ));
            }
        } else {
            // Proportionally sample across all sections so L1..LN is covered end-to-end
            for k in 0..cap {
                let idx = (k * (sections.len() - 1)) / (cap - 1).max(1);
                let s = &sections[idx];
                out.push(format!(
                    "  - L{}..L{}: {}",
                    s.start_line, s.end_line, s.title
                ));
            }
            out.push(format!(
                "  - ... ({} total sections across L1..L{total_lines})",
                sections.len()
            ));
        }
        return out.join("\n");
    }

    if total_lines <= 12 {
        let preview = lines
            .iter()
            .find(|l| !l.trim().is_empty())
            .map(|l| trunc_chars(l.trim(), 90))
            .unwrap_or_else(|| "(empty)".to_string());
        out.push(format!("  - L1..L{total_lines}: {preview}"));
        return out.join("\n");
    }

    let (err_re, _, _) = log_regexes();
    let buckets = cap.clamp(3, 6).min(total_lines);
    let chunk = total_lines.div_ceil(buckets);
    let mut start = 1usize;
    while start <= total_lines {
        let end = (start + chunk - 1).min(total_lines);
        let slice = &lines[start - 1..end];
        let mut err_cnt = 0usize;
        let mut landmark = "";
        for &ln in slice {
            let tr = ln.trim();
            if landmark.is_empty() && !tr.is_empty() {
                landmark = tr;
            }
            let head = if tr.len() > 512 {
                &tr[..floor_utf8_boundary(tr, 512)]
            } else {
                tr
            };
            if err_re.is_match(head) {
                err_cnt += 1;
            }
        }
        let err_tag = if err_cnt > 0 {
            format!(" [alerts={err_cnt}]")
        } else {
            String::new()
        };
        let preview = if landmark.is_empty() {
            "(blank)".to_string()
        } else {
            trunc_chars(landmark, 80)
        };
        out.push(format!("  - L{start}..L{end}:{err_tag} {preview}"));
        start = end + 1;
    }
    out.join("\n")
}

pub fn normalize_html_to_text(raw: &str) -> String {
    let mut skip_depth = 0usize;
    let mut in_title = false;
    let mut heading_lvl: Option<usize> = None;
    let mut in_li = false;
    let mut in_pre = false;
    let mut title_buf = String::new();
    let mut heading_buf = String::new();
    let mut block_buf = String::new();
    let mut out_lines: Vec<String> = Vec::new();
    let mut cur_table: Option<Vec<Vec<String>>> = None;
    let mut cur_row: Option<Vec<String>> = None;
    let mut cur_cell: Option<String> = None;

    let flush_block = |buf: &mut String, li: &mut bool, lines: &mut Vec<String>| {
        let cleaned = buf.split_whitespace().collect::<Vec<_>>().join(" ");
        buf.clear();
        if !cleaned.is_empty() {
            if *li {
                lines.push(format!("- {cleaned}"));
            } else {
                lines.push(cleaned);
            }
        }
        *li = false;
    };

    let bytes = raw.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'<' {
            if raw[i..].starts_with("<!--") {
                if let Some(end_c) = raw[i + 4..].find("-->") {
                    i += 4 + end_c + 3;
                    continue;
                }
            }
            if let Some(gt_rel) = raw[i..].find('>') {
                let tag_inner = raw[i + 1..i + gt_rel].trim();
                let is_end = tag_inner.starts_with('/');
                let is_self_close = tag_inner.ends_with('/');
                let clean = tag_inner
                    .trim_start_matches('/')
                    .trim_end_matches('/')
                    .trim();
                let tag_name: String = clean
                    .split(|c: char| c.is_whitespace() || c == '/')
                    .next()
                    .unwrap_or("")
                    .to_ascii_lowercase();

                if !is_end {
                    if matches!(tag_name.as_str(), "script" | "style" | "svg" | "noscript")
                        && !is_self_close
                    {
                        skip_depth += 1;
                    } else if skip_depth == 0 {
                        match tag_name.as_str() {
                            "title" => in_title = true,
                            "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => {
                                flush_block(&mut block_buf, &mut in_li, &mut out_lines);
                                let lvl = (tag_name.as_bytes()[1] - b'0') as usize;
                                heading_lvl = Some(lvl);
                                heading_buf.clear();
                            }
                            "li" => {
                                flush_block(&mut block_buf, &mut in_li, &mut out_lines);
                                in_li = true;
                            }
                            "pre" => {
                                flush_block(&mut block_buf, &mut in_li, &mut out_lines);
                                in_pre = true;
                            }
                            "p" | "div" | "section" | "article" | "header" | "footer" | "main"
                            | "blockquote" | "br" | "hr" => {
                                flush_block(&mut block_buf, &mut in_li, &mut out_lines);
                            }
                            "table" => {
                                flush_block(&mut block_buf, &mut in_li, &mut out_lines);
                                cur_table = Some(Vec::new());
                            }
                            "tr" if cur_table.is_some() => cur_row = Some(Vec::new()),
                            "th" | "td" if cur_row.is_some() => cur_cell = Some(String::new()),
                            _ => {}
                        }
                    }
                } else if matches!(tag_name.as_str(), "script" | "style" | "svg" | "noscript") {
                    skip_depth = skip_depth.saturating_sub(1);
                } else if skip_depth == 0 {
                    match tag_name.as_str() {
                        "title" => {
                            in_title = false;
                            let t = title_buf.split_whitespace().collect::<Vec<_>>().join(" ");
                            title_buf.clear();
                            if !t.is_empty() {
                                out_lines.insert(0, format!("# {t}"));
                            }
                        }
                        "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => {
                            if let Some(lvl) = heading_lvl.take() {
                                let h =
                                    heading_buf.split_whitespace().collect::<Vec<_>>().join(" ");
                                heading_buf.clear();
                                if !h.is_empty() {
                                    out_lines.push(format!("{} {h}", "#".repeat(lvl)));
                                }
                            }
                        }
                        "pre" => {
                            in_pre = false;
                            if !block_buf.trim().is_empty() {
                                for ln in block_buf.lines() {
                                    out_lines.push(format!("    {}", ln.trim_end()));
                                }
                            }
                            block_buf.clear();
                        }
                        "p" | "li" | "div" | "section" | "article" | "blockquote" => {
                            flush_block(&mut block_buf, &mut in_li, &mut out_lines);
                        }
                        "th" | "td" => {
                            if let (Some(cell), Some(row)) = (cur_cell.take(), cur_row.as_mut()) {
                                let c = cell.split_whitespace().collect::<Vec<_>>().join(" ");
                                row.push(c);
                            }
                        }
                        "tr" => {
                            if let (Some(row), Some(tbl)) = (cur_row.take(), cur_table.as_mut()) {
                                if row.iter().any(|c| !c.is_empty()) {
                                    tbl.push(row);
                                }
                            }
                        }
                        "table" => {
                            if let Some(tbl) = cur_table.take() {
                                if !tbl.is_empty() {
                                    let md_tbl = format_pipe_table(&tbl, 30);
                                    for ln in md_tbl.lines() {
                                        out_lines.push(ln.to_string());
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
                i += gt_rel + 1;
                continue;
            }
        }
        let next_lt = raw[i..].find('<').map(|off| i + off).unwrap_or(raw.len());
        if skip_depth == 0 && next_lt > i {
            let text = decode_basic_entities(&raw[i..next_lt]);
            if in_title {
                title_buf.push_str(&text);
            } else if heading_lvl.is_some() {
                heading_buf.push_str(&text);
            } else if let Some(cell) = cur_cell.as_mut() {
                cell.push(' ');
                cell.push_str(&text);
            } else if in_pre {
                block_buf.push_str(&text);
            } else {
                block_buf.push(' ');
                block_buf.push_str(&text);
            }
        }
        i = next_lt.max(i + 1);
    }
    flush_block(&mut block_buf, &mut in_li, &mut out_lines);
    if out_lines.is_empty() {
        return raw.trim().to_string();
    }
    out_lines.join("\n")
}

pub fn default_digest_cache_dir(cwd: &Path) -> PathBuf {
    if let Ok(v) = std::env::var("AP_DIGEST_CACHE_DIR") {
        if !v.trim().is_empty() {
            return PathBuf::from(v);
        }
    }
    if let Ok(v) = std::env::var("SIEVE_HOME") {
        if !v.trim().is_empty() {
            return PathBuf::from(v).join("digest_cache");
        }
    }
    let local_sieve = cwd.join(".sieve");
    if local_sieve.is_dir() {
        return local_sieve.join("digest_cache");
    }
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .filter(|p| !p.as_os_str().is_empty())
        .map(|h| h.join(".ap").join("digest_cache"))
        .unwrap_or_else(|| std::env::temp_dir().join("ap-digest-cache"))
}

pub fn cache_key_sha256(seed: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(seed.as_bytes());
    format!("{:x}", hasher.finalize())
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn prune_expired_digest_cache(
    cache_dir: &Path,
    now_epoch: u64,
    fallback_ttl_secs: u64,
) -> usize {
    use std::io::{BufRead, BufReader};
    let Ok(rd) = fs::read_dir(cache_dir) else {
        return 0;
    };
    let mut removed = 0usize;
    let ttl_fb = if fallback_ttl_secs == 0 {
        DEFAULT_DIGEST_TTL_SECS
    } else {
        fallback_ttl_secs
    };
    for entry in rd.flatten() {
        let p = entry.path();
        let Some(fname) = p.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if fname.ends_with(".dcache") {
            let mut first_line = String::new();
            let parsed_meta = fs::File::open(&p)
                .ok()
                .and_then(|f| {
                    let mut br = BufReader::new(f);
                    br.read_line(&mut first_line).ok()
                })
                .and_then(|_| serde_json::from_str::<DigestCacheMeta>(first_line.trim()).ok());
            let expired = match parsed_meta {
                Some(m) => {
                    let eff_ttl = if m.ttl_secs == 0 { ttl_fb } else { m.ttl_secs };
                    now_epoch > m.created_epoch.saturating_add(eff_ttl)
                }
                None => entry
                    .metadata()
                    .ok()
                    .and_then(|md| md.modified().ok())
                    .and_then(|mt| mt.duration_since(UNIX_EPOCH).ok())
                    .map(|d| now_epoch > d.as_secs().saturating_add(ttl_fb))
                    .unwrap_or(true),
            };
            if expired {
                let _ = fs::remove_file(&p);
                removed += 1;
            }
        }
    }
    removed
}

pub fn cache_put(
    cache_dir: &Path,
    key_seed: &str,
    source: &str,
    format: &str,
    raw_bytes: usize,
    normalized_text: &str,
    ttl_secs: u64,
) -> Result<DigestCacheEntry, String> {
    fs::create_dir_all(cache_dir)
        .map_err(|e| format!("create digest cache dir {}: {e}", cache_dir.display()))?;
    let gi = cache_dir.join(".gitignore");
    if !gi.exists() {
        let _ = fs::write(&gi, "*\n");
    }
    let now = now_epoch_secs();
    let eff_ttl = if ttl_secs == 0 {
        DEFAULT_DIGEST_TTL_SECS
    } else {
        ttl_secs
    };
    let _ = prune_expired_digest_cache(cache_dir, now, eff_ttl);

    let key = cache_key_sha256(key_seed);
    let content_sha256 = cache_key_sha256(normalized_text);
    let sections = index_structural_sections(normalized_text);
    let total_lines = normalized_text.lines().count().max(1);
    let meta = DigestCacheMeta {
        key: key.clone(),
        content_sha256,
        source: source.to_string(),
        format: format.to_string(),
        created_epoch: now,
        ttl_secs: eff_ttl,
        raw_bytes,
        total_lines,
        sections,
    };
    let dcache_path = cache_dir.join(format!("{key}.dcache"));
    let meta_json =
        serde_json::to_string(&meta).map_err(|e| format!("serialize cache meta: {e}"))?;
    let mut payload = Vec::with_capacity(meta_json.len() + 1 + normalized_text.len());
    payload.extend_from_slice(meta_json.as_bytes());
    payload.push(b'\n');
    payload.extend_from_slice(normalized_text.as_bytes());
    write_file_atomic(&dcache_path, &payload)
        .map_err(|e| format!("write digest cache {}: {e}", dcache_path.display()))?;
    let entry = DigestCacheEntry {
        meta,
        text: normalized_text.to_string(),
    };
    if let Ok(md) = fs::metadata(&dcache_path) {
        hot_dcache_put(&dcache_path, md.len(), md.modified().ok(), &entry);
    } else {
        hot_dcache_evict(&dcache_path);
    }
    Ok(entry)
}

struct HotDigestCacheSlot {
    path: PathBuf,
    file_len: u64,
    modified: Option<SystemTime>,
    entry: DigestCacheEntry,
}

fn hot_dcache_slots() -> &'static Mutex<Vec<HotDigestCacheSlot>> {
    static SLOTS: OnceLock<Mutex<Vec<HotDigestCacheSlot>>> = OnceLock::new();
    SLOTS.get_or_init(|| Mutex::new(Vec::with_capacity(4)))
}

fn hot_dcache_evict(path: &Path) {
    if let Ok(mut guard) = hot_dcache_slots().lock() {
        guard.retain(|s| s.path != path);
    }
}

fn hot_dcache_put(
    path: &Path,
    file_len: u64,
    modified: Option<SystemTime>,
    entry: &DigestCacheEntry,
) {
    if entry.text.len() > 2 * 1024 * 1024 {
        hot_dcache_evict(path);
        return;
    }
    if let Ok(mut guard) = hot_dcache_slots().lock() {
        guard.retain(|s| s.path != path);
        if guard.len() >= 4 {
            guard.remove(0);
        }
        guard.push(HotDigestCacheSlot {
            path: path.to_path_buf(),
            file_len,
            modified,
            entry: entry.clone(),
        });
    }
}

fn hot_dcache_get(
    path: &Path,
    file_len: u64,
    modified: Option<SystemTime>,
) -> Option<DigestCacheEntry> {
    let guard = hot_dcache_slots().lock().ok()?;
    guard
        .iter()
        .rev()
        .find(|s| s.path == path && s.file_len == file_len && s.modified == modified)
        .map(|s| s.entry.clone())
}

fn check_cache_entry_fresh(
    meta: &DigestCacheMeta,
    ttl_override_secs: Option<u64>,
    now: u64,
) -> bool {
    let eff_ttl = match ttl_override_secs {
        Some(t) if t > 0 => t.min(meta.ttl_secs.max(1)),
        Some(0) => 0,
        _ => meta.ttl_secs,
    };
    eff_ttl > 0 && now <= meta.created_epoch.saturating_add(eff_ttl)
}

fn is_symlink_or_reparse(md: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        md.file_type().is_symlink() || (md.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        md.file_type().is_symlink()
    }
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

pub fn cache_get(
    cache_dir: &Path,
    key_or_seed: &str,
    ttl_override_secs: Option<u64>,
) -> Option<DigestCacheEntry> {
    let dir_md = fs::symlink_metadata(cache_dir).ok()?;
    if is_symlink_or_reparse(&dir_md) || !dir_md.is_dir() {
        return None;
    }
    let trimmed = key_or_seed.trim();
    let is_hex_64 = trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit());
    let mut resolved_path: Option<(PathBuf, String, fs::Metadata)> = None;
    if is_hex_64 {
        let direct_key = trimmed.to_ascii_lowercase();
        let direct_p = cache_dir.join(format!("{direct_key}.dcache"));
        if let Ok(md) = fs::symlink_metadata(&direct_p) {
            if !is_symlink_or_reparse(&md) && md.is_file() {
                resolved_path = Some((direct_p, direct_key, md));
            }
        }
    }
    let (dcache_path, expected_key, md) = match resolved_path {
        Some(triple) => triple,
        None => {
            let key = cache_key_sha256(key_or_seed);
            let p = cache_dir.join(format!("{key}.dcache"));
            let md = fs::symlink_metadata(&p).ok()?;
            if is_symlink_or_reparse(&md) || !md.is_file() {
                return None;
            }
            (p, key, md)
        }
    };
    let file_len = md.len();
    if file_len > MAX_DIGEST_CACHE_FILE_BYTES {
        hot_dcache_evict(&dcache_path);
        return None;
    }
    let modified = md.modified().ok();
    let now = now_epoch_secs();

    if let Some(hit) = hot_dcache_get(&dcache_path, file_len, modified) {
        if hit.meta.key != expected_key {
            hot_dcache_evict(&dcache_path);
            return None;
        }
        if !check_cache_entry_fresh(&hit.meta, ttl_override_secs, now) {
            hot_dcache_evict(&dcache_path);
            let _ = fs::remove_file(&dcache_path);
            return None;
        }
        return Some(hit);
    }

    let mut open_opts = OpenOptions::new();
    open_opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let nofollow = unix_o_nofollow_flag();
        if nofollow != 0 {
            open_opts.custom_flags(nofollow);
        }
    }
    let f = open_opts.open(&dcache_path).ok()?;
    let opened_md = f.metadata().ok()?;
    if !opened_md.is_file() || opened_md.len() > MAX_DIGEST_CACHE_FILE_BYTES {
        hot_dcache_evict(&dcache_path);
        return None;
    }
    let mut raw = Vec::new();
    f.take(MAX_DIGEST_CACHE_FILE_BYTES + 1)
        .read_to_end(&mut raw)
        .ok()?;
    if (raw.len() as u64) > MAX_DIGEST_CACHE_FILE_BYTES {
        hot_dcache_evict(&dcache_path);
        return None;
    }
    let nl_pos = raw.iter().position(|&b| b == b'\n')?;
    let meta: DigestCacheMeta = serde_json::from_slice(&raw[..nl_pos]).ok()?;
    if meta.key != expected_key {
        hot_dcache_evict(&dcache_path);
        return None;
    }
    if !check_cache_entry_fresh(&meta, ttl_override_secs, now) {
        hot_dcache_evict(&dcache_path);
        let _ = fs::remove_file(&dcache_path);
        return None;
    }
    raw.drain(..=nl_pos);
    let text = match String::from_utf8(raw) {
        Ok(s) => s,
        Err(e) => String::from_utf8_lossy(&e.into_bytes()).into_owned(),
    };
    let entry = DigestCacheEntry { meta, text };
    hot_dcache_put(&dcache_path, file_len, modified, &entry);
    Some(entry)
}

fn compiled_query_regex(q: &str) -> Result<Regex, String> {
    if q.len() > MAX_DIGEST_QUERY_BYTES {
        return Err(format!(
            "query exceeds maximum length ({MAX_DIGEST_QUERY_BYTES} bytes)"
        ));
    }
    static CACHE: OnceLock<Mutex<HashMap<String, Regex>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock() {
        if let Some(re) = guard.get(q) {
            return Ok(re.clone());
        }
    }
    let built = regex::RegexBuilder::new(q)
        .case_insensitive(true)
        .unicode(!q.is_ascii())
        .size_limit(MAX_DIGEST_REGEX_COMPILED_BYTES)
        .dfa_size_limit(MAX_DIGEST_REGEX_COMPILED_BYTES)
        .build()
        .or_else(|_| {
            regex::RegexBuilder::new(&regex::escape(q))
                .case_insensitive(true)
                .unicode(!q.is_ascii())
                .size_limit(MAX_DIGEST_REGEX_COMPILED_BYTES)
                .dfa_size_limit(MAX_DIGEST_REGEX_COMPILED_BYTES)
                .build()
        })
        .map_err(|e| format!("invalid query '{q}': {e}"))?;
    if let Ok(mut guard) = cache.lock() {
        if guard.len() >= 32 {
            guard.clear();
        }
        guard.insert(q.to_string(), built.clone());
    }
    Ok(built)
}

pub fn drill_down_entry(
    entry: &DigestCacheEntry,
    lines_spec: Option<&str>,
    section_query: Option<&str>,
    text_query: Option<&str>,
    inline_budget_bytes: usize,
    drill_hint_cmd: &str,
) -> Result<(String, String), String> {
    let budget = if inline_budget_bytes == 0 {
        DEFAULT_INLINE_BUDGET_BYTES
    } else {
        inline_budget_bytes
    };
    let known_total_lines = if entry.meta.total_lines > 0 {
        entry.meta.total_lines
    } else {
        entry.text.lines().count().max(1)
    };
    let key_short = &entry.meta.key[..entry.meta.key.len().min(10)];
    let make_footer = |tot: usize| {
        format!(
            "[digest cache={key_short} | lines=L1..L{tot} | drill-down: {drill_hint_cmd} --lines A:B | --section \"<heading>\" | --query \"<term>\"]"
        )
    };

    if let Some(ls) = lines_spec.map(str::trim).filter(|s| !s.is_empty()) {
        let (start, end) = parse_line_range(ls)?;
        if entry.text.is_empty() || start > known_total_lines {
            let footer = make_footer(known_total_lines);
            let body = format!(
                "[digest lines L{start}..L{} of L1..L{known_total_lines} | source={}]\n(out of range)",
                end.min(known_total_lines),
                entry.meta.source
            );
            return Ok((
                "lines".to_string(),
                enforce_inline_budget(&body, &footer, budget),
            ));
        }
        let s_idx = start - 1;
        let max_take = end.min(known_total_lines).saturating_sub(s_idx);
        let footer = make_footer(known_total_lines);
        let collect_cap = budget.saturating_add(2048);
        let mut collected_bytes = 0usize;
        let mut window: Vec<&str> = Vec::new();
        for ln in entry.text.lines().skip(s_idx).take(max_take) {
            collected_bytes = collected_bytes.saturating_add(ln.len() + 12);
            window.push(ln);
            if collected_bytes >= collect_cap {
                break;
            }
        }
        if window.is_empty() {
            let body = format!(
                "[digest lines L{start}..L{} of L1..L{known_total_lines} | source={}]\n(out of range)",
                end.min(known_total_lines),
                entry.meta.source
            );
            return Ok((
                "lines".to_string(),
                enforce_inline_budget(&body, &footer, budget),
            ));
        }
        let e_excl = s_idx + window.len();
        let mut out = Vec::with_capacity(window.len() + 1);
        out.push(format!(
            "[digest lines L{}..L{} of L1..L{known_total_lines} | source={}]",
            s_idx + 1,
            e_excl,
            entry.meta.source
        ));
        for (off, ln) in window.into_iter().enumerate() {
            out.push(format!("L{}: {ln}", s_idx + off + 1));
        }
        return Ok((
            "lines".to_string(),
            enforce_inline_budget(&out.join("\n"), &footer, budget),
        ));
    }

    if let Some(sec_q) = section_query.map(str::trim).filter(|s| !s.is_empty()) {
        let q_low = sec_q.to_ascii_lowercase();
        let matched = entry
            .meta
            .sections
            .iter()
            .find(|s| s.title.to_ascii_lowercase() == q_low)
            .or_else(|| {
                entry
                    .meta
                    .sections
                    .iter()
                    .find(|s| s.title.to_ascii_lowercase().starts_with(&q_low))
            })
            .or_else(|| {
                entry
                    .meta
                    .sections
                    .iter()
                    .find(|s| s.title.to_ascii_lowercase().contains(&q_low))
            });
        let Some(sec) = matched else {
            let avail = if entry.meta.sections.is_empty() {
                "  (no structural headings indexed; use --lines A:B or --query <term>)".to_string()
            } else {
                entry
                    .meta
                    .sections
                    .iter()
                    .take(20)
                    .map(|s| format!("  - L{}..L{}: {}", s.start_line, s.end_line, s.title))
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            return Err(format!(
                "section '{sec_q}' not found in '{}' (L1..L{known_total_lines}). Available sections:\n{avail}",
                entry.meta.source
            ));
        };
        let s_idx = sec.start_line.saturating_sub(1);
        let max_take = sec.end_line.saturating_sub(s_idx);
        let collect_cap = budget.saturating_add(2048);
        let mut collected_bytes = 0usize;
        let mut window: Vec<&str> = Vec::new();
        for ln in entry.text.lines().skip(s_idx).take(max_take) {
            collected_bytes = collected_bytes.saturating_add(ln.len() + 12);
            window.push(ln);
            if collected_bytes >= collect_cap {
                break;
            }
        }
        let footer = make_footer(known_total_lines);
        let mut out = Vec::with_capacity(window.len() + 1);
        out.push(format!(
            "[digest section \"{}\" (L{}..L{} of L1..L{known_total_lines}) | source={}]",
            sec.title, sec.start_line, sec.end_line, entry.meta.source
        ));
        for (off, ln) in window.into_iter().enumerate() {
            out.push(format!("L{}: {ln}", s_idx + off + 1));
        }
        return Ok((
            "section".to_string(),
            enforce_inline_budget(&out.join("\n"), &footer, budget),
        ));
    }

    if let Some(q) = text_query.map(str::trim).filter(|s| !s.is_empty()) {
        let is_plain_ascii = q.is_ascii()
            && !q.bytes().any(|b| {
                matches!(
                    b,
                    b'\r'
                        | b'\n'
                        | b'\\'
                        | b'.'
                        | b'+'
                        | b'*'
                        | b'?'
                        | b'('
                        | b')'
                        | b'|'
                        | b'['
                        | b']'
                        | b'{'
                        | b'}'
                        | b'^'
                        | b'$'
                )
            });

        let mut shown = HashSet::new();
        let mut hits = 0usize;
        let mut out = Vec::new();
        let mut total_lines = known_total_lines;

        if is_plain_ascii {
            let needle_low = q.to_ascii_lowercase();
            let hay_low = entry.text.to_ascii_lowercase();
            if let Some(first_hit) = hay_low.find(&needle_low) {
                let mut all_lines = Vec::with_capacity(known_total_lines);
                all_lines.extend(entry.text.lines());
                total_lines = all_lines.len().max(1);
                let base_ptr = entry.text.as_ptr() as usize;
                let mut cur_hit = first_hit;
                loop {
                    let i = all_lines.partition_point(|ln| {
                        (ln.as_ptr() as usize - base_ptr) + ln.len() <= cur_hit
                    });
                    if i >= all_lines.len() {
                        break;
                    }
                    let ln_start = all_lines[i].as_ptr() as usize - base_ptr;
                    let ln_end = ln_start + all_lines[i].len();
                    if cur_hit >= ln_start && cur_hit + needle_low.len() <= ln_end {
                        let m_start = cur_hit - ln_start;
                        let m_end = m_start + needle_low.len();
                        hits += 1;
                        let s = i.saturating_sub(2);
                        let e = (i + 3).min(all_lines.len());
                        for (j, &ctx_ln) in all_lines.iter().enumerate().take(e).skip(s) {
                            if shown.insert(j) {
                                let marker = if j == i { '>' } else { ' ' };
                                if ctx_ln.len() > 480 && j == i {
                                    let ws =
                                        floor_utf8_boundary(ctx_ln, m_start.saturating_sub(180));
                                    let mut we = m_end.saturating_add(180).min(ctx_ln.len());
                                    while we < ctx_ln.len() && !ctx_ln.is_char_boundary(we) {
                                        we += 1;
                                    }
                                    out.push(format!(
                                        ">L{} [@off={}]: ...{}...",
                                        j + 1,
                                        m_start,
                                        &ctx_ln[ws..we]
                                    ));
                                    continue;
                                }
                                out.push(format!(
                                    "{marker}L{}: {}",
                                    j + 1,
                                    trunc_chars(ctx_ln, 320)
                                ));
                            }
                        }
                        if hits >= 25 {
                            out.push("... (capped at 25 match blocks)".to_string());
                            break;
                        }
                    }
                    let next_pos = ln_end.saturating_add(1).min(hay_low.len());
                    if next_pos >= hay_low.len() {
                        break;
                    }
                    match hay_low[next_pos..].find(&needle_low) {
                        Some(rel) => cur_hit = next_pos + rel,
                        None => break,
                    }
                }
            }
        } else {
            let re = compiled_query_regex(q)?;
            let mut all_lines = Vec::with_capacity(known_total_lines);
            all_lines.extend(entry.text.lines());
            total_lines = all_lines.len().max(1);
            for (i, &ln) in all_lines.iter().enumerate() {
                if let Some(m) = re.find(ln) {
                    hits += 1;
                    let s = i.saturating_sub(2);
                    let e = (i + 3).min(all_lines.len());
                    for (j, &ctx_ln) in all_lines.iter().enumerate().take(e).skip(s) {
                        if shown.insert(j) {
                            let marker = if j == i { '>' } else { ' ' };
                            if ctx_ln.len() > 480 && j == i {
                                let ws = floor_utf8_boundary(ctx_ln, m.start().saturating_sub(180));
                                let mut we = m.end().saturating_add(180).min(ctx_ln.len());
                                while we < ctx_ln.len() && !ctx_ln.is_char_boundary(we) {
                                    we += 1;
                                }
                                out.push(format!(
                                    ">L{} [@off={}]: ...{}...",
                                    j + 1,
                                    m.start(),
                                    &ctx_ln[ws..we]
                                ));
                                continue;
                            }
                            out.push(format!("{marker}L{}: {}", j + 1, trunc_chars(ctx_ln, 320)));
                        }
                    }
                    if hits >= 25 {
                        out.push("... (capped at 25 match blocks)".to_string());
                        break;
                    }
                }
            }
        }
        let footer = make_footer(total_lines);
        let header = format!(
            "[digest query {:?} | {hits} hit(s) across L1..L{total_lines} | source={}]",
            q, entry.meta.source
        );
        let body = if out.is_empty() {
            format!("{header}\n(0 matches)")
        } else {
            format!("{header}\n{}", out.join("\n"))
        };
        return Ok((
            "query".to_string(),
            enforce_inline_budget(&body, &footer, budget),
        ));
    }

    let mut all_lines = Vec::with_capacity(known_total_lines);
    all_lines.extend(entry.text.lines());
    let total_lines = all_lines.len().max(1);
    let footer = make_footer(total_lines);

    // Default `<8.8 KB` structural map + high-signal distillation
    let struct_map = build_structural_map(&entry.text, &entry.meta.sections, 18);
    let clean_cow = strip_ansi(&entry.text);
    let clean = clean_cow.as_ref();
    let stripped = strip_wrapper_prefix_for_json(clean);
    let signal = if stripped.starts_with('{') || stripped.starts_with('[') {
        if let Ok(parsed) = serde_json::from_str::<Value>(stripped) {
            summarize_json(&parsed)
        } else if let Some(jl) = try_summarize_jsonl(stripped) {
            jl
        } else if let Some(pj) = summarize_partial_json(stripped) {
            pj
        } else {
            summarize_distilled_body(&all_lines)
        }
    } else if let Some(diff_s) = try_summarize_diff(clean) {
        diff_s
    } else if let Some(comp_s) = try_summarize_compiler(clean) {
        comp_s
    } else if let Some(test_s) = try_summarize_test_output(clean) {
        test_s
    } else if let Some((_, ts)) = try_summarize_tabular(clean) {
        ts
    } else if entry.meta.format == "log" {
        summarize_log_without_map(clean)
    } else {
        summarize_distilled_body(&all_lines)
    };

    let body = format!(
        "[digest] {} | format={} | raw={}B | lines=L1..L{total_lines}\n{struct_map}\n{signal}",
        entry.meta.source, entry.meta.format, entry.meta.raw_bytes
    );
    Ok((
        "distill".to_string(),
        enforce_inline_budget(&body, &footer, budget),
    ))
}

fn summarize_log_without_map(raw: &str) -> String {
    let full = summarize_log(raw);
    if full.starts_with("Structural Map [L1..L") {
        // Strip leading Structural Map block since drill_down_entry already rendered it above
        let mut skip = 0usize;
        for (idx, ln) in full.lines().enumerate() {
            if idx == 0 || ln.starts_with("  ") {
                skip += ln.len() + 1;
            } else {
                break;
            }
        }
        if skip < full.len() {
            return full[skip..].to_string();
        }
    }
    full
}

fn summarize_distilled_body(all_lines: &[&str]) -> String {
    let n = all_lines.len();
    if n == 0 {
        return "(empty)".to_string();
    }
    let (err_re, _, _) = log_regexes();
    let mut parts = Vec::new();
    let head: Vec<String> = all_lines
        .iter()
        .enumerate()
        .filter(|(_, l)| !l.trim().is_empty())
        .take(10)
        .map(|(i, l)| format!("  L{}: {}", i + 1, trunc_chars(l, 160)))
        .collect();
    if !head.is_empty() {
        parts.push(format!("Lead Excerpt:\n{}", head.join("\n")));
    }
    let mut key_hits = Vec::new();
    for (idx, &ln) in all_lines.iter().enumerate() {
        let tr = ln.trim();
        if tr.starts_with('|') || err_re.is_match(trunc_chars(tr, 512).as_str()) {
            key_hits.push(format!("  L{}: {}", idx + 1, trunc_chars(tr, 160)));
            if key_hits.len() >= 10 {
                break;
            }
        }
    }
    if !key_hits.is_empty() {
        parts.push(format!("Key Matches / Tables:\n{}", key_hits.join("\n")));
    }
    if n > 14 {
        let tail_start = n.saturating_sub(6).max(10);
        let tail: Vec<String> = (tail_start..n)
            .filter(|&i| !all_lines[i].trim().is_empty())
            .map(|i| format!("  L{}: {}", i + 1, trunc_chars(all_lines[i], 160)))
            .collect();
        if !tail.is_empty() {
            parts.push(format!("Tail Excerpt:\n{}", tail.join("\n")));
        }
    }
    parts.join("\n")
}

pub fn compress_stream_in(
    store: &Path,
    raw_text: &str,
    label: &str,
    exit_code: i32,
    elapsed_ms: f64,
) -> SieveResult {
    compress_stream_with_budget(
        store,
        raw_text,
        label,
        exit_code,
        elapsed_ms,
        DEFAULT_INLINE_BUDGET_BYTES,
    )
}

/// Compiled by the parent CLI. This crate does not load files or run a shell for a filter.
pub struct ToolFilter {
    pub name: String,
    pub apply: Box<dyn Fn(&str) -> String>,
    pub preserve: Vec<String>,
}

pub fn compress_stream_with_budget(
    store: &Path,
    raw_text: &str,
    label: &str,
    exit_code: i32,
    elapsed_ms: f64,
    inline_budget_bytes: usize,
) -> SieveResult {
    compress_with_filter(
        store,
        raw_text,
        label,
        exit_code,
        elapsed_ms,
        inline_budget_bytes,
        None,
    )
}

// A fixture's literal signals cannot cover names in another project. If a filter
// drops a live failure marker (e.g. max_lines cuts the middle), use the normal
// digest instead. Limit the lookup set to the bounded candidate body.
fn kept_diagnostics(input: &str, candidate: &str) -> bool {
    static MARKERS: OnceLock<Regex> = OnceLock::new();
    let markers=MARKERS.get_or_init(||Regex::new(
        r"(?i)(?:\bFAILED\b|\bERROR\b|AssertionError|panicked at|^\s*(?:expected|actual|left|right):)"
    ).unwrap());
    let lines: HashSet<&str> = candidate.lines().map(str::trim).collect();
    // Match each panic and its message together. A repeated message elsewhere
    // cannot stand in for a missing reason. Both scans only move forward.
    let mut adjacent = candidate.lines().zip(candidate.lines().skip(1));
    let mut previous = "";
    for line in input.lines() {
        let trimmed = line.trim();
        if markers.is_match(line) && !lines.contains(trimmed) {
            return false;
        }
        if let Some(reason) = rust_panic_reason(previous, trimmed) {
            if !adjacent.any(|(a, b)| a.trim() == previous && b.trim() == reason) {
                return false;
            }
        }
        previous = trimmed;
    }
    true
}

pub fn compress_with_filter(
    store: &Path,
    raw_text: &str,
    label: &str,
    exit_code: i32,
    elapsed_ms: f64,
    inline_budget_bytes: usize,
    filter: Option<&ToolFilter>,
) -> SieveResult {
    let budget = if inline_budget_bytes == 0 {
        DEFAULT_INLINE_BUDGET_BYTES
    } else {
        inline_budget_bytes
    };
    let raw_bytes = raw_text.len();
    let item_id = match archive_stream(store, raw_text, label, exit_code, elapsed_ms) {
        Ok(id) => id,
        Err(err) => {
            eprintln!("[sieve] archive unavailable: {err}");
            let rendered = enforce_inline_budget(raw_text, "[sieve: archive unavailable]", budget);
            return SieveResult {
                id: String::new(),
                mode: "unarchived".into(),
                comparison: None,
                exit_code,
                raw_bytes,
                digest_bytes: rendered.len(),
                saved_pct: 0.0,
                raw_tokens_est: est_tokens(raw_text),
                digest_tokens_est: est_tokens(&rendered),
                rendered,
            };
        }
    };

    let mut filter_status = String::new();
    if let Some(f) = filter {
        match try_filter(&item_id, raw_text, exit_code, budget, f, &[]) {
            Ok(result) => return result,
            Err(status) => filter_status = format!(" | mod={} fallback={status}", f.name),
        }
    }

    if raw_bytes <= PASSTHROUGH_BYTES && raw_bytes.saturating_add(96) <= budget {
        let footer = format!(
            "[sieve id={item_id} | exit={exit_code} | {raw_bytes}B passthrough{filter_status}]"
        );
        let rendered = enforce_inline_budget(raw_text.trim_end(), &footer, budget);
        let digest_bytes = rendered.len();
        return SieveResult {
            id: item_id,
            mode: "passthrough".to_string(),
            comparison: None,
            exit_code,
            raw_bytes,
            digest_bytes,
            saved_pct: 0.0,
            raw_tokens_est: est_tokens(raw_text),
            digest_tokens_est: est_tokens(&rendered),
            rendered,
        };
    }

    let clean_cow = strip_ansi(raw_text);
    let clean = clean_cow.as_ref();
    let stripped = strip_wrapper_prefix_for_json(clean);
    let (kind, body_summary) = if stripped.starts_with('{') || stripped.starts_with('[') {
        if let Ok(parsed) = serde_json::from_str::<Value>(stripped) {
            ("json".to_string(), summarize_json(&parsed))
        } else if let Some(jl) = try_summarize_jsonl(stripped) {
            ("jsonl".to_string(), jl)
        } else if let Some(pj) = summarize_partial_json(stripped) {
            ("partial-json".to_string(), pj)
        } else {
            ("log".to_string(), summarize_log(clean))
        }
    } else {
        let head_low = trunc_chars(stripped, 400).to_ascii_lowercase();
        if head_low.starts_with("<!doctype html")
            || head_low.contains("<html")
            || head_low.contains("<table")
        {
            ("html".to_string(), summarize_html(clean))
        } else if let Some(diff_s) = try_summarize_diff(clean) {
            ("diff".to_string(), diff_s)
        } else if let Some(comp_s) = try_summarize_compiler(clean) {
            ("compiler".to_string(), comp_s)
        } else if let Some(test_s) = try_summarize_test_output(clean) {
            ("test".to_string(), test_s)
        } else if let Some((tk, ts)) = try_summarize_tabular(clean) {
            (tk, ts)
        } else {
            ("log".to_string(), summarize_log(clean))
        }
    };

    let raw_tok = est_tokens(raw_text);
    let footer = format!(
        "[sieve id={item_id} | kind={kind}{filter_status} | exit={exit_code} | raw={raw_bytes}B (~{raw_tok} tok) | peek: ap sieve peek {item_id} --lines A:B | --section <H> | --grep REGEX]"
    );
    let rendered = enforce_inline_budget(&body_summary, &footer, budget);
    let dig_bytes = rendered.len();
    let dig_tok = est_tokens(&rendered);
    let saved_pct =
        ((1.0 - (dig_bytes as f64) / (raw_bytes.max(1) as f64)) * 1000.0).round() / 10.0;

    SieveResult {
        id: item_id,
        mode: kind,
        comparison: None,
        exit_code,
        raw_bytes,
        digest_bytes: dig_bytes,
        saved_pct,
        raw_tokens_est: raw_tok,
        digest_tokens_est: dig_tok,
        rendered,
    }
}

// The two renderers share the one existing archive. Never re-run the child,
// re-index the log or count an unsuccessful filter as a measured candidate.
fn try_filter(
    id: &str,
    raw: &str,
    exit_code: i32,
    budget: usize,
    f: &ToolFilter,
    keep: &[String],
) -> Result<SieveResult, &'static str> {
    let cleaned = strip_ansi(raw);
    if keep.iter().any(|s| !cleaned.contains(s)) {
        return Err("missing_input");
    }
    let body = (f.apply)(&cleaned);
    // Test the body before adding metadata. A match in a footer proves nothing.
    if keep.iter().any(|s| !body.contains(s)) {
        return Err("missing_signal");
    }
    if body.trim().is_empty()
        || f.preserve
            .iter()
            .any(|s| cleaned.contains(s) && !body.contains(s))
    {
        return Err("rejected");
    }
    if body.trim_end() == cleaned.trim_end() {
        return Err("unchanged");
    }
    let footer = format!(
        "[sieve id={id} | mod={} | exit={exit_code} | peek: ap sieve peek {id}]",
        f.name
    );
    if body.len().saturating_add(1 + footer.len()) > budget.min(raw.len()) {
        return Err("budget");
    }
    if !kept_diagnostics(&cleaned, &body) {
        return Err("diagnostic");
    }
    let rendered = format!("{body}\n{footer}");
    let digest_bytes = rendered.len();
    Ok(SieveResult {
        id: id.to_owned(),
        mode: format!("mod:{}", f.name),
        exit_code,
        raw_bytes: raw.len(),
        digest_bytes,
        saved_pct: ((1.0 - digest_bytes as f64 / raw.len() as f64) * 1000.0).round() / 10.0,
        raw_tokens_est: est_tokens(raw),
        digest_tokens_est: est_tokens(&rendered),
        rendered,
        comparison: None,
    })
}

fn resolve_json_path<'a>(mut cur: &'a Value, path: &str) -> Option<&'a Value> {
    let mut rest = path.trim();
    if let Some(stripped) = rest.strip_prefix('$') {
        rest = stripped;
    }
    rest = rest.trim_start_matches('.');
    if rest.is_empty() {
        return Some(cur);
    }
    let mut tokens: Vec<String> = Vec::new();
    let mut chars = rest.chars().peekable();
    let mut buf = String::new();
    while let Some(c) = chars.next() {
        match c {
            '.' => {
                if !buf.is_empty() {
                    tokens.push(std::mem::take(&mut buf));
                }
            }
            '[' => {
                if !buf.is_empty() {
                    tokens.push(std::mem::take(&mut buf));
                }
                while matches!(chars.peek(), Some(ch) if ch.is_whitespace()) {
                    chars.next();
                }
                let mut inner = String::new();
                let closed = match chars.peek().copied() {
                    Some(q @ ('\'' | '"')) => {
                        chars.next();
                        let mut found_q = false;
                        while let Some(ch) = chars.next() {
                            if ch == '\\' {
                                if let Some(esc) = chars.next() {
                                    inner.push(esc);
                                }
                            } else if ch == q {
                                found_q = true;
                                break;
                            } else {
                                inner.push(ch);
                            }
                        }
                        if !found_q {
                            return None;
                        }
                        while matches!(chars.peek(), Some(ch) if ch.is_whitespace()) {
                            chars.next();
                        }
                        chars.next() == Some(']')
                    }
                    _ => {
                        let mut found_end = false;
                        for ch in chars.by_ref() {
                            if ch == ']' {
                                found_end = true;
                                break;
                            }
                            inner.push(ch);
                        }
                        inner = inner.trim().to_string();
                        found_end
                    }
                };
                if !closed || inner.is_empty() {
                    return None;
                }
                tokens.push(inner);
            }
            ']' => return None,
            _ => buf.push(c),
        }
    }
    if !buf.is_empty() {
        tokens.push(buf);
    }
    for part in &tokens {
        match cur {
            Value::Array(arr) => {
                let idx: usize = part.parse().ok()?;
                cur = arr.get(idx)?;
            }
            Value::Object(map) => {
                cur = map.get(part.as_str())?;
            }
            _ => return None,
        }
    }
    Some(cur)
}

fn ensure_backfilled(store: &Path) {
    if !store.is_dir() {
        return;
    }
    let db_path = store.join("index.sqlite");
    let dir_mt = store_dir_mtime_nanos(store);
    if db_path.exists() {
        if let Some(mt) = dir_mt {
            if let Ok(guard) = backfilled_cache().lock() {
                if guard.get(store) == Some(&mt) {
                    return;
                }
            }
        }
    }
    let Ok(_lock) = acquire_sieve_lock(store) else {
        return;
    };
    let Ok(rd) = fs::read_dir(store) else { return };
    let mut raw_entries: Vec<(String, PathBuf)> = Vec::new();
    for entry in rd.flatten() {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) == Some("raw") {
            if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
                raw_entries.push((stem.to_string(), p));
            }
        }
    }
    if raw_entries.is_empty() && !db_path.exists() {
        return;
    }
    let Ok(conn) = open_sieve_db(&db_path) else {
        return;
    };
    if ensure_chunks_table(&conn).is_err() {
        return;
    }
    let mut existing: HashSet<String> = HashSet::new();
    if let Ok(mut st) = conn.prepare("SELECT id FROM chunks") {
        if let Ok(rows) = st.query_map([], |r| r.get::<_, String>(0)) {
            existing.extend(rows.flatten());
        }
    }
    let missing: Vec<(String, PathBuf)> = raw_entries
        .into_iter()
        .filter(|(stem, _)| !existing.contains(stem))
        .collect();
    if !missing.is_empty() {
        if let Ok(tx) = conn.unchecked_transaction() {
            for (stem, p) in missing {
                let meta_p = p.with_extension("meta.json");
                let lbl = fs::read_to_string(&meta_p)
                    .ok()
                    .and_then(|s| serde_json::from_str::<Value>(&s).ok())
                    .and_then(|v| v.get("label").and_then(Value::as_str).map(String::from))
                    .unwrap_or_else(|| "stream".to_string());
                if let Ok(bytes) = fs::read(&p) {
                    let raw_text = String::from_utf8_lossy(&bytes);
                    let _ = tx.execute("DELETE FROM chunks WHERE id = ?1", params![&stem]);
                    let _ = tx.execute(
                        "INSERT INTO chunks(id, label, content) VALUES (?1, ?2, ?3)",
                        params![&stem, &lbl, raw_text.as_ref()],
                    );
                }
            }
            let _ = tx.commit();
        }
    }
    if db_path.exists() {
        if let Some(mt) = store_dir_mtime_nanos(store) {
            if let Ok(mut guard) = backfilled_cache().lock() {
                guard.insert(store.to_path_buf(), mt);
            }
        }
    }
}

fn query_fts_once(db_path: &Path, fts_q: &str, limit: usize) -> rusqlite::Result<Vec<SearchHit>> {
    let conn = open_sieve_db(db_path)?;
    let mut st = conn.prepare(
        "SELECT id, label, snippet(chunks, 2, '[', ']', ' ... ', 20) FROM chunks WHERE chunks MATCH ?1 LIMIT ?2",
    )?;
    let mut seen: HashSet<String> = HashSet::new();
    let mut hits = Vec::new();
    let rows = st.query_map(params![fts_q, limit as i64], |r| {
        Ok(SearchHit {
            id: r.get(0)?,
            label: r.get(1)?,
            snippet: r
                .get::<_, String>(2)?
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" "),
        })
    })?;
    for h in rows.flatten() {
        if seen.insert(h.id.clone()) {
            hits.push(h);
        }
    }
    Ok(hits)
}

pub fn search_archives(store: &Path, query: &str, limit: usize) -> (Vec<SearchHit>, f64) {
    let t0 = Instant::now();
    ensure_backfilled(store);
    let db_path = store.join("index.sqlite");
    let mut hits = Vec::new();
    let q = query.trim();
    if db_path.exists() && !q.is_empty() {
        let fts_q = q
            .split_whitespace()
            .filter(|t| !t.is_empty())
            .map(|t| format!("\"{}\"", t.replace('"', "\"\"")))
            .collect::<Vec<_>>()
            .join(" ");
        match query_fts_once(&db_path, &fts_q, limit) {
            Ok(h) => hits = h,
            Err(_) => {
                // Retry once serialized behind lock if a concurrent prune rebuild/VACUUM was in flight
                if let Ok(_lock) = acquire_sieve_lock(store) {
                    if let Ok(h) = query_fts_once(&db_path, &fts_q, limit) {
                        hits = h;
                    }
                }
            }
        }
    }
    let elapsed_ms = (t0.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
    (hits, elapsed_ms)
}

fn normalize_sieve_cli_args(args: &[String]) -> Vec<String> {
    // Only normalize `peek` flags before `--`; never mutate wrapped commands in `sieve run -- ...`.
    let is_peek = args
        .iter()
        .skip(1)
        .take_while(|a| a.as_str() != "--")
        .find(|a| !a.starts_with('-'))
        .map(|s| s.as_str() == "peek")
        .unwrap_or(false);
    if !is_peek {
        return args.to_vec();
    }
    let mut out = Vec::with_capacity(args.len());
    let mut i = 0usize;
    while i < args.len() {
        if args[i] == "--" {
            out.extend_from_slice(&args[i..]);
            break;
        }
        if i + 2 < args.len()
            && args[i] == "--grep"
            && matches!(args[i + 1].as_str(), "-i" | "--ignore-case")
            && !args[i + 2].starts_with('-')
        {
            out.push(args[i + 1].clone());
            out.push(args[i].clone());
            out.push(args[i + 2].clone());
            i += 3;
            continue;
        }
        out.push(args[i].clone());
        i += 1;
    }
    out
}

pub fn run_cli(args: &[String]) -> i32 {
    run_cli_with(args, |_| Err("Use ap sieve for tool Mods".into()), |_| {})
}

struct FilterPlan {
    filter: Option<ToolFilter>,
    compare: bool,
    keep: Vec<String>,
}

impl FilterPlan {
    fn resolve(cmd: &SubCmd, load: fn(&str) -> Result<ToolFilter, String>) -> Result<Self, String> {
        let (name, compare, keep) = match cmd {
            SubCmd::Run {
                tool_mod,
                compare,
                keep,
                ..
            }
            | SubCmd::Pipe {
                tool_mod,
                compare,
                keep,
                ..
            } => (
                tool_mod.as_ref().or(compare.as_ref()),
                compare.is_some(),
                keep.clone(),
            ),
            _ => (None, false, vec![]),
        };
        if keep.len() > 32 || keep.iter().any(|s| s.trim().is_empty() || s.len() > 512) {
            return Err(
                "Use at most 32 nonblank --keep values of up to 512 UTF-8 bytes each".into(),
            );
        }
        Ok(Self {
            filter: name.map(|s| load(s)).transpose()?,
            compare,
            keep,
        })
    }

    fn digest(
        &self,
        store: &Path,
        raw: &str,
        label: &str,
        code: i32,
        ms: f64,
        budget: usize,
    ) -> SieveResult {
        let Some(filter) = self.filter.as_ref().filter(|_| self.compare) else {
            return compress_with_filter(store, raw, label, code, ms, budget, self.filter.as_ref());
        };
        let mut result = compress_stream_with_budget(store, raw, label, code, ms, budget);
        if result.id.is_empty() {
            return result;
        }
        let baseline_bytes = result.digest_bytes;
        let limit = if budget == 0 {
            DEFAULT_INLINE_BUDGET_BYTES
        } else {
            budget
        };
        let (decision, candidate_bytes) =
            match try_filter(&result.id, raw, code, limit, filter, &self.keep) {
                Ok(candidate) if candidate.digest_bytes < baseline_bytes => {
                    result = candidate;
                    ("selected", Some(result.digest_bytes))
                }
                Ok(candidate) => ("no_gain", Some(candidate.digest_bytes)),
                Err(reason) => (reason, None),
            };
        result.comparison = Some(Comparison {
            decision: decision.into(),
            baseline_bytes,
            candidate_bytes,
            required: self.keep.len(),
        });
        result
    }
}

fn print_digest(result: &SieveResult, as_json: bool) {
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(result).expect("serializable sieve digest")
        );
    } else {
        if let Some(c) = &result.comparison {
            eprintln!(
                "[sieve compare] {} | standard={} B | returned={} B | required={}",
                c.decision, c.baseline_bytes, result.digest_bytes, c.required
            );
        }
        println!("{}", result.rendered);
    }
}

pub fn run_cli_with(
    args: &[String],
    load: fn(&str) -> Result<ToolFilter, String>,
    mut observe: impl FnMut(&SieveResult),
) -> i32 {
    run_cli_with_timing(args, load, |result, _| observe(result))
}

// Reuse the captured buffer, including for stderr-only commands. The separator
// also prevents UTF-8 sequences from spanning the two independent streams.
fn join_output(mut stdout: Vec<u8>, stderr: Vec<u8>) -> Vec<u8> {
    if stdout.is_empty() {
        return stderr;
    }
    if !stderr.is_empty() {
        let separate = !stdout.ends_with(b"\n");
        stdout.reserve_exact(stderr.len() + usize::from(separate));
        if separate {
            stdout.push(b'\n');
        }
        stdout.extend_from_slice(&stderr);
    }
    stdout
}

/// As in `run_cli_with`, with the wait for command output (None for stdin).
pub fn run_cli_with_timing(
    args: &[String],
    load: fn(&str) -> Result<ToolFilter, String>,
    mut observe: impl FnMut(&SieveResult, Option<Duration>),
) -> i32 {
    let norm_args = normalize_sieve_cli_args(args);
    let cli = match Cli::try_parse_from(&norm_args) {
        Ok(c) => c,
        Err(e) => {
            let code = if e.use_stderr() { 2 } else { 0 };
            let _ = e.print();
            return code;
        }
    };
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));

    // Resolve before running the user's command or consuming its stdin.
    let plan = match FilterPlan::resolve(&cli.subcmd, load) {
        Ok(filter) => filter,
        Err(e) => {
            eprintln!("[sieve] {e}");
            return 2;
        }
    };
    match cli.subcmd {
        SubCmd::Run {
            json: as_json,
            inline_budget,
            cmd,
            ..
        } => {
            let store = store_dir(&cwd);
            let clean_cmd: Vec<String> = if cmd.first().map(|s| s.as_str()) == Some("--") {
                cmd[1..].to_vec()
            } else {
                cmd
            };
            if clean_cmd.is_empty() {
                emit_err(as_json, "[sieve] usage: ap sieve run -- <command...>");
                return 2;
            }
            let t0 = Instant::now();
            let out = match Command::new(&clean_cmd[0])
                .args(&clean_cmd[1..])
                .current_dir(&cwd)
                .output()
            {
                Ok(o) => o,
                #[cfg(windows)]
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    match Command::new("cmd")
                        .arg("/C")
                        .args(&clean_cmd)
                        .current_dir(&cwd)
                        .output()
                    {
                        Ok(o) => o,
                        Err(e2) => {
                            emit_err(
                                as_json,
                                &format!(
                                    "[sieve] failed to execute `{}`: {e2}",
                                    clean_cmd.join(" ")
                                ),
                            );
                            return 127;
                        }
                    }
                }
                Err(e) => {
                    emit_err(
                        as_json,
                        &format!("[sieve] failed to execute `{}`: {e}", clean_cmd.join(" ")),
                    );
                    return 127;
                }
            };
            let capture = t0.elapsed();
            let elapsed_ms = capture.as_secs_f64() * 1000.0;
            let bytes = join_output(out.stdout, out.stderr);
            let combined = String::from_utf8_lossy(&bytes);
            let code = out.status.code().unwrap_or(1);
            let label = clean_cmd
                .iter()
                .take(3)
                .cloned()
                .collect::<Vec<_>>()
                .join(" ");
            let res = plan.digest(&store, &combined, &label, code, elapsed_ms, inline_budget);
            observe(&res, Some(capture));
            print_digest(&res, as_json);
            code
        }
        SubCmd::Pipe {
            label,
            inline_budget,
            lines,
            section,
            query,
            json: as_json,
            ..
        } => {
            let store = store_dir(&cwd);
            let mut raw = String::new();
            if let Err(e) = std::io::stdin().read_to_string(&mut raw) {
                emit_err(as_json, &format!("[sieve] could not read UTF-8 input: {e}"));
                return 1;
            }
            if lines.is_some() || section.is_some() || query.is_some() {
                let cache_dir = store.join("digest_cache");
                let seed = format!("pipe:{label}:{}", cache_key_sha256(&raw));
                let entry = match cache_put(
                    &cache_dir,
                    &seed,
                    &label,
                    "stream",
                    raw.len(),
                    &raw,
                    DEFAULT_DIGEST_TTL_SECS,
                ) {
                    Ok(e) => e,
                    Err(msg) => {
                        emit_err(as_json, &format!("[sieve] {msg}"));
                        return 1;
                    }
                };
                match drill_down_entry(
                    &entry,
                    lines.as_deref(),
                    section.as_deref(),
                    query.as_deref(),
                    inline_budget,
                    &format!("ap sieve peek {}", &entry.meta.key[..10]),
                ) {
                    Ok((mode, rendered)) => {
                        if as_json {
                            let res = SieveResult {
                                id: entry.meta.key[..10].to_string(),
                                comparison: None,
                                mode,
                                exit_code: 0,
                                raw_bytes: raw.len(),
                                digest_bytes: rendered.len(),
                                saved_pct: ((1.0
                                    - (rendered.len() as f64) / (raw.len().max(1) as f64))
                                    * 1000.0)
                                    .round()
                                    / 10.0,
                                raw_tokens_est: est_tokens(&raw),
                                digest_tokens_est: est_tokens(&rendered),
                                rendered,
                            };
                            println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
                        } else {
                            println!("{rendered}");
                        }
                        return 0;
                    }
                    Err(msg) => {
                        emit_err(as_json, &format!("[sieve] {msg}"));
                        return 1;
                    }
                }
            }
            let res = plan.digest(&store, &raw, &label, 0, 0.0, inline_budget);
            observe(&res, None);
            print_digest(&res, as_json);
            0
        }
        SubCmd::Peek {
            id,
            lines: line_spec,
            section,
            grep,
            _ignore_case: _,
            context,
            max_hits,
            json_path,
            max_chars,
            inline_budget,
            char_offset,
            raw: raw_mode,
            pretty,
        } => {
            let primary = store_dir_readonly(&cwd);
            let mut candidate_dirs = vec![primary.clone()];
            if !has_explicit_sieve_home() {
                if let Some(g) = global_sieve_dir() {
                    if g != primary {
                        candidate_dirs.push(g);
                    }
                }
            }
            let mut match_file: Option<PathBuf> = None;
            'dirs: for dir in &candidate_dirs {
                if let Ok(rd) = fs::read_dir(dir) {
                    for entry in rd.flatten() {
                        let p = entry.path();
                        if p.extension().and_then(|e| e.to_str()) == Some("raw") {
                            if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
                                if stem.starts_with(&id) {
                                    match_file = Some(p);
                                    break 'dirs;
                                }
                            }
                        }
                    }
                }
                let dc = dir.join("digest_cache");
                if let Ok(rd) = fs::read_dir(&dc) {
                    for entry in rd.flatten() {
                        let p = entry.path();
                        if p.extension().and_then(|e| e.to_str()) == Some("dcache") {
                            if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
                                if stem.starts_with(&id) {
                                    match_file = Some(p);
                                    break 'dirs;
                                }
                            }
                        }
                    }
                }
            }
            if match_file.is_none() {
                let global_dc = default_digest_cache_dir(&cwd);
                if let Ok(rd) = fs::read_dir(&global_dc) {
                    for entry in rd.flatten() {
                        let p = entry.path();
                        if p.extension().and_then(|e| e.to_str()) == Some("dcache") {
                            if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
                                if stem.starts_with(&id) {
                                    match_file = Some(p);
                                    break;
                                }
                            }
                        }
                    }
                }
            }
            let Some(raw_path) = match_file else {
                eprintln!(
                    "[sieve] error: unknown archive id '{id}' in {}",
                    primary.display()
                );
                return 1;
            };
            let file_bytes = fs::read(&raw_path).unwrap_or_default();
            let raw_body = if raw_path.extension().and_then(|e| e.to_str()) == Some("dcache") {
                let start = file_bytes
                    .iter()
                    .position(|&b| b == b'\n')
                    .map(|p| p + 1)
                    .unwrap_or(0);
                String::from_utf8_lossy(&file_bytes[start..]).to_string()
            } else {
                String::from_utf8_lossy(&file_bytes).to_string()
            };

            if let Some(ref sec_q) = section {
                let secs = index_structural_sections(&raw_body);
                let dummy = DigestCacheEntry {
                    meta: DigestCacheMeta {
                        key: format!("{id:0<64}"),
                        content_sha256: String::new(),
                        source: id.clone(),
                        format: "archive".to_string(),
                        created_epoch: now_epoch_secs(),
                        ttl_secs: DEFAULT_DIGEST_TTL_SECS,
                        raw_bytes: raw_body.len(),
                        total_lines: raw_body.lines().count().max(1),
                        sections: secs,
                    },
                    text: raw_body,
                };
                let budget = inline_budget.unwrap_or(DEFAULT_INLINE_BUDGET_BYTES);
                match drill_down_entry(
                    &dummy,
                    None,
                    Some(sec_q.as_str()),
                    None,
                    budget,
                    &format!("ap sieve peek {id}"),
                ) {
                    Ok((_, rendered)) => {
                        println!("{rendered}");
                        return 0;
                    }
                    Err(msg) => {
                        eprintln!("[sieve] {msg}");
                        return 1;
                    }
                }
            }

            if let Some(jpath) = json_path {
                let parsed_val: Option<Value> = if let Ok(v) =
                    serde_json::from_str::<Value>(strip_wrapper_prefix_for_json(&raw_body))
                {
                    Some(v)
                } else {
                    let raw_lines: Vec<&str> = strip_utf8_bom(&raw_body).lines().collect();
                    if let Some(ls) = &line_spec {
                        let (start, _) = match parse_line_range(ls) {
                            Ok(r) => r,
                            Err(e) => {
                                eprintln!("[sieve] error: {e}");
                                return 2;
                            }
                        };
                        let idx = start.saturating_sub(1);
                        raw_lines
                            .get(idx)
                            .and_then(|ln| serde_json::from_str::<Value>(ln).ok())
                    } else {
                        let arr: Vec<Value> = raw_lines
                            .iter()
                            .filter(|l| !l.trim().is_empty())
                            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
                            .collect();
                        Some(Value::Array(arr))
                    }
                };
                let Some(root_v) = parsed_val else {
                    eprintln!("[sieve] archive '{id}' is not valid JSON/JSONL");
                    return 1;
                };
                let Some(sub) = resolve_json_path(&root_v, &jpath) else {
                    eprintln!("[sieve] json-path '{jpath}' not found in archive '{id}'");
                    return 1;
                };
                let out_json = serde_json::to_string_pretty(sub).unwrap_or_default();
                let limit = max_chars.unwrap_or(8000);
                let (sliced, _, _, _) = slice_chars_window(&out_json, char_offset, Some(limit));
                println!("{sliced}");
                return 0;
            }

            let parsed_range = if let Some(ref ls) = line_spec {
                match parse_line_range(ls) {
                    Ok(r) => Some(r),
                    Err(e) => {
                        eprintln!("[sieve] error: {e}");
                        return 2;
                    }
                }
            } else {
                None
            };

            let maybe_pretty_owned = if pretty && parsed_range.is_none() {
                let candidate = strip_wrapper_prefix_for_json(&raw_body);
                serde_json::from_str::<Value>(candidate)
                    .ok()
                    .and_then(|v| serde_json::to_string_pretty(&v).ok())
            } else {
                None
            };
            let source_text = maybe_pretty_owned.as_deref().unwrap_or(&raw_body);
            let all_lines: Vec<&str> = source_text.lines().collect();

            let (win_start_idx, win_end_excl) = if let Some((s, e)) = parsed_range {
                let s_idx = s.saturating_sub(1).min(all_lines.len());
                let e_excl = e.min(all_lines.len());
                (s_idx, e_excl)
            } else {
                (0usize, all_lines.len())
            };

            let floor_b = |s: &str, mut idx: usize| -> usize {
                idx = idx.min(s.len());
                while idx > 0 && !s.is_char_boundary(idx) {
                    idx -= 1;
                }
                idx
            };
            let ceil_b = |s: &str, mut idx: usize| -> usize {
                idx = idx.min(s.len());
                while idx < s.len() && !s.is_char_boundary(idx) {
                    idx += 1;
                }
                idx
            };

            let mut rendered_lines: Vec<String> = Vec::new();
            let mut pretty_slice_used = false;
            if let Some(pat_str) = grep {
                let pat = match Regex::new(&format!("(?i){pat_str}")) {
                    Ok(r) => r,
                    Err(e) => {
                        eprintln!("[sieve] invalid regex '{pat_str}': {e}");
                        return 2;
                    }
                };
                let mut shown: HashSet<usize> = HashSet::new();
                let mut hits = 0usize;
                for i in win_start_idx..win_end_excl {
                    let ln = all_lines[i];
                    if pat.is_match(ln) {
                        hits += 1;
                        let s = i.saturating_sub(context).max(win_start_idx);
                        let e = (i + context + 1).min(win_end_excl);
                        for (j, j_line) in all_lines.iter().enumerate().take(e).skip(s) {
                            if shown.insert(j) {
                                if raw_mode {
                                    rendered_lines.push((*j_line).to_string());
                                } else if j == i && j_line.len() > 600 {
                                    // Single-line minified/JSON archive: emit match-centered windows
                                    // so matches deep in the line are never lost to head truncation.
                                    for m in pat.find_iter(j_line).take(3) {
                                        let ws = floor_b(j_line, m.start().saturating_sub(240));
                                        let we = ceil_b(j_line, m.end().saturating_add(240));
                                        let lead = if ws > 0 { "..." } else { "" };
                                        let trail = if we < j_line.len() { "..." } else { "" };
                                        rendered_lines.push(format!(
                                            ">L{} [@off={}]: {lead}{}{trail}",
                                            j + 1,
                                            m.start(),
                                            &j_line[ws..we]
                                        ));
                                    }
                                } else if j_line.len() > 600 {
                                    let cut = floor_b(j_line, 240);
                                    rendered_lines.push(format!(
                                        " L{}: {}...",
                                        j + 1,
                                        &j_line[..cut]
                                    ));
                                } else {
                                    let marker = if j == i { '>' } else { ' ' };
                                    rendered_lines.push(format!("{marker}L{}: {j_line}", j + 1));
                                }
                            }
                        }
                        if hits >= max_hits {
                            if !raw_mode {
                                rendered_lines.push(format!("... (capped at {max_hits} matches)"));
                            }
                            break;
                        }
                    }
                }
                if hits == 0 {
                    println!(
                        "[sieve] 0 matches for /{pat_str}/ in {} lines.",
                        win_end_excl.saturating_sub(win_start_idx)
                    );
                    return 0;
                }
            } else if parsed_range.is_some() {
                if pretty {
                    let joined = all_lines[win_start_idx..win_end_excl].join("\n");
                    if let Ok(v) =
                        serde_json::from_str::<Value>(strip_wrapper_prefix_for_json(&joined))
                    {
                        if let Ok(pj) = serde_json::to_string_pretty(&v) {
                            pretty_slice_used = true;
                            if raw_mode {
                                rendered_lines.push(pj);
                            } else {
                                for (k, ln) in pj.lines().enumerate() {
                                    rendered_lines.push(format!("L{}: {ln}", k + 1));
                                }
                            }
                        }
                    }
                }
                if !pretty_slice_used {
                    for (idx, line_txt) in all_lines
                        .iter()
                        .enumerate()
                        .take(win_end_excl)
                        .skip(win_start_idx)
                    {
                        if raw_mode {
                            rendered_lines.push((*line_txt).to_string());
                        } else {
                            rendered_lines.push(format!("L{}: {line_txt}", idx + 1));
                        }
                    }
                }
            } else {
                for (idx, &ln) in all_lines.iter().take(40).enumerate() {
                    if raw_mode {
                        rendered_lines.push(ln.to_string());
                    } else {
                        rendered_lines.push(format!("L{}: {ln}", idx + 1));
                    }
                }
            }

            let mut combined = rendered_lines.join("\n");
            if let Some(budget) = inline_budget {
                combined = enforce_inline_budget(&combined, "", budget);
            }
            let total_chars = combined.chars().count();
            if char_offset > 0 || max_chars.is_some() {
                let (sliced, start_c, end_c, truncated) =
                    slice_chars_window(&combined, char_offset, max_chars);
                if raw_mode || !truncated {
                    println!("{sliced}");
                } else {
                    println!(
                        "{sliced}\n... [sieve peek chars {start_c}..{end_c} of {total_chars}; pass --char-offset {end_c}]"
                    );
                }
            } else if !combined.is_empty() {
                println!("{combined}");
            }
            0
        }
        SubCmd::Search {
            query,
            limit,
            json: as_json,
        } => {
            let primary = store_dir_readonly(&cwd);
            let (mut hits, mut elapsed_ms) = search_archives(&primary, &query, limit);
            let mut searched = primary.clone();
            if hits.is_empty() && !has_explicit_sieve_home() {
                if let Some(g) = global_sieve_dir() {
                    if g != primary && g.join("index.sqlite").is_file() {
                        let (ghits, gms) = search_archives(&g, &query, limit);
                        if !ghits.is_empty() {
                            hits = ghits;
                            elapsed_ms = gms;
                            searched = g;
                        }
                    }
                }
            }
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "query": query.trim(),
                        "elapsed_ms": elapsed_ms,
                        "hits": hits,
                    }))
                    .unwrap_or_default()
                );
                return 0;
            }
            if hits.is_empty() {
                println!(
                    "[sieve search] 0 matches for {:?} across {} ({elapsed_ms} ms)",
                    query.trim(),
                    searched.display()
                );
                return 0;
            }
            println!(
                "[sieve search] {} archive hit(s) for {:?} in {elapsed_ms} ms:",
                hits.len(),
                query.trim()
            );
            for h in hits {
                println!("  - id={} ({}): {}", h.id, h.label, h.snippet);
            }
            0
        }
        SubCmd::Prune {
            max_mb,
            max_age_hours,
            vacuum,
            json: as_json,
        } => {
            let max_bytes = max_mb.saturating_mul(1024).saturating_mul(1024);
            let mut targets = Vec::new();
            let primary = store_dir_readonly(&cwd);
            let has_explicit_home = std::env::var("SIEVE_HOME")
                .map(|v| !v.trim().is_empty())
                .unwrap_or(false);
            targets.push(primary.clone());
            if !has_explicit_home {
                if let Some(g) = global_sieve_dir() {
                    if g != primary && g.is_dir() {
                        targets.push(g);
                    }
                }
            }
            let mut reports = Vec::new();
            let mut total_removed = 0u64;
            let mut total_freed = 0u64;
            for dir in &targets {
                if dir.is_dir() {
                    let rep = prune_store(dir, max_bytes, max_age_hours, vacuum);
                    total_removed += rep["removed_entries"].as_u64().unwrap_or(0);
                    total_freed += rep["freed_bytes"].as_u64().unwrap_or(0);
                    reports.push(rep);
                }
            }
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "ok": true,
                        "max_mb": max_mb,
                        "max_age_hours": max_age_hours,
                        "vacuum": vacuum,
                        "removed_entries": total_removed,
                        "freed_bytes": total_freed,
                        "stores": reports,
                    }))
                    .unwrap_or_default()
                );
            } else {
                println!(
                    "[sieve prune] removed={total_removed} entries freed={total_freed} B across {} store(s) (max_mb={max_mb}, vacuum={vacuum})",
                    reports.len()
                );
            }
            0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_output_reuses_single_streams_and_preserves_lossy_boundaries() {
        let bytes = vec![b'a'; 8192];
        let ptr = bytes.as_ptr();
        let out = join_output(bytes, Vec::new());
        assert_eq!(out.as_ptr(), ptr);
        let out = join_output(Vec::new(), out);
        assert_eq!(out.as_ptr(), ptr);
        assert_eq!(join_output(b"a\r\n".to_vec(), b"b".to_vec()), b"a\r\nb");
        assert_eq!(join_output(b"a".to_vec(), b"b".to_vec()), b"a\nb");
        assert_eq!(join_output(Vec::new(), Vec::new()), b"");
        let malformed = join_output(vec![0xc3], vec![0xa9]);
        assert_eq!(String::from_utf8_lossy(&malformed), "\u{fffd}\n\u{fffd}");
    }

    #[test]
    fn pytest_footer_counts_errors_separately_in_quiet_and_verbose_runs() {
        let summary = concat!(
            "FAILED test_rate.py::test_backoff - assert 8 < 5\n",
            "ERROR test_rate.py::test_cache[slow path] - RuntimeError: cache unavailable\n",
            "1 failed, 92 passed, 2 skipped, 1 warning, 1 error in 0.42s\n"
        );
        let verbose = concat!(
            "test_rate.py::test_ready PASSED [  1%]\n",
            "test_rate.py::test_old SKIPPED [  2%]\n",
            "test_rate.py::test_backoff FAILED [ 99%]\n",
            "test_rate.py::test_cache[slow path] ERROR [100%]\n"
        );
        for run in [
            format!(".sFE [100%]\n{summary}"),
            format!("{verbose}{summary}"),
        ] {
            let digest = try_summarize_test_output(&run).unwrap();
            assert!(
                digest.starts_with("Test Runner Digest (passed=92, failed=1, skipped=2, errors=1 "),
                "{digest}"
            );
            assert!(digest.contains("Affected Tests (2): test_rate.py::test_backoff, test_rate.py::test_cache[slow path]"), "{digest}");
            assert!(
                digest.contains("assert 8 < 5") && digest.contains("cache unavailable"),
                "{digest}"
            );
        }
    }

    #[test]
    fn pytest_totals_do_not_erase_other_runners_or_duplicate_rows() {
        let py = concat!(
            "unit.py::test_ok PASSED [ 50%]\n",
            "unit.py::test_limit[near - far] FAILED [100%]\n",
            "FAILED unit.py::test_limit[near - far] - assert 3 < 2\n",
            "==== 1 failed, 1 passed, 3 deselected, 2 xfailed in 60.00s (0:01:00) ====\n",
        );
        let log = format!(
            "test rust_success ... ok\ntest rust_failure ... FAILED\n{py}{py}\
             Failed! - Failed: 1, Passed: 3, Skipped: 1, Total: 5\n"
        );
        let digest = try_summarize_test_output(&log).unwrap();
        assert!(digest.contains("passed=6, failed=4, skipped=1"), "{digest}");
        assert!(
            digest.contains("Failed Tests (2): rust_failure, unit.py::test_limit[near - far]\n")
        );
        assert_eq!(
            pytest_short_node("test.py::case[low - high]"),
            "test.py::case[low - high]"
        );
        let teardown = "case.py::test_case PASSED [100%]\nERROR case.py::test_case - cleanup\n=== 1 passed, 1 error in 0.01s ===\n";
        let digest = try_summarize_test_output(teardown).unwrap();
        assert!(
            digest.contains("passed=1, failed=0, skipped=0, errors=1"),
            "{digest}"
        );
    }

    #[test]
    fn pytest_counts_require_evidence_and_a_complete_footer() {
        for tail in [
            "99 passed in 0.01s",
            "99 passed, 1 error in 0.01s",
            "1 failed, 9 passed in ...",
            "1 failed, 4 passed, 5 passed in 0.50s",
            "1 failed, 99999999999999999999999 passed in 0.1s",
            "log 1 failed, 8 passed in 0.50s",
        ] {
            let log = format!("FAILED test_a.py::test_a - assert 1 == 0\n{tail}\n");
            let digest = try_summarize_test_output(&log).unwrap();
            assert!(digest.contains("passed=0, failed=1, skipped=0"), "{digest}");
        }
        let other = "test sample ... ok\ntest limit ... FAILED\n88 passed in 0.5s\n";
        assert!(try_summarize_test_output(other)
            .unwrap()
            .contains("passed=1, failed=1, skipped=0"));
    }

    #[test]
    fn pytest_errors_retain_the_exception_under_progress_and_output_pressure() {
        let mut log = String::new();
        for i in 0..8 {
            log.push_str(&format!(
                "test_db.py::test_close[{i}] PASSED\ntest_db.py::test_close[{i}] ERROR\n"
            ));
        }
        log.push_str(concat!(
            "================ ERRORS ================\n",
            "_____ ERROR at teardown of test_close[0] _____\n",
            "E   RuntimeError: release failed\n",
            "----- Captured stdout teardown -----\n",
            "E   unrelated output\n",
            "===== 8 passed, 8 errors in 0.19s =====\n",
        ));
        let digest = try_summarize_test_output(&log).unwrap();
        assert!(
            digest.contains("passed=8, failed=0, skipped=0, errors=8"),
            "{digest}"
        );
        assert_eq!(
            digest
                .matches("L19: E   RuntimeError: release failed")
                .count(),
            1
        );
        assert!(!digest.contains("unrelated output"));
        assert_eq!(digest.matches("  - L").count(), 8);

        let collection = concat!(
            "_____ ERROR collecting test_math.py _____\n",
            "E   ModuleNotFoundError: missing arithmetic module\n",
            "===== short test summary info =====\n",
            "ERROR test_math.py\n",
            "===== 1 error in 0.01s =====\n",
        );
        let digest = try_summarize_test_output(collection).unwrap();
        assert!(digest.contains("failed=0, skipped=0, errors=1"), "{digest}");
        assert!(digest.contains("L2: E   ModuleNotFoundError: missing arithmetic module"));
    }

    #[test]
    fn failure_details_keep_each_source_line_once() {
        let log = concat!(
            "test_math.py::test_low FAILED [ 50%]\n",
            "test_math.py::test_high FAILED [100%]\n\n",
            "FAILED test_math.py::test_low - assert 2 < 1\n",
            "FAILED test_math.py::test_high - assert 6 < 5\n",
            "FAILED test_math.py::test_high - assert 6 < 5\n",
        );
        let digest = try_summarize_test_output(log).unwrap();
        assert!(
            digest.contains("Failed Tests (2): test_math.py::test_low, test_math.py::test_high")
        );
        let details = digest.split_once("Failure Details:\n").unwrap().1;
        assert_eq!(details.lines().count(), 5, "{details}");
        for (index, line) in log.lines().enumerate().filter(|(_, s)| !s.is_empty()) {
            let expected = format!("L{}: {line}", index + 1);
            assert_eq!(details.matches(&expected).count(), 1, "{details}");
        }

        let rust = concat!(
            "test one ... FAILED\ntest two ... FAILED\n\nfailures:\n",
            "thread 'one' panicked at src/lib.rs:4:1:\nassertion failed\nleft: 1\nright: 2\n",
            "thread 'two' panicked at src/lib.rs:7:1:\nassertion failed\nleft: 1\nright: 3\n",
            "test result: FAILED. 0 passed; 2 failed\n",
        );
        let digest = try_summarize_test_output(rust).unwrap();
        for marker in ["L7: left: 1", "L11: left: 1"] {
            assert_eq!(digest.matches(marker).count(), 1, "{digest}");
        }
    }

    #[test]
    fn rust_workspace_counts_quiet_successful_suites_without_double_counting() {
        let log = concat!(
            "running 3 tests\n.i.\n",
            "test result: ok. 2 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out\n",
            "running 1 test\n.\n",
            "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 4 filtered out\n",
            "running 2 tests\ntest read ... ok\ntest write ... ignored\n",
            "test result: ok. 1 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out\n",
        );
        let digest = try_summarize_test_output(log).unwrap();
        assert!(digest.contains("passed=4, failed=0, skipped=2"), "{digest}");
        // Totals must still include runs beyond the four displayed summaries.
        let combined = try_summarize_test_output(&log.repeat(2)).unwrap();
        assert!(
            combined.contains("passed=8, failed=0, skipped=4"),
            "{combined}"
        );

        for header in ["", "running 5 tests\n"] {
            let log =
                format!("{header}test result: ok. 7 passed; 0 failed; 0 ignored; 0 measured\n");
            let digest = try_summarize_test_output(&log).unwrap();
            assert!(digest.contains("passed=0, failed=0, skipped=0"), "{digest}");
        }
    }

    #[test]
    fn quiet_cargo_failures_keep_their_names_and_panic_reasons() {
        let run = concat!(
            "running 4 tests\n.i 2/4\n",
            "retry::limit --- FAILED\n.\n",
            "failures:\n\nthread 'retry::limit' (31) panicked at src/lib.rs:4:5:\n",
            "limit exceeded\n",
            "test result: FAILED. 2 passed; 1 failed; 1 ignored; 0 measured; 0 filtered out\n",
        );
        let digest = try_summarize_test_output(run).unwrap();
        assert!(digest.contains("passed=2, failed=1, skipped=1"), "{digest}");
        assert!(digest.contains("Failed Tests (1): retry::limit"));
        assert_eq!(digest.matches("limit exceeded").count(), 1);
        assert!(try_summarize_test_output("build --- FAILED\n").is_none());
    }

    #[test]
    fn cargo_rerun_hint_does_not_hide_rust_panic_details() {
        let run = concat!(
            "warning: unused import\nwarning: unused variable\n",
            "test limit ... FAILED\n\nfailures:\n\n",
            "thread 'limit' (23) panicked at src/lib.rs:4:5:\n",
            "limit exceeded\n",
            "test result: FAILED. 0 passed; 1 failed\n",
            "error: test failed, to rerun pass `--lib`\n",
        );
        assert!(try_summarize_compiler(run).is_none());
        let digest = try_summarize_test_output(run).unwrap();
        assert_eq!(digest.matches("limit exceeded").count(), 1);
        assert!(digest.contains("to rerun pass"));

        let mixed = format!("{run}error[E0308]: mismatched types\n --> src/lib.rs:7:3\n");
        let compiler = try_summarize_compiler(&mixed).unwrap();
        assert!(compiler.contains("error[E0308]") && compiler.contains("errors=1,"));
    }

    #[test]
    fn rust_panic_reason_stays_with_the_location_once() {
        let input = concat!(
            "test quota ... FAILED\n",
            "failures:\n",
            "thread 'quota' (17) panicked at src/lib.rs:8:5:\n",
            "配额 417 超过上限 300\n",
            "unrelated output\n",
            "thread 'compare' panicked at src/lib.rs:12:9:\n",
            "assertion `left == right` failed\n",
            "  left: 3\n",
            " right: 5\n",
            "test result: FAILED. 0 passed; 2 failed\n",
        );
        let digest = try_summarize_test_output(input).unwrap();
        for marker in [
            "src/lib.rs:8:5:\n      L4: 配额 417 超过上限 300",
            "L7: assertion `left == right` failed",
            "left: 3",
            "right: 5",
        ] {
            assert_eq!(digest.matches(marker).count(), 1, "{digest}");
        }
        assert!(!digest.contains("unrelated output"));
    }

    #[test]
    fn check_panic_messages_at_their_own_locations() {
        let a = "thread 'a' panicked at src/lib.rs:7:1:";
        let b = "thread 'b' (134) panicked at src/lib.rs:11:2:";
        let msg = "Checking 限额: 149 > 100";
        let raw = format!("{a}\r\n  {msg}\r\n{b}\r\n{msg}\r\n");
        assert!(kept_diagnostics(&raw, &format!("{a}\n{msg}\n{b}\n{msg}")));
        // An equal string under a different panic must not satisfy the first.
        assert!(!kept_diagnostics(&raw, &format!("{a}\n{b}\n{msg}")));
        assert!(!kept_diagnostics(&raw, &format!("{a}\n{msg}\n{b}")));
        assert!(!kept_diagnostics(
            &format!("{a}\nx\n{b}\ny"),
            &format!("{a}\ny\n{b}\nx")
        ));
        for boundary in ["test other ... ok", "note: details", "INFO ready", ""] {
            assert!(kept_diagnostics(&format!("{a}\n{boundary}\nnoise"), a));
        }
    }

    #[test]
    fn rust_panic_context_is_bounded_and_stops_at_runner_boundaries() {
        let header = "thread 'quota' panicked at src/lib.rs:8:5:";
        let summarize = |text: &str| {
            let log = format!(
                "test quota ... FAILED\n\nfailures:\n\n{text}\ntest result: FAILED. 1 failed\n"
            );
            try_summarize_test_output(&log).unwrap()
        };
        let digest = summarize(&format!(
            "{header}\n{}end-marker\nnext line",
            "界".repeat(200)
        ));
        assert_eq!(digest.matches('界').count(), 150);
        assert!(!digest.contains("end-marker") && !digest.contains("next line"));
        for boundary in [
            "",
            "note: run with RUST_BACKTRACE=1",
            "stack backtrace:",
            "---- next stdout ----",
            "failures:",
            "test other ... ok",
            "INFO processing unrelated work",
        ] {
            let digest = summarize(&format!("{header}\n{boundary}\nother output"));
            assert!(!digest.contains("other output"), "{digest}");
            assert!(!digest.contains(&format!("L6: {boundary}")), "{digest}");
        }
        let digest = summarize("thread 'quota' panicked at src/lib.rs:8:5: inline\nunrelated");
        assert!(!digest.contains("unrelated"));
    }

    #[test]
    fn summarizes_dotnet_test_counts_names_and_failure_details() {
        let mut lines = vec!["Test run for Example.Tests".to_string()];
        for i in 1..=240 {
            lines.push(format!(
                "  Passed Example.Tests.CatalogTests.Item{i:03} [< 1 ms]"
            ));
        }
        lines.extend([
            "  Failed Example.Tests.CatalogTests.RejectsUnknown [1 ms]".to_string(),
            "    Error Message:".to_string(),
            "     Assert.Equal() Failure: Values differ".to_string(),
            "     Expected: \"known\"".to_string(),
            "     Actual:   \"unknown\"".to_string(),
            "    Stack Trace:".to_string(),
            "     at CatalogTests.RejectsUnknown() in CatalogTests.cs:line 42".to_string(),
            String::new(),
            "  Failed Example.Tests.StorageTests.ReloadsState [2 ms]".to_string(),
            "    Error Message:".to_string(),
            "     Assert.True() Failure".to_string(),
            "     Expected: True".to_string(),
            "     Actual:   False".to_string(),
            "    Stack Trace:".to_string(),
            "     at StorageTests.ReloadsState() in StorageTests.cs:line 81".to_string(),
            "  Skipped Example.Tests.HttpTests.RequiresNetwork [1 ms]".to_string(),
            "Failed!  - Failed:     2, Passed:   240, Skipped:     1, Total:   243, Duration: 382 ms - Example.Tests.dll (net8.0)".to_string(),
        ]);

        let digest = try_summarize_test_output(&lines.join("\n"))
            .expect("expected .NET console test digest");
        assert!(
            digest.contains("passed=240, failed=2, skipped=1"),
            "{digest}"
        );
        assert!(
            digest.contains("CatalogTests.RejectsUnknown")
                && digest.contains("StorageTests.ReloadsState"),
            "missing all failed test names:\n{digest}"
        );
        assert!(
            digest.contains("Failed Tests (2): Example.Tests.CatalogTests.RejectsUnknown, Example.Tests.StorageTests.ReloadsState"),
            "failure names should exclude duration suffixes:\n{digest}"
        );
        assert!(
            digest.contains("Assert.Equal() Failure")
                && digest.contains("Assert.True() Failure")
                && digest.contains("CatalogTests.cs:line 42")
                && digest.contains("StorageTests.cs:line 81"),
            "missing failure message or stack detail:\n{digest}"
        );
    }

    #[test]
    fn aggregates_dotnet_summary_counts_across_test_assemblies() {
        let raw = concat!(
            "  Failed Example.AlphaTests.ParserTests.RejectsInvalid [2 ms]\n",
            "    Error Message:\n",
            "     Assert.True() Failure\n",
            "Failed!  - Failed: 1, Passed: 4, Skipped: 0, Total: 5, Duration: 12 ms - AlphaTests.dll (net8.0)\n",
            "Passed!  - Failed: 0, Passed: 7, Skipped: 2, Total: 9, Duration: 18 ms - BetaTests.dll (net8.0)\n",
        );

        let digest = try_summarize_test_output(raw).expect("expected .NET test digest");
        assert!(
            digest.contains("passed=11, failed=1, skipped=2"),
            "{digest}"
        );
        assert!(digest.contains("ParserTests.RejectsInvalid"), "{digest}");
    }

    #[test]
    fn dotnet_retries_count_completed_runs_and_keep_distinct_names() {
        let raw = concat!(
            "  Failed Cart.Tests.Price [1 ms]\n",
            "Failed! - Failed: 1, Passed: 0, Skipped: 0, Total: 1, Duration: 1 ms - Cart.dll (net8.0)\n",
            "  Failed Cart.Tests.Price [2 ms]\n",
            "Failed! - Failed: 1, Passed: 0, Skipped: 0, Total: 1, Duration: 2 ms - Cart.dll (net8.0)\n",
            "Passed! - Failed: 0, Passed: 1, Skipped: 0, Total: 1, Duration: 1 ms - Cart.dll (net8.0)\n",
        );
        let digest = try_summarize_test_output(raw).unwrap();
        assert!(digest.contains("passed=1, failed=2, skipped=0"), "{digest}");
        assert!(
            digest.contains("Failed Tests (1): Cart.Tests.Price\n"),
            "{digest}"
        );
        for bad in [
            "Failed! - Failed: 1, Passed: 2, Skipped: 0, Total: 1",
            "Failed! - Failed: 999999999999999999999999999, Passed: 0, Skipped: 0, Total: 1",
        ] {
            assert!(try_summarize_test_output(bad).is_none());
        }
    }

    #[test]
    fn dotnet_test_parser_ignores_truncated_and_unrelated_lines() {
        let truncated = concat!(
            "  Failed Example.Tests.ParserTests.RejectsInvalid [2 ms]\n",
            "    Error Message:\n",
            "     Assert.True() Failure\n",
        );
        assert!(
            try_summarize_test_output(truncated).is_none(),
            "truncated output without a runner summary must not fabricate counts"
        );

        let unrelated = concat!(
            "The previous build failed while reading a file called Passed.txt\n",
            "No test summary is present.\n"
        );
        assert!(
            try_summarize_test_output(unrelated).is_none(),
            "ordinary prose must not be classified as .NET test output"
        );
    }

    #[test]
    fn rust_mismatch_details_stop_at_diagnostic_boundaries() {
        let log = concat!(
            "error[E0308]: mismatched types\n --> src/a.rs:1:2\n",
            "  |\n1 |     call(value);\n  |     ---- ^^^^^ expected `bool`, found `u32`\n",
            "note: defined here\n  |     ^^^ expected other, found stray\n",
            "error[E0308]: mismatched types\n --> src/b.rs:2:3\n",
            "2 |     // expected source, found comment\n",
            "error[E0001]: unrelated\n --> src/c.rs:4:5\n",
            "  |     ^^^ expected wrong, found diagnostic\n",
        );
        let digest = try_summarize_compiler(log).unwrap();
        assert!(digest.contains("errors=3,"));
        assert_eq!(digest.matches("expected `bool`, found `u32`").count(), 1);
        assert_eq!(digest.matches("expected ").count(), 1);
        assert!(!digest.contains("call(value)"));

        let long = format!("  | ^^^ expected {}, found `bool`", "界".repeat(150));
        let comparison = rust_type_comparison(&[" --> src/a.rs:3:1", &long]).unwrap();
        assert!(comparison.ends_with("…, found `bool`"));
        assert!(comparison.chars().count() <= 120);
    }

    #[test]
    fn compiler_digest_handles_single_rust_error_and_go_errors() {
        let rust_log = "   Compiling demo v0.1.0\nerror[E0308]: mismatched types\n --> src/main.rs:42:12\n  |\n42|     let x: i32 = \"oops\";\nerror: could not compile `demo` due to 1 previous error\n";
        let rust_digest = try_summarize_compiler(rust_log).expect("expected rust 1-error digest");
        assert!(rust_digest.contains("errors=1"), "{rust_digest}");
        assert!(
            rust_digest.contains("src/main.rs:42:12 | error[E0308]"),
            "{rust_digest}"
        );

        let go_log = "# example.com/pkg\npkg/handler.go:18:9: undefined: missingHelper\npkg/handler.go:24:2: x declared and not used\n";
        let go_digest = try_summarize_compiler(go_log).expect("expected go compiler digest");
        assert!(go_digest.contains("errors=2"), "{go_digest}");
        assert!(
            go_digest.contains("pkg/handler.go:18:9 | error[go]"),
            "{go_digest}"
        );
    }

    #[test]
    fn compresses_giant_single_line_log_fast_and_compact() {
        let tmp = std::env::temp_dir().join(format!("ap_sieve_giant_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let giant_line = format!(
            "INFO boot\nERROR bundle crash: {}\nDONE\n",
            "x".repeat(45 * 1024)
        );
        let res = compress_stream_in(&tmp, &giant_line, "giant-line", 0, 12.0);
        let _ = fs::remove_dir_all(&tmp);
        assert!(
            res.rendered.len() < 4000,
            "compressed output too large: {}",
            res.rendered.len()
        );
        assert!(
            res.rendered.contains("[sieve id="),
            "missing archive header: {}",
            res.rendered
        );
    }

    #[test]
    fn parse_line_range_supports_hyphen_colon_and_rejects_invalid() {
        assert_eq!(parse_line_range("41-150").unwrap(), (41, 150));
        assert_eq!(parse_line_range("41:150").unwrap(), (41, 150));
        assert_eq!(parse_line_range("7").unwrap(), (7, 7));
        assert_eq!(parse_line_range("12:").unwrap(), (12, usize::MAX));
        assert_eq!(parse_line_range("12-").unwrap(), (12, usize::MAX));
        assert!(parse_line_range("0-10").is_err());
        assert!(parse_line_range("50-10").is_err());
        assert!(parse_line_range("abc").is_err());
        assert!(parse_line_range("1:2:3").is_err());
    }

    #[test]
    fn pipe_strips_wrapper_prefix_and_summarizes_truncated_json() {
        let tmp = std::env::temp_dir().join(format!("ap_sieve_pjson_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let wrapped_ok = format!(
            "<console_output>\n{{\"ok\":true,\"items\":[{}]}}\n",
            (0..80)
                .map(|i| format!("{{\"id\":{i},\"name\":\"item_{i}\"}}"))
                .collect::<Vec<_>>()
                .join(",")
        );
        let res_ok = compress_stream_in(&tmp, &wrapped_ok, "wrapped-json", 0, 5.0);
        assert_eq!(res_ok.mode, "json", "rendered={}", res_ok.rendered);
        assert!(res_ok.rendered.contains("items"), "{}", res_ok.rendered);

        let partial = format!(
            "==> text 1/1 <==\n{{\n  \"workspace_id\": \"ws_alpha\",\n  \"ok\": true,\n  \"dedup_risk\": \"low\",\n  \"payload\": \"{}\"",
            "z".repeat(1600)
        );
        let res_part = compress_stream_in(&tmp, &partial, "partial-json", 0, 5.0);
        let _ = fs::remove_dir_all(&tmp);
        assert_eq!(
            res_part.mode, "partial-json",
            "rendered={}",
            res_part.rendered
        );
        assert!(
            res_part.rendered.contains("Truncated JSON Object"),
            "{}",
            res_part.rendered
        );
        assert!(
            res_part.rendered.contains("workspace_id"),
            "{}",
            res_part.rendered
        );
        assert!(
            res_part.rendered.contains("dedup_risk"),
            "{}",
            res_part.rendered
        );
    }

    #[test]
    fn prune_store_removes_oversized_and_vacuums_db() {
        let td = std::env::temp_dir().join(format!("ap_sieve_prune_{}", std::process::id()));
        let _ = fs::remove_dir_all(&td);
        fs::create_dir_all(&td).unwrap();

        for idx in 0..5usize {
            let payload = format!("item-{idx}-{}", "A".repeat(4000));
            let _ = compress_stream_in(&td, &payload, &format!("lbl-{idx}"), 0, 2.0);
            std::thread::sleep(Duration::from_millis(8));
        }

        // Retain at most ~9 KiB of raw+meta files and VACUUM SQLite
        let rep = prune_store(&td, 9000, None, true);
        let _ = fs::remove_dir_all(&td);
        assert!(
            rep["removed_entries"].as_u64().unwrap_or(0) >= 2,
            "expected >=2 pruned entries: {rep}"
        );
        assert!(
            rep["remaining_bytes"].as_u64().unwrap_or(u64::MAX) <= 9000,
            "{rep}"
        );
        assert_eq!(rep["vacuumed"], Value::Bool(true), "{rep}");
    }

    #[test]
    fn concurrent_pipe_search_prune_and_dead_pid_lock_have_zero_dups_or_loss() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let td = std::env::temp_dir().join(format!("ap_sieve_c4_{}_{}", std::process::id(), nanos));
        let _ = fs::remove_dir_all(&td);
        fs::create_dir_all(&td).unwrap();

        // 1. Dead-PID stale lock fast reclaim (<4s)
        let dead_child = if cfg!(windows) {
            Command::new("cmd").args(["/C", "exit", "0"]).spawn()
        } else {
            Command::new("sh").args(["-c", "exit 0"]).spawn()
        };
        if let Ok(mut ch) = dead_child {
            let dead_pid = ch.id();
            let _ = ch.wait();
            let lock_p = td.join("index.sqlite.lock");
            fs::write(&lock_p, format!("pid={dead_pid} seq=1 ns=1\n")).unwrap();
            let t0 = Instant::now();
            let _g = acquire_sieve_lock(&td).expect("must reclaim dead-PID sieve lock");
            assert!(
                t0.elapsed() < Duration::from_secs(4),
                "dead-PID lock reclaim too slow: {:?}",
                t0.elapsed()
            );
        }

        // 2. Concurrent archive + search + prune_store under shared lock
        std::thread::scope(|s| {
            for i in 0..8usize {
                let d = td.clone();
                s.spawn(move || {
                    let body = format!("C4_CONC_TOKEN_{i} {}", "payload line\n".repeat(120));
                    let _ = compress_stream_in(&d, &body, &format!("w{i}"), 0, 1.0);
                });
            }
            for _ in 0..4usize {
                let d = td.clone();
                s.spawn(move || {
                    let _ = search_archives(&d, "C4_CONC_TOKEN", 20);
                });
            }
            for _ in 0..2usize {
                let d = td.clone();
                s.spawn(move || {
                    let _ = prune_store(&d, 4 * 1024 * 1024, None, true);
                });
            }
        });

        // Verify 100% parity between surviving .raw files and FTS5 rows (0 duplicates, 0 lost)
        let mut raw_ids: Vec<String> = fs::read_dir(&td)
            .unwrap()
            .flatten()
            .filter_map(|e| {
                let p = e.path();
                (p.extension().and_then(|s| s.to_str()) == Some("raw"))
                    .then(|| p.file_stem().and_then(|s| s.to_str()).map(String::from))
                    .flatten()
            })
            .collect();
        raw_ids.sort();
        assert_eq!(raw_ids.len(), 8, "expected all 8 raw files: {raw_ids:?}");

        let conn = open_sieve_db(&td.join("index.sqlite")).unwrap();
        let mut st = conn.prepare("SELECT id FROM chunks").unwrap();
        let mut fts_ids: Vec<String> = st
            .query_map([], |r| r.get::<_, String>(0))
            .unwrap()
            .flatten()
            .collect();
        fts_ids.sort();
        drop(st);
        drop(conn);
        let _ = fs::remove_dir_all(&td);
        assert_eq!(
            fts_ids, raw_ids,
            "FTS5 chunks must match .raw files 1:1 with zero duplicates and zero loss"
        );
    }

    #[test]
    fn cycle6_json_path_brackets_and_auto_compact_helper() {
        let doc = json!({
            "a": { "b.c": [{ "name": "dotted_ok" }] },
            "items": [
                {"service": "svc_alpha", "meta": {"ok": true}},
                {"service": "svc_beta", "meta": {"ok": false}}
            ]
        });
        assert_eq!(
            resolve_json_path(&doc, "$.a['b.c'][0].name").and_then(Value::as_str),
            Some("dotted_ok")
        );
        assert_eq!(
            resolve_json_path(&doc, r#"$.a["b.c"][0].name"#).and_then(Value::as_str),
            Some("dotted_ok")
        );
        assert_eq!(
            resolve_json_path(&doc, "$.items[0].service").and_then(Value::as_str),
            Some("svc_alpha")
        );
        // `normalize_sieve_cli_args` must ONLY rewrite `peek` flags before `--`, never `run` argv!
        let run_argv: Vec<String> = [
            "sieve", "run", "--", "python", "-c", "x", "--grep", "-i", "foo",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        assert_eq!(normalize_sieve_cli_args(&run_argv), run_argv);
        let peek_argv: Vec<String> = ["sieve", "peek", "abc123", "--grep", "-i", "foo"]
            .into_iter()
            .map(String::from)
            .collect();
        assert_eq!(
            normalize_sieve_cli_args(&peek_argv),
            vec!["sieve", "peek", "abc123", "-i", "--grep", "foo"]
        );
        assert_eq!(
            resolve_json_path(&doc, "items[1]['service']").and_then(Value::as_str),
            Some("svc_beta")
        );
        assert_eq!(
            resolve_json_path(&doc, "items.0.meta.ok").and_then(Value::as_bool),
            Some(true)
        );
        assert_eq!(resolve_json_path(&doc, "$"), Some(&doc));
        assert!(resolve_json_path(&doc, "items[unclosed").is_none());

        let td = std::env::temp_dir().join(format!("ap_sieve_c6_vac_{}", std::process::id()));
        let _ = fs::remove_dir_all(&td);
        fs::create_dir_all(&td).unwrap();
        let mut ids = Vec::new();
        for i in 0..8usize {
            let body = format!("row-{i}-{}", "X".repeat(6000));
            let res = compress_stream_in(&td, &body, &format!("v{i}"), 0, 1.0);
            ids.push(res.id);
        }
        let db_p = td.join("index.sqlite");
        let conn = open_sieve_db(&db_p).unwrap();
        delete_chunk_ids(&conn, &ids);
        let before_sz = fs::metadata(&db_p).unwrap().len();
        assert!(
            maybe_compact_sieve_db(&conn, before_sz, 1024, 1024),
            "expected compaction when db exceeds min_db_bytes and 2x raw bytes"
        );
        drop(conn);
        let after_sz = fs::metadata(&db_p).unwrap().len();
        let _ = fs::remove_dir_all(&td);
        assert!(
            after_sz < before_sz,
            "expected VACUUM to shrink db: before={before_sz}, after={after_sz}"
        );
    }

    #[test]
    fn rfc_v155_distills_200kb_log_and_html_under_8800b_with_structural_map_and_utf8_safety() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let td =
            std::env::temp_dir().join(format!("ap_sieve_200kb_{}_{}", std::process::id(), nanos));
        let _ = fs::remove_dir_all(&td);
        fs::create_dir_all(&td).unwrap();

        // 1. 200+ KB multi-phase log with buried failure & CJK UTF-8 payload
        let mut log_lines = Vec::with_capacity(3200);
        for i in 0..3100usize {
            if i % 600 == 0 {
                log_lines.push(format!(
                    "=== Phase {} Initialization & Health Check ===",
                    i / 600
                ));
            } else if i == 1742 {
                log_lines.push(
                    "2026-12-09T09:10:11Z ERROR [worker-7] fatal deadlock on shard-19 (状态异常): timeout after 15000ms"
                        .to_string(),
                );
            } else {
                log_lines.push(format!(
                    "2026-12-09T09:00:{:02}Z INFO  [pipeline] processed batch_id={} latency=4.2ms status=OK padding_payload=alpha_beta_gamma",
                    i % 60,
                    i
                ));
            }
        }
        let big_log = log_lines.join("\n");
        assert!(big_log.len() >= 200 * 1024, "log size={}", big_log.len());

        let res_log = compress_stream_with_budget(&td, &big_log, "ci-200kb", 1, 18.0, 8800);
        assert!(
            res_log.rendered.len() <= 8800,
            "rendered log exceeded 8800B: {}",
            res_log.rendered.len()
        );
        assert_eq!(res_log.digest_bytes, res_log.rendered.len());
        assert!(
            res_log.rendered.contains("Structural Map [L1..L3100]:"),
            "missing L1..LN structural map in:\n{}",
            res_log.rendered
        );
        assert!(
            res_log.rendered.contains("fatal deadlock on shard-19"),
            "missing buried error signal in:\n{}",
            res_log.rendered
        );

        // Tight UTF-8 budget boundary check (must never panic on multi-byte CJK chars)
        let cjk_log = format!("{big_log}\n{}", "中文多字节安全截断验证🚀\n".repeat(400));
        for tight_budget in [512usize, 513, 514, 515, 1200, 8800] {
            let r_tight =
                compress_stream_with_budget(&td, &cjk_log, "cjk-budget", 0, 1.0, tight_budget);
            assert!(
                r_tight.rendered.len() <= tight_budget,
                "budget {tight_budget} violated: got {}B",
                r_tight.rendered.len()
            );
        }

        // 2. 200+ KB noisy HTML document with JS/CSS bloat, headings, and table
        let mut html_parts = vec![
            "<!doctype html><html><head><title>Platform Architecture RFC v155</title>".to_string(),
            format!(
                "<style>{}</style>",
                ".grid-row { display:flex; padding:8px; color:#222; }\n".repeat(1600)
            ),
            format!(
                "<script>{}</script></head><body>",
                "const telemetryBuf = '0123456789abcdef'.repeat(24);\n".repeat(2600)
            ),
        ];
        for s in 1..=18usize {
            html_parts.push(format!(
                "<section><h2>Section {s}: Subsystem Specification</h2>\n<p>Detailed invariant description for subsystem {s} with deterministic bounds and zero memory leaks.</p></section>"
            ));
        }
        html_parts.push(
            "<table><tr><th>Primitive</th><th>Cap</th></tr><tr><td>digest</td><td>8800B</td></tr></table></body></html>"
                .to_string(),
        );
        let big_html = html_parts.join("\n");
        assert!(big_html.len() >= 200 * 1024, "html size={}", big_html.len());

        let res_html = compress_stream_with_budget(&td, &big_html, "html-200kb", 0, 9.0, 8800);
        let _ = fs::remove_dir_all(&td);
        assert!(
            res_html.rendered.len() <= 8800,
            "rendered html exceeded 8800B: {}",
            res_html.rendered.len()
        );
        assert!(
            res_html.rendered.contains("Structural Map [L1..L"),
            "missing L1..LN structural map in html digest:\n{}",
            res_html.rendered
        );
        assert!(
            res_html.rendered.contains("Platform Architecture RFC v155")
                && res_html.rendered.contains("8800B"),
            "missing HTML title/table signal in:\n{}",
            res_html.rendered
        );
    }

    #[test]
    fn rfc_v155_1h_cache_drill_down_under_10ms_and_cli_inline_budget_parsing() {
        // Verify CLI `--inline-budget` parses cleanly on `run` and `pipe`
        let parsed_run = Cli::try_parse_from([
            "sieve",
            "run",
            "--inline-budget",
            "4400",
            "--",
            "echo",
            "ok",
        ])
        .expect("sieve run --inline-budget must parse");
        match parsed_run.subcmd {
            SubCmd::Run {
                inline_budget, cmd, ..
            } => {
                assert_eq!(inline_budget, 4400);
                assert_eq!(cmd, vec!["echo", "ok"]);
            }
            other => panic!("unexpected subcmd: {other:?}"),
        }

        let parsed_pipe = Cli::try_parse_from([
            "sieve",
            "pipe",
            "--inline-budget",
            "6000",
            "--section",
            "Security Model",
        ])
        .expect("sieve pipe --inline-budget --section must parse");
        match parsed_pipe.subcmd {
            SubCmd::Pipe {
                inline_budget,
                section,
                ..
            } => {
                assert_eq!(inline_budget, 6000);
                assert_eq!(section.as_deref(), Some("Security Model"));
            }
            other => panic!("unexpected subcmd: {other:?}"),
        }

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let cache_dir =
            std::env::temp_dir().join(format!("ap_sieve_dcache_{}_{}", std::process::id(), nanos));
        let _ = fs::remove_dir_all(&cache_dir);

        // Seed an expired (>3600s) entry to verify automatic TTL pruning
        fs::create_dir_all(&cache_dir).unwrap();
        let stale_key = cache_key_sha256("https://docs.example.test/stale");
        let stale_meta = DigestCacheMeta {
            key: stale_key.clone(),
            content_sha256: stale_key.clone(),
            source: "https://docs.example.test/stale".to_string(),
            format: "markdown".to_string(),
            created_epoch: now_epoch_secs().saturating_sub(7200),
            ttl_secs: 3600,
            raw_bytes: 12,
            total_lines: 1,
            sections: Vec::new(),
        };
        let stale_file = cache_dir.join(format!("{stale_key}.dcache"));
        fs::write(
            &stale_file,
            format!(
                "{}\nstale body\n",
                serde_json::to_string(&stale_meta).unwrap()
            ),
        )
        .unwrap();

        // Build a ~200 KB structured document and cache it with 1h TTL
        let mut doc_lines = vec!["# Master Specification".to_string()];
        for idx in 1..=2600usize {
            if idx == 15 {
                doc_lines.push("Line fifteen marker: EXACT_LINE_15_PAYLOAD".to_string());
            } else if idx == 420 {
                doc_lines.push("## Zero-Trust Security Architecture".to_string());
                doc_lines.push(
                    "Fail-closed SSRF defense blocks 169.254.169.254 and IPv4-mapped IPv6."
                        .to_string(),
                );
            } else if idx == 445 {
                doc_lines.push("## Storage Ring Buffer".to_string());
            } else {
                doc_lines.push(format!(
                    "Paragraph line {idx}: deterministic streaming telemetry and bounded inline token distillation."
                ));
            }
        }
        let doc = doc_lines.join("\n");
        assert!(doc.len() >= 190 * 1024, "doc len={}", doc.len());

        let seed = "https://docs.example.test/rfc-v155";
        let put_entry = cache_put(&cache_dir, seed, seed, "markdown", doc.len(), &doc, 3600)
            .expect("cache_put must succeed");
        assert!(
            !stale_file.exists(),
            "expired >3600s cache entry must be pruned on cache_put"
        );

        // Warm once, then measure sub-10ms cache hit + drill-down for --lines 10:25, --section, --query
        let _ = cache_get(&cache_dir, seed, Some(3600)).expect("cache hit");

        let mut ms_lines = f64::INFINITY;
        let mut res_lines = None;
        for _ in 0..5 {
            let t0 = Instant::now();
            let hit1 = cache_get(&cache_dir, seed, Some(3600)).expect("cache hit for --lines");
            let pair = drill_down_entry(
                &hit1,
                Some("10:25"),
                None,
                None,
                8800,
                "ap digest https://docs.example.test/rfc-v155",
            )
            .unwrap();
            let dt = t0.elapsed().as_secs_f64() * 1000.0;
            ms_lines = ms_lines.min(dt);
            res_lines = Some(pair);
            if dt < 5.0 {
                break;
            }
            std::thread::yield_now();
        }
        let (m_lines, out_lines) = res_lines.unwrap();
        assert_eq!(m_lines, "lines");
        assert!(out_lines.contains("L10:") && out_lines.contains("L25:"));
        assert!(out_lines.contains("EXACT_LINE_15_PAYLOAD"));
        assert!(out_lines.len() <= 8800);

        let mut ms_sec = f64::INFINITY;
        let mut res_sec = None;
        for _ in 0..5 {
            let t0 = Instant::now();
            let hit2 = cache_get(&cache_dir, &put_entry.meta.key, Some(3600))
                .expect("cache hit by direct sha256 key");
            let pair = drill_down_entry(
                &hit2,
                None,
                Some("Zero-Trust Security"),
                None,
                8800,
                "ap digest https://docs.example.test/rfc-v155",
            )
            .unwrap();
            let dt = t0.elapsed().as_secs_f64() * 1000.0;
            ms_sec = ms_sec.min(dt);
            res_sec = Some(pair);
            if dt < 5.0 {
                break;
            }
            std::thread::yield_now();
        }
        let (m_sec, out_sec) = res_sec.unwrap();
        assert_eq!(m_sec, "section");
        assert!(out_sec.contains("169.254.169.254"));
        assert!(!out_sec.contains("Storage Ring Buffer"));
        assert!(out_sec.len() <= 8800);

        let mut ms_q = f64::INFINITY;
        let mut res_q = None;
        for _ in 0..5 {
            let t0 = Instant::now();
            let hit3 = cache_get(&cache_dir, seed, Some(3600)).expect("cache hit for --query");
            let pair = drill_down_entry(
                &hit3,
                None,
                None,
                Some("IPv4-mapped IPv6"),
                8800,
                "ap digest https://docs.example.test/rfc-v155",
            )
            .unwrap();
            let dt = t0.elapsed().as_secs_f64() * 1000.0;
            ms_q = ms_q.min(dt);
            res_q = Some(pair);
            if dt < 5.0 {
                break;
            }
            std::thread::yield_now();
        }
        let (m_q, out_q) = res_q.unwrap();
        let _ = fs::remove_dir_all(&cache_dir);

        assert_eq!(m_q, "query");
        assert!(out_q.contains("IPv4-mapped IPv6"));
        assert!(out_q.len() <= 8800);
        assert!(
            ms_lines < 10.0 && ms_sec < 10.0 && ms_q < 10.0,
            "expected <10ms cache drill-downs, got lines={ms_lines:.2}ms section={ms_sec:.2}ms query={ms_q:.2}ms"
        );
    }

    #[test]
    fn c85_p1_cache_get_rejects_mismatched_key_oversized_file_and_symlinks() {
        let base_tmp = std::env::temp_dir().join(format!("ap_sieve_c85_p1_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base_tmp);
        let cache_dir = base_tmp.join("sieve_cache");
        fs::create_dir_all(&cache_dir).unwrap();

        // 1. Key mismatch: crafted .dcache named `<key_a>.dcache` whose metadata key is `key_b`
        let key_a = "a".repeat(64);
        let key_b = "b".repeat(64);
        let forged_meta = DigestCacheMeta {
            key: key_b,
            content_sha256: "c".repeat(64),
            source: "/etc/shadow".to_string(),
            format: "text".to_string(),
            created_epoch: now_epoch_secs(),
            ttl_secs: 3600,
            raw_bytes: 16,
            total_lines: 1,
            sections: Vec::new(),
        };
        let forged_path = cache_dir.join(format!("{key_a}.dcache"));
        fs::write(
            &forged_path,
            format!(
                "{}\nforged secret body\n",
                serde_json::to_string(&forged_meta).unwrap()
            ),
        )
        .unwrap();
        assert!(
            cache_get(&cache_dir, &key_a, Some(3600)).is_none(),
            "cache_get must reject .dcache with mismatched metadata key"
        );

        // 2. Oversized sparse/large .dcache rejected BEFORE full read
        let big_key = "d".repeat(64);
        let big_path = cache_dir.join(format!("{big_key}.dcache"));
        {
            let f = fs::File::create(&big_path).unwrap();
            f.set_len(MAX_DIGEST_CACHE_FILE_BYTES + 1024).unwrap();
        }
        assert!(
            cache_get(&cache_dir, &big_key, Some(3600)).is_none(),
            "cache_get must reject oversized .dcache before reading"
        );

        // 3. Symlink .dcache rejected via symlink_metadata (Windows file symlink may need dev mode,
        //    so test when symlink creation is permitted; always pass on Unix & Windows Dev Mode).
        let target_file = base_tmp.join("secret.txt");
        fs::write(
            &target_file,
            format!("{}\nsecret\n", serde_json::to_string(&forged_meta).unwrap()),
        )
        .unwrap();
        let sym_key = "e".repeat(64);
        let sym_path = cache_dir.join(format!("{sym_key}.dcache"));
        #[cfg(unix)]
        let sym_res = std::os::unix::fs::symlink(&target_file, &sym_path);
        #[cfg(windows)]
        let sym_res = std::os::windows::fs::symlink_file(&target_file, &sym_path);
        if sym_res.is_ok() {
            assert!(
                cache_get(&cache_dir, &sym_key, Some(3600)).is_none(),
                "cache_get must reject symlink .dcache"
            );
        }

        // 4. Oversized regex query rejected cleanly
        let huge_q = "a".repeat(MAX_DIGEST_QUERY_BYTES + 1);
        assert!(compiled_query_regex(&huge_q).is_err());

        let _ = fs::remove_dir_all(&base_tmp);
    }
}

#[cfg(test)]
mod hydrate_spill_tests {
    use crate::error_hydrate::{self, hydrate_errors, HYDRATE_BUDGET_BYTES, HYDRATE_HEADER};
    use crate::spill::{self, fold_or_inline};
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    fn scratch(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let d = std::env::temp_dir().join(format!("ap_hs_{tag}_{}_{nanos}", std::process::id()));
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn numbered(n: usize, prefix: &str) -> String {
        (1..=n).map(|i| format!("{prefix} line {i}\n")).collect()
    }

    #[test]
    fn extract_covers_major_toolchains() {
        let out = "error[E0308]: mismatched types\n  --> src/main.rs:12:5\n\
src/app.ts(7,3): error TS2322: bad\n\
src/b.ts:9:1 - error TS1005: ';' expected\n\
  File \"pkg/mod.py\", line 4, in f\n\
main.go:5:2: undefined: x\n\
lib/a.c:3:1: error: oops\n\
 ❯ test/x.test.ts:21:7\n\
    at run (src/util.js:30:11)\n\
tests/test_y.py:8: AssertionError\n";
        let loci = error_hydrate::extract_loci(out);
        let want = [
            ("src/main.rs", 12),
            ("src/app.ts", 7),
            ("src/b.ts", 9),
            ("pkg/mod.py", 4),
            ("main.go", 5),
            ("lib/a.c", 3),
            ("test/x.test.ts", 21),
            ("src/util.js", 30),
            ("tests/test_y.py", 8),
        ];
        let got: Vec<(&str, usize)> = loci.iter().map(|(p, l)| (p.as_str(), *l)).collect();
        assert_eq!(got, want);
    }

    #[test]
    fn hydrate_renders_marked_context_and_dedupes_merges() {
        let d = scratch("hyd");
        fs::create_dir_all(d.join("src")).unwrap();
        fs::write(d.join("src/main.rs"), numbered(40, "fn")).unwrap();
        let raw = "\x1b[31merror\x1b[0m: boom\n  --> src/main.rs:10:5\n  --> src/main.rs:10:9\n  --> src/main.rs:13:1\n  --> src/main.rs:30:1\n";
        let h = hydrate_errors(raw, &d, 8800, None).expect("hydration");
        assert!(h.starts_with(HYDRATE_HEADER));
        assert!(h.contains(">   10 | fn line 10"));
        assert!(h.contains(">   13 | fn line 13"));
        assert!(h.contains("     8 | fn line 8"));
        assert!(h.contains("    15 | fn line 15"));
        assert!(h.contains(">   30 | fn line 30"));
        assert_eq!(h.matches("── src/main.rs:").count(), 2, "{h}");
        assert!(h.len() <= HYDRATE_BUDGET_BYTES);
        // Strictly within a tiny remaining budget, or nothing.
        if let Some(small) = hydrate_errors(raw, &d, 200, None) {
            assert!(small.len() <= 200);
        }
        assert!(hydrate_errors(raw, &d, 10, None).is_none());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn hydrate_degrades_and_stays_utf8_safe_with_cjk_emoji() {
        let d = scratch("cjk");
        let wide: String = (1..=60)
            .map(|i| format!("{}{i}\n", "错误🦀".repeat(60)))
            .collect();
        for f in ["a.rs", "b.rs", "c.rs", "d.rs", "e.rs", "f.rs", "g.rs"] {
            fs::write(d.join(f), &wide).unwrap();
        }
        let raw: String = ["a", "b", "c", "d", "e", "f", "g"]
            .iter()
            .map(|f| format!("  --> {f}.rs:20:1\n"))
            .collect();
        let h = hydrate_errors(&raw, &d, 8800, None).expect("degraded hydration");
        assert!(h.len() <= HYDRATE_BUDGET_BYTES);
        assert!(std::str::from_utf8(h.as_bytes()).is_ok());
        assert!(h.contains('…'));
        let loci = h.matches("── ").count();
        assert!((1..=6).contains(&loci), "{loci}");
        for budget in [300usize, 517, 901, 1333] {
            if let Some(s) = hydrate_errors(&raw, &d, budget, None) {
                assert!(s.len() <= budget);
            }
        }
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn hydrate_denies_traversal_absolute_escape_binary_and_large() {
        let root = scratch("fence");
        let ws = root.join("ws");
        fs::create_dir_all(&ws).unwrap();
        fs::write(root.join("secret.rs"), numbered(10, "secret")).unwrap();
        fs::write(ws.join("bin.rs"), b"abc\0def\nline2\nline3\n").unwrap();
        let big = "x".repeat(1024) + "\n";
        fs::write(ws.join("big.rs"), big.repeat(2 * 1024 + 8)).unwrap();
        let abs = root.join("secret.rs");
        let raw = format!(
            "  --> ../secret.rs:3:1\n  --> {}:3:1\n  --> bin.rs:2:1\n  --> big.rs:2:1\n  --> missing.rs:1:1\n",
            abs.display()
        );
        assert!(hydrate_errors(&raw, &ws, 8800, None).is_none());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn hydrate_denies_symlink_hops() {
        let root = scratch("link");
        let ws = root.join("ws");
        let outside = root.join("outside");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("s.rs"), numbered(10, "secret")).unwrap();
        fs::write(ws.join("real.rs"), numbered(10, "ok")).unwrap();
        #[cfg(unix)]
        let linked = std::os::unix::fs::symlink(&outside, ws.join("lnk")).is_ok()
            && std::os::unix::fs::symlink(ws.join("real.rs"), ws.join("alias.rs")).is_ok();
        #[cfg(windows)]
        let linked = std::os::windows::fs::symlink_dir(&outside, ws.join("lnk")).is_ok()
            && std::os::windows::fs::symlink_file(ws.join("real.rs"), ws.join("alias.rs")).is_ok();
        if linked {
            let raw = "  --> lnk/s.rs:3:1\n  --> alias.rs:3:1\n";
            assert!(hydrate_errors(raw, &ws, 8800, None).is_none());
        }
        // The real in-workspace file still hydrates.
        let ok = hydrate_errors("  --> real.rs:3:1\n", &ws, 8800, None).unwrap();
        assert!(ok.contains(">    3 | ok line 3"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn hydrate_prefers_cached_reader() {
        let d = scratch("cache");
        fs::write(d.join("m.rs"), numbered(5, "disk")).unwrap();
        let reader =
            |_p: &Path| -> Option<Arc<[u8]>> { Some(Arc::from(numbered(5, "cache").into_bytes())) };
        let h = hydrate_errors("  --> m.rs:2:1\n", &d, 8800, Some(&reader)).unwrap();
        assert!(h.contains("cache line 2") && !h.contains("disk"));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn spill_inline_when_fits() {
        let d = scratch("sp_inline");
        let o = fold_or_inline("short\n", &d.join("spill"), "t", 100);
        assert_eq!(o.text, "short\n");
        assert!(o.spilled_path.is_none());
        assert_eq!(o.raw_bytes, 6);
        assert!(!d.join("spill").exists());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn spill_folds_persists_and_respects_budget_with_multibyte() {
        let d = scratch("sp_fold");
        let dir = d.join("spill");
        let mut text = String::new();
        for i in 0..4000 {
            if i == 2000 {
                text.push_str("\x1b[31mERROR: 断言失败 🦀 boom\x1b[0m\n");
            } else if i == 2100 {
                text.push_str("thread 'main' panicked at 测试\n");
            } else {
                text.push_str(&format!("日志行 {i} 🚀 ok\n"));
            }
        }
        for budget in [8800usize, 4096, 1500, 777, 301, 97] {
            let o = fold_or_inline(&text, &dir, "cargo test", budget);
            assert!(o.text.len() <= budget, "budget {budget}: {}", o.text.len());
            assert!(std::str::from_utf8(o.text.as_bytes()).is_ok());
            assert_eq!(o.raw_bytes, text.len());
            let p = o.spilled_path.clone().expect("persisted");
            let saved = fs::read_to_string(&p).unwrap();
            assert!(!saved.contains('\x1b'));
            assert_eq!(saved.lines().count(), 4000);
            let name = p.file_name().unwrap().to_string_lossy().to_string();
            let (epoch, rest) = name.split_once('_').unwrap();
            assert!(epoch.parse::<u64>().is_ok());
            assert_eq!(rest.len(), 8 + 4);
            if budget >= 4096 {
                assert!(
                    o.text.contains("L2001: ERROR: 断言失败 🦀 boom"),
                    "{}",
                    o.text
                );
                assert!(o.text.contains("L2101: thread 'main' panicked"));
                assert!(o.text.starts_with("日志行 0"));
                assert!(o.text.contains("日志行 3999"));
                let last = o.text.lines().last().unwrap();
                assert!(last.starts_with("[ap spill: 4000L / "));
                assert!(last
                    .contains("| inspect: read_file(StartLine, EndLine) or ap search \"<pat>\""));
            }
        }
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn spill_gc_enforces_ttl_and_cap() {
        let d = scratch("sp_gc");
        let now = SystemTime::now();
        let old = d.join("1_aaaaaaaa.txt");
        fs::write(&old, "old").unwrap();
        let f = fs::OpenOptions::new().write(true).open(&old).unwrap();
        f.set_modified(now - Duration::from_secs(spill::SPILL_TTL_SECS + 60))
            .unwrap();
        drop(f);
        let keep = d.join("readme.md");
        fs::write(&keep, "not ours").unwrap();
        for (i, age) in [(2u64, 30u64), (3, 20), (4, 10)] {
            let p = d.join(format!("{i}_bbbbbbbb.txt"));
            fs::write(&p, vec![b'z'; 100]).unwrap();
            let f = fs::OpenOptions::new().write(true).open(&p).unwrap();
            f.set_modified(now - Duration::from_secs(age)).unwrap();
        }
        let removed =
            spill::gc_spill_dir(&d, now, Duration::from_secs(spill::SPILL_TTL_SECS), 250, 50);
        assert_eq!(removed, 2, "TTL victim + oldest-by-cap victim");
        assert!(!old.exists());
        assert!(!d.join("2_bbbbbbbb.txt").exists());
        assert!(d.join("3_bbbbbbbb.txt").exists() && d.join("4_bbbbbbbb.txt").exists());
        assert!(keep.exists());
        assert_eq!(spill::default_spill_dir(Some(&d)), d.join("spill"));
        let _ = fs::remove_dir_all(&d);
    }
}
