//! Oversized-output spill: persist the full (ANSI-stripped) output to a short-lived file and
//! return a 3-zone fold (head / signal anchors / tail) plus a one-line drill-down hint, always
//! within the caller's inline byte budget.

use crate::error_hydrate::{ceil_boundary, floor_boundary};
use regex::Regex;
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Spill files older than this are garbage-collected on the next write.
pub const SPILL_TTL_SECS: u64 = 3600;
/// Total on-disk cap of a spill directory (oldest evicted first).
pub const SPILL_CAP_BYTES: u64 = 128 * 1024 * 1024;
/// Target head zone size.
pub const HEAD_BYTES: usize = 2800;
/// Target middle (signal anchor) zone size.
pub const MIDDLE_BYTES: usize = 1600;
/// Target tail zone size.
pub const TAIL_BYTES: usize = 2800;
/// Maximum deduplicated middle anchors.
pub const MAX_ANCHORS: usize = 12;
const ANCHOR_LINE_CHARS: usize = 160;
const MARKER_RESERVE: usize = 128;

static SPILL_SEQ: AtomicU64 = AtomicU64::new(0);

/// Result of [`fold_or_inline`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpillOutcome {
    /// Text to emit inline (`len() <= budget_bytes`).
    pub text: String,
    /// Where the full output was saved (only when it was oversized and persisted).
    pub spilled_path: Option<PathBuf>,
    /// Byte length of the original input.
    pub raw_bytes: usize,
}

/// Default spill directory: `<base>/spill`, else `$AP_SPILL_DIR`, else `<tmp>/ap-spill`.
pub fn default_spill_dir(base: Option<&Path>) -> PathBuf {
    if let Some(b) = base {
        return b.join("spill");
    }
    match std::env::var("AP_SPILL_DIR") {
        Ok(v) if !v.trim().is_empty() => PathBuf::from(v),
        _ => std::env::temp_dir().join("ap-spill"),
    }
}

/// Remove spill files older than `ttl`, then evict oldest until `total + incoming <= cap`.
/// Returns the number of files removed. Only `*.txt` / `*.tmp` entries are considered.
pub fn gc_spill_dir(dir: &Path, now: SystemTime, ttl: Duration, cap: u64, incoming: u64) -> usize {
    let Ok(rd) = fs::read_dir(dir) else {
        return 0;
    };
    let mut removed = 0usize;
    let mut live: Vec<(SystemTime, u64, PathBuf)> = Vec::new();
    for e in rd.flatten() {
        let p = e.path();
        let ext_ok = p
            .extension()
            .and_then(|x| x.to_str())
            .is_some_and(|x| x == "txt" || x == "tmp");
        let Ok(md) = e.metadata() else { continue };
        if !ext_ok || !md.is_file() {
            continue;
        }
        let mtime = md.modified().unwrap_or(now);
        let age = now.duration_since(mtime).unwrap_or_default();
        if age > ttl {
            if fs::remove_file(&p).is_ok() {
                removed += 1;
            }
            continue;
        }
        live.push((mtime, md.len(), p));
    }
    live.sort_by_key(|a| a.0);
    let mut total: u64 = live.iter().map(|x| x.1).sum();
    for (_, len, p) in live {
        if total.saturating_add(incoming) <= cap {
            break;
        }
        if fs::remove_file(&p).is_ok() {
            removed += 1;
            total = total.saturating_sub(len);
        }
    }
    removed
}

fn persist(clean: &str, dir: &Path) -> std::io::Result<PathBuf> {
    if clean.len() as u64 > SPILL_CAP_BYTES {
        return Err(std::io::Error::other("spill exceeds directory cap"));
    }
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    let now = SystemTime::now();
    gc_spill_dir(
        dir,
        now,
        Duration::from_secs(SPILL_TTL_SECS),
        SPILL_CAP_BYTES,
        clean.len() as u64,
    );
    let digest = Sha256::digest(clean.as_bytes());
    let sha8: String = digest[..4].iter().map(|b| format!("{b:02x}")).collect();
    let epoch = now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let path = dir.join(format!("{epoch}_{sha8}.txt"));
    let tmp = dir.join(format!(
        ".{epoch}_{sha8}.{}.{}.tmp",
        std::process::id(),
        SPILL_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        if let Err(e) = f.write_all(clean.as_bytes()).and_then(|_| f.flush()) {
            drop(f);
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
    }
    if let Err(e) = fs::rename(&tmp, &path) {
        let _ = fs::remove_file(&tmp);
        if path.is_file() {
            return Ok(path);
        }
        return Err(e);
    }
    Ok(path)
}

fn signal_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)error|fail|panic|warning|match").expect("static regex"))
}

fn clip_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut o: String = s.chars().take(max.saturating_sub(1)).collect();
    o.push('…');
    o
}

/// Truncate to `<= max` bytes on a char boundary.
fn clip_bytes(s: &str, max: usize) -> &str {
    &s[..floor_boundary(s, max)]
}

/// End offset of the head zone: last `\n` (inclusive) within `limit`, else a char boundary.
fn snap_head(s: &str, limit: usize) -> usize {
    let cut = floor_boundary(s, limit);
    match s[..cut].rfind('\n') {
        Some(i) if i > 0 => i + 1,
        _ => cut,
    }
}

/// Start offset of the tail zone: first byte after a `\n` at/after `from`, else a char boundary.
fn snap_tail(s: &str, from: usize) -> usize {
    let start = ceil_boundary(s, from);
    if start == 0 || s.as_bytes().get(start - 1) == Some(&b'\n') {
        return start;
    }
    match s[start..].find('\n') {
        Some(i) if start + i + 1 < s.len() => start + i + 1,
        _ => start,
    }
}

fn render_fold(clean: &str, label: &str, hint: &str, budget: usize) -> String {
    if hint.len() >= budget {
        return clip_bytes(hint, budget).to_string();
    }
    let avail = budget - hint.len();
    if clean.len() < avail {
        let mut out = String::with_capacity(budget);
        out.push_str(clean);
        if !out.ends_with('\n') {
            out.push('\n');
        }
        out.push_str(hint);
        if out.len() <= budget {
            return out;
        }
    }
    let label = clip_chars(label.trim(), 48);
    let room = avail.saturating_sub(MARKER_RESERVE + label.len() + 2);
    let target = HEAD_BYTES + MIDDLE_BYTES + TAIL_BYTES;
    let (h, m, t) = if room >= target {
        (HEAD_BYTES, MIDDLE_BYTES, TAIL_BYTES)
    } else {
        let h = room * HEAD_BYTES / target;
        let m = room * MIDDLE_BYTES / target;
        (h, m, room.saturating_sub(h + m))
    };
    let head_end = snap_head(clean, h);
    let tail_start = snap_tail(clean, clean.len().saturating_sub(t)).max(head_end);
    let middle = &clean[head_end..tail_start];
    let first_mid_line = clean[..head_end].matches('\n').count() + 1;
    let mut anchors = String::new();
    let mut seen: Vec<&str> = Vec::new();
    for (i, line) in middle.lines().enumerate() {
        if seen.len() >= MAX_ANCHORS {
            break;
        }
        let key = line.trim();
        if key.is_empty() || !signal_re().is_match(key) || seen.contains(&key) {
            continue;
        }
        let a = format!(
            "L{}: {}\n",
            first_mid_line + i,
            clip_chars(key, ANCHOR_LINE_CHARS)
        );
        if anchors.len() + a.len() > m {
            break;
        }
        seen.push(key);
        anchors.push_str(&a);
    }
    let folded_lines = middle.lines().count();
    let mut body = String::with_capacity(budget);
    body.push_str(&clean[..head_end]);
    if !body.is_empty() && !body.ends_with('\n') {
        body.push('\n');
    }
    let tag = if label.is_empty() {
        String::new()
    } else {
        format!("{label}: ")
    };
    body.push_str(&format!(
        "… [{tag}{folded_lines}L / {}B folded, {} signal anchor(s)] …\n",
        middle.len(),
        seen.len()
    ));
    body.push_str(&anchors);
    body.push_str(&clean[tail_start..]);
    if !body.ends_with('\n') {
        body.push('\n');
    }
    if body.len() > avail {
        let cut = floor_boundary(&body, avail.saturating_sub(1));
        body.truncate(cut);
        body.push('\n');
    }
    body.push_str(hint);
    if body.len() > budget {
        let cut = floor_boundary(&body, budget);
        body.truncate(cut);
    }
    body
}

/// Return `text` unchanged when it fits `budget_bytes`; otherwise persist the full
/// ANSI-stripped output under `spill_dir` and return a budgeted 3-zone fold with a hint line.
pub fn fold_or_inline(
    text: &str,
    spill_dir: &Path,
    label: &str,
    budget_bytes: usize,
) -> SpillOutcome {
    let raw_bytes = text.len();
    if raw_bytes <= budget_bytes {
        return SpillOutcome {
            text: text.to_string(),
            spilled_path: None,
            raw_bytes,
        };
    }
    let clean_cow = crate::strip_ansi(text);
    let clean: &str = &clean_cow;
    let lines = clean.lines().count();
    let spilled = persist(clean, spill_dir).ok();
    let hint = match &spilled {
        Some(p) => {
            let shown = p.to_string_lossy().replace('\\', "/");
            format!(
                "[ap spill: {lines}L / {}B saved to {shown} | inspect: read_file(StartLine, EndLine) or ap search \"<pat>\" \"{shown}\"]",
                clean.len()
            )
        }
        None => format!(
            "[ap spill: {lines}L / {}B not persisted | inline fold only]",
            clean.len()
        ),
    };
    SpillOutcome {
        text: render_fold(clean, label, &hint, budget_bytes),
        spilled_path: spilled,
        raw_bytes,
    }
}
