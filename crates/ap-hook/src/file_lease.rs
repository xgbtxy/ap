//! Generic intra-swarm same-file collision lease module for `ap-hook`.
//!
//! Coordinates concurrent file writes across swarm sub-workers using atomic per-swarm
//! lease files (`leases_<root8>.json`) with configurable TTL expiration, stale-lock
//! recovery, policy-driven exemptions, and automatic lease release on worker `Stop`.
//!
//! Dependencies: `serde`, `serde_json`, `sha2` (standard library file locking; zero OS crates).

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const DEFAULT_FILE_LEASE_TTL_SECS: u64 = 300;
pub const DEFAULT_FILE_LEASE_LOCK_STALE_SECS: u64 = 5;

static LEASE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone)]
pub struct FileLeaseConfig {
    pub ttl_secs: u64,
    pub lock_stale_secs: u64,
    /// Canonical lowercase forward-slash directory prefixes exempt from file leases
    /// (for example, a workspace scratch directory supplied via `policy.json`).
    pub exempt_path_prefixes: Vec<String>,
    /// Individual path segments exempt anywhere in the path (default: `.system_generated`).
    pub exempt_path_segments: Vec<String>,
}

impl Default for FileLeaseConfig {
    fn default() -> Self {
        Self {
            ttl_secs: DEFAULT_FILE_LEASE_TTL_SECS,
            lock_stale_secs: DEFAULT_FILE_LEASE_LOCK_STALE_SECS,
            exempt_path_prefixes: Vec::new(),
            exempt_path_segments: vec![".system_generated".to_string()],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileLeaseEntry {
    pub cid: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub agent: String,
    pub ts: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileLeaseConflict {
    pub holder_cid: String,
    pub holder_label: String,
    pub age_secs: u64,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileLeaseOutcome {
    Allowed,
    Denied(FileLeaseConflict),
}

struct LeaseLockGuard {
    path: PathBuf,
}

impl Drop for LeaseLockGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn sha256_short8(raw: &str) -> String {
    let mut h = Sha256::new();
    h.update(raw.as_bytes());
    let d = h.finalize();
    format!("{:02x}{:02x}{:02x}{:02x}", d[0], d[1], d[2], d[3])
}

fn now_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_utf8(s: &str) -> String {
    if !s.contains('%') {
        return s.to_string();
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

fn strip_file_uri(raw: &str) -> String {
    let trimmed = raw.trim();
    let lo = trimmed.to_ascii_lowercase();
    if lo.starts_with("file:///") {
        let rest = percent_decode_utf8(&trimmed[8..]);
        // Preserve leading `/` for POSIX paths (`/tmp/a.rs`), strip extra `/` before Windows drive (`C:/...`).
        let no_extra = rest.trim_start_matches('/');
        if no_extra.len() >= 2
            && no_extra.as_bytes()[0].is_ascii_alphabetic()
            && no_extra.as_bytes()[1] == b':'
        {
            no_extra.to_string()
        } else {
            format!("/{no_extra}")
        }
    } else if lo.starts_with("file://localhost/") {
        let rest = percent_decode_utf8(&trimmed[17..]);
        if rest.len() >= 2 && rest.as_bytes()[0].is_ascii_alphabetic() && rest.as_bytes()[1] == b':'
        {
            rest
        } else {
            format!("/{rest}")
        }
    } else if lo.starts_with("file://") {
        percent_decode_utf8(&trimmed[7..])
    } else {
        trimmed.to_string()
    }
}

/// Sanitize a peer worker label (`[A-Za-z0-9_-]`, <= 32 chars); empty if no valid chars remain.
pub fn sanitize_lease_label(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .take(32)
        .collect()
}

/// Extract non-empty swarm root ID when caller is a sub-worker (`rootConversationId != conv_id`
/// or `parentConversationId != conv_id`). Coordinators and standalone sessions return `None`.
pub fn extract_swarm_root_for_subworker<'a>(payload: &'a Value, conv_id: &str) -> Option<&'a str> {
    let cid = conv_id.trim();
    if cid.is_empty() {
        return None;
    }
    let root_id = payload["rootConversationId"]
        .as_str()
        .or_else(|| payload["root_conversation_id"].as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let parent_id = payload["parentConversationId"]
        .as_str()
        .or_else(|| payload["parent_conversation_id"].as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if root_id.is_some_and(|r| !r.eq_ignore_ascii_case(cid)) {
        root_id
    } else if parent_id.is_some_and(|p| !p.eq_ignore_ascii_case(cid)) {
        parent_id
    } else {
        None
    }
}

/// Normalize a file path to canonical lowercase forward-slash form (`c:/dir/file.ext` or `/dir/file.ext`),
/// resolving relative paths against `base_dir` and collapsing `.` / `..` segments.
pub fn normalize_lease_path(raw_path: &str, base_dir: Option<&str>) -> String {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let mut fwd = strip_file_uri(trimmed).replace('\\', "/");

    let is_unc = fwd.starts_with("//");
    let has_drive =
        fwd.len() >= 2 && fwd.as_bytes()[0].is_ascii_alphabetic() && fwd.as_bytes()[1] == b':';
    let is_abs_unix = !is_unc && fwd.starts_with('/');

    if !is_unc && !has_drive && !is_abs_unix {
        if let Some(base) = base_dir.map(str::trim).filter(|s| !s.is_empty()) {
            let b_fwd = strip_file_uri(base).replace('\\', "/");
            let b_trim = b_fwd.trim_end_matches('/');
            if !b_trim.is_empty() {
                fwd = format!("{b_trim}/{fwd}");
            }
        }
    }

    let is_unc = fwd.starts_with("//");
    let has_drive =
        fwd.len() >= 2 && fwd.as_bytes()[0].is_ascii_alphabetic() && fwd.as_bytes()[1] == b':';
    let (prefix, rest) = if is_unc {
        ("//", &fwd[2..])
    } else if has_drive {
        let rest_start = if fwd.as_bytes().get(2) == Some(&b'/') {
            3
        } else {
            2
        };
        (&fwd[..2], &fwd[rest_start..])
    } else if let Some(stripped) = fwd.strip_prefix('/') {
        ("/", stripped)
    } else {
        ("", fwd.as_str())
    };

    let mut stack: Vec<&str> = Vec::new();
    for seg in rest.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            stack.pop();
            continue;
        }
        stack.push(seg);
    }

    let joined = stack.join("/");
    let out = if is_unc {
        format!("//{joined}")
    } else if has_drive {
        if joined.is_empty() {
            format!("{prefix}/")
        } else {
            format!("{prefix}/{joined}")
        }
    } else if prefix == "/" {
        format!("/{joined}")
    } else {
        joined
    };
    out.to_lowercase()
}

/// True when `norm_fwd` matches a configured exempt prefix or segment (or is empty).
pub fn is_file_lease_exempt_path(norm_fwd: &str, cfg: &FileLeaseConfig) -> bool {
    if norm_fwd.is_empty() {
        return true;
    }
    for raw_pref in &cfg.exempt_path_prefixes {
        let pref = normalize_lease_path(raw_pref, None);
        let pref = pref.trim_end_matches('/');
        if !pref.is_empty()
            && (norm_fwd == pref
                || (norm_fwd.starts_with(pref)
                    && norm_fwd.as_bytes().get(pref.len()) == Some(&b'/')))
        {
            return true;
        }
    }
    for seg_pat in &cfg.exempt_path_segments {
        let pat = seg_pat.trim().to_ascii_lowercase();
        if !pat.is_empty() && norm_fwd.split('/').any(|seg| seg == pat) {
            return true;
        }
    }
    false
}

pub fn swarm_root_short_hash(root_cid: &str) -> String {
    sha256_short8(&root_cid.trim().to_ascii_lowercase())
}

pub fn lease_file_path(state_dir: &Path, root_cid: &str) -> PathBuf {
    state_dir.join(format!("leases_{}.json", swarm_root_short_hash(root_cid)))
}

fn acquire_lease_lock(
    state_dir: &Path,
    root_cid: &str,
    lock_stale_secs: u64,
) -> Option<LeaseLockGuard> {
    if fs::create_dir_all(state_dir).is_err() {
        return None;
    }
    let lock_path = state_dir.join(format!(
        "leases_{}.lock.tmp",
        swarm_root_short_hash(root_cid)
    ));

    for attempt in 0..15 {
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock_path)
        {
            Ok(_) => return Some(LeaseLockGuard { path: lock_path }),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                let stale = fs::metadata(&lock_path)
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .and_then(|t| SystemTime::now().duration_since(t).ok())
                    .is_some_and(|age| age.as_secs() >= lock_stale_secs);
                if stale {
                    let _ = fs::remove_file(&lock_path);
                    continue;
                }
                if attempt < 14 {
                    thread::sleep(Duration::from_millis(2));
                }
            }
            Err(_) => return None,
        }
    }
    None
}

pub fn load_lease_map(path: &Path) -> Option<HashMap<String, FileLeaseEntry>> {
    for attempt in 0..3 {
        match fs::read_to_string(path) {
            Ok(raw) => {
                if raw.trim().is_empty() {
                    return Some(HashMap::new());
                }
                return Some(serde_json::from_str(&raw).unwrap_or_default());
            }
            Err(e) if e.kind() == ErrorKind::NotFound => return Some(HashMap::new()),
            Err(_) if attempt < 2 => {
                thread::sleep(Duration::from_millis(5 * (attempt as u64 + 1)));
            }
            Err(_) => return None,
        }
    }
    None
}

fn save_lease_map_atomic(
    state_dir: &Path,
    target: &Path,
    root_cid: &str,
    map: &HashMap<String, FileLeaseEntry>,
) {
    if fs::create_dir_all(state_dir).is_err() {
        return;
    }
    let Ok(bytes) = serde_json::to_vec(map) else {
        return;
    };
    let root_hash = swarm_root_short_hash(root_cid);
    let pid = std::process::id();
    let seq = LEASE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let ts = now_nanos();
    let tmp = state_dir.join(format!("leases_{root_hash}.{pid}.{ts}_{seq}.tmp"));

    if fs::write(&tmp, &bytes).is_err() {
        let _ = fs::remove_file(&tmp);
        return;
    }

    let mut renamed = false;
    for attempt in 0..3 {
        if fs::rename(&tmp, target).is_ok() {
            renamed = true;
            break;
        }
        if attempt < 2 {
            thread::sleep(Duration::from_millis(10 + (attempt as u64) * 10));
        }
    }
    if !renamed {
        let _ = fs::remove_file(&tmp);
    }
}

pub fn prune_expired_leases(
    map: &mut HashMap<String, FileLeaseEntry>,
    now_epoch: u64,
    ttl_secs: u64,
) -> bool {
    let before = map.len();
    map.retain(|_, lease| now_epoch.saturating_sub(lease.ts) < ttl_secs);
    map.len() != before
}

/// Atomically check and acquire/refresh a per-file lease scoped to `leases_<root8>.json`.
/// Fails open (`FileLeaseOutcome::Allowed`) on transient I/O errors so disk contention never stalls work.
#[allow(clippy::too_many_arguments)]
pub fn check_and_acquire_file_lease(
    state_dir: &Path,
    root_cid: &str,
    conv_id: &str,
    agent_name: &str,
    raw_path: &str,
    base_dir: Option<&str>,
    now_epoch: u64,
    cfg: &FileLeaseConfig,
) -> FileLeaseOutcome {
    let norm_fwd = normalize_lease_path(raw_path, base_dir);
    if is_file_lease_exempt_path(&norm_fwd, cfg) {
        return FileLeaseOutcome::Allowed;
    }

    let Some(_lock) = acquire_lease_lock(state_dir, root_cid, cfg.lock_stale_secs) else {
        return FileLeaseOutcome::Allowed;
    };
    let path = lease_file_path(state_dir, root_cid);
    let Some(mut map) = load_lease_map(&path) else {
        return FileLeaseOutcome::Allowed;
    };
    let pruned_any = prune_expired_leases(&mut map, now_epoch, cfg.ttl_secs);

    let cid_trimmed = conv_id.trim();
    if let Some(holder) = map.get(&norm_fwd) {
        if !holder.cid.eq_ignore_ascii_case(cid_trimmed) {
            let age_secs = now_epoch.saturating_sub(holder.ts);
            let holder_label = if !holder.agent.is_empty() {
                holder.agent.clone()
            } else {
                format!("cid:{}", sha256_short8(&holder.cid))
            };
            let base = raw_path
                .trim()
                .trim_end_matches(['\\', '/'])
                .rsplit(['\\', '/'])
                .next()
                .filter(|s| !s.is_empty())
                .unwrap_or("file");
            let conflict = FileLeaseConflict {
                holder_cid: holder.cid.clone(),
                holder_label: holder_label.clone(),
                age_secs,
                reason: format!(
                    "[ap-hook file-lease] Collision blocked: '{base}' is actively leased by peer worker ({holder_label}, {age_secs}s ago). Wait for handoff or coordinate disjoint ownership."
                ),
            };
            if pruned_any {
                save_lease_map_atomic(state_dir, &path, root_cid, &map);
            }
            return FileLeaseOutcome::Denied(conflict);
        }
    }

    map.insert(
        norm_fwd,
        FileLeaseEntry {
            cid: cid_trimmed.to_string(),
            agent: sanitize_lease_label(agent_name),
            ts: now_epoch,
        },
    );
    save_lease_map_atomic(state_dir, &path, root_cid, &map);
    FileLeaseOutcome::Allowed
}

/// Release all file leases held by `conv_id` in `leases_<root8>.json` on `Stop`,
/// pruning expired entries and removing the file once empty.
pub fn release_swarm_file_leases(
    state_dir: &Path,
    root_cid: &str,
    conv_id: &str,
    now_epoch: u64,
    cfg: &FileLeaseConfig,
) -> usize {
    let path = lease_file_path(state_dir, root_cid);
    if !path.is_file() {
        return 0;
    }
    let Some(_lock) = acquire_lease_lock(state_dir, root_cid, cfg.lock_stale_secs) else {
        return 0;
    };
    if !path.is_file() {
        return 0;
    }
    let Some(mut map) = load_lease_map(&path) else {
        return 0;
    };
    let cid_trimmed = conv_id.trim();
    let before = map.len();
    let released_for_conv = map
        .values()
        .filter(|lease| lease.cid.eq_ignore_ascii_case(cid_trimmed))
        .count();
    map.retain(|_, lease| {
        !lease.cid.eq_ignore_ascii_case(cid_trimmed)
            && now_epoch.saturating_sub(lease.ts) < cfg.ttl_secs
    });

    if map.is_empty() {
        let _ = fs::remove_file(&path);
    } else if map.len() != before {
        save_lease_map_atomic(state_dir, &path, root_cid, &map);
    }
    released_for_conv
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn subworker_detection_and_path_normalization() {
        let sub = json!({ "rootConversationId": "root-1", "parentConversationId": "root-1" });
        assert_eq!(
            extract_swarm_root_for_subworker(&sub, "worker-a"),
            Some("root-1")
        );
        assert_eq!(extract_swarm_root_for_subworker(&sub, "root-1"), None);

        assert_eq!(
            normalize_lease_path("src/../src/lib.rs", Some("/workspace/repo")),
            "/workspace/repo/src/lib.rs"
        );
        assert_eq!(
            normalize_lease_path("file:///C:/Work/Repo/src/main.rs", None),
            "c:/work/repo/src/main.rs"
        );
        assert_eq!(
            normalize_lease_path("file:///tmp/demo/a.rs", None),
            "/tmp/demo/a.rs"
        );
    }

    #[test]
    fn lease_collision_expiry_exemptions_and_stop_release() {
        let dir = std::env::temp_dir().join(format!(
            "ap_file_lease_test_{}_{}",
            std::process::id(),
            now_nanos()
        ));
        let _ = fs::create_dir_all(&dir);
        let cfg = FileLeaseConfig {
            ttl_secs: 300,
            lock_stale_secs: 5,
            exempt_path_prefixes: vec!["/tmp/agent-scratch".into()],
            exempt_path_segments: vec![".system_generated".into()],
        };
        let root_cid = "swarm-root-test";
        let t0 = 1_800_000_000u64;

        // 1. Worker A acquires lease, same worker refreshes cleanly
        assert_eq!(
            check_and_acquire_file_lease(
                &dir,
                root_cid,
                "worker-a",
                "eng-a",
                "src/lib.rs",
                Some("/workspace/app"),
                t0,
                &cfg,
            ),
            FileLeaseOutcome::Allowed
        );
        assert_eq!(
            check_and_acquire_file_lease(
                &dir,
                root_cid,
                "worker-a",
                "eng-a",
                "/workspace/app/src/lib.rs",
                None,
                t0 + 10,
                &cfg,
            ),
            FileLeaseOutcome::Allowed
        );

        // 2. Worker B collides on same normalized path -> Denied
        let res = check_and_acquire_file_lease(
            &dir,
            root_cid,
            "worker-b",
            "eng-b",
            "/workspace/app/src/lib.rs",
            None,
            t0 + 25,
            &cfg,
        );
        match res {
            FileLeaseOutcome::Denied(c) => {
                assert_eq!(c.holder_cid, "worker-a");
                assert_eq!(c.holder_label, "eng-a");
                assert_eq!(c.age_secs, 15);
                assert!(c.reason.contains("file-lease"));
            }
            FileLeaseOutcome::Allowed => panic!("expected peer collision deny"),
        }

        // 3. Policy-exempt scratch & system_generated paths are never blocked
        assert_eq!(
            check_and_acquire_file_lease(
                &dir,
                root_cid,
                "worker-b",
                "eng-b",
                "/tmp/agent-scratch/probe.py",
                None,
                t0 + 26,
                &cfg,
            ),
            FileLeaseOutcome::Allowed
        );
        assert_eq!(
            check_and_acquire_file_lease(
                &dir,
                root_cid,
                "worker-b",
                "eng-b",
                "/workspace/app/.system_generated/log.txt",
                None,
                t0 + 26,
                &cfg,
            ),
            FileLeaseOutcome::Allowed
        );

        // 4. Stop releases worker-a's leases and removes empty lease file
        assert_eq!(
            release_swarm_file_leases(&dir, root_cid, "worker-a", t0 + 30, &cfg),
            1
        );
        assert!(!lease_file_path(&dir, root_cid).exists());

        // 5. Worker B now acquires cleanly; after TTL expiry Worker C takes over
        assert_eq!(
            check_and_acquire_file_lease(
                &dir,
                root_cid,
                "worker-b",
                "eng-b",
                "/workspace/app/src/lib.rs",
                None,
                t0 + 31,
                &cfg,
            ),
            FileLeaseOutcome::Allowed
        );
        assert_eq!(
            check_and_acquire_file_lease(
                &dir,
                root_cid,
                "worker-c",
                "eng-c",
                "/workspace/app/src/lib.rs",
                None,
                t0 + 335,
                &cfg,
            ),
            FileLeaseOutcome::Allowed
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
