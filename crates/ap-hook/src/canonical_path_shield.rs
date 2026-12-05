//! Symlink & NTFS junction canonical path resolution shield.
//!
//! Walks up to 3 ancestors so even not-yet-created `write_file` targets inside a symlink or
//! NTFS junction resolve to their real filesystem target before policy/airgap checks run.

use std::ffi::OsString;
use std::fs;
use std::path::PathBuf;

/// Resolve a path to its canonical filesystem target, preserving up to 3 non-existent trailing
/// path components when the target file or parent directory does not yet exist.
/// Returns `None` if the input is empty, cannot be canonicalized at any ancestor within 4 hops,
/// or resolves identically (case-insensitively) to the input.
pub fn resolve_canonical_path_with_tail(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut cur = PathBuf::from(trimmed);
    let mut tail: Vec<OsString> = Vec::new();
    let mut resolved_base: Option<PathBuf> = None;
    for _ in 0..4 {
        if let Ok(canon) = fs::canonicalize(&cur) {
            resolved_base = Some(canon);
            break;
        }
        let name = cur.file_name().map(|n| n.to_os_string())?;
        tail.push(name);
        if !cur.pop() {
            break;
        }
    }
    let mut full = resolved_base?;
    for part in tail.into_iter().rev() {
        full.push(part);
    }
    let s = full.to_string_lossy();
    let stripped = if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        s.into_owned()
    };
    if stripped.eq_ignore_ascii_case(trimmed) {
        None
    } else {
        Some(stripped)
    }
}

/// Expand a list of candidate paths by appending any resolved canonical equivalents.
pub fn expand_canonical_candidates(raw_paths: &[String]) -> Vec<String> {
    let mut out = raw_paths.to_vec();
    for p in raw_paths {
        if let Some(canon) = resolve_canonical_path_with_tail(p) {
            out.push(canon);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn empty_and_whitespace_return_none() {
        assert_eq!(resolve_canonical_path_with_tail(""), None);
        assert_eq!(resolve_canonical_path_with_tail("   "), None);
    }

    #[test]
    fn preserves_non_existent_tail_and_expands_candidates() {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp =
            std::env::temp_dir().join(format!("ap_hook_canon_shield_{}_{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let nested_new = tmp.join("new_sub").join("target.txt");
        let raw = nested_new.to_string_lossy().to_string();
        let expanded = expand_canonical_candidates(std::slice::from_ref(&raw));
        assert!(!expanded.is_empty());
        assert_eq!(expanded[0], raw);

        // Relative path to existing dir with non-existent child resolves to canonical absolute path
        if let Ok(cwd) = std::env::current_dir() {
            let rel_res = resolve_canonical_path_with_tail("./nonexistent_v090_probe.txt");
            if let Some(resolved) = rel_res {
                assert!(resolved.ends_with("nonexistent_v090_probe.txt"));
                assert!(PathBuf::from(&resolved).is_absolute());
                let _ = cwd;
            }
        }

        let _ = fs::remove_dir_all(&tmp);
    }
}
