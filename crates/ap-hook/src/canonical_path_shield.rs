//! Symlink & NTFS junction canonical path resolution shield.
//!
//! Walks up to 32 ancestors so even not-yet-created `write_file` targets inside a symlink or
//! NTFS junction resolve to their real filesystem target before policy/airgap checks run.

use std::ffi::OsString;
use std::fs;
use std::path::{Component, PathBuf};

/// Maximum number of missing ancestor components walked upward during canonicalization.
pub const MAX_CANON_ANCESTOR_DEPTH: usize = 32;

/// Resolve a path to its canonical filesystem target, preserving up to 32 non-existent trailing
/// path components (and resolving trailing `.`/`..` segments) when the target file or parent
/// directories do not yet exist.
/// Returns `None` if the input is empty, cannot be canonicalized at any ancestor within
/// `MAX_CANON_ANCESTOR_DEPTH` hops, or resolves identically (case-insensitively) to the input.
pub fn resolve_canonical_path_with_tail(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut cur = PathBuf::from(trimmed);
    let mut tail: Vec<OsString> = Vec::new();
    let mut resolved_base: Option<PathBuf> = None;
    let mut pending_up = 0usize;
    for _ in 0..=MAX_CANON_ANCESTOR_DEPTH {
        if let Ok(canon) = fs::canonicalize(&cur) {
            resolved_base = Some(canon);
            break;
        }
        // Trailing `..` cancels the preceding (non-existent, hence non-link) component;
        // `.` is skipped; a normal name joins the re-appended tail.
        match cur.components().next_back() {
            Some(Component::ParentDir) => pending_up += 1,
            Some(Component::CurDir) => {}
            Some(Component::Normal(n)) => {
                if pending_up > 0 {
                    pending_up -= 1;
                } else {
                    tail.push(n.to_os_string());
                }
            }
            _ => return None,
        }
        if !cur.pop() {
            break;
        }
    }
    let mut full = resolved_base?;
    // Excess `..` (more than the non-existent components) climb out of the resolved base.
    for _ in 0..pending_up {
        full.pop();
    }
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

    #[test]
    fn deep_missing_ancestors_resolve() {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let root =
            std::env::temp_dir().join(format!("ap_hook_deep_canon_{}_{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let deep = root
            .join("a")
            .join("b")
            .join("c")
            .join("d")
            .join("e")
            .join("f")
            .join("x.txt");
        let got = resolve_canonical_path_with_tail(&deep.to_string_lossy());
        let canon_root = fs::canonicalize(&root).unwrap();
        let canon_root = canon_root.to_string_lossy().replace(r"\\?\", "");
        if let Some(g) = got {
            assert!(g
                .to_ascii_lowercase()
                .starts_with(&canon_root.to_ascii_lowercase()));
            assert!(g.ends_with("x.txt"));
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn canonical_ancestor_depth_32_vs_33_real_link() {
        assert_eq!(MAX_CANON_ANCESTOR_DEPTH, 32);
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let root =
            std::env::temp_dir().join(format!("ap_hook_depth32_{}_{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let real = root.join("real");
        fs::create_dir_all(&real).unwrap();
        let link = root.join("link");
        #[cfg(windows)]
        let ok = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&link)
            .arg(&real)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        #[cfg(unix)]
        let ok = std::os::unix::fs::symlink(&real, &link).is_ok();
        if !ok {
            let _ = fs::remove_dir_all(&root);
            return;
        }
        let canon_real = fs::canonicalize(&real).unwrap();
        let canon_real = canon_real
            .to_string_lossy()
            .replace(r"\\?\", "")
            .to_ascii_lowercase();
        let deep = |n: usize| {
            let mut p = link.clone();
            for i in 0..n {
                p.push(format!("c{i}"));
            }
            p.to_string_lossy().into_owned()
        };
        let at32 = resolve_canonical_path_with_tail(&deep(32)).expect("32 ancestors must resolve");
        assert!(at32.to_ascii_lowercase().starts_with(&canon_real));
        assert!(at32.ends_with("c31"));
        assert!(resolve_canonical_path_with_tail(&deep(33)).is_none());

        // Trailing `..` on a missing child cancels it (still inside the real target)
        let dd = link.join("nope").join("..").to_string_lossy().into_owned();
        let r = resolve_canonical_path_with_tail(&dd).expect("trailing .. resolves");
        assert!(r.to_ascii_lowercase().starts_with(&canon_real));
        assert!(!r.contains(".."));

        // Excess `..` climbs out of the resolved link target
        let esc = link.join("nope").join("..").join("..").join("outside");
        let er =
            resolve_canonical_path_with_tail(&esc.to_string_lossy()).expect("excess .. resolves");
        let canon_root_dir = fs::canonicalize(&root)
            .unwrap()
            .to_string_lossy()
            .replace(r"\\?\", "")
            .to_ascii_lowercase();
        assert!(er.to_ascii_lowercase().starts_with(&canon_root_dir));
        assert!(er.ends_with("outside") && !er.contains(".."));
        assert!(
            !er.to_ascii_lowercase().starts_with(&canon_real),
            "must climb out of resolved link target: {er}"
        );
        let _ = fs::remove_dir_all(&root);
    }
}
