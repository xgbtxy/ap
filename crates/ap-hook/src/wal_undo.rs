//! Circular pre-edit WAL undo shield.
//!
//! Before a file-modifying tool runs, the existing regular text file is snapshotted into a
//! circular WAL directory (`index.jsonl` + `<id>.bak`, at most [`WAL_SLOTS`] slots, oldest pruned).
//! Snapshots can be listed and restored with [`list_entries`] / [`restore_entry`].
//! Binary files (NUL bytes), oversized files and secret-looking filenames are never copied.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};

pub const WAL_SLOTS: usize = 50;
pub const WAL_MAX_FILE_BYTES: u64 = 512 * 1024;
pub const WAL_ENV_DIR: &str = "AP_HOOK_WAL_DIR";

const FILE_TOOLS: [&str; 6] = [
    "write_file",
    "edit_file",
    "multi_replace_file_content",
    "replace_file_content",
    "Write",
    "Edit",
];

const SECRET_MARKERS: [&str; 8] = [
    ".env",
    ".pem",
    ".key",
    "id_rsa",
    "credentials",
    "secrets",
    "token",
    ".p12",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalEntry {
    pub id: String,
    pub ts_ms: u64,
    pub path: String,
    pub bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnapshotOutcome {
    Saved(WalEntry),
    Skipped(&'static str),
}

pub fn is_file_modifying_tool(name: &str) -> bool {
    FILE_TOOLS.contains(&name)
}

pub fn is_secret_filename(path: &Path) -> bool {
    let Some(name) = path.file_name() else {
        return false;
    };
    let lo = name.to_string_lossy().to_ascii_lowercase();
    SECRET_MARKERS.iter().any(|m| lo.contains(m))
}

/// Resolve the WAL directory: `AP_HOOK_WAL_DIR`, then `policy_dir`, then a temp-dir default.
pub fn resolve_wal_dir(cli: Option<&Path>, policy_dir: Option<&str>) -> PathBuf {
    if let Some(p) = cli {
        return p.to_path_buf();
    }
    if let Some(v) = std::env::var_os(WAL_ENV_DIR) {
        if !v.to_string_lossy().trim().is_empty() {
            return PathBuf::from(v);
        }
    }
    if let Some(p) = policy_dir {
        if !p.trim().is_empty() {
            return PathBuf::from(p);
        }
    }
    std::env::temp_dir().join("ap-hook-wal")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn sha_hex(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

fn atomic_write(dest: &Path, data: &[u8]) -> std::io::Result<()> {
    let tmp = dest.with_extension(format!("tmp{}", std::process::id()));
    fs::write(&tmp, data)?;
    // std::fs::rename replaces an existing destination on all platforms; never delete dest first.
    fs::rename(&tmp, dest).inspect_err(|_| {
        let _ = fs::remove_file(&tmp);
    })
}

pub fn list_entries(wal_dir: &Path) -> Vec<WalEntry> {
    let Ok(raw) = fs::read_to_string(wal_dir.join("index.jsonl")) else {
        return Vec::new();
    };
    raw.lines()
        .filter_map(|l| serde_json::from_str::<WalEntry>(l).ok())
        .collect()
}

fn write_index(wal_dir: &Path, entries: &[WalEntry]) -> std::io::Result<()> {
    let mut out = String::new();
    for e in entries {
        out.push_str(&serde_json::to_string(e).unwrap_or_default());
        out.push('\n');
    }
    atomic_write(&wal_dir.join("index.jsonl"), out.as_bytes())
}

/// Snapshot `target` (if eligible) into the WAL. Never modifies `target`.
pub fn snapshot_before_edit(
    wal_dir: &Path,
    target: &Path,
    now_ms: u64,
) -> Result<SnapshotOutcome, String> {
    if is_secret_filename(target) {
        return Ok(SnapshotOutcome::Skipped("secret_filename"));
    }
    let Ok(meta) = fs::symlink_metadata(target) else {
        return Ok(SnapshotOutcome::Skipped("missing"));
    };
    if !meta.is_file() {
        return Ok(SnapshotOutcome::Skipped("not_regular_file"));
    }
    if meta.len() > WAL_MAX_FILE_BYTES {
        return Ok(SnapshotOutcome::Skipped("too_large"));
    }
    let data = fs::read(target).map_err(|e| format!("read failed: {e}"))?;
    if data.len() as u64 > WAL_MAX_FILE_BYTES {
        return Ok(SnapshotOutcome::Skipped("too_large"));
    }
    if data.contains(&0) || std::str::from_utf8(&data).is_err() {
        return Ok(SnapshotOutcome::Skipped("binary"));
    }
    fs::create_dir_all(wal_dir).map_err(|e| format!("create wal dir failed: {e}"))?;
    let mut entries = list_entries(wal_dir);
    let next_seq = entries
        .iter()
        .filter_map(|e| e.id.parse::<u64>().ok())
        .max()
        .map_or(1, |m| m + 1);
    let id = format!("{next_seq:08}");
    atomic_write(&wal_dir.join(format!("{id}.bak")), &data)
        .map_err(|e| format!("write snapshot failed: {e}"))?;
    let entry = WalEntry {
        id,
        ts_ms: now_ms,
        path: target.to_string_lossy().into_owned(),
        bytes: data.len() as u64,
        sha256: sha_hex(&data),
    };
    entries.push(entry.clone());
    while entries.len() > WAL_SLOTS {
        let old = entries.remove(0);
        let _ = fs::remove_file(wal_dir.join(format!("{}.bak", old.id)));
    }
    write_index(wal_dir, &entries).map_err(|e| format!("write index failed: {e}"))?;
    Ok(SnapshotOutcome::Saved(entry))
}

/// Restore snapshot `id` over its original path (checksum verified). Returns the entry.
pub fn restore_entry(wal_dir: &Path, id: &str) -> Result<WalEntry, String> {
    let entry = list_entries(wal_dir)
        .into_iter()
        .find(|e| e.id == id)
        .ok_or_else(|| format!("unknown wal id '{id}'"))?;
    let data = fs::read(wal_dir.join(format!("{}.bak", entry.id)))
        .map_err(|e| format!("snapshot unreadable: {e}"))?;
    if sha_hex(&data) != entry.sha256 {
        return Err("snapshot checksum mismatch".to_string());
    }
    let dest = Path::new(&entry.path);
    if let Ok(m) = fs::symlink_metadata(dest) {
        if m.file_type().is_symlink() || m.is_dir() {
            return Err("refusing to restore over a symlink or directory".to_string());
        }
    }
    atomic_write(dest, &data).map_err(|e| format!("restore failed: {e}"))?;
    Ok(entry)
}

/// Extract the target file path from a `PreToolUse` payload (tool name + path argument).
pub fn extract_edit_target(payload: &Value) -> Option<(String, String)> {
    let tool = ["tool_name", "toolName", "tool"]
        .iter()
        .find_map(|k| payload.get(*k).and_then(Value::as_str))?
        .to_string();
    let args = ["tool_input", "toolInput", "args", "input"]
        .iter()
        .find_map(|k| payload.get(*k))?;
    let path = [
        "TargetFile",
        "target_file",
        "file_path",
        "filePath",
        "AbsolutePath",
        "path",
    ]
    .iter()
    .find_map(|k| args.get(*k).and_then(Value::as_str))?
    .to_string();
    Some((tool, path))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_list_restore_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let wal = tmp.path().join("wal");
        let f = tmp.path().join("demo-app").join("main.rs");
        fs::create_dir_all(f.parent().unwrap()).unwrap();
        fs::write(&f, "fn main() {}\n").unwrap();
        let SnapshotOutcome::Saved(e) = snapshot_before_edit(&wal, &f, 1).unwrap() else {
            panic!("expected saved");
        };
        fs::write(&f, "broken").unwrap();
        assert_eq!(list_entries(&wal).len(), 1);
        restore_entry(&wal, &e.id).unwrap();
        assert_eq!(fs::read_to_string(&f).unwrap(), "fn main() {}\n");
        assert!(restore_entry(&wal, "nope").is_err());
    }

    #[test]
    fn skips_secret_binary_large_missing_and_dirs() {
        let tmp = tempfile::tempdir().unwrap();
        let wal = tmp.path().join("wal");
        let skip = |p: &Path| match snapshot_before_edit(&wal, p, 1).unwrap() {
            SnapshotOutcome::Skipped(r) => r,
            _ => "saved",
        };
        let env = tmp.path().join(".env");
        fs::write(&env, "A=1").unwrap();
        assert_eq!(skip(&env), "secret_filename");
        let bin = tmp.path().join("a.dat");
        fs::write(&bin, [1u8, 0, 2]).unwrap();
        assert_eq!(skip(&bin), "binary");
        let big = tmp.path().join("big.txt");
        fs::write(&big, vec![b'a'; (WAL_MAX_FILE_BYTES + 1) as usize]).unwrap();
        assert_eq!(skip(&big), "too_large");
        assert_eq!(skip(&tmp.path().join("missing.txt")), "missing");
        assert_eq!(skip(tmp.path()), "not_regular_file");
        assert!(list_entries(&wal).is_empty());
    }

    #[test]
    fn circular_prune_keeps_newest_fifty() {
        let tmp = tempfile::tempdir().unwrap();
        let wal = tmp.path().join("wal");
        let f = tmp.path().join("x.txt");
        for i in 0..(WAL_SLOTS + 5) {
            fs::write(&f, format!("v{i}")).unwrap();
            snapshot_before_edit(&wal, &f, i as u64).unwrap();
        }
        let entries = list_entries(&wal);
        assert_eq!(entries.len(), WAL_SLOTS);
        assert_eq!(entries[0].id, "00000006");
        assert!(!wal.join("00000001.bak").exists());
        assert!(wal.join("00000055.bak").exists());
    }

    #[test]
    fn tool_and_payload_helpers() {
        assert!(is_file_modifying_tool("write_file"));
        assert!(is_file_modifying_tool("Edit"));
        assert!(!is_file_modifying_tool("read_file"));
        assert!(is_secret_filename(Path::new("/tmp/demo-app/id_rsa")));
        assert!(!is_secret_filename(Path::new("/tmp/demo-app/main.rs")));
        let v: Value = serde_json::from_str(
            r#"{"tool_name":"edit_file","tool_input":{"TargetFile":"/tmp/demo-app/main.rs"}}"#,
        )
        .unwrap();
        assert_eq!(
            extract_edit_target(&v),
            Some(("edit_file".into(), "/tmp/demo-app/main.rs".into()))
        );
    }
}
