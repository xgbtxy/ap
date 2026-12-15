//! Read-only decisions for a previous check. No command execution or test discovery.
use super::{Record, Result, TTL};
use serde::{Deserialize, Serialize};
use std::path::Path;

/// Canonical paths alone collide when a checkout is replaced in the same directory slot.
pub(super) fn project(root: &Path) -> Result<String> {
    let mut h = blake3::Hasher::new_derive_key("ap.check.project.v2");
    h.update(&directory_id(root).map_err(|_| "Cannot establish project directory identity")?);
    h.update(root.as_os_str().as_encoded_bytes());
    Ok(h.finalize().to_hex().to_string())
}

#[cfg(windows)]
fn directory_id(root: &Path) -> std::io::Result<[u8; 24]> {
    use std::ffi::c_void;
    use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
    #[repr(C)]
    #[derive(Default)]
    struct FileIdInfo {
        volume: u64,
        file: [u8; 16],
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GetFileInformationByHandleEx(
            file: *mut c_void,
            class: i32,
            info: *mut c_void,
            size: u32,
        ) -> i32;
    }
    const FILE_READ_ATTRIBUTES: u32 = 0x80;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_ID_INFO: i32 = 18;
    let dir = std::fs::OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(root)?;
    let mut id = FileIdInfo::default();
    // SAFETY: dir owns the live handle, id is a writable, aligned FILE_ID_INFO.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            dir.as_raw_handle(),
            FILE_ID_INFO,
            std::ptr::addr_of_mut!(id).cast(),
            std::mem::size_of::<FileIdInfo>() as u32,
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    if id.file == [0; 16] {
        return Err(std::io::ErrorKind::Unsupported.into());
    }
    let mut out = [0; 24];
    out[..8].copy_from_slice(&id.volume.to_le_bytes());
    out[8..].copy_from_slice(&id.file);
    Ok(out)
}

#[cfg(unix)]
fn directory_id(root: &Path) -> std::io::Result<[u8; 16]> {
    use std::os::unix::fs::MetadataExt;
    let meta = root.metadata()?;
    let mut out = [0; 16];
    out[..8].copy_from_slice(&meta.dev().to_le_bytes());
    out[8..].copy_from_slice(&meta.ino().to_le_bytes());
    Ok(out)
}

#[cfg(not(any(windows, unix)))]
fn directory_id(_: &Path) -> std::io::Result<[u8; 0]> {
    Err(std::io::ErrorKind::Unsupported.into())
}

/// The labels are hints. An unrecognized test name is still hashed as a project input.
pub(super) fn test_path(relative: &Path) -> bool {
    let name = relative
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_ascii_lowercase();
    name.starts_with("test_")
        || name.starts_with("test.")
        || name.contains("_test.")
        || name.contains(".test.")
        || name.contains(".spec.")
        || name == "conftest.py"
        || relative.iter().any(|part| {
            ["test", "tests", "__tests__", "spec"]
                .iter()
                .any(|s| part.eq_ignore_ascii_case(s))
        })
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
pub(super) struct Groups {
    pub source: String,
    pub tests: String,
    pub watched: String,
    pub environment: String,
}

impl Groups {
    pub fn changed(&self, new: &Self) -> Option<String> {
        let mut labels = Vec::new();
        if self.source != new.source {
            labels.push("source/config");
        }
        if self.tests != new.tests {
            labels.push("tests");
        }
        if self.watched != new.watched {
            labels.push("watched files");
        }
        if self.environment != new.environment {
            labels.push("runner/environment");
        }
        (!labels.is_empty()).then(|| format!("{} changed", labels.join(", ")))
    }
}

/// Bind argv, declared suite, expected count and explicit watches across invocations.
pub(super) fn scope_id(record: &Record) -> String {
    let mut hash = blake3::Hasher::new_derive_key("ap.check.scope.v2");
    let mut field = |bytes: &[u8]| {
        hash.update(&(bytes.len() as u64).to_le_bytes());
        hash.update(bytes);
    };
    field(record.command_hash.as_bytes());
    field(record.scope.as_bytes());
    // --expect has a minimum of 1.
    field(&record.expected.unwrap_or(0).to_le_bytes());
    field(&[record.file_tests as u8]);
    field(&(record.required_tests.len() as u64).to_le_bytes());
    for name in &record.required_tests {
        field(name.as_bytes());
    }
    for path in &record.watch {
        field(path.as_os_str().as_encoded_bytes());
    }
    hash.finalize().to_hex().to_string()
}

pub(super) fn expired(start: u64, end: u64, now: u64) -> bool {
    start.checked_add(TTL) != Some(end) || now < start || now >= end
}

pub(super) enum Freshness {
    Current,
    Environment(String),
    Stale(String),
}

impl Freshness {
    pub fn reason(self) -> Option<String> {
        match self {
            Self::Current => None,
            Self::Environment(reason) | Self::Stale(reason) => Some(reason),
        }
    }
}

pub(super) fn stale(
    record: &Record,
    pending: bool,
    root: &Path,
    explain: bool,
) -> Result<Freshness> {
    use Freshness::{Current, Environment, Stale};
    if pending {
        return Ok(Stale(
            "Newer check incomplete. Showing previous evidence only.".into(),
        ));
    }
    let expired_now = || super::now().map(|t| expired(record.timestamp, record.expires_at, t));
    if expired_now()? {
        return Ok(Stale("expired".into()));
    }
    let Some(groups) = &record.tracked else {
        if record.inputs.is_none() && record.outcome.status == "unknown" {
            return Ok(Current);
        }
        return Ok(Stale("Original inputs unconfirmed".into()));
    };
    let current = match super::snapshot(root, &record.program, &record.watch) {
        Ok(s) => s,
        Err(reason) => {
            if explain
                && record.program == "python"
                && reason == super::evidence::MISSING_PROGRAM
                && super::evidence::unchanged_python_files(root, record, groups)
                && !expired_now()?
            {
                return Ok(Environment(reason));
            }
            return Ok(Stale(reason));
        }
    };
    if expired_now()? {
        return Ok(Stale("expired".into()));
    }
    if let Some(reason) = groups.changed(&current.groups) {
        if explain
            && current.reusable
            && record.files == current.count
            && record.inputs.is_some()
            && groups.source == current.groups.source
            && groups.tests == current.groups.tests
            && groups.watched == current.groups.watched
        {
            return Ok(Environment(reason));
        }
        return Ok(Stale(reason));
    }
    if record.inputs.as_ref() != Some(&current.hash) || record.files != current.count {
        return Ok(Stale("Input manifest changed".into()));
    }
    Ok(Current)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deadline_and_clock_rollback_are_exclusive() {
        let end = 4 + TTL;
        for t in [3, end, end + 1] {
            assert!(expired(4, end, t));
        }
        for t in [4, end - 1] {
            assert!(!expired(4, end, t));
        }
        assert!(expired(4, end + 10, 5));
        assert!(expired(u64::MAX, u64::MAX, 9));
    }

    #[test]
    fn path_labels_are_relative() {
        for p in [
            "tests/a.py",
            "nested/test_value.py",
            "v.test.js",
            "src/v_test.go",
            "x.spec.ts",
        ] {
            assert!(test_path(Path::new(p)));
        }
        assert!(!test_path(Path::new("latest/pkg.py")));
    }
}
