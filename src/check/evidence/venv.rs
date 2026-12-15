//! Bind a Windows project-local Python selection to the code of pinned wheels.
//! Only read declared artifacts. Never start Python or recurse through an environment.
use super::{feed, linked};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

const MAX_FILES: usize = 512;
const MAX_BYTES: usize = 16 * 1024 * 1024;
const MAX_MANIFEST: usize = 128 * 1024;

fn plain(path: &Path, directory: bool) -> Option<()> {
    let m = path.symlink_metadata().ok()?;
    (!linked(&m) && if directory { m.is_dir() } else { m.is_file() }).then_some(())
}

fn bytes(path: &Path, limit: usize) -> Option<Vec<u8>> {
    plain(path, false)?;
    let mut data = Vec::new();
    fs::File::open(path)
        .ok()?
        .take(limit as u64 + 1)
        .read_to_end(&mut data)
        .ok()?;
    (data.len() <= limit).then_some(data)
}

fn text(path: &Path) -> Option<String> {
    String::from_utf8(bytes(path, MAX_MANIFEST)?).ok()
}

// Restrict RECORD entries to literal module paths under the declared distribution.
fn segment(s: &str) -> bool {
    let base = s.split('.').next().unwrap_or_default().to_ascii_uppercase();
    !s.is_empty()
        && s.len() <= 160
        && !s.starts_with('.')
        && !s.ends_with('.')
        && !matches!(base.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        && !(base.len() == 4
            && (base.starts_with("COM") || base.starts_with("LPT"))
            && base.as_bytes()[3].is_ascii_digit())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}

fn code(site: &Path, name: &str, item: &str) -> Option<PathBuf> {
    if item.len() > 512 || item.split('/').count() > 12 || !item.split('/').all(segment) {
        return None;
    }
    let (first, _) = item.split_once('/').unwrap_or((item, ""));
    if first != name && item != format!("{name}.py") {
        return None;
    }
    let mut path = site.to_owned();
    let mut parts = item.split('/').peekable();
    while let Some(part) = parts.next() {
        path.push(part);
        if parts.peek().is_some() {
            plain(&path, true)?;
        }
    }
    Some(path)
}

fn pin(line: &str) -> Option<(String, &str)> {
    let (package, version) = line.split_once("==")?;
    let name = package.trim().replace(['-', '.'], "_").to_ascii_lowercase();
    let version = version.trim();
    if !segment(&name)
        || !version
            .split('.')
            .all(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        || version.len() > 48
    {
        return None;
    }
    Some((name, version))
}

// Check names in the direct parents of listed modules. Do not visit unknown
// directories, follow aliases or read code outside the installation manifest.
fn complete(site: &Path, listed: &BTreeSet<PathBuf>) -> Option<()> {
    let mut parents = BTreeSet::new();
    let mut left = MAX_FILES;
    for path in listed {
        let parent = path.parent()?;
        if !parent.starts_with(site) {
            return None;
        }
        if !parents.insert(parent) {
            continue;
        }
        for entry in fs::read_dir(parent).ok()? {
            left = left.checked_sub(1)?;
            let entry = entry.ok()?;
            if entry.file_name() == "__pycache__" {
                plain(&entry.path(), true)?;
                continue;
            }
            if !listed.contains(&entry.path()) {
                return None;
            }
        }
    }
    Some(())
}

fn digest(project: &Path, root: &Path) -> Option<blake3::Hash> {
    plain(root, true)?;
    plain(&root.join("Scripts"), true)?;
    let cfg = text(&root.join("pyvenv.cfg"))?;
    let mut settings = cfg
        .lines()
        .filter_map(|s| s.split_once('='))
        .filter(|(k, _)| {
            k.trim()
                .eq_ignore_ascii_case("include-system-site-packages")
        });
    if !settings.next()?.1.trim().eq_ignore_ascii_case("false")
        || settings.next().is_some()
        || ["PYTHONHOME", "PYTHONPATH"]
            .iter()
            .any(|k| std::env::var_os(k).is_some_and(|v| !v.is_empty()))
    {
        return None;
    }
    let lib = root.join("Lib");
    plain(&lib, true)?;
    let site = lib.join("site-packages");
    plain(&site, true)?;
    installed_code(project, &site)
}

fn installed_code(project: &Path, site: &Path) -> Option<blake3::Hash> {
    let mut h = blake3::Hasher::new_derive_key("ap.check.windows.venv.v1");
    let requirements = project.join("requirements.txt");
    if !requirements.try_exists().ok()? {
        // A fresh environment without packages is valid too.
        return fs::read_dir(site)
            .ok()?
            .next()
            .is_none()
            .then(|| h.finalize());
    }
    let spec = text(&requirements)?;
    let mut remaining = MAX_BYTES;
    let mut entries = MAX_FILES;
    let mut listed = BTreeSet::new();
    let mut pins = BTreeMap::new();
    for line in spec.lines() {
        let line = line.split('#').next()?.trim();
        if line.is_empty() {
            continue;
        }
        let (name, version) = pin(line)?;
        if pins.len() >= 32 || pins.insert(name, version).is_some() {
            return None;
        }
    }
    for (name, version) in &pins {
        let info = format!("{name}-{version}.dist-info");
        let dist = site.join(&info);
        plain(&dist, true)?;
        listed.insert(dist.clone());
        let metadata = text(&dist.join("METADATA"))?;
        let record = text(&dist.join("RECORD"))?;
        let mut identity = metadata
            .lines()
            .take_while(|s| !s.is_empty())
            .filter_map(|s| s.split_once(':'));
        let package = identity
            .clone()
            .find(|(k, _)| k.eq_ignore_ascii_case("Name"))?
            .1;
        let installed = identity.find(|(k, _)| k.eq_ignore_ascii_case("Version"))?.1;
        if !package
            .trim()
            .replace(['-', '.'], "_")
            .eq_ignore_ascii_case(name)
            || installed.trim() != *version
        {
            return None;
        }
        feed(&mut h, info.as_bytes());
        feed(&mut h, metadata.as_bytes());
        feed(&mut h, record.as_bytes());
        let mut found = false;
        for row in record.lines() {
            entries = entries.checked_sub(1)?;
            let (item, details) = row.split_once(',')?;
            let (_, size) = details.split_once(',')?;
            if item.starts_with(&format!("{info}/")) || item.ends_with(".pyc") {
                continue;
            }
            if !item.ends_with(".py") && !item.ends_with(".pyd") && !item.ends_with(".dll") {
                return None;
            }
            let path = code(site, name, item)?;
            for ancestor in path.ancestors().take_while(|p| *p != site) {
                if !listed.insert(ancestor.to_owned()) {
                    if ancestor == path {
                        return None;
                    }
                    break;
                }
            }
            let content = bytes(&path, remaining)?;
            if !size.is_empty() && size.parse::<usize>().ok()? != content.len() {
                return None;
            }
            remaining = remaining.checked_sub(content.len())?;
            feed(&mut h, item.as_bytes());
            feed(&mut h, &content);
            found |= item == format!("{name}/__init__.py") || item == format!("{name}.py");
        }
        if !found {
            return None;
        }
    }
    complete(site, &listed)?;
    (!pins.is_empty()).then(|| h.finalize())
}

/// Preserve the explicit run and its diagnostics if the dependency set is unknown.
/// In that case it cannot seed a subsequent selection.
pub(super) fn bind(project: &Path, exe: &Path, h: &mut blake3::Hasher) -> bool {
    let named = |p: &Path, n: &str| p.file_name().is_some_and(|s| s.eq_ignore_ascii_case(n));
    let Some(scripts) = exe.parent().filter(|p| named(p, "Scripts")) else {
        return true;
    };
    let Some(root) = scripts
        .parent()
        .filter(|p| named(p, ".venv") || named(p, "venv"))
    else {
        return true;
    };
    let proof = root
        .parent()
        .and_then(|p| p.canonicalize().ok())
        .filter(|p| p == project)
        .and_then(|_| digest(project, root));
    feed(h, b"windows-local-venv.v1");
    match proof {
        Some(hash) => {
            feed(h, hash.as_bytes());
            true
        }
        None => {
            feed(h, b"unconfirmed");
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_manifest_different_installed_contents() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let site = root.join("site-packages");
        let dist = site.join("metrics-1.0.dist-info");
        let module = site.join("metrics");
        let state = || installed_code(root, &site);
        fs::create_dir(&site).unwrap();
        assert!(state().is_some());
        fs::create_dir(&module).unwrap();
        assert!(state().is_none());
        fs::write(root.join("requirements.txt"), "metrics==1.0\n").unwrap();
        fs::create_dir(&dist).unwrap();
        fs::write(dist.join("METADATA"), "Name: metrics\nVersion: 1.0\n").unwrap();
        fs::write(module.join("__init__.py"), "from .ops import n\n").unwrap();
        let code = module.join("ops.py");
        fs::write(&code, "n=7\n").unwrap();
        assert!(state().is_none());
        fs::write(
            dist.join("RECORD"),
            "metrics/__init__.py,,\nmetrics/ops.py,,4\n",
        )
        .unwrap();
        let initial = state().unwrap();
        fs::write(&code, "n=8\n").unwrap();
        assert_ne!(state().unwrap(), initial);
        fs::write(&code, "n=7\n").unwrap();
        assert_eq!(state().unwrap(), initial);
        fs::write(module.join("other.py"), "").unwrap();
        assert!(state().is_none());
    }

    #[test]
    fn require_exact_pins() {
        assert_eq!(
            pin("ribbon-stats==1.7"),
            Some(("ribbon_stats".into(), "1.7"))
        );
        for s in [
            "ribbon",
            "x>=1",
            "x==1.*",
            "-e .",
            "../pkg==2",
            "foo==4; extra",
        ] {
            assert!(pin(s).is_none());
        }
    }

    #[test]
    fn reject_unrelated_record_targets() {
        let site = tempfile::tempdir().unwrap();
        for p in [
            "other.py",
            "../unknown.py",
            "lib/../x.py",
            r"lib\file.py",
            "/a.py",
            "lib/file:stream.py",
            "lib/NUL.py",
        ] {
            assert!(code(site.path(), "lib", p).is_none());
        }
        assert_eq!(
            code(site.path(), "lib", "lib.py"),
            Some(site.path().join("lib.py"))
        );
    }
}
