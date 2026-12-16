use super::{resume, Record, Result, MAX_OUTPUT};
#[cfg(windows)]
mod venv;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use std::{
    env, fs,
    path::{Component, Path, PathBuf},
};

pub(super) fn hash(parts: &[&[u8]]) -> String {
    let mut h = blake3::Hasher::new();
    for part in parts {
        feed(&mut h, part);
    }
    h.finalize().to_hex().to_string()
}
fn feed(h: &mut blake3::Hasher, bytes: &[u8]) {
    h.update(&(bytes.len() as u64).to_le_bytes());
    h.update(bytes);
}

pub(super) struct Store {
    conn: Connection,
    pub project: String,
}
impl Store {
    pub fn open(cwd: &Path, read: bool) -> Result<Self> {
        let project = resume::project(cwd)?;
        let home = env::var_os("AP_CHECK_HOME")
            .map(PathBuf::from)
            .or_else(|| env::var_os("AP_HOME").map(|s| PathBuf::from(s).join("checks")))
            .or_else(|| {
                env::var_os(if cfg!(windows) {
                    "LOCALAPPDATA"
                } else {
                    "HOME"
                })
                .map(|p| PathBuf::from(p).join(".agent-primitives/checks"))
            })
            .ok_or("Set AP_CHECK_HOME to a private directory outside the project")?;
        if !home.is_absolute() {
            return Err("Check storage must be absolute".into());
        }
        for dir in home.ancestors() {
            if dir.exists() {
                if dir
                    .canonicalize()
                    .map_err(|e| e.to_string())?
                    .starts_with(cwd)
                {
                    return Err("Keep check storage outside the project".into());
                }
                break;
            }
        }
        let file = home.join(format!("{project}.sqlite3"));
        if read && !file.is_file() {
            return Err("No check recorded in this directory".into());
        }
        if !read {
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder
                .recursive(true)
                .create(&home)
                .map_err(|e| e.to_string())?;
        }
        if file
            .symlink_metadata()
            .is_ok_and(|m| !m.is_file() || linked(&m))
        {
            return Err("Check store must be a regular file".into());
        }
        let mode = if read {
            OpenFlags::SQLITE_OPEN_READ_ONLY
        } else {
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE
        };
        let conn = Connection::open_with_flags(file, mode).map_err(|e| e.to_string())?;
        Ok(Self { conn, project })
    }
    // Reserve last before launch. A killed or concurrent run cannot republish an older pass.
    pub fn begin(&self) -> Result<(String, bool)> {
        self.conn.execute_batch("CREATE TABLE IF NOT EXISTS receipt(slot INTEGER PRIMARY KEY, id TEXT, meta BLOB, raw BLOB, digest TEXT);").map_err(|e|e.to_string())?;
        // Only the interval between begin and save needs a fallback. Repeated
        // incomplete starts keep the same last completed evidence in slot 2.
        let tx = self
            .conn
            .unchecked_transaction()
            .map_err(|e| e.to_string())?;
        let moved = tx
            .execute(
                "UPDATE OR REPLACE receipt SET slot=2 WHERE slot=1
             AND meta IS NOT NULL AND raw IS NOT NULL AND digest IS NOT NULL",
                [],
            )
            .map_err(|e| e.to_string())?;
        let id = tx.query_row(
            "INSERT OR REPLACE INTO receipt(slot,id) VALUES (1,lower(hex(randomblob(16)))) RETURNING id",
            [], |r|r.get(0),
        ).map_err(|e|e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        // A second pending start may still see slot 2, but must not inherit it.
        Ok((id, moved == 1))
    }
    pub fn save(&self, r: &Record, raw: &[u8]) -> Result<()> {
        #[derive(serde::Serialize)]
        struct Stored<'a> {
            #[serde(flatten)]
            record: &'a Record,
            older_methods_v1: &'a [super::reuse::Summary],
        }
        let extra = (!r.older_methods_v1.is_empty())
            .then(|| {
                serde_json::to_vec(&Stored {
                    record: r,
                    older_methods_v1: &r.older_methods_v1,
                })
            })
            .and_then(|b| b.ok())
            .filter(|b| b.len() <= 1048576);
        let meta = match extra {
            Some(bytes) => bytes,
            None => serde_json::to_vec(r).map_err(|e| e.to_string())?,
        };
        let tx = self
            .conn
            .unchecked_transaction()
            .map_err(|e| e.to_string())?;
        let changed = tx
            .execute(
                "UPDATE receipt SET meta=?1,raw=?2,digest=?3 WHERE slot=1 AND id=?4",
                params![meta, raw, hash(&[&meta, raw]), r.id],
            )
            .map_err(|e| e.to_string())?;
        if changed != 1 {
            return Err("A newer check started. This run did not replace it".into());
        }
        tx.execute("DELETE FROM receipt WHERE slot=2", [])
            .map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())
    }
    pub fn read(&self) -> Result<(Record, Vec<u8>, bool)> {
        self.read_limited(MAX_OUTPUT)
    }
    pub fn read_limited(&self, limit: u64) -> Result<(Record, Vec<u8>, bool)> {
        // A damaged completed row must never cause a fallback.
        let (id, meta, raw, digest, pending) = self
            .conn
            .query_row(
                "SELECT id, meta, raw, digest, slot=2 FROM receipt
             WHERE slot=(SELECT CASE WHEN meta IS NULL AND raw IS NULL AND digest IS NULL
                                     THEN 2 ELSE 1 END FROM receipt WHERE slot=1)
               AND length(meta)<=1048576 AND length(raw)<=?1",
                [limit as i64],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, Vec<u8>>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, bool>(4)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| e.to_string())?
            .ok_or("Check unavailable, incomplete or still running")?;
        if hash(&[&meta, &raw]) != digest {
            return Err("Evidence changed or damaged".into());
        }
        let r: Record = serde_json::from_slice(&meta).map_err(|e| e.to_string())?;
        if r.version != 2 || r.project != self.project || r.id != id {
            return Err("Receipt identity mismatch".into());
        }
        Ok((r, raw, pending))
    }

    pub fn still_latest(&self, id: &str) -> Result<bool> {
        self.conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM receipt WHERE slot=1 AND id=?1 AND digest IS NOT NULL)",
            [id], |r|r.get(0),
        ).map_err(|e|e.to_string())
    }
}

pub(super) const MISSING_PROGRAM: &str = "Program not found. Supply its executable path";

pub(super) fn resolve(cwd: &Path, name: &str) -> Result<PathBuf> {
    if name.is_empty() {
        return Err("Missing test program".into());
    }
    let mut choices = Vec::new();
    if Path::new(name).components().count() > 1 {
        choices.push(cwd.join(name));
    } else if let Some(path) = env::var_os("PATH") {
        choices.extend(
            env::split_paths(&path)
                .filter(|p| p.is_absolute())
                .map(|p| p.join(name)),
        );
    }
    for mut p in choices {
        if cfg!(windows) && p.extension().is_none() {
            p.set_extension("exe");
        }
        if p.is_file() {
            if cfg!(windows) && !p.extension().is_some_and(|x| x.eq_ignore_ascii_case("exe")) {
                return Err("Supply a native executable, not a shell script".into());
            }
            return Ok(p);
        }
    }
    Err(MISSING_PROGRAM.into())
}

pub(super) fn linked(m: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if m.file_attributes() & 0x400 != 0 {
            return true;
        }
    }
    m.is_symlink()
}
fn relevant(p: &Path) -> bool {
    let name = p
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_ascii_lowercase();
    matches!(
        name.as_str(),
        "pytest.ini"
            | "rust-toolchain"
            | "setup.cfg"
            | "pipfile"
            | "package.json"
            | "package-lock.json"
            | "pnpm-lock.yaml"
            | "tsconfig.json"
            | "go.mod"
            | "go.sum"
            | "conftest.py"
    ) || (name.starts_with("requirements") && name.ends_with(".txt"))
        || matches!(
            p.extension()
                .unwrap_or_default()
                .to_string_lossy()
                .to_ascii_lowercase()
                .as_str(),
            "py" | "pyi"
                | "toml"
                | "lock"
                | "js"
                | "mjs"
                | "cjs"
                | "jsx"
                | "ts"
                | "tsx"
                | "mts"
                | "cts"
                | "rs"
                | "go"
        )
}
fn collect(root: &Path, files: &mut Vec<PathBuf>, depth: usize, visited: &mut usize) -> Result<()> {
    if depth > 24 {
        return Err("Input tree too deep".into());
    }
    for entry in fs::read_dir(root).map_err(|_| "Cannot inspect project inputs")? {
        *visited += 1;
        if *visited > 12000 {
            return Err("Project scan exceeds 12000 entries".into());
        }
        let p = entry.map_err(|e| e.to_string())?.path();
        let m = p.symlink_metadata().map_err(|e| e.to_string())?;
        if m.is_dir()
            && matches!(
                p.file_name().unwrap_or_default().to_string_lossy().as_ref(),
                ".git"
                    | ".hg"
                    | ".venv"
                    | "venv"
                    | ".tox"
                    | ".pytest_cache"
                    | "__pycache__"
                    | "node_modules"
                    | "target"
                    | ".mypy_cache"
                    | ".ruff_cache"
            )
        {
            continue;
        }
        if linked(&m) {
            return Err("Linked project input cannot be verified".into());
        }
        if m.is_dir() {
            collect(&p, files, depth + 1, visited)?;
        } else if m.is_file() && relevant(&p) {
            files.push(p);
        }
    }
    Ok(())
}

pub(super) struct Snapshot {
    pub hash: String,
    pub groups: resume::Groups,
    pub reusable: bool,
    pub count: usize,
}

// Check a small, known marker inside ignored dependency trees. Do not walk
// installed packages or follow links outside the project.
fn marker(cwd: &Path, folder: &str, file: &str, files: &mut Vec<PathBuf>) -> Result<()> {
    let mut p = cwd.to_owned();
    for part in [folder, file] {
        p.push(part);
        let meta = match p.symlink_metadata() {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(_) => return Err("Unreadable runtime marker".into()),
        };
        if linked(&meta) || (part == folder && !meta.is_dir()) || (part == file && !meta.is_file())
        {
            return Err("Unverifiable runtime marker".into());
        }
    }
    files.push(p);
    Ok(())
}
pub(super) fn snapshot(cwd: &Path, program: &str, watch: &[PathBuf]) -> Result<Snapshot> {
    if cwd.parent().is_none()
        || ["USERPROFILE", "HOME"]
            .iter()
            .filter_map(env::var_os)
            .filter_map(|p| fs::canonicalize(p).ok())
            .any(|home| home == cwd)
    {
        return Err("Use a specific project directory".into());
    }
    let mut h = blake3::Hasher::new();
    let exe = resolve(cwd, program)?;
    feed(&mut h, exe.as_os_str().as_encoded_bytes());
    let meta = exe.metadata().map_err(|e| e.to_string())?;
    if meta.len() > 256 * 1024 * 1024 {
        return Err("Executable too large to verify".into());
    }
    std::io::copy(
        &mut fs::File::open(&exe).map_err(|e| e.to_string())?,
        &mut h,
    )
    .map_err(|e| e.to_string())?;
    for key in [
        "VIRTUAL_ENV",
        "CONDA_PREFIX",
        "PYTHONHOME",
        "PYTHONPATH",
        "PYTEST_ADDOPTS",
        "PYTEST_PLUGINS",
        "NODE_OPTIONS",
        "NODE_PATH",
    ] {
        let val = env::var_os(key);
        feed(&mut h, &[val.is_some() as u8]);
        feed(&mut h, val.unwrap_or_default().as_encoded_bytes());
    }
    if Path::new(program)
        .file_stem()
        .and_then(|s| s.to_str())
        .is_some_and(|s| s.eq_ignore_ascii_case("cargo"))
    {
        for key in [
            "RUSTUP_TOOLCHAIN",
            "RUSTC",
            "RUSTC_WRAPPER",
            "RUSTFLAGS",
            "CARGO_ENCODED_RUSTFLAGS",
            "CARGO_BUILD_TARGET",
            "RUST_TEST_THREADS",
        ] {
            let val = env::var_os(key);
            feed(&mut h, &[val.is_some() as u8]);
            feed(&mut h, val.unwrap_or_default().as_encoded_bytes());
        }
    }
    let stem = exe
        .file_stem()
        .unwrap_or_default()
        .to_string_lossy()
        .to_ascii_lowercase();
    let python = stem.starts_with("python") || matches!(stem.as_str(), "py" | "pytest" | "py.test");
    #[cfg(windows)]
    let reusable = !python || venv::bind(cwd, &exe, &mut h);
    #[cfg(not(windows))]
    let reusable = true;
    if python {
        // Receipts predating these interpreter checks cannot establish
        // whether assertions were active or warnings could fail a test.
        feed(&mut h, b"ap.check.python.policy.v1");
        for key in [
            "PYTHONOPTIMIZE",
            "PYTHONWARNINGS",
            "PYTEST_DISABLE_PLUGIN_AUTOLOAD",
            "PYTHONNOUSERSITE",
            "PYTHONUSERBASE",
            "PYTHONSAFEPATH",
        ] {
            if let Some(value) = env::var_os(key) {
                feed(&mut h, key.as_bytes());
                feed(&mut h, value.as_encoded_bytes());
            }
        }
    } else if stem == "node" {
        if let Some(value) = env::var_os("NODE_ENV") {
            feed(&mut h, b"NODE_ENV");
            feed(&mut h, value.as_encoded_bytes());
        }
    }
    project_snapshot(
        cwd,
        watch,
        python,
        stem == "node",
        h.finalize().to_hex().to_string(),
        reusable,
    )
}

// A missing interpreter stops snapshot before it visits any inputs. Check
// those inputs once, without resolving a replacement or running a program.
pub(super) fn unchanged_python_files(cwd: &Path, record: &Record, groups: &resume::Groups) -> bool {
    project_snapshot(
        cwd,
        &record.watch,
        true,
        false,
        groups.environment.clone(),
        false,
    )
    .is_ok_and(|s| {
        record.files == s.count && *groups == s.groups && record.inputs.as_ref() == Some(&s.hash)
    })
}

fn project_snapshot(
    cwd: &Path,
    watch: &[PathBuf],
    python: bool,
    node: bool,
    environment: String,
    reusable: bool,
) -> Result<Snapshot> {
    let mut files = Vec::new();
    collect(cwd, &mut files, 0, &mut 0)?;
    if python {
        for name in [".venv", "venv"] {
            marker(cwd, name, "pyvenv.cfg", &mut files)?;
        }
    } else if node {
        marker(cwd, "node_modules", ".package-lock.json", &mut files)?;
    }
    for path in watch {
        if !path
            .components()
            .all(|c| matches!(c, Component::Normal(_) | Component::CurDir))
        {
            return Err("Watch a regular project-relative file".into());
        }
        let mut p = cwd.to_path_buf();
        for part in path.components() {
            p.push(part);
            if linked(&p.symlink_metadata().map_err(|_| "Watched input missing")?) {
                return Err("Linked watch path".into());
            }
        }
        if !p.is_file() {
            return Err("Watched input is not a file".into());
        }
        files.push(p);
    }
    files.sort();
    files.dedup();
    if files.is_empty() {
        return Err("No recognized input files. Add --watch FILE".into());
    }
    let mut budget = 64 * 1024 * 1024u64;
    let mut source = blake3::Hasher::new();
    let mut tests = blake3::Hasher::new();
    let mut watched = blake3::Hasher::new();
    let pinned = watch
        .iter()
        .map(|p| cwd.join(p))
        .collect::<std::collections::BTreeSet<_>>();
    for path in &files {
        let size = path.metadata().map_err(|e| e.to_string())?.len();
        budget = budget
            .checked_sub(size)
            .ok_or("Project inputs exceed 64 MiB")?;
        let relative = path
            .strip_prefix(cwd)
            .map_err(|_| "Invalid input location")?;
        let group = if pinned.contains(path) {
            &mut watched
        } else if resume::test_path(relative) {
            &mut tests
        } else {
            &mut source
        };
        feed(group, relative.as_os_str().as_encoded_bytes());
        feed(group, &size.to_le_bytes());
        let n = std::io::copy(
            &mut fs::File::open(path).map_err(|_| "Unreadable input")?,
            group,
        )
        .map_err(|e| e.to_string())?;
        if n != size {
            return Err("Input changed while hashing".into());
        }
    }
    let groups = resume::Groups {
        source: source.finalize().to_hex().to_string(),
        tests: tests.finalize().to_hex().to_string(),
        watched: watched.finalize().to_hex().to_string(),
        environment,
    };
    let hash = hash(&[
        groups.source.as_bytes(),
        groups.tests.as_bytes(),
        groups.watched.as_bytes(),
        groups.environment.as_bytes(),
    ]);
    Ok(Snapshot {
        hash,
        groups,
        reusable,
        count: files.len(),
    })
}
