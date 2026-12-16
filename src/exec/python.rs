//! Windows Python stdin scripts. Resolve executable names from this process,
//! never paths or commands from a previous client.
use rusqlite::{Connection, OpenFlags};
use serde_json::{json, Value};
use std::env;
use std::fs;
use std::io::{self, Read, Seek, Write};
use std::path::{Component, Path, PathBuf, Prefix};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const NAMES: [&str; 2] = ["python.exe", "python3.exe"];
const TRIGGER: &str = "winpythonstdin";
const RULE: &str = "python-stdin-v1";
const MODULE_RULE: &str = "python-modules-v1";
const MODULE_CANDIDATES: usize = 4;
// A cold Windows launch can take several seconds. All candidates share this
// ceiling and the caller's deadline, including time spent in earlier checks.
const MAX_DISCOVERY: Duration = Duration::from_secs(10);
const TTL: u64 = 3600;
const PROBE: &str = "import sys\n\nif sys.version_info[0] == 3:\n    sys.stdout.buffer.write('ap:三'.encode('utf-8'))\n";
const EXPECTED: &[u8] = "ap:三".as_bytes();

// Keep -I -S for discovery. Add only the conventional Windows installation
// directory, without evaluating .pth files, site hooks or project imports.
// Top-level names only: find_spec on a dotted name would import its parent.
const MODULE_PROBE: &str = r#"import importlib.util, os, sys
root = os.path.dirname(sys.executable)
if os.path.basename(root).lower() == 'scripts' and os.path.isfile(os.path.join(os.path.dirname(root), 'pyvenv.cfg')):
    root = os.path.dirname(root)
sys.path.append(os.path.join(root, 'Lib', 'site-packages'))
if sys.version_info[0] == 3 and all(importlib.util.find_spec(name) is not None for name in sys.argv[1:]):
    sys.stdout.buffer.write('ap:三'.encode('utf-8'))
"#;

fn module_names(raw: Option<&str>) -> Result<Vec<String>, (i32, &'static str)> {
    let Some(raw) = raw else {
        return Ok(Vec::new());
    };
    let error = (2, "[ap exec] Use 1 to 8 comma-separated top-level Python import names (ASCII identifiers, up to 64 characters each).");
    if raw.len() > 576 {
        return Err(error);
    }
    let mut names = Vec::new();
    for s in raw.split(',').map(str::trim) {
        if names.len() >= 8
            || s.is_empty()
            || s.len() > 64
            || s.as_bytes()[0].is_ascii_digit()
            || !s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
        {
            return Err(error);
        }
        names.push(s.to_owned());
    }
    names.sort_unstable();
    names.dedup();
    Ok(names)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Standard,
    Auto,
    Modules,
}

impl Mode {
    fn for_names(names: &[String]) -> Self {
        if names.is_empty() {
            Self::Auto
        } else {
            Self::Modules
        }
    }

    fn rule(self) -> &'static str {
        if self == Self::Modules {
            MODULE_RULE
        } else {
            RULE
        }
    }

    fn script(self) -> &'static str {
        if self == Self::Modules {
            MODULE_PROBE
        } else {
            PROBE
        }
    }
}

fn active_env() -> Option<PathBuf> {
    [("VIRTUAL_ENV", "Scripts"), ("CONDA_PREFIX", "")]
        .into_iter()
        .find_map(|(key, sub)| {
            env::var_os(key).filter(|v| !v.is_empty()).map(|v| {
                let mut dir = PathBuf::from(v);
                if !sub.is_empty() {
                    dir.push(sub);
                }
                dir
            })
        })
}

fn local_dir(path: &Path) -> bool {
    path.is_absolute()
        && matches!(path.components().next(), Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)))
        && !path
            .components()
            .any(|c| c.as_os_str().eq_ignore_ascii_case("WindowsApps"))
}

struct Candidate {
    name: &'static str,
    path: PathBuf,
    slot: usize,
}

impl Candidate {
    fn method(&self, mode: Mode) -> String {
        if mode == Mode::Modules {
            format!("{}:{}", self.slot, self.name)
        } else {
            self.name.to_owned()
        }
    }
}

// Ordinary calls keep first-match resolution. Only an explicit module request
// searches several installations with the same name, always within PATH.
fn candidates(mode: Mode) -> Vec<Candidate> {
    let active = active_env();
    let mut found: Vec<Candidate> = Vec::new();
    for dir in env::split_paths(&env::var_os("PATH").unwrap_or_default()) {
        if !local_dir(&dir)
            || active
                .as_ref()
                .is_some_and(|a| a != &dir && !a.as_os_str().eq_ignore_ascii_case(dir.as_os_str()))
        {
            continue;
        }
        for name in NAMES {
            let path = dir.join(name);
            if found.iter().any(|c| {
                c.name == name
                    && (mode != Mode::Modules
                        || c.path.as_os_str().eq_ignore_ascii_case(path.as_os_str()))
            }) {
                continue;
            }
            if path.is_file() {
                found.push(Candidate {
                    name,
                    path,
                    slot: found.len() + 1,
                });
                if (mode == Mode::Standard && name == NAMES[0])
                    || (mode != Mode::Modules && found.len() == NAMES.len())
                    || found.len() == MODULE_CANDIDATES
                {
                    return found;
                }
            }
        }
    }
    found
}

// Preserve the established python.exe route when available. The alias-only
// case needs no trial process and no history.
pub(super) fn standard() -> Command {
    let choices = candidates(Mode::Standard);
    if let [only] = choices.as_slice() {
        if only.name == "python3.exe" {
            return Command::new(&only.path);
        }
    }
    Command::new("python")
}

fn fingerprint(choices: &[Candidate], modules: &[String]) -> Option<String> {
    let mut hash = blake3::Hasher::new();
    let mut add = |bytes: &[u8]| {
        hash.update(&(bytes.len() as u64).to_le_bytes());
        hash.update(bytes);
    };
    let mode = Mode::for_names(modules);
    add(mode.rule().as_bytes());
    add(mode.script().as_bytes());
    for name in modules {
        add(name.as_bytes());
    }
    for key in ["VIRTUAL_ENV", "CONDA_PREFIX", "PYTHONHOME", "PYTHONPATH"] {
        add(env::var_os(key).unwrap_or_default().as_encoded_bytes());
    }
    for c in choices {
        add(c.path.as_os_str().as_encoded_bytes());
        add(c.path.canonicalize().ok()?.as_os_str().as_encoded_bytes());
        let meta = fs::metadata(&c.path).ok()?;
        if meta.len() > 8 * 1024 * 1024 {
            return None;
        }
        let (bytes, capped) = super::read_bounded_file(&c.path, meta.len());
        if capped || bytes.len() as u64 != meta.len() || bytes.is_empty() {
            return None;
        }
        add(&bytes);
        let dir = c.path.parent()?;
        for cfg in [dir.join("pyvenv.cfg"), dir.parent()?.join("pyvenv.cfg")] {
            if cfg.try_exists().ok()? {
                let (cfg, capped) = super::read_bounded_file(&cfg, 65536);
                if cfg.is_empty() || capped {
                    return None;
                }
                add(&cfg);
            } else {
                add(&[]);
            }
        }
    }
    Some(hash.finalize().to_hex().to_string())
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn vault() -> Option<PathBuf> {
    let path = crate::stats::stats_file_path(None).with_file_name("python-stdin.sqlite3");
    let parent = path.parent()?;
    (local_dir(parent) && !path.is_symlink() && !parent.is_symlink()).then_some(path)
}

// Keep one exact rule per mode in a separate recall vault. Fuzzy matches and free text
// must never influence a program choice. Missing or busy storage is a miss.
fn recall(key: &str, mode: Mode) -> Option<(String, String)> {
    let db = Connection::open_with_flags(vault()?, OpenFlags::SQLITE_OPEN_READ_ONLY).ok()?;
    db.busy_timeout(Duration::ZERO).ok()?;
    let raw: String = db.query_row(
        "SELECT evidence_ref FROM rules WHERE triggers=?1 AND rule=?2 AND status='active' AND length(evidence_ref)<256",
        [TRIGGER, mode.rule()], |r| r.get(0)
    ).ok()?;
    let record: Value = serde_json::from_str(&raw).ok()?;
    let age = now().checked_sub(record["checked"].as_u64()?)?;
    if age >= TTL || record["condition"] != key {
        return None;
    }
    Some((record["method"].as_str()?.to_owned(), raw))
}

// Invalidate only the evidence we actually used. Another client may have
// refreshed the rule while the caller's script was running.
fn retire(evidence: &str, mode: Mode) -> Option<()> {
    let db = Connection::open_with_flags(vault()?, OpenFlags::SQLITE_OPEN_READ_WRITE).ok()?;
    db.busy_timeout(Duration::ZERO).ok()?;
    db.execute(
        "UPDATE rules SET status='stale' WHERE triggers=?1 AND rule=?2 AND evidence_ref=?3",
        [TRIGGER, mode.rule(), evidence],
    )
    .ok()?;
    Some(())
}

fn remember(key: &str, method: &str, checked: u64, mode: Mode) -> Option<()> {
    let path = vault()?;
    let db = if path.try_exists().ok()? {
        Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE).ok()?
    } else {
        ap_recall::open_vault(&path).ok()?
    };
    db.busy_timeout(Duration::ZERO).ok()?;
    let record = json!({"method":method, "condition":key, "checked":checked});
    ap_recall::add_rule_iosm(
        &db,
        Path::new("."),
        TRIGGER,
        mode.rule(),
        "method",
        "",
        "",
        1.0,
        "",
        &record.to_string(),
        "",
        "",
    )
    .ok()?;
    Some(())
}

// Use a tiny, isolated stdin script and require exact output. A successful
// version command or a zero exit alone is insufficient. No caller input here.
fn probe(path: &Path, start: Instant, budget: Duration, modules: &[String]) -> io::Result<bool> {
    let mut out = tempfile::tempfile()?;
    let mut child = Command::new(path)
        .args(["-I", "-S", "-B", "-u", "-"])
        .args(modules)
        .stdin(Stdio::piped())
        .stdout(out.try_clone()?)
        .stderr(Stdio::null())
        .spawn()?;
    let _job = crate::win_job::WinJobGuard::attach(&child);
    let sent = child.stdin.take().is_some_and(|mut s| {
        s.write_all(Mode::for_names(modules).script().as_bytes())
            .is_ok()
    });
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if !sent || !status.success() || out.metadata()?.len() != EXPECTED.len() as u64 {
                    return Ok(false);
                }
                out.rewind()?;
                let mut buf = [0; EXPECTED.len()];
                out.read_exact(&mut buf)?;
                return Ok(buf == EXPECTED);
            }
            Ok(None) if start.elapsed() < budget => std::thread::sleep(Duration::from_millis(5)),
            _ => {
                drop(_job);
                let _ = child.kill();
                child.wait()?;
                return Err(io::ErrorKind::TimedOut.into());
            }
        }
    }
}

pub(super) struct Selection {
    choice: Candidate,
    key: Option<String>,
    cached: Option<String>,
    checked: u64,
    probes: usize,
    modules: Vec<String>,
}

impl Selection {
    pub(super) fn command(&self) -> Command {
        let mut cmd = Command::new(&self.choice.path);
        if !self.modules.is_empty() {
            // Stay out of the project and user import paths, as in discovery.
            cmd.args(["-I", "-X", "utf8"]);
        }
        cmd
    }

    pub(super) fn receipt(&self, successful: bool) -> Value {
        let mode = Mode::for_names(&self.modules);
        let stored = if let Some(evidence) = &self.cached {
            successful || retire(evidence, mode).is_none()
        } else {
            successful
                && self.key.as_deref().is_some_and(|k| {
                    fingerprint(&candidates(mode), &self.modules).as_deref() == Some(k)
                        && remember(k, &self.choice.method(mode), self.checked, mode).is_some()
                })
        };
        let mut result = json!({"method":self.choice.name, "source":if self.cached.is_some() {"recall"} else {"probe"},
            "probes":self.probes, "stored":stored});
        if mode == Mode::Modules {
            result["candidate"] = json!(self.choice.slot);
            result["modules_checked"] = json!(self.modules.len());
        }
        result
    }
}

pub(super) fn select(
    start: Instant,
    budget: Duration,
    requested: Option<&str>,
) -> Result<Selection, (i32, &'static str)> {
    let modules = module_names(requested)?;
    let budget = budget.min(MAX_DISCOVERY);
    let mode = Mode::for_names(&modules);
    let mut choices = candidates(mode);
    let key = fingerprint(&choices, &modules);
    let mut cached = key
        .as_deref()
        .and_then(|k| recall(k, mode))
        .and_then(|(method, evidence)| {
            let i = choices.iter().position(|c| c.method(mode) == method)?;
            // Try the remembered choice first. Keep PATH order for the rest.
            choices[..=i].rotate_right(1);
            Some(evidence)
        });
    let timeout = (
        124,
        "[ap exec] Python startup check timed out. Script was not run.",
    );
    let checked = now();
    let mut probes = 0;
    for choice in choices {
        if start.elapsed() >= budget {
            return Err(timeout);
        }
        // Installed modules can change without touching the interpreter or
        // pyvenv.cfg. A cached method is only a hint about which to check first.
        let evidence = cached.take();
        if evidence.is_none() || mode == Mode::Modules {
            probes += 1;
            let result = probe(&choice.path, start, budget, &modules);
            if start.elapsed() >= budget {
                return Err(timeout);
            }
            match result {
                Ok(true) => {}
                Err(e) if e.kind() == io::ErrorKind::TimedOut => return Err(timeout),
                _ => {
                    if let Some(ref old) = evidence {
                        let _ = retire(old, mode);
                    }
                    continue;
                }
            }
        }
        return Ok(Selection {
            choice,
            key,
            cached: evidence,
            checked,
            probes,
            modules,
        });
    }
    let msg = if mode == Mode::Modules && probes > 0 {
        "[ap exec] No eligible Python 3 exposed all requested modules. Check the import names and active environment. Script was not run."
    } else {
        "[ap exec] No verified Python 3 on local PATH in the active environment. Check activation or pass the interpreter via argv. Script was not run."
    };
    Err((127, msg))
}
