//! A check belongs to one working directory. Reading a receipt never starts a process.
mod evidence;
mod failure;
mod report;
mod resume;
mod reuse;

pub(crate) use failure::failure_target;
pub(crate) use reuse::prior_passes;

use crate::win_job::WinJobGuard;
use evidence::{snapshot, Store};
use serde::{Deserialize, Serialize};
use std::io::{self, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

type Result<T> = std::result::Result<T, String>;
const MAX_OUTPUT: u64 = 16 * 1024 * 1024;
const TTL: u64 = 3600;

#[derive(Debug, clap::Args)]
#[command(
    after_help = "Examples:\n  ap check -- python -m unittest test_cart.Cart.test_total\n  ap check last --json\n  ap check last --raw\n  ap check --full --expect 3 -- python -m unittest discover\nOnly run tests in a trusted project. Output is saved locally for review."
)]
pub struct Args {
    /// Read the last check for this directory without running anything
    #[arg(value_parser = ["last"], conflicts_with_all = ["command","full","expect","watch","timeout","require_test","file_tests"])]
    action: Option<String>,
    /// Program and literal arguments, after --
    #[arg(last = true, num_args = 1.., required_unless_present = "action")]
    command: Vec<String>,
    /// Declare this invocation to be the full suite. Default is partial.
    #[arg(long)]
    full: bool,
    /// Require this exact number of completed tests
    #[arg(long, alias="expected",value_parser=clap::value_parser!(u32).range(1..))]
    expect: Option<u32>,
    /// Node TAP requires each named case. For unittest -v, supply the entire
    /// passing list of module.Class.method IDs, repeating each as often as expected.
    #[arg(long, conflicts_with = "file_tests")]
    require_test: Vec<String>,
    /// Allow Node file-level results when the project intentionally tests by file
    #[arg(long)]
    file_tests: bool,
    /// Also track a project-relative input file. Repeat for more files.
    #[arg(long)]
    watch: Vec<PathBuf>,
    /// Seconds until cancellation (default 120)
    #[arg(long,value_parser=clap::value_parser!(u64).range(1..=86400))]
    timeout: Option<u64>,
    /// Write the original combined output bytes (last only)
    #[arg(long,requires="action",conflicts_with_all=["json","zh","command"])]
    raw: bool,
    /// Only return complete raw bytes if this exact check is still current
    #[arg(long, requires = "raw", conflicts_with = "command")]
    if_id: Option<String>,
    /// Match orient's JSON test plans to prior checks without running them (last --json only).
    /// Optional required_tests per plan checks the full verbose unittest roster including repeats.
    #[arg(long, requires_all = ["action", "json"], conflicts_with_all = ["raw","command"])]
    plans: Option<String>,
    /// Return a machine-readable receipt
    #[arg(long)]
    json: bool,
    /// Simplified Chinese text
    #[arg(long)]
    zh: bool,
}

#[derive(Serialize, Deserialize)]
struct Record {
    version: u8,
    project: String,
    id: String,
    command_hash: String,
    program: String,
    watch: Vec<PathBuf>,
    inputs: Option<String>,
    tracked: Option<resume::Groups>,
    files: usize,
    timestamp: u64,
    expires_at: u64,
    elapsed_ms: u64,
    scope: String,
    expected: Option<u32>,
    required_tests: Vec<String>,
    file_tests: bool,
    exit_code: i32,
    timed_out: bool,
    truncated: bool,
    interrupted: bool,
    #[serde(flatten)]
    outcome: report::Outcome,
    // Included only in the checksummed storage envelope, never in public receipts.
    #[serde(default, skip_serializing)]
    older_methods_v1: Vec<reuse::Summary>,
}

fn now() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|t| t.as_secs())
        .map_err(|e| e.to_string())
}

struct Capture {
    raw: Vec<u8>,
    code: i32,
    timed_out: bool,
    truncated: bool,
    interrupted: bool,
}

fn execute(cwd: &Path, program: &Path, args: &[String], secs: u64) -> Result<Capture> {
    let mut capture = tempfile::tempfile().map_err(|e| e.to_string())?;
    let output = || capture.try_clone().map_err(|e| e.to_string());
    let mut child = Command::new(program)
        .args(args)
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(output()?)
        .stderr(output()?)
        .spawn()
        .map_err(|e| format!("Could not start the requested program ({e})"))?;
    let job = WinJobGuard::attach(&child);
    let start = Instant::now();
    let mut timed_out = false;
    let mut interrupted = false;
    let code = loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if status.code().is_none() {
                    interrupted = true;
                }
                break status.code().unwrap_or(1);
            }
            Ok(None) if start.elapsed() < Duration::from_secs(secs) => {
                std::thread::sleep(Duration::from_millis(10))
            }
            other => {
                if let Some(guard) = &job {
                    guard.terminate();
                }
                if child.kill().is_err() && child.try_wait().map_err(|e| e.to_string())?.is_none() {
                    return Err("Could not cancel test".into());
                }
                child.wait().map_err(|e| e.to_string())?;
                if let Err(e) = other {
                    return Err(e.to_string());
                }
                timed_out = true;
                break 124;
            }
        }
    };
    if let Some(guard) = &job {
        if !guard.wait_idle(Duration::from_millis(200)) {
            guard.terminate();
            interrupted = true;
        }
    }
    drop(job);
    capture.rewind().map_err(|e| e.to_string())?;
    let mut raw = Vec::new();
    capture
        .take(MAX_OUTPUT + 1)
        .read_to_end(&mut raw)
        .map_err(|e| e.to_string())?;
    let truncated = raw.len() as u64 > MAX_OUTPUT;
    raw.truncate(MAX_OUTPUT as usize);
    Ok(Capture {
        raw,
        code,
        timed_out,
        truncated,
        interrupted,
    })
}

type Evidence = (Record, Vec<u8>, Option<String>);

fn recall(cwd: &Path) -> Result<Evidence> {
    recall_if(cwd, false, |_, _| true).map(|(r, raw, state)| (r, raw, state.reason()))
}

fn recall_if(
    cwd: &Path,
    explain: bool,
    relevant: impl FnOnce(&Record, &[u8]) -> bool,
) -> Result<(Record, Vec<u8>, resume::Freshness)> {
    let db = Store::open(cwd, true)?;
    let (receipt, raw, pending) = db.read()?;
    // Early rejection only. A possible recommendation must still pass every
    // input, environment, project and concurrent writer check below.
    if !relevant(&receipt, &raw) {
        return Err("No matching check for these plans".into());
    }
    let mut stale = resume::stale(&receipt, pending, cwd, explain)?;
    if resume::project(cwd)? != db.project {
        return Err("Project identity changed during lookup".into());
    }
    if !pending && !db.still_latest(&receipt.id)? {
        stale = resume::Freshness::Stale("A newer check started during lookup".into());
    }
    Ok((receipt, raw, stale))
}

/// Successful retrieval does not mean the stored tests passed.
pub(crate) fn last_for_mcp(cwd: &str, plans: Option<&serde_json::Value>) -> (bool, String) {
    if let Some(value) = plans {
        return reuse::compare(Path::new(cwd), value);
    }
    let result = Path::new(cwd)
        .canonicalize()
        .map_err(|e| e.to_string())
        .and_then(|dir| recall(&dir));
    match result {
        Ok((record, raw, stale)) => (
            true,
            report::with_line_evidence(&record, &raw, stale.as_deref(), true, false).to_string(),
        ),
        Err(error) => (
            false,
            serde_json::json!({"ok":false,"accepted":false,"status":"unknown","error":error})
                .to_string(),
        ),
    }
}

fn command_hash(argv: &[String]) -> Result<String> {
    Ok(
        blake3::hash(&serde_json::to_vec(argv).map_err(|e| e.to_string())?)
            .to_hex()
            .to_string(),
    )
}

fn check(args: &Args, cwd: &Path) -> Result<Evidence> {
    if args.action.is_some() {
        return recall(cwd);
    }
    let db = Store::open(cwd, false)?;
    let program = &args.command[0];
    let start = Instant::now();
    let (id, displaced_complete) = db.begin()?;
    let before = snapshot(cwd, program, &args.watch);
    let exe = evidence::resolve(cwd, program)?;
    let capture = execute(cwd, &exe, &args.command[1..], args.timeout.unwrap_or(120))?;
    let after = snapshot(cwd, program, &args.watch);
    let issue = match (&before, &after) {
        (Err(e), _) | (_, Err(e)) => Some(e.clone()),
        (Ok(a), Ok(b)) if a.hash != b.hash => Some("inputs changed during execution".into()),
        _ => None,
    };
    if resume::project(cwd)? != db.project {
        return Err("Project identity changed during execution".into());
    }
    let outcome = report::analyze(args, &capture, issue.as_deref());
    let timestamp = now()?;
    let mut receipt = Record {
        version: 2,
        project: db.project.clone(),
        id,
        program: program.clone(),
        command_hash: command_hash(&args.command)?,
        watch: args.watch.clone(),
        files: before.as_ref().map_or(0, |s| s.count),
        tracked: if issue.is_none() {
            before
                .as_ref()
                .ok()
                .filter(|s| s.reusable)
                .map(|s| s.groups.clone())
        } else {
            None
        },
        inputs: before.ok().map(|s| s.hash),
        timestamp,
        expires_at: timestamp + TTL,
        scope: if args.full { "full" } else { "partial" }.into(),
        expected: args.expect,
        required_tests: args.require_test.clone(),
        file_tests: args.file_tests,
        elapsed_ms: start.elapsed().as_millis() as u64,
        exit_code: capture.code,
        timed_out: capture.timed_out,
        interrupted: capture.interrupted,
        truncated: capture.truncated,
        outcome,
        older_methods_v1: Vec::new(),
    };
    if displaced_complete {
        receipt.older_methods_v1 = reuse::inherit(&db, &receipt, &capture.raw);
    }
    db.save(&receipt, &capture.raw)?;
    Ok((receipt, capture.raw, issue))
}

// Only a writer-generated ID can appear in a suggested command. Never use
// selection_id or scope_id here: multiple executions share those values.
fn current_raw_id(r: &Record, stale: bool) -> Option<&str> {
    (!stale
        && !r.truncated
        && !r.timed_out
        && !r.interrupted
        && r.id.len() == 32
        && r.id
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)))
    .then_some(&r.id)
}

pub fn run(args: Args) -> i32 {
    // Reject mixed modes before opening a writer or starting any program.
    // A positional conflict can otherwise suppress a parser requirement.
    if ((args.raw || args.if_id.is_some() || args.plans.is_some())
        && (args.action.is_none() || !args.command.is_empty()))
        || (args.if_id.is_some() && !args.raw)
    {
        eprintln!("Use check last without a test command for a read-only request.");
        return 2;
    }
    if let Some(plans) = args.plans.as_deref() {
        let value = serde_json::from_str(plans).unwrap_or(serde_json::Value::Null);
        let (_, output) = reuse::compare(Path::new("."), &value);
        println!("{output}");
        return 2; // A read-only match is never a passing test.
    }
    let result = std::env::current_dir()
        .and_then(|p| p.canonicalize())
        .map_err(|e| e.to_string())
        .and_then(|cwd| check(&args, &cwd));
    // Validate the envelope that supplied the bytes, before writing any of
    // them. A second call to "last" could observe a different check.
    if let Some(expected) = args.if_id.as_deref() {
        let actual = result
            .as_ref()
            .ok()
            .and_then(|(r, _, stale)| current_raw_id(r, stale.is_some()));
        if actual != Some(expected) {
            eprintln!("No current, complete output for the requested check.");
            return 2;
        }
    }
    match result {
        Ok((record, raw, stale)) => {
            if args.raw {
                if io::stdout().lock().write_all(&raw).is_err() {
                    return 2;
                }
                return if record.truncated || stale.is_some() {
                    2
                } else {
                    0
                };
            }
            report::show(&args, &record, &raw, stale.as_deref())
        }
        Err(error) => {
            if args.json {
                println!(
                    "{}",
                    serde_json::json!({"status":"unknown","ok":false,"accepted":false,"error":error,"exit_code":null,"replayed":args.action.is_some(),"next":"Run an explicit check in the intended project."})
                );
            } else {
                if args.zh {
                    eprintln!("无法确认。{}", report::localized(&error));
                } else {
                    eprintln!("UNVERIFIED. {error}");
                }
            }
            2
        }
    }
}
