//! Read-only join between orient proposals and check evidence. A match
//! recommends an existing candidate index. No historical command is run.
use super::{command_hash, evidence, recall_if, report, resume, Result};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::path::{Component, Path, PathBuf};

mod history;
mod method;
pub(super) use history::{inherit, Summary};
pub(super) use method::unittest_roster;

fn project(root: &Path, relative: &str) -> Option<PathBuf> {
    if relative.is_empty() || relative.len() > 1024 || relative.contains(['\\', ':', '\0']) {
        return None;
    }
    let mut dir = root.to_owned();
    for part in Path::new(relative).components() {
        match part {
            Component::CurDir => continue,
            Component::Normal(name) => dir.push(name),
            _ => return None,
        }
        let meta = dir.symlink_metadata().ok()?;
        if !meta.is_dir() || evidence::linked(&meta) {
            return None;
        }
    }
    let path = dir.canonicalize().ok()?;
    path.starts_with(root).then_some(path)
}

struct Proven {
    passed: bool,
    project: String,
    record_id: String,
    timestamp: u64,
    expires_at: u64,
    methods: HashSet<String>,
    older: Vec<(String, u64)>,
    roster: Option<Vec<String>>,
    hash: String,
    selection_id: String,
    tests: u32,
    scope: String,
}

impl Proven {
    fn still_current(&self, dir: &Path) -> Result<bool> {
        let store = super::Store::open(dir, true)?;
        Ok(store.project == self.project && store.still_latest(&self.record_id)?)
    }

    fn finish(&mut self, at: u64) -> std::result::Result<(), &'static str> {
        if resume::expired(self.timestamp, self.expires_at, at) {
            return Err("stale");
        }
        for (method, end) in self.older.drain(..) {
            if at < end {
                self.methods.insert(method);
            }
        }
        if !self.passed && self.methods.is_empty() {
            return Err("unconfirmed");
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum Lookup {
    Suggest,
    ExactMethod,
    Diagnose,
}

type Target = (PathBuf, String);

fn eligible(targets: &[Target], dir: &Path, command: &str) -> bool {
    targets
        .iter()
        .any(|(cwd, hash)| cwd == dir && hash == command)
}

// Never transfer an acceptance result. A parsed failure may diagnose a test,
// but it doesn't establish that the selected command is worth preferring.
fn previous(
    dir: &Path,
    mode: Lookup,
    targets: &[Target],
    members: &[Target],
    suites: &[Target],
    check_roster: bool,
) -> std::result::Result<Proven, &'static str> {
    // Reject absent or skipped members before hashing project files. Even
    // a complete row is only a candidate until recall_if verifies freshness.
    let mut methods = HashSet::new();
    let mut older = Vec::new();
    let explain = matches!(mode, Lookup::ExactMethod) && targets.len() == 1 && !check_roster;
    let (r, raw, stale) = recall_if(dir, explain, |r, raw| {
        if r.exit_code == 0 && !r.timed_out && !r.truncated && !r.interrupted {
            let prior = history::candidates(r, dir, members, suites);
            if !prior.is_empty() || eligible(suites, dir, &r.command_hash) {
                if let Some(tests) = r.outcome.tests.filter(|n| *n > 0) {
                    methods = method::passed(r, raw, tests).unwrap_or_default();
                    if !methods.is_empty() {
                        older = prior;
                    }
                    methods.retain(|hash| eligible(members, dir, hash));
                }
            }
        }
        matches!(mode, Lookup::Diagnose)
            || !older.is_empty()
            || !methods.is_empty()
            || (r.outcome.status == "passed" && eligible(targets, dir, &r.command_hash))
    })
    .map_err(|_| "unavailable")?;
    // Explain only the exact command in the current proposal. Never
    // transfer a suite member, an older result, a name or a record ID.
    if !matches!(stale, resume::Freshness::Current) {
        if explain
            && matches!(stale, resume::Freshness::Environment(_))
            && eligible(targets, dir, &r.command_hash)
            && r.outcome.status == "passed"
            && r.outcome.tests == Some(1)
            && r.exit_code == 0
            && !r.timed_out
            && !r.interrupted
            && !r.truncated
            && r.scope == "partial"
            && r.watch.is_empty()
            && r.expected.is_none()
            && r.required_tests.is_empty()
            && !r.file_tests
            && super::now().is_ok_and(|at| !resume::expired(r.timestamp, r.expires_at, at))
        {
            return Err("environment_changed");
        }
        return Err("stale");
    }
    let passed = r.outcome.status == "passed";
    if (!passed && older.is_empty() && methods.is_empty())
        || r.exit_code != 0
        || r.timed_out
        || r.truncated
        || r.interrupted
    {
        return Err("unconfirmed");
    }
    let tests = r.outcome.tests.filter(|n| *n > 0).ok_or("unconfirmed")?;
    let receipt = report::receipt(&r, None, true, false);
    let selection_id = receipt["selection_id"]
        .as_str()
        .ok_or("unconfirmed")?
        .to_owned();
    let roster = (check_roster && passed && report::confirms_roster(&r, &raw, tests)).then(|| {
        let mut declared = r.required_tests;
        declared.sort_unstable();
        declared
    });
    Ok(Proven {
        passed,
        project: r.project,
        record_id: r.id,
        timestamp: r.timestamp,
        expires_at: r.expires_at,
        methods,
        older,
        roster,
        hash: r.command_hash,
        selection_id,
        tests,
        scope: r.scope,
    })
}

fn requested_tests(plan: &Value) -> Result<Option<Vec<&str>>> {
    let Some(value) = plan.get("required_tests") else {
        return Ok(None);
    };
    let mut names = value
        .as_array()
        .filter(|a| (1..=4096).contains(&a.len()))
        .ok_or("Expected a nonempty list of at most 4096 test IDs")?
        .iter()
        .map(|id| {
            id.as_str()
                .filter(|s| !s.is_empty() && s.len() <= 4096 && !s.contains('\0'))
                .ok_or("Invalid test ID")
        })
        .collect::<std::result::Result<Vec<_>, _>>()?;
    // Preserve multiplicity. Repeating A must not satisfy a missing B.
    names.sort_unstable();
    Ok(Some(names))
}

fn read(root: &Path, value: &Value, mode: Lookup) -> Result<Value> {
    let plans = value
        .as_array()
        .filter(|v| v.len() <= 8)
        .ok_or("Supply up to eight orient plans")?;
    let root = root
        .canonicalize()
        .map_err(|_| "Cannot open project directory")?;
    if !root.is_dir() || root.parent().is_none() {
        return Err("Expected a project directory".into());
    }
    // Multiple commands can share one working directory. Check them all
    // before dropping its last receipt, including a match at a later index.
    let mut targets = Vec::with_capacity(plans.len());
    let mut members = Vec::with_capacity(plans.len());
    let mut suites = Vec::new();
    let mut required = Vec::with_capacity(plans.len());
    for plan in plans {
        required.push(requested_tests(plan)?);
        let cwd = plan["cwd"]
            .as_str()
            .ok_or("Each plan needs a relative cwd")?;
        let dir = project(&root, cwd).ok_or("Invalid plan directory")?;
        let args = plan["argv"]
            .as_array()
            .filter(|a| (1..=64).contains(&a.len()))
            .ok_or("Each plan needs an argv array")?;
        let argv = args
            .iter()
            .map(|a| {
                a.as_str()
                    .filter(|s| s.len() <= 4096 && !s.contains('\0'))
                    .map(String::from)
                    .ok_or("Invalid argument")
            })
            .collect::<std::result::Result<Vec<_>, _>>()?;
        if argv[0].trim().is_empty() {
            return Err("Expected a program".into());
        }
        let exact = command_hash(&argv)?;
        let short = method::verbose_member(&argv);
        if let Some(parent) = method::source_hash(short.as_deref().unwrap_or(&argv)) {
            suites.push((dir.clone(), parent));
        }
        let member = match short {
            Some(key) => command_hash(&key)?,
            None => exact.clone(),
        };
        members.push((dir.clone(), member));
        targets.push((dir, exact));
    }
    let mut seen = HashMap::new();
    for (dir, _) in &targets {
        seen.entry(dir).or_insert_with(|| {
            let check_roster = targets
                .iter()
                .zip(&required)
                .any(|((cwd, _), names)| dir == cwd && names.is_some());
            previous(dir, mode, &targets, &members, &suites, check_roster)
        });
    }
    // A writer might have replaced an earlier result while we scanned a
    // different project. Recheck only its identity, never load a substitute.
    // Individual stores do not provide a cross-project transaction.
    if seen.len() > 1 {
        for (dir, outcome) in &mut seen {
            if let Ok(proof) = outcome {
                match proof.still_current(dir) {
                    Ok(true) => {}
                    Ok(false) => *outcome = Err("stale"),
                    Err(_) => *outcome = Err("unavailable"),
                }
            }
        }
    }
    // Reading another project can take us past either a receipt deadline
    // or an inherited method's deadline. Use one final instant for all rows.
    let at = super::now()?;
    for outcome in seen.values_mut() {
        if let Ok(proof) = outcome {
            if let Err(reason) = proof.finish(at) {
                *outcome = Err(reason);
            }
        }
    }
    let mut results = Vec::new();
    let mut matched = false;
    for (index, (dir, hash)) in targets.iter().enumerate() {
        let existing = &seen[dir];
        let requested = required[index].as_ref();
        let mut result = match existing {
            Ok(proof) if !proof.passed => {
                json!({"index":index,"match":false,"reason":"unconfirmed"})
            }
            Ok(proof) if &proof.hash != hash => {
                json!({"index":index,"match":false,"reason":"different_command"})
            }
            Ok(proof)
                if requested.is_some_and(|names| {
                    !proof.roster.as_ref().is_some_and(|actual| actual == names)
                }) =>
            {
                json!({"index":index,"match":false,"reason":"unconfirmed_roster"})
            }
            Ok(proof) => {
                matched = true;
                let mut row = json!({"index":index,"match":true,"selection_id":proof.selection_id,
                       "scope":proof.scope,"tests":proof.tests});
                if requested.is_some() {
                    row["required_tests_match"] = true.into();
                }
                row
            }
            Err(reason) => json!({"index":index,"match":false,"reason":*reason}),
        };
        if requested.is_none()
            && existing
                .as_ref()
                .is_ok_and(|proof| proof.methods.contains(&members[index].1))
        {
            result["previous_method_pass"] = true.into();
        }
        results.push(result);
    }
    Ok(
        json!({"status":if matched {"matched"}else{"no_match"},"plans":results,
        "executed":false,"accepted":false,"verified_now":false,"replayed":true}),
    )
}

/// Missing or stale evidence never suppresses current proposals. Keep the
/// optional explanation separate from the list of reusable passes.
pub(crate) fn prior_passes(root: &Path, plans: &mut Value, exact: bool) -> Option<Value> {
    let mode = if exact {
        Lookup::ExactMethod
    } else {
        Lookup::Suggest
    };
    let mut history = read(root, plans, mode).ok()?;
    let rows = history["plans"].as_array_mut()?;
    for (plan, row) in plans.as_array_mut()?.iter_mut().zip(rows.iter()) {
        if row["reason"] == "environment_changed" {
            plan["history_status"] = "environment_changed".into();
        }
        if row["previous_method_pass"] == true {
            plan["previous_method_pass"] = true.into();
        }
    }
    rows.retain(|row| row["match"] == true);
    (!rows.is_empty()).then_some(history)
}

pub(super) fn compare(root: &Path, plans: &Value) -> (bool, String) {
    match read(root, plans, Lookup::Diagnose) {
        Ok(result) => (true, result.to_string()),
        Err(error) => (
            false,
            json!({"status":"unknown","error":error,"executed":false,
                        "accepted":false,"verified_now":false})
            .to_string(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_cutoff_for_older_and_current_proofs() {
        let at = 100 + crate::check::TTL;
        let candidate = |timestamp| Proven {
            project: String::new(),
            record_id: String::new(),
            timestamp,
            expires_at: timestamp + crate::check::TTL,
            passed: true,
            methods: HashSet::from(["current".to_owned()]),
            older: vec![("ended".into(), at), ("valid".into(), at + 1)],
            roster: None,
            hash: String::new(),
            selection_id: String::new(),
            tests: 1,
            scope: "partial".into(),
        };
        let mut later = candidate(102);
        assert_eq!(later.finish(at), Ok(()));
        assert_eq!(
            later.methods,
            HashSet::from(["current".into(), "valid".into()])
        );
        assert_eq!(candidate(100).finish(at), Err("stale"));
        assert_eq!(candidate(at + 1).finish(at), Err("stale"));
    }

    #[test]
    fn a_malformed_requirement_cannot_become_a_command_only_query() {
        assert_eq!(requested_tests(&json!({})).unwrap(), None);
        for bad in [
            json!(null),
            json!([]),
            json!("a"),
            json!(["a", 2]),
            json!([""]),
        ] {
            assert!(requested_tests(&json!({"required_tests":bad})).is_err());
        }
    }

    #[test]
    fn relevance_uses_complete_pairs_in_any_order() {
        let dir = Path::new("library");
        let mut targets = [
            (dir.to_owned(), "first".to_owned()),
            (dir.to_owned(), "second".to_owned()),
            (PathBuf::from("client"), "other".to_owned()),
        ];
        for _ in 0..2 {
            assert!(eligible(&targets, dir, "second"));
            assert!(!eligible(&targets, dir, "other"));
            assert!(!eligible(&targets, Path::new("client"), "first"));
            targets.reverse();
        }
    }
}
