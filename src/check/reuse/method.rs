//! A method can have passed in an earlier verbose class run even if a
//! sibling was skipped. This is never an exact command or suite pass.
use super::super::{command_hash, Record};
use std::collections::HashSet;

mod pytest;

// File reports store member IDs in the short form. Accept the same display
// flags as the recorded report only for a member hint. The original command
// digest remains separate, including these flags, for an exact match.
pub(super) fn verbose_member(argv: &[String]) -> Option<Vec<String>> {
    let [_, flag, runner, verbose, header, node] = argv else {
        return None;
    };
    if flag != "-m" || runner != "pytest" || verbose != "-v" || header != "--no-header" {
        return None;
    }
    let (file, name) = node.split_once("::")?;
    if !file.ends_with(".py") || !pytest::name(name) {
        return None;
    }
    let mut member = argv[..3].to_vec();
    member.push(node.clone());
    Some(member)
}

// A digest used only to reject unrelated records before input checks.
// No command is returned to the caller or executed.
pub(super) fn source_hash(argv: &[String]) -> Option<String> {
    let [_, arg, runner, id] = argv else {
        return None;
    };
    if arg != "-m" {
        return None;
    }
    let mut parent = argv[..3].to_vec();
    parent.push("-v".into());
    match runner.as_str() {
        "unittest" => {
            let (class, name) = id.rsplit_once('.')?;
            if !class.contains('.') || !name.starts_with("test") || !id.split('.').all(identifier) {
                return None;
            }
            parent.push(class.into());
        }
        "pytest" => {
            let (file, name) = id.split_once("::")?;
            if !file.ends_with(".py") || !pytest::name(name) {
                return None;
            }
            parent.push("--no-header".into());
            parent.push(file.into());
        }
        _ => return None,
    }
    command_hash(&parent).ok()
}

pub(super) fn passed(r: &Record, raw: &[u8], count: u32) -> Option<HashSet<String>> {
    if r.scope != "partial"
        || !r.required_tests.is_empty()
        || r.file_tests
        || r.expected.is_some_and(|n| n != count)
        || r.tracked.is_none()
        || r.inputs.is_none()
    {
        return None;
    }
    if raw.starts_with(b"===") {
        return pytest::passed(r, raw, count);
    }
    let (class, methods, skipped) = results(raw, count)?;
    // Only admit the exact runner, program and class whose command was
    // recorded. Never treat a method name suffix as evidence of identity.
    let mut command = vec![
        r.program.clone(),
        "-m".into(),
        "unittest".into(),
        "-v".into(),
        class.into(),
    ];
    if command_hash(&command).ok()? != r.command_hash
        || r.outcome.status != if skipped == 0 { "passed" } else { "unknown" }
    {
        return None;
    }
    command.pop();
    let mut hashes = HashSet::new();
    for id in methods {
        command[3] = id.to_owned();
        hashes.insert(command_hash(&command).ok()?);
    }
    Some(hashes)
}

fn identifier(s: &str) -> bool {
    s.starts_with(|c: char| c == '_' || c.is_ascii_alphabetic())
        && s.bytes().all(|b| b == b'_' || b.is_ascii_alphanumeric())
}

// Method reuse is stricter than roster verification. The source must be one
// class with distinct methods, including the methods that were skipped.
fn results(raw: &[u8], count: u32) -> Option<(&str, Vec<&str>, u32)> {
    let (passed, skipped) = verbose_results(raw, count)?;
    let mut owner = None;
    let mut seen = HashSet::new();
    for &id in passed.iter().chain(&skipped) {
        let (class, _) = id.rsplit_once('.')?;
        if !seen.insert(id) || *owner.get_or_insert(class) != class {
            return None;
        }
    }
    Some((owner?, passed, skipped.len() as u32))
}

// Check a list supplied before execution. A suite can deliberately repeat
// a case, but another case cannot fill its slot, even if the total matches.
pub(in crate::check) fn unittest_roster(
    raw: &[u8],
    count: u32,
    required: &[String],
) -> Option<bool> {
    let (mut actual, skipped) = verbose_results(raw, count)?;
    if !skipped.is_empty() {
        return Some(false);
    }
    let mut expected: Vec<_> = required.iter().map(String::as_str).collect();
    actual.sort_unstable();
    expected.sort_unstable();
    Some(actual == expected)
}

// Accept just the standard fully qualified unittest -v format. Refuse
// partial output and extra lines, including test logging.
fn verbose_results(raw: &[u8], count: u32) -> Option<(Vec<&str>, Vec<&str>)> {
    if count == 0 || count > 4096 || raw.len() > 512 * 1024 || !raw.ends_with(b"\n") {
        return None;
    }
    let mut lines = std::str::from_utf8(raw).ok()?.lines();
    let mut passed = Vec::new();
    let mut skipped = Vec::new();
    for _ in 0..count {
        let (label, rest) = lines.next()?.split_once(" (")?;
        let (id, result) = rest.split_once(") ... ")?;
        let (class, method) = id.rsplit_once('.')?;
        if !label.starts_with("test")
            || label != method
            || !class.contains('.')
            || !id.split('.').all(identifier)
        {
            return None;
        }
        match result {
            "ok" => passed.push(id),
            s if s.strip_prefix("skipped ").is_some_and(|msg| {
                msg.len() >= 2
                    && msg.starts_with(['\'', '"'])
                    && msg.as_bytes().first() == msg.as_bytes().last()
            }) =>
            {
                skipped.push(id)
            }
            _ => return None,
        }
    }
    if !lines.next()?.is_empty() || lines.next()? != "-".repeat(70) {
        return None;
    }
    let noun = if count == 1 { "test" } else { "tests" };
    let time = lines
        .next()?
        .strip_prefix(&format!("Ran {count} {noun} in "))?
        .strip_suffix('s')?;
    let (secs, frac) = time.split_once('.')?;
    if secs.is_empty()
        || frac.is_empty()
        || !secs.bytes().chain(frac.bytes()).all(|b| b.is_ascii_digit())
        || !lines.next()?.is_empty()
    {
        return None;
    }
    let end = if skipped.is_empty() {
        "OK".to_owned()
    } else {
        format!("OK (skipped={})", skipped.len())
    };
    (lines.next()? == end && lines.next().is_none()).then_some((passed, skipped))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovery_rosters_match_full_ids_and_multiplicities_only() {
        let a = "stock.Bin.test_size";
        let b = "orders.Bin.test_size";
        let required = [a, a, b].map(str::to_owned);
        let text = format!(
            "test_size ({b}) ... ok\ntest_size ({a}) ... ok\ntest_size ({a}) ... ok\n\n{}\nRan 3 tests in 0.023s\n\nOK\n",
            "-".repeat(70)
        );
        let verify = |s: &str| unittest_roster(s.as_bytes(), 3, &required);
        assert_eq!(verify(&text), Some(true));
        assert_eq!(verify(&text.replace('\n', "\r\n")), Some(true));
        assert_eq!(verify(&text.replacen(a, b, 1)), Some(false));
        assert_eq!(verify(&text.replace(b, a)), Some(false));
        assert_eq!(
            unittest_roster(text.as_bytes(), 3, &required[1..]),
            Some(false)
        );
        assert!(results(text.as_bytes(), 3).is_none());
        for other in [
            text.replace("test_size (", "test_other ("),
            text.replace("... ok", "... FAIL"),
            text.replace("Ran 3", "Ran 4"),
            text.replace("orders.Bin.", ""),
            text.replace("\nOK", "\nFAILED"),
            format!("...\n{text}"),
            format!("{text}extra\n"),
        ] {
            assert_eq!(verify(&other), None);
        }
    }

    #[test]
    fn verbose_pytest_member_keeps_the_exact_node_and_command_separate() {
        let node = "test_paper.py::TestPad::test_ink[paper  blue]";
        let long = ["py", "-m", "pytest", "-v", "--no-header", node].map(String::from);
        let short = verbose_member(&long).unwrap();
        assert_eq!(short, ["py", "-m", "pytest", node]);
        assert_ne!(command_hash(&long), command_hash(&short));
        assert_eq!(
            source_hash(&short),
            command_hash(
                &["py", "-m", "pytest", "-v", "--no-header", "test_paper.py"].map(String::from)
            )
            .ok()
        );
        for (i, value) in [
            (1, "-B"),
            (2, "unittest"),
            (3, "-vv"),
            (4, "--collect-only"),
            (5, "test_paper.py"),
            (5, "test_paper.py::test_ink[a] part]"),
        ] {
            let mut bad = long.clone();
            bad[i] = value.into();
            assert!(verbose_member(&bad).is_none());
        }
        let mut extra = long.to_vec();
        extra.push("-x".into());
        assert!(verbose_member(&extra).is_none());
        assert!(verbose_member(&short).is_none());
    }

    #[test]
    fn eligible_enclosing_commands_are_specific_to_the_runner_and_owner() {
        let args = |s: &str| s.split_whitespace().map(str::to_owned).collect::<Vec<_>>();
        for (target, source) in [
            ("py -m unittest a.C.test_x", "py -m unittest -v a.C"),
            (
                "py -m pytest a.py::test_x[2]",
                "py -m pytest -v --no-header a.py",
            ),
        ] {
            assert_eq!(source_hash(&args(target)), command_hash(&args(source)).ok());
            assert_ne!(
                source_hash(&args(&target.replacen("py ", "other ", 1))),
                source_hash(&args(target))
            );
            assert_ne!(
                source_hash(&args(&target.replace("a.", "b."))),
                source_hash(&args(target))
            );
        }
        for other in [
            "node --test a.cjs",
            "py -m pytest a.py",
            "py -m unittest C.test_x",
            "py -m pytest a.py::C::test_x",
        ] {
            assert!(source_hash(&args(other)).is_none());
        }
    }

    #[test]
    fn require_a_complete_class_report_and_exact_member_names() {
        let good = format!(
            "test_one (m.C.test_one) ... ok\ntest_two (m.C.test_two) ... skipped 'extra'\n\n{}\nRan 2 tests in 0.003s\n\nOK (skipped=1)\n",
            "-".repeat(70)
        );
        let expected = Some(("m.C", vec!["m.C.test_one"], 1));
        assert_eq!(results(good.as_bytes(), 2), expected);
        assert_eq!(results(good.replace('\n', "\r\n").as_bytes(), 2), expected);
        for changed in [
            good.replace("m.C.test_two", "m.D.test_two"),
            good.replace("m.C.test_two", "m.C.test_twos"),
            good.replace("test_two", "test_one"),
            good.replace("skipped=1", "skipped=2"),
            good.replace("... ok", "... expected failure"),
            good.replace("Ran 2", "Ran 3"),
            good.replace("m.C.", "C."),
            format!("{good}extra\n"),
            format!("{good}{good}"),
        ] {
            assert!(results(changed.as_bytes(), 2).is_none());
        }
        for n in 0..good.len() {
            assert!(results(&good.as_bytes()[..n], 2).is_none());
        }
    }
}
