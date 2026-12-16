//! Read pytest's headerless verbose file report. An individual parameter
//! is a distinct node. Never collapse it into a pass for the whole function.
use super::{command_hash, identifier, HashSet, Record};

pub(super) fn passed(r: &Record, bytes: &[u8], count: u32) -> Option<HashSet<String>> {
    let (file, ids, skipped) = parse(bytes, count)?;
    let mut argv = vec![
        r.program.clone(),
        "-m".into(),
        "pytest".into(),
        "-v".into(),
        "--no-header".into(),
        file.into(),
    ];
    if command_hash(&argv).ok()? != r.command_hash
        || r.outcome.status != if skipped == 0 { "passed" } else { "unknown" }
    {
        return None;
    }
    argv.truncate(4);
    let mut found = HashSet::new();
    for id in ids {
        argv[3] = id.to_owned();
        found.insert(command_hash(&argv).ok()?);
    }
    Some(found)
}

fn banner(line: &str) -> Option<&str> {
    (line.starts_with("===") && line.ends_with("===")).then(|| line.trim_matches('=').trim())
}

fn label(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with(' ')
        && !s.ends_with(' ')
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b" _-.+".contains(&c))
}

pub(super) fn name(s: &str) -> bool {
    let base = match s.split_once('[') {
        Some((base, param)) if param.strip_suffix(']').is_some_and(label) => base,
        Some(_) => return false,
        None => s,
    };
    let method = match base.split_once("::") {
        Some((class, method)) if class.starts_with("Test") && identifier(class) => method,
        Some(_) => return false,
        None => base,
    };
    method.starts_with("test_") && identifier(method)
}

// Read the status from the end. A word inside the brackets, even PASSED,
// is part of the exact argv token. Preserve all interior spaces.
fn outcome(row: &str) -> Option<(&str, bool)> {
    if let Some(id) = row.strip_suffix(" PASSED") {
        Some((id, true))
    } else if let Some(id) = row.strip_suffix(" SKIPPED") {
        Some((id, false))
    } else {
        let (id, _) = row.strip_suffix(')')?.split_once(" SKIPPED (")?;
        Some((id, false))
    }
}

// An extra closing bracket can make a parameter look like a shorter
// node. Count this row only, reserving that prefix against collisions.
fn reserved_prefix(key: &str) -> Option<&str> {
    let (end, suffix) = key.split_once("] ")?;
    let prefix = &key[..end.len() + 1];
    let opaque = suffix.strip_suffix(']')?;
    if !name(prefix)
        || !label(opaque)
        || matches!(
            opaque.split(' ').next()?,
            "PASSED" | "SKIPPED" | "FAILED" | "ERROR" | "XFAIL" | "XPASS"
        )
    {
        return None;
    }
    Some(prefix)
}

fn parse(bytes: &[u8], expected: u32) -> Option<(&str, Vec<&str>, u32)> {
    if bytes.len() > 512 * 1024 || !bytes.ends_with(b"\n") || expected == 0 {
        return None;
    }
    let mut lines = std::str::from_utf8(bytes).ok()?.lines();
    if banner(lines.next()?)? != "test session starts" {
        return None;
    }
    let (value, noun) = lines
        .next()?
        .strip_prefix("collecting ... collected ")?
        .split_once(' ')?;
    let total = value.parse::<u32>().ok()?;
    if !(1..=4096).contains(&total)
        || expected > total
        || noun != if total == 1 { "item" } else { "items" }
        || !lines.next()?.is_empty()
    {
        return None;
    }
    let mut owner = None;
    let mut seen = HashSet::new();
    let mut ok = Vec::new();
    let mut passed_rows = 0;
    for i in 1..=total {
        let (body, progress) = lines.next()?.rsplit_once('[')?;
        if progress.strip_suffix("%]")?.trim().parse::<u32>().ok()? != i * 100 / total {
            return None;
        }
        let (id, passed) = outcome(body.trim_end_matches(' '))?;
        let (file, key) = id.split_once("::")?;
        if !file.ends_with(".py")
            || file.chars().any(char::is_whitespace)
            || *owner.get_or_insert(file) != file
        {
            return None;
        }
        let selectable = name(key);
        let unique = if selectable {
            key
        } else {
            reserved_prefix(key)?
        };
        if !seen.insert(unique) {
            return None;
        }
        if passed {
            passed_rows += 1;
            if selectable {
                ok.push(id);
            }
        }
    }
    // ap's pytest count excludes skipped nodes. Cross-check both totals.
    if passed_rows != expected || ok.is_empty() || !lines.next()?.is_empty() {
        return None;
    }
    let skipped = total - expected;
    let expected_summary = if skipped == 0 {
        format!("{expected} passed")
    } else {
        format!("{expected} passed, {skipped} skipped")
    };
    let (summary, duration) = banner(lines.next()?)?.split_once(" in ")?;
    let (whole, part) = duration.strip_suffix('s')?.split_once('.')?;
    if summary != expected_summary
        || whole.is_empty()
        || part.is_empty()
        || !whole
            .bytes()
            .chain(part.bytes())
            .all(|b| b.is_ascii_digit())
        || lines.next().is_some()
    {
        return None;
    }
    Some((owner?, ok, skipped))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn require_exact_rows_and_counts_including_skips() {
        let report = concat!(
            "=== test session starts ===\ncollecting ... collected 2 items\n\n",
            "tests/test_a.py::test_batch[3] PASSED [ 50%]\n",
            "tests/test_a.py::test_skip SKIPPED (mode) [100%]\n\n",
            "=== 1 passed, 1 skipped in 0.10s ===\n"
        );
        assert_eq!(
            parse(report.as_bytes(), 1),
            Some(("tests/test_a.py", vec!["tests/test_a.py::test_batch[3]"], 1))
        );
        for text in [
            report.replace("test_skip", "test_batch[3]"),
            report.replace("test_a.py::test_skip", "test_b.py::test_skip"),
            report.replace("SKIPPED", "XFAIL"),
            report.replace("50%", "100%"),
            report.replace("1 skipped", "2 skipped"),
            report.replace("2 items", "1 item"),
            report.replace("test_batch[3]", "test_batch[3"),
            format!("{report}extra\n"),
        ] {
            assert!(parse(text.as_bytes(), 1).is_none());
        }
        for cut in 0..report.len() {
            assert!(parse(&report.as_bytes()[..cut], 1).is_none());
        }
    }

    #[test]
    fn keep_the_class_and_literal_parameter_as_one_node() {
        let raw = concat!(
            "=== test session starts ===\ncollecting ... collected 4 items\n\n",
            "paper.py::TestInk::test_dry[fine  silk] PASSED   [ 25%]\n",
            "paper.py::TestSun::test_dry[fine  silk] SKIPPED (dry) [ 50%]\n",
            "paper.py::TestInk::test_dry[ink PASSED mark] SKIPPED [ 75%]\n",
            "paper.py::TestInk::test_dry[fine silk] PASSED [100%]\n\n",
            "=== 2 passed, 2 skipped in 0.02s ===\n"
        );
        assert_eq!(
            parse(raw.as_bytes(), 2),
            Some((
                "paper.py",
                vec![
                    "paper.py::TestInk::test_dry[fine  silk]",
                    "paper.py::TestInk::test_dry[fine silk]",
                ],
                2
            ))
        );
        for bad in [
            raw.replace("TestSun", "TestInk"),
            raw.replace("fine  silk", "fine silk"),
            raw.replace("fine silk]", "fine silk"),
            raw.replace("test_dry[fine silk]", "test_dry[ fine silk]"),
            raw.replace("TestInk", "TestA::TestB"),
            raw.replace("SKIPPED [ 75%]", "PASSED [ 75%]"),
            raw.replace("SKIPPED (dry)", "SKIPPED (dry"),
            raw.replace(" 50%", " 51%"),
            raw.replace(
                "paper.py::TestInk::test_dry[ink PASSED mark] SKIPPED [ 75%]\n",
                "",
            ),
            raw.replace("paper.py::TestSun", "other.py::TestSun"),
        ] {
            assert!(parse(bad.as_bytes(), 2).is_none());
        }
        for end in 0..raw.len() {
            assert!(parse(&raw.as_bytes()[..end], 2).is_none());
        }
        assert!(name("TestInk::test_dry"));
        for key in [
            "Test::test_dry[]",
            "Test::test_dry[edge ]",
            "TestInk::test_dry[edge] gap]",
            "TestInk::test_dry[edge\tgap]",
            "Bad::test_dry",
        ] {
            assert!(!name(key));
        }
    }

    #[test]
    fn count_an_opaque_sibling_without_authorizing_its_prefix() {
        let raw = concat!(
            "=== test session starts ===\ncollecting ... collected 3 items\n\n",
            "p.py::test_fold[pale] rack] PASSED [ 33%]\n",
            "p.py::test_fold[deep blue] PASSED [ 66%]\n",
            "p.py::test_fold[dim] mark] SKIPPED (wet) [100%]\n\n",
            "=== 2 passed, 1 skipped in 0.01s ===\n"
        );
        assert_eq!(
            parse(raw.as_bytes(), 2),
            Some(("p.py", vec!["p.py::test_fold[deep blue]"], 1))
        );
        for bad in [
            raw.replace("deep blue", "pale"),
            raw.replace("dim", "deep blue"),
            raw.replace("rack", "PASSED"),
            raw.replace("rack", "SKIPPED mode"),
            raw.replace("rack", "rack] load"),
            raw.replace("deep blue", "deep] mint"),
            raw.replace("pale] rack] PASSED", "pale] rack] SKIPPED"),
        ] {
            assert!(parse(bad.as_bytes(), 2).is_none());
        }
    }
}
