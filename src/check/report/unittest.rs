//! Disambiguate a timing-shaped docstring or assertion continuation only
//! inside a complete, ordinary unittest assertion failure. Never admit a pass.
use regex::Regex;

const DASH: &str = "----------------------------------------------------------------------\n";
const RULE: &str = "======================================================================\n";

pub(super) fn failed_count(text: &str, flags: &[String]) -> Option<u32> {
    if text.len() > 512 * 1024 || text.contains('\u{fffd}') {
        return None;
    }
    let (body, tail) = text.rsplit_once(DASH)?;
    let summary = re!(
        r"^Ran ([1-9][0-9]*) (tests?) in [0-9]+\.[0-9]+s\n\nFAILED \(failures=([1-9][0-9]*)\)$"
    )
    .captures(tail)?;
    let count = summary[1].parse::<u32>().ok()?;
    let failures = summary[3].parse::<u32>().ok()?;
    if (count == 1) != (&summary[2] == "test") || failures > count {
        return None;
    }
    let verbose = flags.iter().any(|s| matches!(&**s, "-v" | "--verbose"));
    let quiet = flags.iter().any(|s| matches!(&**s, "-q" | "--quiet"));
    let mut parts = body.split(RULE);
    let prefix = parts.next()?;
    let mut details = Vec::new();
    for part in parts {
        details.push(assertion(part)?);
    }
    if details.len() != failures as usize {
        return None;
    }
    let valid = if verbose {
        !quiet && matches_progress(prefix, count, &details)
    } else if quiet {
        prefix.is_empty()
    } else {
        let dots = prefix.strip_suffix('\n')?;
        dots.len() == count as usize
            && dots.bytes().all(|c| matches!(c, b'.' | b'F'))
            && dots.matches('F').count() == details.len()
    };
    valid.then_some(count)
}

fn identity(title: &str) -> Option<(&str, &str)> {
    let (method, qualified) = title.strip_suffix(')')?.split_once(" (")?;
    let (class, test) = qualified.rsplit_once('.')?;
    let (module, _) = class.rsplit_once('.')?;
    (method == test && re!(r"^\w+(?:\.\w+)+$").is_match(qualified))
        .then_some((module.rsplit('.').next()?, method))
}

fn assertion(part: &str) -> Option<&str> {
    let (header, trace) = part.strip_prefix("FAIL: ")?.split_once(DASH)?;
    let header = header.strip_suffix('\n')?;
    let mut head = header.lines();
    let (module, method) = identity(head.next()?)?;
    head.next(); // optional one-line description, possibly identical to the timer
    if head.next().is_some() {
        return None;
    }
    let trace = trace
        .strip_prefix("Traceback (most recent call last):\n")?
        .strip_suffix("\n\n")?;
    let mut lines = trace.lines();
    let frame = re!(r#"^  File "(?:.*[\\/])?(\w+)\.py", line [1-9][0-9]*, in (\w+)$"#)
        .captures(lines.next()?)?;
    if &frame[1] != module || &frame[2] != method {
        return None;
    }
    let error = lines.find(|s| !s.starts_with("  "))?;
    if error != "AssertionError" && !error.starts_with("AssertionError: ") {
        return None;
    }
    // A second verdict, an unframed timer or a truncated report is ambiguous.
    if let Some(extra) = lines.next() {
        if !super::unittest_timing().is_match(extra) || lines.next().is_some() {
            return None;
        }
    }
    Some(header)
}

// A previous writer may have removed tabs, even from a short assertion.
// Certify only byte-identical lines in the original, complete report.
// An index refers to a receipt row, not a test name or execution order.
pub(super) fn complete_lines(
    raw: &[u8],
    tests: u32,
    entries: &[super::Failure],
) -> Option<Vec<usize>> {
    if entries.is_empty() || entries.len() > 6 || raw.len() > 512 * 1024 {
        return None;
    }
    let normalized = std::str::from_utf8(raw).ok()?.replace("\r\n", "\n");
    if normalized
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\n' | '\t'))
    {
        return None;
    }
    let text = normalized.trim_end_matches('\n');
    // Records contain the command digest, not its arguments. Validate the
    // observed progress format without reconstructing or running a command.
    let (progress, _) = text.split_once(RULE)?;
    let flags = if progress.is_empty() {
        vec!["-q".to_owned()]
    } else if progress.ends_with("\n\n") {
        vec!["-v".to_owned()]
    } else {
        vec![]
    };
    if failed_count(text, &flags) != Some(tests) {
        return None;
    }
    let (body, _) = text.rsplit_once(DASH)?;
    let mut parts = body.split(RULE).skip(1);
    let mut exact = Vec::new();
    for (i, entry) in entries.iter().enumerate() {
        let part = parts.next()?;
        let title = part.lines().next()?.strip_prefix("FAIL: ")?;
        let line = part.strip_suffix("\n\n")?.rsplit_once('\n')?.1;
        let assertion = entry.assertion.as_deref()?;
        if entry.name.as_deref() != Some(title)
            || !line.starts_with("AssertionError: ")
            || (super::short_message(line) != assertion && super::short(line) != assertion)
        {
            return None;
        }
        if line == assertion {
            exact.push(i + 1);
        }
    }
    parts.next().is_none().then_some(exact)
}

// Join by report row, never by test name or by execution number.
// Reject the whole set if even one traceback cannot be paired exactly.
pub(super) fn assertion_tails(
    text: &str,
    flags: &[String],
    tests: u32,
    entries: &[super::Failure],
) -> Option<Vec<super::AssertionTail>> {
    if !entries.iter().any(|f| {
        f.assertion
            .as_deref()
            .is_some_and(|s| s.chars().count() == super::LINE_CHARS)
    }) || failed_count(text, flags) != Some(tests)
    {
        return None;
    }
    let (body, _) = text.rsplit_once(DASH)?;
    let mut parts = body.split(RULE).skip(1);
    let mut tails = Vec::new();
    for (i, entry) in entries.iter().enumerate() {
        let part = parts.next()?;
        let title = part.lines().next()?.strip_prefix("FAIL: ")?;
        let last = part.strip_suffix("\n\n")?.rsplit_once('\n')?.1;
        let prefix = entry.assertion.as_deref()?;
        if entry.name.as_deref() != Some(title)
            || !last.starts_with("AssertionError: ")
            || last.chars().any(char::is_control)
            || super::short(last) != prefix
        {
            return None;
        }
        if prefix.chars().count() == super::LINE_CHARS {
            // An empty tail confirms the exact boundary. Older or ambiguous
            // reports without a tail do not carry this guarantee.
            let rest = last.strip_prefix(prefix)?;
            let omitted_chars = rest.chars().count().saturating_sub(96);
            tails.push(super::AssertionTail {
                detail_index: i + 1,
                omitted_chars,
                text: rest.chars().skip(omitted_chars).collect(),
            });
        }
    }
    parts.next().is_none().then_some(tails)
}

fn matches_progress(prefix: &str, count: u32, details: &[&str]) -> bool {
    let Some(progress) = prefix.strip_suffix("\n\n") else {
        return false;
    };
    let mut lines = progress.lines();
    let mut failures = details.iter();
    let mut seen = 0;
    while let Some(title) = lines.next() {
        let (name, doc, result) = if let Some((name, status)) = title.rsplit_once(" ... ") {
            (name, None, status)
        } else if let Some((doc, status)) = lines.next().and_then(|s| s.rsplit_once(" ... ")) {
            (title, Some(doc), status)
        } else {
            return false;
        };
        if identity(name).is_none() {
            return false;
        }
        match result {
            "ok" => {}
            "FAIL" => {
                let Some(detail) = failures.next() else {
                    return false;
                };
                let mut head = detail.lines();
                if head.next() != Some(name) || head.next() != doc {
                    return false;
                }
            }
            _ => return false,
        }
        seen += 1;
    }
    seen == count && failures.next().is_none()
}

#[cfg(test)]
mod tests {
    use super::*;

    const TIMER: &str = "Ran 1 test in 0.001s";
    const CASE: &str = "test_link (test_book.Page.test_link)";

    #[test]
    fn single_line_tail_counts_characters_after_the_existing_prefix() {
        let prefix = format!(
            "AssertionError: {}",
            "墨".repeat(super::super::LINE_CHARS - 16)
        );
        let report = |tail: &str| {
            format!("F\n{RULE}FAIL: {CASE}\n{DASH}Traceback (most recent call last):\n  File \"test_book.py\", line 7, in test_link\n    self.fail(value)\n{prefix}{tail}\n\n{DASH}{TIMER}\n\nFAILED (failures=1)")
        };
        let entry = super::super::detail(&report("")).unwrap();
        let get = |text: &str| assertion_tails(text, &[], 1, std::slice::from_ref(&entry))?.pop();
        let exact = get(&report("")).unwrap();
        assert_eq!(exact.omitted_chars, 0);
        assert!(exact.text.is_empty());
        let end = get(&report("🖋")).unwrap();
        assert_eq!(end.omitted_chars, 0);
        assert_eq!(end.text, "🖋");
        let end = get(&report(&format!("{}🖋", "蓝".repeat(97)))).unwrap();
        assert_eq!(end.omitted_chars, 2);
        assert_eq!(end.text, format!("{}🖋", "蓝".repeat(95)));
        for invalid in [
            report("a\nb"),
            report("a\tb"),
            report("x").replace("test_book.py", "test_other.py"),
            report("x").replace("failures=1", "failures=2"),
            report("x").replace("墨", "蓝"),
            report("x").replace("FAILED (failures=1)", ""),
        ] {
            assert!(get(&invalid).is_none());
        }
    }

    #[test]
    fn same_display_text_does_not_certify_another_row() {
        let part = |msg: &str| {
            format!("{RULE}FAIL: {CASE}\n{DASH}Traceback (most recent call last):\n  File \"test_book.py\", line 7, in test_link\n    self.fail(value)\nAssertionError: {msg}\n\n")
        };
        let border = "墨".repeat(super::super::LINE_CHARS - 16);
        let text = format!(
            "FFFF\n{}{}{}{}{DASH}Ran 4 tests in 0.001s\n\nFAILED (failures=4)\n",
            part("a\tb"),
            part("ab"),
            part(&border),
            part(&format!("{border}x"))
        );
        let (_, mut rows) = super::super::issues(&text, false);
        assert_eq!(
            complete_lines(text.as_bytes(), 4, &rows).unwrap(),
            [1, 2, 3]
        );
        rows[0].assertion = rows[1].assertion.clone();
        let check = |s: &str| complete_lines(s.as_bytes(), 4, &rows);
        assert_eq!(check(&text).unwrap(), [2, 3]);
        assert_eq!(check(&text.replace('\n', "\r\n")).unwrap(), [2, 3]);
        for bad in [
            text.replace("a\tb", "a\u{1b}b"),
            text.replace("a\tb", "a\nb"),
            text.replace("a\tb", "a\rb"),
            text.replace("failures=4", "failures=3"),
            text.replace("test_book.py", "test_sheet.py"),
            text.replace("a\tb", "other"),
            text.replace("FFFF", "FFF"),
        ] {
            assert!(check(&bad).is_none());
        }
        assert!(complete_lines(text.as_bytes(), 4, &rows[1..]).is_none());
        assert!(complete_lines(text.as_bytes(), 5, &rows).is_none());
    }

    #[test]
    fn repeated_names_keep_each_ending_in_report_order() {
        let prefix = "s".repeat(super::super::LINE_CHARS - 16);
        let part = |tail: &str| {
            format!("{RULE}FAIL: {CASE}\n{DASH}Traceback (most recent call last):\n  File \"test_book.py\", line 7, in test_link\n    self.fail(value)\nAssertionError: {prefix}{tail}\n\n")
        };
        let text = format!(
            "F.F\n{}{}{DASH}Ran 3 tests in 0.001s\n\nFAILED (failures=2)",
            part("A"),
            part("B")
        );
        let (_, mut rows) = super::super::issues(&text, false);
        let tails = assertion_tails(&text, &[], 3, &rows).unwrap();
        assert_eq!(tails.len(), 2);
        assert_eq!((tails[0].detail_index, tails[0].text.as_str()), (1, "A"));
        assert_eq!((tails[1].detail_index, tails[1].text.as_str()), (2, "B"));
        assert!(assertion_tails(&text, &[], 3, &rows[..1]).is_none());
        rows[1].name = None;
        assert!(assertion_tails(&text, &[], 3, &rows).is_none());
    }

    #[test]
    fn confirms_a_timer_only_in_a_bound_failure_section() {
        let trace = format!("{RULE}FAIL: {CASE}\n{TIMER}\n{DASH}Traceback (most recent call last):\n  File \"test_book.py\", line 7, in test_link\n    self.fail(reason)\nAssertionError: mismatch\n{TIMER}\n\n{DASH}{TIMER}\n\nFAILED (failures=1)");
        let detailed = format!("{CASE}\n{TIMER} ... FAIL\n\n{trace}");
        let verbose = ["-v".into()];
        assert_eq!(failed_count(&detailed, &verbose), Some(1));
        assert_eq!(failed_count(&trace, &["-q".into()]), Some(1));
        assert_eq!(failed_count(&format!("F\n{trace}"), &[]), Some(1));
        for changed in [
            detailed.replacen("Page", "Chapter", 1),
            detailed.replacen(TIMER, "other", 1),
            detailed.replace("in test_link", "in test_other"),
            detailed.replace("test_book.py", "test_other.py"),
            detailed.replace("failures=1", "failures=2"),
            detailed.replace("Traceback", "missing"),
            detailed.replace("FAIL:", "ERROR:"),
            detailed.replace("mismatch", "mismatch\nOK"),
            detailed.replace(" ... FAIL", " ... ok"),
            format!("{TIMER}\n{detailed}"),
            format!("{detailed}\n{DASH}{TIMER}"),
            format!("{detailed}\n{detailed}"),
        ] {
            assert_eq!(failed_count(&changed, &verbose), None, "{changed}");
        }
    }
}
