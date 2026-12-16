//! Associate pytest summary items with one uniquely identified traceback.
//! Keep the node ID even when a report is too terse to identify the body.
use super::{short, Failure};
use regex::Regex;

// Parameter labels are opaque. In particular, "] - " can be part of a label
// or of a failure message. Only progress or a matching traceback can break a tie.
fn node_id<'a>(report: &str, line: &'a str, error: bool) -> Option<&'a str> {
    let line = line.trim_end();
    let first = line.split_once(" - ").map_or(line, |(s, _)| s);
    if !first
        .split_once("::")
        .is_some_and(|(_, name)| name.contains('['))
    {
        return Some(first);
    }
    let mut choices = line
        .match_indices(" - ")
        .map(|(i, _)| &line[..i])
        .chain(std::iter::once(line))
        .filter(|id| id.ends_with(']'));
    let id = choices.next()?;
    let Some(second) = choices.next() else {
        return Some(id);
    };
    let mut found = None;
    for (i, candidate) in [id, second].into_iter().chain(choices).enumerate() {
        if i >= 12 || candidate.chars().count() > 440 {
            return None;
        }
        let progress = report.lines().any(|row| {
            row.strip_prefix(candidate).is_some_and(|status| {
                re!(r"^ (?:FAILED|ERROR)(?: +\[ *[0-9]+%\])? *$").is_match(status)
                    && status.starts_with(if error { " ERROR" } else { " FAILED" })
            })
        });
        if progress || section(report, candidate, error).is_some() {
            if found.is_some() {
                return None;
            }
            found = Some(candidate);
        }
    }
    found
}

fn section<'a>(report: &'a str, id: &str, error: bool) -> Option<(&'a str, String)> {
    let (file, name) = id.split_once("::")?;
    let file = file.replace('\\', "/");
    let param = name.find('[').unwrap_or(name.len());
    let title = name[..param].replace("::", ".") + &name[param..];
    let mut found = None;
    let mut headings = re!(r"(?m)^_{3,} (.+?) _{3,}[ \t]*$")
        .captures_iter(report)
        .peekable();
    while let Some(heading) = headings.next() {
        let label = &heading[1];
        let target = if error {
            label
                .strip_prefix("ERROR at setup of ")
                .or_else(|| label.strip_prefix("ERROR at teardown of "))
        } else {
            Some(label)
        };
        if target != Some(title.as_str()) {
            continue;
        }
        let end = headings
            .peek()
            .and_then(|h| h.get(0))
            .map_or(report.len(), |m| m.start());
        let part = &report[heading.get(0)?.start()..end];
        // stdout and log text following the traceback aren't stack frames.
        let part = part.split("\n---").next()?;
        let Some(frame) = re!(r"(?m)^([^\r\n]+?\.py):([1-9][0-9]*):").captures(part) else {
            continue;
        };
        if frame[1].replace('\\', "/") != file {
            continue;
        }
        if found.is_some() {
            return None;
        }
        found = Some((part, short(&format!("{}:{}", &frame[1], &frame[2]))));
    }
    found
}

pub(super) fn issues(text: &str, limit: usize) -> (usize, Vec<Failure>) {
    let (report, summary) = re!(r"(?m)^={3,} short test summary info ={3,}[ \t]*$")
        .find_iter(text)
        .last()
        .map_or((text, text), |head| {
            (&text[..head.start()], &text[head.end()..])
        });
    let mut failures = Vec::new();
    let mut count = 0;
    let items = re!(r"(?m)^(FAILED|ERROR) ([^\r\n]+)");
    for item in items.captures_iter(summary) {
        count += 1;
        if failures.len() >= limit {
            continue;
        }
        let error = &item[1] == "ERROR";
        let id = node_id(report, &item[2], error).filter(|v| short(v) == *v);
        let mut result = Failure {
            name: id.map(short),
            location: None,
            assertion: None,
            excerpt: vec![short(&item[2])],
        };
        let Some(id) = id else {
            failures.push(result);
            continue;
        };
        let repeated = items
            .captures_iter(summary)
            .filter(|row| {
                row[1] == item[1]
                    && row[2]
                        .strip_prefix(id)
                        .is_some_and(|rest| rest.is_empty() || rest.starts_with(" - "))
            })
            .nth(1)
            .is_some();
        if repeated {
            failures.push(result);
            continue;
        }
        if let Some((part, location)) = section(report, id, error) {
            result.location = Some(location);
            result.assertion = part
                .lines()
                .find(|line| line.starts_with("E   "))
                .map(super::short_message);
            if let Some(detail) = super::detail(part) {
                result.excerpt = detail.excerpt;
            }
        }
        failures.push(result);
    }
    (count, failures)
}

// Each bit denotes one distinct failed progress ID. At most six failures
// are retained, so there are at most 6! assignments. A branch contributes
// only when it can explain *every* summary row, in any order.
fn assignments(rows: &[u8], free: u8, possible: &mut [u8]) -> bool {
    let Some((&choices, rest)) = rows.split_first() else {
        return free == 0;
    };
    let Some((current, remaining)) = possible.split_first_mut() else {
        return false;
    };
    let mut found = false;
    let mut left = choices & free;
    while left != 0 {
        let bit = left & left.wrapping_neg();
        left ^= bit;
        if assignments(rest, free ^ bit, remaining) {
            *current |= bit;
            found = true;
        }
    }
    found
}

// Use only a complete verbose run with one progress row per collected
// test and no setup, teardown, skip or retry outcomes. Captured text in a
// traceback is not progress. Decline unfamiliar or partial report formats.
fn roster(text: &str, n: usize) -> Option<(Vec<&str>, Vec<u8>)> {
    let mut sections = re!(r"(?m)^={3,} short test summary info ={3,} *$").split(text);
    let (report, summary) = (sections.next()?, sections.next()?);
    if sections.next().is_some() {
        return None;
    }
    let mut tail = summary.trim().lines();
    let footer = tail.next_back()?.trim_matches('=').trim();
    let totals =
        re!(r"^([0-9]+) failed(?:, ([0-9]+) passed)? in [0-9]+\.[0-9]+s$").captures(footer)?;
    let passed = totals
        .get(2)
        .map_or("0", |v| v.as_str())
        .parse::<usize>()
        .ok()?;
    let total = n.checked_add(passed)?;
    if totals[1].parse::<usize>().ok()? != n || total > 256 {
        return None;
    }
    let collected = re!(r"(?m)^(?:collecting \.\.\. )?collected ([0-9]+) items *$");
    let mut headers = collected.captures_iter(report);
    let header = headers.next()?;
    if headers.next().is_some() || header[1].parse::<usize>().ok()? != total {
        return None;
    }
    let rows = report[header.get(0)?.end()..].split("\n===").next()?;
    let mut unique = std::collections::HashSet::new();
    let mut ids = Vec::new();
    for line in rows.lines().filter(|s| !s.trim().is_empty()) {
        let row = re!(r"^(.+\.py::.+) (PASSED|FAILED) +\[ *([0-9]{1,3})%\] *$").captures(line)?;
        let id = row.get(1)?.as_str();
        if !unique.insert(id) || unique.len() > total || id != short(id) {
            return None;
        }
        if row[3].parse::<usize>().ok()? != 100 * unique.len() / total {
            return None;
        }
        if &row[2] == "FAILED" {
            ids.push(id);
        }
    }
    if ids.len() != n || unique.len() != total {
        return None;
    }
    let mut choices = Vec::with_capacity(n);
    for line in tail {
        let label = line.strip_prefix("FAILED ")?;
        let mut mask = 0;
        for (i, &id) in ids.iter().enumerate() {
            if label
                .strip_prefix(id)
                .is_some_and(|s| s.is_empty() || s.starts_with(" - "))
            {
                mask |= 1 << i;
            }
        }
        if mask == 0 || choices.len() >= n {
            return None;
        }
        choices.push(mask);
    }
    (choices.len() == n).then_some((ids, choices))
}

pub(super) fn complete_names(text: &str, failures: &mut [Failure]) {
    let n = failures.len();
    if !(2..=6).contains(&n) || !text.contains("] - ") {
        return;
    }
    let Some((ids, choices)) = roster(text, n) else {
        return;
    };
    let mut possible = [0u8; 6];
    if !assignments(&choices, (1 << n) - 1, &mut possible) {
        return;
    }
    // Never let a roster contradict a diagnosis or supply a traceback.
    let resolved = possible[..n]
        .iter()
        .map(|bits| {
            bits.is_power_of_two()
                .then(|| ids[bits.trailing_zeros() as usize])
        })
        .collect::<Vec<_>>();
    if failures
        .iter()
        .zip(&resolved)
        .any(|(f, &id)| f.name.is_some() && f.name.as_deref() != id)
    {
        return;
    }
    for (failure, id) in failures.iter_mut().zip(resolved) {
        if failure.name.is_none() {
            failure.name = id.filter(|s| s.ends_with(']')).map(str::to_owned);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_assignment_output_cannot_claim_a_match() {
        let mut found = [0];
        assert!(!assignments(&[1, 2], 3, &mut found));
        assert_eq!(found, [0]);
    }

    #[test]
    fn only_the_choices_shared_by_all_complete_assignments_survive() {
        let mut found = [0; 3];
        assert!(assignments(&[7, 1, 3], 7, &mut found));
        assert_eq!(found, [4, 1, 2]);
        found.fill(0);
        assert!(assignments(&[3, 3, 7], 7, &mut found));
        assert_eq!(found, [3, 3, 4]);
        found.fill(0);
        assert!(!assignments(&[1, 1, 7], 7, &mut found));
        assert_eq!(found, [0; 3]);
    }

    #[test]
    fn verbose_parameter_names_do_not_depend_on_summary_order() {
        let text = concat!(
            "collecting ... collected 3 items\n\n",
            "test_tea.py::test_tea[leaf] FAILED [ 33%]\n",
            "test_tea.py::test_tea[leaf] - tea] FAILED [ 66%]\n",
            "test_tea.py::test_tea[leaf] - tea] - cup] FAILED [100%]\n\n",
            "======= short test summary info =======\n",
            "FAILED test_tea.py::test_tea[leaf] - tea] - cup] - assert False\n",
            "FAILED test_tea.py::test_tea[leaf] - assert False\n",
            "FAILED test_tea.py::test_tea[leaf] - tea] - assert False\n",
            "======= 3 failed in 0.02s ======="
        );
        let mut entries = issues(text, 6).1;
        let previous = entries
            .iter()
            .map(|f| f.excerpt.clone())
            .collect::<Vec<_>>();
        complete_names(text, &mut entries);
        for ((entry, label), excerpt) in entries
            .iter()
            .zip(["leaf] - tea] - cup", "leaf", "leaf] - tea"])
            .zip(previous)
        {
            assert_eq!(
                entry.name.as_deref(),
                Some(format!("test_tea.py::test_tea[{label}]").as_str())
            );
            assert!(entry.location.is_none() && entry.assertion.is_none());
            assert_eq!(entry.excerpt, excerpt);
        }
        for incomplete in [
            text.replace("3 failed", "2 failed"),
            text.replace("collected 3", "collected 4"),
            text.replace(" [ 66%]", ""),
            text.replace("cup] FAILED", "cup] ERROR"),
            text.replace("tea] - cup] FAILED", "tea] FAILED"),
            text.replace("test_tea.py::test_tea[leaf] - tea] FAILED [ 66%]\n", ""),
            text.replace("3 failed in 0.02s", ""),
        ] {
            let mut entries = issues(text, 6).1;
            complete_names(&incomplete, &mut entries);
            assert!(entries[0].name.is_none() && entries[2].name.is_none());
        }
    }

    #[test]
    fn brackets_in_parameter_and_assertion_need_independent_evidence() {
        let row = "FAILED test_a.py::TestA::test_row[x] - y] - note] - tail\n";
        let section =
            "_____ TestA.test_row[x] - y] _____\nE   note] - tail\ntest_a.py:9: AssertionError\n";
        let action = "test_a.py::TestA::test_row[x] - y] FAILED   [100%]\n";
        let end = "======= short test summary info =======\n";
        let conflict = "test_a.py::TestA::test_row[x] FAILED   [ 50%]\n";
        for (detail, located) in [(section, true), (action, false)] {
            let (_, results) = issues(&format!("{detail}{end}{row}"), 6);
            assert_eq!(
                results[0].name.as_deref(),
                Some("test_a.py::TestA::test_row[x] - y]")
            );
            assert_eq!(results[0].location.is_some(), located);
        }
        for raw in [
            format!("{end}{row}"),
            format!("{action}{conflict}{end}{row}"),
            format!("{conflict}{section}{end}{row}"),
        ] {
            let (n, results) = issues(&raw, 6);
            assert_eq!(n, 1);
            assert!(results[0].name.is_none() && results[0].location.is_none());
            assert!(results[0].excerpt[0].contains("[x] - y]"));
        }
    }

    #[test]
    fn headings_are_bound_by_file_class_and_parameter_not_report_order() {
        let trace = concat!(
            "_____ TestB.test_size[a - b::v.1] _____\nE   assert 15 == 20\np\\test_x.py:28: AssertionError\n",
            "_____ TestA.test_size[a - b::v.1] _____\nE   assert 16 == 20\np\\test_x.py:18: AssertionError\n",
            "_____ TestA.test_size[a - b::v.1] _____\nE   assert 17 == 20\nq\\test_x.py:31: AssertionError\n",
            "======= short test summary info =======\n",
            "FAILED q/test_x.py::TestA::test_size[a - b::v.1] - assert 17 == 20\n",
            "FAILED p/test_x.py::TestA::test_size[a - b::v.1] - assert 16 == 20\n",
            "FAILED p/test_x.py::TestB::test_size[a - b::v.1] - assert 15 == 20"
        );
        let (count, failures) = issues(trace, 6);
        assert_eq!(count, 3);
        for (f, (line, actual)) in failures.iter().zip([
            ("q\\test_x.py:31", 17),
            ("p\\test_x.py:18", 16),
            ("p\\test_x.py:28", 15),
        ]) {
            assert_eq!(f.location.as_deref(), Some(line));
            assert!(f.name.as_ref().unwrap().ends_with("[a - b::v.1]"));
            assert_eq!(
                f.assertion.as_ref().unwrap(),
                &format!("E   assert {actual} == 20")
            );
        }
    }

    #[test]
    fn missing_or_ambiguous_detail_is_not_borrowed() {
        let body = "_____ TestA.test_size _____\nE   assert 4 == 3\ntest_x.py:11: AssertionError\n";
        let failure = "FAILED test_x.py::TestA::test_size - assert 4 == 3\n";
        for trace in [
            format!("{body}{body}{failure}"),
            format!("{}{failure}", body.replace("test_x.py", "another.py")),
            format!("{}{failure}", body.replace("TestA", "TestB")),
            format!("{}{failure}", body.replace("test_size", "test_s...")),
            format!("{}{failure}", body.replace("TestA.test_size", "")),
            format!(
                "{}{failure}",
                body.replace("TestA.test_size", "ERROR at teardown of TestA.test_size")
            ),
            format!("{body}{failure}{failure}"),
            format!(
                "_____ TestA.test_size _____\n--- Captured stdout ---\n{body_text}{failure}",
                body_text = "test_x.py:9: AssertionError\n"
            ),
            failure.to_owned(),
        ] {
            let (n, entries) = issues(&trace, 6);
            assert_eq!(n, trace.matches("FAILED ").count());
            for item in entries {
                assert_eq!(item.name.as_deref(), Some("test_x.py::TestA::test_size"));
                assert!(
                    item.assertion.is_none() && item.location.is_none(),
                    "{trace}"
                );
            }
        }
    }

    #[test]
    fn a_teardown_error_cannot_steal_a_failed_test_body() {
        let raw = concat!(
            "_____ ERROR at teardown of TestA.test_x _____\nE   ValueError: reset\ntest_x.py:10: ValueError\n",
            "_____ TestA.test_x _____\nE   assert 5 == 6\ntest_x.py:8: AssertionError\n",
            "======= short test summary info =======\n",
            "FAILED test_x.py::TestA::test_x - assert 5 == 6\n",
            "ERROR test_x.py::TestA::test_x - ValueError: reset"
        );
        let (n, f) = issues(raw, 6);
        assert_eq!(n, 2);
        assert_eq!(f[0].location.as_deref(), Some("test_x.py:8"));
        assert_eq!(f[1].location.as_deref(), Some("test_x.py:10"));
        assert_eq!(issues(raw, 1).1.len(), 1);
    }
}
