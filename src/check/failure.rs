//! Project-bound unittest replay. Never interpret a traceback path or copy
//! arbitrary text from a test into a task.
use super::{recall, Result};
use regex::Regex;
use serde_json::{json, Value};
use std::{path::Path, sync::LazyLock};

const INVALID: &str = "A complete failed unittest check with a qualified case is required.";

pub(crate) fn failure_target(
    root: &Path,
    index: u32,
    expected: Option<&str>,
) -> Result<(String, bool, Value)> {
    if index == 0 {
        return Err("Failure indices start at one.".into());
    }
    let cwd = root
        .canonicalize()
        .map_err(|_| "Cannot identify the project.")?;
    let (record, raw, stale) =
        recall(&cwd).map_err(|_| "No valid check is available for this project.")?;
    if stale.is_some() || expected.is_some_and(|id| id != record.id) {
        return Err("The saved check is stale or superseded.".into());
    }
    let outcome = &record.outcome;
    if record.exit_code != 1
        || outcome.status != "failed"
        || outcome.runner != "unittest"
        || !outcome.tests.is_some_and(|n| n > 0)
        || super::current_raw_id(&record, false).is_none()
    {
        return Err(INVALID.into());
    }
    let text = crate::exec::decode_child_output(&raw);
    target(&text, index, outcome.failure_count, &record.id).ok_or_else(|| INVALID.into())
}

// The first pair of parentheses names the method. A subTest can repeat
// this name, so ordinal positions refer to entries in the original output.
fn header(line: &str) -> Option<(&str, Option<&str>, bool)> {
    static PARAM: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^[A-Za-z_][A-Za-z_0-9]{0,31}=-?[0-9]{1,5}$").unwrap());
    let (method, rest) = line.split_once(" (")?;
    let (name, suffix) = rest.split_once(')')?;
    if name.len() > 1024
        || method.len() > 96
        || !method.starts_with("test_")
        || method.len() == 5
        || name.split('.').count() < 3
        || name.rsplit('.').next()? != method
        || !name.split('.').all(|s| {
            s.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
                && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        })
        || ap_guard::sanitize::scrub_untrusted_text(name).sanitized != name
    {
        return None;
    }
    let param = if suffix.is_empty() {
        None
    } else {
        let value = suffix.strip_prefix(" (")?.strip_suffix(')')?;
        PARAM.is_match(value).then_some(value)
    };
    Some((name, param, !suffix.is_empty()))
}

fn target(text: &str, index: u32, count: usize, id: &str) -> Option<(String, bool, Value)> {
    static ASSERT: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^AssertionError: (?:Lists differ: )?(?:-?[0-9]{1,5}|True|False|None|\[(?:None|-?[0-9]{1,5})?\]) != (?:-?[0-9]{1,5}|True|False|None|\[(?:None|-?[0-9]{1,5})?\])$").unwrap()
    });
    if index == 0 || index as usize > count {
        return None;
    }
    let mut failed = 0;
    let mut errors = 0;
    let mut ran = false;
    let mut selected = None;
    let mut assertion = None;
    let mut seen_assertion = false;
    let mut previous = "";
    for line in text.lines() {
        if line.starts_with("Ran ") {
            if ran || !previous.starts_with("------") {
                return None;
            }
            ran = true;
        }
        let heading = if let Some(s) = line.strip_prefix("FAIL: ") {
            failed += 1;
            Some(s)
        } else if let Some(s) = line.strip_prefix("ERROR: ") {
            errors += 1;
            Some(s)
        } else {
            None
        };
        if let Some(s) = heading {
            if ran || !previous.starts_with("======") {
                return None;
            }
            if failed + errors == index as usize {
                selected = Some(header(s)?);
            }
        } else if !ran && failed + errors == index as usize && line.starts_with("AssertionError") {
            // A multiline message may itself contain an assertion-shaped line.
            assertion = (!seen_assertion && ASSERT.is_match(line)).then_some(line);
            seen_assertion = true;
        }
        previous = line;
    }
    let verdict = previous.strip_prefix("FAILED (")?.strip_suffix(')')?;
    if !ran || failed + errors != count {
        return None;
    }
    for field in verdict.split(", ") {
        let (key, value) = field.split_once('=')?;
        let n = value.parse::<usize>().ok().filter(|v| *v > 0)?;
        match key {
            "failures" if n == failed => failed = 0,
            "errors" if n == errors => errors = 0,
            "skipped" | "expected failures" => (),
            _ => return None,
        }
    }
    if failed + errors != 0 {
        return None;
    }
    let (name, param, subtest) = selected?;
    let mut data = json!({"index":index,"name":name,"count":count,"id":id,
        "replayed":true,"verified_now":false,"accepted":false,"assertion":assertion});
    if let Some(param) = param {
        data["subtest"] = param.into();
    }
    Some((name.to_owned(), subtest, data))
}

#[cfg(test)]
mod tests {
    use super::*;
    const LOG: &str = concat!(
        "======\r\nFAIL: test_limit (suite.unit.test_rows.Rows.test_limit) (size=2)\r\n",
        "------\r\nAssertionError: [None] != []\r\n",
        "======\r\nFAIL: test_limit (suite.unit.test_rows.Rows.test_limit) (value='private')\r\n",
        "------\r\nAssertionError: private\r\n",
        "------\r\nRan 1 test in 0.001s\r\n\r\nFAILED (failures=2)\r\n",
    );

    #[test]
    fn replay_keeps_subtest_ordinals_and_omits_arbitrary_values() {
        let (name, bounded, first) = target(LOG, 1, 2, "sample").unwrap();
        assert!(bounded);
        assert_eq!(name, "suite.unit.test_rows.Rows.test_limit");
        assert_eq!(first["subtest"], "size=2");
        assert_eq!(first["assertion"], "AssertionError: [None] != []");
        let (_, bounded, second) = target(LOG, 2, 2, "sample").unwrap();
        assert!(bounded);
        assert!(second.get("subtest").is_none());
        assert!(second["assertion"].is_null());
        assert_eq!(second["accepted"], false);
        assert!(!second.to_string().contains("private"));
    }

    #[test]
    fn replay_requires_complete_unambiguous_headings_and_counts() {
        for index in [0, 3] {
            assert!(target(LOG, index, 2, "sample").is_none());
        }
        assert!(target(
            LOG.trim_end_matches("FAILED (failures=2)\r\n"),
            1,
            2,
            "sample"
        )
        .is_none());
        assert!(target(&LOG.replace("failures=2", "failures=1"), 1, 2, "sample").is_none());
        for s in [
            "test_a (pkg.T.test_b)",
            "test_a (T.test_a)",
            "test_a (a/b.T.test_a)",
            "test_a (a..T.test_a)",
            "test_a (9a.T.test_a)",
        ] {
            assert!(header(s).is_none());
        }
    }
}
