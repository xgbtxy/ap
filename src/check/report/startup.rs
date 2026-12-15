//! Explain an empty unittest run only when the entire report agrees.
//! These observations never certify a test, a method entry or a pass.
use regex::Regex;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Cause {
    Empty,
    Skipped,
    ClassSetup,
    ModuleSetup,
}

impl Cause {
    pub(super) fn next(self, zh: bool) -> &'static str {
        match (self, zh) {
            (Self::Empty, false) => {
                "No tests selected. Check the discovery directory, pattern and filters."
            }
            (Self::Skipped, false) => {
                "No tests ran. Check the reported skips and their prerequisites."
            }
            (Self::ClassSetup, false) => {
                "Class setup failed before any test ran. Inspect setUpClass and its traceback."
            }
            (Self::ModuleSetup, false) => {
                "Module setup failed before any test ran. Inspect setUpModule and its traceback."
            }
            (Self::Empty, true) => "未选中测试。请核对发现目录、文件名模式和筛选条件。",
            (Self::Skipped, true) => "未运行测试。请核对跳过原因和所需条件。",
            (Self::ClassSetup, true) => {
                "类初始化失败，测试尚未运行。请检查 setUpClass 及其异常栈。"
            }
            (Self::ModuleSetup, true) => {
                "模块初始化失败，测试尚未运行。请检查 setUpModule 及其异常栈。"
            }
        }
    }
}

const LINE: &str = "----------------------------------------------------------------------\n";
const HEAD: &str = "======================================================================\n";

pub(super) fn diagnose(text: &str, flags: &[String], errors: usize) -> Option<Cause> {
    if text.len() > 512 * 1024 || text.contains('\u{fffd}') {
        return None;
    }
    let verbose = flags
        .iter()
        .any(|f| matches!(f.as_str(), "-v" | "--verbose"));
    let quiet = flags.iter().any(|f| matches!(f.as_str(), "-q" | "--quiet"));
    if verbose && quiet {
        return None;
    }
    let (body, tail) = text.rsplit_once(LINE)?;
    let (ran, end) = tail.split_once("\n\n")?;
    if !re!(r"^Ran 0 tests in [0-9]+\.[0-9]+s$").is_match(ran) {
        return None;
    }
    match end {
        "NO TESTS RAN\n" if errors == 0 && body == if quiet { "" } else { "\n" } => {
            Some(Cause::Empty)
        }
        "FAILED (errors=1)\n" if errors == 1 => setup(body, quiet, verbose),
        _ if errors == 0 => {
            let skipped = re!(r"^NO TESTS RAN \(skipped=([1-9][0-9]*)\)\n$").captures(end)?[1]
                .parse::<usize>()
                .ok()?;
            let consistent = if quiet {
                body.is_empty()
            } else if verbose {
                let mut lines = body.strip_suffix("\n\n")?.split('\n');
                let skip =
                    re!(r#"^setUp(?:Class|Module) \([\w.]+\) \.\.\. skipped (?:'.*'|".*")$"#);
                lines.clone().count() == skipped && lines.all(|line| skip.is_match(line))
            } else {
                let dots = body.strip_suffix('\n')?;
                dots.len() == skipped && dots.bytes().all(|b| b == b's')
            };
            consistent.then_some(Cause::Skipped)
        }
        _ => None,
    }
}

fn setup(body: &str, quiet: bool, verbose: bool) -> Option<Cause> {
    let (progress, report) = body.split_once(HEAD)?;
    let (title, traceback) = report.strip_prefix("ERROR: ")?.split_once('\n')?;
    let label = re!(r"^(setUpClass|setUpModule) \((\w+(?:\.\w+)*)\)$").captures(title)?;
    let cause = match &label[1] {
        "setUpClass" if label[2].contains('.') => Cause::ClassSetup,
        "setUpModule" => Cause::ModuleSetup,
        _ => return None,
    };
    if verbose {
        if progress.strip_suffix(" ... ERROR\n\n")? != title {
            return None;
        }
    } else if progress != if quiet { "" } else { "E\n" } {
        return None;
    }
    // A single standard traceback. Do not infer the hook from exception text,
    // a preceding successful test, another traceback, or a summary by itself.
    let trace = traceback
        .strip_prefix(LINE)?
        .strip_prefix("Traceback (most recent call last):\n")?
        .strip_suffix("\n\n")?;
    let (frames, exception) = trace.rsplit_once('\n')?;
    if !re!(r"^\w+(?:\.\w+)*(?:: .*)?$").is_match(exception)
        || !frames.lines().all(|line| line.starts_with("  "))
        || !re!(r#"^  File ".+", line [1-9][0-9]*, in (setUpClass|setUpModule)$"#)
            .captures(frames.lines().next()?)
            .is_some_and(|m| m[1] == label[1])
    {
        return None;
    }
    Some(cause)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_setup_error_needs_matching_title_progress_and_traceback() {
        let flags = ["-v".to_owned()];
        let title = "setUpClass (test_index.Sort)";
        let s = format!(
            "{title} ... ERROR\n\n{HEAD}ERROR: {title}\n{LINE}Traceback (most recent call last):\n  File \"test_index.py\", line 6, in setUpClass\n    raise ValueError('order')\nValueError: order\n\n{LINE}Ran 0 tests in 0.002s\n\nFAILED (errors=1)\n"
        );
        assert_eq!(diagnose(&s, &flags, 1), Some(Cause::ClassSetup));
        let module = s.replace("setUpClass", "setUpModule").replace(".Sort", "");
        assert_eq!(diagnose(&module, &flags, 1), Some(Cause::ModuleSetup));
        assert_eq!(diagnose(&s, &flags, 2), None);
        for bad in [
            s.replace("errors=1", "errors=1, skipped=1"),
            s.replace("errors=1", "errors=2"),
            s.replace("in setUpClass", "in tearDownClass"),
            s.replace("ValueError: order\n", ""),
            s.replace("Traceback (most recent call last):\n", ""),
            s.replacen("test_index", "test_sizes", 1),
            s.replace("0 tests", "1 test"),
            s.replace(" ... ERROR", " ... ok"),
            s.replace("setUpClass", "tearDownClass"),
            s.replace("setUpClass", "test_setup"),
            s.replace("order", "\u{fffd}"),
            format!("note\n{s}"),
            format!("{s}OK\n"),
        ] {
            assert_eq!(diagnose(&bad, &flags, 1), None, "{bad}");
        }
    }

    #[test]
    fn empty_and_skip_require_a_complete_matching_report() {
        let summary = format!("{LINE}Ran 0 tests in 0.000s\n\nNO TESTS RAN");
        let flags = ["--verbose".to_owned()];
        let skipped =
            format!("setUpModule (test_index) ... skipped 'offline'\n\n{summary} (skipped=1)\n");
        assert_eq!(diagnose(&skipped, &flags, 0), Some(Cause::Skipped));
        assert_eq!(
            diagnose(&format!("\n{summary}\n"), &flags, 0),
            Some(Cause::Empty)
        );
        assert_eq!(
            diagnose(&format!("ss\n{summary} (skipped=2)\n"), &[], 0),
            Some(Cause::Skipped)
        );
        for bad in [
            skipped.replace("skipped=1", "skipped=2"),
            skipped.replace("setUpModule", "test_index"),
            format!("\n{summary} (skipped=1)\n"),
            format!("E\n{summary}\n"),
            format!("\n{summary}"),
            format!("\n{summary}\n\n"),
        ] {
            assert_eq!(diagnose(&bad, &flags, 0), None);
        }
    }
}
