use super::{Args, Capture, Record};
use regex::Regex;
use serde::{Deserialize, Serialize};

macro_rules! re {
    ($pat:literal) => {{
        static RX: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
        RX.get_or_init(|| Regex::new($pat).expect("constant check pattern"))
    }};
}

mod cargo;
mod pytest;
mod startup;
mod unittest;

#[derive(Serialize, Deserialize)]
pub(super) struct Outcome {
    pub status: String,
    pub tests: Option<u32>,
    pub(super) runner: String,
    #[serde(default)]
    selection: Option<String>,
    reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    zero_tests_cause: Option<startup::Cause>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    assertion_tails: Vec<AssertionTail>,
    failure: Option<Failure>,
    pub(super) failure_count: usize,
    file_only_results: usize,
    failures: Vec<Failure>,
    omitted_failures: usize,
}
#[derive(Serialize, Deserialize, Clone)]
struct Failure {
    name: Option<String>,
    location: Option<String>,
    assertion: Option<String>,
    excerpt: Vec<String>,
}

#[derive(Serialize, Deserialize)]
struct AssertionTail {
    detail_index: usize,
    omitted_chars: usize,
    text: String,
}

const LINE_CHARS: usize = 440;

fn short(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_control())
        .take(LINE_CHARS)
        .collect()
}

// A horizontal tab can be data in a test failure, for example when a
// delimited export is wrong. Keep it in diagnostics, never in identifiers.
fn message_char(c: char) -> bool {
    c == '\t' || !c.is_control()
}

fn short_message(s: &str) -> String {
    s.chars()
        .filter(|&c| message_char(c))
        .take(LINE_CHARS)
        .collect()
}

#[test]
fn assertion_tabs_distinguish_fields_and_count_towards_the_limit() {
    let line = "AssertionError: left\tright";
    let failure = detail(line).unwrap();
    assert_eq!(failure.assertion.as_deref(), Some(line));
    assert_eq!(failure.excerpt, [line]);
    assert_ne!(
        short_message(line),
        short_message("AssertionError: leftright")
    );
    assert_ne!(
        short_message(line),
        short_message(r"AssertionError: left\tright")
    );
    assert_eq!(short("left\tright"), "leftright");
    assert_eq!(short_message("X\tY\r\n\u{1b}\u{85}\0Z"), "X\tYZ");
    let prefix = "蓝".repeat(LINE_CHARS - 1);
    assert_eq!(
        short_message(&format!("{prefix}\tm")),
        format!("{prefix}\t")
    );
}

// Node TAP reports the suite declaration in "location". The actual assertion
// lives in the first project frame of the stack for this particular failure.
fn node_detail(text: &str) -> Option<Failure> {
    let case = re!(r"(?m)^[ \t]*not ok \d+ - ([^\r\n]+)").captures(text)?;
    let block = text[case.get(0)?.end()..]
        .lines()
        .take_while(|line| line.trim() != "..." && !line.trim_start().starts_with("not ok "))
        .collect::<Vec<_>>();
    let field = |name: &str| {
        block.iter().enumerate().find_map(|(index, line)| {
            let trimmed = line.trim_start();
            let value = trimmed.strip_prefix(name)?;
            let indent = line.len() - trimmed.len();
            let value = value.trim();
            if matches!(value, "|-" | "|" | "|+" | ">" | ">-") {
                let data = block[index + 1..]
                    .iter()
                    .take_while(|s| s.trim().is_empty() || s.len() - s.trim_start().len() > indent)
                    .take(32)
                    .map(|s| s.get(indent + 2..).unwrap_or("").trim_end())
                    .collect::<Vec<_>>()
                    .join("\n");
                return Some(data.trim_end().to_owned());
            }
            Some(value.trim_matches(['\'', '"']).to_owned())
        })
    };
    let stack = field("stack:").unwrap_or_default();
    let frames = stack
        .lines()
        .filter_map(|line| {
            let path = line
                .trim()
                .trim_end_matches(')')
                .rsplit_once(" (")
                .map_or(line.trim(), |(_, p)| p);
            re!(r"(?i)\.[cm]?[jt]sx?:\d+:\d+$")
                .is_match(path)
                .then_some(path)
        })
        .collect::<Vec<_>>();
    let root = std::env::current_dir()
        .ok()
        .map(|path| path.to_string_lossy().replace('\\', "/").to_lowercase() + "/");
    let frame = frames
        .iter()
        .find(|p| {
            root.as_ref().is_some_and(|dir| {
                p.replace('\\', "/")
                    .to_lowercase()
                    .trim_start_matches("file:///")
                    .starts_with(dir)
            })
        })
        .or_else(|| frames.first());
    let location = frame
        .map(|p| short(p))
        .or_else(|| field("location:").map(|s| short(&s)));
    let assertion = field("error:")
        .filter(|v| !v.is_empty())
        .map(|v| v.lines().take(8).map(short).collect::<Vec<_>>().join("\n"));
    let excerpt = block
        .iter()
        .filter(|l| !l.trim().is_empty())
        .take(8)
        .map(|l| short(l))
        .collect();
    Some(Failure {
        name: Some(short(&case[1])),
        location,
        assertion,
        excerpt,
    })
}

fn detail(text: &str) -> Option<Failure> {
    if let Some(failure) = node_detail(text) {
        return Some(failure);
    }
    let first = re!(
        r"(?m)^(?:FAIL|ERROR): (.+)$|^(?:FAILED|ERROR) ([^\r\n]+)|^not ok \d+ - (.+)$|^✖ (.+)$"
    )
    .captures(text);
    let name = first
        .as_ref()
        .and_then(|m| m.iter().skip(1).flatten().next())
        .map(|s| short(s.as_str().trim()));
    let part = if let Some(m) = re!(r"(?m)^(?:FAIL|ERROR): .+").find(text) {
        text[m.start()..].split("\n======").next().unwrap_or(text)
    } else {
        text
    };
    let location = re!(r#"File "([^"]+)", line (\d+)"#)
        .captures_iter(part)
        .last()
        .map(|c| short(&format!("{}:{}", &c[1], &c[2])))
        .or_else(|| {
            re!(r"(?m)([^\n]+\.py:\d+|[^\n]+\.[cm]?js:\d+:\d+)")
                .find(part)
                .map(|m| short(m.as_str().trim()))
        });
    let assertion = part
        .lines()
        .find(|l| {
            let s = l.trim_start();
            s.starts_with("AssertionError")
                || s.starts_with("E   ")
                || s.starts_with("error: ")
                || re!(r"^[\w.]+(?:Error|Exception):").is_match(s)
        })
        .map(short_message);
    let lines: Vec<_> = part.lines().filter(|s| !s.trim().is_empty()).collect();
    let start = lines
        .iter()
        .position(|s| {
            s.contains("AssertionError")
                || s.starts_with("E   ")
                || s.contains("error: ")
                || s.contains("Error:")
        })
        .map_or_else(|| lines.len().saturating_sub(6), |n| n.saturating_sub(2));
    let excerpt = lines
        .iter()
        .skip(start)
        .take(8)
        .map(|s| short_message(s))
        .collect::<Vec<_>>();
    if excerpt.is_empty() {
        None
    } else {
        Some(Failure {
            name,
            location,
            assertion,
            excerpt,
        })
    }
}

fn issues(text: &str, complete_pytest: bool) -> (usize, Vec<Failure>) {
    const LIMIT: usize = 6;
    let headings = re!(r"(?m)^(?:FAIL|ERROR): [^\n]+$|^[ \t]*not ok \d+ - [^\n]+$");
    let mut starts = headings.find_iter(text).map(|m| m.start()).peekable();
    let mut count = 0;
    let mut failures = Vec::new();
    while let Some(start) = starts.next() {
        count += 1;
        if failures.len() < LIMIT {
            let end = starts.peek().copied().unwrap_or(text.len());
            if let Some(f) = detail(&text[start..end]) {
                failures.push(f);
            }
        }
    }
    if count == 0 {
        let (total, mut entries) = pytest::issues(text, LIMIT);
        if complete_pytest && total == entries.len() && entries.iter().any(|f| f.name.is_none()) {
            pytest::complete_names(text, &mut entries);
        }
        return (total, entries);
    }
    (count, failures)
}

fn narrow_discovery(flags: &[String]) -> bool {
    if !flags.iter().any(|f| f == "discover") {
        return false;
    }
    flags.iter().enumerate().any(|(i, f)| {
        let pattern = if f == "-p" || f == "--pattern" {
            flags.get(i + 1).map(String::as_str)
        } else {
            f.strip_prefix("--pattern=")
                .or_else(|| f.strip_prefix("-p"))
        };
        pattern.is_some_and(|p| !p.contains(['*', '?', '[']))
    })
}

fn runner(argv: &[String]) -> (&'static str, &[String]) {
    let Some((program, rest)) = argv.split_first() else {
        return ("unknown", argv);
    };
    let stem = std::path::Path::new(program)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if stem == "cargo" && rest.first().is_some_and(|arg| arg == "test") {
        return ("cargo", &rest[1..]);
    }
    if stem == "pytest" || stem == "py.test" {
        return ("pytest", rest);
    }
    if stem == "node" && rest.iter().any(|a| a == "--test") {
        return ("node", rest);
    }
    if re!(r"^(?:python(?:\d+(?:\.\d+)?)?|py)$").is_match(&stem) {
        if let Some(i) = rest.iter().position(|a| a == "-m") {
            if !rest[..i]
                .iter()
                .any(|s| s.starts_with("-c") || s.ends_with(".py") || s == "--")
            {
                return match rest.get(i + 1).map(String::as_str) {
                    Some("unittest") => ("unittest", &rest[i + 2..]),
                    Some("pytest") => ("pytest", &rest[i + 2..]),
                    _ => ("unknown", rest),
                };
            }
        }
    }
    ("unknown", rest)
}
// unittest writes its verdict to stderr. A verbose doctest report on stdout
// can flush later. Only admit a complete, internally consistent report.
fn delayed_doctest(tail: &str) -> bool {
    let mut lines = tail.lines().rev();
    if lines.next() != Some("Test passed.") {
        return false;
    }
    let Some(result) = lines
        .next()
        .and_then(|s| re!(r"^([1-9]\d*) passed and 0 failed\.$").captures(s))
    else {
        return false;
    };
    let Some(totals) = lines
        .next()
        .and_then(|s| re!(r"^(\d+) tests? in (\d+) items?\.$").captures(s))
    else {
        return false;
    };
    let (Ok(total), Ok(items)) = (result[1].parse::<u32>(), totals[2].parse::<u32>()) else {
        return false;
    };
    if result[1] != totals[1] {
        return false;
    }
    let mut item_count = 0u32;
    let mut case_count = 0u32;
    for line in lines.by_ref() {
        if let Some(row) = re!(r"^\s+([1-9]\d*) tests? in .+$").captures(line) {
            let Some(count) = row[1]
                .parse::<u32>()
                .ok()
                .and_then(|n| case_count.checked_add(n))
            else {
                return false;
            };
            case_count = count;
            item_count += 1;
        } else {
            if line != format!("{item_count} items passed all tests:") || case_count != total {
                return false;
            }
            break;
        }
    }
    let Some(untested) = items.checked_sub(item_count) else {
        return false;
    };
    if untested > 0 {
        for _ in 0..untested {
            if !lines
                .next()
                .is_some_and(|line| line.starts_with(' ') && !line.trim().is_empty())
            {
                return false;
            }
        }
        if lines.next() != Some(format!("{untested} items had no tests:").as_str()) {
            return false;
        }
    }
    // A prefix of the verbose output might already have flushed before OK.
    // Require the final example to finish, and reject unrelated output.
    lines.next() == Some("ok")
        && lines.all(|body| {
            body.starts_with(' ')
                || matches!(
                    body,
                    "ok" | "Trying:" | "Expecting:" | "Expecting nothing" | ""
                )
        })
}

fn unittest_timing() -> &'static Regex {
    // A verbose test description can begin with "Ran 2 tests in parallel".
    // Only complete timing lines can establish the count or compete with it.
    re!(r"(?m)^Ran ([0-9]+) tests? in [0-9]+(?:\.[0-9]+)?s[ \t]*$")
}

fn multiple_unittest_summaries(s: &str) -> bool {
    unittest_timing().find_iter(s).nth(1).is_some()
}

fn completion(runner: &str, s: &str) -> (Option<u32>, bool) {
    match runner {
        "cargo" => cargo::completion(s),
        "unittest" => {
            let Some(header) = unittest_timing().captures(s) else {
                return (None, false);
            };
            let n = header[1].parse().ok();
            let verdict = s[header.get(0).unwrap().end()..].trim_start();
            let good = (verdict == "OK"
                || verdict.strip_prefix("OK\n").is_some_and(delayed_doctest))
                && !multiple_unittest_summaries(s);
            (n, good)
        }
        "pytest" => {
            let end = s
                .lines()
                .last()
                .unwrap_or("")
                .trim_matches(|c: char| c == '=' || c.is_whitespace());
            // On failure pytest often puts the failed count first. A pass count
            // by itself does not describe how many cases actually ran.
            let counts = end
                .split_once(" in ")
                .map(|(counts, _)| counts)
                .unwrap_or(end);
            let mut n = None;
            for part in counts.split(", ") {
                let Some(c) = re!(r"^(\d+) (?:passed|failed)$").captures(part) else {
                    continue;
                };
                let Some(count) = c[1].parse::<u32>().ok() else {
                    return (None, false);
                };
                n = n.unwrap_or(0u32).checked_add(count);
                if n.is_none() {
                    return (None, false);
                }
            }
            (
                n,
                re!(r"^\d+ passed(?:, \d+ warnings?)? in [\d.]+s(?: \([\d:]+\))?$").is_match(end),
            )
        }
        "node" => {
            let count = |key: &str| {
                s.lines()
                    .rev()
                    .map(|l| l.trim_start_matches(['#', 'ℹ', ' ']))
                    .find_map(|l| {
                        l.strip_prefix(key)
                            .and_then(|n| n.trim().parse::<u32>().ok())
                    })
            };
            let n = count("tests ");
            (
                n,
                n == count("pass ")
                    && ["fail ", "cancelled ", "skipped ", "todo "]
                        .iter()
                        .all(|k| count(k) == Some(0))
                    && re!(r"(?m)^[#ℹ] duration_ms [\d.]+\z").is_match(s),
            )
        }
        _ => (None, false),
    }
}

// Discovery is a necessary condition for --full, never a proof of project coverage.
// A target suggested by orient must remain a target even if the caller sets --full.
fn targeted(runner: &str, flags: &[String]) -> bool {
    match runner {
        "cargo" => return cargo::targeted(flags),
        "unittest" if flags.iter().any(|s| s == "discover") => {
            if narrow_discovery(flags) {
                return true;
            }
        }
        "node" | "pytest" | "unittest" => {
            let mut value = false;
            for flag in flags {
                if value {
                    value = false;
                    continue;
                }
                value = matches!(
                    (runner, flag.as_str()),
                    (
                        "node",
                        "--test-reporter" | "--test-concurrency" | "--test-timeout"
                    ) | ("pytest", "--maxfail" | "--tb" | "--color" | "--durations")
                );
                if !(flag.starts_with('-') || runner == "pytest" && flag == ".") {
                    return true;
                }
            }
        }
        _ => return false,
    }
    flags.iter().any(|f| {
        f.contains("::")
            || matches!(
                f.as_str(),
                "-m" | "--lf" | "--last-failed" | "--collect-only" | "--co" | "--test-only"
            )
            || f.starts_with("-k")
            || f.starts_with("--deselect")
            || f.starts_with("--ignore")
            || (runner == "pytest" && f.starts_with("-m"))
            || f.starts_with("--test-name-pattern")
            || f.starts_with("--test-skip-pattern")
            || f.starts_with("--test-shard")
    })
}

pub(super) fn analyze(a: &Args, c: &Capture, issue: Option<&str>) -> Outcome {
    let text = crate::exec::decode_child_output(&c.raw);
    let plain = ap_sieve::strip_ansi(&text);
    let clean = plain.replace("\r\n", "\n");
    let s = clean.trim_end();
    let (runner, flags) = runner(&a.command);
    let (mut tests, complete) = completion(runner, s);
    let competing = runner == "unittest" && !complete && multiple_unittest_summaries(s);
    if competing {
        tests = if c.code == 1 && issue.is_none() && !c.timed_out && !c.truncated && !c.interrupted
        {
            unittest::failed_count(s, flags)
        } else {
            None
        };
    }
    let mut file_only_results = 0;
    let mut missing = a
        .require_test
        .iter()
        .collect::<std::collections::BTreeSet<_>>();
    if runner == "node" {
        for line in re!(r"(?m)^[ \t]*ok \d+ - (.+)$").captures_iter(s) {
            let name = line[1].trim();
            if re!(r"(?i)\.[cm]?[jt]sx?$").is_match(name) {
                file_only_results += 1;
            } else {
                missing.retain(|key| key.as_str() != name);
            }
        }
    }
    let filtered = targeted(runner, flags);
    let invalid = if c.timed_out {
        Some("timeout")
    } else if c.truncated {
        Some("output exceeds limit")
    } else if c.interrupted || c.code < 0 {
        Some("interrupted")
    } else if s.is_empty() {
        Some("missing output")
    } else if competing && tests.is_none() {
        Some("conflicting test summaries")
    } else if tests == Some(0) || (runner == "pytest" && c.code == 5) {
        Some("zero tests")
    } else if issue.is_some() {
        issue
    } else if runner=="unknown" {
        Some("unrecognized test runner")
    } else if c.code != 0 && tests.is_none() && !re!(r"(?m)^(?:FAIL: |ERROR: |FAILED |ERROR |✖ |not ok )").is_match(s) {
        Some("test execution did not produce a recognized result")
    } else if c.code != 0 {
        None
    } else if !complete || tests.is_none() {
        Some("missing or incomplete test summary")
    } else if re!(r"(?m)^(?:FAIL: |ERROR: |FAILED |ERROR |✖ |not ok |FAILED\b|Traceback \(most recent call last\):|AssertionError:)").is_match(s){
        Some("conflicting failure evidence")
    } else if a.expect.is_some() && tests != a.expect {
        Some("unexpected test count")
    } else if runner != "unittest" && !missing.is_empty(){
        Some("required named Node TAP test missing")
    } else if file_only_results!=0 && !a.file_tests {
        Some("Node only reported file execution for some results. Require a named TAP test or explicitly use --file-tests")
    } else if a.full && filtered {
        Some("filtered test selection cannot prove full coverage")
    } else if runner == "unittest" && !a.require_test.is_empty() {
        let verbose = flags.iter().any(|f| matches!(f.as_str(), "-v" | "--verbose"));
        match tests
            .filter(|_| verbose)
            .and_then(|n| super::reuse::unittest_roster(&c.raw, n, &a.require_test))
        {
            Some(true) => None,
            Some(false) => Some("unittest IDs or occurrence counts differ from the required list"),
            None => Some("required unittest IDs need complete standard verbose output (-v)"),
        }
    } else {
        None
    };
    let status = if invalid.is_some() {
        "unknown"
    } else if c.code != 0 {
        "failed"
    } else {
        "passed"
    };
    let (failure_count, failures) = if status == "passed" {
        (0, Vec::new())
    } else if runner == "cargo" {
        cargo::issues(s)
    } else {
        issues(s, runner == "pytest" && status == "failed" && c.code == 1)
    };
    let failure = if status == "passed" {
        None
    } else {
        failures.first().cloned().or_else(|| detail(s))
    };
    let zero_tests_cause = if runner == "unittest"
        && invalid == Some("zero tests")
        && issue.is_none()
        && matches!(c.code, 1 | 5)
    {
        startup::diagnose(&clean, flags, failure_count).filter(|cause| {
            c.code == 5
                || matches!(
                    cause,
                    startup::Cause::ClassSetup | startup::Cause::ModuleSetup
                )
        })
    } else {
        None
    };
    let assertion_tails = if runner == "unittest"
        && status == "failed"
        && c.code == 1
        && failure_count == failures.len()
        && !competing
        && c.raw.len() <= 512 * 1024
        && !c.raw.contains(&0x1b)
    {
        tests
            .and_then(|n| unittest::assertion_tails(s, flags, n, &failures))
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    Outcome {
        assertion_tails,
        zero_tests_cause,
        status: status.into(),
        runner: runner.into(),
        selection: (runner != "unknown")
            .then(|| (if filtered { "targeted" } else { "discovery" }).to_owned()),
        tests,
        reason: invalid.map(str::to_owned),
        failure,
        failure_count,
        file_only_results,
        omitted_failures: failure_count.saturating_sub(failures.len()),
        failures,
    }
}
// Recheck the declared roster against the raw output in this same receipt.
// A named Node check can require a subset, unlike verbose unittest discovery.
pub(super) fn confirms_roster(r: &Record, raw: &[u8], tests: u32) -> bool {
    r.scope == "full"
        && r.outcome.runner == "unittest"
        && r.outcome.selection.as_deref() == Some("discovery")
        && !r.file_tests
        && r.required_tests.len() == tests as usize
        && r.expected.map_or(true, |n| n == tests)
        && super::reuse::unittest_roster(raw, tests, &r.required_tests) == Some(true)
}

pub(super) fn localized(reason: &str) -> &str {
    match reason {
        "timeout" => "检查超时，未确认完成。",
        "expired" => "记录已超过一小时或系统时钟发生变化。",
        "zero tests" => "没有运行任何测试。",
        "conflicting test summaries" => "出现多份测试摘要，无法确认执行数量。",
        "interrupted" => "运行被中断。",
        "inputs or environment changed" => "项目输入或执行环境已改变，旧记录只供回看。",
        "inputs changed during execution" => "执行期间项目输入发生了变化。",
        "missing output" => "没有捕获到测试输出。",
        "missing or incomplete test summary" => "未找到完整的测试结束摘要。",
        "output exceeds limit" => "输出超过保留上限，原文不完整。",
        "conflicting failure evidence" => "摘要与失败记录相互矛盾。",
        "unrecognized test runner" => "无法从该命令确认测试范围。",
        "Newer check incomplete. Showing previous evidence only." => {
            "新的检查未完成，下面只保留上次可读记录。"
        }
        "tests changed" => "测试文件已经改变。",
        "source/config changed" => "源码或项目配置已经改变。",
        "watched files changed" => "指定的输入文件已经改变。",
        "runner/environment changed" => "执行程序或环境已经改变。",
        "test execution did not produce a recognized result" => "未识别到测试结果。",
        "unexpected test count" => "测试数与预期不符。",
        "unittest IDs or occurrence counts differ from the required list" => "unittest 用例全名或执行次数与指定名单不符。",
        "required unittest IDs need complete standard verbose output (-v)" => "核对 unittest 名单需要完整的标准详细输出，请使用 -v。",
        "required named Node TAP test missing"=>"没有找到指定的 Node TAP 测试名称。",
        "Node only reported file execution for some results. Require a named TAP test or explicitly use --file-tests"=>"Node 仅证明部分文件完成运行。请核对具名测试，或确认项目以文件为验收单位后指定 --file-tests。",
        "filtered test selection cannot prove full coverage" => "命令筛选了测试，无法验收全量。",
        "No check recorded in this directory" => "当前目录尚无检查记录。",
        "Evidence changed or damaged" => "检查记录已变动或损坏。",
        "Check unavailable, incomplete or still running" => "检查尚未完成或缺少记录。",
        _ => reason,
    }
}

pub(super) fn receipt(
    r: &Record,
    stale: Option<&str>,
    replayed: bool,
    zh: bool,
) -> serde_json::Value {
    let status = if stale.is_some() && replayed {
        "stale"
    } else if replayed && r.outcome.status == "passed" {
        "recorded"
    } else {
        r.outcome.status.as_str()
    };
    let ok = status == "passed" && stale.is_none();
    let accepted = ok && r.scope == "full";
    let next = match (status, accepted, zh) {
        ("failed", _, true) => "先核对失败位置和断言。修复后复测该用例，并用 --full 运行完整测试。",
        ("failed", _, false) => {
            "Check the failing assertion, fix it, then rerun the case and the full suite."
        }
        ("passed", false, true) => "仅局部通过。请用 ap check --full -- <完整测试命令> 验收。",
        ("passed", false, false) => {
            "Partial only. Run ap check --full -- <suite command> for full verification."
        }
        (_, true, true) => "本次声明的全量测试通过。验收仅限已跟踪的输入。",
        (_, true, false) => "Declared suite passed for the tracked inputs.",
        (_, _, true) => "不能据此验收。检查原文，确认输入后显式运行测试。",
        _ => "Unverified. Inspect the evidence and run a fresh explicit check.",
    };
    let mut obj = serde_json::to_value(r).expect("valid receipt");
    if status != "failed" || stale.is_some() {
        obj.as_object_mut()
            .expect("receipt")
            .remove("assertion_tails");
    }
    obj["status"] = status.into();
    obj["ok"] = ok.into();
    obj["accepted"] = accepted.into();
    obj["replayed"] = replayed.into();
    obj["scope_id"] = super::resume::scope_id(r).into();
    // Watch the exact command and input identity independently of a caller's
    // coverage declaration. Stale and older records cannot seed a fresh match.
    let selection_id = r
        .inputs
        .as_ref()
        .filter(|_| stale.is_none() && r.tracked.is_some() && r.outcome.selection.is_some())
        .map(|inputs| {
            let mut key = blake3::Hasher::new_derive_key("ap.check.selection.v1");
            for part in [&r.project, &r.command_hash, inputs] {
                key.update(&(part.len() as u64).to_le_bytes());
                key.update(part.as_bytes());
            }
            key.finalize().to_hex().to_string()
        });
    obj["selection_id"] = serde_json::json!(selection_id);
    obj["recorded_accepted"] = (r.outcome.status == "passed" && r.scope == "full").into();
    obj["verified_now"] = (accepted && !replayed).into();
    obj["recorded_status"] = r.outcome.status.as_str().into();
    obj["stale"] = stale.is_some().into();
    if let Some(reason) = stale {
        obj["reason"] = reason.into();
    }
    obj["raw"] = "ap check last --raw".into();
    obj["next"] = next.into();
    if let Some(cause) = r.outcome.zero_tests_cause {
        if stale.is_none() && status == "unknown" {
            obj["next"] = cause.next(zh).into();
        } else {
            obj.as_object_mut()
                .expect("receipt")
                .remove("zero_tests_cause");
        }
    }
    if status == "recorded" {
        obj["next"] = match (zh, r.scope.as_str()) {
            (true, "full") => "上次声明的全量测试通过。此次仅回看，没有重新执行。",
            (true, _) => "上次仅局部通过，仍需显式运行完整测试。",
            (false, "full") => "The recorded suite passed. This lookup did not run a new check.",
            (false, _) => "Only the recorded subset passed. Run the full suite explicitly.",
        }
        .into();
    }
    // A fresh receipt may be valid for the running process even when it
    // cannot attest the inputs for a later reader. Preserve the command
    // field for older clients. Absence of this hint never authorizes a read.
    if !replayed
        && r.version == 2
        && r.tracked.is_none()
        && r.inputs.is_some()
        && super::current_raw_id(r, stale.is_some()).is_some()
    {
        obj["raw_unavailable"] = "inputs_unconfirmed".into();
        let notice = if zh {
            "原始输入无法核实，无法按本次编号取回原文。请保留本次结果。"
        } else {
            "Original inputs are unconfirmed. Keep this result. Raw output cannot be retrieved by this ID."
        };
        obj["next"] = format!("{} {notice}", obj["next"].as_str().unwrap_or_default()).into();
    }
    obj
}

// Compare only the bytes that came with this receipt. Never persist these
// positions or issue another lookup that could observe a different run.
pub(super) fn with_line_evidence(
    r: &Record,
    raw: &[u8],
    stale: Option<&str>,
    replayed: bool,
    zh: bool,
) -> serde_json::Value {
    let mut info = receipt(r, stale, replayed, zh);
    let outcome = &r.outcome;
    if outcome.runner == "unittest"
        && outcome.status == "failed"
        && r.exit_code == 1
        && r.version == 2
        && r.inputs.is_some()
        && r.tracked.is_some()
        && super::current_raw_id(r, stale.is_some()).is_some()
        && outcome.failure_count == outcome.failures.len()
    {
        if let Some(lines) = outcome
            .tests
            .and_then(|n| unittest::complete_lines(raw, n, &outcome.failures))
        {
            if !lines.is_empty()
                && super::now()
                    .is_ok_and(|now| !super::resume::expired(r.timestamp, r.expires_at, now))
            {
                info["complete_assertion_lines"] = serde_json::json!(lines);
            }
        }
    }
    info
}

pub(super) fn show(args: &Args, r: &Record, raw: &[u8], stale: Option<&str>) -> i32 {
    let replayed = args.action.is_some();
    let info = if args.json {
        with_line_evidence(r, raw, stale, replayed, args.zh)
    } else {
        receipt(r, stale, replayed, args.zh)
    };
    let status = info["status"].as_str().unwrap_or("unknown");
    let ok = info["ok"] == true;
    let next = info["next"].as_str().unwrap_or_default();
    if args.json {
        println!("{info}");
    } else {
        let label = match (status, args.zh) {
            ("stale", true) => "已过期".into(),
            ("recorded", true) => "上次通过".into(),
            ("passed", true) => "通过".into(),
            ("failed", true) => "失败".into(),
            ("unknown", true) => "未确认".into(),
            _ => status.to_uppercase(),
        };
        let scope = match (r.scope.as_str(), args.zh) {
            ("full", true) if r.outcome.selection.as_deref() == Some("targeted") => {
                "已筛选，不能确认全量"
            }
            ("full", false) if r.outcome.selection.as_deref() == Some("targeted") => {
                "targeted, full unverified"
            }
            ("full", true) => "全量",
            ("partial", true) => "局部",
            (s, _) => s,
        };
        let tests = r.outcome.tests.map_or("?".into(), |n| n.to_string());
        if args.zh {
            println!(
                "{label}  [{scope}]  {}  {} 项  退出码 {}  {} ms{}",
                r.outcome.runner,
                tests,
                r.exit_code,
                r.elapsed_ms,
                if replayed { "  [仅回看]" } else { "" }
            );
        } else {
            println!(
                "{label}  [{scope}]  {}  tests={}  exit={}  {}ms{}",
                r.outcome.runner,
                tests,
                r.exit_code,
                r.elapsed_ms,
                if replayed { "  [last]" } else { "" }
            );
        }
        if let Some(reason) = stale.or(r.outcome.reason.as_deref()) {
            println!("  {}", if args.zh { localized(reason) } else { reason });
        }
        if r.outcome.file_only_results > 0 {
            println!(
                "  {} {}",
                r.outcome.file_only_results,
                if args.zh {
                    "项只证明文件执行完成"
                } else {
                    "file-level results"
                }
            );
        }
        if r.outcome.failure_count > 1 {
            if args.zh {
                println!("  共 {} 处失败或错误", r.outcome.failure_count);
            } else {
                println!("  {} failures or errors", r.outcome.failure_count);
            }
        }
        for (i, f) in r
            .outcome
            .failure
            .iter()
            .chain(r.outcome.failures.iter().skip(1))
            .enumerate()
        {
            for item in [&f.name, &f.location, &f.assertion].into_iter().flatten() {
                println!("  {item}");
            }
            if let Some(tail) = r.outcome.assertion_tails.iter().find(|end| {
                end.detail_index == i + 1
                    && !end.text.is_empty()
                    && status == "failed"
                    && stale.is_none()
            }) {
                if args.zh {
                    println!(
                        "  断言末尾（中间省略 {} 个字符） {}",
                        tail.omitted_chars, tail.text
                    );
                } else {
                    println!(
                        "  Assertion tail ({} characters omitted) {}",
                        tail.omitted_chars, tail.text
                    );
                }
            }
            if f.assertion.is_none() {
                for line in &f.excerpt {
                    println!("  {line}");
                }
            }
        }
        let unavailable = info["raw_unavailable"] == "inputs_unconfirmed";
        if r.outcome.omitted_failures > 0 && unavailable {
            if args.zh {
                println!("另有 {} 处未显示。", r.outcome.omitted_failures);
            } else {
                println!("{} more not shown.", r.outcome.omitted_failures);
            }
        } else if r.outcome.omitted_failures > 0 {
            if args.zh {
                println!("另有 {} 处，可用下方命令回看。", r.outcome.omitted_failures);
            } else {
                println!(
                    "{} more. See the command below.",
                    r.outcome.omitted_failures
                );
            }
        }
        let remaining = r
            .expires_at
            .saturating_sub(super::now().unwrap_or(r.expires_at));
        let validity = match (args.zh, stale.is_some()) {
            (true, true) => "历史记录".to_owned(),
            (false, true) => "historical only".to_owned(),
            (true, false) => format!("剩余有效期 {} 分 {} 秒", remaining / 60, remaining % 60),
            (false, false) => format!("expires in {}m {}s", remaining / 60, remaining % 60),
        };
        if unavailable {
            println!("{next}");
        } else if let Some(id) = super::current_raw_id(r, stale.is_some()) {
            println!("{next}\n  ap check last --raw --if-id {id}    {validity}");
        } else {
            let note = if args.zh {
                "仅查看最新记录"
            } else {
                "latest only"
            };
            println!("{next}\n  ap check last --raw    {note}, {validity}");
        }
    }
    if status == "stale" {
        2
    } else if r.exit_code != 0 {
        r.exit_code
    } else if ok {
        0
    } else {
        2
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_runner_does_not_infer_a_test_command() {
        let (name, arguments) = runner(&[]);
        assert_eq!(name, "unknown");
        assert!(arguments.is_empty());
    }

    #[test]
    fn only_explicitly_unconfirmed_inputs_advise_against_a_bound_read() {
        let mut record:Record=serde_json::from_value(serde_json::json!({
            "version":2,"id":"0123456789abcdef0123456789abcdef","project":"pages",
            "command_hash":"digest","program":"python","watch":[],"inputs":"fingerprint",
            "tracked":null,"files":2,"timestamp":1,"expires_at":2,"elapsed_ms":3,
            "scope":"partial","expected":null,"required_tests":[],"file_tests":false,
            "exit_code":1,"timed_out":false,"truncated":false,"interrupted":false,
            "status":"failed","tests":1,"runner":"unittest","selection":"targeted","reason":null,
            "failure":null,"failure_count":0,"file_only_results":0,"failures":[],"omitted_failures":0
        })).unwrap();
        let now = receipt(&record, None, false, false);
        assert_eq!(now["raw_unavailable"], "inputs_unconfirmed");
        assert_eq!(now["status"], "failed");
        assert_eq!(now["raw"], "ap check last --raw");
        let no_hint = |value: serde_json::Value| assert!(value.get("raw_unavailable").is_none());
        no_hint(receipt(&record, None, true, false));
        no_hint(receipt(&record, Some("expired"), false, false));
        record.truncated = true;
        no_hint(receipt(&record, None, false, false));
        record.truncated = false;
        record.inputs = None;
        no_hint(receipt(&record, None, false, false));
    }

    #[test]
    fn discovery_distinguishes_a_literal_file_from_a_pattern() {
        let filtered = |args: &[&str]| {
            narrow_discovery(&args.iter().map(|v| v.to_string()).collect::<Vec<_>>())
        };
        for args in [
            &["discover", "-p", "test_tax.py"][..],
            &["discover", "--pattern=test_tax.py"],
            &["discover", "-ptest_tax.py"],
        ] {
            assert!(filtered(args));
        }
        assert!(!filtered(&["discover", "-p", "test*.py"]));
    }

    #[test]
    fn unittest_only_allows_a_complete_doctest_report_after_its_verdict() {
        let header = "Ran 2 tests in 0.01s\n\n";
        let tail = concat!(
            "Trying:\n    1 + 1\nExpecting:\n    2\nok\n",
            "1 items passed all tests:\n   1 tests in fees\n",
            "1 tests in 1 items.\n1 passed and 0 failed.\nTest passed."
        );
        let valid = format!("{header}OK\n{tail}");
        assert_eq!(completion("unittest", &valid), (Some(2), true));
        let with_untested = valid
            .replace(
                "1 items passed",
                "1 items had no tests:\n    lib\n1 items passed",
            )
            .replace("in 1 items.", "in 2 items.");
        assert_eq!(completion("unittest", &with_untested), (Some(2), true));
        assert_eq!(
            completion("unittest", &format!("{tail}\n{header}OK")),
            (Some(2), true)
        );
        for text in [
            format!("{header}FAILED (errors=1)\n{tail}"),
            format!("{header}OK\nTest passed."),
            format!("{header}OK\nunexpected log\n{tail}"),
            format!("{header}OK\n{valid}"),
            valid.replace("1 passed and 0 failed", "1 passed and 1 failed"),
            valid.replace("1 tests in fees", "2 tests in fees"),
            valid.replace("1 tests in 1 items", "3 tests in 1 items"),
            valid.replace("in 1 items.", "in 2 items."),
            valid.replace("ok\n", ""),
            with_untested.replace("1 items had", "2 items had"),
            with_untested.replace("    lib\n", ""),
            valid.replace("Test passed.", ""),
        ] {
            assert!(!completion("unittest", &text).1, "{text}");
        }
    }

    #[test]
    fn verbose_descriptions_do_not_conflict_with_the_actual_test_count() {
        for label in ["Ran 2 tests in parallel", "Ran 1 test in 0.20s per file"] {
            let text = format!("{label} ... ok\n---\nRan 1 test in 0.002s\n\nOK");
            assert_eq!(completion("unittest", &text), (Some(1), true));
            assert!(!multiple_unittest_summaries(&text));
            assert!(multiple_unittest_summaries(&format!(
                "{text}\nRan 0 tests in 0.000s\n\nNO TESTS RAN"
            )));
        }
    }

    #[test]
    fn failed_pytest_counts_include_passes_without_counting_warnings() {
        assert_eq!(
            completion("pytest", "== 1 failed, 3 passed, 2 warnings in 0.25s =="),
            (Some(4), false)
        );
        assert_eq!(completion("pytest", "1 passed in 0.01s"), (Some(1), true));
        assert_eq!(
            completion("pytest", "1 passed, 3 deselected in 0.01s"),
            (Some(1), false)
        );
    }

    #[test]
    fn a_file_or_named_target_cannot_be_promoted_to_a_complete_suite() {
        for (cmd, subset) in [
            (
                "python -m unittest discover -s tests -p test_amount.py",
                true,
            ),
            ("python -m unittest test_amount", true),
            ("python -m pytest tests/test_amount.py", true),
            ("pytest -q tests/test_amount.py::test_small", true),
            ("node --test checkout.test.js", true),
            ("node --test --test-shard=1/2", true),
            ("cargo test --test amount", true),
            ("cargo test -- --skip long", true),
            ("cargo test --workspace --locked -- --test-threads=2", false),
            ("pytest -q", false),
            ("node --test --test-reporter tap", false),
            ("python -B -m unittest discover -v", false),
        ] {
            let args = cmd.split_whitespace().map(String::from).collect::<Vec<_>>();
            let (kind, flags) = runner(&args);
            assert_ne!(kind, "unknown");
            assert_eq!(targeted(kind, flags), subset, "{cmd}");
        }
    }

    #[test]
    fn mixed_unittest_failures_stay_with_their_own_frames() {
        let text="ERROR: test_quantity (Cart)\nTraceback (most recent call last):\n  File \"test_cart.py\", line 8, in test_quantity\nKeyError: 'quantity'\n========\nFAIL: test_total (Cart)\n  File \"test_cart.py\", line 14, in test_total\nAssertionError: 4 != 8\n";
        let (n, found) = issues(text, false);
        assert_eq!(n, 2);
        assert_eq!(found[0].location.as_deref(), Some("test_cart.py:8"));
        assert_eq!(found[0].assertion.as_deref(), Some("KeyError: 'quantity'"));
        assert_eq!(found[1].location.as_deref(), Some("test_cart.py:14"));
        assert_eq!(
            found[1].assertion.as_deref(),
            Some("AssertionError: 4 != 8")
        );
        let (n, found) = issues(&text.repeat(6), false);
        assert_eq!((n, found.len()), (12, 6));
    }

    #[test]
    fn tap_error_block_uses_the_assertion_frame() {
        let text="not ok 1 - total\n  ---\n  location: 'subtotal.cjs:3:1'\n  error: |-\n    sum exceeds cap\n\n    9 !== 8\n  stack: |-\n    TestContext.<anonymous> (subtotal.cjs:9:11)\n    Test.run (node:test:1:2)\n  ...";
        let f = detail(text).unwrap();
        assert_eq!(f.location.as_deref(), Some("subtotal.cjs:9:11"));
        assert_eq!(f.assertion.as_deref(), Some("sum exceeds cap\n\n9 !== 8"));
    }
}
