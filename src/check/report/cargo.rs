//! Standard Cargo/libtest text only. One command may produce several test binaries.
use super::{short, Failure};
use regex::Regex;

pub(super) fn targeted(flags: &[String]) -> bool {
    let mut harness = false;
    let mut threads = false;
    for flag in flags {
        let arg = flag.as_str();
        if threads {
            if !arg.parse::<u32>().is_ok_and(|n| n > 0) {
                return true;
            }
            threads = false;
        } else if !harness && arg == "--" {
            harness = true;
        } else if matches!(arg, "-q" | "--quiet") {
            continue;
        } else if harness {
            match arg {
                "--test-threads" => threads = true,
                "--nocapture" | "--no-capture" | "--show-output" => (),
                _ if arg.starts_with("--test-threads=") => (),
                _ => return true,
            }
        } else if !matches!(
            arg,
            "--workspace"
                | "--all"
                | "--locked"
                | "--offline"
                | "--frozen"
                | "--all-targets"
                | "--release"
                | "--all-features"
                | "--verbose"
                | "-v"
                | "--no-fail-fast"
                | "--color=never"
        ) {
            return true;
        }
    }
    threads
}

pub(super) fn completion(s: &str) -> (Option<u32>, bool) {
    let mut pending = None;
    let mut total = None;
    let mut complete = true;
    for line in s.lines() {
        if let Some(caps) = re!(r"^running (\d+) tests?$").captures(line) {
            if pending.is_some() {
                return (None, false);
            }
            pending = caps[1].parse::<u32>().ok();
        } else if line.starts_with("test result:") {
            let Some(row) = re!(r"^test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored; (\d+) measured; (\d+) filtered out; finished in [\d.]+s$").captures(line) else {
                return (None, false);
            };
            let [Some(pass), Some(fail), Some(skip), Some(bench), Some(filtered)] =
                [2usize, 3, 4, 5, 6].map(|i| row[i].parse::<u32>().ok())
            else {
                return (None, false);
            };
            let Some(n) = pass.checked_add(fail) else {
                return (None, false);
            };
            let Some(expected) = n.checked_add(skip).and_then(|n| n.checked_add(bench)) else {
                return (None, false);
            };
            if pending.take() != Some(expected) {
                return (None, false);
            }
            complete &= &row[1] == "ok" && fail == 0 && skip == 0 && bench == 0 && filtered == 0;
            total = total.unwrap_or(0u32).checked_add(n);
            if total.is_none() {
                return (None, false);
            }
        } else if line.starts_with("test ") && line.ends_with(" ... FAILED") {
            complete = false;
        }
    }
    (total, total.is_some() && pending.is_none() && complete)
}

pub(super) fn issues(s: &str) -> (usize, Vec<Failure>) {
    let mut failures = Vec::new();
    let mut blocks = re!(r"(?m)^---- (.+?) stdout ----$")
        .captures_iter(s)
        .peekable();
    let mut n = 0;
    while let Some(block) = blocks.next() {
        n += 1;
        if failures.len() >= 6 {
            continue;
        }
        let end = blocks
            .peek()
            .and_then(|c| c.get(0))
            .map_or(s.len(), |m| m.start());
        let body = &s[block.get(0).unwrap().end()..end];
        let mut lines = body.lines();
        let location = lines.find_map(|line| {
            re!(r"^thread '.+'(?: \(\d+\))? panicked at (.+:\d+:\d+):$")
                .captures(line)
                .map(|c| short(&c[1]))
        });
        let mut excerpt = Vec::new();
        if location.is_some() {
            if let Some(reason) = lines.next().map(str::trim).filter(|l| !l.is_empty()) {
                excerpt.push(short(reason));
                for line in lines.take(2).map(str::trim) {
                    if !line.starts_with("left:") && !line.starts_with("right:") {
                        break;
                    }
                    excerpt.push(short(line));
                }
            }
        }
        failures.push(Failure {
            name: Some(short(&block[1])),
            location,
            assertion: (!excerpt.is_empty()).then(|| short(&excerpt.join("  "))),
            excerpt,
        });
    }
    (n, failures)
}

#[cfg(test)]
mod tests {
    use super::*;
    const OK: &str = "running 1 test\ntest exact ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s";
    #[test]
    fn account_for_all_binaries_and_reject_unfinished_or_filtered_runs() {
        assert_eq!(completion(&format!("{OK}\n{OK}")), (Some(2), true));
        for line in [
            format!("{OK}\nrunning 2 tests"),
            OK.replace("0 filtered", "2 filtered"),
            OK.replace("running 1 test", "running 2 tests"),
            OK.replace(" ... ok", " ... FAILED"),
            OK.replace(
                "1 passed; 0 failed; 0 ignored",
                "0 passed; 0 failed; 1 ignored",
            ),
        ] {
            assert!(!completion(&line).1);
        }
    }
    #[test]
    fn libtest_failure_details_are_local_to_their_case() {
        let out = "---- bill::fee stdout ----\n\nthread 'bill::fee' (41) panicked at tests\\bill.rs:1:20:\nexpected cost\n  left: 0\n right: 3\nother log\n---- tax stdout ----\nthread 'tax' panicked at src/lib.rs:3:4:\nempty input";
        let (n, items) = issues(out);
        assert_eq!(n, 2);
        assert_eq!(items[0].location.as_deref(), Some("tests\\bill.rs:1:20"));
        assert_eq!(
            items[0].assertion.as_deref(),
            Some("expected cost  left: 0  right: 3")
        );
        assert_eq!(items[1].assertion.as_deref(), Some("empty input"));
    }
}
