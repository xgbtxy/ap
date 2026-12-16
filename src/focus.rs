//! One task-scoped orientation for the existing CLI and MCP entry points.
//! Keep repository content as data. No shell, interpreter or test is started.
mod locate;
mod plan;

use clap::Parser;
use serde_json::{json, Value};
use std::path::{Component, Path, PathBuf};

#[derive(Parser)]
#[command(
    name = "ap orient",
    about = "Find relevant code, tests and proposed local test arguments. Does not execute them."
)]
struct Request {
    #[arg(default_value = ".")]
    path: PathBuf,
    /// A short description, identifier, or error.
    #[arg(long, required_unless_present = "failure", conflicts_with = "failure")]
    task: Option<String>,
    /// Locate the Nth unittest failure saved by ap check here, starting at 1.
    #[arg(long, value_parser=clap::value_parser!(u32).range(1..))]
    failure: Option<u32>,
    /// Require that the saved check still has this ID.
    #[arg(long, requires = "failure")]
    if_id: Option<String>,
    /// Return the same object as MCP structuredContent.
    #[arg(long)]
    json: bool,
}

fn checked_root(path: &Path) -> Result<PathBuf, String> {
    let invalid =
        || "Use a readable local project directory without links or parent traversal.".to_string();
    if path.as_os_str().is_empty() || path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(invalid());
    }
    #[cfg(windows)]
    {
        use std::path::Prefix;
        if path
            .components()
            .any(|c| matches!(c,Component::Prefix(p) if !matches!(p.kind(),Prefix::Disk(_))))
            || (path.has_root() && !path.is_absolute())
        {
            return Err(invalid());
        }
    }
    let full = std::path::absolute(path).map_err(|_| invalid())?;
    if full.parent().is_none() {
        return Err(invalid());
    }
    for component in full.ancestors() {
        let m = component.symlink_metadata().map_err(|_| invalid())?;
        if !m.is_dir() || m.is_symlink() {
            return Err(invalid());
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            if m.file_attributes() & (0x400 | 0x1000) != 0 {
                return Err(invalid());
            }
        }
    }
    Ok(full)
}

// Only discard an earlier sentence when the user explicitly starts a new
// whole-method request naming the same target. Keep filters in that request.
fn current_scope<'a>(task: &'a str, id: &str) -> &'a str {
    let text = task.trim_end_matches('。');
    let Some((prior, tail)) = text.rsplit_once('。').or_else(|| text.rsplit_once(". ")) else {
        return task;
    };
    // "Now" alone cannot cancel an exclusion or a contradictory instruction.
    let prior = prior.trim().to_ascii_lowercase();
    if prior.contains(". ")
        || prior.contains('。')
        || ![
            "last time ",
            "last run ",
            "the last run ",
            "previously ",
            "上次",
            "之前",
        ]
        .iter()
        .any(|p| prior.starts_with(p))
    {
        return task;
    }
    let tail = tail.trim();
    if !tail.contains(id) {
        return task;
    }
    let lower = tail.to_ascii_lowercase();
    if (lower.starts_with("now ") || lower.starts_with("这次") || lower.starts_with("本次"))
        && ["entire ", "all subtests", "every subtest", "全部", "所有"]
            .iter()
            .any(|phrase| lower.contains(phrase))
    {
        tail
    } else {
        task
    }
}

// "Only run <method>" selects the method. "Only run <part> in <method>"
// selects less. Anchor both sides to the actual selector, never to a number
// alone (the task may also mention a runtime version or a previous failure).
fn restricts_method(task: &str, id: &str) -> bool {
    let Some((before, after)) = task.split_once(id) else {
        return false;
    };
    let before = before
        .trim_end_matches([' ', '\t', '\x60'])
        .to_ascii_lowercase();
    let after = after
        .trim_start_matches([' ', '\t', '\x60'])
        .to_ascii_lowercase();
    let at_end = |s: &str| before.split_whitespace().next_back() == Some(s);
    if ((at_end("limit") || at_end("restrict")) && after.starts_with("to "))
        || ((at_end("in") || at_end("of")) && before.split_whitespace().any(|w| w == "only"))
    {
        return true;
    }
    let restricted = |s: &str| s.contains(['只', '仅']);
    let tail = after.trim_start_matches(['里', '中', '，', ',', ' ']);
    if restricted(tail) && !tail.contains("所有") && !tail.contains("全部") {
        return true;
    }
    restricted(&before)
        && (after.starts_with(['里', '中'])
            || tail.strip_prefix('的').is_some_and(|part| {
                let part = part.trim_start();
                !part.starts_with("所有") && !part.starts_with("全部") && !part.starts_with("完整")
            }))
}

// Separate a complete environment sentence only at a request boundary.
// Preserve all other restrictions, including a second Python version bound.
fn runtime_scope(task: &str, measured: bool) -> Option<&str> {
    static RUNTIME: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(
            r"(?i)^(?:the python (?P<runtime>runtime )?version must be at least \d+\.\d+|python\s*运行环境版本至少为?\s*\d+\.\d+)$"
        ).expect("fixed Python version requirement")
    });
    let text = task.trim_end_matches(['.', '。']);
    for separator in [". ", "。"] {
        let pairs = [
            text.split_once(separator),
            text.rsplit_once(separator)
                .map(|(request, clause)| (clause, request)),
        ];
        for (clause, request) in pairs.into_iter().flatten() {
            let Some(caps) = RUNTIME.captures(clause.trim()) else {
                continue;
            };
            if (measured || caps.name("runtime").is_some() || clause.contains("运行环境"))
                && whole_method(&request.to_ascii_lowercase())
            {
                return Some(request.trim());
            }
        }
    }
    None
}

fn whole_method(task: &str) -> bool {
    [
        "entire ",
        "whole ",
        "every subtest",
        "all subtests",
        "完整运行",
        "整个方法",
        "所有子测试",
        "全部子测试",
    ]
    .iter()
    .any(|phrase| task.contains(phrase))
}

// Only strip a unit already present on the first quantity. Consuming an
// arbitrary word here could turn "only" or "的用例" into a measurement.
fn after_change<'a>(range: &str, join: &str, suffix: &'a str) -> Option<&'a str> {
    let (start, _) = range.rsplit_once(join)?;
    let unit = start
        .trim_start_matches(|ch: char| ch.is_ascii_digit() || matches!(ch, '+' | '-' | '.'))
        .trim();
    Some(suffix.trim_start().strip_prefix(unit)?.trim_start())
}

// A clock field is not a test range by itself. Treat media offsets as
// bounds only with explicit units or timecode context.
fn media_bound(task: &str) -> bool {
    static CONTEXT: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(
            r"(?x)\b(?:timecodes?|timestamps?|(?:clip|track|video|audio|subtitle|segment)\s+offsets?)\b
            | 时间码 | 截取位置 | 分秒记录",
        ).expect("fixed timecode context")
    });
    static FIELD: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(
            r"(?x)(?:\b(?:start|end|begin|finish|stop)\b|起点|终点)\s*(?:[:：]|\bat\b|为|是)\s*
            [0-9]+:[0-5][0-9](?::[0-5][0-9])?(?:\.[0-9]+)?
            (?:\s|[,;。；，]|\.(?:\s|\z)|\z)",
        )
        .expect("fixed timecode boundary")
    });
    if !task.contains(':') {
        return false;
    }
    let media = CONTEXT.is_match(task);
    if media && FIELD.is_match(task) {
        return true;
    }
    if !task.contains("-->") {
        return false;
    }
    // A WebVTT/SRT timing line carries its own context, even without a
    // label. Short clock pairs need an explicit media context.
    static CUE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        let clock = r"[0-9]{2,}:[0-5][0-9](?::[0-5][0-9])?";
        regex::Regex::new(&format!(
            r"(?x){clock}([.,][0-9]{{3}})?[\x20\t]*-->[\x20\t]*
            {clock}([.,][0-9]{{3}})?(?:\s|[,;。；，]|\.(?:\s|\z)|\z)"
        ))
        .expect("fixed subtitle cue")
    });
    CUE.captures_iter(task)
        .any(|m| media || (m.get(1).is_some() && m.get(2).is_some()))
}

// Remove just the labelled schedule fields. A later bound, explicit
// exclusion or argument in the same request must still suppress the plan.
fn without_schedule(task: &str) -> std::borrow::Cow<'_, str> {
    static SCHEDULE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        let field = r"\s*(?:start|begin|end|finish|起点|终点)\s*[:：]\s*
              (?:[0-9]{1,2}:[0-5][0-9](?:\s*(?:am|pm|上午|下午))?
                | [0-9]{1,2}(?:\.[0-5][0-9])?\s*(?:am|pm|上午|下午))
              [\t\x20]*";
        // Parse the labelled note as one clause. Its introducer may use a
        // colon, but its closing delimiter cannot (HH:MM:SS is a cue).
        let delimiter = r"(?:[，,；;。!?！？]|\.\s+|\r?\n)";
        let clock = r"(?:[01][0-9]|2[0-3]):[0-5][0-9]";
        regex::Regex::new(&format!(
            r"(?xi)(?:schedule\s+only|meeting\s+time\s+only|以下只是(?:会议)?日程)
            [\t\x20]*(?:[:：]|{delimiter})
            (?:{field}(?:{delimiter}{field})?
              | \s*{clock}[\t\x20]*-->[\t\x20]*{clock}[\t\x20]*)
            (?:{delimiter}|\.?\z)"
        ))
        .expect("fixed schedule fields")
    });
    if !(task.to_ascii_lowercase().contains("only") || task.contains("日程")) || !whole_method(task)
    {
        return task.into();
    }
    let mut result = String::new();
    let mut end = 0;
    for note in SCHEDULE.find_iter(task) {
        let lead = task[..note.start()].trim_end_matches([' ', '\t']);
        // A comma followed by digits might be the fractional part of
        // subtitle time, not a separator before an independent clause.
        if note.as_str().ends_with([',', '，'])
            && task[note.end()..].starts_with(|c: char| c.is_ascii_digit())
        {
            continue;
        }
        if lead.is_empty() || lead.ends_with(['.', '。', ';', '；', '!', '！', '?', '？', '\n'])
        {
            result.push_str(&task[end..note.start()]);
            result.push(' ');
            end = note.end();
        }
    }
    if end == 0 {
        return task.into();
    }
    result.push_str(&task[end..]);
    result.into()
}

fn numeric_interval(task: &str) -> bool {
    static INTERVAL: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        let number = r"[+-]?[0-9]+(?:\.[0-9]+)?";
        // The endpoints can carry units. Recognize the shape of a range
        // without interpreting its scale or changing the user's bounds.
        let unit = r"(?:[a-zµμ%°℃℉]+(?:/[a-z]+)?|\p{Han}{1,4})";
        let quantity = format!(r"{number}(?:\s*{unit})?");
        let field = format!(r"(?:\s*(?:\({unit}\)|（{unit}）))?\s*[:：]");
        // A period only ends a field at a sentence boundary. Otherwise the
        // regex can backtrack from a decimal and treat 6.1/path as just 6.
        regex::Regex::new(&format!(
            r"(?x)
            \bbetween\s+{quantity}\s+and\s+{number}
            | {quantity}\s*(?:到|至|～|~|…|–|—|\.\.=?|\bto\b|\bthrough\b)\s*{number}
            | [\[(（【]\s*{quantity}\s*[,，]\s*{quantity}\s*[\])）】]
            | \b(?:at\s+(?:least|most)|(?:less|more|greater|fewer)\s+than|up\s+to|above|below|over|under)\s+{number}
            | (?:至少|至多|不少于|不低于|不超过|不高于|大于|小于|超过|低于|高于)为?\s*{number}
            | (?:\b(?:start|begin|stop|end|finish)\b(?:\s+at\b|(?:\s+mark\b)?{field})
                | \b(?:start|end)\s+is\b | (?:起点|终点|起始刻度|终止刻度)\s*(?:是|为|{field}))
                \s*{number}(?:\s*(?P<scale>{unit}))?
                [ \t]*(?:\.(?:\s|\z)|[,;。；，]|\r?\n|\z)
            | (?:从\s*{quantity}\s*开始|到\s*{quantity}\s*结束)
            | {quantity}\s*(?:以上|以下)"
        ))
        .expect("fixed numeric interval")
    });
    // Ignore only the individual range in an explicit background statement.
    // A second bound in the same request must still narrow the selection.
    static DEFAULT_CHANGE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"^(?:after )?(?:the )?(?:(?:[\w-]+ ){0,3}default (?:[\w-]+ ){0,3}|version )changed from $")
            .expect("fixed default change")
    });
    static BEFORE_REQUEST: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"^[.,]\s+(?:run|rerun|verify|check)\b")
            .expect("fixed request after default")
    });
    let whole = whole_method(task);
    INTERVAL.captures_iter(task).any(|fields| {
        if !whole {
            return true;
        }
        let range = fields.get(0).expect("matched interval");
        let prefix = &task[..range.start()];
        // A labelled schedule can sit beside a real measurement. Ignore
        // only that clock field and keep checking the rest of the request.
        if let Some(scale) = fields.name("scale") {
            let lead = prefix.trim_end();
            if matches!(scale.as_str(), "am" | "pm" | "上午" | "下午")
                && (lead.ends_with("schedule only.") || lead.ends_with("只是日程。"))
            {
                return false;
            }
        }
        let suffix = &task[range.end()..];
        if let Some(subject) = prefix.trim_end().strip_suffix('从') {
            let subject = subject.rsplit('。').next().unwrap_or_default().trim();
            if subject.contains(['只', '仅']) {
                return true;
            }
            let join = if range.as_str().contains("升级到") {
                "升级到"
            } else if subject.ends_with("版本") {
                "升到"
            } else if subject.ends_with("默认值") {
                "改到"
            } else {
                return true;
            };
            return !after_change(range.as_str(), join, suffix).is_some_and(|rest| {
                rest.is_empty()
                    || rest.starts_with('。')
                    || rest
                        .strip_prefix('后')
                        .is_some_and(|next| next.starts_with(['，', ',']))
            });
        }
        let Some(rest) = after_change(range.as_str(), "to", suffix) else {
            return true;
        };
        if DEFAULT_CHANGE.is_match(prefix) && BEFORE_REQUEST.is_match(rest) {
            return false;
        }
        !prefix.rsplit_once(". ").is_some_and(|(_, clause)| {
            DEFAULT_CHANGE.is_match(clause) && (matches!(rest, "" | ".") || rest.starts_with(". "))
        })
    })
}

// Ignore one explicitly labelled version note only beside a complete,
// affirmative request for this exact method. Don't strip "only" or the
// version numbers out of arbitrary prose: they may name the test input.
fn without_version_note<'a>(task: &'a str, id: &str) -> &'a str {
    static NOTE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        let version = r"[0-9]+(?:\.[0-9]+)+";
        regex::Regex::new(&format!(
            r"(?i)^(?:the change from {version} to {version} is background only|从 *{version} *到 *{version} *的变更仅作背景)$"
        ))
        .expect("fixed version note")
    });
    if !task.contains("仅作背景") && !task.to_ascii_lowercase().contains("background only") {
        return task;
    }
    let text = task.trim().trim_end_matches(['.', '。']);
    let Some((a, b)) = text
        .split_once('。')
        .or_else(|| text.split_once(". "))
        .or_else(|| text.split_once(".\n"))
        .or_else(|| text.split_once(".\r\n"))
    else {
        return task;
    };
    for (note, request) in [(a.trim(), b.trim()), (b.trim(), a.trim())] {
        let Some((prefix, suffix)) = request.split_once(id) else {
            continue;
        };
        let full = matches!(
            (
                prefix.trim().to_ascii_lowercase().as_str(),
                suffix.trim().to_ascii_lowercase().as_str()
            ),
            ("run the entire" | "run the whole", "method")
                | ("run every subtest of" | "run all subtests of", "")
                | ("完整运行", "整个方法" | "")
                | ("运行", "的所有子测试" | "的全部子测试")
        );
        if full && NOTE.is_match(note) {
            return request;
        }
    }
    task
}

// A unittest method ID cannot select a single iteration of a subTest loop.
fn requests_subtest(task: &str, has_subtests: bool, selector: Option<&str>) -> bool {
    static ARGUMENT: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        // Follow Python's identifier rules, including combining characters
        // after the initial letter. A comparison is not an argument.
        regex::Regex::new(r"\b[_\p{XID_Start}]\p{XID_Continue}*\s*[=＝]\s*[^\s=＝]")
            .expect("fixed named argument")
    });
    static CONDITION: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(
            r"(?x)[\w)]\s*(?:[<>＜＞≤≥≠]|!=)\s*\S
               | \b(?:except|exclude|excluding|omit|skip|matching|just\s+for|only\s+(?:for|on|include|keep)|restrict(?:ed)?\s+to)\b
               | \b(?:do\s+not|don't|don’t|never)\s+(?:run|rerun|execute)\b
               | \bwhere\s+\w+(?:\s+is\b|\s*==)
               | \bfor\s+.+\s+only\b
               | (?:其中|筛选|排除|除去|跳过|仅限|限定为|[仅只]保留|(?:不要|禁止|别)(?:运行|执行|跑))",
        )
        .expect("fixed subtest filter")
    });
    let task = selector.map_or(task, |id| without_version_note(current_scope(task, id), id));
    // A named argument on the test ID sets a narrower scope even when the
    // method uses an alias for self.subTest. Don't interpret == as a filter.
    let attached = selector.is_some_and(|id| {
        task.match_indices(id).any(|(pos, _)| {
            let rest = task[pos + id.len()..].trim_start();
            let rest = rest
                .strip_prefix(['(', '[', '（', '【', '中', '的'])
                .unwrap_or(rest);
            ARGUMENT
                .find(rest.trim_start())
                .is_some_and(|m| m.start() == 0)
        })
    });
    let normalized = without_schedule(task);
    let task = normalized.as_ref();
    let lower = task.to_ascii_lowercase();
    if attached
        || (has_subtests
            && (ARGUMENT.is_match(task)
                || CONDITION.is_match(&lower)
                || media_bound(&lower)
                || numeric_interval(&lower)
                || selector.is_some_and(|id| restricts_method(task, id))))
    {
        return true;
    }
    let words = lower
        .split(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '_' | '-' | '.'))
        .map(|w| w.trim_end_matches('.'));
    let mut plural = false;
    let mut filtered = false;
    let mut every = false;
    for word in words {
        match word {
            "subtest" | "sub-test" | "subcase" | "sub-case" if every => plural = true,
            "subtest" | "sub-test" | "subcase" | "sub-case" => return true,
            "subtests" | "sub-tests" | "subcases" | "sub-cases" => plural = true,
            "only" | "where" | "except" | "matching" | "first" | "last" | "excluding" => {
                filtered = true;
            }
            _ => {}
        }
        every = word == "every";
    }
    if plural && (filtered || ARGUMENT.is_match(task) || CONDITION.is_match(&lower)) {
        return true;
    }
    (task.contains("子测试") || task.contains("子用例"))
        && !["全部子测试", "所有子测试", "全部子用例", "所有子用例"]
            .iter()
            .any(|all| task.contains(all))
}

// TextTestResult prints both a short name and its qualified execution ID.
// Only accept a complete, consistent header. Never interpret values as IDs.
fn unittest_failure(line: &str) -> Option<(&str, bool)> {
    static HEADER: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(concat!(
            r"\A(?:FAIL|ERROR): (test_[A-Za-z0-9_]+) \(",
            r"((?:[A-Za-z_][A-Za-z0-9_]*\.){2,}test_[A-Za-z0-9_]+)\)",
            r"( \([_\p{XID_Start}]\p{XID_Continue}*=[^()\r\n]+\))?\z"
        ))
        .expect("fixed unittest failure header")
    });
    let fields = HEADER.captures(line)?;
    let id = fields.get(2)?.as_str();
    (id.rsplit('.').next()? == fields.get(1)?.as_str()).then_some((id, fields.get(3).is_some()))
}

fn orient(path: &Path, task: &str) -> Result<Value, String> {
    let task = task.trim();
    if task.is_empty() || task.len() > 1024 || task.contains('\0') {
        return Err("Expected a nonempty task of at most 1024 UTF-8 bytes.".to_string());
    }
    let root = checked_root(path)?;
    let failure = if task
        .lines()
        .any(|line| line.starts_with("FAIL: test_") || line.starts_with("ERROR: test_"))
    {
        let Some(header) = unittest_failure(task) else {
            return Ok(json!({
                "ok":true,"scanned":0,"limited":false,"ambiguous":true,
                "matches":[],"plans":[],"executed":false,
                "next":"Provide one complete unittest failure header or a qualified method ID."
            }));
        };
        Some(header)
    } else {
        None
    };
    lookup(&root, task, failure)
}

fn from_failure(path: &Path, number: u32, expected: Option<&str>) -> Result<Value, String> {
    let root = checked_root(path)?;
    let (name, subtest, receipt) = crate::check::failure_target(&root, number, expected)?;
    // Reuse the same selection constraints as a qualified failure header.
    // Never synthesize task text from an assertion, path, or parameter value.
    let mut data = lookup(&root, &name, Some((&name, subtest)))?;
    data["failure"] = receipt;
    Ok(data)
}

fn lookup(root: &Path, task: &str, failure: Option<(&str, bool)>) -> Result<Value, String> {
    use plan::parameter::Request as Parameter;
    let parameter = if failure.is_none() {
        plan::parameter::request(task)
    } else {
        Parameter::General
    };
    let result = match parameter {
        Parameter::Literal(node) => locate::pytest_node(root, node)?,
        _ => locate::locate(root, failure.map_or(task, |(id, _)| id))?,
    };
    let incomplete = failure.is_none()
        && !matches!(parameter, Parameter::Literal(_))
        && locate::missing_test_module(task);
    let paths: Vec<_> = result.files.iter().map(|hit| hit.path.as_str()).collect();
    let lines: Vec<_> = result.files.iter().map(|hit| hit.line).collect();
    let wanted = match parameter {
        Parameter::Literal(node) => Some(node),
        _ => result.test_selector.as_deref(),
    };
    let mut suggestions = if incomplete
        || result.ambiguous
        || ((failure.is_some() || result.test_selector.is_some()) && result.limited)
    {
        Vec::new()
    } else if !result.class_modules.is_empty() {
        result
            .test_selector
            .as_deref()
            .and_then(|id| plan::inherited(root, &result.class_modules, id))
            .into_iter()
            .collect()
    } else {
        plan::plans_for_task(root, &paths, &lines, wanted)
    };
    let unittest = |plan: &plan::Plan| plan.argv.get(2).is_some_and(|r| r == "unittest");
    if let Some((id, _)) = failure {
        if !matches!(suggestions.as_slice(), [plan] if
            result.test_selector.as_deref() == Some(id)
                && matches!(plan.argv.as_slice(), [_, flag, runner, name]
                    if flag == "-m" && runner == "unittest" && name == id))
        {
            suggestions.clear();
        }
    }
    // Refuse the whole fallback, including any old pass, before history lookup.
    let parameter_miss = match parameter {
        Parameter::General => {
            suggestions.iter().any(|p| {
                matches!(p.argv.as_slice(),
                [_, flag, runner, ..] if flag == "-m" && runner == "pytest")
            }) && (result.parameter_label_only || plan::parameter::pytest_filter(task))
        }
        Parameter::Limited => suggestions.iter().any(|p| {
            matches!(p.argv.as_slice(),
            [_, flag, kind, ..] if flag == "-m" && (kind == "pytest" || kind == "unittest"))
        }),
        Parameter::Literal(node) => {
            result.limited
                || !matches!(suggestions.as_slice(), [p] if
            matches!(p.argv.as_slice(), [_, flag, kind, name]
                if flag == "-m" && kind == "pytest" && name == node))
        }
    };
    let runtime = if result.has_subtests && task.to_ascii_lowercase().contains("python") {
        runtime_scope(task, result.measurement_only)
    } else {
        None
    };
    let subtest = suggestions.iter().any(unittest)
        && ((parameter_miss && result.has_subtests)
            || failure.map_or_else(
                || {
                    requests_subtest(
                        runtime.unwrap_or(task),
                        result.has_subtests,
                        result.test_selector.as_deref(),
                    )
                },
                |(_, limited)| limited,
            ));
    if subtest || parameter_miss {
        // Suppress every alternative, including history, rather than quietly
        // substituting a neighboring plan or a broader command.
        suggestions.clear();
    } else if result.has_subtests {
        for suggestion in &mut suggestions {
            if unittest(suggestion) {
                suggestion.basis.push_str(", includes all subtests");
                if runtime.is_some() {
                    suggestion.basis.push_str(", Python version not checked");
                }
            }
        }
    }
    let next = if failure.is_some() && result.limited {
        "Partial scan. Inspect the failure and narrow the project before selecting a test."
    } else if subtest {
        "This unittest command would run all subtests. No plan covers just the requested selection. Check whether the project provides a narrower entry point."
    } else if parameter_miss {
        "Cannot confirm the requested selection. Check the current test IDs. For pytest, supply a single file.py::test_name[id]. No plan selected."
    } else if incomplete {
        "Use a fully qualified unittest ID including the module, class and method. No test was selected."
    } else if result.ambiguous {
        "Several definitions match. Add a function or package name before choosing a test."
    } else if result.files.is_empty() {
        "No confident match. Try an exact symbol or a narrower package."
    } else if runtime.is_some() && !suggestions.is_empty() {
        "Check the requested Python version before using this plan. No interpreter was started."
    } else if result.from_docstring {
        "A Python docstring matches two parts of the topic. Check its definition and the direct test call before using any plan."
    } else if suggestions.is_empty() {
        "No matching test command inferred. Check the package's documented test entry."
    } else {
        "Resolve cwd relative to the input path. Review argv before using ap_exec in a trusted project. No tests ran."
    };
    let mut data = json!({
        "ok":true,"scanned":result.scanned,"limited":result.limited,"ambiguous":result.ambiguous || incomplete,
        "matches":result.files,"plans":suggestions,"executed":false,"next":next,
    });
    // A fresh failure conflicts with a previous pass, even when the indexed
    // inputs are unchanged. Do not attach a positive historical signal.
    if failure.is_none()
        && runtime.is_none()
        && !suggestions.is_empty()
        && !result.limited
        && !result.from_docstring
    {
        let exact = matches!(suggestions.as_slice(), [plan] if !result.ambiguous
            && matches!(plan.argv.as_slice(), [python, mode, runner, name]
                if python=="python" && mode=="-m" && runner=="unittest"
                && name==task.trim() && result.test_selector.as_deref()==Some(name.as_str())));
        if let Some(history) = crate::check::prior_passes(root, &mut data["plans"], exact) {
            data["previous"] = history;
            data["next"] = json!("Previous passes are indexed by plan, starting at 0. Review cwd and argv before use. No tests ran now.");
        } else if exact && data["plans"][0]["history_status"] == "environment_changed" {
            data["next"] = json!("The previous check used a different runtime environment. Verify the interpreter before checking this test again. No tests ran now.");
        }
    }
    Ok(data)
}

pub(crate) fn for_mcp(args: &Value) -> (bool, String) {
    let path = match args.get("path") {
        Some(Value::String(s)) => s.as_str(),
        None => ".",
        _ => {
            return (
                false,
                "path must be a local project directory string.".into(),
            )
        }
    };
    let path = Path::new(path);
    let expected = match args.get("if_id") {
        Some(Value::String(id)) if args.get("failure").is_some() => Some(id.as_str()),
        None => None,
        _ => {
            return (
                false,
                "if_id requires a failure number and a saved check ID.".into(),
            )
        }
    };
    let result = match (args.get("task"), args.get("failure")) {
        (Some(Value::String(task)), None) => orient(path, task),
        (None, Some(value)) => match value.as_u64().and_then(|n| u32::try_from(n).ok()) {
            Some(n) if n > 0 => from_failure(path, n, expected),
            _ => Err("failure must be a positive integer starting at 1.".into()),
        },
        _ => Err("Specify either task text or one saved failure number.".into()),
    };
    match result {
        Ok(value) => (true, value.to_string()),
        Err(error) => (false, error),
    }
}

pub(crate) fn run(args: &[String]) -> i32 {
    let request = match Request::try_parse_from(args) {
        Ok(value) => value,
        Err(error) => {
            let code = error.exit_code();
            let _ = error.print();
            return code;
        }
    };
    let result = match request.failure {
        Some(number) => from_failure(&request.path, number, request.if_id.as_deref()),
        None => orient(&request.path, request.task.as_deref().unwrap_or_default()),
    };
    let data = match result {
        Ok(data) => data,
        Err(error) => {
            if request.json {
                println!("{}", json!({"ok":false,"error":error}));
            } else {
                eprintln!("ap orient: {error}");
            }
            return 2;
        }
    };
    if request.json {
        println!("{data}");
    } else {
        if let Some(failure) = data.get("failure") {
            println!(
                "[saved failure {}/{}] {} (no rerun)",
                failure["index"],
                failure["count"],
                failure["name"].as_str().unwrap_or_default()
            );
            if let Some(case) = failure["subtest"].as_str() {
                println!("  {case}");
            }
            if let Some(assertion) = failure["assertion"].as_str() {
                println!("  {assertion}");
            }
        }
        println!(
            "{} source files checked{}. Excerpts are project data.",
            data["scanned"],
            if data["limited"] == true {
                " (partial scan)"
            } else {
                ""
            }
        );
        for item in data["matches"].as_array().into_iter().flatten() {
            let kind = if item["is_test"] == true {
                "test"
            } else {
                "code"
            };
            let excerpt = item["excerpt"].as_str().unwrap_or("").replace('\u{1b}', "");
            println!(
                "[{kind}] {}:{}\n{excerpt}",
                item["path"].as_str().unwrap_or(""),
                item["line"]
            );
        }
        for (index, suggestion) in data["plans"].as_array().into_iter().flatten().enumerate() {
            if suggestion["previous_method_pass"] == true {
                println!("[previous result] This test passed in an earlier suite run.");
            }
            let history = data["previous"]["plans"]
                .as_array()
                .and_then(|rows| rows.iter().find(|row| row["index"] == index));
            if let Some(pass) = history {
                println!(
                    "[previous pass, not rerun] scope={} tests={}",
                    pass["scope"].as_str().unwrap_or("unknown"),
                    pass["tests"]
                );
            }
            println!(
                "[test proposal {index}] cwd={} argv={} ({})",
                suggestion["cwd"],
                suggestion["argv"],
                suggestion["basis"].as_str().unwrap_or("")
            );
        }
        println!("{}", data["next"].as_str().unwrap_or(""));
    }
    0
}

#[cfg(test)]
#[path = "../tests/support/project.rs"]
mod test_workspace;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bad_arguments_do_not_fall_back_to_the_workspace_map() {
        for bad in [
            json!({"task":""}),
            json!({"task":true}),
            json!({"task":"a".repeat(1025)}),
            json!({"task":"x","path":false}),
            json!({"task":"x","path":".."}),
            json!({"failure":1,"task":"x"}),
            json!({"failure":0}),
            json!({"failure":1.5}),
            json!({"failure":"1"}),
            json!({"failure":4294967297_u64}),
        ] {
            assert!(!for_mcp(&bad).0);
        }
    }
    #[test]
    fn inherited_method_keeps_the_requested_class_and_the_defining_line() {
        let tmp = test_workspace::tempdir().unwrap();
        let root = tmp.path();
        let package = root.join("tests");
        std::fs::create_dir(&package).unwrap();
        std::fs::write(package.join("__init__.py"), "").unwrap();
        std::fs::write(root.join("pricing.py"), "def total(n): return n + 1\n").unwrap();
        std::fs::write(
            package.join("common.py"),
            concat!(
                "from unittest import TestCase\nfrom pricing import total\n",
                "class Rates(TestCase):\n    def test_total(self): self.assertEqual(total(2), 3)\n"
            ),
        )
        .unwrap();
        std::fs::write(
            package.join("base.py"),
            "from .common import Rates as Base\nclass Local(Base): pass\n",
        )
        .unwrap();
        let target = package.join("test_fares.py");
        let body = "from tests.base import Local as Zone\nclass Peak(Zone): pass\n";
        let task = "Fix total for tests.test_fares.Peak.test_total";
        let expected = json!([
            "python",
            "-m",
            "unittest",
            "tests.test_fares.Peak.test_total"
        ]);
        std::fs::write(&target, body).unwrap();
        let value = orient(root, task).unwrap();
        assert_eq!(value["matches"][0]["path"], "pricing.py");
        assert_eq!(value["matches"][1]["path"], "tests/common.py");
        assert_eq!(value["matches"][1]["line"], 4);
        assert_eq!(value["plans"][0]["argv"], expected);
        assert_eq!(value["executed"], false);
        std::fs::write(
            &target,
            body.replace(" pass", "\n    def test_total(self): pass"),
        )
        .unwrap();
        let value = orient(root, task).unwrap();
        assert_eq!(value["matches"][0]["path"], "tests/test_fares.py");
        assert_eq!(value["matches"][0]["line"], 3);
        assert_eq!(value["plans"][0]["argv"], expected);
        for variant in [
            body.replace("pass", "test_total = None"),
            body.replace("(Zone)", "(Zone, Other)"),
            format!("{body}Peak.test_total = alternate\n"),
            format!("{body}class SideEffect:\n    Peak.test_total = alternate\n"),
            body.replace("from tests.base", "from unknown"),
        ] {
            std::fs::write(&target, variant).unwrap();
            assert_eq!(orient(root, task).unwrap()["plans"], json!([]));
        }
        std::fs::write(&target, body).unwrap();
        std::fs::write(package.join("__init__.py"), "from support import *\n").unwrap();
        assert_eq!(orient(root, task).unwrap()["plans"], json!([]));
    }

    #[test]
    fn a_literal_unittest_skip_only_rules_out_its_own_inherited_method() {
        let tmp = test_workspace::tempdir().unwrap();
        let root = tmp.path();
        let src = root.join("sheets.py");
        std::fs::write(
            root.join("test_print.py"),
            "from sheets import Sheet as Base\nclass Card(Base): pass\n",
        )
        .unwrap();
        let id = "test_print.Card.test_good";
        let code = concat!(
            "import unittest as unit\n",
            "from unittest import skip as ignore\n",
            "class Sheet(unit.TestCase):\n",
            "    @unit.skip('wrong size')\n",
            "    def test_other(self): pass\n",
            "    def test_good(self): pass\n",
        );
        for spelling in ["unit.skip", "ignore"] {
            std::fs::write(&src, code.replace("unit.skip", spelling)).unwrap();
            let v = orient(root, id).unwrap();
            assert_eq!(v["matches"][0]["path"], "sheets.py");
            assert_eq!(v["matches"][0]["line"], 6);
            assert_eq!(v["plans"][0]["argv"][3], id);
            let skipped = orient(root, "test_print.Card.test_other").unwrap();
            assert_eq!(skipped["plans"], json!([]));
        }
        for other in [
            code.replace("unit.skip", "unknown"),
            code.replace("'wrong size'", "get_reason()"),
            code.replace("'wrong size'", "f'{size()}'"),
            code.replace("test_other", "test_good"),
            code.replace("@unit.skip", "@wrap\n    @unit.skip"),
            code.replace("from unittest", "import local as unit\nfrom unittest"),
            code.replace("unit.skip", "ignore")
                .replace("from unittest", "from local"),
        ] {
            std::fs::write(&src, other).unwrap();
            assert_eq!(orient(root, id).unwrap()["plans"], json!([]));
        }
        std::fs::write(&src, code).unwrap();
        std::fs::write(root.join(".gitignore"), "unittest.py\n").unwrap();
        std::fs::write(root.join("unittest.py"), "raise AssertionError()\n").unwrap();
        assert_eq!(orient(root, id).unwrap()["plans"], json!([]));
    }

    #[test]
    fn keep_a_literal_pytest_id_or_withhold_the_plan() {
        let dir = test_workspace::tempdir().unwrap();
        let path = dir.path().join("test_print.py");
        let file = "import pytest\n@pytest.mark.parametrize('n',[3, 8],ids=['draft','fine  ink'])\ndef test_tone(n): assert n > 0\n";
        std::fs::write(&path, file).unwrap();
        let id = "test_print.py::test_tone[fine  ink]";
        let query = |s: &str| orient(dir.path(), s).unwrap()["plans"].clone();
        assert_eq!(query(id)[0]["argv"], json!(["python", "-m", "pytest", id]));
        assert_eq!(
            query("请运行 test_print.py::test_tone 的所有参数。")[0]["argv"][3],
            "test_print.py::test_tone"
        );
        for q in [
            "test_print.py::test_tone[fine ink]",
            "test_print.py::test_tone[draft] and test_print.py::test_tone[fine  ink]",
            "Run test_print.py::test_tone for the draft case only.",
            "只复现 test_print.py::test_tone 的参数 draft。",
            "old/test_print.py::test_tone[draft]",
            "Resume the old test_print.py::test_tone[draft] failure.",
        ] {
            assert_eq!(query(q), json!([]), "{q}");
        }
        for s in [
            file.replace("draft", "fine  ink"),
            file.replace("'draft'", "build()"),
            file.replace("[3, 8]", "[3]"),
            file.replace("@pytest", "@custom\n@pytest"),
            file.replace("import pytest", "import pytest\npytest = other"),
            format!("{file}test_tone = another\n"),
        ] {
            std::fs::write(&path, s).unwrap();
            assert_eq!(query(id), json!([]));
        }
    }

    #[test]
    fn only_an_attached_parameter_needs_no_direct_subtest_call() {
        let id = "test_labels.Sheet.test_width";
        for args in [" (mm=2)", "（mm＝2）", "【mm = 2】", " 中 mm＝2"] {
            assert!(requests_subtest(&format!("{id}{args}"), false, Some(id)));
        }
        for args in [" (mm == 2)", " 的全部子测试", " with debug=1"] {
            assert!(!requests_subtest(&format!("{id}{args}"), false, Some(id)));
        }
    }

    #[test]
    fn a_method_without_its_module_cannot_select_a_whole_class() {
        let tmp = test_workspace::tempdir().unwrap();
        let code =
            "import unittest\nclass Sample(unittest.TestCase):\n    def test_max(self): pass\n";
        for name in ["test_desk.py", "test_shelf.py"] {
            std::fs::write(tmp.path().join(name), code).unwrap();
        }
        for task in [
            "Run Sample.test_max.",
            "只测 Sample.test_max",
            "Missing.test_max",
        ] {
            let result = orient(tmp.path(), task).unwrap();
            assert_eq!(result["ambiguous"], true);
            assert_eq!(result["plans"], json!([]));
            assert!(result.get("previous").is_none());
            assert!(result["next"].as_str().unwrap().contains("module"));
        }
        let id = "test_desk.Sample.test_max";
        let partial = orient(tmp.path(), "Sample.test_max").unwrap();
        assert_eq!(partial["matches"].as_array().unwrap().len(), 2);
        assert_eq!(orient(tmp.path(), id).unwrap()["plans"][0]["argv"][3], id);
    }

    #[test]
    fn limited_numeric_intervals_are_not_method_requests() {
        let id = "test_desk.Sample.test_steps";
        for fragment in [
            "限在 4 到 8 之间，含端点",
            "限于 -4.5 至 +8",
            "between 4 and 8 inclusive",
            "in [4, 8)",
            "4..=8",
            "4～8",
            "from -3 to 8",
            "4 through 8",
            "cases from 4 mm to 8 mm inclusive",
            "temps between -4.5 °C and +8 °C",
            "speed in [4 m/s, 8 m/s)",
            "4毫米到8毫米",
            "4ms through 8ms",
            "4厘米～8厘米",
            "in [4%,8%]",
            "cases at least 4 ms",
            "cases below 8",
            "至少 4 秒",
            "8 毫秒以下",
            "cases no more than 8 s",
        ] {
            let task = format!("{id} {fragment}");
            assert!(requests_subtest(&task, true, Some(id)), "{task}");
            assert!(!requests_subtest(&task, false, Some(id)), "{task}");
        }
        for task in [
            format!("Run every subtest of {id} on Python 3.12."),
            format!("Run the entire {id} with 4 mm samples."),
            format!("Last time we tried 4 mm to 8 mm. Now run the entire {id}."),
            format!("设备从 1.0 升级到 2.0 后，完整运行 {id} 整个方法"),
            format!("版本从 1.0 升到 2.0 后，完整运行 {id} 整个方法"),
            format!("The default changed from 4 ms to 8 ms. Run the entire {id} method."),
            format!("The default size changed from 4 to 8. Run every subtest of {id}."),
            format!("Run the entire {id} method. The default changed from 4 ms to 8 ms."),
            format!("上次限于 4 至 8。这次运行 {id} 的所有子测试。"),
        ] {
            assert!(!requests_subtest(&task, true, Some(id)));
        }
    }

    #[test]
    fn a_version_transition_can_itself_be_the_requested_input() {
        let id = "test_loader.Release.test_changes";
        for text in [
            format!("仅运行版本从 1.0 升到 1.1 的用例。完整运行 {id} 整个方法。"),
            format!("版本从 1.0 升到 1.1 后的用例。完整运行 {id} 整个方法。"),
            format!("默认值从 2 改到 3 的分支。完整运行 {id} 整个方法。"),
            format!("Run the entire {id} method. The version changed from 1.0 to 1.1 only."),
            format!("Run the entire {id} method. The default changed from 3 kg to 8 cases."),
        ] {
            assert!(requests_subtest(&text, true, Some(id)), "{text}");
        }
    }

    #[test]
    fn a_background_version_never_overrides_a_test_filter() {
        let id = "test_import.Map.test_migrate";
        for (note, full, filter) in [
            (
                "The change from 4.9 to 4.10 is background only.",
                format!("Run the entire {id} method."),
                "Only test the change from 4.9 to 4.10.",
            ),
            (
                "从 4.9 到 4.10 的变更仅作背景。",
                format!("运行 {id} 的所有子测试。"),
                "只测 4.9 到 4.10 的变更。",
            ),
        ] {
            for task in [format!("{note} {full}"), format!("{full} {note}")] {
                assert!(!requests_subtest(&task, true, Some(id)), "{task}");
                for scoped in [format!("{task} {filter}"), format!("{filter} {task}")] {
                    assert!(requests_subtest(&scoped, true, Some(id)), "{scoped}");
                }
            }
        }
        for task in [
            format!("The change from 4.9 to 4.10 is not background only. Run the entire {id} method."),
            format!("从 4.9 到 4.10 的变更仅作背景。不要运行 {id} 整个方法。"),
            format!("Run the entire {id} method. The change from 4.9 to 4.10 is background only, except the first case."),
        ] {
            assert!(requests_subtest(&task, true, Some(id)), "{task}");
        }
    }

    #[test]
    fn separate_numeric_endpoints_still_limit_subtests() {
        let id = "test_upgrade.Record.test_version";
        for clause in [
            "Start at 6.1. Stop at 6.4.",
            "The end is 6.4.",
            "Stop at 6.4.\nStart at 6.1.",
            "终点是 6.4。起点为 6.1。",
            "起点是6.1。",
            "Start: 6.1. End: 6.4.",
            "Begin: 6.1\nFinish: 6.4",
            "Finish at +6.4.",
            "Begin at 6.1.",
            "起点：6.1。终点：6.4。",
            "从 6.1 开始。",
            "到 6.4 结束。",
            "Start: 61 mm. End: 84 mm.",
            "Begin (mm): 61.",
            "Finish: 61mm.",
            "Start mark: 61 mm.",
            "终点（厘米）：8.4。",
            "起始刻度：61 毫米。",
            "从 61 毫米开始。",
            "以下只是日程。起点：9.30 上午。终点：84 毫米。",
            "Schedule only. Start: 9.30 am. End: 84 mm.",
        ] {
            for task in [
                format!("Run {id}. {clause}"),
                format!("{clause} Run the entire {id} method."),
            ] {
                assert!(requests_subtest(&task, true, Some(id)), "{task}");
                assert!(!requests_subtest(&task, false, Some(id)), "{task}");
            }
        }
        for clause in [
            "Start at the project root.",
            "Start at 12:30.",
            "起点是项目根目录。",
            "起点：项目根目录。",
            "从项目根目录开始。",
            "Start: 09:45.",
            "Start: 6.1/assets.",
            "Start: 6.1.3/src.",
            "Start: 6.1.txt.",
            "Schedule only. Start: 9.30 am.",
            "以下只是日程。起点：9.30 上午。",
            "Restart: 6.1.",
            "The change from 6.1 to 6.4 is background only.",
        ] {
            let task = format!("{clause}\r\nRun the entire {id} method.");
            assert!(!requests_subtest(&task, true, Some(id)), "{task}");
        }
    }

    #[test]
    fn an_exclusion_survives_a_whole_request_in_either_order() {
        let id = "test_coffee.Mug.test_amount";
        let full = format!("Run the entire {id} method.");
        for filter in [
            "Exclude the 8 ml case.",
            "Only include 16 ml.",
            "Do not run the entire method.",
        ] {
            for task in [format!("{full} {filter}"), format!("{filter} Now {full}")] {
                assert!(requests_subtest(&task, true, Some(id)), "{task}");
            }
        }
        assert!(requests_subtest(
            &format!("不要运行整个方法。这次运行 {id} 的所有子测试。"),
            true,
            Some(id)
        ));
        assert!(!requests_subtest(
            &format!("Last time we used 8 to 16 ml. Now {full}"),
            true,
            Some(id)
        ));
    }

    #[test]
    fn a_calendar_arrow_does_not_borrow_context_or_hide_the_next_cue() {
        let id = "test_concert.Sound.test_notes";
        let check =
            |s: &str| requests_subtest(&format!("Run the whole {id} method. {s}"), true, Some(id));
        let log = "Subtitle timecodes appear in logs.";
        let slot = "Meeting time only. 02:23 --> 02:37.";
        for s in [
            format!("{log} {slot}"),
            format!("{slot} {log}"),
            "日志含时间码。以下只是会议日程。02:23 --> 02:37。".to_owned(),
            format!("{log} Meeting time only: 23:57 --> 00:06."),
            format!("Meeting time only. 23:57 --> 00:06\r\n{log}"),
            "以下只是会议日程：23:57 --> 00:06；日志含时间码。".to_owned(),
            "以下只是日程\n23:57 --> 00:06\n日志含时间码。".to_owned(),
        ] {
            assert!(!check(&s), "{s}");
        }
        for s in [
            format!("{log} {slot} Subtitle timecodes 02:23 --> 02:37."),
            format!("Clip offsets 02:23 --> 02:37. {slot}"),
            format!("{slot} 00:02:23.000 --> 00:02:37.000"),
            "02:23 --> 02:37. 00:02:23.000 --> 00:02:37.000".to_owned(),
            "日志含时间码。以下只是日程。02:23 --> 02:37。仅保留第一条。".to_owned(),
            format!("{log} Meeting time only. 42:23 --> 42:37."),
            format!("{log} Meeting time only. 02:23.000 --> 02:37.000."),
            format!("{log} Meeting time only: 02:23 --> 02:37,050."),
            format!("{log} Schedule only: 02:23 --> 02:37:22.000."),
            "以下只是会议日程：23:57 --> 00:06；字幕时间码 02:23 --> 02:37。".to_owned(),
            "Meeting time only: 23:57 --> 00:06\n00:02:23.000 --> 00:02:37.000".to_owned(),
        ] {
            assert!(check(&s), "{s}");
        }
    }

    #[test]
    fn subtitle_cues_and_calendar_fields_keep_their_own_scope() {
        let id = "test_event.Film.test_frames";
        let question = format!("Run the whole {id} method.");
        let limited = |note: &str| requests_subtest(&format!("{question} {note}"), true, Some(id));
        for cue in [
            "Use subtitle timecodes 00:04:17.125 --> 00:04:24.250.",
            "字幕时间码 00:04:17,125 --> 00:04:24,250。",
            "WEBVTT\n\n04:17.125 --> 04:24.250 align:start",
            "00:04:17,125 --> 00:04:24,250\ntext",
            "Clip offsets: 04:17 --> 04:24.",
            "Schedule only. Start: 7 am, End: 9 am. Timecodes 04:17 --> 04:24.",
            "以下只是日程。起点：7 上午，终点：9 上午。排除第一个输入。",
            "Schedule only. Start: 7 am, End: 210 ms.",
            "Schedule only. Start: 7 am; End: 210 ms.",
            "以下只是日程。起点：7 上午；终点：9 上午。仅保留后一项。",
        ] {
            assert!(limited(cue), "{cue}");
        }
        for note in [
            "Schedule only. Start: 7 am, End: 9 am.",
            "以下只是日程。起点：7 上午，终点：9 上午。",
            "Schedule only. Start: 7 am; End: 9 am.",
            "以下只是日程。起点：7 上午；终点：9 上午。",
            "Subtitle timecodes appear in logs. Meeting time only. Start: 04:17, End: 04:24.",
            "Start at 04:17. Format: VTT --> SRT.",
            "Meeting: 04:17 --> 04:24.",
        ] {
            assert!(!limited(note), "{note}");
        }
    }

    #[test]
    fn timecodes_narrow_the_case_but_an_explicit_schedule_does_not() {
        let id = "test_music.Track.test_cut";
        let limited = |text: &str| requests_subtest(text, true, Some(id));
        for note in [
            "Clip offsets. Start: 01:25. End: 01:54.",
            "Use clip timestamps. Finish: 00:01:54.200.",
            "音频截取位置按分秒记录。起点：01:25。",
            "字幕时间码。终点：01:54。",
            "Schedule only. Start: 7 am. End: 8 am. Clip timestamps. Begin: 01:25.",
            "以下只是日程。起点：7 上午。终点：8 上午。起点：85 秒。",
            "Meeting time only. Start: 08:35. End: 08:45. Exclude one case.",
        ] {
            assert!(
                limited(&format!("Run the whole {id} method. {note}")),
                "{note}"
            );
        }
        for text in [
            format!("请给出 {id} 整个方法的入口。以下只是日程。终点：9 下午。"),
            format!("Schedule only. Start: 7 am. End: 9 pm. Run the entire {id} method."),
            format!("以下只是会议日程。起点：2.45 下午。终点：3.10 下午。完整运行 {id} 整个方法。"),
            format!("Run the whole {id} method. Start: 11:25."),
            format!("Clip timestamps are logged. Meeting time only. Start: 02:45. Run the entire {id} method."),
        ] {
            assert!(!limited(&text),"{text}");
        }
    }

    #[test]
    fn python_environment_does_not_cancel_a_case_filter() {
        let id = "test_coffee.Mug.test_amount";
        let task = format!("Run every subtest of {id}. The Python version must be at least 3.11.");
        assert!(runtime_scope(&task, false).is_none());
        assert_eq!(
            runtime_scope(&task, true),
            Some(format!("Run every subtest of {id}").as_str())
        );
        let mixed = format!("The Python runtime version must be at least 3.11. Run every subtest of {id}. Only include cases below 8 ml.");
        assert!(requests_subtest(
            runtime_scope(&mixed, false).unwrap(),
            true,
            Some(id)
        ));
        let quoted = format!(
            "Run every subtest of {id}. The note reads “The Python version must be at least 3.11.”"
        );
        assert!(runtime_scope(&quoted, true).is_none());
        assert!(requests_subtest(&quoted, true, Some(id)));
    }

    #[test]
    fn background_changes_do_not_hide_an_additional_boundary() {
        let id = "test_desk.Sample.test_steps";
        for task in [
            format!("Run the whole {id} method. The default changed from 4 s to 8 s. Only include values below 7."),
            format!("设备从 1.0 升级到 2.0 后，完整运行 {id} 中不少于 4 秒的分支。"),
            format!("版本从 1.0 升到 2.0 后，完整运行 {id} 中大于 4 秒的分支。"),
            format!("速度从 4 升到 8 后的分支，完整运行 {id}。"),
            format!("The default changed from 4 to 8. Run the entire {id} method above 5."),
            format!("The default changed from 4 to 8. Run the entire {id} method for 5 to 7."),
            format!("Run the entire {id} method. Use cases from 4 s to 8 s."),
        ] {
            assert!(requests_subtest(&task, true, Some(id)), "{task}");
        }
    }

    #[test]
    fn failure_headers_keep_one_exact_method_and_never_widen_parameters() {
        let tmp = test_workspace::tempdir().unwrap();
        std::fs::write(
            tmp.path().join("test_cover.py"),
            "import unittest\nclass Book(unittest.TestCase):\n    def test_fit(self): self.fail()\n",
        )
        .unwrap();
        let id = "test_cover.Book.test_fit";
        for kind in ["ERROR", "FAIL"] {
            let line = format!("{kind}: test_fit ({id})");
            let full = orient(tmp.path(), &line).unwrap();
            assert_eq!(full["plans"].as_array().unwrap().len(), 1);
            assert_eq!(full["plans"][0]["argv"][3], id);
            let part = orient(tmp.path(), &format!("{line} (厚度=4)")).unwrap();
            assert_eq!(part["matches"], full["matches"]);
            assert_eq!(part["plans"], json!([]));
            for bad in [
                line.replace(": test_fit", ": test_other"),
                format!("{line} (size=4"),
                format!("{line}\n{line}"),
                format!("{line} and run another test"),
                line.replace("test_cover.", ""),
            ] {
                let v = orient(tmp.path(), &bad).unwrap();
                assert_eq!(v["plans"], json!([]));
                assert_eq!(v["ambiguous"], true);
                assert!(v.get("previous").is_none());
            }
        }
    }

    #[test]
    fn named_filters_recognize_python_identifiers_in_multiple_scripts() {
        let id = "test_box.Fold.test_edge";
        for name in ["厚度", "длина", "μήκος", "e\u{301}paisseur", "_厚度3"] {
            let attached = format!("{id}（{name}＝4）");
            assert!(requests_subtest(&attached, false, Some(id)), "{name}");
            let prose = format!("Explain {id} when {name} == 4");
            assert!(!requests_subtest(&prose, true, Some(id)), "{name}");
        }
        assert!(!requests_subtest(&format!("{id}(3厚度=4)"), true, Some(id)));
    }

    #[test]
    fn scoped_filters_apply_to_called_aliases_and_leave_whole_requests_alone() {
        let tmp = test_workspace::tempdir().unwrap();
        let id = "test_length.Paper.test_edge";
        std::fs::write(
            tmp.path().join("test_length.py"),
            concat!(
                "import unittest\nclass Paper(unittest.TestCase):\n",
                "    def test_edge(self):\n        check = self.subTest\n",
                "        for width in [1, 3]:\n",
                "            with check(width=width): self.assertTrue(width)\n",
                "    def test_other(self):\n        check = self.subTest\n        self.assertTrue(check)\n"
            ),
        )
        .unwrap();
        for task in [
            format!("只测 {id} 里 width≥2 的分支"),
            format!("Only run {id} where width == 1"),
            format!("Run {id} just for short edges"),
            format!("Run every subtest of {id} except the last"),
            format!("Run {id} for width=1 only!"),
            format!("只跑 {id} 的第一组"),
            format!("在 {id} 中只跑 3 毫米。"),
            format!("Limit {id} to the shorter edge."),
            format!("Only test the wide edge in {id}."),
            format!("上次 width=1。这次运行 {id} 的所有子测试，排除第一组。"),
        ] {
            let v = orient(tmp.path(), &task).unwrap();
            assert_eq!(v["matches"][0]["line"], 3, "{task}");
            assert_eq!(v["plans"], json!([]), "{task}");
            assert!(v["next"].as_str().unwrap().contains("all subtests"));
        }
        for task in [
            format!("Run every subtest of {id}."),
            format!("上次 width=1。这次运行 {id} 的所有子测试。"),
            format!("Find where {id} is implemented"),
            format!("Only test {id}."),
            format!("只执行 {id} 的所有子测试。"),
            format!("Explain why width == 3 passed in {id}"),
        ] {
            let v = orient(tmp.path(), &task).unwrap();
            assert_eq!(v["plans"][0]["argv"][3], id, "{task}");
            assert!(v["plans"][0]["basis"]
                .as_str()
                .unwrap()
                .contains("all subtests"));
        }
        let v = orient(tmp.path(), "Run test_length.Paper.test_other with debug=1").unwrap();
        assert_eq!(v["plans"][0]["argv"][3], "test_length.Paper.test_other");
    }

    #[test]
    fn subtest_filters_do_not_expand_to_the_whole_method() {
        let tmp = test_workspace::tempdir().unwrap();
        let id = "test_price.Desk.test_rate";
        std::fs::write(
            tmp.path().join("test_price.py"),
            concat!(
                "import unittest\nclass Desk(unittest.TestCase):\n",
                "    def test_rate(self):\n        for slot in ['am','pm']:\n",
                "            with self.subTest(slot=slot): self.assertTrue(slot)\n",
                "    def test_subtest_summary(self): self.assertTrue('subTest')\n"
            ),
        )
        .unwrap();
        for task in [
            format!("Only run the afternoon subtest of {id}"),
            format!("只运行 {id} 的早间子用例"),
            format!("{id} (slot='am')"),
            format!("只执行 {id} 的 slot＝am"),
            format!("Run only subtests where slot is am in {id}"),
            format!("Run all sub-cases except pm in {id}"),
        ] {
            let value = orient(tmp.path(), &task).unwrap();
            assert_eq!(value["matches"][0]["line"], 3);
            assert_eq!(value["plans"], json!([]));
            assert!(value["next"].as_str().unwrap().contains("all subtests"));
            assert!(value.get("previous").is_none());
        }
        for task in [
            id.to_owned(),
            format!("执行 {id} 的全部子测试"),
            format!("Run all subtests in {id}"),
            format!("Explain why slot == 2 in {id}"),
        ] {
            let value = orient(tmp.path(), &task).unwrap();
            assert_eq!(value["plans"][0]["argv"][3], id);
            assert!(value["plans"][0]["basis"]
                .as_str()
                .unwrap()
                .contains("all subtests"));
        }
        let neighbor = orient(tmp.path(), "test_price.Desk.test_subtest_summary").unwrap();
        assert!(!neighbor["plans"][0]["basis"]
            .as_str()
            .unwrap()
            .contains("all subtests"));
    }

    #[cfg(unix)]
    #[test]
    fn explicit_links_inside_a_physical_fixture_still_fail() {
        let tmp = test_workspace::tempdir().unwrap();
        let real = tmp.path().join("real");
        let alias = tmp.path().join("alias");
        std::fs::create_dir_all(real.join("nested")).unwrap();
        std::os::unix::fs::symlink(&real, &alias).unwrap();
        assert!(checked_root(&real).is_ok());
        assert!(checked_root(&alias).is_err());
        assert!(checked_root(&alias.join("nested")).is_err());
    }

    #[test]
    fn empty_project_has_no_invented_steps() {
        let tmp = test_workspace::tempdir().unwrap();
        let result = orient(tmp.path(), "calculate_vat").unwrap();
        assert_eq!(result["matches"], json!([]));
        assert_eq!(result["plans"], json!([]));
        assert_eq!(result["executed"], false);
    }
}
