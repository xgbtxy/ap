//! Deterministic first run. Only the optional Python case launches processes.
use crate::runtime_filter::{load, BUILTIN};
use serde::Serialize;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

const SAMPLE: &str = include_str!("../mods/tools/cargo-pytest-sieve/fixtures/before.txt");

pub fn print_sample() -> i32 {
    match std::io::stdout()
        .lock()
        .write_all(SAMPLE.replace("\r\n", "\n").as_bytes())
    {
        Ok(()) => 0,
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => 0,
        Err(e) => {
            eprintln!("[ap demo] {e}");
            1
        }
    }
}
const SIGNALS: [&str; 4] = [
    "retry::tests::backoff_caps_at_deadline",
    "test_gateway.py::test_upstream_retry",
    "src/retry.rs:64:9",
    "503 == 200",
];

#[derive(Serialize)]
struct Sample {
    mode: String,
    bytes: usize,
    retained: usize,
    archived: bool,
    text: String,
}

impl Sample {
    fn measure(store: &Path, input: &str, filter: Option<&ap_sieve::ToolFilter>) -> Self {
        let result = ap_sieve::compress_with_filter(store, input, "demo", 1, 0.0, 0, filter);
        let archived = !result.id.is_empty()
            && std::fs::read(store.join(format!("{}.raw", result.id)))
                .is_ok_and(|bytes| bytes == input.as_bytes());
        // The temporary archive disappears on return. Never show a dead peek command.
        let text = result
            .rendered
            .split("\n[sieve id=")
            .next()
            .unwrap_or_default()
            .trim()
            .to_string();
        Self {
            mode: result.mode,
            bytes: result.digest_bytes,
            retained: SIGNALS.iter().filter(|s| text.contains(**s)).count(),
            archived,
            text,
        }
    }
    fn passed(&self) -> bool {
        self.retained == SIGNALS.len() && self.archived
    }
}

#[derive(Serialize)]
struct Encoding {
    direct_exit: i32,
    unicode_error: bool,
    ap_exit: i32,
    utf8_output: bool,
}

fn encoding(dir: &Path) -> Result<Encoding, String> {
    const SCRIPT: &str = "print('\\u4ea4\\u4ed8\\u6210\\u529f')\n";
    fn feed(mut cmd: Command, dir: &Path) -> Result<std::process::Output, String> {
        let mut child = cmd
            .current_dir(dir)
            .env("PYTHONIOENCODING", "cp1252")
            .env("PYTHONNOUSERSITE", "1")
            .env_remove("PYTHONPATH")
            .env("AP_HOME", dir.join("stats"))
            .env("SIEVE_HOME", dir.join("archive"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("Could not start encoding replay ({e}). Check Python on PATH."))?;
        let input = child
            .stdin
            .take()
            .ok_or("missing stdin")?
            .write_all(SCRIPT.as_bytes());
        let out = child.wait_with_output().map_err(|e| e.to_string())?;
        input.map_err(|e| e.to_string())?;
        Ok(out)
    }
    let mut direct = Command::new(if cfg!(windows) { "python" } else { "python3" });
    direct.args(["-u", "-"]);
    let baseline = feed(direct, dir)?;
    let mut ap = Command::new(std::env::current_exe().map_err(|e| e.to_string())?);
    ap.args([
        "exec",
        "--run-stdin",
        "--lang",
        "py",
        "--timeout",
        "10",
        "--json",
    ]);
    let wrapped = feed(ap, dir)?;
    let value: serde_json::Value = serde_json::from_slice(&wrapped.stdout)
        .map_err(|e| format!("Invalid ap exec reply: {e}"))?;
    Ok(Encoding {
        direct_exit: baseline.status.code().unwrap_or(-1),
        unicode_error: String::from_utf8_lossy(&baseline.stderr).contains("UnicodeEncodeError"),
        ap_exit: wrapped.status.code().unwrap_or(-1),
        utf8_output: value["output"]
            .as_str()
            .is_some_and(|s| s.trim() == "交付成功"),
    })
}

#[derive(Serialize)]
struct Replay {
    version: &'static str,
    raw_bytes: usize,
    lines: usize,
    signals: [&'static str; 4],
    standard: Sample,
    filtered: Sample,
    encoding: Option<Encoding>,
    passed: bool,
}
fn measure(python: bool) -> Result<Replay, String> {
    let tmp = tempfile::tempdir().map_err(|e| e.to_string())?;
    let dir = tmp.path();
    let input = SAMPLE.replace("\r\n", "\n");
    let standard = Sample::measure(&dir.join("standard"), &input, None);
    let filter = load(BUILTIN)?;
    let filtered = Sample::measure(&dir.join("filtered"), &input, Some(&filter));
    let encoding = python.then(|| encoding(dir)).transpose()?;
    let passed = standard.passed()
        && standard.text.contains("failed=2,")
        && filtered.passed()
        && filtered.mode == format!("mod:{BUILTIN}")
        && filtered.bytes < standard.bytes
        && standard.bytes < input.len()
        && encoding.as_ref().map_or(true, |e| {
            e.direct_exit != 0 && e.unicode_error && e.ap_exit == 0 && e.utf8_output
        });
    tmp.close()
        .map_err(|e| format!("Could not remove demo workspace: {e}"))?;
    Ok(Replay {
        version: env!("CARGO_PKG_VERSION"),
        raw_bytes: input.len(),
        lines: input.lines().count(),
        signals: SIGNALS,
        standard,
        filtered,
        encoding,
        passed,
    })
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn render(r: &Replay, html: bool, zh: bool) -> String {
    let pick = |en: &'static str, cn: &'static str| if zh { cn } else { en };
    let verdict = if r.passed {
        pick("PASS", "通过")
    } else {
        pick("CHECK FAILED", "未通过")
    };
    let title = pick(
        "Two failing tests. Can you still find both?",
        "日志变短了，两处失败还找得到吗？",
    );
    let label = pick("Synthetic Cargo + pytest log", "Cargo + pytest 合成日志");
    let source = format!(
        "{}   /   {} {}   /   {} B",
        label,
        r.lines,
        pick("lines", "行"),
        r.raw_bytes
    );
    let python = match &r.encoding {
        Some(p) => format!(
            "Python · cp1252   {} {}  →  ap exec {}   /   UTF-8 {}",
            pick("direct exit", "直接运行退出码"),
            p.direct_exit,
            p.ap_exit,
            if p.utf8_output {
                pick("verified", "输出正确")
            } else {
                pick("failed", "异常")
            }
        ),
        None => pick(
            "Optional encoding replay: ap demo --python",
            "可选的编码对照实验   ap demo --python",
        )
        .to_string(),
    };
    let note=pick("Bytes include the archive footer. Four checks cover both names, source location and assertion. No model calls. Temporary archives removed.",
        "字节数含归档提示。四项检查覆盖两个失败名称、源码位置和断言。未调用模型，演示归档已清理。");
    let rows = [
        (pick("Standard digest", "默认摘要"), &r.standard),
        (pick("Explicit tool Mod", "指定工具 Mod"), &r.filtered),
    ];
    let next = "ap sieve run --compare builtin:cargo-pytest-sieve -- cargo test";
    let difference = if r.filtered.bytes < r.standard.bytes {
        format!(
            "{} {} B{}",
            pick("The rule returns", "与默认摘要相比，工具规则少返回"),
            r.standard.bytes - r.filtered.bytes,
            pick(" less than the standard digest.", "。")
        )
    } else {
        pick(
            "The rule did not shorten the digest.",
            "工具规则没有缩短摘要。",
        )
        .to_owned()
    };
    let policy = pick(
        "Use --compare on your own command to try both on one run. Protect a literal with --keep.",
        "用 --compare 在同一次运行里比较两份摘要，用 --keep 指定必须保留的文字。",
    );
    if !html {
        let mut out = format!("ap {}   /   {verdict}\n{title}\n{source}\n", r.version);
        for (name, sample) in rows {
            out.push_str(&format!(
                "\n  {name}    {} B    {}/4    {}    {}: {}\n",
                sample.bytes,
                sample.retained,
                sample.mode,
                pick("archive", "归档"),
                sample.archived
            ));
        }
        out.push_str(&format!(
            "\n{}\n\n{difference} {policy}\n{python}\n{note}\n\n{}   {next}",
            r.standard.text,
            pick("Try in a Rust project", "在 Rust 项目中试用")
        ));
        return out;
    }
    let mut cards = String::new();
    for (i, (name, x)) in rows.into_iter().enumerate() {
        let pct = (100 * x.bytes / r.raw_bytes).min(100);
        let archive = if x.archived {
            pick("Original verified", "已核对原文")
        } else {
            pick("Archive failed", "归档异常")
        };
        let mut body = esc(&x.text);
        for marker in SIGNALS {
            body = body.replace(marker, &format!("<mark>{marker}</mark>"));
        }
        let reduction = 100.0 - 100.0 * x.bytes as f64 / r.raw_bytes as f64;
        let delta = if reduction >= 0.0 {
            format!("−{reduction:.1}%")
        } else {
            format!("+{:.1}%", -reduction)
        };
        cards.push_str(&format!(r#"<article><small>0{}　{}</small><h2>{} B <em>{delta}</em></h2><div class="track"><div style="width:{pct}%"></div></div><p>{}/4 {}　·　{archive}</p><code>{}</code><pre>{}</pre></article>"#,i+1,name,x.bytes,x.retained,pick("signals","关键信息"),esc(&x.mode),body));
    }
    let lang = pick("en", "zh-CN");
    let style = include_str!("../assets/replay.css");
    let status = if r.passed { "pass" } else { "fail" };
    format!(
        r#"<!doctype html><html lang="{lang}"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>ap · {title}</title><style>{style}</style><main>
<header><strong>ap<span>_</span></strong><small>LOCAL REPLAY / v{}</small><b class="{status}">{verdict}</b></header>
<h1>{title}</h1><p>{source}</p><section>{cards}</section><aside>{difference} {policy}</aside>
<footer>{note}<br>{python}</footer><p>{}　<code>{next}</code></p></main></html>"#,
        r.version,
        pick("Try in a Rust project", "在 Rust 项目中试用")
    )
}

pub fn run(json: bool, html: bool, python: bool, zh: bool) -> i32 {
    match measure(python) {
        Ok(report) => {
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).expect("plain replay report")
                );
            } else {
                println!("{}", render(&report, html, zh));
            }
            i32::from(!report.passed)
        }
        Err(e) => {
            eprintln!("ap demo: {e}");
            1
        }
    }
}
