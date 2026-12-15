//! Fixed, local PowerShell file round-trip. No caller commands or user files.
use serde_json::{json, Value};

const NATIVE: &str = "Set-Content -LiteralPath $Path -Value (ConvertTo-Json -InputObject $Value -Depth 32 -Compress) -Encoding UTF8 -NoNewline";
const EXPLICIT: &str = "[IO.File]::WriteAllText($Path, (ConvertTo-Json -InputObject $Value -Depth 32 -Compress), [Text.UTF8Encoding]::new($false))";
const TASK: &str = "powershell-json";

#[cfg(any(windows, test))]
fn check(bytes: &[u8]) -> &'static str {
    if bytes.starts_with(&[0xef, 0xbb, 0xbf]) {
        return "bom";
    }
    let Ok(actual) = serde_json::from_slice::<Value>(bytes) else {
        return "invalid_json";
    };
    let expected = json!([{"label":"交付成功🌲","payload":{"batch":{"row":{"units":14,"active":true,"note":null}}}}]);
    if !actual.is_array() {
        "array_lost"
    } else if actual != expected {
        "content_changed"
    } else {
        "pass"
    }
}

#[cfg(windows)]
fn probe(exe: &std::path::Path) -> Result<Value, &'static str> {
    use std::fs;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};
    let temp = tempfile::tempdir().map_err(|_| "temp_failed")?;
    let root = temp.path();
    let script = include_str!("compat.ps1")
        .replace("# WRITE_NATIVE", NATIVE)
        .replace("# WRITE_EXPLICIT", EXPLICIT);
    let mut child = Command::new(exe)
        .args([
            "-NoLogo",
            "-NonInteractive",
            "-NoProfile",
            "-Command",
            &script,
        ])
        .current_dir(root)
        .env("POWERSHELL_TELEMETRY_OPTOUT", "1")
        .env("POWERSHELL_UPDATECHECK", "Off")
        .env("PSModuleAnalysisCachePath", root.join("analysis"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "spawn_failed")?;
    let _job = crate::win_job::WinJobGuard::attach(&child);
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => break,
            Ok(Some(_)) => return Err("shell_failed"),
            Ok(None) if start.elapsed() < Duration::from_secs(10) => {
                std::thread::sleep(Duration::from_millis(20));
            }
            other => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(if other.is_err() {
                    "wait_failed"
                } else {
                    "timeout"
                });
            }
        }
    }
    let read = |name: &str| fs::read(root.join(name)).map_err(|_| "missing_output");
    let version = String::from_utf8(read("environment.txt")?).map_err(|_| "bad_environment")?;
    let parts: Vec<_> = version.split('|').collect();
    if parts.len() != 4
        || !parts.iter().all(|v| {
            !v.is_empty() && v.len() <= 48 && v.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        })
    {
        return Err("bad_environment");
    }
    Ok(json!({
        "version":parts[0], "windows":parts[1], "default_code_page":parts[2], "console_code_page":parts[3],
        "native":check(&read("native.json")?),
        "explicit":check(&read("explicit.json")?),
        "default_depth":check(&read("shallow.json")?),
        "pipeline":check(&read("pipeline.json")?),
        "bom_control":check(&read("bom.json")?)
    }))
}

// Only installed system shells. Never run pwsh.exe found in a project or on PATH.
#[cfg(windows)]
fn inspect(shell: &str) -> Value {
    let (base, suffix) = if shell == "powershell" {
        (
            "SystemRoot",
            r"System32\WindowsPowerShell\v1.0\powershell.exe",
        )
    } else {
        ("ProgramFiles", r"PowerShell\7\pwsh.exe")
    };
    let found = std::env::var_os(base)
        .map(|dir| std::path::PathBuf::from(dir).join(suffix))
        .filter(|p| p.is_absolute() && p.is_file());
    let mut item = match found {
        Some(exe) => probe(&exe).unwrap_or_else(|why| json!({"error":why})),
        None => json!({"error":"not_found"}),
    };
    item["shell"] = json!(shell);
    item
}

fn choose(item: &Value) -> Option<(&'static str, &'static str)> {
    if item["bom_control"] != "bom" || item.get("error").is_some() {
        None
    } else if item["native"] == "pass" {
        Some(("native", NATIVE))
    } else if item["explicit"] == "pass" {
        Some(("explicit", EXPLICIT))
    } else {
        None
    }
}

fn decide(mut items: Vec<Value>, expect: Option<&str>) -> Value {
    let evidence = json!([TASK, 1, include_str!("compat.ps1"), NATIVE, EXPLICIT, items]);
    let id = blake3::hash(evidence.to_string().as_bytes())
        .to_hex()
        .to_string();
    let stale = expect.is_some_and(|v| v != id);
    let mut ok = false;
    for item in &mut items {
        if !stale {
            if let Some((method, snippet)) = choose(item) {
                item["selected"] = json!(method);
                item["recipe"] = json!(snippet);
                ok = true;
                continue;
            }
        }
        item["selected"] = Value::Null;
    }
    json!({"schema_version":1,"task":TASK,"ok":ok,"stale":stale,"fingerprint":id,"items":items})
}

pub(crate) fn report(expect: Option<&str>) -> Value {
    #[cfg(windows)]
    let items = vec![inspect("powershell"), inspect("pwsh")];
    #[cfg(not(windows))]
    let items = vec![json!({"shell":"windows","error":"windows_only"})];
    decide(items, expect)
}

pub fn run(as_json: bool, zh: bool, expect: Option<&str>) -> i32 {
    let r = report(expect);
    if as_json {
        println!("{r:#}");
    } else {
        println!(
            "{}",
            if zh {
                "Windows · PowerShell 写入严格 UTF-8 JSON 文件"
            } else {
                "Windows · PowerShell to strict UTF-8 JSON files"
            }
        );
        for row in r["items"].as_array().unwrap() {
            let name = row["shell"].as_str().unwrap();
            if let Some(err) = row["error"].as_str() {
                println!("{name}: {err}");
                continue;
            }
            if zh {
                let status = |field: &str| match row[field].as_str() {
                    Some("pass") => "通过",
                    Some("bom") => "多出 BOM",
                    Some("array_lost") => "数组变成单个对象",
                    Some("content_changed") => "字段内容变化",
                    _ => "无效 JSON",
                };
                println!(
                    "{name} {}  常规写入 {}，显式 UTF-8 {}",
                    row["version"].as_str().unwrap(),
                    status("native"),
                    status("explicit")
                );
                println!(
                    "  默认深度 {}，管道传值 {}",
                    status("default_depth"),
                    status("pipeline")
                );
            } else {
                println!(
                    "{name} {}  native={}  explicit={}  default_depth={}  pipeline={}",
                    row["version"].as_str().unwrap(),
                    row["native"].as_str().unwrap(),
                    row["explicit"].as_str().unwrap(),
                    row["default_depth"].as_str().unwrap(),
                    row["pipeline"].as_str().unwrap()
                );
            }
            if let Some(recipe) = row["recipe"].as_str() {
                println!("  {}  {recipe}", if zh { "通过实测" } else { "Verified" });
            } else {
                println!(
                    "  {}",
                    if zh {
                        "没有可复用的写法"
                    } else {
                        "No verified recipe"
                    }
                );
            }
        }
        if r["stale"] == true {
            println!(
                "{}",
                if zh {
                    "环境或结果已变化，旧建议停用。请重新检查。"
                } else {
                    "Evidence changed. Recheck before using a recipe."
                }
            );
        } else if r["ok"] == true {
            println!(
                "{}",
                if zh {
                    "$Value 为待写入的对象，$Path 为目标文件绝对路径。"
                } else {
                    "Set $Value to the object and $Path to an absolute file path."
                }
            );
        }
        if r["ok"] == true {
            println!("ap compat --expect {}", r["fingerprint"].as_str().unwrap());
        }
    }
    if r["ok"] == true {
        0
    } else {
        1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_consumer_rejects_bom_string_damage_shape_and_depth_loss() {
        let good = json!([{"label":"交付成功🌲","payload":{"batch":{"row":{"units":14,"active":true,"note":null}}}}]);
        let bytes = serde_json::to_vec(&good).unwrap();
        assert_eq!(check(&bytes), "pass");
        assert_eq!(check(&[&[0xef, 0xbb, 0xbf][..], &bytes].concat()), "bom");
        assert_eq!(check(b"noise: []"), "invalid_json");
        assert_eq!(check(&[0xff]), "invalid_json");
        assert_eq!(check(good[0].to_string().as_bytes()), "array_lost");
        let mut changed = good.clone();
        changed[0]["payload"]["batch"] = json!("System.Collection");
        assert_eq!(check(changed.to_string().as_bytes()), "content_changed");
        changed = good;
        changed[0]["label"] = json!("????");
        assert_eq!(check(changed.to_string().as_bytes()), "content_changed");
    }

    #[test]
    fn prefer_native_withhold_unverified_and_reject_drift() {
        let native = json!({"shell":"pwsh","version":"7","native":"pass","explicit":"pass","bom_control":"bom"});
        let legacy =
            json!({"shell":"powershell","native":"bom","explicit":"pass","bom_control":"bom"});
        let mut items = vec![
            native,
            legacy,
            json!({"shell":"absent","error":"not_found"}),
        ];
        let r = decide(items.clone(), None);
        assert_eq!(r["items"][0]["recipe"], NATIVE);
        assert_eq!(r["items"][1]["recipe"], EXPLICIT);
        assert!(r["items"][2].get("recipe").is_none());
        let fingerprint = r["fingerprint"].as_str();
        assert_eq!(decide(items.clone(), fingerprint), r);
        items[0]["version"] = json!("8");
        let stale = decide(items.clone(), fingerprint);
        assert_eq!(stale["stale"], true);
        assert_eq!(stale["ok"], false);
        assert!(!stale.to_string().contains("recipe"));
        items[0]["bom_control"] = json!("pass");
        items[1]["explicit"] = json!("content_changed");
        assert_eq!(decide(items, None)["ok"], false);
    }
}
