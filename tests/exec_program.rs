#[path = "support/project.rs"]
mod test_workspace;

use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

fn run(root: &Path, args: &[&str], data: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_ap"))
        .args(args)
        .current_dir(root)
        .env("HOME", root)
        .env("USERPROFILE", root)
        .env("AP_HOME", root.join("stats"))
        .env("SIEVE_HOME", root.join("sieve"))
        .env("AP_SPILL_DIR", root.join("spill"))
        .env_remove("AP_MCP_TOOLS")
        .env_remove("AP_MCP_CHILD")
        .env("AP_MCP_INLINE_BUDGET", "512")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(data).unwrap();
    child.wait_with_output().unwrap()
}

fn rpc(root: &Path, profile: &str, name: &str, args: Value) -> Value {
    let msg = json!({
        "jsonrpc":"2.0", "method":"tools/call", "id":1,
        "params":{"name":name, "arguments":args}
    });
    let out = run(
        root,
        &["mcp", "--profile", profile],
        format!("{msg}\n").as_bytes(),
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(parsed["result"].is_object(), "{parsed}");
    parsed["result"].clone()
}

fn python() -> Option<&'static str> {
    ["python", "python3"].into_iter().find(|exe| {
        Command::new(exe)
            .args([
                "-I",
                "-B",
                "-c",
                "import sys;sys.exit(sys.version_info.major!=3)",
            ])
            .output()
            .is_ok_and(|s| s.status.success())
    })
}

#[test]
fn missing_program_keeps_arguments_and_input_out_of_stats() {
    let tmp = test_workspace::tempdir().unwrap();
    let r = rpc(
        tmp.path(),
        "core",
        "ap_exec",
        json!({
            "argv":["ap-no-such-program-7351.exe", "example-cobalt-argument"],
            "stdin":"example-jade-input"
        }),
    );
    assert_eq!(r["isError"], true);
    assert!(r["structuredContent"]["error"]
        .as_str()
        .unwrap()
        .contains("failed to spawn"));
    let stats = fs::read_to_string(tmp.path().join("stats/stats.jsonl")).unwrap();
    assert!(stats.contains("spawn-err"));
    for marker in [
        "ap-no-such-program-7351.exe",
        "example-cobalt-argument",
        "example-jade-input",
    ] {
        assert!(
            !stats.contains(marker),
            "command contents entered the statistics journal"
        );
    }
}

#[test]
fn refuses_ambiguous_input_before_starting_a_program() {
    let tmp = test_workspace::tempdir().unwrap();
    let exe = env!("CARGO_BIN_EXE_ap");
    for bad in [
        json!({"argv":[]}),
        json!({"argv":[""]}),
        json!({"argv":[exe,2]}),
        json!({"argv":["--",exe]}),
        json!({"argv":[exe,"a\u{0}b"]}),
        json!({"argv":[exe,"--version"],"command":"echo fallback"}),
        json!({"argv":null,"command":"echo fallback"}),
        json!({"stdin":"text","command":"echo fallback"}),
        json!({"argv":[exe,"--version"],"lang":"js"}),
        json!({"argv":[exe,"--version"],"base64":"aGk="}),
        json!({"argv":[exe,"--version"],"stdin":42}),
        json!({"argv":[exe,"--version"],"stdin":null}),
        json!({"argv":[exe,"--version"],"timeout":"5"}),
        json!({"argv":[exe,"--version"],"free_port":null}),
    ] {
        let result = rpc(tmp.path(), "core", "ap_exec", bad);
        assert_eq!(result["isError"], true, "{result}");
        assert!(
            result["structuredContent"]["exit_code"].is_null(),
            "{result}"
        );
    }
    for args in [
        vec!["exec", "--stdin", "--run-stdin", "--", exe],
        vec!["exec", "--stdin", "-c", "echo fallback", "--", exe],
        vec!["exec", "--stdin"],
    ] {
        assert_eq!(run(tmp.path(), &args, b"").status.code(), Some(2));
    }
}

#[test]
fn literal_arguments_and_standard_input_survive_cli_and_mcp() {
    let Some(py) = python() else { return };
    let tmp = test_workspace::tempdir().unwrap();
    let root = tmp.path();
    let project = root.join("sample folder");
    fs::create_dir(&project).unwrap();
    fs::write(
        project.join("report.py"),
        r#"import json,sys
print(json.dumps([sys.argv[1:],list(sys.stdin.buffer.read())]))
"#,
    )
    .unwrap();
    let values = [
        "",
        "a b",
        "a\"b",
        "区间",
        "space \\",
        "--",
        "--timeout",
        "3",
        "x|y",
    ];
    let data = "交付\n\n\"finish\"\r\n\u{0}x";
    let mut args = vec![
        "exec",
        "--json",
        "--stdin",
        "--cwd",
        "sample folder",
        "--",
        py,
        "-I",
        "-B",
        "report.py",
    ];
    args.extend(values);
    let result = run(root, &args, data.as_bytes());
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stdout)
    );
    let cli: Value = serde_json::from_slice(&result.stdout).unwrap();
    let mut argv = vec![py, "-I", "-B", "report.py"];
    argv.extend(values);
    let reply = rpc(
        root,
        "scoped",
        "ap_exec",
        json!({"cwd":"sample folder","argv":argv,"stdin":data}),
    );
    assert_eq!(reply["isError"], false, "{reply}");
    for receipt in [&cli, &reply["structuredContent"]] {
        assert_eq!(receipt["exit_code"], 0);
        assert_eq!(receipt["timed_out"], false);
        let values_out: Value = serde_json::from_str(receipt["output"].as_str().unwrap()).unwrap();
        assert_eq!(values_out, json!([values, data.as_bytes()]));
    }
    let binary = run(root, &args, &[0xff, 0, 1, 128]);
    let json: Value = serde_json::from_slice(&binary.stdout).unwrap();
    let body: Value = serde_json::from_str(json["output"].as_str().unwrap()).unwrap();
    assert_eq!(body[1], json!([255, 0, 1, 128]));
}

#[test]
fn distinguishes_a_deliberate_exit_from_a_timeout_through_discovery() {
    let Some(py) = python() else { return };
    let tmp = test_workspace::tempdir().unwrap();
    for (script, timeout) in [
        ("print('{\"ok\":true}');raise SystemExit(124)", false),
        ("import time;time.sleep(6)", true),
    ] {
        let r = rpc(
            tmp.path(),
            "deferred",
            "ap_call",
            json!({"tool":"ap_exec","arguments":{
                "argv":[py,"-I","-B","-c",script],"timeout":1
            }}),
        );
        assert_eq!(r["isError"], true, "{r}");
        let result = &r["structuredContent"];
        assert_eq!(result["ok"], false, "{r}");
        assert_eq!(result["exit_code"], 124, "{r}");
        assert_eq!(result["timed_out"], timeout);
    }
}

#[test]
fn escaped_output_stays_recoverable_when_json_exceeds_the_budget() {
    let Some(py) = python() else { return };
    let tmp = test_workspace::tempdir().unwrap();
    let r = rpc(
        tmp.path(),
        "core",
        "ap_exec",
        json!({
            "argv":[py,"-I","-B","-c","print(chr(34)*400)"]
        }),
    );
    assert_eq!(r["isError"], false, "{r}");
    assert_eq!(r["structuredContent"]["exit_code"], 0);
    assert!(r["content"][0]["text"].as_str().unwrap().len() <= 512);
    let original = "\"".repeat(400);
    assert!(fs::read_dir(tmp.path().join("spill"))
        .unwrap()
        .any(|f| { fs::read_to_string(f.unwrap().path()).unwrap().trim_end() == original }));
}

#[test]
fn early_exit_during_large_input_keeps_the_status_when_output_spills() {
    let Some(py) = python() else { return };
    let tmp = test_workspace::tempdir().unwrap();
    let r = rpc(
        tmp.path(),
        "core",
        "ap_exec",
        json!({
            "argv":[py,"-I","-B","-c","print('x'*1500);raise SystemExit(7)"],
            "stdin":"a".repeat(192*1024),"timeout":5
        }),
    );
    assert_eq!(r["isError"], true, "{r}");
    let receipt = &r["structuredContent"];
    assert_eq!(receipt["exit_code"], 7, "{r}");
    assert_eq!(receipt["timed_out"], false);
    assert!(r["content"][0]["text"].as_str().unwrap().len() <= 512);
}
