#[path = "support/project.rs"]
mod test_workspace;

use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

fn ap(root: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ap"));
    cmd.current_dir(root)
        .env_clear()
        .env("HOME", root)
        .env("USERPROFILE", root)
        .env("AP_HOME", root.join(".stats"))
        .env("PATH", root)
        .env("TEMP", root)
        .env("TMP", root)
        .env("TMPDIR", root);
    cmd
}

fn stdout(output: Output) -> String {
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout).unwrap()
}

fn cli(root: &Path, args: &[&str]) -> Value {
    let output = ap(root).args(args).arg("--json").output().unwrap();
    serde_json::from_str(&stdout(output)).unwrap()
}

fn call(root: &Path, client: &str, harness: Option<&str>, tool: &str, args: Value) -> Value {
    let mut cmd = ap(root);
    if let Some(label) = harness {
        cmd.env("AP_HARNESS", label);
    }
    let profile = if matches!(tool, "ap_call" | "ap_discover") {
        "deferred"
    } else {
        "core"
    };
    let mut child = cmd
        .args(["mcp", "--profile", profile])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    for request in [
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{
            "protocolVersion":"2025-11-25","capabilities":{},
            "clientInfo":{"name":client,"version":"1.2.3"}
        }}),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call",
            "params":{"name":tool,"arguments":args}}),
    ] {
        writeln!(input, "{request}").unwrap();
    }
    drop(input);
    let replies: Vec<Value> = stdout(child.wait_with_output().unwrap())
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(replies.len(), 2, "{replies:?}");
    assert_eq!(replies[0]["id"], 1);
    assert_eq!(replies[0]["result"]["protocolVersion"], "2025-11-25");
    assert_eq!(replies[1]["id"], 2);
    assert!(replies[1]["result"].is_object(), "{replies:?}");
    replies[1]["result"].clone()
}

#[test]
fn cli_and_mcp_propose_the_same_tests_without_running_project_code() {
    let temp = test_workspace::tempdir().unwrap();
    let root = temp.path();
    let project = root.join("sample project");
    fs::create_dir_all(project.join("tests")).unwrap();
    fs::write(
        project.join("bounds.py"),
        "def clip_value(x): return max(x, 0)\n",
    )
    .unwrap();
    let test = project.join("tests/test_bounds.py");
    fs::write(
        &test,
        concat!(
            "from pathlib import Path\n",
            "Path(__file__).with_suffix('.ran').touch()\n",
            "from bounds import clip_value\n",
            "def test_floor(): assert clip_value(-2) == 0\n"
        ),
    )
    .unwrap();

    let task = "fix clip_value rounding";
    let plan = cli(root, &["orient", "sample project", "--task", task]);
    assert_eq!(plan["ok"], true, "{plan}");
    assert_eq!(plan["executed"], false);
    assert!(!test.with_extension("ran").exists());
    assert_eq!(plan["matches"][0]["path"], "bounds.py");
    assert_eq!(plan["matches"][0]["is_test"], false);
    assert_eq!(plan["matches"][1]["path"], "tests/test_bounds.py");
    assert_eq!(plan["matches"][1]["is_test"], true);
    assert_eq!(plan["plans"][0]["cwd"], ".");
    assert_eq!(
        plan["plans"][0]["argv"],
        json!(["python", "-m", "pytest", "tests/test_bounds.py"])
    );

    let response = call(
        root,
        "codex-mcp-client",
        None,
        "ap_orient",
        json!({"path":"sample project","task":task}),
    );
    assert_eq!(response["isError"], false, "{response}");
    assert_eq!(response["structuredContent"], plan);
    assert!(!test.with_extension("ran").exists());
    let gain = cli(root, &["gain", "--observed"]);
    assert_eq!(gain["mcp"].as_array().unwrap().len(), 1);
    let row = &gain["mcp"][0];
    assert_eq!(row["tool"], "ap_orient");
    assert_eq!(row["harness"], "codex");
    assert_eq!(row["calls"], 1);
    assert_eq!(row["task_calls"], 1);
    assert_eq!(row["failed"], 0);
    assert_eq!(
        row["returned_bytes"],
        response["content"][0]["text"].as_str().unwrap().len()
    );
    let journal = fs::read_to_string(root.join(".stats/stats.jsonl")).unwrap();
    for marker in ["sample project", "clip_value", "test_bounds.py", "rounding"] {
        assert!(!journal.contains(marker));
        assert!(!gain.to_string().contains(marker));
    }
}

#[test]
fn mixed_exec_arguments_are_rejected_and_count_as_one_failure() {
    let temp = test_workspace::tempdir().unwrap();
    let root = temp.path();
    let response = call(
        root,
        "pi-coding-agent",
        None,
        "ap_exec",
        json!({"argv":["echo","unused"],"command":"echo unused > ran"}),
    );
    assert_eq!(response["isError"], true, "{response}");
    let error = response["structuredContent"]["error"].as_str().unwrap();
    assert!(
        error.contains("argv") && error.contains("command"),
        "{error}"
    );
    assert!(!root.join("ran").exists());
    let gain = cli(root, &["gain", "--observed"]);
    assert_eq!(gain["rows"], json!([]));
    assert_eq!(gain["mcp"].as_array().unwrap().len(), 1);
    let row = &gain["mcp"][0];
    assert_eq!(row["tool"], "ap_exec");
    assert_eq!(row["harness"], "pi");
    assert_eq!(row["calls"], 1);
    assert_eq!(row["failed"], 1);
    assert_eq!(row["task_calls"], 0);
    assert_eq!(gain["timings"][0]["command"], "ap_exec");
    assert_eq!(gain["timings"][0]["nonzero"], 1);
}

#[test]
fn only_exact_client_names_label_observations_and_explicit_harness_wins() {
    for (client, harness, expected) in [
        ("Antigravity-IDE", None, "antigravity"),
        ("claude-code", None, "claude-code"),
        ("opencode", None, "opencode"),
        ("sample/codex-cli", None, "unattributed"),
        ("codex-observer", None, "unattributed"),
        (" pi ", None, "unattributed"),
        ("codex-cli", Some("terminal"), "terminal"),
        ("codex-cli", Some("unsupported-label"), "unattributed"),
    ] {
        let temp = test_workspace::tempdir().unwrap();
        let root = temp.path();
        let result = call(
            root,
            client,
            harness,
            "ap_orient",
            json!({"task":"sample_identifier"}),
        );
        assert_eq!(result["isError"], false, "{result}");
        let gain = cli(root, &["gain", "--observed"]);
        assert_eq!(gain["mcp"].as_array().unwrap().len(), 1);
        let row = &gain["mcp"][0];
        assert_eq!(row["harness"], expected, "{client}");
        assert_eq!(row["model_family"], "unattributed");
        assert_eq!(row["task_calls"], 1);
        assert_eq!(gain["timings"][0]["command"], "ap_orient");
        assert_eq!(gain["timings"][0]["harness"], expected);
        let journal = fs::read_to_string(root.join(".stats/stats.jsonl")).unwrap();
        for text in [journal, gain.to_string()] {
            assert!(!text.contains("sample_identifier"));
            assert!(!text.contains("unsupported-label"));
            if client != expected {
                assert!(!text.contains(client), "{client}");
            }
        }
    }
}

#[test]
fn deferred_queries_locate_tests_and_count_only_one_delegated_request() {
    let dir = test_workspace::tempdir().unwrap();
    let root = dir.path();
    let ask = |query: &str, category: &str| {
        let res = call(
            root,
            "antigravity",
            None,
            "ap_discover",
            json!({"query":query,"limit":1,"category":category}),
        );
        assert_eq!(res["isError"], false, "{res}");
        res["structuredContent"]["tools"][0]["name"].clone()
    };
    for query in [
        "查找函数实现和相关测试",
        "format_fee 实现在哪怎么测",
        "which tests cover this function",
    ] {
        assert_eq!(ask(query, "all"), "ap_orient");
    }
    assert!(ask("公共假期安排", "all").is_null());
    assert!(ask("查找函数实现和相关测试", "edit").is_null());
    assert_eq!(ask("ap_verify", "all"), "ap_verify");
    let res = call(
        root,
        "antigravity",
        None,
        "ap_call",
        json!({"tool":"ap_orient","arguments":{"task":"unique_example_symbol"}}),
    );
    assert_eq!(res["isError"], false, "{res}");
    let report = cli(root, &["gain", "--observed"]);
    let rows = report["mcp"].as_array().unwrap();
    assert!(!rows.iter().any(|r| r["tool"] == "ap_orient"));
    let forwarded = rows.iter().find(|r| r["tool"] == "ap_call").unwrap();
    assert_eq!(forwarded["harness"], "antigravity");
    assert_eq!(forwarded["calls"], 1);
    assert_eq!(forwarded["task_calls"], 1);
    assert!(!report.to_string().contains("unique_example_symbol"));
}

#[test]
fn null_mode_does_not_fall_back_to_a_command_or_a_scan() {
    let temp = test_workspace::tempdir().unwrap();
    let root = temp.path();
    for (name, args) in [
        ("ap_orient", json!({"task":null})),
        ("ap_orient", json!({"task":"fee_total","path":null})),
        (
            "ap_exec",
            json!({"argv":null, "command":"echo unexpected > ran"}),
        ),
        ("ap_exec", json!({"argv":["echo","a"],"cwd":null})),
    ] {
        let result = call(root, "pi", None, name, args);
        assert_eq!(result["isError"], true, "{result}");
        assert!(!root.join("ran").exists());
    }
}
