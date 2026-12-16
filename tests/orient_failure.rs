#[path = "support/project.rs"]
mod test_workspace;

use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

const PROJECT: &str = "sample project";
const SOURCE: &str = "def clip_value(x):\n    return x - 1\n";
const TEST: &str = concat!(
    "import unittest\n",
    "from bounds import clip_value\n",
    "with open('runs', 'a') as marker: marker.write('x')\n",
    "class Bounds(unittest.TestCase):\n",
    "    def test_floor(self):\n",
    "        self.assertEqual(clip_value(-2), 0)\n",
    "    def test_zero(self):\n",
    "        self.assertEqual(clip_value(0), 0)\n"
);

fn project(dir: &Path) {
    fs::create_dir(dir).unwrap();
    fs::write(dir.join("bounds.py"), SOURCE).unwrap();
    fs::write(dir.join("test_bounds.py"), TEST).unwrap();
}

fn ap(root: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ap"));
    cmd.current_dir(root)
        .env_clear()
        .env("AP_HOME", root.join("state"))
        .env("AP_CHECK_HOME", root.join("checks"))
        .env("HOME", root)
        .env("USERPROFILE", root)
        .env("TEMP", root)
        .env("TMP", root)
        .env("TMPDIR", root)
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .env("PYTHONNOUSERSITE", "1");
    for key in ["PATH", "SystemRoot", "WINDIR"] {
        if let Some(value) = std::env::var_os(key) {
            cmd.env(key, value);
        }
    }
    cmd
}

fn python() -> Option<&'static str> {
    ["python", "python3"].into_iter().find(|name| {
        Command::new(name)
            .args(["-I", "-B", "-c", "import unittest"])
            .output()
            .is_ok_and(|out| out.status.success())
    })
}

fn read(out: Output, code: i32) -> Value {
    assert_eq!(out.status.code(), Some(code), "{out:?}");
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("{e}: {out:?}"))
}

fn check(root: &Path, py: &str, code: i32) -> Value {
    read(
        ap(root)
            .current_dir(root.join(PROJECT))
            .args(["check", "--json", "--", py, "-m", "unittest", "test_bounds"])
            .output()
            .unwrap(),
        code,
    )
}

fn mcp(root: &Path, args: Value, error: bool) -> Value {
    let mut child = ap(root)
        .args(["mcp", "--profile", "core"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let req = json!({"jsonrpc":"2.0","id":1,"method":"tools/call",
        "params":{"name":"ap_orient","arguments":args}});
    writeln!(child.stdin.take().unwrap(), "{req}").unwrap();
    let reply = read(child.wait_with_output().unwrap(), 0);
    assert_eq!(reply["result"]["isError"], error, "{reply}");
    let data = &reply["result"]["structuredContent"];
    if error {
        assert_eq!(data["ok"], false);
        assert!(data["plans"].is_null() || data["plans"] == json!([]));
    }
    data.clone()
}

fn rejected(root: &Path, path: &str) {
    let result = read(
        ap(root)
            .args(["orient", path, "--failure", "1", "--json"])
            .output()
            .unwrap(),
        2,
    );
    assert_eq!(result["ok"], false);
    assert!(result["plans"].is_null() || result["plans"] == json!([]));
    mcp(root, json!({"path":path,"failure":1}), true);
}

#[test]
fn restart_recovers_the_selected_failure_without_repeating_the_run() {
    let Some(py) = python() else { return };
    let temp = test_workspace::tempdir().unwrap();
    let root = temp.path();
    let dir = root.join(PROJECT);
    project(&dir);
    let receipt = check(root, py, 1);
    assert_eq!(receipt["status"], "failed", "{receipt}");
    assert_eq!(receipt["failure_count"], 2);
    assert!(receipt["id"].is_string());
    for (index, case) in [(1, "test_floor"), (2, "test_zero")] {
        let result = read(
            ap(root)
                .args(["orient", PROJECT, "--failure", &index.to_string(), "--json"])
                .output()
                .unwrap(),
            0,
        );
        assert_eq!(
            mcp(root, json!({"path":PROJECT,"failure":index}), false),
            result
        );
        assert_eq!(result["executed"], false);
        let failure = &result["failure"];
        assert_eq!(failure["id"], receipt["id"]);
        assert_eq!(failure["name"], format!("test_bounds.Bounds.{case}"));
        assert_eq!(failure["count"], 2);
        assert_eq!(failure["index"], index);
        assert_eq!(failure["replayed"], true);
        assert_eq!(failure["verified_now"], false);
        assert_eq!(failure["accepted"], false);
        let hits = result["matches"].as_array().unwrap();
        assert!(hits
            .iter()
            .any(|hit| hit["path"] == "bounds.py" && hit["is_test"] == false));
        assert!(hits
            .iter()
            .any(|hit| hit["path"] == "test_bounds.py" && hit["is_test"] == true));
        let args = result["plans"][0]["argv"].as_array().unwrap();
        assert_eq!(args[1], "-m");
        assert_eq!(args[2], "unittest");
        assert!(args
            .iter()
            .any(|arg| arg.as_str().unwrap().contains("test_bounds")));
    }
    project(&root.join("copy"));
    rejected(root, "copy");
    assert!(!root.join("copy/runs").exists());
    fs::write(dir.join("test_bounds.py"), format!("{TEST}\n# edited\n")).unwrap();
    rejected(root, PROJECT);
    assert_eq!(fs::read(dir.join("runs")).unwrap(), b"x");

    fs::write(
        dir.join("bounds.py"),
        "def clip_value(x): return max(x, 0)\n",
    )
    .unwrap();
    assert_eq!(check(root, py, 0)["status"], "passed");
    rejected(root, PROJECT);
    assert_eq!(fs::read(dir.join("runs")).unwrap(), b"xx");
}

#[test]
fn invalid_failure_selectors_never_fall_back_to_task_or_map() {
    let Some(py) = python() else { return };
    let temp = test_workspace::tempdir().unwrap();
    let root = temp.path();
    let dir = root.join(PROJECT);
    project(&dir);
    // The runner imports the top-level module. Both files match its saved dotted name.
    let duplicate = dir.join("mirror");
    project(&duplicate);
    assert_eq!(check(root, py, 1)["failure_count"], 2);
    let ambiguous = mcp(root, json!({"path":PROJECT,"failure":1}), false);
    assert_eq!(ambiguous["ambiguous"], true, "{ambiguous}");
    assert_eq!(ambiguous["plans"], json!([]));
    assert_eq!(ambiguous["executed"], false);
    assert!(!duplicate.join("runs").exists());
    for value in [
        json!(null),
        json!(true),
        json!("1"),
        json!(-1),
        json!(0),
        json!(1.5),
        json!(3),
    ] {
        mcp(root, json!({"path":PROJECT,"failure":value}), true);
    }
    mcp(
        root,
        json!({"path":PROJECT,"failure":1,"task":"clip_value"}),
        true,
    );
    for flags in [
        &["--failure", "0"][..],
        &["--failure", "3"],
        &["--failure", "1", "--task", "clip_value"],
    ] {
        let out = ap(root)
            .args(["orient", PROJECT, "--json"])
            .args(flags)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{out:?}");
    }
    assert_eq!(fs::read(dir.join("runs")).unwrap(), b"x");
}

#[test]
fn pinned_failure_must_still_belong_to_the_same_check_and_scope() {
    let Some(py) = python() else { return };
    let temp = test_workspace::tempdir().unwrap();
    let root = temp.path();
    let dir = root.join(PROJECT);
    project(&dir);
    fs::write(
        dir.join("test_bounds.py"),
        TEST.replace(
            "self.assertEqual(clip_value(-2), 0)",
            "with self.subTest(size=2):\n            self.assertEqual(clip_value(-2), 0)",
        ),
    )
    .unwrap();
    let r = check(root, py, 1);
    let id = r["id"].as_str().unwrap();
    let get = |expected: &str, code| {
        read(
            ap(root)
                .args([
                    "orient",
                    PROJECT,
                    "--failure",
                    "1",
                    "--if-id",
                    expected,
                    "--json",
                ])
                .output()
                .unwrap(),
            code,
        )
    };
    let query = json!({"path":PROJECT,"failure":1,"if_id":id});
    let first = get(id, 0);
    assert_eq!(first, mcp(root, query.clone(), false));
    assert_eq!(first["failure"]["subtest"], "size=2");
    assert_eq!(first["failure"]["assertion"], "AssertionError: -3 != 0");
    assert_eq!(first["plans"], json!([]));
    assert!(first.get("previous").is_none());
    let second = check(root, py, 1);
    assert_ne!(second["id"], r["id"]);
    assert_eq!(get(id, 2)["ok"], false);
    mcp(root, query, true);
    for bad in [json!(null), json!(false), json!(7), json!("")] {
        mcp(root, json!({"path":PROJECT,"failure":1,"if_id":bad}), true);
    }
    assert_eq!(fs::read(dir.join("runs")).unwrap(), b"xx");
}
