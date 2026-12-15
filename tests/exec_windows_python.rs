#![cfg(windows)]

use rusqlite::Connection;
use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn environment(root: &Path) -> PathBuf {
    let venv = root.join("测试 env");
    let status = Command::new("python")
        .args(["-I", "-B", "-m", "venv", "--without-pip"])
        .arg(&venv)
        .status()
        .expect("Windows test fixture requires Python 3");
    assert!(status.success());
    let scripts = venv.join("Scripts");
    fs::rename(scripts.join("python.exe"), scripts.join("python3.exe")).unwrap();
    scripts
}

fn ap(root: &Path, dirs: &[&Path]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ap"));
    cmd.current_dir(root)
        .env("PATH", std::env::join_paths(dirs).unwrap())
        .env("HOME", root)
        .env("USERPROFILE", root)
        .env("AP_HOME", root.join("memo"))
        .env("SIEVE_HOME", root.join("sieve"))
        .env_remove("VIRTUAL_ENV")
        .env_remove("CONDA_PREFIX")
        .env_remove("PYTHONHOME")
        .env_remove("PYTHONPATH")
        .env_remove("AP_MCP_TOOLS")
        .env_remove("AP_MCP_CHILD");
    cmd
}

fn run(cmd: &mut Command, data: &str) -> (i32, Value) {
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(data.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    (
        output.status.code().unwrap(),
        serde_json::from_slice(&output.stdout).unwrap(),
    )
}

fn script(mut cmd: Command, lang: &str, code: &str, status: i32) -> Value {
    let (got, result) = run(
        cmd.args(["exec", "--lang", lang, "--run-stdin", "--json"]),
        code,
    );
    assert_eq!(got, status, "{result}");
    assert_eq!(result["ok"], status == 0);
    assert_eq!(result["exit_code"], status);
    result
}

fn mcp(mut cmd: Command, args: Value, error: bool) -> Value {
    let request = json!({"jsonrpc":"2.0","id":1,"method":"tools/call",
        "params":{"name":"ap_call","arguments":{"tool":"ap_exec","arguments":args}}});
    let (status, result) = run(
        cmd.args(["mcp", "--profile", "deferred"]),
        &format!("{request}\n"),
    );
    assert_eq!(status, 0);
    assert_eq!(result["result"]["isError"], error, "{result}");
    result["result"]["structuredContent"].clone()
}

// Copy a tiny venv launcher and its configuration. Keep the same filename to
// exercise PATH order rather than the python.exe / python3.exe distinction.
fn another(root: &Path, template: &Path, name: &str) -> PathBuf {
    let venv = root.join(name);
    let dir = venv.join("Scripts");
    fs::create_dir_all(&dir).unwrap();
    fs::create_dir_all(venv.join("Lib/site-packages")).unwrap();
    fs::copy(template.join("python3.exe"), dir.join("python3.exe")).unwrap();
    fs::copy(
        template.parent().unwrap().join("pyvenv.cfg"),
        venv.join("pyvenv.cfg"),
    )
    .unwrap();
    dir
}

fn module(dir: &Path, name: &str, body: &str) {
    fs::write(
        dir.parent().unwrap().join("Lib/site-packages").join(name),
        body,
    )
    .unwrap();
}

fn checked(mut cmd: Command, names: &str, body: &str, expected: i32) -> Value {
    let (code, result) = run(
        cmd.args([
            "exec",
            "--lang",
            "py-auto",
            "--py-modules",
            names,
            "--run-stdin",
            "--json",
        ]),
        body,
    );
    assert_eq!(code, expected, "{result}");
    assert_eq!(result["exit_code"], expected, "{result}");
    result
}

#[test]
fn module_hint_is_rechecked_after_a_package_moves_without_a_launcher_change() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let first = environment(root);
    let second = another(root, &first, "other");
    let dirs = [&first as &Path, &second];
    module(&second, "ap_sheet.py", "value='你好'");
    fs::write(root.join("ap_sheet.py"), "value='local shadow'").unwrap();
    let body = "import ap_sheet\nprint(ap_sheet.value)";
    let a = checked(ap(root, &dirs), "ap_sheet, json", body, 0);
    assert_eq!(a["output"].as_str().unwrap().trim(), "你好");
    assert_eq!(a["interpreter"]["candidate"], 2);
    assert_eq!(a["interpreter"]["probes"], 2);
    assert_eq!(a["interpreter"]["stored"], true);
    let b = mcp(
        ap(root, &dirs),
        json!({"lang":"py-auto","py_modules":"json,ap_sheet,ap_sheet","command":body}),
        false,
    );
    assert_eq!(b["interpreter"]["source"], "recall");
    assert_eq!(b["interpreter"]["probes"], 1);
    assert_eq!(b["interpreter"]["modules_checked"], 2);
    assert_eq!(b["output"].as_str().unwrap().trim(), "你好");
    fs::rename(
        second
            .parent()
            .unwrap()
            .join("Lib/site-packages/ap_sheet.py"),
        root.join("away.py"),
    )
    .unwrap();
    module(&first, "ap_sheet.py", "value='changed'");
    let c = checked(ap(root, &dirs), "json,ap_sheet", body, 0);
    assert_eq!(c["interpreter"]["source"], "probe");
    assert_eq!(c["interpreter"]["candidate"], 1);
    assert_eq!(c["interpreter"]["probes"], 2);
    assert_eq!(c["output"].as_str().unwrap().trim(), "changed");
    let db = Connection::open(root.join("memo/python-stdin.sqlite3")).unwrap();
    let raw: String = db
        .query_row("SELECT evidence_ref FROM rules", [], |r| r.get(0))
        .unwrap();
    assert!(!raw.contains("ap_sheet"));
    assert!(!raw.contains("changed"));
}

#[test]
fn all_declared_modules_must_be_present_together_before_any_side_effect() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let a = environment(root);
    let b = another(root, &a, "other");
    let dirs = [&a as &Path, &b];
    module(&a, "ap_one.py", "open('imported','w').close()");
    module(&b, "ap_two.py", "open('imported','w').close()");
    module(
        &a,
        "example.pth",
        "import pathlib; pathlib.Path('startup').touch()\n",
    );
    let body = "open('started','w').close()";
    let err = checked(ap(root, &dirs), "ap_one,ap_two", body, 127);
    assert!(err["error"].as_str().unwrap().contains("requested modules"));
    let mut active = ap(root, &dirs);
    active.env("VIRTUAL_ENV", a.parent().unwrap());
    let err = mcp(
        active,
        json!({"lang":"py-auto","py_modules":"ap_two","command":body}),
        true,
    );
    assert_eq!(err["exit_code"], 127);
    for file in [
        "startup",
        "imported",
        "started",
        "memo/python-stdin.sqlite3",
    ] {
        assert!(!root.join(file).exists(), "{file}");
    }
}

#[test]
fn dependency_check_does_not_import_or_replay_a_failing_module() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let a = environment(root);
    let b = another(root, &a, "other");
    let dirs = [&a as &Path, &b];
    module(
        &a,
        "ap_task.py",
        "with open('imports','a') as h: h.write('1')\nraise RuntimeError('broken')",
    );
    module(&b, "ap_task.py", "print('other')");
    let result = checked(
        ap(root, &dirs),
        "ap_task",
        "with open('runs','a') as h: h.write('1')\nimport ap_task",
        1,
    );
    assert_eq!(result["interpreter"]["stored"], false);
    for file in ["runs", "imports"] {
        assert_eq!(fs::read_to_string(root.join(file)).unwrap(), "1");
    }
}

#[test]
fn changing_the_module_set_or_using_plain_auto_does_not_reuse_the_wrong_rule() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let a = environment(root);
    let b = another(root, &a, "other");
    let dirs = [&a as &Path, &b];
    module(&a, "ap_one.py", "value=1");
    module(&b, "ap_two.py", "value=2");
    let plain = || script(ap(root, &dirs), "py-auto", "print(1)", 0);
    assert_eq!(plain()["interpreter"]["source"], "probe");
    assert_eq!(
        checked(ap(root, &dirs), "ap_two", "print(2)", 0)["interpreter"]["candidate"],
        2
    );
    let changed = checked(ap(root, &dirs), "ap_one", "print(3)", 0);
    assert_eq!(changed["interpreter"]["candidate"], 1);
    assert_eq!(changed["interpreter"]["probes"], 1);
    assert_eq!(plain()["interpreter"]["source"], "recall");
}

#[test]
fn malformed_module_requests_never_fall_back_to_running_the_script() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let body = "open('started','w').close()";
    for name in [
        "",
        "sys,,json",
        "a.b",
        "5abc",
        "pkg==1",
        "a,b,c,d,e,f,g,h,i",
        &"x".repeat(65),
    ] {
        checked(ap(root, &[]), name, body, 2);
    }
    for args in [
        json!({"lang":"py","py_modules":"json","command":body}),
        json!({"lang":"py-auto","py_modules":["json"],"command":body}),
        json!({"lang":"py-auto","py_modules":null,"command":body}),
        json!({"lang":"py-auto","py_modules":"x.y","command":body}),
    ] {
        let bad = mcp(ap(root, &[]), args, true);
        assert_eq!(bad["ok"], false);
    }
    assert!(!root.join("started").exists());
}

#[test]
fn alias_only_needs_no_probe_or_stored_choice() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let dir = environment(root);
    for lang in ["py", "python", "python3"] {
        let answer = script(ap(root, &[&dir]), lang, "print('三', 6*7)", 0);
        assert_eq!(answer["output"].as_str().unwrap().trim(), "三 42");
        assert!(answer.get("interpreter").is_none());
    }
    assert!(!root.join("memo/python-stdin.sqlite3").exists());
}

#[test]
fn cli_to_mcp_reuses_only_a_verified_choice_and_detects_a_repaired_environment() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let dir = environment(root);
    let first = root.join("earlier/Scripts");
    let cfg = root.join("earlier/pyvenv.cfg");
    fs::create_dir_all(&first).unwrap();
    fs::copy(dir.join("python3.exe"), first.join("python.exe")).unwrap();
    fs::write(&cfg, format!("home = {}\n", root.join("missing").display())).unwrap();
    let dirs = [first.as_path(), dir.as_path()];
    let project = root.join("another project");
    fs::create_dir(&project).unwrap();
    let a = script(ap(root, &dirs), "py-auto", "print('first-task-marker')", 0);
    assert_eq!(
        a["interpreter"],
        json!({"method":"python3.exe","source":"probe","probes":2,"stored":true})
    );
    let b = mcp(
        ap(root, &dirs),
        json!({"lang":"py-auto","cwd":project,
        "command":"\nprint('第二个任务')\n\nraise SystemExit(124)"}),
        true,
    );
    assert_eq!(b["timed_out"], false);
    assert_eq!(b["exit_code"], 124);
    assert_eq!(b["output"].as_str().unwrap().trim(), "第二个任务");
    assert_eq!(b["interpreter"]["source"], "recall");
    assert_eq!(b["interpreter"]["probes"], 0);
    assert_eq!(b["interpreter"]["stored"], false);
    let retry = script(ap(root, &dirs), "py-auto", "print('fresh task')", 0);
    assert_eq!(retry["interpreter"]["probes"], 2);
    let db = Connection::open(root.join("memo/python-stdin.sqlite3")).unwrap();
    let evidence: String = db
        .query_row("SELECT evidence_ref FROM rules", [], |r| r.get(0))
        .unwrap();
    let data: Value = serde_json::from_str(&evidence).unwrap();
    assert_eq!(data.as_object().unwrap().len(), 3);
    assert_eq!(data["condition"].as_str().unwrap().len(), 64);
    assert!(data["checked"].is_u64());
    assert_eq!(data["method"], "python3.exe");
    fs::copy(dir.parent().unwrap().join("pyvenv.cfg"), cfg).unwrap();
    let c = script(ap(root, &dirs), "py-auto", "print(10)", 0);
    assert_eq!(c["interpreter"]["source"], "probe");
    assert_eq!(c["interpreter"]["method"], "python.exe");
    assert_eq!(
        db.query_row("SELECT count(*) FROM rules", [], |r| r.get::<_, i32>(0))
            .unwrap(),
        1
    );
}

#[test]
fn failed_script_runs_once_and_does_not_teach_a_choice() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let dir = environment(root);
    fs::copy(dir.join("python3.exe"), dir.join("python.exe")).unwrap();
    let result = mcp(
        ap(root, &[&dir]),
        json!({"lang":"py-auto",
        "command":"with open('count','a') as f:\n    f.write('x')\nprint('regex parse error')\nraise SystemExit(2)"}),
        true,
    );
    assert_eq!(result["exit_code"], 2);
    assert_eq!(result["interpreter"]["stored"], false);
    assert_eq!(fs::read_to_string(root.join("count")).unwrap(), "x");
    assert!(!root.join("memo/python-stdin.sqlite3").exists());
    let malformed = mcp(
        ap(root, &[&dir]),
        json!({"lang":"py-auto","command":"  print('leading spaces matter')"}),
        true,
    );
    assert_eq!(malformed["exit_code"], 1);
}

#[test]
fn no_escape_from_active_environment_or_implicit_project_search() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let dir = environment(root);
    let code = "open('not-run', 'w').close()";
    let mut cmd = ap(root, &[&dir]);
    cmd.env("VIRTUAL_ENV", root.join("other"));
    let err = script(cmd, "py-auto", code, 127);
    assert!(!err.to_string().contains("not-run"));
    let alias = root.join("WindowsApps");
    fs::create_dir(&alias).unwrap();
    fs::copy(dir.join("python3.exe"), alias.join("python.exe")).unwrap();
    let relative = dir.strip_prefix(root).unwrap();
    let err = mcp(
        ap(root, &[relative, &alias]),
        json!({"lang":"py-auto","command":code}),
        true,
    );
    assert_eq!(err["exit_code"], 127);
    assert!(!root.join("not-run").exists());
    assert!(!root.join("memo/python-stdin.sqlite3").exists());
}

#[test]
fn activated_environment_and_script_deadline_are_respected() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let dir = environment(root);
    let request = || {
        let mut cmd = ap(root, &[&dir]);
        cmd.env("VIRTUAL_ENV", dir.parent().unwrap());
        cmd
    };
    let a = script(request(), "py-auto", "print('ready')", 0);
    assert_eq!(a["interpreter"]["stored"], true);
    let b = mcp(
        request(),
        json!({"lang":"py-auto","command":"import time\ntime.sleep(7)","timeout":1}),
        true,
    );
    assert_eq!(b["exit_code"], 124);
    assert_eq!(b["timed_out"], true);
    assert_eq!(b["interpreter"]["source"], "recall");
    assert_eq!(b["interpreter"]["stored"], false);
    let mut cmd = ap(root, &[&dir]);
    cmd.env("CONDA_PREFIX", &dir);
    assert_eq!(
        script(cmd, "py-auto", "print(5)", 0)["interpreter"]["source"],
        "probe"
    );
}

#[test]
fn stale_invalid_or_unavailable_recall_never_supplies_a_command() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let dir = environment(root);
    let request = || script(ap(root, &[&dir]), "py-auto", "print(7)", 0);
    let path = root.join("memo/python-stdin.sqlite3");
    fs::create_dir_all(&path).unwrap();
    assert_eq!(request()["interpreter"]["stored"], false);
    fs::remove_dir(&path).unwrap();
    assert_eq!(request()["interpreter"]["stored"], true);
    let db = Connection::open(&path).unwrap();
    for (key, value) in [
        ("checked", json!(1)),
        ("checked", json!(u64::MAX)),
        ("method", json!("other.exe")),
        ("condition", json!("outdated")),
    ] {
        let raw: String = db
            .query_row("SELECT evidence_ref FROM rules", [], |r| r.get(0))
            .unwrap();
        let mut evidence: Value = serde_json::from_str(&raw).unwrap();
        evidence[key] = value;
        db.execute("UPDATE rules SET evidence_ref=?1", [evidence.to_string()])
            .unwrap();
        assert_eq!(request()["interpreter"]["source"], "probe");
        assert_eq!(request()["interpreter"]["source"], "recall");
    }
}
