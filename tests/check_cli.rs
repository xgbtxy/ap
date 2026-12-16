#[path = "support/project.rs"]
mod test_workspace;

use serde_json::Value;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

fn check_command(dir: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ap"));
    cmd.current_dir(dir)
        .env("AP_CHECK_HOME", dir.parent().unwrap().join("proof"))
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .env_remove("PYTHONPATH")
        .env_remove("PYTHONHOME")
        .args(["check", "--json"]);
    cmd
}

fn invoke(dir: &Path, args: &[&str]) -> Output {
    check_command(dir).args(args).output().unwrap()
}

fn check(dir: &Path, args: &[&str]) -> Value {
    let out = invoke(dir, args);
    serde_json::from_slice(&out.stdout).unwrap_or_else(|_| {
        panic!(
            "expected JSON, got {:?}",
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

fn mcp_last(dir: &Path) -> Value {
    mcp_read(dir, serde_json::json!({"cwd":dir,"last":true}))
}

fn mcp_read(dir: &Path, arguments: Value) -> Value {
    mcp_call(dir, "ap_verify", arguments)
}

fn mcp_call(dir: &Path, tool: &str, arguments: Value) -> Value {
    use std::io::Write;
    use std::process::Stdio;
    let mut server = Command::new(env!("CARGO_BIN_EXE_ap"))
        .current_dir(dir.parent().unwrap())
        .env("AP_CHECK_HOME", dir.parent().unwrap().join("proof"))
        .env("AP_HOME", dir.parent().unwrap().join("mcp"))
        .env_remove("PYTHONPATH")
        .env_remove("PYTHONHOME")
        .args(["mcp", "--profile", "core"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let request = serde_json::json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":tool,"arguments":arguments}});
    writeln!(server.stdin.take().unwrap(), "{request}").unwrap();
    let reply = server.wait_with_output().unwrap();
    let data: Value = serde_json::from_slice(&reply.stdout).unwrap();
    data["result"]["structuredContent"].clone()
}

#[test]
fn unittest_setup_errors_are_distinct_from_empty_discovery_on_recall() {
    let py = "python";
    if !Command::new(py)
        .args([
            "-I",
            "-B",
            "-c",
            "import sys, unittest; sys.exit(sys.version_info < (3, 12))",
        ])
        .status()
        .is_ok_and(|s| s.success())
    {
        return;
    }
    let temp = test_workspace::tempdir().unwrap();
    let dir = temp.path().join("layout");
    fs::create_dir(&dir).unwrap();
    let file = dir.join("test_grid.py");
    let suite = ["--full", "--", py, "-B", "-m", "unittest", "discover", "-v"];
    let module = concat!(
        "import unittest\n",
        "def setUpModule():\n",
        "    with open('hits','a') as f: f.write('M')\n",
        "    raise ValueError('missing rows')\n",
        "class Grid(unittest.TestCase):\n",
        "    def test_cells(self): self.fail('not reached')\n",
    );
    fs::write(&file, module).unwrap();
    // CPython releases differ on the precedence of setup errors vs. zero tests.
    // Check the native exit code independently and require exact parity on recall.
    let reference = temp.path().join("reference");
    fs::create_dir(&reference).unwrap();
    fs::write(reference.join("test_grid.py"), module).unwrap();
    let native = Command::new(py)
        .args(&suite[3..])
        .current_dir(&reference)
        .env_remove("PYTHONPATH")
        .env_remove("PYTHONHOME")
        .output()
        .unwrap();
    let expected = native.status.code().unwrap();
    assert!(matches!(expected, 1 | 5));
    assert_eq!(fs::read_to_string(reference.join("hits")).unwrap(), "M");
    let fresh = invoke(&dir, &suite);
    assert_eq!(fresh.status.code(), Some(expected));
    let v: Value = serde_json::from_slice(&fresh.stdout).unwrap();
    for item in [&v, &check(&dir, &["last"]), &mcp_last(&dir)] {
        assert_eq!(item["id"], v["id"]);
        assert_eq!(item["zero_tests_cause"], "module_setup");
        assert_eq!(item["failure"]["assertion"], "ValueError: missing rows");
        assert_eq!(item["exit_code"], expected);
        assert_eq!(item["tests"], 0);
        assert_eq!(item["status"], "unknown");
        assert_eq!(item["reason"], "zero tests");
        assert_eq!(item["accepted"], false);
        assert!(item["next"].as_str().unwrap().contains("setUpModule"));
    }
    assert_eq!(fs::read_to_string(dir.join("hits")).unwrap(), "M");
    fs::write(&file, "").unwrap();
    let stale = check(&dir, &["last"]);
    assert_eq!(stale["status"], "stale");
    assert!(stale.get("zero_tests_cause").is_none());
    let empty = check(&dir, &suite);
    assert_eq!(empty["exit_code"], 5);
    assert_eq!(empty["zero_tests_cause"], "empty");
    assert_eq!(empty["failure_count"], 0);
    assert!(empty["next"].as_str().unwrap().contains("discovery"));
    assert_eq!(empty["verified_now"], false);
}

#[test]
fn repeated_pytest_method_names_keep_their_own_tracebacks() {
    let py = "python";
    if !Command::new(py)
        .args(["-B", "-c", "import pytest"])
        .env_remove("PYTHONPATH")
        .env_remove("PYTHONHOME")
        .output()
        .is_ok_and(|r| r.status.success())
    {
        return;
    }
    let temp = test_workspace::tempdir().unwrap();
    let dir = temp.path().join("price");
    fs::create_dir(&dir).unwrap();
    fs::write(
        dir.join("test_fee.py"),
        concat!(
            "class TestA:\n    def test_fee(self):\n        assert 2 == 3\n",
            "class TestB:\n    def test_fee(self):\n        assert 7 == 8\n",
        ),
    )
    .unwrap();
    let out = check_command(&dir)
        .env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
        .env_remove("PYTEST_ADDOPTS")
        .args([
            "--",
            py,
            "-B",
            "-m",
            "pytest",
            "-q",
            "--color=no",
            "test_fee.py::TestB",
            "test_fee.py::TestA",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["failure_count"], 2);
    for (i, (cls, line, assertion)) in [("TestB", 6, "7 == 8"), ("TestA", 3, "2 == 3")]
        .iter()
        .enumerate()
    {
        let f = &v["failures"][i];
        assert_eq!(f["name"], format!("test_fee.py::{cls}::test_fee"));
        assert_eq!(f["location"], format!("test_fee.py:{line}"));
        assert!(f["assertion"].as_str().unwrap().contains(assertion));
    }
    assert_eq!(mcp_last(&dir)["failures"], v["failures"]);
}

#[test]
fn last_never_runs_an_extra_command_and_does_not_create_a_store() {
    let temp = test_workspace::tempdir().unwrap();
    let dir = temp.path().join("fresh");
    fs::create_dir(&dir).unwrap();
    assert_eq!(check(&dir, &["last"])["status"], "unknown");
    let invalid = invoke(&dir, &["last", "--", env!("CARGO_BIN_EXE_ap"), "--version"]);
    assert_eq!(invalid.status.code(), Some(2));
    assert!(!temp.path().join("proof").exists());
    assert_eq!(fs::read_dir(dir).unwrap().count(), 0);
}

#[test]
fn another_process_only_matches_a_current_pass_for_the_exact_target() {
    use serde_json::json;
    let Some(py) = ["python", "python3"].into_iter().find(|program| {
        Command::new(program)
            .args(["-I", "-B", "-c", "import unittest"])
            .output()
            .is_ok_and(|o| o.status.success())
    }) else {
        return;
    };
    let temp = test_workspace::tempdir().unwrap();
    let dir = temp.path().join("test package");
    fs::create_dir(&dir).unwrap();
    fs::create_dir(dir.join(".venv")).unwrap();
    let marker = dir.join(".venv/pyvenv.cfg");
    fs::write(&marker, "version = 1").unwrap();
    fs::write(dir.join("test_fees.py"), "import unittest\nwith open('runs','a') as f:f.write('x')\nclass Fee(unittest.TestCase):\n def test_zero(self): self.assertTrue(True)\n").unwrap();
    let argv = [
        py,
        "-m",
        "unittest",
        "discover",
        "-s",
        ".",
        "-p",
        "test_fees.py",
    ];
    let plans = json!([
        {"cwd":".","argv":[py,"-m","unittest","discover"]},
        {"cwd":".","argv":argv,"basis":"unittest"}
    ]);
    let query = || mcp_read(&dir, json!({"cwd":dir,"last":true,"plans":plans}));
    assert_eq!(query()["status"], "no_match");
    assert!(!dir.join("runs").exists());
    let receipt = check(&dir, &[&["--"][..], &argv].concat());
    let result = query();
    assert_eq!(result["status"], "matched");
    assert_eq!(result["accepted"], false);
    assert_eq!(result["executed"], false);
    assert_eq!(result["plans"][0]["reason"], "different_command");
    assert_eq!(result["plans"][1]["selection_id"], receipt["selection_id"]);
    assert_eq!(result["plans"][1]["scope"], "partial");
    assert!(!result.to_string().contains("test_fees.py"));
    let out = invoke(&dir, &["last", "--plans", &plans.to_string()]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(
        serde_json::from_slice::<Value>(&out.stdout).unwrap(),
        result
    );
    let bad = json!([{"cwd":"..","argv":argv}]);
    assert_eq!(
        check(&dir, &["last", "--plans", &bad.to_string()])["status"],
        "unknown"
    );
    fs::write(&marker, "version = 2").unwrap();
    assert_eq!(query()["plans"][1]["reason"], "stale");
    assert_eq!(fs::read(dir.join("runs")).unwrap(), b"x");
}

#[test]
fn orientation_inherits_only_a_matching_pass_without_starting_the_runner() {
    use serde_json::json;
    if !Command::new("python")
        .args(["-I", "-B", "-c", "import unittest"])
        .output()
        .is_ok_and(|o| o.status.success())
    {
        return;
    }
    let temp = test_workspace::tempdir().unwrap();
    let dir = temp.path().join("local package");
    fs::create_dir(&dir).unwrap();
    let src = dir.join("fees.py");
    let update = |n| fs::write(&src, format!("def exact_fee(): return {n}\n")).unwrap();
    update(1);
    fs::write(
        dir.join("test_fees.py"),
        concat!(
            "import unittest\nfrom fees import exact_fee\n",
            "with open('runs','a') as f: f.write('x')\n",
            "class Fee(unittest.TestCase):\n",
            "    def test_exact(self): self.assertEqual(exact_fee(), 0)\n"
        ),
    )
    .unwrap();
    let orient = || mcp_call(&dir, "ap_orient", json!({"path":dir,"task":"exact_fee"}));
    let first = orient();
    assert!(first.get("previous").is_none());
    assert_eq!(first["executed"], false);
    assert!(!temp.path().join("proof").exists());
    assert!(!dir.join("runs").exists());
    let mut args = vec!["--"];
    args.extend(
        first["plans"][0]["argv"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a.as_str().unwrap()),
    );
    assert_eq!(check(&dir, &args)["status"], "failed");
    assert!(orient().get("previous").is_none());
    update(0);
    let pass = check(&dir, &args);
    assert_eq!(pass["status"], "passed");
    let next = orient();
    assert_eq!(first["plans"], next["plans"]);
    let previous = &next["previous"];
    assert_eq!(previous["accepted"], false, "{next}");
    assert_eq!(previous["verified_now"], false);
    assert_eq!(previous["executed"], false);
    assert_eq!(previous["plans"][0]["index"], 0);
    assert_eq!(previous["plans"][0]["selection_id"], pass["selection_id"]);
    assert_eq!(previous["plans"][0]["scope"], "partial");
    update(2);
    let stale = orient();
    assert!(stale.get("previous").is_none());
    assert_eq!(stale["plans"], first["plans"]);
    assert_eq!(fs::read(dir.join("runs")).unwrap(), b"xx");
}

#[test]
fn detailed_class_results_distinguish_a_pass_from_a_skipped_sibling() {
    use serde_json::json;
    if !Command::new("python")
        .args([
            "-I",
            "-B",
            "-c",
            "import sys,unittest; sys.exit(sys.version_info < (3, 12))",
        ])
        .output()
        .is_ok_and(|o| o.status.success())
    {
        return;
    }
    let temp = test_workspace::tempdir().unwrap();
    let dir = temp.path().join("metric");
    fs::create_dir(&dir).unwrap();
    let source = dir.join("test_ruler.py");
    let code = concat!(
        "import unittest\nclass Ruler(unittest.TestCase):\n",
        "    def test_mm(self):\n",
        "        with open('hits', 'a') as f: f.write('x')\n",
        "        self.assertEqual(1, 1)\n",
        "    def test_inch(self): self.skipTest('metric')\n"
    );
    fs::write(&source, code).unwrap();
    let args = ["--", "python", "-m", "unittest", "-v", "test_ruler.Ruler"];
    assert_eq!(check(&dir, &args)["status"], "unknown");
    let lookup = |name: &str| {
        let id = format!("test_ruler.Ruler.test_{name}");
        let result = mcp_call(&dir, "ap_orient", json!({"path":dir,"task":id}));
        assert_eq!(result["plans"][0]["argv"][3], id);
        assert!(result.get("previous").is_none());
        assert_eq!(result["executed"], false);
        result["plans"][0]["previous_method_pass"] == true
    };
    assert!(lookup("mm"));
    assert!(!lookup("inch"));
    fs::write(&source, code.replace("(1, 1)", "(1, 2)")).unwrap();
    assert!(!lookup("mm"));
    assert_eq!(fs::read(dir.join("hits")).unwrap(), b"x");
}

#[test]
fn verbose_discovery_requires_each_declared_case_the_right_number_of_times() {
    use serde_json::json;
    let Some(py) = ["python", "python3"].into_iter().find(|program| {
        Command::new(program)
            .args([
                "-I",
                "-B",
                "-c",
                "import sys, unittest; sys.exit(sys.version_info < (3, 12))",
            ])
            .output()
            .is_ok_and(|o| o.status.success())
    }) else {
        return;
    };
    let temp = test_workspace::tempdir().unwrap();
    let dir = temp.path().join("shop");
    fs::create_dir(&dir).unwrap();
    for name in ["paper", "label"] {
        fs::write(dir.join(format!("{name}.py")),
            "import unittest\nclass Shelf(unittest.TestCase):\n    def test_edge(self):\n        with open('hits','a') as f: f.write(__name__ + ' ')\n").unwrap();
    }
    let args = [
        "--full",
        "--expect",
        "3",
        "--require-test",
        "paper.Shelf.test_edge",
        "--require-test",
        "paper.Shelf.test_edge",
        "--require-test",
        "label.Shelf.test_edge",
        "--",
        py,
        "-m",
        "unittest",
        "discover",
        "-v",
    ];
    let suite = dir.join("test_stack.py");
    let read = || {
        let a = "paper.Shelf.test_edge";
        let b = "label.Shelf.test_edge";
        let argv = [py, "-m", "unittest", "discover", "-v"];
        let plans = json!([
            {"cwd":".","argv":argv,"required_tests":[a,b,b]},
            {"cwd":".","argv":argv},
            {"cwd":".","argv":argv,"required_tests":[b,a,a]}
        ]);
        let result = mcp_read(&dir, json!({"cwd":dir,"last":true,"plans":plans}));
        assert_eq!(
            result,
            check(&dir, &["last", "--plans", &plans.to_string()])
        );
        assert_eq!(result["accepted"], false);
        assert_eq!(result["executed"], false);
        assert_eq!(result["verified_now"], false);
        assert!(!result.to_string().contains("Shelf"));
        let rows = &result["plans"];
        assert_eq!(rows[0]["match"], false);
        assert!(rows[0].get("required_tests_match").is_none());
        assert!(rows[1].get("required_tests_match").is_none());
        result
    };
    let source = |middle: &str| {
        format!("from label import Shelf as A\nfrom {middle} import Shelf as B\nfrom paper import Shelf as C\n")
    };
    fs::write(&suite, source("label")).unwrap();
    let wrong = check(&dir, &args);
    assert_eq!(wrong["status"], "unknown");
    assert_eq!(wrong["accepted"], false);
    assert_eq!(wrong["tests"], 3);
    assert_eq!(read()["status"], "no_match");
    fs::write(&suite, source("paper")).unwrap();
    let good = check(&dir, &args);
    assert_eq!(good["accepted"], true);
    assert_eq!(good["required_tests"].as_array().unwrap().len(), 3);
    let matched = read();
    assert_eq!(matched["plans"][1]["match"], true);
    assert_eq!(matched["plans"][2]["required_tests_match"], true);
    assert_eq!(matched["plans"][2]["selection_id"], good["selection_id"]);
    assert_eq!(mcp_last(&dir)["accepted"], false);
    assert_eq!(
        check(
            &dir,
            &["--full", "--expect", "3", "--", py, "-m", "unittest", "discover", "-v"]
        )["accepted"],
        true
    );
    let total_only = read();
    assert_eq!(total_only["plans"][1]["match"], true);
    assert_eq!(total_only["plans"][2]["reason"], "unconfirmed_roster");
    assert_eq!(
        fs::read_to_string(dir.join("hits")).unwrap(),
        "label label paper label paper paper label paper paper "
    );
}

#[test]
fn switching_suites_keeps_only_confirmed_members_without_changing_last() {
    use serde_json::json;
    if !Command::new("python")
        .args([
            "-I",
            "-B",
            "-c",
            "import sys,unittest; sys.exit(sys.version_info < (3, 12))",
        ])
        .output()
        .is_ok_and(|o| o.status.success())
    {
        return;
    }
    let temp = test_workspace::tempdir().unwrap();
    let dir = temp.path().join("book");
    fs::create_dir(&dir).unwrap();
    let mut text = "import unittest\n".to_owned();
    for class in ["Cut", "Bind"] {
        text.push_str(&format!(
            "class {class}(unittest.TestCase):\n    def test_size(self):\n        with open('hits','a') as f: f.write('{class};')\n    def test_manual(self): self.skipTest('manual')\n"
        ));
    }
    fs::write(dir.join("test_book.py"), text).unwrap();
    let suite = |name: &str| check(&dir, &["--", "python", "-m", "unittest", "-v", name]);
    suite("test_book.Cut");
    let latest = suite("test_book.Bind");
    let get = |name: &str| {
        let answer = mcp_call(&dir, "ap_orient", json!({"path":dir,"task":name}));
        assert!(answer.get("previous").is_none());
        assert_eq!(answer["executed"], false);
        assert_eq!(answer["plans"][0]["argv"][3], name);
        answer["plans"][0]["previous_method_pass"] == true
    };
    assert!(get("test_book.Cut.test_size"));
    assert!(!get("test_book.Cut.test_manual"));
    assert!(get("test_book.Bind.test_size"));
    let last = mcp_last(&dir);
    assert_eq!(last["id"], latest["id"]);
    assert_eq!(last["verified_now"], false);
    assert!(!last.to_string().contains("older_methods"));
    assert_eq!(fs::read(dir.join("hits")).unwrap(), b"Cut;Bind;");
    check(&dir, &["--", "python", "-m", "unittest", "test_book.Bind"]);
    assert!(!get("test_book.Cut.test_size"));
    assert_eq!(fs::read(dir.join("hits")).unwrap(), b"Cut;Bind;Bind;");
}

#[test]
fn exact_method_can_explain_environment_loss_without_reviving_a_pass() {
    if !Command::new("python")
        .args(["-I", "-B", "-c", "import unittest"])
        .output()
        .is_ok_and(|v| v.status.success())
    {
        return;
    }
    let temp = test_workspace::tempdir().unwrap();
    let dir = temp.path().join("pages");
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("page.py"), "def width(): return 5\n").unwrap();
    fs::write(
        dir.join("test_page.py"),
        concat!(
            "from page import width\nimport unittest\n",
            "class Paper(unittest.TestCase):\n",
            "    def test_width(self):\n",
            "        with open('entries','a') as f: f.write('a')\n",
            "        self.assertEqual(width(),5)\n",
        ),
    )
    .unwrap();
    let name = "test_page.Paper.test_width";
    let inspect = |task: &str, missing: bool| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_ap"));
        cmd.current_dir(&dir)
            .env("AP_CHECK_HOME", temp.path().join("proof"))
            .env("AP_HOME", temp.path().join("metrics"))
            .env_remove("PYTHONPATH")
            .env_remove("PYTHONHOME")
            .env_remove("PYTHONNOUSERSITE")
            .args(["orient", ".", "--task", task, "--json"]);
        if missing {
            cmd.env("PATH", temp.path());
        }
        let out = cmd.output().unwrap();
        assert!(out.status.success());
        let value: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(value["executed"], false);
        assert!(value.get("previous").is_none());
        value
    };
    let store = || {
        check_command(&dir)
            .env("PYTHONNOUSERSITE", "1")
            .args(["--", "python", "-m", "unittest", name])
            .output()
            .unwrap()
    };
    assert!(inspect(name, false)["plans"][0]
        .get("history_status")
        .is_none());
    let out = store();
    assert!(out.status.success());
    let record: Value = serde_json::from_slice(&out.stdout).unwrap();
    for missing in [false, true] {
        let view = inspect(name, missing);
        assert_eq!(view["plans"][0]["history_status"], "environment_changed");
        assert!(!view.to_string().contains(record["id"].as_str().unwrap()));
        assert!(!view.to_string().contains("PYTHONNOUSERSITE"));
    }
    assert!(inspect("width", false)["plans"][0]
        .get("history_status")
        .is_none());
    fs::write(dir.join("page.py"), "def width(): return 7\n").unwrap();
    for missing in [false, true] {
        assert!(inspect(name, missing)["plans"][0]
            .get("history_status")
            .is_none());
    }
    assert!(!store().status.success());
    assert!(inspect(name, false)["plans"][0]
        .get("history_status")
        .is_none());
    assert_eq!(fs::read(dir.join("entries")).unwrap(), b"aa");
}

#[test]
fn python_policy_changes_invalidate_history_without_rerunning() {
    let Some(py) = ["python", "python3"].into_iter().find(|program| {
        Command::new(program)
            .args(["-I", "-B", "-c", "import unittest"])
            .output()
            .is_ok_and(|o| o.status.success())
    }) else {
        return;
    };
    let temp = test_workspace::tempdir().unwrap();
    let root = temp.path().join("project");
    fs::create_dir(&root).unwrap();
    fs::write(
        root.join("test_book.py"),
        concat!(
            "import unittest, warnings\n",
            "with open('starts','a') as f: f.write('x')\n",
            "class Book(unittest.TestCase):\n",
            " def test_cover(self):\n",
            "  warnings.warn('page', UserWarning)\n",
            "  self.assertTrue(__debug__)\n",
        ),
    )
    .unwrap();
    let fresh = || {
        let mut c = check_command(&root);
        c.env_remove("PYTHONOPTIMIZE").env_remove("PYTHONWARNINGS");
        c
    };
    let last = |cmd: &mut Command| -> Value {
        let out = cmd.arg("last").output().unwrap();
        serde_json::from_slice(&out.stdout).unwrap()
    };
    let out = fresh()
        .args(["--", py, "-m", "unittest", "test_book.Book"])
        .output()
        .unwrap();
    assert!(out.status.success());
    for (name, value) in [("PYTHONWARNINGS", "error"), ("PYTHONOPTIMIZE", "1")] {
        let result = last(fresh().env(name, value));
        assert_eq!(result["status"], "stale");
        assert!(!result.to_string().contains(name));
    }
    let unchanged = last(&mut fresh());
    assert_eq!(unchanged["status"], "recorded");
    assert_eq!(unchanged["accepted"], false);
    assert_eq!(fs::read(root.join("starts")).unwrap(), b"x");
}

#[test]
fn exit_zero_without_a_test_summary_does_not_prove_completion() {
    let temp = test_workspace::tempdir().unwrap();
    let dir = temp.path().join("Workspace");
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("main.rs"), "fn main() {}").unwrap();
    let data = check(
        &dir,
        &["--full", "--", env!("CARGO_BIN_EXE_ap"), "--version"],
    );
    assert_eq!(data["exit_code"], 0);
    assert_eq!(data["status"], "unknown");
    assert_eq!(data["accepted"], false);
    assert_eq!(check(&dir, &["last"])["id"], data["id"]);
    assert!(!dir.join(".ap").exists());
}

#[test]
fn bound_raw_never_substitutes_another_run() {
    let Some(py) = ["python", "python3"].into_iter().find(|program| {
        Command::new(program)
            .args(["-I", "-B", "-c", "import unittest"])
            .output()
            .is_ok_and(|o| o.status.success())
    }) else {
        return;
    };
    let temp = test_workspace::tempdir().unwrap();
    let dir = temp.path().join("cards");
    fs::create_dir(&dir).unwrap();
    let src = dir.join("test_deck.py");
    fs::write(&src, "import unittest\nclass Deck(unittest.TestCase):\n def test_draw(self):\n  with open('hits','a') as f: f.write('x')\n  self.fail('no cards')\n").unwrap();
    let run = || check(&dir, &["--", py, "-B", "-m", "unittest", "discover"]);
    let read = |id: &str| {
        Command::new(env!("CARGO_BIN_EXE_ap"))
            .current_dir(&dir)
            .env("AP_CHECK_HOME", temp.path().join("proof"))
            .env("PYTHONDONTWRITEBYTECODE", "1")
            .env_remove("PYTHONPATH")
            .env_remove("PYTHONHOME")
            .args(["check", "last", "--raw", "--if-id", id])
            .output()
            .unwrap()
    };
    let denied = |id: &str| {
        let out = read(id);
        assert_eq!(out.status.code(), Some(2));
        assert!(out.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&out.stderr).contains("no cards"));
    };
    let a = run();
    let id = a["id"].as_str().unwrap();
    for flags in [
        vec!["--raw"],
        vec!["--if-id", id],
        vec!["--raw", "--if-id", id],
        vec!["last", "--raw", "--if-id", id],
        vec!["--json", "--plans", "[]"],
    ] {
        let invalid = Command::new(env!("CARGO_BIN_EXE_ap"))
            .current_dir(&dir)
            .env("AP_CHECK_HOME", temp.path().join("proof"))
            .arg("check")
            .args(flags)
            .args(["--", py, "-B", "-m", "unittest", "discover"])
            .output()
            .unwrap();
        assert_eq!(invalid.status.code(), Some(2));
        assert!(invalid.stdout.is_empty());
        assert_eq!(fs::read(dir.join("hits")).unwrap(), b"x");
        assert_eq!(check(&dir, &["last"])["id"], id);
    }
    assert_eq!(a["raw"], "ap check last --raw");
    assert_eq!(mcp_last(&dir)["id"], id);
    assert_eq!(mcp_last(&dir)["raw"], a["raw"]);
    let summary = Command::new(env!("CARGO_BIN_EXE_ap"))
        .current_dir(&dir)
        .env("AP_CHECK_HOME", temp.path().join("proof"))
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .env_remove("PYTHONPATH")
        .env_remove("PYTHONHOME")
        .args(["check", "last", "--zh"])
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&summary.stdout)
        .contains(&format!("ap check last --raw --if-id {id}")));
    let bytes = read(id);
    assert!(bytes.status.success());
    assert!(String::from_utf8_lossy(&bytes.stdout).contains("no cards"));
    let b = run();
    assert_eq!(a["selection_id"], b["selection_id"]);
    assert_ne!(a["id"], b["id"]);
    denied(id);
    denied(&id[..8]);
    let id = b["id"].as_str().unwrap();
    assert!(read(id).status.success());
    fs::write(src, "# edited\n").unwrap();
    denied(id);
    assert_eq!(mcp_last(&dir)["status"], "stale");
    assert_eq!(fs::read(dir.join("hits")).unwrap(), b"xx");
}

#[test]
fn unittest_partial_regression_full_and_invalidated_receipt() {
    let Some(py) = ["python", "python3"].into_iter().find(|name| {
        Command::new(name)
            .args(["-I", "-B", "-c", "import unittest"])
            .output()
            .is_ok_and(|out| out.status.success())
    }) else {
        return;
    };
    let temp = test_workspace::tempdir().unwrap();
    let dir = temp.path().join("本机 demo");
    fs::create_dir(&dir).unwrap();
    let test = dir.join("test_cost.py");
    let src = dir.join("cost.py");
    fs::write(&test, "import unittest, cost\nwith open('starts','a') as f: f.write('x')\nclass Cost(unittest.TestCase):\n def test_exact(self): self.assertEqual(cost.bill(5), 0)\n def test_more(self): self.assertEqual(cost.bill(6), 0)\n").unwrap();
    let change =
        |op: &str| fs::write(&src, format!("def bill(n):return 0 if n {op} 5 else 2\n")).unwrap();
    let full = || {
        check(
            &dir,
            &[
                "--full", "--expect", "2", "--", py, "-B", "-m", "unittest", "discover",
            ],
        )
    };
    let last = || check(&dir, &["last"]);
    change(">");
    let first = full();
    assert_eq!(first["selection"], "discovery");
    assert!(first["selection_id"].is_string());
    assert_eq!(first["selection_id"], mcp_last(&dir)["selection_id"]);
    assert_eq!(first["status"], "failed");
    assert_eq!(first["exit_code"], 1);
    assert!(first["failure"]["name"]
        .as_str()
        .unwrap()
        .contains("test_exact"));
    assert!(first["failure"]["location"]
        .as_str()
        .unwrap()
        .contains("test_cost.py:"));
    assert!(first["failure"]["assertion"]
        .as_str()
        .unwrap()
        .contains("2 != 0"));
    assert_eq!(last()["failure"], first["failure"]);
    assert_eq!(mcp_last(&dir)["failure"], first["failure"]);
    assert_eq!(fs::read(dir.join("starts")).unwrap(), b"x");
    change("==");
    assert_eq!(last()["status"], "stale");
    let subset = check(
        &dir,
        &[
            "--",
            py,
            "-B",
            "-m",
            "unittest",
            "test_cost.Cost.test_exact",
        ],
    );
    assert_eq!(subset["ok"], true);
    assert_eq!(subset["accepted"], false);
    assert_eq!(subset["tests"], 1);
    assert_eq!(subset["selection"], "targeted");
    assert_ne!(first["selection_id"], subset["selection_id"]);
    let regression = full();
    assert!(regression["failure"]["name"]
        .as_str()
        .unwrap()
        .contains("test_more"));
    change(">=");
    let accepted = full();
    assert_eq!(accepted["accepted"], true);
    assert_ne!(first["selection_id"], accepted["selection_id"]);
    for record in [last(), mcp_last(&dir)] {
        assert_eq!(record["selection_id"], accepted["selection_id"]);
        assert_eq!(record["status"], "recorded");
        assert_eq!(record["recorded_accepted"], true);
        assert_eq!(record["accepted"], false);
    }
    change("==");
    assert!(last()["selection_id"].is_null());
    assert_eq!(last()["accepted"], false);
    assert_eq!(last()["status"], "stale");
    assert_eq!(fs::read(dir.join("starts")).unwrap(), b"xxxx");
    change(">=");
    fs::write(test, "").unwrap();
    assert_eq!(last()["status"], "stale");
    assert_eq!(full()["accepted"], false);
}
