use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

fn run(root: &Path, args: &[&str], input: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_ap"))
        .current_dir(root)
        .args(args)
        .env("HOME", root)
        .env("USERPROFILE", root)
        .env("AP_HOME", root.join(".stats"))
        .env("AP_HARNESS", "codex")
        .env("AP_MODEL_FAMILY", "gpt")
        .env_remove("AP_MCP_CHILD")
        .env_remove("AP_MCP_TOOLS")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_DIR")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

fn value(result: Output, success: bool) -> Value {
    assert_eq!(result.status.success(), success, "{result:?}");
    serde_json::from_slice(&result.stdout).unwrap()
}

fn edit(root: &Path, ops: Value, dry: bool, success: bool) -> Value {
    let mut args = vec!["splice", "apply", "--json", "--stdin"];
    if dry {
        args.push("--dry-run");
    }
    value(run(root, &args, &ops.to_string()), success)
}

#[test]
fn preview_and_apply_agree_on_mixed_endings_and_boms() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let file = root.join("报价.py");
    let text = "# 预算\r\nlimit = 4800\n# 备注\r\n";
    let updated = text.replace("4800", "4900");
    for (encoding, bom) in [
        ("utf-8", false),
        ("utf-8", true),
        ("utf-16le", true),
        ("utf-16be", true),
    ] {
        let encode = |s: &str| -> Vec<u8> {
            let body = if bom {
                format!("\u{feff}{s}")
            } else {
                s.to_string()
            };
            match encoding {
                "utf-16le" => body.encode_utf16().flat_map(u16::to_le_bytes).collect(),
                "utf-16be" => body.encode_utf16().flat_map(u16::to_be_bytes).collect(),
                _ => body.into_bytes(),
            }
        };
        let original = encode(text);
        fs::write(&file, &original).unwrap();
        let ops = json!([{"path":"报价.py","op":"replace","old":"4800","new":"4900"}]);
        let preview = edit(root, ops.clone(), true, true);
        assert_eq!(preview["dry_run"], true);
        assert_eq!(preview["files_updated"], 0);
        assert_eq!(preview["files"][0]["encoding"], encoding);
        assert_eq!(preview["files"][0]["bom"], bom);
        assert_eq!(preview["files"][0]["line_endings"], "mixed");
        assert_eq!(preview["files"][0]["first_changed_line"], 2);
        assert_eq!(preview["files"][0]["bytes_after"], encode(&updated).len());
        assert!(!preview.to_string().contains("备注"));
        assert_eq!(fs::read(&file).unwrap(), original);
        let applied = edit(root, ops, false, true);
        assert_eq!(applied["files_updated"], 1);
        assert_eq!(fs::read(&file).unwrap(), encode(&updated));
    }
}

#[test]
fn preview_never_creates_files_or_runs_checks_and_refuses_ambiguous_edits() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let ops = json!([{"path":"new/sub.py","op":"write","content":"print(1)\n"}]);
    let path = root.join("changes.json");
    fs::write(&path, ops.to_string()).unwrap();
    let result = edit(root, ops, true, true);
    assert_eq!(result["files"][0]["created"], true);
    assert!(!root.join("new").exists());
    for flag in [
        "--test",
        "--rollback-on-test-fail",
        "--test-cmd=unused",
        "--unlink-spec",
    ] {
        let r = run(
            root,
            &[
                "splice",
                "apply",
                "--dry-run",
                "--spec",
                "changes.json",
                flag,
            ],
            "",
        );
        assert_eq!(r.status.code(), Some(2));
        assert!(path.exists() && !root.join("new").exists());
    }
    let file = root.join("a.py");
    let mixed = b"a = 1\r\nb = 2\n";
    fs::write(&file, mixed).unwrap();
    let batch = json!([{"path":"new/a.txt","op":"write","content":"hello"},{"path":"a.py","op":"append","content":"c = 3\n"}]);
    for dry in [true, false] {
        let res = edit(root, batch.clone(), dry, false);
        assert!(res["error"].as_str().unwrap().contains("mixed"));
        assert!(!root.join("new").exists());
        assert_eq!(fs::read(&file).unwrap(), mixed);
    }
    let invalid = json!([{"path":"a.py","op":"replace","old":"a = 1","new":"def ("}]);
    edit(root, invalid, true, false);
    assert_eq!(fs::read(&file).unwrap(), mixed);
    let gbk = b"# \xd6\xd0\xce\xc4\r\na = 1\r\n";
    fs::write(&file, gbk).unwrap();
    for dry in [true, false] {
        let r = edit(
            root,
            json!([{"path":"a.py","op":"replace","old":"1","new":"2"}]),
            dry,
            false,
        );
        assert!(r["error"].as_str().unwrap().contains("GBK"));
        assert_eq!(fs::read(&file).unwrap(), gbk);
    }
}

#[test]
fn non_utf8_edit_specs_never_write_replacement_characters() {
    use base64::Engine;
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let spec = b"[{\"op\":\"write\",\"path\":\"note.txt\",\"content\":\"\xd6\xd0\"}]";
    let encoded = base64::engine::general_purpose::STANDARD.encode(spec);
    fs::write(root.join("spec.json"), spec).unwrap();
    for source in [["--b64", encoded.as_str()], ["--spec", "spec.json"]] {
        let error = value(
            run(
                root,
                &["splice", "apply", "--json", source[0], source[1]],
                "",
            ),
            false,
        );
        assert!(error["error"].as_str().unwrap().contains("UTF-8"));
        assert!(!root.join("note.txt").exists());
    }
}

fn call(root: &Path, name: &str, args: Value) -> Value {
    let req = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name,"arguments":args}});
    let v = value(
        run(root, &["mcp", "--profile", "core"], &format!("{req}\n")),
        true,
    );
    v["result"].clone()
}

#[test]
fn mcp_preview_is_separate_from_writes_and_counts_only_outer_calls() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let path = root.join("receipt.txt");
    fs::write(&path, "local-marker: 48\n").unwrap();
    let request = json!({"edits":[{"path":"receipt.txt","old":"48","new":"49"}]});
    let r = call(root, "ap_edit", json!({"preview":request}));
    assert_eq!(r["isError"], false, "{r}");
    assert_eq!(r["structuredContent"]["dry_run"], true);
    assert!(!r.to_string().contains("local-marker"));
    for invalid in [
        json!({"preview":request,"edits":request["edits"]}),
        json!({"preview":true,"edits":request["edits"]}),
        json!({"preview":null,"edits":request["edits"]}),
        json!({"preview":{"run_tests":true,"edits":request["edits"]}}),
        json!({"dry_run":true,"edits":request["edits"]}),
    ] {
        assert_eq!(call(root, "ap_edit", invalid)["isError"], true);
    }
    assert_eq!(fs::read_to_string(&path).unwrap(), "local-marker: 48\n");
    assert!(!root.join(".stats/undo").exists());
    assert_eq!(call(root, "ap_edit", request)["isError"], false);
    assert_eq!(fs::read_to_string(&path).unwrap(), "local-marker: 49\n");
    assert_eq!(
        call(root, "ap_read", json!({"target":"receipt.txt"}))["isError"],
        false
    );
    let gain = value(run(root, &["gain", "--observed", "--json"], ""), true);
    assert!(gain["rows"].as_array().unwrap().is_empty());
    let rows = gain["mcp"].as_array().unwrap();
    assert_eq!(
        rows.iter()
            .map(|r| r["calls"].as_u64().unwrap())
            .sum::<u64>(),
        8
    );
    assert_eq!(
        rows.iter()
            .map(|r| r["failed"].as_u64().unwrap())
            .sum::<u64>(),
        5
    );
    assert!(rows
        .iter()
        .any(|r| r["tool"] == "ap_read" && r["calls"] == 1));
    assert!(rows
        .iter()
        .any(|r| r["tool"] == "ap_edit" && r["previews"] == 1));
    assert!(rows
        .iter()
        .all(|r| r["harness"] == "codex" && r["model_family"] == "gpt"));
    assert!(
        !gain.to_string().contains("local-marker") && !gain.to_string().contains("receipt.txt")
    );
}

#[test]
fn relay_checks_the_selected_file_before_emitting_a_resume_prompt() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let path = root.join("报价.py");
    fs::write(&path, "limit = 4800\r\n").unwrap();
    let pack = value(
        run(root, &["relay", "pack", "--watch", "报价.py", "--json"], ""),
        true,
    );
    assert_eq!(pack["ok"], true);
    let resume = |target: &str| {
        run(
            root,
            &[
                "relay",
                "resume",
                "--to",
                target,
                "--watch",
                "报价.py",
                "--json",
            ],
            "",
        )
    };
    for target in ["codex", "antigravity", "pi"] {
        let v = value(resume(target), true);
        assert_eq!(v["watch_verified"], true);
        assert!(v["snippet"].as_str().unwrap().contains("Verify:"));
    }
    let missing = run(root, &["relay", "resume", "--to", "pi", "--json"], "");
    assert!(!missing.status.success());
    fs::copy(&path, root.join("other.py")).unwrap();
    assert!(!run(
        root,
        &["relay", "resume", "--to", "pi", "--watch", "other.py"],
        ""
    )
    .status
    .success());
    fs::write(&path, "limit = 4800\n").unwrap();
    assert!(!resume("antigravity").status.success());
    fs::write(&path, "limit = 4900\r\n").unwrap();
    let old = value(resume("pi"), false);
    assert_eq!(old["ok"], false);
    assert_eq!(old["watch_verified"], false);
    assert!(old.get("snippet").is_none());
    fs::remove_file(&path).unwrap();
    assert!(!resume("codex").status.success());
    for p in ["../outside", ".ap/relay.json", "."] {
        assert!(!run(root, &["relay", "pack", "--watch", p], "")
            .status
            .success());
    }
}
