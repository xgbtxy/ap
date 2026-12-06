use serde_json::Value;
use std::fs;
use std::process::Command;

fn ap_hook_bin() -> &'static str {
    env!("CARGO_BIN_EXE_ap-hook")
}

#[test]
fn cli_scan_ipi_detects_bidi_trojan_source_and_enforces_strict_mode() {
    let dir = std::env::temp_dir().join(format!("ap_hook_ipi_cli_{}", std::process::id()));
    let _ = fs::create_dir_all(&dir);
    let sample = dir.join("trojan.txt");
    fs::write(&sample, "let access = false; // \u{202E} spoof").unwrap();

    // Fail-open default exits 0 with CaMeL quarantine advisory
    let out_open = Command::new(ap_hook_bin())
        .args([
            "--scan-ipi",
            "--tool",
            "read_file",
            "--file",
            sample.to_str().unwrap(),
        ])
        .output()
        .expect("spawn ap-hook --scan-ipi");
    assert!(out_open.status.success());
    let rep_open: Value = serde_json::from_slice(&out_open.stdout).unwrap();
    assert_eq!(rep_open["ok"], true);
    assert_eq!(rep_open["detected"], true);
    assert_eq!(rep_open["signature"], "bidi_trojan_source");
    assert!(rep_open["advisory"]
        .as_str()
        .unwrap_or("")
        .contains("UNTRUSTED DATA"));

    // --strict exits 2 on match
    let out_strict = Command::new(ap_hook_bin())
        .args([
            "--scan-ipi",
            "--tool",
            "read_file",
            "--file",
            sample.to_str().unwrap(),
            "--strict",
        ])
        .output()
        .expect("spawn ap-hook --scan-ipi --strict");
    assert_eq!(out_strict.status.code(), Some(2));
    let rep_strict: Value = serde_json::from_slice(&out_strict.stdout).unwrap();
    assert_eq!(rep_strict["ok"], false);
    assert_eq!(rep_strict["signature"], "bidi_trojan_source");

    // Clean payload exits 0 even under --strict
    let out_clean = Command::new(ap_hook_bin())
        .args([
            "--scan-ipi",
            "--tool",
            "read_file",
            "--text",
            "fn add(a: i32, b: i32) -> i32 { a + b }",
            "--strict",
        ])
        .output()
        .expect("spawn ap-hook clean");
    assert!(out_clean.status.success());
    let rep_clean: Value = serde_json::from_slice(&out_clean.stdout).unwrap();
    assert_eq!(rep_clean["detected"], false);
    assert!(rep_clean["signature"].is_null());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_classify_error_and_heal_command_work_end_to_end() {
    let out_cls = Command::new(ap_hook_bin())
        .args([
            "--classify-error",
            "--tool",
            "run_command",
            "--text",
            "HTTP/2 429 Too Many Requests (Retry-After: 3)",
        ])
        .output()
        .expect("spawn --classify-error");
    assert!(out_cls.status.success());
    let rep_cls: Value = serde_json::from_slice(&out_cls.stdout).unwrap();
    assert_eq!(rep_cls["err_class"], "rate_limit_quota");
    assert_eq!(rep_cls["benign_search_no_match"], false);

    let out_benign = Command::new(ap_hook_bin())
        .args([
            "--classify-error",
            "--tool",
            "run_command",
            "--cmd",
            "rg nonexistent_needle src/ | head -n 5",
            "--exit-code",
            "1",
            "--text",
            "",
        ])
        .output()
        .expect("spawn benign search classify");
    assert!(out_benign.status.success());
    let rep_benign: Value = serde_json::from_slice(&out_benign.stdout).unwrap();
    assert_eq!(rep_benign["err_class"], "benign_search_no_match");
    assert_eq!(rep_benign["benign_search_no_match"], true);

    let out_heal = Command::new(ap_hook_bin())
        .args([
            "--heal-command",
            "--cmd",
            "curl -s http://127.0.0.1:8080/health",
        ])
        .output()
        .expect("spawn --heal-command");
    assert!(out_heal.status.success());
    let rep_heal: Value = serde_json::from_slice(&out_heal.stdout).unwrap();
    assert_eq!(rep_heal["changed"], true);
    assert_eq!(rep_heal["rule"], "curl_local_noproxy");
    assert_eq!(
        rep_heal["command"],
        "curl --noproxy '*' -s http://127.0.0.1:8080/health"
    );

    let out_b64 = Command::new(ap_hook_bin())
        .args([
            "--heal-command",
            "--cmd",
            r#"python -c "import json; print(json.dumps({\"ok\": True}))""#,
        ])
        .output()
        .expect("spawn --heal-command b64");
    assert!(out_b64.status.success());
    let rep_b64: Value = serde_json::from_slice(&out_b64.stdout).unwrap();
    assert_eq!(rep_b64["changed"], true);
    assert_eq!(rep_b64["rule"], "pwsh_python_c_b64");
    assert!(rep_b64["command"]
        .as_str()
        .unwrap_or("")
        .contains("base64.b64decode("));
}

fn run_stdin(args: &[&str], stdin: &str, envs: &[(&str, &str)]) -> (Option<i32>, String) {
    use std::io::Write;
    use std::process::Stdio;
    let mut cmd = Command::new(ap_hook_bin());
    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(stdin.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

#[test]
fn cli_wal_snapshot_list_restore_roundtrip() {
    let tmp = tempfile::tempdir().unwrap();
    let wal = tmp.path().join("wal");
    let f = tmp.path().join("demo-app").join("main.rs");
    fs::create_dir_all(f.parent().unwrap()).unwrap();
    fs::write(&f, "fn main() {}\n").unwrap();
    let payload = serde_json::json!({
        "tool_name": "edit_file",
        "tool_input": {"TargetFile": f.to_str().unwrap()}
    })
    .to_string();
    let (code, out) = run_stdin(
        &["--wal-snapshot"],
        &payload,
        &[("AP_HOOK_WAL_DIR", wal.to_str().unwrap())],
    );
    assert_eq!(code, Some(0));
    let rep: Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(rep["saved"], true);
    let id = rep["entry"]["id"].as_str().unwrap().to_string();
    fs::write(&f, "oops").unwrap();

    let list = Command::new(ap_hook_bin())
        .args(["wal-list", "--wal-dir", wal.to_str().unwrap()])
        .output()
        .unwrap();
    let lrep: Value = serde_json::from_slice(&list.stdout).unwrap();
    assert_eq!(lrep["count"], 1);

    let restore = Command::new(ap_hook_bin())
        .args(["wal-restore", &id, "--wal-dir", wal.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(restore.status.success());
    assert_eq!(fs::read_to_string(&f).unwrap(), "fn main() {}\n");

    let bad = Command::new(ap_hook_bin())
        .args([
            "wal-restore",
            "99999999",
            "--wal-dir",
            wal.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(2));
}

#[test]
fn cli_wal_snapshot_ignores_non_edit_tools_and_secrets() {
    let tmp = tempfile::tempdir().unwrap();
    let wal = tmp.path().join("wal");
    let secret = tmp.path().join(".env");
    fs::write(&secret, "K=1").unwrap();
    let envs = [("AP_HOOK_WAL_DIR", wal.to_str().unwrap())];
    let p1 = serde_json::json!({"tool_name":"write_file","tool_input":{"TargetFile": secret.to_str().unwrap()}}).to_string();
    let (_, o1) = run_stdin(&["--wal-snapshot"], &p1, &envs);
    assert_eq!(
        serde_json::from_str::<Value>(o1.trim()).unwrap()["skipped"],
        "secret_filename"
    );
    let p2 = serde_json::json!({"tool_name":"read_file","tool_input":{"TargetFile": secret.to_str().unwrap()}}).to_string();
    let (c2, o2) = run_stdin(&["--wal-snapshot"], &p2, &envs);
    assert_eq!(c2, Some(0));
    assert_eq!(
        serde_json::from_str::<Value>(o2.trim()).unwrap()["saved"],
        false
    );
    assert!(!wal.exists());
}

#[test]
fn cli_pre_invocation_default_is_zero_panic_and_supports_opt_in_metadata() {
    let tmp = tempfile::tempdir().unwrap();
    let policy_on = tmp.path().join("policy_on.json");
    fs::write(
        &policy_on,
        r#"{"schema_version":1,"hooks":{"emit_metadata_map":true}}"#,
    )
    .unwrap();
    let policy_off = tmp.path().join("policy_off.json");
    fs::write(
        &policy_off,
        r#"{"schema_version":1,"hooks":{"emit_metadata_map":false}}"#,
    )
    .unwrap();

    // 1. Default (no alert, no opt-in): empty JSON object, NEVER contains "metadata"
    let out_default = Command::new(ap_hook_bin())
        .env_remove("AGENT_OS_POLICY")
        .env("XDG_CONFIG_HOME", tmp.path())
        .args([
            "--pre-invocation",
            "--turn",
            "4",
            "--calls",
            "9",
            "--denies",
            "2",
        ])
        .output()
        .unwrap();
    assert!(out_default.status.success());
    let raw_default = String::from_utf8_lossy(&out_default.stdout);
    assert!(!raw_default.contains("\"metadata\""), "raw={raw_default}");
    let v_default: Value = serde_json::from_str(raw_default.trim()).unwrap();
    assert_eq!(v_default, serde_json::json!({}));

    // 2. Default (policy emit_metadata_map=false) + alert: scalar systemMessage ONLY, NO metadata
    let out_alert = Command::new(ap_hook_bin())
        .args([
            "--pre-invocation",
            "--turn",
            "4",
            "--calls",
            "9",
            "--denies",
            "2",
            "--alert",
            "budget 90% used",
            "--policy",
            policy_off.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(out_alert.status.success());
    let raw_alert = String::from_utf8_lossy(&out_alert.stdout);
    assert!(!raw_alert.contains("\"metadata\""), "raw={raw_alert}");
    let v_alert: Value = serde_json::from_str(raw_alert.trim()).unwrap();
    let sm_alert = &v_alert["injectSteps"][0]["systemMessage"];
    assert_eq!(sm_alert["systemMessage"], "budget 90% used");
    assert!(sm_alert.get("metadata").is_none());

    // 3. Opt-in via --emit-metadata-map flag: emits metadata.user_markdown with empty systemMessage
    let out_cli_opt_in = Command::new(ap_hook_bin())
        .env_remove("AGENT_OS_POLICY")
        .env("XDG_CONFIG_HOME", tmp.path())
        .args([
            "--pre-invocation",
            "--turn",
            "4",
            "--calls",
            "9",
            "--denies",
            "2",
            "--emit-metadata-map",
        ])
        .output()
        .unwrap();
    assert!(out_cli_opt_in.status.success());
    let v_cli: Value = serde_json::from_slice(&out_cli_opt_in.stdout).unwrap();
    let sm_cli = &v_cli["injectSteps"][0]["systemMessage"];
    assert_eq!(sm_cli["systemMessage"], "");
    assert_eq!(
        sm_cli["metadata"]["user_markdown"],
        "[meter] turn=4 | calls=9 | denies=2"
    );

    // 4. Opt-in via policy hooks.emit_metadata_map=true: emits metadata.user_markdown
    let out_pol_opt_in = Command::new(ap_hook_bin())
        .args([
            "--pre-invocation",
            "--turn",
            "4",
            "--calls",
            "9",
            "--denies",
            "2",
            "--policy",
            policy_on.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(out_pol_opt_in.status.success());
    let v_pol: Value = serde_json::from_slice(&out_pol_opt_in.stdout).unwrap();
    let sm_pol = &v_pol["injectSteps"][0]["systemMessage"];
    assert_eq!(sm_pol["systemMessage"], "");
    assert_eq!(
        sm_pol["metadata"]["user_markdown"],
        "[meter] turn=4 | calls=9 | denies=2"
    );
}

#[test]
fn cli_stop_gate_is_policy_driven_and_non_looping() {
    let tmp = tempfile::tempdir().unwrap();
    fs::create_dir_all(tmp.path().join(".baton")).unwrap();
    fs::write(tmp.path().join(".baton/HANDOFF.md"), "z".repeat(200)).unwrap();
    let policy = tmp.path().join("policy.json");
    fs::write(
        &policy,
        r#"{"schema_version":1,"hooks":{"handoff_max_chars":50}}"#,
    )
    .unwrap();
    let ws = tmp.path().to_str().unwrap();
    let pol = policy.to_str().unwrap();
    let args = ["--stop-gate", "--workspace", ws, "--policy", pol];
    let eligible =
        r#"{"terminationReason":"NO_TOOL_CALL","fullyIdle":true,"continuationActive":false}"#;
    let (_, out) = run_stdin(&args, eligible, &[]);
    assert_eq!(
        serde_json::from_str::<Value>(out.trim()).unwrap()["decision"],
        "continue"
    );
    let looping =
        r#"{"terminationReason":"NO_TOOL_CALL","fullyIdle":true,"continuationActive":true}"#;
    let (_, out2) = run_stdin(&args, looping, &[]);
    assert_eq!(out2.trim(), "{}");
    // No policy => default OFF
    let (_, out3) = run_stdin(
        &["--stop-gate", "--workspace", ws, "--policy", "missing.json"],
        eligible,
        &[],
    );
    assert_eq!(out3.trim(), "{}");
}
