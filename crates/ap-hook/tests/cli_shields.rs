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
