//! End-to-end CLI tests for `ap-hook` intra-swarm file-lease shield (`v2.93+`).

use serde_json::Value;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn fresh_state_dir(tag: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "ap-hook-cli-lease-{}-{}-{}",
        std::process::id(),
        seq,
        tag
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp state dir");
    dir
}

fn ap_hook_bin() -> &'static str {
    env!("CARGO_BIN_EXE_ap-hook")
}

#[test]
fn cli_file_lease_acquire_conflict_list_release_roundtrip() {
    let state_dir = fresh_state_dir("roundtrip");
    let state_str = state_dir.to_string_lossy().into_owned();
    let root_cid = "swarm-root-v293";

    // 1. Worker A acquires lease on src/lib.rs -> exit 0, outcome=allowed
    let acq_a = Command::new(ap_hook_bin())
        .args([
            "--lease-acquire",
            "--state-dir",
            &state_str,
            "--root",
            root_cid,
            "--cid",
            "worker-a",
            "--agent",
            "writer-1",
            "--path",
            "src/lib.rs",
            "--ttl",
            "300",
        ])
        .output()
        .expect("run ap-hook --lease-acquire (worker-a)");
    assert!(
        acq_a.status.success(),
        "worker-a acquire failed: {}",
        String::from_utf8_lossy(&acq_a.stderr)
    );
    let a_json: Value = serde_json::from_slice(&acq_a.stdout).expect("parse acquire JSON");
    assert_eq!(a_json["ok"], true);
    assert_eq!(a_json["outcome"], "allowed");

    // 2. Worker B collides on the same path -> exit 2, outcome=denied, holder_cid=worker-a
    let acq_b = Command::new(ap_hook_bin())
        .args([
            "--lease-acquire",
            "--state-dir",
            &state_str,
            "--root",
            root_cid,
            "--cid",
            "worker-b",
            "--agent",
            "writer-2",
            "--path",
            "src/lib.rs",
            "--ttl",
            "300",
        ])
        .output()
        .expect("run ap-hook --lease-acquire (worker-b)");
    assert_eq!(acq_b.status.code(), Some(2));
    let b_json: Value = serde_json::from_slice(&acq_b.stdout).expect("parse conflict JSON");
    assert_eq!(b_json["ok"], false);
    assert_eq!(b_json["outcome"], "denied");
    assert_eq!(b_json["holder_cid"], "worker-a");
    assert_eq!(b_json["holder_label"], "writer-1");

    // 3. --lease-list reports 1 active lease
    let list_out = Command::new(ap_hook_bin())
        .args([
            "--lease-list",
            "--state-dir",
            &state_str,
            "--root",
            root_cid,
            "--ttl",
            "300",
        ])
        .output()
        .expect("run ap-hook --lease-list");
    assert!(list_out.status.success());
    let list_json: Value = serde_json::from_slice(&list_out.stdout).expect("parse list JSON");
    assert_eq!(list_json["ok"], true);
    assert_eq!(list_json["count"], 1);

    // 4. --lease-release for worker-a frees 1 lease
    let rel_a = Command::new(ap_hook_bin())
        .args([
            "--lease-release",
            "--state-dir",
            &state_str,
            "--root",
            root_cid,
            "--cid",
            "worker-a",
        ])
        .output()
        .expect("run ap-hook --lease-release");
    assert!(rel_a.status.success());
    let rel_json: Value = serde_json::from_slice(&rel_a.stdout).expect("parse release JSON");
    assert_eq!(rel_json["ok"], true);
    assert_eq!(rel_json["released"], 1);

    // 5. Worker B can now cleanly acquire the same file
    let acq_b2 = Command::new(ap_hook_bin())
        .args([
            "--lease-acquire",
            "--state-dir",
            &state_str,
            "--root",
            root_cid,
            "--cid",
            "worker-b",
            "--agent",
            "writer-2",
            "--path",
            "src/lib.rs",
            "--ttl",
            "300",
        ])
        .output()
        .expect("run ap-hook --lease-acquire (worker-b retry)");
    assert!(acq_b2.status.success());
    let b2_json: Value = serde_json::from_slice(&acq_b2.stdout).expect("parse retry JSON");
    assert_eq!(b2_json["ok"], true);
    assert_eq!(b2_json["outcome"], "allowed");

    let _ = fs::remove_dir_all(&state_dir);
}

#[test]
fn cli_file_lease_exempt_prefix_allows_concurrent_scratch_writes() {
    let state_dir = fresh_state_dir("exempt");
    let state_str = state_dir.to_string_lossy().into_owned();
    let root_cid = "swarm-root-exempt";

    for cid in ["worker-1", "worker-2"] {
        let out = Command::new(ap_hook_bin())
            .args([
                "--lease-acquire",
                "--state-dir",
                &state_str,
                "--root",
                root_cid,
                "--cid",
                cid,
                "--path",
                "scratch/report.md",
                "--exempt-prefix",
                "scratch/",
            ])
            .output()
            .expect("run ap-hook --lease-acquire exempt");
        assert!(out.status.success());
        let val: Value = serde_json::from_slice(&out.stdout).expect("parse exempt JSON");
        assert_eq!(val["outcome"], "allowed");
    }

    let _ = fs::remove_dir_all(&state_dir);
}
