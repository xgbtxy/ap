use serde_json::Value;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

const LOG: &[u8] = include_bytes!("../mods/tools/cargo-pytest-sieve/fixtures/before.txt");
fn command(dir: &Path) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_ap"));
    c.current_dir(dir)
        .env("AP_HOME", dir.join("stats"))
        .env("SIEVE_HOME", dir.join("sieve"))
        .env_remove("AP_MCP_CHILD")
        .env_remove("AP_HARNESS")
        .env_remove("AP_MODEL_FAMILY");
    c
}
fn json(o: Output) -> Value {
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    serde_json::from_slice(&o.stdout).unwrap()
}
fn pipe(dir: &Path, args: &[&str], data: &[u8]) -> Value {
    let mut proc = command(dir)
        .args(["sieve", "pipe", "--json"])
        .args(args)
        .env("AP_HARNESS", "pi")
        .env("AP_MODEL_FAMILY", "gpt")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    proc.stdin.take().unwrap().write_all(data).unwrap();
    json(proc.wait_with_output().unwrap())
}

#[test]
fn demo_replays_both_paths_and_leaves_no_project_or_usage_files() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    let r = json(command(d).args(["demo", "--json"]).output().unwrap());
    assert_eq!(r["passed"], true);
    assert_eq!(r["standard"]["retained"], 4);
    assert_eq!(r["filtered"]["retained"], 4);
    assert_eq!(r["standard"]["panic_reason_retained"], true);
    assert_eq!(r["filtered"]["panic_reason_retained"], true);
    let t = &r["truncation"];
    assert_eq!(t["budget_bytes"], r["filtered"]["bytes"]);
    assert_eq!(t["head"], 0);
    assert_eq!(t["tail"], 2);
    assert_eq!(t["head_tail"], 2);
    assert_eq!(r["filtered"]["archived"], true);
    assert!(r["standard"]["text"]
        .as_str()
        .unwrap()
        .contains("failed=2,"));
    assert!(r["encoding"].is_null());
    let page = command(d)
        .args(["demo", "--html", "--zh"])
        .output()
        .unwrap();
    let html = String::from_utf8(page.stdout).unwrap();
    assert!(page.status.success() && html.contains("两处失败") && html.contains("4/4"));
    assert!(html.contains("只取末尾</dt><dd>2/4") && html.contains("内置规则</dt><dd>4/4"));
    let english = command(d).arg("demo").output().unwrap();
    assert!(english.status.success());
    let text = String::from_utf8(english.stdout).unwrap();
    assert!(text.contains("Tail 2/4") && text.contains("Built-in rule 4/4"));
    assert!(!html.contains("<script") && !html.contains("ap sieve peek"));
    assert_eq!(std::fs::read_dir(d).unwrap().count(), 0);
}

#[test]
fn doctor_matches_manual_stdio_commands_and_profile_without_counting_aliases_twice() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    let write = |path: &str, body: &str| {
        let path = home.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, body).unwrap();
    };
    write(
        ".codex/config.toml",
        r#"
[mcp_servers."ap"]
command = 'C:\Program Files\Tools\ap.exe'
args = [
  "mcp", # direct stdio
  "--profile", "core",
]
[mcp_servers.ap.env]
LOCAL_NOTE = "omit-this-test-value"
"#,
    );
    write(
        ".gemini/config/mcp_config.json",
        r#"{"mcpServers":{
        "ap":{"command":"ap","args":["mcp","--profile=slim"]},
        "another":{"command":"ap","args":["mcp","--profile=slim"]}
    }}"#,
    );
    write(
        ".pi/agent/mcp.json",
        r#"{"mcpServers":{
        "my-server":{"command":"/opt/ap","args":["mcp","--profile","deferred"],"exposure":"codemode"}
    }}"#,
    );
    let run = |args: &[&str]| {
        command(home)
            .env("HOME", home)
            .env("USERPROFILE", home)
            .env("PATH", home.join(".local/bin"))
            .args(args)
            .output()
            .unwrap()
    };
    let report = json(run(&["doctor", "--json"]));
    assert_eq!(report["wired_mcp_count"], 3);
    assert_eq!(report["pi_runtime"]["mcp_codemode_wired"], true);
    let layers = &report["adapter_layers"];
    assert_eq!(layers["mcp_config_scope"], "default-user-files");
    assert_eq!(layers["mcp_connection"], "not-checked");
    let profile = json(run(&["profile", "show", "--json"]));
    assert_eq!(layers["wired_harnesses"], profile["wired_harnesses"]);
    assert_eq!(layers["mcp_tools"], profile["mcp_tools"]);
    let wired = layers["wired_harnesses"].as_array().unwrap();
    assert_eq!(wired.len(), 3);
    assert!(wired
        .iter()
        .any(|row| row["harness"] == "antigravity" && row["mcp_entries"] == 2));
    for (client, mode) in [
        ("codex", "core"),
        ("antigravity", "scoped"),
        ("pi", "deferred"),
    ] {
        assert!(wired
            .iter()
            .any(|r| r["harness"] == client && r["mcp_profile"] == mode));
    }
    let output = run(&["doctor"]);
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(
        output.status.success()
            && text.contains("codex=core")
            && text.contains("antigravity=scoped (2 entries)")
            && text.contains("pi=deferred")
    );
    for s in [report.to_string(), profile.to_string(), text] {
        assert!(!s.contains("omit-this-test-value") && !s.contains("my-server"));
    }
}

#[test]
fn doctor_ignores_comments_disabled_or_unrelated_servers_and_hook_only_entries() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    for dir in [".codex", ".pi/agent", ".gemini/config"] {
        std::fs::create_dir_all(home.join(dir)).unwrap();
    }
    std::fs::write(
        home.join(".codex/config.toml"),
        r#"
# [mcp_servers.agent-primitives]
note = '''
[mcp_servers.ap]
command = "ap"
args = ["mcp"]
'''
[mcp_servers.off]
enabled = false
command = "ap"
args = ["mcp"]
"#,
    )
    .unwrap();
    std::fs::write(home.join(".codex/hooks.json"), r#"{"hook":"ap exec"}"#).unwrap();
    std::fs::write(
        home.join(".gemini/config/mcp_config.json"),
        r#"{"mcpServers":{
        "ap":{"command":"ap","args":["mcp"],"disabled":true},
        "agent-primitives":{"command":"other-ap","args":["mcp"]},
        "remote":{"url":"https://example.invalid/ap/mcp"}
    }}"#,
    )
    .unwrap();
    std::fs::write(
        home.join(".pi/agent/mcp.json"),
        r#"{"mcpServers":{
        "agent-primitives":{"command":"ap","args":["demo"],"exposure":"codemode"},
        "list":{"command":"ap","args":["mcp","--list-tools"]},
        "invalid":{"command":"ap","args":["mcp",1]}
    }}"#,
    )
    .unwrap();
    let report = json(
        command(home)
            .env("HOME", home)
            .env("USERPROFILE", home)
            .env("PATH", home.join(".local/bin"))
            .args(["doctor", "--json"])
            .output()
            .unwrap(),
    );
    assert_eq!(report["wired_mcp_count"], 0);
    assert_eq!(report["pi_runtime"]["mcp_codemode_wired"], false);
    let rows = report["adapter_layers"]["wired_harnesses"]
        .as_array()
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["mcp_profile"], "hook-only");
    assert_eq!(rows[0]["mcp_entries"], 0);
    let issues = report["adapter_layers"]["mcp_config_issues"]
        .as_array()
        .unwrap();
    assert_eq!(issues.len(), 2);
    assert!(issues.iter().all(|issue| issue["reason"] == "disabled"));
}

#[test]
fn doctor_reports_parse_errors_and_optional_pi_features_separately() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    for folder in [".codex", ".pi/agent", ".cursor"] {
        std::fs::create_dir_all(home.join(folder)).unwrap();
    }
    std::fs::write(
        home.join(".codex/config.toml"),
        "[mcp_servers.ap]\ncommand='ap'\nargs=['mcp']\nbad = 'test-marker",
    )
    .unwrap();
    std::fs::write(home.join(".cursor/mcp.json"), "{invalid-test-marker").unwrap();
    std::fs::write(
        home.join(".pi/agent/mcp.json"),
        r#"{"mcpServers":{"ap":{"command":"ap","args":["mcp","--profile","core"]}}}"#,
    )
    .unwrap();
    let result = command(home)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("PATH", home.join(".local/bin"))
        .arg("doctor")
        .output()
        .unwrap();
    let text = String::from_utf8(result.stdout).unwrap();
    assert!(result.status.success() && text.contains("pi=core"));
    assert!(text.contains("[OK] Pi Runtime") && text.contains("mcp_configured=true"));
    assert!(text.contains("codex (invalid-toml)") && text.contains("cursor (invalid-json)"));
    assert!(!text.contains("test-marker") && !text.contains("--with-hooks"));
}

#[test]
fn doctor_distinguishes_a_missing_install_from_a_replay_capable_one() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    let doctor = || {
        json(
            command(d)
                .env("HOME", d)
                .env("USERPROFILE", d)
                .env("PATH", d.join(".local/bin"))
                .args(["doctor", "--json"])
                .output()
                .unwrap(),
        )
    };
    let missing = doctor();
    assert_eq!(missing["ok"], true);
    assert_eq!(missing["global_bin_up_to_date"], false);
    assert_eq!(missing.get("global_bin_demo_help_ok"), Some(&Value::Null));
    assert_eq!(
        missing.get("global_bin_matches_running"),
        Some(&Value::Null)
    );

    let bin = d.join(".local/bin");
    std::fs::create_dir_all(&bin).unwrap();
    let exe = bin.join(format!("ap{}", std::env::consts::EXE_SUFFIX));
    let src = env!("CARGO_BIN_EXE_ap");
    if std::fs::hard_link(src, &exe).is_err() {
        std::fs::copy(src, &exe).unwrap();
    }
    let installed = doctor();
    assert_eq!(installed["global_bin_demo_help_ok"], true);
    assert_eq!(installed["global_bin_matches_running"], true);
    assert_eq!(installed["global_bin_first_on_path"], true);
    assert_eq!(installed["global_bin_up_to_date"], true);
    assert!(installed["global_bin_hint"].is_null());

    #[cfg(windows)]
    {
        std::fs::write(bin.join("ap.ps1"), "# local launcher").unwrap();
        let shadowed = doctor();
        assert_eq!(shadowed["global_bin_first_on_path"], false);
        assert_eq!(shadowed["global_bin_up_to_date"], true);
        assert!(shadowed["global_bin_hint"]
            .as_str()
            .unwrap()
            .contains("Get-Command"));
    }
}

#[test]
fn init_and_doctor_agree_when_another_ap_precedes_the_install() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("agent home $tools");
    let bin = home.join(".local/bin");
    let other = home.join("other");
    std::fs::create_dir_all(&other).unwrap();
    let name = format!("ap{}", std::env::consts::EXE_SUFFIX);
    // Even an identical copy can diverge after the next upgrade.
    std::fs::copy(env!("CARGO_BIN_EXE_ap"), other.join(&name)).unwrap();
    for (dirs, first) in [
        (vec![&other, &bin], Some(false)),
        (vec![&bin, &other], Some(true)),
        (vec![&other], Some(false)),
        (vec![], None),
    ] {
        let run = |args: &[&str]| {
            command(&home)
                .env("HOME", &home)
                .env("USERPROFILE", &home)
                .env("PATH", std::env::join_paths(&dirs).unwrap())
                .args(args)
                .output()
                .unwrap()
        };
        assert!(run(&["init", "--agent", "codex", "--only", "sieve"])
            .status
            .success());
        let rules = std::fs::read_to_string(home.join(".codex/AGENTS.md")).unwrap();
        let skill = std::fs::read_to_string(home.join(".codex/skills/sieve/SKILL.md")).unwrap();
        if cfg!(windows) && first != Some(true) {
            assert!(rules.contains("& '"));
            assert!(!skill.contains("& '"));
        }
        for text in [rules, skill] {
            assert_eq!(text.contains("agent home $tools"), first != Some(true));
            assert_eq!(
                text.contains(&format!("/.local/bin/{name}")),
                first != Some(true)
            );
        }
        let report = json(run(&["doctor", "--json"]));
        assert_eq!(report["global_bin_up_to_date"], true);
        assert_eq!(report["global_bin_first_on_path"], serde_json::json!(first));
        assert_eq!(report["global_bin_hint"].is_string(), first == Some(false));
    }
}

#[cfg(unix)]
#[test]
fn doctor_does_not_confuse_matching_help_and_version_with_matching_builds() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    let bin = d.join(".local/bin");
    std::fs::create_dir_all(&bin).unwrap();
    let exe = bin.join("ap");
    std::fs::write(
        &exe,
        concat!(
            "#!/bin/sh\n",
            "if [ \"$1\" = --version ]; then echo 'ap ",
            env!("CARGO_PKG_VERSION"),
            "'; fi\n",
            "exit 0\n"
        ),
    )
    .unwrap();
    std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
    let report = json(
        command(d)
            .env("HOME", d)
            .args(["doctor", "--json"])
            .output()
            .unwrap(),
    );
    assert_eq!(report["ok"], true);
    assert_eq!(report["global_bin_demo_help_ok"], true);
    assert_eq!(report["global_bin_matches_running"], false);
    assert_eq!(report["global_bin_up_to_date"], false);
    assert!(report["global_bin_hint"]
        .as_str()
        .unwrap()
        .contains("different"));
}

#[cfg(unix)]
#[test]
fn doctor_warns_when_a_same_version_install_rejects_demo_help() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    let bin = d.join(".local/bin");
    std::fs::create_dir_all(&bin).unwrap();
    let exe = bin.join("ap");
    std::fs::write(
        &exe,
        concat!(
            "#!/bin/sh\n",
            "if [ \"$1\" = --version ]; then echo 'ap ",
            env!("CARGO_PKG_VERSION"),
            "'; exit 0; fi\n",
            "echo 'unknown command' >&2\nexit 2\n"
        ),
    )
    .unwrap();
    std::fs::set_permissions(exe, std::fs::Permissions::from_mode(0o755)).unwrap();
    let report = json(
        command(d)
            .env("HOME", d)
            .args(["doctor", "--json"])
            .output()
            .unwrap(),
    );
    assert_eq!(report["ok"], true);
    assert_eq!(
        report["global_bin_version"],
        format!("ap {}", report["version"].as_str().unwrap())
    );
    assert_eq!(report["global_bin_demo_help_ok"], false);
    assert_eq!(report["global_bin_up_to_date"], false);
    assert!(report["global_bin_hint"]
        .as_str()
        .unwrap()
        .contains("cargo run --locked --bin ap -- demo"));
}

#[test]
fn installed_filter_is_explicit_and_keeps_the_original_and_observed_counts() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    let baseline = pipe(d, &[], LOG);
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("mods/tools/cargo-pytest-sieve");
    let installed = json(
        command(d)
            .args(["mod", "install"])
            .arg(source)
            .arg("--json")
            .output()
            .unwrap(),
    );
    assert_eq!(installed["ok"], true);
    let unchanged = pipe(d, &[], LOG);
    assert_eq!(baseline["rendered"], unchanged["rendered"]);
    let live = pipe(d, &["--mod", "cargo-pytest-sieve"], LOG);
    assert_eq!(live["mode"], "mod:cargo-pytest-sieve");
    assert_ne!(live["rendered"], baseline["rendered"]);
    assert_eq!(live["id"], baseline["id"]);
    let id = live["id"].as_str().unwrap();
    assert_eq!(
        std::fs::read(d.join("sieve").join(format!("{id}.raw"))).unwrap(),
        LOG
    );
    for sample in [&live, &baseline] {
        let rendered = sample["rendered"].as_str().unwrap();
        assert_eq!(
            rendered
                .matches("backoff 8200ms exceeded cap 5000ms")
                .count(),
            1
        );
        for marker in [
            "backoff_caps_at_deadline",
            "test_upstream_retry",
            "503 == 200",
            "src/retry.rs:64:9",
        ] {
            assert!(rendered.contains(marker));
        }
    }
    let peek = command(d)
        .args(["sieve", "peek", id, "--lines", "1:2"])
        .output()
        .unwrap();
    assert!(
        peek.status.success()
            && String::from_utf8_lossy(&peek.stdout).contains("Updating crates.io")
    );
    let report = json(
        command(d)
            .args(["gain", "--observed", "--json"])
            .output()
            .unwrap(),
    );
    let rows = report["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["harness"], "pi");
    assert_eq!(rows[0]["model_family"], "gpt");
    assert_eq!(rows[0]["calls"], 3);
    assert_eq!(rows[0]["input_bytes"], LOG.len() * 3);
    assert_eq!(rows[0]["mod_applied"], 1);
}

#[test]
fn filter_runs_once_and_forwards_nonzero_child_exit() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    std::fs::write(d.join("input.txt"), LOG).unwrap();
    let mut c = command(d);
    c.args([
        "sieve",
        "run",
        "--mod",
        "builtin:cargo-pytest-sieve",
        "--json",
        "--",
    ]);
    #[cfg(windows)]
    c.args([
        "cmd.exe",
        "/D",
        "/C",
        "type input.txt & echo run>>runs & exit /b 9",
    ]);
    #[cfg(not(windows))]
    c.args(["sh", "-c", "cat input.txt; echo run >> runs; exit 9"]);
    let result = c.output().unwrap();
    assert_eq!(result.status.code(), Some(9), "{result:?}");
    let r: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(r["mode"], "mod:builtin:cargo-pytest-sieve");
    assert_eq!(r["exit_code"], 9);
    assert_eq!(
        std::fs::read_to_string(d.join("runs"))
            .unwrap()
            .lines()
            .count(),
        1
    );
    let invalid = command(d)
        .args(["sieve", "run", "--mod", "../oops", "--", "missing-program"])
        .output()
        .unwrap();
    assert_eq!(invalid.status.code(), Some(2));
}

#[test]
fn fallback_is_visible_and_not_counted_as_a_match() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    let res = pipe(
        d,
        &["--mod", "builtin:cargo-pytest-sieve"],
        b"already compact\n",
    );
    assert_eq!(res["mode"], "passthrough");
    assert!(res["rendered"]
        .as_str()
        .unwrap()
        .contains("fallback=unchanged"));
    let report = json(
        command(d)
            .args(["gain", "--observed", "--json"])
            .output()
            .unwrap(),
    );
    assert_eq!(report["rows"][0]["mod_applied"], 0);
}

const FILTER: &str = "builtin:cargo-pytest-sieve";

#[test]
fn compare_uses_one_input_preserves_required_text_and_accounts_for_both_decisions() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let standard = pipe(dir, &[], LOG);
    let live = pipe(
        dir,
        &[
            "--compare",
            FILTER,
            "--keep",
            "503 == 200",
            "--keep",
            "backoff 8200ms",
        ],
        LOG,
    );
    assert_eq!(live["id"], standard["id"]);
    let pair = &live["comparison"];
    assert_eq!(pair["decision"], "selected");
    assert_eq!(pair["baseline_bytes"], standard["digest_bytes"]);
    assert_eq!(pair["candidate_bytes"], live["digest_bytes"]);
    assert_eq!(pair["required"], 2);
    assert!(live["rendered"].as_str().unwrap().contains("503 == 200"));
    let lost = pipe(dir, &["--compare", FILTER, "--keep", "Compiling"], LOG);
    assert_eq!(lost["comparison"]["decision"], "missing_signal");
    assert_eq!(lost["rendered"], standard["rendered"]);
    let absent = pipe(
        dir,
        &["--compare", FILTER, "--keep", "absent-check-value"],
        LOG,
    );
    assert_eq!(absent["comparison"]["decision"], "missing_input");
    assert_eq!(absent["rendered"], standard["rendered"]);
    let same = pipe(dir, &["--compare", FILTER], b"already compact\n");
    assert_eq!(same["comparison"]["decision"], "unchanged");
    assert!(same["comparison"]["candidate_bytes"].is_null());
    assert!(standard.get("comparison").is_none());
    let report = json(
        command(dir)
            .args(["gain", "--observed", "--json"])
            .output()
            .unwrap(),
    );
    let row = &report["rows"][0];
    assert_eq!(row["calls"], 5);
    assert_eq!(row["harness"], "pi");
    assert_eq!(row["model_family"], "gpt");
    assert_eq!(row["compared"], 4);
    assert_eq!(row["selected"], 1);
    assert_eq!(
        row["bytes_avoided"],
        standard["digest_bytes"].as_u64().unwrap() - live["digest_bytes"].as_u64().unwrap()
    );
    let stats = std::fs::read_to_string(dir.join("stats/stats.jsonl")).unwrap();
    assert!(!stats.contains("absent-check-value") && !stats.contains("503 == 200"));
}

#[test]
fn compare_requires_a_gain_against_standard_and_a_real_archive() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    let mut log = LOG.to_vec();
    for n in 0..10 {
        writeln!(log, "note: item {n} that can be skipped in compiler output").unwrap();
    }
    let base = pipe(d, &[], &log);
    let result = pipe(d, &["--compare", FILTER], &log);
    let pair = &result["comparison"];
    assert_eq!(pair["decision"], "no_gain");
    assert!(pair["candidate_bytes"].as_u64().unwrap() > base["digest_bytes"].as_u64().unwrap());
    assert_eq!(result["rendered"], base["rendered"]);
    let short = pipe(d, &["--compare", FILTER, "--inline-budget", "420"], LOG);
    assert_eq!(short["comparison"]["decision"], "budget");
    assert!(short["digest_bytes"].as_u64().unwrap() <= 420);
    let broken = d.join("broken");
    std::fs::create_dir(&broken).unwrap();
    std::fs::write(broken.join("sieve"), b"not a directory").unwrap();
    let result = pipe(&broken, &["--compare", FILTER], LOG);
    assert_eq!(result["mode"], "unarchived");
    assert!(result.get("comparison").is_none());
}

#[test]
fn compare_runs_child_once_and_rejects_conflicting_options_before_startup() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    std::fs::write(d.join("input.txt"), LOG).unwrap();
    #[cfg(windows)]
    let child = &[
        "cmd.exe",
        "/d",
        "/c",
        "type input.txt & echo run>>runs & exit /b 9",
    ];
    #[cfg(not(windows))]
    let child = &["sh", "-c", "cat input.txt; echo run >> runs; exit 9"];
    for args in [
        &["--compare", FILTER, "--mod", FILTER][..],
        &["--compare", FILTER, "--keep", " "],
        &["--compare", "missing-mod"],
        &["--keep", "503"],
    ] {
        let r = command(d)
            .args(["sieve", "run"])
            .args(args)
            .arg("--")
            .args(child)
            .output()
            .unwrap();
        assert_eq!(r.status.code(), Some(2), "{args:?}");
        assert!(!d.join("runs").exists());
    }
    let r = command(d)
        .args(["sieve", "run", "--compare", FILTER, "--json", "--"])
        .args(child)
        .output()
        .unwrap();
    assert_eq!(r.status.code(), Some(9), "{r:?}");
    let data: Value = serde_json::from_slice(&r.stdout).unwrap();
    assert_eq!(data["exit_code"], 9);
    assert_eq!(data["comparison"]["decision"], "selected");
    assert_eq!(
        std::fs::read_to_string(d.join("runs"))
            .unwrap()
            .lines()
            .count(),
        1
    );
    assert_eq!(
        std::fs::read(
            d.join("sieve")
                .join(format!("{}.raw", data["id"].as_str().unwrap()))
        )
        .unwrap(),
        LOG
    );
}

#[test]
fn demo_sample_can_be_piped_to_a_real_comparison() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    let sample = command(d).args(["demo", "--sample"]).output().unwrap();
    assert!(sample.status.success());
    assert_eq!(
        String::from_utf8(sample.stdout.clone()).unwrap(),
        String::from_utf8_lossy(LOG).replace("\r\n", "\n")
    );
    assert!(!d.join("stats").exists() && !d.join("sieve").exists());
    let result = pipe(
        d,
        &["--compare", FILTER, "--keep", "503 == 200"],
        &sample.stdout,
    );
    assert_eq!(result["comparison"]["decision"], "selected");
}

#[test]
fn pytest_parametrized_failures_count_once_and_unrelated_prose_stays_generic() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    let padding = "tool output\n".repeat(200);
    let log=format!("{padding}tests/a.py::test_name[one two] FAILED [100%]\nFAILED tests/a.py::test_name[one two] - AssertionError\n");
    let r = pipe(d, &[], log.as_bytes());
    assert!(r["rendered"].as_str().unwrap().contains("failed=1,"));
    assert!(r["rendered"]
        .as_str()
        .unwrap()
        .contains("test_name[one two]"));
    let r = pipe(
        d,
        &[],
        format!("{padding}The last deployment FAILED [100%]\n").as_bytes(),
    );
    assert_ne!(r["mode"], "test");
}

#[test]
fn mcp_discovery_distinguishes_static_resources_from_templates() {
    let tmp = tempfile::tempdir().unwrap();
    let mut server = command(tmp.path())
        .args(["mcp", "--profile", "core"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let requests = br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"resources/list"}
{"jsonrpc":"2.0","id":"templates","method":"resources/templates/list","params":{}}
{"jsonrpc":"2.0","id":3,"method":"resources/templates/list"}
{"jsonrpc":"2.0","id":4,"method":"resources/unknown"}
{"jsonrpc":"2.0","id":5,"method":"ping"}
"#;
    server.stdin.take().unwrap().write_all(requests).unwrap();
    let out = server.wait_with_output().unwrap();
    assert!(out.status.success());
    let replies = serde_json::Deserializer::from_slice(&out.stdout)
        .into_iter::<Value>()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(replies.len(), 6);
    assert!(replies[0]["result"]["capabilities"]["resources"].is_object());
    assert_eq!(
        replies[1]["result"]["resources"].as_array().unwrap().len(),
        3
    );
    for (reply, id) in replies[2..4]
        .iter()
        .zip([Value::from("templates"), Value::from(3)])
    {
        assert_eq!(
            reply,
            &serde_json::json!({
                "jsonrpc":"2.0", "id":id, "result":{"resourceTemplates":[]}
            })
        );
    }
    assert_eq!(replies[4]["error"]["code"], -32601);
    assert_eq!(replies[5]["result"], serde_json::json!({}));
}

#[test]
fn observed_timings_keep_legacy_waits_out_of_byte_savings() {
    use serde_json::json;
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let event = |kind: &str, note: &str, ms: u64| {
        json!({
            "ts":ts,"kind":kind,"note":note,"raw_bytes":0,"out_bytes":0,
            "guards":0,"win_heals":0,"ok":ms!=60_000,"ms":ms
        })
    };
    let mut events: Vec<_> = (0..18)
        .chain([30_000, 60_000])
        .map(|ms| event("sieve", "run", ms))
        .collect();
    let mut legacy = event("sieve", "passthrough", 6);
    legacy["raw_bytes"] = json!(100);
    let mut edit = event("mcp", "ap_edit.preview", 0);
    edit["harness"] = json!("codex");
    let mut untimed = edit.clone();
    untimed.as_object_mut().unwrap().remove("ms");
    let mut unknown_outcome = event("sieve", "run", 70_000);
    unknown_outcome.as_object_mut().unwrap().remove("ok");
    let mut expired = event("sieve", "run", 90_000);
    expired["ts"] = json!(ts - 7200);
    let mut other = event("exec", "private-marker", 1);
    other["harness"] = json!("private-marker");
    other["model_family"] = json!("private-marker");
    events.extend([
        legacy,
        edit,
        untimed,
        unknown_outcome,
        expired,
        other,
        event("mcp", "private-marker", 42),
        event("sieve", "private-marker", 33),
    ]);
    std::fs::create_dir(d.join("stats")).unwrap();
    let data = events
        .iter()
        .map(Value::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    std::fs::write(d.join("stats/stats.jsonl"), data).unwrap();
    let report = json(
        command(d)
            .args(["gain", "--observed", "--since-hours", "1", "--json"])
            .output()
            .unwrap(),
    );
    assert!(!report.to_string().contains("private-marker"));
    let rows = report["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(
        rows.iter().find(|r| r["command"] == "sieve").unwrap()["calls"],
        1
    );
    assert_eq!(report["mcp"][0]["calls"], 2);
    let timings = report["timings"].as_array().unwrap();
    assert_eq!(timings.len(), 4);
    let run = timings
        .iter()
        .find(|r| r["command"] == "sieve run")
        .unwrap();
    assert_eq!(run["harness"], "unattributed");
    assert_eq!(run["calls"], 20);
    assert_eq!(run["p50_ms"], 9);
    assert_eq!(run["p95_ms"], 30_000);
    assert_eq!(run["slow"], 2);
    assert_eq!(run["slow_nonzero"], 1);
    assert_eq!(run["nonzero"], 1);
    assert!(run.get("breakdown").is_none());
    let edit = timings.iter().find(|r| r["command"] == "ap_edit").unwrap();
    assert_eq!(edit["calls"], 1);
    assert_eq!(edit["p95_ms"], 0);
    assert_eq!(edit["harness"], "codex");
    assert!(timings.iter().any(|r| r["command"] == "sieve"));
    let human = command(d)
        .args(["gain", "--observed", "--since-hours", "1"])
        .output()
        .unwrap();
    let text = String::from_utf8(human.stdout).unwrap();
    assert!(text.contains("sieve run") && text.contains("30000") && text.contains("AP_HARNESS"));
    assert!(!text.contains("private-marker"));
}

#[test]
fn observed_separates_sieve_capture_from_processing_without_storing_arguments() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    let first = pipe(d, &[], b"example");
    let id = first["id"].as_str().unwrap();
    assert!(command(d)
        .args(["sieve", "peek", id])
        .output()
        .unwrap()
        .status
        .success());
    let o = command(d)
        .args([
            "sieve",
            "run",
            "--json",
            "--",
            env!("CARGO_BIN_EXE_ap"),
            "unrecognized-private-marker",
        ])
        .env("AP_HARNESS", "pi")
        .env("AP_MODEL_FAMILY", "deepseek")
        .output()
        .unwrap();
    assert!(!o.status.success());
    let result: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_ne!(result["exit_code"], 0);
    let journal = std::fs::read_to_string(d.join("stats/stats.jsonl")).unwrap();
    assert!(!journal.contains("unrecognized-private-marker"));
    let report = json(
        command(d)
            .args(["gain", "--observed", "--json"])
            .output()
            .unwrap(),
    );
    let rows = report["timings"].as_array().unwrap();
    let run = rows.iter().find(|r| r["command"] == "sieve run").unwrap();
    assert_eq!(run["model_family"], "deepseek");
    assert_eq!(run["nonzero"], 1);
    let parts = &run["breakdown"];
    assert_eq!(parts["calls"], 1);
    assert_eq!(
        parts["capture_ms"].as_u64().unwrap() + parts["processing_ms"].as_u64().unwrap(),
        run["p50_ms"].as_u64().unwrap()
    );
    for name in ["sieve pipe", "sieve peek"] {
        let row = rows.iter().find(|r| r["command"] == name).unwrap();
        assert_eq!(row["calls"], 1);
        assert!(row.get("breakdown").is_none());
    }
}

#[test]
fn observed_groups_only_explicit_dsh_activity() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    let mut proc = command(home)
        .args(["sieve", "pipe", "--json"])
        .env("AP_HARNESS", "dsh")
        .env("AP_MODEL_FAMILY", "deepseek")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    proc.stdin.take().unwrap().write_all(LOG).unwrap();
    json(proc.wait_with_output().unwrap());
    let report = json(
        command(home)
            .args(["gain", "--observed", "--json"])
            .output()
            .unwrap(),
    );
    assert_eq!(report["rows"][0]["harness"], "dsh");
    assert_eq!(report["rows"][0]["model_family"], "deepseek");
    assert_eq!(report["rows"][0]["calls"], 1);
}

#[test]
fn unknown_labels_are_not_persisted_and_archive_errors_do_not_advertise_peek() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    std::fs::write(d.join("sieve"), "file, not a directory").unwrap();
    let res = json(
        command(d)
            .args(["sieve", "pipe", "--json"])
            .stdin(Stdio::null())
            .env("AP_HARNESS", "unapproved-marker")
            .env("AP_MODEL_FAMILY", "unapproved-marker")
            .output()
            .unwrap(),
    );
    assert_eq!(res["mode"], "unarchived");
    assert!(!res["rendered"].as_str().unwrap().contains("peek"));
    assert!(!std::fs::read_to_string(d.join("stats/stats.jsonl"))
        .unwrap()
        .contains("unapproved-marker"));
}

#[test]
fn a_shorter_rule_must_not_strip_a_panic_message_as_build_progress() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    let reason = "Checking cart limit: got 149, cap 100";
    let mut log = String::from("running 101 tests\r\ntest checkout ... FAILED\r\n");
    for i in 0..100 {
        log.push_str(&format!("test ok_{i} ... ok\r\n"));
    }
    log.push_str(&format!(
        "\r\nfailures:\r\n\r\n---- checkout stdout ----\r\n\r\n\
         thread 'checkout' (329) panicked at src/lib.rs:104:5:\r\n\
         {reason}\r\n\r\nfailures:\r\n    checkout\r\n\r\n\
         test result: FAILED. 100 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out\r\n"
    ));

    let plain = pipe(d, &[], log.as_bytes());
    assert!(plain["rendered"].as_str().unwrap().contains(reason));
    let compared = pipe(d, &["--compare", FILTER], log.as_bytes());
    assert_eq!(compared["comparison"]["decision"], "diagnostic");
    assert_eq!(compared["rendered"], plain["rendered"]);
    let explicit = pipe(d, &["--mod", FILTER], log.as_bytes());
    let text = explicit["rendered"].as_str().unwrap();
    assert!(text.contains("fallback=diagnostic") && text.contains(reason));
    assert_eq!(explicit["id"], plain["id"]);
    let original = command(d)
        .args([
            "sieve",
            "peek",
            compared["id"].as_str().unwrap(),
            "--grep",
            "cart limit",
        ])
        .output()
        .unwrap();
    assert!(original.status.success());
    assert!(String::from_utf8(original.stdout).unwrap().contains(reason));
}

#[test]
fn rejects_a_filter_that_loses_a_real_failure_between_other_lines() {
    let tmp = tempfile::tempdir().unwrap();
    let raw = format!(
        "{}tests/demo.py::test_missing FAILED [100%]\n",
        "ok\n".repeat(600)
    );
    let filter = ap_sieve::ToolFilter {
        name: "sample".into(),
        preserve: vec![],
        apply: Box::new(|_| "only successes".into()),
    };
    let r = ap_sieve::compress_with_filter(tmp.path(), &raw, "pytest", 1, 0.0, 0, Some(&filter));
    assert!(r.rendered.contains("fallback=diagnostic"), "{}", r.rendered);
    assert!(r.rendered.contains("test_missing"));
    assert_eq!(r.exit_code, 1);
}
