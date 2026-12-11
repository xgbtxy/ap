use serde_json::Value;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use tempfile::TempDir;

fn ap_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_ap"))
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn run_ap(cwd: &Path, args: &[&str]) -> Output {
    let iso = cwd.join(".ap_test_home");
    let _ = fs::create_dir_all(&iso);
    Command::new(ap_bin())
        .current_dir(cwd)
        .env("AP_HOME", &iso)
        .env("SIEVE_HOME", iso.join("sieve"))
        .args(args)
        .output()
        .expect("failed to execute ap binary")
}

#[test]
fn test_iosm_cli_observe_hypothesis_revise_drift_promote_and_feedback() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();

    let target_file = root.join("pool.rs");
    fs::write(&target_file, "pub fn max_conns() -> usize { 8 }\n").unwrap();

    // 1. Initialize baton & record verified evidence + open hypothesis
    let init = run_ap(
        root,
        &["baton", "set", "--goal", "Fix connection pool timeout"],
    );
    assert!(
        init.status.success(),
        "baton set failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );

    let obs = run_ap(
        root,
        &[
            "baton",
            "observe",
            "--kind",
            "file_read",
            "--ref",
            "pool.rs:1",
            "--json",
            "pool.rs hardcodes max_conns to 8",
        ],
    );
    assert!(
        obs.status.success(),
        "baton observe failed: {}",
        String::from_utf8_lossy(&obs.stderr)
    );
    let obs_val: Value = serde_json::from_slice(&obs.stdout).unwrap();
    let ev_id = obs_val["evidence"]["id"].as_str().unwrap().to_string();

    // Hypothesis without evidence cannot be verified
    let h_no_ev = run_ap(
        root,
        &[
            "baton",
            "hypothesis",
            "DNS lookup latency causes timeout",
            "--json",
        ],
    );
    assert!(h_no_ev.status.success());
    let h_no_ev_val: Value = serde_json::from_slice(&h_no_ev.stdout).unwrap();
    let h_no_ev_id = h_no_ev_val["claim"]["id"].as_str().unwrap().to_string();

    let bad_verify = run_ap(
        root,
        &[
            "baton",
            "revise",
            &h_no_ev_id,
            "--status",
            "verified",
            "--reason",
            "guessing without proof",
        ],
    );
    assert!(
        !bad_verify.status.success(),
        "verifying a claim with zero evidence must fail"
    );

    // Falsify with derived constraint
    let falsify = run_ap(
        root,
        &[
            "baton",
            "revise",
            &h_no_ev_id,
            "--status",
            "falsified",
            "--reason",
            "DNS resolved in 1ms locally",
            "--constraint",
            "Do not chase DNS config for pool timeout; inspect connection pool cap",
            "--json",
        ],
    );
    assert!(
        falsify.status.success(),
        "falsify failed: {}",
        String::from_utf8_lossy(&falsify.stderr)
    );

    // Add evidence-backed hypothesis and verify it
    let h_good = run_ap(
        root,
        &[
            "baton",
            "hypothesis",
            "Connection pool cap of 8 saturates under burst load",
            "--evidence",
            &ev_id,
            "--assumptions",
            "pool.rs unchanged",
            "--json",
        ],
    );
    assert!(h_good.status.success());
    let h_good_val: Value = serde_json::from_slice(&h_good.stdout).unwrap();
    let h_good_id = h_good_val["claim"]["id"].as_str().unwrap().to_string();

    let verify_ok = run_ap(
        root,
        &[
            "baton",
            "revise",
            &h_good_id,
            "--status",
            "verified",
            "--reason",
            "confirmed max_conns=8 in pool.rs",
            "--json",
        ],
    );
    assert!(
        verify_ok.status.success(),
        "verify with evidence failed: {}",
        String::from_utf8_lossy(&verify_ok.stderr)
    );

    // Resume with graph stays compact (<500 tokens)
    let resume = run_ap(
        root,
        &["baton", "resume", "--with-graph", "--max-tokens", "480"],
    );
    assert!(resume.status.success());
    let resume_txt = String::from_utf8_lossy(&resume.stdout);
    assert!(
        resume_txt.contains("Do not chase DNS config"),
        "handoff missing derived constraint:\n{resume_txt}"
    );
    assert!(
        resume_txt.len() / 4 <= 500,
        "handoff exceeded 500-token budget: {} chars",
        resume_txt.len()
    );

    // Mutate pool.rs -> drift check must mark verified claim Invalidated (never Falsified)
    fs::write(&target_file, "pub fn max_conns() -> usize { 64 }\n").unwrap();
    let drift = run_ap(root, &["baton", "graph", "--check-drift", "--json"]);
    assert!(drift.status.success());
    let drift_val: Value = serde_json::from_slice(&drift.stdout).unwrap();
    let invalidated = drift_val["drift"]["invalidated_claims"].as_array().unwrap();
    assert!(
        invalidated
            .iter()
            .any(|v| v["claim_id"].as_str() == Some(&h_good_id)),
        "expected {h_good_id} invalidated on pool.rs change: {drift_val}"
    );

    // Promote falsified + verified claims into .recall/vault.db via `ap baton promote`
    let promote = run_ap(root, &["baton", "promote", "--only", "all", "--json"]);
    assert!(
        promote.status.success(),
        "baton promote failed: {}",
        String::from_utf8_lossy(&promote.stderr)
    );
    let prom_val: Value = serde_json::from_slice(&promote.stdout).unwrap();
    assert!(
        prom_val["imported"].as_u64().unwrap_or(0) >= 1,
        "expected promoted rules: {prom_val}"
    );

    // Match from recall and verify negative/deadend rule retrieval + feedback update
    let matched = run_ap(
        root,
        &[
            "recall",
            "match",
            "--query",
            "DNS timeout connection pool",
            "--top",
            "3",
            "--json",
        ],
    );
    assert!(matched.status.success());
    let matched_val: Value = serde_json::from_slice(&matched.stdout).unwrap();
    let matches = matched_val["matches"]
        .as_array()
        .expect("expected matches array");
    assert!(
        matches
            .iter()
            .any(|m| m["kind"] == "deadend" || m["kind"] == "negative"),
        "expected promoted deadend/negative rule in recall match: {matches:?}"
    );
    let rule_id = matches[0]["id"].as_str().unwrap();

    let fb = run_ap(
        root,
        &[
            "recall",
            "feedback",
            rule_id,
            "--outcome",
            "helpful",
            "--json",
        ],
    );
    assert!(
        fb.status.success(),
        "recall feedback failed: {}",
        String::from_utf8_lossy(&fb.stderr)
    );
    let fb_val: Value = serde_json::from_slice(&fb.stdout).unwrap();
    assert_eq!(fb_val["outcome_pos"].as_u64(), Some(1));
    assert_eq!(fb_val["status"].as_str(), Some("active"));
}

#[test]
fn test_iosm_mcp_tool_budget_unchanged_and_baton_recall_dispatch() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let iso = root.join(".ap_mcp_home");
    let _ = fs::create_dir_all(&iso);

    let init_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": { "name": "iosm-test", "version": "1.0" }
        }
    });
    let list_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/list",
        "params": {}
    });
    let observe_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "ap_baton",
            "arguments": {
                "action": "observe",
                "kind": "command",
                "ref": "sieve:abc12345",
                "text": "Unit test confirmed timeout threshold is 5s"
            }
        }
    });
    let graph_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {
            "name": "ap_baton",
            "arguments": {
                "action": "graph",
                "check_drift": true
            }
        }
    });

    let mut child = Command::new(ap_bin())
        .current_dir(root)
        .env("AP_HOME", &iso)
        .env("SIEVE_HOME", iso.join("sieve"))
        .args(["mcp", "--profile", "full"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn ap mcp --profile full");

    {
        let stdin = child.stdin.as_mut().unwrap();
        for msg in [&init_req, &list_req, &observe_req, &graph_req] {
            writeln!(stdin, "{}", serde_json::to_string(msg).unwrap()).unwrap();
        }
    }
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "ap mcp --full failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let responses: Vec<Value> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .collect();

    let list_resp = responses
        .iter()
        .find(|r| r["id"] == 2)
        .expect("missing tools/list response");
    let tools = list_resp["result"]["tools"].as_array().unwrap();
    assert_eq!(
        tools.len(),
        39,
        "core MCP tool surface must stay strictly at 39 tools (got {})",
        tools.len()
    );

    let obs_resp = responses
        .iter()
        .find(|r| r["id"] == 3)
        .expect("missing observe response");
    let obs_text = obs_resp["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        obs_text.contains("ev_") && !obs_resp["result"]["isError"].as_bool().unwrap_or(false),
        "MCP ap_baton observe failed: {obs_resp}"
    );

    let graph_resp = responses
        .iter()
        .find(|r| r["id"] == 4)
        .expect("missing graph response");
    assert!(
        !graph_resp["result"]["isError"].as_bool().unwrap_or(false),
        "MCP ap_baton graph failed: {graph_resp}"
    );
}

#[test]
fn test_iosm_pi_accelerator_turn0_cache_neutral_and_helpers() {
    let check_node = Command::new("node")
        .args(["--experimental-strip-types", "--no-warnings", "-e", "1"])
        .output();
    let Ok(probe) = check_node else {
        return;
    };
    if !probe.status.success() {
        return;
    }

    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let init = run_ap(
        root,
        &["baton", "set", "--goal", "Cache neutral baton seed check"],
    );
    assert!(init.status.success());

    let accel_src = fs::read_to_string(repo_root().join("assets/zz-ap-accelerator.ts"))
        .unwrap()
        .replace("\r\n", "\n");
    let patched = accel_src.replace(
        "__AP_BIN_POSIX__",
        &ap_bin().to_string_lossy().replace('\\', "/"),
    );
    assert!(!patched.contains("\r\n"));
    let ts_path = root.join("zz-ap-accelerator.ts");
    fs::write(&ts_path, patched).unwrap();

    let script = r#"
import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";

const mod = await import(pathToFileURL(process.env.ACCEL_TS).href);
assert.equal(mod.extractSieveArchiveId("[sieve 92% | regex: ap sieve peek sv_9911aa --grep err]"), "sv_9911aa");
assert.equal(mod.extractSieveArchiveId("ref sieve:cafe0123"), "cafe0123");

const sig = mod.extractCompactErrorSignature("cargo test", "[ap tip] skip\nerror[E0308]: mismatched types\nmore");
assert.ok(sig.includes("cargo test") && sig.includes("E0308") && sig.length <= 140);

const seen = new Set();
const g1 = mod.formatRecallGuardBlock(
  JSON.stringify({ matches: [{ id: "r42", kind: "negative", rule: "Avoid polling", derived_constraint: "Wait on wakeup" }] }),
  seen,
  "sv_9911aa",
);
assert.deepEqual(g1.addedIds, ["r42"]);
assert.ok(g1.text.includes("sieve:sv_9911aa") && g1.text.includes("Wait on wakeup"));
assert.equal(mod.formatRecallGuardBlock(JSON.stringify({ matches: [{ id: "r42", kind: "negative", rule: "Avoid polling" }] }), seen).text, "");

let s = { nextStreak: 0, shouldTip: false };
s = mod.trackReadOnlyBashStreak(s.nextStreak, "Get-Content Cargo.toml", false);
s = mod.trackReadOnlyBashStreak(s.nextStreak, "ap read src/main.rs", false);
s = mod.trackReadOnlyBashStreak(s.nextStreak, "rg fn src/", false);
assert.deepEqual(s, { nextStreak: 3, shouldTip: true });

// Verify Turn-0 baton seed fires on Turn 0 ONLY and NEVER on resumed turns (cache-neutral)
const handlers = new Map();
const mockPi = {
  on: (name, fn) => handlers.set(name, fn),
  registerTool: () => {},
  registerCommand: () => {},
  getActiveTools: () => ["bash", "codemode"],
};
mod.default(mockPi);

const gTurn0 = [];
handlers.get("before_agent_start")(
  { systemPromptOptions: { promptGuidelines: gTurn0 } },
  { cwd: process.env.TEST_CWD, model: { provider: "anthropic", id: "claude-sonnet" }, sessionManager: { getBranch: () => [] } },
);
assert.ok(gTurn0.some((x) => x.includes("[ap baton-seed]")), "expected Turn-0 baton seed");

const gTurn2 = [];
handlers.get("before_agent_start")(
  { systemPromptOptions: { promptGuidelines: gTurn2 } },
  {
    cwd: process.env.TEST_CWD,
    model: { provider: "anthropic", id: "claude-sonnet" },
    sessionManager: { getBranch: () => [{ type: "message", message: { role: "assistant" } }] },
  },
);
assert.equal(gTurn2.length, 0, "mid-session before_agent_start must remain strictly cache-neutral");
"#;

    let iso = root.join(".node_home");
    let _ = fs::create_dir_all(&iso);
    let out = Command::new("node")
        .args([
            "--experimental-strip-types",
            "--no-warnings",
            "--input-type=module",
            "-e",
            script,
        ])
        .env("ACCEL_TS", &ts_path)
        .env("TEST_CWD", root)
        .env("HOME", &iso)
        .env("USERPROFILE", &iso)
        .env("AP_HOME", &iso)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "accelerator IOSM runtime test failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn test_v293_pi_accelerator_read_streak_short_aliases_and_rate_limit_hud() {
    let check_node = Command::new("node")
        .args(["--experimental-strip-types", "--no-warnings", "-e", "1"])
        .output();
    let Ok(probe) = check_node else {
        return;
    };
    if !probe.status.success() {
        return;
    }

    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let accel_src = fs::read_to_string(repo_root().join("assets/zz-ap-accelerator.ts"))
        .unwrap()
        .replace("\r\n", "\n");
    let patched = accel_src.replace(
        "__AP_BIN_POSIX__",
        &ap_bin().to_string_lossy().replace('\\', "/"),
    );
    let ts_path = root.join("zz-ap-accelerator.ts");
    fs::write(&ts_path, patched).unwrap();

    let script = r#"
import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";

const mod = await import(pathToFileURL(process.env.ACCEL_TS).href);

// 1. Turn-0 compact codemode short-alias batch idiom
const guidelinesText = mod.AP_DEEPSEEK_GUIDELINES.join("\n");
assert.ok(guidelinesText.includes("In codemode (QuickJS sandbox"));
assert.ok(guidelinesText.includes("tools.ap_orient({path})"));
assert.ok(guidelinesText.includes("tools.ap_search("));
assert.ok(guidelinesText.includes("tools.ap_read({targets:"));

// 2. trackReadOnlyToolStreak: serial distinct files trigger tip; same-turn parallel resets; cooldown suppresses spam
let st = { streak: 0, lastPath: "", lastTurn: -1, lastTipTurn: -mod.READ_STREAK_TIP_COOLDOWN_TURNS };
let r = mod.trackReadOnlyToolStreak(st, "read", "src/a.rs", 0);
assert.equal(r.shouldTip, false);
assert.equal(r.nextState.streak, 1);

// Parallel second read in same turn -> resets streak (never nag parallel reads)
const rPar = mod.trackReadOnlyToolStreak(r.nextState, "read", "src/b.rs", 0);
assert.equal(rPar.shouldTip, false);
assert.equal(rPar.nextState.streak, 0);

// 3 serial distinct-file read turns -> fires tip on 3rd turn
r = mod.trackReadOnlyToolStreak(st, "read", "src/a.rs", 1);
r = mod.trackReadOnlyToolStreak(r.nextState, "read", "src/b.rs", 2);
r = mod.trackReadOnlyToolStreak(r.nextState, "read", "src/c.rs", 3);
assert.equal(r.shouldTip, true);
assert.equal(r.nextState.lastTipTurn, 3);

// 4th serial read within 8-turn cooldown -> suppressed
r = mod.trackReadOnlyToolStreak(r.nextState, "read", "src/d.rs", 4);
assert.equal(r.shouldTip, false);

// Non-read tool resets streak while keeping cooldown anchor
r = mod.trackReadOnlyToolStreak(r.nextState, "edit", "src/a.rs", 5);
assert.equal(r.nextState.streak, 0);
assert.equal(r.nextState.lastTipTurn, 3);

// After 8-turn cooldown -> fires again after 3 serial reads
r = mod.trackReadOnlyToolStreak(r.nextState, "read", "src/e.rs", 11);
r = mod.trackReadOnlyToolStreak(r.nextState, "read", "src/f.rs", 12);
r = mod.trackReadOnlyToolStreak(r.nextState, "read", "src/g.rs", 13);
assert.equal(r.shouldTip, true);

// 3. parseProviderRateLimitResponse: Web Headers + plain objects + healthy 200
const s429 = mod.parseProviderRateLimitResponse({
  status: 429,
  headers: new Headers({ "Retry-After": "9", "x-ratelimit-remaining-requests": "0" }),
});
assert.equal(s429.isThrottled, true);
assert.equal(s429.retryAfterSec, 9);
assert.equal(s429.hudBadge, "429(retry 9s)");

const sLow = mod.parseProviderRateLimitResponse({
  status: 200,
  headers: { "X-RateLimit-Remaining-Requests": "2" },
});
assert.equal(sLow.isThrottled, false);
assert.equal(sLow.hudBadge, "rl:2");

const sOk = mod.parseProviderRateLimitResponse({ status: 200, headers: {} });
assert.equal(sOk.isThrottled, false);
assert.equal(sOk.hudBadge, undefined);

// 4. End-to-end mock Pi lifecycle: read streak append-only tip + after_provider_response HUD + /ap status
const handlers = new Map();
const commands = new Map();
const statuses = [];
const notices = [];
const mockPi = {
  on: (name, fn) => handlers.set(name, fn),
  registerTool: () => {},
  registerCommand: (name, spec) => commands.set(name, spec),
  registerProvider: () => {},
  getActiveTools: () => ["read", "edit", "bash", "codemode"],
};
const mockCtx = {
  hasUI: true,
  cwd: process.env.TEST_CWD,
  model: { provider: "deepseek", id: "deepseek-chat" },
  getContextUsage: () => ({ tokens: 24000, percent: 18 }),
  sessionManager: { getBranch: () => [] },
  ui: {
    setStatus: (_k, v) => statuses.push(v),
    notify: (msg) => notices.push(msg),
  },
};
mod.default(mockPi);

// Simulate 3 serial single-file reads across 3 turns
for (const [idx, rel] of ["src/one.rs", "src/two.rs", "src/three.rs"].entries()) {
  const res = handlers.get("tool_result")(
    {
      toolName: "read",
      isError: false,
      input: { path: rel },
      content: [{ type: "text", text: "fn main() {}\n" }],
    },
    mockCtx,
  );
  const txt = res?.content?.map((c) => c.text).join("\n") ?? "";
  if (idx < 2) {
    assert.ok(!txt.includes("[ap batch-tip]"), `unexpected early batch-tip on turn ${idx}`);
  } else {
    assert.ok(txt.includes("[ap batch-tip]") && txt.includes("tools.ap_read"), `expected read batch-tip on 3rd serial read, got: ${txt}`);
  }
  handlers.get("turn_end")({ message: { role: "assistant", content: [] }, toolResults: [] }, mockCtx);
}

// Simulate 429 rate-limit response -> HUD shows badge -> 200 clears badge -> /ap shows throttles=1
assert.ok(handlers.has("after_provider_response"));
handlers.get("after_provider_response")({ status: 429, headers: { "retry-after": "5" } }, mockCtx);
assert.ok(statuses.at(-1)?.includes("429(retry 5s)"), `expected 429 HUD badge, got: ${statuses.at(-1)}`);
handlers.get("after_provider_response")({ status: 200, headers: {} }, mockCtx);
assert.ok(!statuses.at(-1)?.includes("429"), `expected 429 badge cleared on 200, got: ${statuses.at(-1)}`);
await commands.get("ap").handler("", mockCtx);
assert.ok(notices.at(-1)?.includes("throttles=1"), `expected throttles=1 in /ap output, got: ${notices.at(-1)}`);
"#;

    let iso = root.join(".node_home");
    let _ = fs::create_dir_all(&iso);
    let out = Command::new("node")
        .args([
            "--experimental-strip-types",
            "--no-warnings",
            "--input-type=module",
            "-e",
            script,
        ])
        .env("ACCEL_TS", &ts_path)
        .env("TEST_CWD", root)
        .env("HOME", &iso)
        .env("USERPROFILE", &iso)
        .env("AP_HOME", &iso)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "v2.93 accelerator test failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
