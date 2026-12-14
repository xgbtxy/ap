//! Zero-telemetry `127.0.0.1` local savings & compliance dashboard (`ap ui` / `ap dashboard`).

use crate::audit::default_home_dir;
use crate::stats::{compute_savings_summary, SavingsSummary};
use clap::Parser;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

const DEFAULT_FALLBACK_PORT: u16 = 7788;
const MAX_HTTP_REQ_BYTES: usize = 8192;
const MAX_RECEIPT_FILE_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Parser, Debug)]
#[command(
    name = "dashboard",
    about = "100% local, zero-telemetry 127.0.0.1 savings & compliance dashboard (`ap ui` / `ap dashboard`)"
)]
struct DashboardCli {
    /// Loopback port on 127.0.0.1 (`0` = auto-assign ephemeral port; omit for 7788 with ephemeral fallback)
    #[arg(long)]
    port: Option<u16>,
    /// Serve a single HTTP request and exit cleanly (deterministic one-shot mode)
    #[arg(long)]
    once: bool,
    /// Print anonymized dashboard JSON summary without starting the HTTP server
    #[arg(long)]
    json: bool,
    /// Only include savings events from the last N hours (e.g. `--since-hours 24`)
    #[arg(long)]
    since_hours: Option<u64>,
    /// Workspace directory to inspect for local `ap scan` / CBOM / CRA compliance receipts and `.sieve`
    #[arg(long, default_value = ".")]
    cwd: PathBuf,
    /// Open the local `http://127.0.0.1:<port>/` dashboard in the default browser
    #[arg(long)]
    open: bool,
    /// Optional home directory override (for local testing or alternate profiles)
    #[arg(long)]
    home: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LocalComplianceReceipt {
    pub detected: bool,
    pub source_kind: String,
    pub grade: String,
    pub verdict: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub readiness_score_pct: Option<f64>,
    pub security_findings_total: u64,
    pub critical_high_findings: u64,
    pub cbom_assets: u64,
    pub broken_crypto: u64,
    pub quantum_vulnerable: u64,
    pub pqc_ready: u64,
    pub cra_pack_present: bool,
    pub cra_manifest_files: u64,
}

impl Default for LocalComplianceReceipt {
    fn default() -> Self {
        Self {
            detected: false,
            source_kind: "none".to_string(),
            grade: "N/A".to_string(),
            verdict: "UNSCANNED".to_string(),
            readiness_score_pct: None,
            security_findings_total: 0,
            critical_high_findings: 0,
            cbom_assets: 0,
            broken_crypto: 0,
            quantum_vulnerable: 0,
            pqc_ready: 0,
            cra_pack_present: false,
            cra_manifest_files: 0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct LocalSieveStats {
    pub workspace_archives: u64,
    pub workspace_kb: f64,
    pub global_archives: u64,
    pub global_kb: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LocalAuditChainStatus {
    pub detected: bool,
    /// `"none"` | `"cra-pack"` | `"workspace"` | `"global"`
    pub source_scope: String,
    /// `Some(true)` = BLAKE3 chain verified, `Some(false)` = tampered/invalid, `None` = absent
    #[serde(skip_serializing_if = "Option::is_none")]
    pub valid: Option<bool>,
    pub entry_count: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub head_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tamper_line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tamper_seq: Option<u64>,
}

impl Default for LocalAuditChainStatus {
    fn default() -> Self {
        Self {
            detected: false,
            source_scope: "none".to_string(),
            valid: None,
            entry_count: 0,
            head_hash: None,
            error_kind: None,
            tamper_line: None,
            tamper_seq: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DashboardPayload {
    pub ok: bool,
    pub version: String,
    pub bind_policy: String,
    pub privacy_guarantee: String,
    pub savings: SavingsSummary,
    pub compliance: LocalComplianceReceipt,
    pub sieve: LocalSieveStats,
    #[serde(default)]
    pub audit_chain: LocalAuditChainStatus,
}

fn sanitize_grade(raw: &str) -> Option<String> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "A" | "A+" | "A-" => Some("A".to_string()),
        "B" | "B+" | "B-" => Some("B".to_string()),
        "C" | "C+" | "C-" => Some("C".to_string()),
        "D" | "D+" | "D-" => Some("D".to_string()),
        "F" => Some("F".to_string()),
        _ => None,
    }
}

fn sanitize_verdict(raw: &str) -> Option<String> {
    let up = raw.trim().to_ascii_uppercase();
    if up == "PASS" || up == "OK" || up == "CLEAN" {
        Some("PASS".to_string())
    } else if up == "ATTENTION" || up == "REVIEW" || up == "WARN" || up == "WARNING" {
        Some("ATTENTION".to_string())
    } else if up == "ACTION-REQUIRED" || up == "FAIL" || up == "FAILED" || up == "CRITICAL" {
        Some("ACTION-REQUIRED".to_string())
    } else {
        None
    }
}

fn grade_from_counts(critical_high: u64, total_findings: u64, broken_crypto: u64) -> &'static str {
    if critical_high > 0 || broken_crypto > 0 {
        "D"
    } else if total_findings > 0 {
        "B"
    } else {
        "A"
    }
}

fn verdict_from_counts(
    critical_high: u64,
    total_findings: u64,
    broken_crypto: u64,
) -> &'static str {
    if critical_high > 0 || broken_crypto > 0 {
        "ACTION-REQUIRED"
    } else if total_findings > 0 {
        "ATTENTION"
    } else {
        "PASS"
    }
}

fn read_bounded_receipt(path: &Path) -> Option<String> {
    let sm = fs::symlink_metadata(path).ok()?;
    if sm.file_type().is_symlink() || !sm.is_file() || sm.len() > MAX_RECEIPT_FILE_BYTES {
        return None;
    }
    let f = fs::File::open(path).ok()?;
    let mut raw = Vec::new();
    f.take(MAX_RECEIPT_FILE_BYTES + 1)
        .read_to_end(&mut raw)
        .ok()?;
    if (raw.len() as u64) > MAX_RECEIPT_FILE_BYTES {
        return None;
    }
    String::from_utf8(raw).ok()
}

fn parse_cyclonedx_cbom_file(path: &Path, receipt: &mut LocalComplianceReceipt) -> bool {
    let Some(raw) = read_bounded_receipt(path) else {
        return false;
    };
    let Ok(v) = serde_json::from_str::<Value>(&raw) else {
        return false;
    };
    if v.get("bomFormat").and_then(Value::as_str) != Some("CycloneDX") {
        return false;
    }

    let mut found_cbom_prop = false;
    if let Some(props) = v
        .get("metadata")
        .and_then(|m| m.get("properties"))
        .and_then(Value::as_array)
    {
        for p in props {
            let name = p.get("name").and_then(Value::as_str).unwrap_or("");
            let val = p.get("value").and_then(Value::as_str).unwrap_or("");
            match name {
                "ap:cbom:total-assets" => {
                    if let Ok(n) = val.parse::<u64>() {
                        receipt.cbom_assets = n;
                        found_cbom_prop = true;
                    }
                }
                "ap:cbom:broken-crypto" => {
                    if let Ok(n) = val.parse::<u64>() {
                        receipt.broken_crypto = n;
                        found_cbom_prop = true;
                    }
                }
                "ap:cbom:quantum-vulnerable" => {
                    if let Ok(n) = val.parse::<u64>() {
                        receipt.quantum_vulnerable = n;
                        found_cbom_prop = true;
                    }
                }
                "ap:cbom:pqc-ready" => {
                    if let Ok(n) = val.parse::<u64>() {
                        receipt.pqc_ready = n;
                        found_cbom_prop = true;
                    }
                }
                "ap:cbom:readiness-score-pct" => {
                    if let Ok(pct) = val.parse::<f64>() {
                        if pct.is_finite() {
                            receipt.readiness_score_pct = Some((pct * 10.0).round() / 10.0);
                            found_cbom_prop = true;
                        }
                    }
                }
                "ap:cbom:readiness-grade" => {
                    if let Some(g) = sanitize_grade(val) {
                        receipt.grade = g;
                        found_cbom_prop = true;
                    }
                }
                _ => {}
            }
        }
    }

    if !found_cbom_prop {
        if let Some(arr) = v.get("components").and_then(Value::as_array) {
            receipt.cbom_assets = arr.len() as u64;
        }
    }

    if receipt.grade == "N/A" {
        receipt.grade = grade_from_counts(
            receipt.critical_high_findings,
            receipt.security_findings_total,
            receipt.broken_crypto,
        )
        .to_string();
    }
    if receipt.verdict == "UNSCANNED" {
        receipt.verdict = verdict_from_counts(
            receipt.critical_high_findings,
            receipt.security_findings_total,
            receipt.broken_crypto,
        )
        .to_string();
    }
    true
}

fn parse_ap_scan_json(path: &Path, receipt: &mut LocalComplianceReceipt) -> bool {
    let Some(raw) = read_bounded_receipt(path) else {
        return false;
    };
    let Ok(v) = serde_json::from_str::<Value>(&raw) else {
        return false;
    };
    if !v.is_object() {
        return false;
    }

    if let Some(findings) = v.get("security_findings").and_then(Value::as_array) {
        receipt.security_findings_total = findings.len() as u64;
        receipt.critical_high_findings = findings
            .iter()
            .filter(|f| {
                let sev = f
                    .get("severity")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_ascii_lowercase();
                sev == "critical" || sev == "high"
            })
            .count() as u64;
    } else if let Some(n) = v.get("security_findings_total").and_then(Value::as_u64) {
        receipt.security_findings_total = n;
        receipt.critical_high_findings = v
            .get("critical_high_findings")
            .and_then(Value::as_u64)
            .unwrap_or(0);
    }

    if let Some(cb) = v.get("cbom_summary").and_then(Value::as_object) {
        receipt.cbom_assets = cb
            .get("total_assets")
            .and_then(Value::as_u64)
            .unwrap_or(receipt.cbom_assets);
        receipt.broken_crypto = cb
            .get("broken_crypto")
            .and_then(Value::as_u64)
            .unwrap_or(receipt.broken_crypto);
        receipt.quantum_vulnerable = cb
            .get("quantum_vulnerable")
            .and_then(Value::as_u64)
            .unwrap_or(receipt.quantum_vulnerable);
        receipt.pqc_ready = cb
            .get("pqc_ready")
            .and_then(Value::as_u64)
            .unwrap_or(receipt.pqc_ready);
        if let Some(score) = cb.get("readiness_score_pct").and_then(Value::as_f64) {
            if score.is_finite() {
                receipt.readiness_score_pct = Some((score * 10.0).round() / 10.0);
            }
        }
        if let Some(g) = cb
            .get("readiness_grade")
            .and_then(Value::as_str)
            .and_then(sanitize_grade)
        {
            receipt.grade = g;
        }
    }

    if let Some(g) = v
        .get("grade")
        .or_else(|| v.get("readiness_grade"))
        .and_then(Value::as_str)
        .and_then(sanitize_grade)
    {
        receipt.grade = g;
    }
    if let Some(verd) = v
        .get("verdict")
        .or_else(|| v.get("overall_verdict"))
        .and_then(Value::as_str)
        .and_then(sanitize_verdict)
    {
        receipt.verdict = verd;
    }

    if receipt.grade == "N/A" {
        receipt.grade = grade_from_counts(
            receipt.critical_high_findings,
            receipt.security_findings_total,
            receipt.broken_crypto,
        )
        .to_string();
    }
    if receipt.verdict == "UNSCANNED" {
        receipt.verdict = verdict_from_counts(
            receipt.critical_high_findings,
            receipt.security_findings_total,
            receipt.broken_crypto,
        )
        .to_string();
    }
    true
}

/// Inspect local workspace for anonymized compliance receipts only.
/// Strictly returns allowlisted enums & numeric counts — NEVER file paths, code, or secrets.
pub fn inspect_local_compliance_receipt(cwd: &Path) -> LocalComplianceReceipt {
    let mut receipt = LocalComplianceReceipt::default();

    let scan_json = cwd.join(".ap-scan.json");
    if scan_json.is_file() && parse_ap_scan_json(&scan_json, &mut receipt) {
        receipt.detected = true;
        receipt.source_kind = "ap-scan-json".to_string();
    }

    for pack_name in ["cra-pack", "eu-cra-pack", "ap-cra-pack"] {
        let cra_dir = cwd.join(pack_name);
        if !cra_dir.is_dir() {
            continue;
        }
        let manifest_path = cra_dir.join("MANIFEST.sha256");
        if let Ok(m_txt) = fs::read_to_string(&manifest_path) {
            let count = m_txt.lines().filter(|l| !l.trim().is_empty()).count() as u64;
            if count > 0 {
                receipt.cra_pack_present = true;
                receipt.cra_manifest_files = count;
                receipt.detected = true;
                if receipt.source_kind == "none" {
                    receipt.source_kind = "cra-pack".to_string();
                }
            }
        }
        let cra_bom = cra_dir.join("bom-cyclonedx-1.6.json");
        if cra_bom.is_file() && parse_cyclonedx_cbom_file(&cra_bom, &mut receipt) {
            receipt.cra_pack_present = true;
            receipt.detected = true;
            if receipt.source_kind == "none" {
                receipt.source_kind = "cra-pack".to_string();
            }
        }
        let cra_md = cra_dir.join("compliance-report.md");
        if receipt.verdict == "UNSCANNED" {
            if let Ok(md) = fs::read_to_string(&cra_md) {
                if md.contains("**ACTION-REQUIRED**") {
                    receipt.verdict = "ACTION-REQUIRED".to_string();
                    if receipt.grade == "N/A" {
                        receipt.grade = "D".to_string();
                    }
                } else if md.contains("**ATTENTION**") {
                    receipt.verdict = "ATTENTION".to_string();
                    if receipt.grade == "N/A" {
                        receipt.grade = "B".to_string();
                    }
                } else if md.contains("**PASS**") {
                    receipt.verdict = "PASS".to_string();
                    if receipt.grade == "N/A" {
                        receipt.grade = "A".to_string();
                    }
                }
            }
        }
        break;
    }

    let cbom_file = cwd.join("cbom.cdx.json");
    if cbom_file.is_file() && parse_cyclonedx_cbom_file(&cbom_file, &mut receipt) {
        receipt.detected = true;
        if receipt.source_kind == "none" {
            receipt.source_kind = "cbom-cdx".to_string();
        }
    }

    receipt
}

fn count_sieve_dir(dir: &Path) -> (u64, f64) {
    let mut archives = 0u64;
    let mut bytes = 0u64;
    if let Ok(rd) = fs::read_dir(dir) {
        for ent in rd.flatten() {
            if ent.path().extension().and_then(|e| e.to_str()) == Some("raw") {
                archives += 1;
                bytes += ent.metadata().map(|m| m.len()).unwrap_or(0);
            }
        }
    }
    let kb = ((bytes as f64 / 1024.0) * 10.0).round() / 10.0;
    (archives, kb)
}

fn inspect_local_sieve(home_override: Option<&str>, cwd: &Path) -> LocalSieveStats {
    let (workspace_archives, workspace_kb) = count_sieve_dir(&cwd.join(".sieve"));
    let global_sieve_dir = if let Some(h) = home_override.filter(|s| !s.trim().is_empty()) {
        PathBuf::from(h).join(".ap").join("sieve")
    } else if let Ok(ap_home) = std::env::var("AP_HOME") {
        if !ap_home.trim().is_empty() {
            PathBuf::from(ap_home).join("sieve")
        } else {
            default_home_dir().join(".ap").join("sieve")
        }
    } else {
        default_home_dir().join(".ap").join("sieve")
    };
    let (global_archives, global_kb) = count_sieve_dir(&global_sieve_dir);
    LocalSieveStats {
        workspace_archives,
        workspace_kb,
        global_archives,
        global_kb,
    }
}

fn sanitize_chain_error_kind(raw: &str) -> &'static str {
    match raw {
        "EMPTY-CHAIN" => "EMPTY-CHAIN",
        "MALFORMED-JSONL" => "MALFORMED-JSONL",
        "SEQ-GAP" | "SEQ-MISMATCH" => "SEQ-GAP",
        "PREV-HASH-MISMATCH" => "PREV-HASH-MISMATCH",
        "HASH-MISMATCH" => "HASH-MISMATCH",
        "INVALID-DIGEST" => "INVALID-DIGEST",
        "INVALID-ENTRY-HASH" => "INVALID-ENTRY-HASH",
        "PII-OR-SECRET-LEAK" | "PII-LEAK" => "PII-OR-SECRET-LEAK",
        "UNSAFE-PATH" => "UNSAFE-PATH",
        "OVERSIZED-CHAIN" => "OVERSIZED-CHAIN",
        "MISSING-FILE" => "MISSING-FILE",
        "READ-ERROR" => "READ-ERROR",
        _ => "VERIFY-ERROR",
    }
}

/// Discover and verify the local pure-Rust BLAKE3 `audit.chain.jsonl` ledger across
/// `cra-pack/`, `eu-cra-pack/`, `ap-cra-pack/`, workspace `cwd/`, and `~/.ap/`.
/// Strictly zero-PII: emits only allowlisted `error_kind` enums, counts, coordinates, and 64-hex `head_hash`.
pub fn inspect_local_audit_chain(home_override: Option<&str>, cwd: &Path) -> LocalAuditChainStatus {
    use ap_guard::audit_chain::{verify_chain_file, AUDIT_CHAIN_FILENAME};

    let mut candidates: Vec<(PathBuf, &'static str)> = vec![
        (cwd.join("cra-pack").join(AUDIT_CHAIN_FILENAME), "cra-pack"),
        (
            cwd.join("eu-cra-pack").join(AUDIT_CHAIN_FILENAME),
            "cra-pack",
        ),
        (
            cwd.join("ap-cra-pack").join(AUDIT_CHAIN_FILENAME),
            "cra-pack",
        ),
        (cwd.join(AUDIT_CHAIN_FILENAME), "workspace"),
    ];

    if let Some(h) = home_override.filter(|s| !s.trim().is_empty()) {
        let hp = PathBuf::from(h);
        candidates.push((hp.join(".ap").join(AUDIT_CHAIN_FILENAME), "global"));
        candidates.push((
            hp.join(".agent-primitives").join(AUDIT_CHAIN_FILENAME),
            "global",
        ));
    } else {
        if let Ok(ap_home) = std::env::var("AP_HOME") {
            if !ap_home.trim().is_empty() {
                candidates.push((PathBuf::from(ap_home).join(AUDIT_CHAIN_FILENAME), "global"));
            }
        }
        let dh = default_home_dir();
        candidates.push((dh.join(".ap").join(AUDIT_CHAIN_FILENAME), "global"));
        candidates.push((
            dh.join(".agent-primitives").join(AUDIT_CHAIN_FILENAME),
            "global",
        ));
    }

    for (path, scope) in candidates {
        if fs::symlink_metadata(&path).is_err() {
            continue;
        }
        return match verify_chain_file(&path) {
            Ok(sum) => {
                let clean_head = (sum.head_hash.len() == 64
                    && sum.head_hash.bytes().all(|b| b.is_ascii_hexdigit()))
                .then(|| sum.head_hash.to_ascii_lowercase());
                LocalAuditChainStatus {
                    detected: true,
                    source_scope: scope.to_string(),
                    valid: Some(true),
                    entry_count: sum.entry_count as u64,
                    head_hash: clean_head,
                    error_kind: None,
                    tamper_line: None,
                    tamper_seq: None,
                }
            }
            Err(err) => LocalAuditChainStatus {
                detected: true,
                source_scope: scope.to_string(),
                valid: Some(false),
                entry_count: 0,
                head_hash: None,
                error_kind: Some(sanitize_chain_error_kind(&err.kind).to_string()),
                tamper_line: (err.line > 0).then_some(err.line),
                tamper_seq: err.seq,
            },
        };
    }

    LocalAuditChainStatus::default()
}

pub fn collect_dashboard_payload(
    home_override: Option<&str>,
    since_hours: Option<u64>,
    cwd: &Path,
) -> DashboardPayload {
    DashboardPayload {
        ok: true,
        version: env!("CARGO_PKG_VERSION").to_string(),
        bind_policy: "127.0.0.1-loopback-only".to_string(),
        privacy_guarantee:
            "100% local, zero telemetry, zero outbound network, zero raw commands/paths/secrets"
                .to_string(),
        savings: compute_savings_summary(home_override, since_hours),
        compliance: inspect_local_compliance_receipt(cwd),
        sieve: inspect_local_sieve(home_override, cwd),
        audit_chain: inspect_local_audit_chain(home_override, cwd),
    }
}

fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn format_wall_time(secs: f64) -> String {
    if secs >= 3600.0 {
        let hrs = (secs / 3600.0).floor() as u64;
        let mins = ((secs % 3600.0) / 60.0).floor() as u64;
        format!("{hrs}h {mins}m")
    } else if secs >= 60.0 {
        let mins = (secs / 60.0).floor() as u64;
        let rem = (secs % 60.0).round() as u64;
        format!("{mins}m {rem}s")
    } else {
        format!("{secs:.1}s")
    }
}

fn format_num(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (idx, ch) in s.chars().rev().enumerate() {
        if idx > 0 && idx % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out.chars().rev().collect()
}

pub fn render_dashboard_html(p: &DashboardPayload) -> String {
    let s = &p.savings;
    let c = &p.compliance;
    let sv = &p.sieve;

    let grade_class = match c.grade.as_str() {
        "A" => "grade-a",
        "B" | "C" => "grade-b",
        "D" | "F" => "grade-d",
        _ => "grade-na",
    };

    let mut ranked: Vec<(&String, &u64)> = s.by_kind.iter().collect();
    ranked.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
    let max_kind = ranked.first().map(|(_, c)| **c).unwrap_or(1).max(1);
    let mut bars_html = String::new();
    if ranked.is_empty() {
        bars_html.push_str(
            "<div class=\"empty\">No local events recorded yet. Run your coding agent with <code>ap</code> enabled to populate metrics.</div>",
        );
    } else {
        for (kind, count) in ranked.into_iter().take(8) {
            let pct = ((*count as f64 / max_kind as f64) * 100.0).clamp(4.0, 100.0);
            bars_html.push_str(&format!(
                "<div class=\"bar-row\"><span class=\"bar-lbl\">{}</span><div class=\"bar-track\"><div class=\"bar-fill\" style=\"width:{pct:.1}%\"></div></div><span class=\"bar-val\">{}</span></div>",
                escape_html(kind),
                format_num(*count)
            ));
        }
    }

    let scope_badge = match s.since_hours {
        Some(h) => format!("Last {h}h"),
        None => "All-Time Local Ledger".to_string(),
    };
    let p95_str = s
        .p95_ms
        .map(|m| format!("{m} ms"))
        .unwrap_or_else(|| "N/A".to_string());
    let readiness_str = c
        .readiness_score_pct
        .map(|v| format!("{v:.1}%"))
        .unwrap_or_else(|| "N/A".to_string());
    let cra_badge = if c.cra_pack_present {
        format!("CRA Pack ({} files)", c.cra_manifest_files)
    } else {
        "No CRA Pack".to_string()
    };
    let ac = &p.audit_chain;
    let chain_row_html = match (ac.detected, ac.valid) {
        (true, Some(true)) => {
            let head_12: String = ac
                .head_hash
                .as_deref()
                .unwrap_or("")
                .chars()
                .take(12)
                .collect();
            let head_part = if head_12.is_empty() {
                String::new()
            } else {
                format!(" · head <code>{}</code>", escape_html(&head_12))
            };
            format!(
                "<div class=\"sub\">BLAKE3 Audit Chain: <span id=\"m-chain\" style=\"color:var(--green);font-weight:600;\">VERIFIED</span><span id=\"m-chain-meta\"> · {} entries{head_part} ({})</span></div>",
                ac.entry_count,
                escape_html(&ac.source_scope)
            )
        }
        (true, Some(false)) => {
            let ek = ac.error_kind.as_deref().unwrap_or("VERIFY-ERROR");
            let coord = match (ac.tamper_line, ac.tamper_seq) {
                (Some(l), Some(sq)) => format!(" @ line {l}, seq {sq}"),
                (Some(l), None) => format!(" @ line {l}"),
                _ => String::new(),
            };
            format!(
                "<div class=\"sub\">BLAKE3 Audit Chain: <span id=\"m-chain\" style=\"color:var(--red);font-weight:700;\">TAMPERED ({}{})</span><span id=\"m-chain-meta\"> ({})</span></div>",
                escape_html(ek),
                escape_html(&coord),
                escape_html(&ac.source_scope)
            )
        }
        _ => "<div class=\"sub\">BLAKE3 Audit Chain: <span id=\"m-chain\">Not Present</span><span id=\"m-chain-meta\"> (run <code>ap scan --cra-pack</code>)</span></div>".to_string(),
    };

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ap — Local Zero-Telemetry Savings &amp; Compliance Dashboard</title>
<style>
  :root {{
    --bg: #0b1020;
    --panel: #121a2f;
    --panel-2: #17223d;
    --border: #253457;
    --text: #e6edf7;
    --muted: #93a4c3;
    --accent: #38bdf8;
    --green: #34d399;
    --amber: #fbbf24;
    --red: #f87171;
    --purple: #a78bfa;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    padding: 28px 20px 44px;
    background: radial-gradient(circle at top right, #162344 0%, var(--bg) 52%);
    color: var(--text);
    font-family: ui-sans-serif, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    line-height: 1.5;
  }}
  .wrap {{ max-width: 1080px; margin: 0 auto; }}
  header {{
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 12px;
    margin-bottom: 22px;
  }}
  h1 {{ margin: 0; font-size: 1.45rem; letter-spacing: -0.02em; }}
  .pills {{ display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }}
  .pill {{
    background: var(--panel-2);
    border: 1px solid var(--border);
    color: var(--muted);
    padding: 5px 11px;
    border-radius: 999px;
    font-size: 0.78rem;
  }}
  .pill.safe {{ color: var(--green); border-color: rgba(52, 211, 153, 0.35); }}
  .btn {{
    background: rgba(56, 189, 248, 0.14);
    border: 1px solid rgba(56, 189, 248, 0.45);
    color: var(--accent);
    padding: 5px 12px;
    border-radius: 8px;
    font-size: 0.8rem;
    cursor: pointer;
  }}
  .btn:hover {{ background: rgba(56, 189, 248, 0.24); }}
  .grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
    gap: 14px;
    margin-bottom: 18px;
  }}
  .card {{
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 14px;
    padding: 16px 18px;
  }}
  .label {{ color: var(--muted); font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.05em; }}
  .metric {{ font-size: 1.85rem; font-weight: 700; margin: 6px 0 4px; font-variant-numeric: tabular-nums; }}
  .sub {{ color: var(--muted); font-size: 0.82rem; }}
  .two-col {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(320px, 1fr));
    gap: 14px;
    margin-bottom: 18px;
  }}
  h2 {{ margin: 0 0 12px; font-size: 1rem; color: var(--text); }}
  .tier-grid {{
    display: grid;
    grid-template-columns: repeat(3, 1fr);
    gap: 10px;
  }}
  .tier {{
    background: var(--panel-2);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 12px;
  }}
  .tier-name {{ font-size: 0.8rem; color: var(--muted); }}
  .tier-usd {{ font-size: 1.35rem; font-weight: 700; margin-top: 4px; color: var(--green); font-variant-numeric: tabular-nums; }}
  .tier-rate {{ font-size: 0.72rem; color: var(--muted); margin-top: 2px; }}
  .grade-row {{ display: flex; align-items: center; gap: 14px; }}
  .grade-badge {{
    width: 56px;
    height: 56px;
    border-radius: 14px;
    display: flex;
    align-items: center;
    justify-content: center;
    font-size: 1.6rem;
    font-weight: 800;
    flex-shrink: 0;
  }}
  .grade-a {{ background: rgba(52, 211, 153, 0.16); color: var(--green); border: 1px solid rgba(52, 211, 153, 0.45); }}
  .grade-b {{ background: rgba(251, 191, 36, 0.16); color: var(--amber); border: 1px solid rgba(251, 191, 36, 0.45); }}
  .grade-d {{ background: rgba(248, 113, 113, 0.16); color: var(--red); border: 1px solid rgba(248, 113, 113, 0.45); }}
  .grade-na {{ background: rgba(147, 164, 195, 0.14); color: var(--muted); border: 1px solid var(--border); }}
  .bar-row {{ display: flex; align-items: center; gap: 10px; margin: 7px 0; font-size: 0.84rem; }}
  .bar-lbl {{ width: 92px; color: var(--muted); font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }}
  .bar-track {{ flex: 1; height: 9px; background: var(--panel-2); border-radius: 999px; overflow: hidden; }}
  .bar-fill {{ height: 100%; background: linear-gradient(90deg, var(--accent), var(--purple)); border-radius: 999px; }}
  .bar-val {{ width: 64px; text-align: right; font-variant-numeric: tabular-nums; }}
  .empty {{ color: var(--muted); font-size: 0.86rem; padding: 8px 0; }}
  footer {{
    margin-top: 14px;
    color: var(--muted);
    font-size: 0.78rem;
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    gap: 8px;
  }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; color: var(--accent); }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>ap Savings &amp; Compliance Dashboard</h1>
      <div class="sub">Pure-Rust Local Execution Telemetry · v{version} · {scope}</div>
    </div>
    <div class="pills">
      <span class="pill safe">127.0.0.1 Loopback Only · Zero Telemetry · Zero Raw Commands/Secrets</span>
      <button class="btn" id="refresh-btn" type="button">Refresh JSON</button>
    </div>
  </header>

  <section class="grid">
    <div class="card">
      <div class="label">Estimated Tokens Saved</div>
      <div class="metric" id="m-tokens">{tokens_saved}</div>
      <div class="sub">Diet: {direct_tok} · Retry avoided: {retry_tok} ({comp_pct:.1}% trimmed)</div>
    </div>
    <div class="card">
      <div class="label">Estimated Wall Time Saved</div>
      <div class="metric" id="m-wall">{wall_time}</div>
      <div class="sub">{calls} accelerated steps · P95 latency: {p95}</div>
    </div>
    <div class="card">
      <div class="label">Win32 &amp; Shell Heals</div>
      <div class="metric" id="m-heals">{win_heals}</div>
      <div class="sub">{quality_gates} AST / browser quality gates verified</div>
    </div>
    <div class="card">
      <div class="label">Context Diet Volume</div>
      <div class="metric">{raw_kb:.1} KB &rarr; {out_kb:.1} KB</div>
      <div class="sub">Local .sieve cache: {ws_arch} repo ({ws_kb:.1} KB) / {gl_arch} global ({gl_kb:.1} KB)</div>
    </div>
  </section>

  <section class="two-col">
    <div class="card">
      <h2>Estimated API Cost Saved (By Model Tier)</h2>
      <div class="tier-grid">
        <div class="tier">
          <div class="tier-name">Gemini</div>
          <div class="tier-usd" id="m-usd-gemini">${usd_gemini:.4}</div>
          <div class="tier-rate">$1.25 / 1M tok ref</div>
        </div>
        <div class="tier">
          <div class="tier-name">GPT</div>
          <div class="tier-usd" id="m-usd-gpt">${usd_gpt:.4}</div>
          <div class="tier-rate">$2.50 / 1M tok ref</div>
        </div>
        <div class="tier">
          <div class="tier-name">Claude</div>
          <div class="tier-usd" id="m-usd-claude">${usd_claude:.4}</div>
          <div class="tier-rate">$3.00 / 1M tok ref</div>
        </div>
      </div>
      <div class="sub" style="margin-top:10px;">Offline reference estimate from avoided input &amp; retry tokens. Zero cloud calls.</div>
    </div>

    <div class="card">
      <h2>Latest Local Security &amp; PQC Compliance</h2>
      <div class="grade-row">
        <div class="grade-badge {grade_class}" id="m-grade">{grade}</div>
        <div>
          <div style="font-weight:600;">Verdict: <span id="m-verdict">{verdict}</span> · Source: <code>{source_kind}</code></div>
          <div class="sub">Findings: {sec_total} total ({sec_ch} critical/high) · PQC Readiness: {readiness}</div>
          <div class="sub">CBOM Assets: {cbom_assets} (broken={broken}, q-vuln={qvuln}, pqc-ready={pqc_ready}) · {cra_badge}</div>
          {chain_row}
        </div>
      </div>
    </div>
  </section>

  <section class="card">
    <h2>Top Primitives Breakdown</h2>
    {bars}
  </section>

  <footer>
    <span>JSON Endpoint: <code>/api/summary</code> · Health: <code>/health</code></span>
    <span>Privacy Guarantee: strictly aggregated counts only — zero file paths, raw commands, or secrets.</span>
  </footer>
</div>
<script>
document.getElementById("refresh-btn")?.addEventListener("click", async () => {{
  try {{
    const r = await fetch("/api/summary", {{ cache: "no-store" }});
    if (!r.ok) return;
    const d = await r.json();
    const s = d.savings || {{}};
    const u = s.estimated_usd_saved || {{}};
    const c = d.compliance || {{}};
    const ac = d.audit_chain || {{}};
    document.getElementById("m-tokens").textContent = Number(s.estimated_total_tokens_saved || 0).toLocaleString();
    const wsecs = Number(s.estimated_wall_time_saved_secs || 0);
    const wEl = document.getElementById("m-wall");
    if (wEl) {{
      wEl.textContent = wsecs >= 3600
        ? Math.floor(wsecs / 3600) + "h " + Math.floor((wsecs % 3600) / 60) + "m"
        : wsecs >= 60
          ? Math.floor(wsecs / 60) + "m " + Math.round(wsecs % 60) + "s"
          : wsecs.toFixed(1) + "s";
    }}
    document.getElementById("m-heals").textContent = Number(s.windows_heals || 0).toLocaleString();
    document.getElementById("m-usd-gemini").textContent = "$" + Number(u.gemini_usd || 0).toFixed(4);
    document.getElementById("m-usd-gpt").textContent = "$" + Number(u.gpt_usd || 0).toFixed(4);
    document.getElementById("m-usd-claude").textContent = "$" + Number(u.claude_usd || 0).toFixed(4);
    const g = String(c.grade || "N/A");
    const gEl = document.getElementById("m-grade");
    if (gEl) {{
      gEl.textContent = g;
      const gc = g === "A" ? "grade-a" : (g === "B" || g === "C") ? "grade-b" : (g === "D" || g === "F") ? "grade-d" : "grade-na";
      gEl.className = "grade-badge " + gc;
    }}
    document.getElementById("m-verdict").textContent = String(c.verdict || "UNSCANNED");
    const chEl = document.getElementById("m-chain");
    const chMeta = document.getElementById("m-chain-meta");
    if (chEl) {{
      if (ac.detected && ac.valid === true) {{
        chEl.textContent = "VERIFIED";
        chEl.style.color = "var(--green)";
        chEl.style.fontWeight = "600";
        if (chMeta) {{
          const hh = typeof ac.head_hash === "string" ? ac.head_hash.slice(0, 12) : "";
          chMeta.textContent = " · " + Number(ac.entry_count || 0) + " entries" + (hh ? " · head " + hh : "") + " (" + String(ac.source_scope || "local") + ")";
        }}
      }} else if (ac.detected && ac.valid === false) {{
        const ek = String(ac.error_kind || "VERIFY-ERROR");
        const ln = ac.tamper_line ? " @ line " + Number(ac.tamper_line) + (ac.tamper_seq ? ", seq " + Number(ac.tamper_seq) : "") : "";
        chEl.textContent = "TAMPERED (" + ek + ln + ")";
        chEl.style.color = "var(--red)";
        chEl.style.fontWeight = "700";
        if (chMeta) chMeta.textContent = " (" + String(ac.source_scope || "local") + ")";
      }} else {{
        chEl.textContent = "Not Present";
        chEl.style.color = "";
        chEl.style.fontWeight = "";
        if (chMeta) chMeta.textContent = " (run ap scan --cra-pack)";
      }}
    }}
  }} catch (_e) {{}}
}});
</script>
</body>
</html>
"#,
        version = escape_html(&p.version),
        scope = escape_html(&scope_badge),
        tokens_saved = format_num(s.estimated_total_tokens_saved),
        direct_tok = format_num(s.direct_tokens_saved),
        retry_tok = format_num(s.retry_tokens_avoided),
        comp_pct = s.compression_pct,
        wall_time = escape_html(&format_wall_time(s.estimated_wall_time_saved_secs)),
        calls = format_num(s.total_calls),
        p95 = escape_html(&p95_str),
        win_heals = format_num(s.windows_heals),
        quality_gates = format_num(s.quality_gates),
        raw_kb = s.raw_bytes as f64 / 1024.0,
        out_kb = s.emitted_bytes as f64 / 1024.0,
        ws_arch = sv.workspace_archives,
        ws_kb = sv.workspace_kb,
        gl_arch = sv.global_archives,
        gl_kb = sv.global_kb,
        usd_gemini = s.estimated_usd_saved.gemini_usd,
        usd_gpt = s.estimated_usd_saved.gpt_usd,
        usd_claude = s.estimated_usd_saved.claude_usd,
        grade_class = grade_class,
        grade = escape_html(&c.grade),
        verdict = escape_html(&c.verdict),
        source_kind = escape_html(&c.source_kind),
        sec_total = c.security_findings_total,
        sec_ch = c.critical_high_findings,
        readiness = escape_html(&readiness_str),
        cbom_assets = c.cbom_assets,
        broken = c.broken_crypto,
        qvuln = c.quantum_vulnerable,
        pqc_ready = c.pqc_ready,
        cra_badge = escape_html(&cra_badge),
        chain_row = chain_row_html,
        bars = bars_html,
    )
}

fn write_http_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
    head_only: bool,
) -> std::io::Result<()> {
    let headers = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:\r\n\
         X-Content-Type-Options: nosniff\r\n\
         X-Frame-Options: DENY\r\n\
         Cache-Control: no-store\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(headers.as_bytes())?;
    if !head_only && !body.is_empty() {
        stream.write_all(body)?;
    }
    stream.flush()
}

fn is_loopback_host_authority(raw: &str) -> bool {
    let s = raw.trim();
    if s.is_empty()
        || s.chars().any(|c| {
            c.is_whitespace() || c.is_control() || matches!(c, '@' | '/' | '\\' | '?' | '#')
        })
    {
        return false;
    }
    let (host, port_opt) = match s.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (s, None),
    };
    if let Some(port_s) = port_opt {
        if port_s.is_empty() || !port_s.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        let Ok(port_num) = port_s.parse::<u16>() else {
            return false;
        };
        if port_num == 0 {
            return false;
        }
    }
    host.eq_ignore_ascii_case("127.0.0.1") || host.eq_ignore_ascii_case("localhost")
}

fn is_loopback_origin(raw: &str) -> bool {
    let s = raw.trim();
    let lower = s.to_ascii_lowercase();
    let authority = if lower.starts_with("http://") {
        &s[7..]
    } else if lower.starts_with("https://") {
        &s[8..]
    } else {
        return false;
    };
    is_loopback_host_authority(authority)
}

fn is_http_header_name_char(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// Defend `127.0.0.1` loopback HTTP endpoints against browser DNS-rebinding and cross-site fetches.
fn validate_loopback_request_headers(req_str: &str) -> Result<(), &'static str> {
    let header_block = req_str
        .split_once("\r\n\r\n")
        .or_else(|| req_str.split_once("\n\n"))
        .map(|(h, _)| h)
        .unwrap_or(req_str);
    let mut host_count = 0usize;
    for raw_line in header_block.split('\n').skip(1) {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.is_empty() {
            break;
        }
        let Some((raw_name, raw_val)) = line.split_once(':') else {
            return Err("malformed_header");
        };
        if raw_name.is_empty() || !raw_name.bytes().all(is_http_header_name_char) {
            return Err("invalid_header_name");
        }
        let val = raw_val.trim();
        if raw_name.eq_ignore_ascii_case("host") {
            host_count += 1;
            if !is_loopback_host_authority(val) {
                return Err("non_loopback_host");
            }
        } else if raw_name.eq_ignore_ascii_case("origin") {
            if !is_loopback_origin(val) {
                return Err("non_loopback_origin");
            }
        } else if raw_name.eq_ignore_ascii_case("sec-fetch-site") {
            let sfs = val.to_ascii_lowercase();
            if !matches!(sfs.as_str(), "same-origin" | "same-site" | "none") {
                return Err("cross_site_fetch");
            }
        }
    }
    if host_count != 1 {
        return Err("missing_or_duplicate_host");
    }
    Ok(())
}

/// Handle a single loopback HTTP connection and return `(route_path, status_code)`.
pub fn handle_http_connection(
    stream: &mut TcpStream,
    home_override: Option<&str>,
    since_hours: Option<u64>,
    cwd: &Path,
) -> std::io::Result<(String, u16)> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));

    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    let mut found_header_end = false;
    let mut overflowed = false;
    loop {
        if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.windows(2).any(|w| w == b"\n\n") {
            found_header_end = true;
            break;
        }
        if buf.len() >= MAX_HTTP_REQ_BYTES {
            overflowed = true;
            break;
        }
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let remaining = MAX_HTTP_REQ_BYTES - buf.len();
                let take = n.min(remaining);
                buf.extend_from_slice(&chunk[..take]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.windows(2).any(|w| w == b"\n\n")
                {
                    found_header_end = true;
                    break;
                }
                if n > remaining || buf.len() >= MAX_HTTP_REQ_BYTES {
                    overflowed = true;
                    break;
                }
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                break;
            }
            Err(e) => return Err(e),
        }
    }

    if !found_header_end {
        if overflowed {
            let body = b"{\"ok\":false,\"error\":\"request_header_fields_too_large\"}\n";
            write_http_response(
                stream,
                "431 Request Header Fields Too Large",
                "application/json; charset=utf-8",
                body,
                false,
            )?;
            // Half-close write side and briefly drain small leftover buffered bytes so Winsock does not emit TCP RST.
            let _ = stream.shutdown(std::net::Shutdown::Write);
            let _ = stream.set_read_timeout(Some(Duration::from_millis(10)));
            let mut drain_buf = [0u8; 1024];
            let mut drained = 0usize;
            while drained < 16 * 1024 {
                match stream.read(&mut drain_buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => drained += n,
                }
            }
            return Ok(("/".to_string(), 431));
        }
        let body = b"{\"ok\":false,\"error\":\"bad_request_incomplete_headers\"}\n";
        write_http_response(
            stream,
            "400 Bad Request",
            "application/json; charset=utf-8",
            body,
            false,
        )?;
        return Ok(("/".to_string(), 400));
    }

    let req_str = String::from_utf8_lossy(&buf);
    let raw_first_line = req_str
        .split('\n')
        .next()
        .unwrap_or("")
        .trim_end_matches('\r');
    let req_parts: Vec<&str> = raw_first_line.split(' ').collect();
    let invalid_req_line = if req_parts.len() != 3 {
        true
    } else {
        let m = req_parts[0];
        let tgt = req_parts[1];
        let ver = req_parts[2];
        let valid_method = !m.is_empty() && m.bytes().all(is_http_header_name_char);
        let valid_ver =
            ver.len() == 8 && ver.starts_with("HTTP/1.") && ver.as_bytes()[7].is_ascii_digit();
        let valid_target = tgt.starts_with('/')
            && !tgt.starts_with("//")
            && !tgt.contains('#')
            && !tgt.contains('\\')
            && !tgt.bytes().any(|b| b <= 0x20 || b == 0x7f);
        !(valid_method && valid_ver && valid_target)
    };
    if invalid_req_line {
        let body = b"{\"ok\":false,\"error\":\"bad_request_invalid_request_line\"}\n";
        write_http_response(
            stream,
            "400 Bad Request",
            "application/json; charset=utf-8",
            body,
            false,
        )?;
        return Ok(("/".to_string(), 400));
    }
    let method = req_parts[0];
    let raw_target = req_parts[1];
    let path = raw_target.split('?').next().unwrap_or("/");

    if validate_loopback_request_headers(&req_str).is_err() {
        let body = b"{\"ok\":false,\"error\":\"forbidden\"}\n";
        write_http_response(
            stream,
            "403 Forbidden",
            "application/json; charset=utf-8",
            body,
            method == "HEAD",
        )?;
        return Ok((path.to_string(), 403));
    }

    if method != "GET" && method != "HEAD" {
        let body = b"{\"ok\":false,\"error\":\"method_not_allowed\"}\n";
        write_http_response(
            stream,
            "405 Method Not Allowed",
            "application/json; charset=utf-8",
            body,
            false,
        )?;
        return Ok((path.to_string(), 405));
    }
    let head_only = method == "HEAD";

    match path {
        "/" | "/index.html" => {
            let payload = collect_dashboard_payload(home_override, since_hours, cwd);
            let html = render_dashboard_html(&payload);
            write_http_response(
                stream,
                "200 OK",
                "text/html; charset=utf-8",
                html.as_bytes(),
                head_only,
            )?;
            Ok((path.to_string(), 200))
        }
        "/api/summary" => {
            let payload = collect_dashboard_payload(home_override, since_hours, cwd);
            let body = serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_string());
            write_http_response(
                stream,
                "200 OK",
                "application/json; charset=utf-8",
                body.as_bytes(),
                head_only,
            )?;
            Ok((path.to_string(), 200))
        }
        "/health" => {
            let body = b"{\"ok\":true,\"bind\":\"127.0.0.1\"}\n";
            write_http_response(
                stream,
                "200 OK",
                "application/json; charset=utf-8",
                body,
                head_only,
            )?;
            Ok((path.to_string(), 200))
        }
        "/favicon.ico" => {
            write_http_response(stream, "204 No Content", "image/x-icon", &[], true)?;
            Ok((path.to_string(), 204))
        }
        _ => {
            let body = b"{\"ok\":false,\"error\":\"not_found\"}\n";
            write_http_response(
                stream,
                "404 Not Found",
                "application/json; charset=utf-8",
                body,
                head_only,
            )?;
            Ok((path.to_string(), 404))
        }
    }
}

/// Bind strictly on `127.0.0.1` loopback ONLY. Never binds wildcard interfaces.
pub fn bind_loopback_listener(port: Option<u16>, once: bool) -> std::io::Result<TcpListener> {
    match port {
        Some(p) => TcpListener::bind(("127.0.0.1", p)),
        None if once => TcpListener::bind(("127.0.0.1", 0)),
        None => TcpListener::bind(("127.0.0.1", DEFAULT_FALLBACK_PORT))
            .or_else(|_| TcpListener::bind(("127.0.0.1", 0))),
    }
}

/// Serve up to `max_primary_requests` (or infinite if `None`) on a loopback `TcpListener`.
pub fn serve_requests_on_listener(
    listener: TcpListener,
    max_primary_requests: Option<usize>,
    home_override: Option<&str>,
    since_hours: Option<u64>,
    cwd: &Path,
) -> usize {
    let mut served_primary = 0usize;
    let mut favicon_guard = 0usize;
    for incoming in listener.incoming() {
        let Ok(mut stream) = incoming else {
            continue;
        };
        if let Ok((path, _status)) =
            handle_http_connection(&mut stream, home_override, since_hours, cwd)
        {
            if path == "/favicon.ico" {
                favicon_guard += 1;
                if max_primary_requests.is_some() && favicon_guard >= 4 {
                    break;
                }
                continue;
            }
            served_primary += 1;
            if let Some(limit) = max_primary_requests {
                if served_primary >= limit {
                    break;
                }
            }
        }
    }
    served_primary
}

fn open_loopback_url(url: &str) {
    if !url.starts_with("http://127.0.0.1:") {
        return;
    }
    #[cfg(windows)]
    {
        let _ = std::process::Command::new("cmd")
            .args(["/C", "start", "", url])
            .spawn();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("open").arg(url).spawn();
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = std::process::Command::new("xdg-open").arg(url).spawn();
    }
}

/// Returns true when `ap ui ...` carries web-UI-audit flags intended for `ap probe ui`.
pub fn is_probe_ui_invocation(args: &[String]) -> bool {
    let tail = if args.first().map(String::as_str) == Some("ui") {
        &args[1..]
    } else {
        args
    };
    tail.iter().any(|a| {
        matches!(
            a.as_str(),
            "--start" | "--path" | "--screenshot" | "--url" | "--mobile"
        ) || a.starts_with("--start=")
            || a.starts_with("--path=")
            || a.starts_with("--screenshot=")
            || a.starts_with("--url=")
            || a.starts_with("--mobile=")
    })
}

/// Dispatch `ap ui`: preserves 100% backward compatibility with `ap probe ui`
/// when web-UI-audit flags (`--start`, `--path`, `--screenshot`, `--url`, `--mobile`)
/// are passed; otherwise runs the local zero-telemetry savings & compliance dashboard.
pub fn run_ui_or_probe(args: &[String]) -> i32 {
    if is_probe_ui_invocation(args) {
        let tail = if args.first().map(String::as_str) == Some("ui") {
            &args[1..]
        } else {
            args
        };
        let mut probe_argv = Vec::with_capacity(tail.len() + 2);
        probe_argv.push("probe".to_string());
        probe_argv.push("ui".to_string());
        probe_argv.extend_from_slice(tail);
        return ap_probe::run_cli(&probe_argv);
    }
    run_cli(args)
}

pub fn run_cli(args: &[String]) -> i32 {
    let cli = match DashboardCli::try_parse_from(args) {
        Ok(c) => c,
        Err(e) => {
            let code = if e.use_stderr() { 2 } else { 0 };
            let _ = e.print();
            return code;
        }
    };

    if cli.json {
        let payload = collect_dashboard_payload(cli.home.as_deref(), cli.since_hours, &cli.cwd);
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).unwrap_or_default()
        );
        return 0;
    }

    let listener = match bind_loopback_listener(cli.port, cli.once) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("[ap ui] Failed to bind 127.0.0.1 loopback socket: {e}");
            return 1;
        }
    };
    let assigned_port = match listener.local_addr() {
        Ok(addr) => addr.port(),
        Err(e) => {
            eprintln!("[ap ui] Failed to read local loopback address: {e}");
            return 1;
        }
    };
    let url = format!("http://127.0.0.1:{assigned_port}/");
    println!("[ap ui] Listening on {url} (127.0.0.1 loopback only, zero telemetry)");
    println!("[ap ui] JSON API: {url}api/summary | Press Ctrl+C to stop");
    let _ = std::io::stdout().flush();

    if cli.open {
        open_loopback_url(&url);
    }

    let limit = cli.once.then_some(1);
    serve_requests_on_listener(
        listener,
        limit,
        cli.home.as_deref(),
        cli.since_hours,
        &cli.cwd,
    );
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stats::StatEvent;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn http_get_loopback(port: u16, path: &str) -> (u16, String, String) {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect 127.0.0.1");
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let req =
            format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
        stream.write_all(req.as_bytes()).unwrap();
        stream.flush().unwrap();
        let mut resp = String::new();
        stream.read_to_string(&mut resp).unwrap();
        let (head, body) = resp.split_once("\r\n\r\n").unwrap_or((&resp, ""));
        let status_code = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse::<u16>().ok())
            .unwrap_or(0);
        (status_code, head.to_string(), body.to_string())
    }

    #[test]
    fn loopback_http_serves_html_and_json_200_with_compliance_and_zero_leaks() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let work = tmp.path().join("workspace");
        fs::create_dir_all(home.join(".agent-primitives")).unwrap();
        fs::create_dir_all(work.join(".sieve")).unwrap();
        fs::create_dir_all(work.join("cra-pack")).unwrap();

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let ev = StatEvent {
            sieve_timing: None,
            baseline_bytes: None,
            harness: None,
            model_family: None,
            ts: now,
            kind: "sieve".to_string(),
            raw_bytes: 800_000,
            out_bytes: 80_000,
            win_heals: 3,
            guards: 2,
            note: "curl -H 'X-Api-Key: CANARY_DASH_SECRET_4455' /secret/path/file.rs".to_string(),
            ok: Some(true),
            ms: Some(12),
            err: Some("SECRET_ERR_CANARY_6677".to_string()),
        };
        fs::write(
            home.join(".agent-primitives").join("stats.jsonl"),
            format!("{}\n", serde_json::to_string(&ev).unwrap()),
        )
        .unwrap();

        // Write a local .ap-scan.json + CRA manifest + .sieve archive
        fs::write(
            work.join(".ap-scan.json"),
            serde_json::json!({
                "security_findings": [],
                "cbom_summary": {
                    "total_assets": 4,
                    "broken_crypto": 0,
                    "quantum_vulnerable": 0,
                    "pqc_ready": 2,
                    "readiness_score_pct": 100.0,
                    "readiness_grade": "A"
                }
            })
            .to_string(),
        )
        .unwrap();
        fs::write(
            work.join("cra-pack").join("MANIFEST.sha256"),
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  bom-cyclonedx-1.6.json\n\
             bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb  compliance-report.md\n",
        )
        .unwrap();
        fs::write(work.join(".sieve").join("sample1234.raw"), "raw-log-bytes").unwrap();

        let listener = bind_loopback_listener(Some(0), true).unwrap();
        let addr = listener.local_addr().unwrap();
        assert_eq!(addr.ip().to_string(), "127.0.0.1");
        let port = addr.port();

        let home_s = home.to_string_lossy().to_string();
        let work_c = work.clone();
        let srv = std::thread::spawn(move || {
            serve_requests_on_listener(listener, Some(3), Some(&home_s), Some(24), &work_c)
        });

        // 1. GET / -> 200 OK dark-theme HTML
        let (st_html, hdr_html, body_html) = http_get_loopback(port, "/");
        assert_eq!(st_html, 200);
        assert!(hdr_html.contains("Content-Type: text/html; charset=utf-8"));
        assert!(hdr_html.contains("Content-Security-Policy:"));
        assert!(hdr_html.contains("X-Frame-Options: DENY"));
        assert!(body_html.starts_with("<!DOCTYPE html>"));
        assert!(body_html.contains("127.0.0.1 Loopback Only"));
        assert!(body_html.contains("Gemini"));
        assert!(body_html.contains("Claude"));
        assert!(body_html.contains("GPT"));
        assert!(body_html.contains("PASS"));
        // Zero external links/CDNs & zero leaked secrets/paths
        assert!(!body_html.contains("https://"));
        assert!(!body_html.contains("CANARY_DASH_SECRET_4455"));
        assert!(!body_html.contains("SECRET_ERR_CANARY_6677"));
        assert!(!body_html.contains(&work.to_string_lossy().to_string()));

        // 2. GET /api/summary -> 200 OK JSON matching DashboardPayload
        let (st_json, hdr_json, body_json) = http_get_loopback(port, "/api/summary");
        assert_eq!(st_json, 200);
        assert!(hdr_json.contains("Content-Type: application/json; charset=utf-8"));
        let parsed: DashboardPayload = serde_json::from_str(&body_json).unwrap();
        assert!(parsed.ok);
        assert_eq!(parsed.bind_policy, "127.0.0.1-loopback-only");
        assert_eq!(parsed.savings.total_calls, 1);
        assert_eq!(parsed.savings.windows_heals, 3);
        assert_eq!(parsed.savings.direct_tokens_saved, 180_000);
        assert_eq!(parsed.savings.retry_tokens_avoided, 10_500);
        assert_eq!(parsed.savings.estimated_total_tokens_saved, 190_500);
        assert!(parsed.savings.estimated_usd_saved.claude_usd > 0.5);
        assert!(parsed.compliance.detected);
        assert_eq!(parsed.compliance.grade, "A");
        assert_eq!(parsed.compliance.verdict, "PASS");
        assert!(parsed.compliance.cra_pack_present);
        assert_eq!(parsed.compliance.cra_manifest_files, 2);
        assert_eq!(parsed.sieve.workspace_archives, 1);
        assert!(!body_json.contains("CANARY_DASH_SECRET_4455"));
        assert!(!body_json.contains("SECRET_ERR_CANARY_6677"));
        assert!(!body_json.contains(&work.to_string_lossy().to_string()));

        // 3. GET /does-not-exist -> 404 Not Found
        let (st_404, _, _) = http_get_loopback(port, "/does-not-exist");
        assert_eq!(st_404, 404);

        let served = srv.join().unwrap();
        assert_eq!(served, 3);
    }

    #[test]
    fn ui_or_probe_router_preserves_probe_ui_flags_and_routes_dashboard_by_default() {
        assert!(is_probe_ui_invocation(&[
            "ui".into(),
            "--start".into(),
            "npm run dev".into()
        ]));
        assert!(is_probe_ui_invocation(&[
            "ui".into(),
            "--path=/login".into()
        ]));
        assert!(is_probe_ui_invocation(&[
            "ui".into(),
            "--screenshot".into(),
            "out.png".into()
        ]));
        assert!(is_probe_ui_invocation(&[
            "ui".into(),
            "--url".into(),
            "http://127.0.0.1:3000".into()
        ]));

        assert!(!is_probe_ui_invocation(&["ui".into()]));
        assert!(!is_probe_ui_invocation(&["ui".into(), "--json".into()]));
        assert!(!is_probe_ui_invocation(&[
            "ui".into(),
            "--port".into(),
            "0".into(),
            "--once".into()
        ]));
        assert!(!is_probe_ui_invocation(&[
            "ui".into(),
            "--since-hours".into(),
            "24".into()
        ]));

        let tmp = tempfile::tempdir().unwrap();
        let rc = run_ui_or_probe(&[
            "ui".into(),
            "--json".into(),
            "--cwd".into(),
            tmp.path().to_string_lossy().to_string(),
            "--home".into(),
            tmp.path().to_string_lossy().to_string(),
        ]);
        assert_eq!(rc, 0);
    }

    #[test]
    fn compliance_receipt_parses_standalone_cyclonedx_cbom() {
        let tmp = tempfile::tempdir().unwrap();
        let cbom = serde_json::json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "metadata": {
                "properties": [
                    {"name": "ap:cbom:total-assets", "value": "3"},
                    {"name": "ap:cbom:broken-crypto", "value": "1"},
                    {"name": "ap:cbom:quantum-vulnerable", "value": "1"},
                    {"name": "ap:cbom:pqc-ready", "value": "1"},
                    {"name": "ap:cbom:readiness-score-pct", "value": "55.0"},
                    {"name": "ap:cbom:readiness-grade", "value": "D"}
                ]
            },
            "components": []
        });
        fs::write(tmp.path().join("cbom.cdx.json"), cbom.to_string()).unwrap();

        let rec = inspect_local_compliance_receipt(tmp.path());
        assert!(rec.detected);
        assert_eq!(rec.source_kind, "cbom-cdx");
        assert_eq!(rec.grade, "D");
        assert_eq!(rec.verdict, "ACTION-REQUIRED");
        assert_eq!(rec.cbom_assets, 3);
        assert_eq!(rec.broken_crypto, 1);
        assert_eq!(rec.readiness_score_pct, Some(55.0));
    }

    fn http_raw_request(port: u16, raw_req: &str) -> (u16, String) {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect 127.0.0.1");
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        stream.write_all(raw_req.as_bytes()).unwrap();
        stream.flush().unwrap();
        let _ = stream.shutdown(std::net::Shutdown::Write);
        let mut raw_resp = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => raw_resp.extend_from_slice(&chunk[..n]),
                Err(e)
                    if e.kind() == std::io::ErrorKind::ConnectionReset && !raw_resp.is_empty() =>
                {
                    break
                }
                Err(e) => panic!("read HTTP response failed: {e}"),
            }
        }
        let resp = String::from_utf8_lossy(&raw_resp).into_owned();
        let (head, body) = resp.split_once("\r\n\r\n").unwrap_or((&resp, ""));
        let status_code = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse::<u16>().ok())
            .unwrap_or(0);
        (status_code, body.to_string())
    }

    #[test]
    fn dns_rebinding_and_cross_site_fetch_requests_are_rejected_with_403_forbidden() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let work = tmp.path().join("work");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&work).unwrap();

        let bad_requests = [
            // 1. DNS-rebound non-loopback Host header
            "GET /api/summary HTTP/1.1\r\nHost: attacker.example:7788\r\nConnection: close\r\n\r\n",
            // 2. Subdomain `.localhost` bypass attempt
            "GET /api/summary HTTP/1.1\r\nHost: evil.localhost:7788\r\nConnection: close\r\n\r\n",
            // 3. Missing Host header
            "GET /api/summary HTTP/1.1\r\nConnection: close\r\n\r\n",
            // 4. Duplicate Host header smuggling
            "GET /api/summary HTTP/1.1\r\nHost: 127.0.0.1:7788\r\nHost: attacker.example\r\nConnection: close\r\n\r\n",
            // 5. Non-loopback Origin header
            "GET /api/summary HTTP/1.1\r\nHost: 127.0.0.1:7788\r\nOrigin: https://attacker.example\r\nConnection: close\r\n\r\n",
            // 6. Null Origin (sandboxed iframe / data: URI CSRF)
            "GET /api/summary HTTP/1.1\r\nHost: 127.0.0.1:7788\r\nOrigin: null\r\nConnection: close\r\n\r\n",
            // 7. Sec-Fetch-Site: cross-site
            "GET /api/summary HTTP/1.1\r\nHost: 127.0.0.1:7788\r\nSec-Fetch-Site: cross-site\r\nConnection: close\r\n\r\n",
        ];

        let total_reqs = bad_requests.len() + 2;
        let listener = bind_loopback_listener(Some(0), true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let home_s = home.to_string_lossy().to_string();
        let work_c = work.clone();
        let srv = std::thread::spawn(move || {
            serve_requests_on_listener(listener, Some(total_reqs), Some(&home_s), Some(24), &work_c)
        });

        for raw in bad_requests {
            let (code, body) = http_raw_request(port, raw);
            assert_eq!(code, 403, "expected 403 Forbidden for:\n{raw}");
            assert!(!body.contains("savings"), "403 must not leak summary body");
        }

        // Legitimate loopback `localhost:<port>` + loopback `Origin` + `Sec-Fetch-Site: same-origin` -> 200 OK
        let ok_localhost = format!(
            "GET /api/summary HTTP/1.1\r\nHost: localhost:{port}\r\nOrigin: http://localhost:{port}\r\nSec-Fetch-Site: same-origin\r\nConnection: close\r\n\r\n"
        );
        let (code_ok1, body_ok1) = http_raw_request(port, &ok_localhost);
        assert_eq!(code_ok1, 200);
        assert!(body_ok1.contains("\"audit_chain\""));

        // Legitimate loopback `127.0.0.1` without port + `Sec-Fetch-Site: none` -> 200 OK
        let ok_ip = "GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nSec-Fetch-Site: none\r\nConnection: close\r\n\r\n";
        let (code_ok2, _) = http_raw_request(port, ok_ip);
        assert_eq!(code_ok2, 200);

        let served = srv.join().unwrap();
        assert_eq!(served, total_reqs);
    }

    #[test]
    fn blake3_audit_chain_verifies_across_all_scopes_detects_tamper_and_wires_html_refresh() {
        use ap_guard::audit_chain::{build_chain_jsonl, AuditChainDraft, AUDIT_CHAIN_FILENAME};

        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let work = tmp.path().join("work");
        fs::create_dir_all(home.join(".ap")).unwrap();
        fs::create_dir_all(&work).unwrap();
        let home_s = home.to_string_lossy().to_string();

        // 0. Absent chain -> detected=false, HTML #m-chain shows Not Present + refresh JS className fix
        let payload_absent = collect_dashboard_payload(Some(&home_s), None, &work);
        assert!(!payload_absent.audit_chain.detected);
        assert_eq!(payload_absent.audit_chain.source_scope, "none");
        assert_eq!(payload_absent.audit_chain.valid, None);
        let html_absent = render_dashboard_html(&payload_absent);
        assert!(html_absent.contains("id=\"m-chain\">Not Present</span>"));
        assert!(html_absent.contains("gEl.className = \"grade-badge \" + gc;"));
        assert!(html_absent.contains("document.getElementById(\"m-chain\")"));

        let valid_chain = build_chain_jsonl(&[
            AuditChainDraft {
                ts_utc: "2026-12-10T01:00:00Z".to_string(),
                event: "cra_pack_artifact".to_string(),
                target: "bom-cyclonedx-1.6.json".to_string(),
                grade: "A".to_string(),
                digest_sha256: "11".repeat(32),
            },
            AuditChainDraft {
                ts_utc: "2026-12-10T01:00:01Z".to_string(),
                event: "cra_pack_summary".to_string(),
                target: "compliance-report.md".to_string(),
                grade: "A".to_string(),
                digest_sha256: "22".repeat(32),
            },
        ])
        .unwrap();

        // 1. `~/.ap/audit.chain.jsonl` -> scope = "global"
        let global_chain = home.join(".ap").join(AUDIT_CHAIN_FILENAME);
        fs::write(&global_chain, &valid_chain).unwrap();
        let st_global = inspect_local_audit_chain(Some(&home_s), &work);
        assert!(st_global.detected);
        assert_eq!(st_global.source_scope, "global");
        assert_eq!(st_global.valid, Some(true));
        assert_eq!(st_global.entry_count, 2);
        assert_eq!(st_global.head_hash.as_deref().unwrap().len(), 64);

        // 2. `cwd/audit.chain.jsonl` overrides global -> scope = "workspace"
        let ws_chain = work.join(AUDIT_CHAIN_FILENAME);
        fs::write(&ws_chain, &valid_chain).unwrap();
        let st_ws = inspect_local_audit_chain(Some(&home_s), &work);
        assert_eq!(st_ws.source_scope, "workspace");
        assert_eq!(st_ws.valid, Some(true));

        // 3. `ap-cra-pack/`, `eu-cra-pack/`, `cra-pack/` override workspace -> scope = "cra-pack"
        for pack_dir_name in ["ap-cra-pack", "eu-cra-pack", "cra-pack"] {
            let pdir = work.join(pack_dir_name);
            fs::create_dir_all(&pdir).unwrap();
            fs::write(pdir.join(AUDIT_CHAIN_FILENAME), &valid_chain).unwrap();
            let st_pack = inspect_local_audit_chain(Some(&home_s), &work);
            assert_eq!(st_pack.source_scope, "cra-pack");
            assert_eq!(st_pack.valid, Some(true));
            assert_eq!(st_pack.entry_count, 2);
        }

        let payload_ok = collect_dashboard_payload(Some(&home_s), None, &work);
        let html_ok = render_dashboard_html(&payload_ok);
        assert!(html_ok.contains(
            "id=\"m-chain\" style=\"color:var(--green);font-weight:600;\">VERIFIED</span>"
        ));
        assert!(html_ok.contains("2 entries"));

        // 4. Tamper line 2 grade ("A" -> "F") in highest-priority `cra-pack/audit.chain.jsonl`
        let tampered = valid_chain.replacen(
            "\"target\":\"compliance-report.md\",\"grade\":\"A\"",
            "\"target\":\"compliance-report.md\",\"grade\":\"F\"",
            1,
        );
        fs::write(work.join("cra-pack").join(AUDIT_CHAIN_FILENAME), &tampered).unwrap();
        let payload_bad = collect_dashboard_payload(Some(&home_s), None, &work);
        assert!(payload_bad.audit_chain.detected);
        assert_eq!(payload_bad.audit_chain.source_scope, "cra-pack");
        assert_eq!(payload_bad.audit_chain.valid, Some(false));
        assert_eq!(payload_bad.audit_chain.entry_count, 0);
        assert_eq!(payload_bad.audit_chain.head_hash, None);
        assert_eq!(
            payload_bad.audit_chain.error_kind.as_deref(),
            Some("HASH-MISMATCH")
        );
        assert_eq!(payload_bad.audit_chain.tamper_line, Some(2));
        assert_eq!(payload_bad.audit_chain.tamper_seq, Some(2));

        let json_bad = serde_json::to_string(&payload_bad).unwrap();
        let html_bad = render_dashboard_html(&payload_bad);
        assert!(html_bad.contains("TAMPERED (HASH-MISMATCH @ line 2, seq 2)"));
        // Strict zero-PII: neither JSON nor HTML may leak workspace or home filesystem paths
        assert!(!json_bad.contains(&work.to_string_lossy().to_string()));
        assert!(!json_bad.contains(&home_s));
        assert!(!html_bad.contains(&work.to_string_lossy().to_string()));
        assert!(!html_bad.contains(&home_s));
    }

    #[test]
    fn c85_p1_rejects_oversized_or_incomplete_http_headers_without_routing() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let work = tmp.path().join("work");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&work).unwrap();

        let listener = bind_loopback_listener(Some(0), true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let home_s = home.to_string_lossy().to_string();
        let work_c = work.clone();
        let srv = std::thread::spawn(move || {
            serve_requests_on_listener(listener, Some(7), Some(&home_s), Some(24), &work_c)
        });

        // 1. Oversized headers (> MAX_HTTP_REQ_BYTES without terminator) even with valid Host prefix -> 431
        let pad = "X-Pad: ".to_string() + &"a".repeat(MAX_HTTP_REQ_BYTES) + "\r\n";
        let oversized = format!(
            "GET /api/summary HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{pad}Host: evil.example\r\n\r\n"
        );
        let (code_431, body_431) = http_raw_request(port, &oversized);
        assert_eq!(code_431, 431, "oversized headers must return 431");
        assert!(body_431.contains("request_header_fields_too_large"));
        assert!(!body_431.contains("audit_chain"));

        // 2. Incomplete request without header terminator (EOF via shutdown) -> 400
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s.write_all(b"GET /api/summary HTTP/1.1\r\nHost: 127.0.0.1\r\n")
            .unwrap();
        s.flush().unwrap();
        let _ = s.shutdown(std::net::Shutdown::Write);
        let mut resp_400 = String::new();
        s.read_to_string(&mut resp_400).unwrap();
        assert!(
            resp_400.starts_with("HTTP/1.1 400 Bad Request"),
            "incomplete headers must return 400, got: {resp_400}"
        );

        // 3. Malformed / whitespace-prefixed Host header line -> 403
        let malformed = format!(
            "GET /api/summary HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n Host: evil.example\r\n\r\n"
        );
        let (code_403, _) = http_raw_request(port, &malformed);
        assert_eq!(code_403, 403);

        // 4..7. Strict 3-part origin-form request-line rejections -> 400
        for bad_req_line in [
            format!("GET http://127.0.0.1:{port}/api/summary HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"),
            format!("GET /api/summary#frag HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"),
            format!("GET /api/summary HTTP/1.1 extra\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"),
            format!("GET /api/\x01summary HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"),
        ] {
            let (code, body) = http_raw_request(port, &bad_req_line);
            assert_eq!(code, 400, "invalid request line must return 400: {bad_req_line}");
            assert!(body.contains("bad_request_invalid_request_line"), "{body}");
        }

        assert_eq!(srv.join().unwrap(), 7);
    }
}
