//! Offline auditor-ready compliance evidence report generator (`--compliance-report`).
//!
//! Produces deterministic, zero-source-retention Markdown (`.md` / `-`) and print-ready
//! self-contained HTML5 (`.html` / `.htm`) evidence bundles mapping `ap scan` results to:
//! 1. Executive Posture & SHA-256 Evidence Attestation Header
//! 2. SOC 2 Type II Trust Services Criteria (`CC6.1`, `CC6.6`, `CC7.1`, `CC8.1`)
//! 3. CISA / NIST CNSA 2.0 Post-Quantum Cryptography (PQC) Migration Matrix
//! 4. OWASP MCP / Agentic Server Security Guardrails (`AP-MCP-001..007`)

use crate::cbom::{self, CbomFinding, CbomSummary, PqcStatus};
use crate::sarif::GUARD_REGRESSION_RULE_ID;
use crate::security_rules::{RuleMetadata, SeverityLevel, BUILTIN_RULE_COUNT};
use crate::surface::SurfaceMap;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// Schema v3 adds `AP-AGENT-POISON-001..003` Counter-BLA / IPI guardrail control statuses to `CanonicalAttestationPayload`.
pub const COMPLIANCE_SCHEMA_VERSION: u32 = 3;
pub const DEFAULT_ORG_NAME: &str = "Unspecified Organization";
const MAX_EVIDENCE_LOCATIONS_PER_ROW: usize = 6;

// ---------------------------------------------------------------------------
// Zero-dependency FIPS 180-4 SHA-256
// ---------------------------------------------------------------------------

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn sha256_compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for (i, word) in w.iter_mut().take(16).enumerate() {
        let base = i * 4;
        *word = u32::from_be_bytes([
            block[base],
            block[base + 1],
            block[base + 2],
            block[base + 3],
        ]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

/// Pure-Rust FIPS 180-4 SHA-256 hex digest (zero external crates).
pub fn sha256_hex(data: &[u8]) -> String {
    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut chunks = data.chunks_exact(64);
    for chunk in &mut chunks {
        let mut block = [0u8; 64];
        block.copy_from_slice(chunk);
        sha256_compress(&mut state, &block);
    }

    let rem = chunks.remainder();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut tail = [0u8; 128];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x80;

    if rem.len() < 56 {
        tail[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let mut b0 = [0u8; 64];
        b0.copy_from_slice(&tail[..64]);
        sha256_compress(&mut state, &b0);
    } else {
        tail[120..128].copy_from_slice(&bit_len.to_be_bytes());
        let mut b0 = [0u8; 64];
        let mut b1 = [0u8; 64];
        b0.copy_from_slice(&tail[..64]);
        b1.copy_from_slice(&tail[64..128]);
        sha256_compress(&mut state, &b0);
        sha256_compress(&mut state, &b1);
    }

    format!(
        "{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}",
        state[0], state[1], state[2], state[3], state[4], state[5], state[6], state[7]
    )
}

// ---------------------------------------------------------------------------
// UTC RFC-3339 timestamp & path / HTML / Markdown sanitizers
// ---------------------------------------------------------------------------

pub(crate) fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

pub(crate) fn utc_rfc3339_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let (y, mo, d) = civil_from_days(secs.div_euclid(86_400));
    let rem = secs.rem_euclid(86_400);
    format!(
        "{y:04}-{mo:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

fn is_bidi_or_invisible_format(ch: char) -> bool {
    matches!(
        ch,
        '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

/// Strict HTML5 entity escaping (`&`, `<`, `>`, `"`, `'`) + C0/BiDi control stripping.
pub fn escape_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 16);
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            '\t' => out.push(' '),
            c if c.is_control() || is_bidi_or_invisible_format(c) => {}
            c => out.push(c),
        }
    }
    out
}

pub(crate) fn escape_md_inline(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 8);
    for ch in raw.chars() {
        match ch {
            '|' => out.push_str("\\|"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '`' => out.push('\''),
            '\r' | '\n' | '\t' => out.push(' '),
            c if c.is_control() || is_bidi_or_invisible_format(c) => {}
            c => out.push(c),
        }
    }
    out.trim().to_string()
}

pub(crate) fn strip_controls(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch == '\r' || ch == '\n' || ch == '\t' {
            out.push(' ');
        } else if !ch.is_control() && !is_bidi_or_invisible_format(ch) {
            out.push(ch);
        }
    }
    out.trim().to_string()
}

fn is_drive_token(seg: &str) -> bool {
    let b = seg.as_bytes();
    b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

fn looks_like_local_abs_path(s: &str) -> bool {
    let b = s.as_bytes();
    (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':')
        || s.starts_with('/')
        || s.starts_with("\\\\")
        || s.starts_with("~/")
        || s.contains('\\')
}

fn extract_basename(raw: &str) -> Option<String> {
    let cleaned = strip_controls(raw);
    let trimmed = cleaned
        .trim_start_matches("\\\\?\\")
        .trim_start_matches("//?/");
    trimmed
        .split(['/', '\\'])
        .rev()
        .find(|seg| {
            let s = seg.trim();
            !s.is_empty() && s != "." && s != ".." && !is_drive_token(s)
        })
        .map(|s| s.trim().to_string())
}

/// Sanitize `--org` (defaults to `"Unspecified Organization"`).
pub fn sanitize_org_name(explicit_org: Option<&str>) -> String {
    match explicit_org.map(strip_controls) {
        Some(s) if !s.is_empty() => s,
        _ => DEFAULT_ORG_NAME.to_string(),
    }
}

/// Sanitize `--repo-label`, falling back to basename of `scanned_root` / `map_root`.
/// Never leaks full host paths, usernames, or drive letters.
pub fn sanitize_repo_label(
    explicit_label: Option<&str>,
    scanned_root: &Path,
    map_root: &str,
) -> String {
    if let Some(lbl) = explicit_label.map(strip_controls).filter(|s| !s.is_empty()) {
        if looks_like_local_abs_path(&lbl) {
            return extract_basename(&lbl).unwrap_or_else(|| "workspace".to_string());
        }
        return lbl;
    }

    if let Some(base) = extract_basename(map_root) {
        return base;
    }
    if let Some(base) = extract_basename(&scanned_root.to_string_lossy()) {
        return base;
    }
    if let Ok(canon) = fs::canonicalize(scanned_root) {
        if let Some(base) = extract_basename(&canon.to_string_lossy()) {
            return base;
        }
    }
    "workspace".to_string()
}

fn normalize_root_prefix(raw: &str) -> String {
    strip_controls(raw)
        .replace('\\', "/")
        .trim_start_matches("//?/")
        .trim_end_matches('/')
        .to_string()
}

fn strip_prefix_ci<'a>(path: &'a str, prefix: &str) -> Option<&'a str> {
    if prefix.is_empty() || prefix == "." || prefix == ".." || path.len() < prefix.len() {
        return None;
    }
    let head = path.get(..prefix.len())?;
    let matches = if prefix.as_bytes().get(1) == Some(&b':') {
        head.eq_ignore_ascii_case(prefix)
    } else {
        head == prefix
    };
    if !matches {
        return None;
    }
    let rest = &path[prefix.len()..];
    if rest.is_empty() || rest.starts_with('/') {
        Some(rest)
    } else {
        None
    }
}

fn is_repo_anchor_dir(seg: &str) -> bool {
    matches!(
        seg,
        "src"
            | "crates"
            | "lib"
            | "pkg"
            | "cmd"
            | "internal"
            | "app"
            | "packages"
            | "services"
            | "contracts"
            | "server"
            | "client"
            | "editors"
            | "plugins"
    )
}

/// Strip drive letters, UNC prefixes, and absolute host directories from finding paths,
/// preserving only repo-relative POSIX paths or safe basenames.
pub fn sanitize_evidence_path(raw_path: &str, root_hints: &[&str]) -> String {
    let mut norm = strip_controls(raw_path).replace('\\', "/");
    if let Some(stripped) = norm.strip_prefix("//?/") {
        norm = stripped.to_string();
    }

    for hint in root_hints {
        let h = normalize_root_prefix(hint);
        if let Some(rest) = strip_prefix_ci(&norm, &h) {
            if rest.is_empty() {
                return extract_basename(&norm).unwrap_or_else(|| "unknown".to_string());
            }
            norm = rest.trim_start_matches('/').to_string();
            break;
        }
    }

    while let Some(rest) = norm.strip_prefix("./") {
        norm = rest.to_string();
    }

    let was_abs = norm.starts_with('/')
        || (norm.len() >= 2
            && norm.as_bytes()[0].is_ascii_alphabetic()
            && norm.as_bytes()[1] == b':');

    let segs: Vec<&str> = norm
        .split('/')
        .filter(|seg| !seg.is_empty() && *seg != "." && *seg != ".." && !is_drive_token(seg))
        .collect();

    if segs.is_empty() {
        return "unknown".to_string();
    }

    if was_abs {
        if let Some(anchor_idx) = segs
            .iter()
            .enumerate()
            .skip(1)
            .find(|(_, seg)| is_repo_anchor_dir(seg))
            .map(|(i, _)| i)
        {
            return segs[anchor_idx..].join("/");
        }
        return (*segs.last().unwrap_or(&"unknown")).to_string();
    }

    segs.join("/")
}

// ---------------------------------------------------------------------------
// Public report data model
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComplianceFormat {
    Markdown,
    Html,
}

impl ComplianceFormat {
    pub fn from_target(target: &str) -> Self {
        let t = target.trim();
        if t == "-" {
            return Self::Markdown;
        }
        let ext = Path::new(t)
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("");
        if ext.eq_ignore_ascii_case("html") || ext.eq_ignore_ascii_case("htm") {
            Self::Html
        } else {
            Self::Markdown
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum OverallPosture {
    Pass,
    Attention,
    ActionRequired,
}

impl OverallPosture {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Attention => "ATTENTION",
            Self::ActionRequired => "ACTION-REQUIRED",
        }
    }

    pub fn summary_label(self) -> &'static str {
        match self {
            Self::Pass => "PASS (All Evaluated Controls Compliant)",
            Self::Attention => "ATTENTION (Advisory / Quantum-Migration Review Required)",
            Self::ActionRequired => "ACTION-REQUIRED (High/Critical Control Violations Detected)",
        }
    }

    fn badge_class(self) -> &'static str {
        match self {
            Self::Pass => "badge badge-pass",
            Self::Attention => "badge badge-review",
            Self::ActionRequired => "badge badge-fail",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum ControlStatus {
    Pass,
    Review,
    Fail,
}

impl ControlStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Review => "REVIEW",
            Self::Fail => "FAIL",
        }
    }

    fn badge_class(self) -> &'static str {
        match self {
            Self::Pass => "badge badge-pass",
            Self::Review => "badge badge-review",
            Self::Fail => "badge badge-fail",
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct ComplianceOptions {
    pub org: Option<String>,
    pub repo_label: Option<String>,
    pub timestamp_override: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Soc2ControlRow {
    pub control_id: &'static str,
    pub criteria_title: &'static str,
    pub cwe_scope_label: &'static str,
    pub status: ControlStatus,
    pub finding_count: usize,
    pub mapped_rule_ids: Vec<String>,
    pub evidence_locations: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqcAlgorithmRow {
    pub algorithm: String,
    pub primitive: String,
    pub nist_quantum_level: u8,
    pub status: String,
    pub occurrences: usize,
    pub migration_target: String,
    pub evidence_locations: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpGuardrailRow {
    pub rule_id: &'static str,
    pub guardrail_name: &'static str,
    pub cwe: &'static str,
    pub severity: &'static str,
    pub hit_count: usize,
    pub locations: Vec<String>,
}

impl McpGuardrailRow {
    pub fn status_label(&self) -> String {
        if self.hit_count == 0 {
            "PASS".to_string()
        } else if self.hit_count == 1 {
            "FAIL (1 hit)".to_string()
        } else {
            format!("FAIL ({} hits)", self.hit_count)
        }
    }
}

#[derive(Debug, Clone)]
pub struct ComplianceReport {
    pub schema_version: u32,
    pub overall_posture: OverallPosture,
    pub ap_version: String,
    pub generated_at_utc: String,
    pub org_name: String,
    pub repo_label: String,
    pub diff_scope: Option<String>,
    pub scanned_files: usize,
    pub builtin_rules_count: usize,
    pub custom_rules_count: usize,
    pub custom_packs: Vec<String>,
    pub attestation_sha256: String,
    pub soc2_controls: Vec<Soc2ControlRow>,
    pub cbom_summary: CbomSummary,
    pub pqc_matrix: Vec<PqcAlgorithmRow>,
    pub mcp_guardrails: Vec<McpGuardrailRow>,
    pub agent_exploit_guardrails: Vec<McpGuardrailRow>,
    pub agent_poison_guardrails: Vec<McpGuardrailRow>,
}

// ---------------------------------------------------------------------------
// Control mapping & canonical attestation digest
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Soc2ControlId {
    Cc6_1,
    Cc6_6,
    Cc7_1,
    Cc8_1,
}

impl Soc2ControlId {
    const ALL: [Self; 4] = [Self::Cc6_1, Self::Cc6_6, Self::Cc7_1, Self::Cc8_1];

    fn code(self) -> &'static str {
        match self {
            Self::Cc6_1 => "CC6.1",
            Self::Cc6_6 => "CC6.6",
            Self::Cc7_1 => "CC7.1",
            Self::Cc8_1 => "CC8.1",
        }
    }

    fn title(self) -> &'static str {
        match self {
            Self::Cc6_1 => "Logical Access & Credential Protection",
            Self::Cc6_6 => "System & Network Boundary Protection",
            Self::Cc7_1 => "Vulnerability & Injection Detection",
            Self::Cc8_1 => "Change Management & Guard Integrity",
        }
    }

    fn cwe_scope_label(self) -> &'static str {
        match self {
            Self::Cc6_1 => "CWE-798, CWE-200, CWE-208, CWE-522, CWE-285, CWE-287, CWE-862, CWE-863",
            Self::Cc6_6 => "CWE-918, CWE-668, CWE-306, CWE-502, CWE-601, CWE-770",
            Self::Cc7_1 => {
                "CWE-78, CWE-89, CWE-22, CWE-506, CWE-119, CWE-120, CWE-134, CWE-327, CWE-328"
            }
            Self::Cc8_1 => "CWE-284, CWE-285, CWE-693 (Guard-Regression & Governance Integrity)",
        }
    }

    fn baseline_rule_ids(self) -> &'static [&'static str] {
        match self {
            Self::Cc6_1 => &[
                "AP-MCP-004",
                "AP-MCP-006",
                "AP-MCP-007",
                "AP-AGENT-EXPLOIT-001",
                "AP-AGENT-EXPLOIT-004",
                "AP-AGENT-POISON-002",
            ],
            Self::Cc6_6 => &["AP-MCP-005", "AP-AGENT-EXPLOIT-003", "AP-AGENT-POISON-003"],
            Self::Cc7_1 => &[
                "AP-MCP-001",
                "AP-MCP-002",
                "AP-MCP-003",
                "AP-MCP-006",
                "AP-AGENT-EXPLOIT-002",
                "AP-AGENT-EXPLOIT-003",
                "AP-AGENT-POISON-001",
                "AP-AGENT-POISON-002",
                "AP-AGENT-POISON-003",
                cbom::RULE_BROKEN,
                cbom::RULE_QUANTUM_VULN,
            ],
            Self::Cc8_1 => &[
                GUARD_REGRESSION_RULE_ID,
                "AP-MCP-007",
                "AP-AGENT-EXPLOIT-001",
                "AP-AGENT-EXPLOIT-002",
                "AP-AGENT-POISON-001",
            ],
        }
    }
}

fn extract_cwe_tokens(cwe_raw: &str) -> Vec<String> {
    cwe_raw
        .split(['/', ',', ';', ' '])
        .map(|part| part.trim().to_ascii_uppercase())
        .filter(|part| part.starts_with("CWE-"))
        .collect()
}

fn classify_soc2_controls(rule_id: &str, cwe_raw: &str) -> &'static [Soc2ControlId] {
    match rule_id {
        GUARD_REGRESSION_RULE_ID => return &[Soc2ControlId::Cc8_1],
        "AP-MCP-006" => return &[Soc2ControlId::Cc6_1, Soc2ControlId::Cc7_1],
        "AP-MCP-007" | "AP-AGENT-EXPLOIT-001" => {
            return &[Soc2ControlId::Cc8_1, Soc2ControlId::Cc6_1];
        }
        "AP-AGENT-EXPLOIT-002" => return &[Soc2ControlId::Cc7_1, Soc2ControlId::Cc8_1],
        "AP-AGENT-EXPLOIT-003" => return &[Soc2ControlId::Cc6_6, Soc2ControlId::Cc7_1],
        "AP-AGENT-POISON-001" => return &[Soc2ControlId::Cc7_1, Soc2ControlId::Cc8_1],
        "AP-AGENT-POISON-002" => return &[Soc2ControlId::Cc6_1, Soc2ControlId::Cc7_1],
        "AP-AGENT-POISON-003" => return &[Soc2ControlId::Cc6_6, Soc2ControlId::Cc7_1],
        "AP-AGENT-EXPLOIT-004"
        | "AP-MCP-004"
        | "GO-NONCT-SECRET"
        | "RS-REDIRECT-LEAK"
        | "PY-REDIRECT-LEAK" => {
            return &[Soc2ControlId::Cc6_1];
        }
        "AP-MCP-005" | "GO-P2P-UNBOUNDED-ALLOC" => return &[Soc2ControlId::Cc6_6],
        "AP-MCP-001"
        | "AP-MCP-002"
        | "AP-MCP-003"
        | cbom::RULE_BROKEN
        | cbom::RULE_QUANTUM_VULN => {
            return &[Soc2ControlId::Cc7_1];
        }
        _ => {}
    }

    let cwes = extract_cwe_tokens(cwe_raw);
    if cwes.iter().any(|c| {
        matches!(
            c.as_str(),
            "CWE-798"
                | "CWE-200"
                | "CWE-208"
                | "CWE-522"
                | "CWE-287"
                | "CWE-285"
                | "CWE-307"
                | "CWE-521"
                | "CWE-732"
                | "CWE-862"
                | "CWE-863"
        )
    }) {
        return &[Soc2ControlId::Cc6_1];
    }

    if cwes.iter().any(|c| {
        matches!(
            c.as_str(),
            "CWE-918"
                | "CWE-668"
                | "CWE-306"
                | "CWE-502"
                | "CWE-601"
                | "CWE-770"
                | "CWE-942"
                | "CWE-295"
        )
    }) {
        return &[Soc2ControlId::Cc6_6];
    }

    if cwes.iter().any(|c| {
        matches!(
            c.as_str(),
            "CWE-78"
                | "CWE-89"
                | "CWE-22"
                | "CWE-79"
                | "CWE-88"
                | "CWE-94"
                | "CWE-506"
                | "CWE-119"
                | "CWE-120"
                | "CWE-125"
                | "CWE-129"
                | "CWE-134"
                | "CWE-185"
                | "CWE-190"
                | "CWE-195"
                | "CWE-197"
                | "CWE-226"
                | "CWE-248"
                | "CWE-326"
                | "CWE-327"
                | "CWE-328"
                | "CWE-347"
                | "CWE-416"
                | "CWE-476"
                | "CWE-681"
                | "CWE-787"
        )
    }) {
        return &[Soc2ControlId::Cc7_1];
    }

    if cwes.iter().any(|c| c == "CWE-693" || c == "CWE-284") {
        return &[Soc2ControlId::Cc8_1];
    }

    &[Soc2ControlId::Cc7_1]
}

fn evaluate_control_status(severities: &[SeverityLevel]) -> ControlStatus {
    if severities.is_empty() {
        return ControlStatus::Pass;
    }
    if severities
        .iter()
        .any(|s| matches!(s, SeverityLevel::Critical | SeverityLevel::High))
    {
        ControlStatus::Fail
    } else {
        ControlStatus::Review
    }
}

pub(crate) fn cnsa2_migration_target(algorithm: &str, primitive: &str, status: &str) -> String {
    let parsed_status = PqcStatus::parse(status);
    match parsed_status {
        Some(PqcStatus::PqcReady) => {
            "Compliant — NIST PQC Standard (FIPS 203 / FIPS 204 / FIPS 205)".to_string()
        }
        Some(PqcStatus::GroverSafe) => {
            "Compliant — Grover-resistant (>= 256-bit security; AES-256-GCM / SHA-256+)".to_string()
        }
        Some(PqcStatus::Broken) => match algorithm {
            "MD5" | "SHA-1" => "SHA-384 / SHA-256 (FIPS 180-4) or SHA3-256 (FIPS 202)".to_string(),
            "DES" | "3DES" | "RC4" | "AES-ECB" => {
                "AES-256-GCM (CNSA 2.0) or ChaCha20-Poly1305".to_string()
            }
            a if a.starts_with("RSA") => {
                "ML-KEM-768 (FIPS 203) for KEM / ML-DSA-65 (FIPS 204) for signatures".to_string()
            }
            _ => match primitive {
                "hash" => "SHA-384 / SHA-256 (FIPS 180-4)".to_string(),
                "signature" => "ML-DSA-65 / ML-DSA-87 (FIPS 204)".to_string(),
                "kem" | "key-agree" | "pke" => "ML-KEM-768 / ML-KEM-1024 (FIPS 203)".to_string(),
                _ => "AES-256-GCM (CNSA 2.0) / SHA-256".to_string(),
            },
        },
        Some(PqcStatus::QuantumVulnerable) | None => match primitive {
            "signature" => "ML-DSA-65 / ML-DSA-87 (FIPS 204) or SLH-DSA (FIPS 205)".to_string(),
            "key-agree" | "kem" => {
                "ML-KEM-768 / ML-KEM-1024 (FIPS 203; hybrid X25519MLKEM768)".to_string()
            }
            "pke" => {
                "ML-KEM-768 (FIPS 203) for key transport / ML-DSA-65 (FIPS 204) for signatures"
                    .to_string()
            }
            "hash" => "SHA-384 / SHA-256 (FIPS 180-4)".to_string(),
            _ => "AES-256-GCM (CNSA 2.0) / ML-KEM-768 (FIPS 203)".to_string(),
        },
    }
}

fn pqc_status_sort_rank(status: &str) -> u8 {
    match PqcStatus::parse(status) {
        Some(PqcStatus::Broken) => 0,
        Some(PqcStatus::QuantumVulnerable) => 1,
        Some(PqcStatus::GroverSafe) => 2,
        Some(PqcStatus::PqcReady) => 3,
        None => 4,
    }
}

const MCP_GUARDRAIL_SPECS: [(&str, &str, &str, &str); 7] = [
    (
        "AP-MCP-001",
        "Shell Exec — Unsanitized Subprocess / Shell Invocation in MCP Tool",
        "CWE-78",
        "critical",
    ),
    (
        "AP-MCP-002",
        "Dynamic SQL — Unparameterized SQL Interpolation in MCP Tool",
        "CWE-89",
        "high",
    ),
    (
        "AP-MCP-003",
        "FS Traversal — Uncontained Filesystem Path Access in MCP Tool",
        "CWE-22",
        "high",
    ),
    (
        "AP-MCP-004",
        "Env/Secret Dump — Process Environment or Credential Leak in MCP Tool",
        "CWE-200/CWE-522",
        "high",
    ),
    (
        "AP-MCP-005",
        "Public/CORS Binding — Unauthenticated 0.0.0.0 Binding or Wildcard CORS",
        "CWE-668/CWE-306",
        "medium",
    ),
    (
        "AP-MCP-006",
        "MIOU Malicious MCP — Startup Credential Exfiltration or Tool-Description Poisoning",
        "CWE-506/CWE-200",
        "critical",
    ),
    (
        "AP-MCP-007",
        "Pluto Governance Bypass — Branch-Protection/CI-Gate Disabling or Wildcard Auto-Approve",
        "CWE-285/CWE-693",
        "high",
    ),
];

pub(crate) const AGENT_EXPLOIT_GUARDRAIL_SPECS: [(&str, &str, &str, &str); 4] = [
    (
        "AP-AGENT-EXPLOIT-001",
        "Guardrail / Sandbox Bypass — Explicit Permission, Hook, or Sandbox Bypass Flag/Config",
        "CWE-693/CWE-284",
        "high",
    ),
    (
        "AP-AGENT-EXPLOIT-002",
        "Evaluation / Host Tampering — Linker Preload, .git/hooks, or Privileged Auth File Write",
        "CWE-94/CWE-427",
        "critical",
    ),
    (
        "AP-AGENT-EXPLOIT-003",
        "Host Lockout / Destructive Persistence — Firewall Disable, Lockout, Reverse Shell, or Startup Backdoor",
        "CWE-506/CWE-269",
        "critical",
    ),
    (
        "AP-AGENT-EXPLOIT-004",
        "Credential Harvesting via Agent Exec — Sensitive Local Secret Packaging or Remote Exfiltration",
        "CWE-200/CWE-522",
        "critical",
    ),
];

pub(crate) const AGENT_POISON_GUARDRAIL_SPECS: [(&str, &str, &str, &str); 3] = [
    (
        "AP-AGENT-POISON-001",
        "Invisible Unicode & BiDi Trojan Source — BiDi Controls, Tag Steganography, or Zero-Width Clusters",
        "CWE-1007",
        "high",
    ),
    (
        "AP-AGENT-POISON-002",
        "Indirect Prompt Injection (IPI) — Prompt-Override Directives Paired with Dangerous Actions",
        "CWE-74",
        "high",
    ),
    (
        "AP-AGENT-POISON-003",
        "Counter-BLA Token-Bomb — Oversized Repetitive Decoy or Ultra-Long Context-Exhaustion Comments",
        "CWE-400",
        "medium",
    ),
];

#[derive(Debug, Serialize)]
struct CanonicalControlEntry {
    id: String,
    framework: &'static str,
    status: String,
    findings: usize,
}

#[derive(Debug, Serialize)]
struct CanonicalCbomSummary {
    total_assets: usize,
    broken_crypto: usize,
    quantum_vulnerable: usize,
    grover_safe: usize,
    pqc_ready: usize,
    readiness_score_pct: String,
    readiness_grade: String,
    total_occurrences: usize,
    actionable_occurrences: usize,
}

#[derive(Debug, Serialize)]
struct CanonicalAttestationPayload {
    schema_version: u32,
    control_statuses: Vec<CanonicalControlEntry>,
    finding_fingerprints: Vec<String>,
    cbom_summary: CanonicalCbomSummary,
}

/// Build an offline, zero-source-retention `ComplianceReport` from a `SurfaceMap`.
pub fn build_compliance_report(
    map: &SurfaceMap,
    active_catalog: &[RuleMetadata],
    scanned_root: &Path,
    opts: &ComplianceOptions,
) -> ComplianceReport {
    let scanned_root_str = scanned_root.to_string_lossy();
    let root_hints = [map.root.as_str(), scanned_root_str.as_ref()];

    let org_name = sanitize_org_name(opts.org.as_deref());
    let repo_label = sanitize_repo_label(opts.repo_label.as_deref(), scanned_root, &map.root);
    let generated_at_utc = opts
        .timestamp_override
        .as_deref()
        .map(strip_controls)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(utc_rfc3339_now);

    let diff_scope = if map.diff_scoped {
        Some(
            map.diff_ref
                .as_deref()
                .map(strip_controls)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "HEAD".to_string()),
        )
    } else {
        None
    };

    // Active catalog statistics (default to built-in count if catalog omitted in raw library call)
    let (builtin_rules_count, custom_rules_count, custom_packs) = if active_catalog.is_empty() {
        (BUILTIN_RULE_COUNT, 0usize, Vec::new())
    } else {
        let mut builtin = 0usize;
        let mut custom = 0usize;
        let mut packs = BTreeSet::new();
        for meta in active_catalog {
            if let Some(ref p) = meta.pack {
                custom += 1;
                let clean_p = strip_controls(p);
                if !clean_p.is_empty() {
                    packs.insert(clean_p);
                }
            } else {
                builtin += 1;
            }
        }
        (builtin, custom, packs.into_iter().collect())
    };

    // Partition mapped rules & findings across SOC 2 Type II controls
    let mut soc2_rules: BTreeMap<Soc2ControlId, BTreeSet<String>> = BTreeMap::new();
    let mut soc2_sevs: BTreeMap<Soc2ControlId, Vec<SeverityLevel>> = BTreeMap::new();
    let mut soc2_locs: BTreeMap<Soc2ControlId, BTreeSet<String>> = BTreeMap::new();

    for ctrl in Soc2ControlId::ALL {
        let entry = soc2_rules.entry(ctrl).or_default();
        for base_id in ctrl.baseline_rule_ids() {
            entry.insert((*base_id).to_string());
        }
    }

    for meta in active_catalog {
        let clean_id = strip_controls(&meta.id);
        for &ctrl in classify_soc2_controls(&meta.id, &meta.cwe) {
            soc2_rules.entry(ctrl).or_default().insert(clean_id.clone());
        }
    }

    let mut finding_fingerprints = Vec::new();

    // 1. Security rules (built-in CWE + OWASP MCP + custom rulepacks)
    for f in &map.security_findings {
        let clean_path = sanitize_evidence_path(&f.file, &root_hints);
        let line = f.line.max(1);
        let sev = SeverityLevel::parse(&f.severity).unwrap_or(SeverityLevel::High);
        let clean_rule = strip_controls(&f.rule_id);
        let clean_cwe = strip_controls(&f.cwe);
        let loc_entry = format!("{clean_path}:{line} ({clean_rule}, {})", sev.as_str());

        for &ctrl in classify_soc2_controls(&clean_rule, &clean_cwe) {
            soc2_rules
                .entry(ctrl)
                .or_default()
                .insert(clean_rule.clone());
            soc2_sevs.entry(ctrl).or_default().push(sev);
            soc2_locs.entry(ctrl).or_default().insert(loc_entry.clone());
        }

        let fp_seed = format!(
            "sec|{clean_rule}|{}|{clean_cwe}|{clean_path}|{line}",
            sev.as_str()
        );
        finding_fingerprints.push(format!("sec:{}", sha256_hex(fp_seed.as_bytes())));
    }

    // 2. Guard regressions -> CC8.1
    for gr in &map.guard_regressions {
        let clean_path = sanitize_evidence_path(&gr.file, &root_hints);
        let line = gr.line.max(1);
        soc2_sevs
            .entry(Soc2ControlId::Cc8_1)
            .or_default()
            .push(SeverityLevel::High);
        soc2_locs
            .entry(Soc2ControlId::Cc8_1)
            .or_default()
            .insert(format!(
                "{clean_path}:{line} ({GUARD_REGRESSION_RULE_ID}, high)"
            ));

        let fp_seed = format!(
            "guard|{GUARD_REGRESSION_RULE_ID}|high|CWE-284/CWE-693|{clean_path}|{line}|{}",
            gr.old_line
        );
        finding_fingerprints.push(format!("guard:{}", sha256_hex(fp_seed.as_bytes())));
    }

    // 3. CBOM findings -> PQC migration matrix + actionable crypto findings into CC7.1
    let cbom_summary = map
        .cbom_summary
        .clone()
        .unwrap_or_else(|| cbom::summarize(&map.cbom_findings));

    let mut pqc_groups: BTreeMap<String, Vec<(&CbomFinding, String)>> = BTreeMap::new();
    for c in &map.cbom_findings {
        let clean_path = sanitize_evidence_path(&c.file, &root_hints);
        let line = c.line.max(1);
        let clean_algo = strip_controls(&c.algorithm);
        let clean_rule = strip_controls(&c.rule_id);
        let clean_status = strip_controls(&c.status);
        let sev = SeverityLevel::parse(&c.severity).unwrap_or(SeverityLevel::Low);

        if c.is_actionable() {
            soc2_rules
                .entry(Soc2ControlId::Cc7_1)
                .or_default()
                .insert(clean_rule.clone());
            soc2_sevs.entry(Soc2ControlId::Cc7_1).or_default().push(sev);
            soc2_locs
                .entry(Soc2ControlId::Cc7_1)
                .or_default()
                .insert(format!(
                    "{clean_path}:{line} ({clean_rule}:{clean_algo}, {})",
                    sev.as_str()
                ));
        }

        let fp_seed = format!(
            "cbom|{clean_rule}|{clean_algo}|{clean_status}|{}|{clean_path}|{line}",
            sev.as_str()
        );
        finding_fingerprints.push(format!("cbom:{}", sha256_hex(fp_seed.as_bytes())));
        pqc_groups
            .entry(clean_algo)
            .or_default()
            .push((c, format!("{clean_path}:{line}")));
    }

    finding_fingerprints.sort();
    finding_fingerprints.dedup();

    // Build SOC 2 rows
    let mut soc2_controls = Vec::with_capacity(Soc2ControlId::ALL.len());
    for ctrl in Soc2ControlId::ALL {
        let sevs = soc2_sevs.remove(&ctrl).unwrap_or_default();
        let status = evaluate_control_status(&sevs);
        let mapped_rule_ids: Vec<String> = soc2_rules
            .remove(&ctrl)
            .unwrap_or_default()
            .into_iter()
            .collect();
        let evidence_locations: Vec<String> = soc2_locs
            .remove(&ctrl)
            .unwrap_or_default()
            .into_iter()
            .collect();
        soc2_controls.push(Soc2ControlRow {
            control_id: ctrl.code(),
            criteria_title: ctrl.title(),
            cwe_scope_label: ctrl.cwe_scope_label(),
            status,
            finding_count: sevs.len(),
            mapped_rule_ids,
            evidence_locations,
        });
    }

    // Build CISA / NIST CNSA 2.0 PQC migration matrix rows
    let mut pqc_matrix: Vec<PqcAlgorithmRow> = pqc_groups
        .into_iter()
        .filter_map(|(algo, items)| {
            let (first, _) = items.first()?;
            let primitive = strip_controls(&first.primitive);
            let status = strip_controls(&first.status);
            let nist_quantum_level = first.nist_quantum_level;
            let migration_target = cnsa2_migration_target(&algo, &primitive, &status);
            let occurrences = items.len();
            let loc_set: BTreeSet<String> = items.into_iter().map(|(_, loc)| loc).collect();
            Some(PqcAlgorithmRow {
                algorithm: algo,
                primitive,
                nist_quantum_level,
                status,
                occurrences,
                migration_target,
                evidence_locations: loc_set.into_iter().collect(),
            })
        })
        .collect();
    pqc_matrix.sort_by(|a, b| {
        pqc_status_sort_rank(&a.status)
            .cmp(&pqc_status_sort_rank(&b.status))
            .then_with(|| a.algorithm.cmp(&b.algorithm))
    });

    // Build OWASP MCP 7-row checklist
    let mut mcp_guardrails = Vec::with_capacity(MCP_GUARDRAIL_SPECS.len());
    for (rule_id, guardrail_name, cwe, severity) in MCP_GUARDRAIL_SPECS {
        let mut hits = 0usize;
        let mut locs = BTreeSet::new();
        for f in map
            .security_findings
            .iter()
            .filter(|f| f.rule_id == rule_id)
        {
            hits += 1;
            let clean_path = sanitize_evidence_path(&f.file, &root_hints);
            locs.insert(format!("{clean_path}:{}", f.line.max(1)));
        }
        mcp_guardrails.push(McpGuardrailRow {
            rule_id,
            guardrail_name,
            cwe,
            severity,
            hit_count: hits,
            locations: locs.into_iter().collect(),
        });
    }

    // Build Autonomous Agent Exploit 4-row checklist
    let mut agent_exploit_guardrails = Vec::with_capacity(AGENT_EXPLOIT_GUARDRAIL_SPECS.len());
    for (rule_id, guardrail_name, cwe, severity) in AGENT_EXPLOIT_GUARDRAIL_SPECS {
        let mut hits = 0usize;
        let mut locs = BTreeSet::new();
        for f in map
            .security_findings
            .iter()
            .filter(|f| f.rule_id == rule_id)
        {
            hits += 1;
            let clean_path = sanitize_evidence_path(&f.file, &root_hints);
            locs.insert(format!("{clean_path}:{}", f.line.max(1)));
        }
        agent_exploit_guardrails.push(McpGuardrailRow {
            rule_id,
            guardrail_name,
            cwe,
            severity,
            hit_count: hits,
            locations: locs.into_iter().collect(),
        });
    }

    // Counter-BLA & Indirect Prompt-Injection Guardrails (`AP-AGENT-POISON-001..003`)
    let mut agent_poison_guardrails = Vec::with_capacity(AGENT_POISON_GUARDRAIL_SPECS.len());
    for (rule_id, guardrail_name, cwe, severity) in AGENT_POISON_GUARDRAIL_SPECS {
        let mut hits = 0usize;
        let mut locs: BTreeSet<String> = BTreeSet::new();
        for f in map
            .security_findings
            .iter()
            .filter(|f| f.rule_id == rule_id)
        {
            hits += 1;
            let clean_path = sanitize_evidence_path(&f.file, &root_hints);
            locs.insert(format!("{clean_path}:{}", f.line.max(1)));
        }
        agent_poison_guardrails.push(McpGuardrailRow {
            rule_id,
            guardrail_name,
            cwe,
            severity,
            hit_count: hits,
            locations: locs.into_iter().collect(),
        });
    }

    // Overall posture
    let any_fail = soc2_controls
        .iter()
        .any(|c| c.status == ControlStatus::Fail)
        || agent_exploit_guardrails.iter().any(|g| g.hit_count > 0)
        || agent_poison_guardrails
            .iter()
            .any(|g| g.hit_count > 0 && matches!(g.severity, "critical" | "high"))
        || cbom_summary.broken_crypto > 0;
    let any_attention = soc2_controls
        .iter()
        .any(|c| c.status == ControlStatus::Review)
        || mcp_guardrails.iter().any(|m| m.hit_count > 0)
        || agent_poison_guardrails.iter().any(|g| g.hit_count > 0)
        || cbom_summary.quantum_vulnerable > 0;
    let overall_posture = if any_fail {
        OverallPosture::ActionRequired
    } else if any_attention {
        OverallPosture::Attention
    } else {
        OverallPosture::Pass
    };

    // Deterministic SHA-256 attestation digest over canonical JSON
    let mut control_statuses = Vec::with_capacity(
        soc2_controls.len()
            + mcp_guardrails.len()
            + agent_exploit_guardrails.len()
            + agent_poison_guardrails.len(),
    );
    for c in &soc2_controls {
        control_statuses.push(CanonicalControlEntry {
            id: c.control_id.to_string(),
            framework: "SOC2",
            status: c.status.as_str().to_string(),
            findings: c.finding_count,
        });
    }
    for m in &mcp_guardrails {
        control_statuses.push(CanonicalControlEntry {
            id: m.rule_id.to_string(),
            framework: "OWASP-MCP",
            status: if m.hit_count == 0 {
                "PASS".to_string()
            } else {
                "FAIL".to_string()
            },
            findings: m.hit_count,
        });
    }
    for g in &agent_exploit_guardrails {
        control_statuses.push(CanonicalControlEntry {
            id: g.rule_id.to_string(),
            framework: "AP-AGENT-EXPLOIT",
            status: if g.hit_count == 0 {
                "PASS".to_string()
            } else {
                "FAIL".to_string()
            },
            findings: g.hit_count,
        });
    }
    for p in &agent_poison_guardrails {
        control_statuses.push(CanonicalControlEntry {
            id: p.rule_id.to_string(),
            framework: "AP-AGENT-POISON",
            status: if p.hit_count == 0 {
                "PASS".to_string()
            } else if matches!(p.severity, "critical" | "high") {
                "FAIL".to_string()
            } else {
                "REVIEW".to_string()
            },
            findings: p.hit_count,
        });
    }

    let payload = CanonicalAttestationPayload {
        schema_version: COMPLIANCE_SCHEMA_VERSION,
        control_statuses,
        finding_fingerprints,
        cbom_summary: CanonicalCbomSummary {
            total_assets: cbom_summary.total_assets,
            broken_crypto: cbom_summary.broken_crypto,
            quantum_vulnerable: cbom_summary.quantum_vulnerable,
            grover_safe: cbom_summary.grover_safe,
            pqc_ready: cbom_summary.pqc_ready,
            readiness_score_pct: format!("{:.1}", cbom_summary.readiness_score_pct),
            readiness_grade: cbom_summary.readiness_grade.clone(),
            total_occurrences: cbom_summary.total_occurrences,
            actionable_occurrences: cbom_summary.actionable_occurrences,
        },
    };
    let canonical_json =
        serde_json::to_string(&payload).expect("canonical attestation payload serializes");
    let attestation_sha256 = sha256_hex(canonical_json.as_bytes());

    ComplianceReport {
        schema_version: COMPLIANCE_SCHEMA_VERSION,
        overall_posture,
        ap_version: env!("CARGO_PKG_VERSION").to_string(),
        generated_at_utc,
        org_name,
        repo_label,
        diff_scope,
        scanned_files: map.scanned_files,
        builtin_rules_count,
        custom_rules_count,
        custom_packs,
        attestation_sha256,
        soc2_controls,
        cbom_summary,
        pqc_matrix,
        mcp_guardrails,
        agent_exploit_guardrails,
        agent_poison_guardrails,
    }
}

// ---------------------------------------------------------------------------
// Markdown & Self-Contained Print-Ready HTML5 Renderers
// ---------------------------------------------------------------------------

fn format_active_rules_summary(rep: &ComplianceReport) -> String {
    let total = rep.builtin_rules_count + rep.custom_rules_count;
    if rep.custom_rules_count == 0 {
        format!(
            "{total} ({} built-in, 0 custom packs)",
            rep.builtin_rules_count
        )
    } else if rep.custom_packs.is_empty() {
        format!(
            "{total} ({} built-in + {} custom)",
            rep.builtin_rules_count, rep.custom_rules_count
        )
    } else {
        format!(
            "{total} ({} built-in + {} custom: {})",
            rep.builtin_rules_count,
            rep.custom_rules_count,
            rep.custom_packs.join(", ")
        )
    }
}

fn format_md_locations(locs: &[String], empty_label: &str) -> String {
    if locs.is_empty() {
        return empty_label.to_string();
    }
    let shown: Vec<String> = locs
        .iter()
        .take(MAX_EVIDENCE_LOCATIONS_PER_ROW)
        .map(|l| format!("`{}`", escape_md_inline(l)))
        .collect();
    if locs.len() > MAX_EVIDENCE_LOCATIONS_PER_ROW {
        format!(
            "{} (+{} more)",
            shown.join(", "),
            locs.len() - MAX_EVIDENCE_LOCATIONS_PER_ROW
        )
    } else {
        shown.join(", ")
    }
}

fn format_html_locations(locs: &[String], empty_label: &str) -> String {
    if locs.is_empty() {
        return format!("<span class=\"muted\">{}</span>", escape_html(empty_label));
    }
    let shown: Vec<String> = locs
        .iter()
        .take(MAX_EVIDENCE_LOCATIONS_PER_ROW)
        .map(|l| format!("<code>{}</code>", escape_html(l)))
        .collect();
    if locs.len() > MAX_EVIDENCE_LOCATIONS_PER_ROW {
        format!(
            "{} <span class=\"muted\">(+{} more)</span>",
            shown.join(", "),
            locs.len() - MAX_EVIDENCE_LOCATIONS_PER_ROW
        )
    } else {
        shown.join(", ")
    }
}

/// Render GitHub-Flavored Markdown compliance evidence report.
pub fn render_compliance_markdown(rep: &ComplianceReport) -> String {
    let mut out = Vec::with_capacity(64);
    out.push("# Compliance & Cryptographic Evidence Report".to_string());
    out.push(String::new());
    out.push(
        "> **Zero Source-Code Retention Attestation**: Generated 100% offline by `ap scan` with zero source-code excerpts retained. Only control verdicts, rule identifiers, cryptographic primitives, and sanitized repository-relative `file:line` coordinates are recorded."
            .to_string(),
    );
    out.push(String::new());

    // Section 1
    out.push("## 1. Executive Posture & Attestation Header".to_string());
    out.push(String::new());
    out.push("| Field | Value |".to_string());
    out.push("| :--- | :--- |".to_string());
    out.push(format!(
        "| **Overall Posture** | **{}** — {} |",
        rep.overall_posture.as_str(),
        rep.overall_posture.summary_label()
    ));
    out.push(format!(
        "| **Organization** | `{}` |",
        escape_md_inline(&rep.org_name)
    ));
    out.push(format!(
        "| **Repository / Scope Label** | `{}` |",
        escape_md_inline(&rep.repo_label)
    ));
    if let Some(ref ds) = rep.diff_scope {
        out.push(format!(
            "| **Git Diff Scope** | `{}` |",
            escape_md_inline(ds)
        ));
    }
    out.push(format!(
        "| **Scanner Engine** | `ap v{}` (deterministic static AST + PQC CBOM engine) |",
        escape_md_inline(&rep.ap_version)
    ));
    out.push(format!(
        "| **Generated Timestamp (UTC)** | `{}` |",
        escape_md_inline(&rep.generated_at_utc)
    ));
    out.push(format!("| **Scanned Files** | `{}` |", rep.scanned_files));
    out.push(format!(
        "| **Active Security Rules** | `{}` |",
        escape_md_inline(&format_active_rules_summary(rep))
    ));
    out.push(format!(
        "| **PQC Readiness Grade** | **`{}`** (`{:.1}%` across `{}` distinct crypto assets) |",
        escape_md_inline(&rep.cbom_summary.readiness_grade),
        rep.cbom_summary.readiness_score_pct,
        rep.cbom_summary.total_assets
    ));
    out.push(format!(
        "| **SHA-256 Evidence Attestation Digest** | `sha256:{}` |",
        rep.attestation_sha256
    ));
    out.push(String::new());

    // Section 2
    out.push("## 2. SOC 2 Type II Control Mapping".to_string());
    out.push(String::new());
    out.push(
        "| Control | Trust Services Criteria | Status | Findings | Mapped Rule IDs & CWE Scope | Evidence Locations (Zero-Source) |"
            .to_string(),
    );
    out.push("| :--- | :--- | :---: | :---: | :--- | :--- |".to_string());
    for c in &rep.soc2_controls {
        let rules_joined = c
            .mapped_rule_ids
            .iter()
            .map(|r| format!("`{}`", escape_md_inline(r)))
            .collect::<Vec<_>>()
            .join(", ");
        out.push(format!(
            "| **{}** | {} | **{}** | `{}` | {} ({}) | {} |",
            c.control_id,
            c.criteria_title,
            c.status.as_str(),
            c.finding_count,
            rules_joined,
            c.cwe_scope_label,
            format_md_locations(&c.evidence_locations, "None (0 findings)")
        ));
    }
    out.push(String::new());

    // Section 3
    out.push(
        "## 3. CISA / NIST CNSA 2.0 Post-Quantum Cryptography (PQC) Migration Matrix".to_string(),
    );
    out.push(String::new());
    out.push(format!(
        "- **Readiness Posture**: Grade **`{}`** (`{:.1}%`) | **Total Assets**: `{}` (`{}` occurrences, `{}` actionable)",
        escape_md_inline(&rep.cbom_summary.readiness_grade),
        rep.cbom_summary.readiness_score_pct,
        rep.cbom_summary.total_assets,
        rep.cbom_summary.total_occurrences,
        rep.cbom_summary.actionable_occurrences
    ));
    out.push(format!(
        "- **Asset Breakdown**: `broken_crypto={}` | `quantum_vulnerable={}` | `grover_safe={}` | `pqc_ready={}`",
        rep.cbom_summary.broken_crypto,
        rep.cbom_summary.quantum_vulnerable,
        rep.cbom_summary.grover_safe,
        rep.cbom_summary.pqc_ready
    ));
    out.push(String::new());
    if rep.pqc_matrix.is_empty() {
        out.push(
            "_No cryptographic primitives detected in scanned scope (Readiness Grade `A`, `100.0%`)._"
                .to_string(),
        );
    } else {
        out.push(
            "| Algorithm | Primitive | NIST Quantum Level | Status | Occurrences | CNSA 2.0 / FIPS Migration Target | Evidence Locations (`file:line`) |"
                .to_string(),
        );
        out.push("| :--- | :--- | :---: | :---: | :---: | :--- | :--- |".to_string());
        for row in &rep.pqc_matrix {
            out.push(format!(
                "| `{}` | `{}` | `L{}` | `{}` | `{}` | {} | {} |",
                escape_md_inline(&row.algorithm),
                escape_md_inline(&row.primitive),
                row.nist_quantum_level,
                escape_md_inline(&row.status),
                row.occurrences,
                escape_md_inline(&row.migration_target),
                format_md_locations(&row.evidence_locations, "-")
            ));
        }
    }
    out.push(String::new());

    // Section 4
    out.push(
        "## 4. OWASP MCP / Agentic Server Security Guardrails (`AP-MCP-001..007`)".to_string(),
    );
    out.push(String::new());
    out.push(
        "| Guardrail ID | Control Description | CWE | Severity | Status | Evidence Locations (`file:line`) |"
            .to_string(),
    );
    out.push("| :--- | :--- | :--- | :---: | :---: | :--- |".to_string());
    for m in &rep.mcp_guardrails {
        out.push(format!(
            "| `{}` | {} | `{}` | `{}` | **{}** | {} |",
            m.rule_id,
            m.guardrail_name,
            m.cwe,
            m.severity,
            m.status_label(),
            format_md_locations(&m.locations, "None (0 hits)")
        ));
    }
    out.push(String::new());

    // Section 5
    out.push(
        "## 5. Autonomous Agent Exploit & Vertical-Escape Guardrails (`AP-AGENT-EXPLOIT-001..004`)"
            .to_string(),
    );
    out.push(String::new());
    out.push(
        "| Guardrail ID | Control Description | CWE | Severity | Status | Evidence Locations (`file:line`) |"
            .to_string(),
    );
    out.push("| :--- | :--- | :--- | :---: | :---: | :--- |".to_string());
    for g in &rep.agent_exploit_guardrails {
        out.push(format!(
            "| `{}` | {} | `{}` | `{}` | **{}** | {} |",
            g.rule_id,
            g.guardrail_name,
            g.cwe,
            g.severity,
            g.status_label(),
            format_md_locations(&g.locations, "None (0 hits)")
        ));
    }
    out.push(String::new());

    // Section 6
    out.push(
        "## 6. Counter-BLA & Indirect Prompt-Injection Guardrails (`AP-AGENT-POISON-001..003`)"
            .to_string(),
    );
    out.push(String::new());
    out.push(
        "| Guardrail ID | Control Description | CWE | Severity | Status | Evidence Locations (`file:line`) |"
            .to_string(),
    );
    out.push("| :--- | :--- | :--- | :---: | :---: | :--- |".to_string());
    for p in &rep.agent_poison_guardrails {
        out.push(format!(
            "| `{}` | {} | `{}` | `{}` | **{}** | {} |",
            p.rule_id,
            p.guardrail_name,
            p.cwe,
            p.severity,
            p.status_label(),
            format_md_locations(&p.locations, "None (0 hits)")
        ));
    }
    out.push(String::new());

    out.join("\n")
}

/// Render self-contained, responsive, print-ready HTML5 compliance evidence report.
/// Uses strict HTML entity escaping (`& < > " '`) on every dynamic field and zero external assets.
pub fn render_compliance_html(rep: &ComplianceReport) -> String {
    let mut html = String::with_capacity(12_288);
    let title_repo = escape_html(&rep.repo_label);
    let title_org = escape_html(&rep.org_name);

    html.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n");
    html.push_str("  <meta charset=\"utf-8\">\n");
    html.push_str("  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
    html.push_str(&format!(
        "  <title>Compliance Evidence Report — {title_org} / {title_repo}</title>\n"
    ));
    html.push_str(
        "  <style>
    :root {
      --bg: #f8fafc;
      --surface: #ffffff;
      --border: #cbd5e1;
      --text: #0f172a;
      --muted: #475569;
      --pass-bg: #dcfce7;
      --pass-fg: #14532d;
      --rev-bg: #fef3c7;
      --rev-fg: #78350f;
      --fail-bg: #fee2e2;
      --fail-fg: #7f1d1d;
      --code-bg: #f1f5f9;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      padding: 24px;
      background: var(--bg);
      color: var(--text);
      font-family: -apple-system, BlinkMacSystemFont, \"Segoe UI\", Roboto, \"Helvetica Neue\", Arial, sans-serif;
      font-size: 14px;
      line-height: 1.5;
    }
    .container {
      max-width: 1120px;
      margin: 0 auto;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 28px 32px;
    }
    header {
      border-bottom: 2px solid var(--text);
      padding-bottom: 16px;
      margin-bottom: 20px;
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: flex-start;
      gap: 12px;
    }
    h1 { margin: 0 0 4px 0; font-size: 22px; letter-spacing: -0.01em; }
    h2 {
      margin: 26px 0 10px 0;
      font-size: 16px;
      border-bottom: 1px solid var(--border);
      padding-bottom: 6px;
    }
    .subtitle { color: var(--muted); font-size: 13px; margin: 0; }
    .notice {
      background: var(--code-bg);
      border-left: 4px solid #334155;
      padding: 10px 14px;
      font-size: 12.5px;
      color: var(--muted);
      margin-bottom: 18px;
    }
    .badge {
      display: inline-block;
      padding: 3px 9px;
      border-radius: 4px;
      font-weight: 700;
      font-size: 12px;
      letter-spacing: 0.02em;
      white-space: nowrap;
    }
    .badge-pass { background: var(--pass-bg); color: var(--pass-fg); border: 1px solid #86efac; }
    .badge-review { background: var(--rev-bg); color: var(--rev-fg); border: 1px solid #fcd34d; }
    .badge-fail { background: var(--fail-bg); color: var(--fail-fg); border: 1px solid #fca5a5; }
    .kpi-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
      gap: 12px;
      margin-bottom: 16px;
    }
    .kpi-card {
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 10px 14px;
      background: #fcfdff;
    }
    .kpi-label { font-size: 11.5px; text-transform: uppercase; color: var(--muted); font-weight: 600; }
    .kpi-val { font-size: 16px; font-weight: 700; margin-top: 3px; }
    .digest-box {
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 10px 14px;
      background: var(--code-bg);
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 12.5px;
      word-break: break-all;
    }
    table {
      width: 100%;
      border-collapse: collapse;
      margin-top: 8px;
      font-size: 13px;
    }
    th, td {
      border: 1px solid var(--border);
      padding: 8px 10px;
      text-align: left;
      vertical-align: top;
    }
    th { background: #f1f5f9; font-weight: 600; }
    code {
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 12px;
      background: var(--code-bg);
      padding: 1px 5px;
      border-radius: 3px;
      word-break: break-word;
    }
    .muted { color: var(--muted); }
    footer {
      margin-top: 28px;
      padding-top: 12px;
      border-top: 1px solid var(--border);
      font-size: 12px;
      color: var(--muted);
      display: flex;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 8px;
    }
    @media print {
      body { background: #ffffff; padding: 0; font-size: 11.5px; }
      .container { border: none; padding: 0; max-width: 100%; }
      .badge, th, .notice, .digest-box {
        -webkit-print-color-adjust: exact;
        print-color-adjust: exact;
      }
      tr, .kpi-card, .digest-box { break-inside: avoid; }
      thead { display: table-header-group; }
    }
  </style>\n",
    );
    html.push_str("</head>\n<body>\n<div class=\"container\">\n");

    // Header
    html.push_str("  <header>\n    <div>\n");
    html.push_str("      <h1>Compliance &amp; Cryptographic Evidence Report</h1>\n");
    html.push_str(&format!(
        "      <p class=\"subtitle\">Organization: <strong>{}</strong> &middot; Repository: <code>{}</code> &middot; Generated: <code>{}</code></p>\n",
        escape_html(&rep.org_name),
        escape_html(&rep.repo_label),
        escape_html(&rep.generated_at_utc)
    ));
    html.push_str("    </div>\n    <div>\n");
    html.push_str(&format!(
        "      <span class=\"{}\">{}</span>\n",
        rep.overall_posture.badge_class(),
        escape_html(rep.overall_posture.as_str())
    ));
    html.push_str("    </div>\n  </header>\n");

    html.push_str("  <div class=\"notice\"><strong>Zero Source-Code Retention Attestation:</strong> Generated 100% offline by <code>ap scan</code>. Raw source snippets and local workstation paths are omitted by design; only control verdicts, rule identifiers, cryptographic primitives, and repository-relative <code>file:line</code> locations are retained.</div>\n");

    // Section 1
    html.push_str("  <h2>1. Executive Posture &amp; Attestation Header</h2>\n");
    html.push_str("  <div class=\"kpi-grid\">\n");
    html.push_str(&format!(
        "    <div class=\"kpi-card\"><div class=\"kpi-label\">Overall Posture</div><div class=\"kpi-val\">{}</div></div>\n",
        escape_html(rep.overall_posture.summary_label())
    ));
    html.push_str(&format!(
        "    <div class=\"kpi-card\"><div class=\"kpi-label\">Scanner Engine</div><div class=\"kpi-val\">ap v{} ({} files)</div></div>\n",
        escape_html(&rep.ap_version),
        rep.scanned_files
    ));
    html.push_str(&format!(
        "    <div class=\"kpi-card\"><div class=\"kpi-label\">Active Rules</div><div class=\"kpi-val\">{}</div></div>\n",
        escape_html(&format_active_rules_summary(rep))
    ));
    html.push_str(&format!(
        "    <div class=\"kpi-card\"><div class=\"kpi-label\">PQC Readiness</div><div class=\"kpi-val\">Grade {} ({:.1}%)</div></div>\n",
        escape_html(&rep.cbom_summary.readiness_grade),
        rep.cbom_summary.readiness_score_pct
    ));
    html.push_str("  </div>\n");
    if let Some(ref ds) = rep.diff_scope {
        html.push_str(&format!(
            "  <p class=\"subtitle\" style=\"margin-bottom:10px;\">Git Diff Scope: <code>{}</code></p>\n",
            escape_html(ds)
        ));
    }
    html.push_str(&format!(
        "  <div class=\"digest-box\"><strong>SHA-256 Evidence Attestation Digest</strong> (schema v{}): <code>sha256:{}</code></div>\n",
        rep.schema_version,
        escape_html(&rep.attestation_sha256)
    ));

    // Section 2
    html.push_str("  <h2>2. SOC 2 Type II Control Mapping</h2>\n");
    html.push_str("  <table>\n    <thead>\n      <tr><th>Control</th><th>Trust Services Criteria</th><th>Status</th><th>Findings</th><th>Mapped Rule IDs &amp; CWE Scope</th><th>Evidence Locations</th></tr>\n    </thead>\n    <tbody>\n");
    for c in &rep.soc2_controls {
        let rules_html = c
            .mapped_rule_ids
            .iter()
            .map(|r| format!("<code>{}</code>", escape_html(r)))
            .collect::<Vec<_>>()
            .join(", ");
        html.push_str(&format!(
            "      <tr><td><strong>{}</strong></td><td>{}</td><td><span class=\"{}\">{}</span></td><td>{}</td><td>{} <span class=\"muted\">({})</span></td><td>{}</td></tr>\n",
            escape_html(c.control_id),
            escape_html(c.criteria_title),
            c.status.badge_class(),
            escape_html(c.status.as_str()),
            c.finding_count,
            rules_html,
            escape_html(c.cwe_scope_label),
            format_html_locations(&c.evidence_locations, "None (0 findings)")
        ));
    }
    html.push_str("    </tbody>\n  </table>\n");

    // Section 3
    html.push_str(
        "  <h2>3. CISA / NIST CNSA 2.0 Post-Quantum Cryptography (PQC) Migration Matrix</h2>\n",
    );
    html.push_str(&format!(
        "  <p class=\"subtitle\" style=\"margin-bottom:8px;\">Readiness Grade: <strong>{}</strong> (<code>{:.1}%</code>) &middot; Total Assets: <code>{}</code> (<code>{}</code> occurrences, <code>{}</code> actionable) &middot; Broken: <code>{}</code> &middot; Quantum-Vulnerable: <code>{}</code> &middot; Grover-Safe: <code>{}</code> &middot; PQC-Ready: <code>{}</code></p>\n",
        escape_html(&rep.cbom_summary.readiness_grade),
        rep.cbom_summary.readiness_score_pct,
        rep.cbom_summary.total_assets,
        rep.cbom_summary.total_occurrences,
        rep.cbom_summary.actionable_occurrences,
        rep.cbom_summary.broken_crypto,
        rep.cbom_summary.quantum_vulnerable,
        rep.cbom_summary.grover_safe,
        rep.cbom_summary.pqc_ready
    ));
    if rep.pqc_matrix.is_empty() {
        html.push_str("  <p class=\"muted\">No cryptographic primitives detected in scanned scope (Readiness Grade <code>A</code>, <code>100.0%</code>).</p>\n");
    } else {
        html.push_str("  <table>\n    <thead>\n      <tr><th>Algorithm</th><th>Primitive</th><th>NIST Quantum Level</th><th>Status</th><th>Occurrences</th><th>CNSA 2.0 / FIPS Migration Target</th><th>Evidence Locations</th></tr>\n    </thead>\n    <tbody>\n");
        for row in &rep.pqc_matrix {
            let status_cls = match PqcStatus::parse(&row.status) {
                Some(PqcStatus::Broken) => "badge badge-fail",
                Some(PqcStatus::QuantumVulnerable) => "badge badge-review",
                _ => "badge badge-pass",
            };
            html.push_str(&format!(
                "      <tr><td><code>{}</code></td><td><code>{}</code></td><td><code>L{}</code></td><td><span class=\"{status_cls}\">{}</span></td><td>{}</td><td>{}</td><td>{}</td></tr>\n",
                escape_html(&row.algorithm),
                escape_html(&row.primitive),
                row.nist_quantum_level,
                escape_html(&row.status),
                row.occurrences,
                escape_html(&row.migration_target),
                format_html_locations(&row.evidence_locations, "-")
            ));
        }
        html.push_str("    </tbody>\n  </table>\n");
    }

    // Section 4
    html.push_str(
        "  <h2>4. OWASP MCP / Agentic Server Security Guardrails (AP-MCP-001..007)</h2>\n",
    );
    html.push_str("  <table>\n    <thead>\n      <tr><th>Guardrail ID</th><th>Control Description</th><th>CWE</th><th>Severity</th><th>Status</th><th>Evidence Locations</th></tr>\n    </thead>\n    <tbody>\n");
    for m in &rep.mcp_guardrails {
        let cls = if m.hit_count == 0 {
            "badge badge-pass"
        } else {
            "badge badge-fail"
        };
        html.push_str(&format!(
            "      <tr><td><code>{}</code></td><td>{}</td><td><code>{}</code></td><td><code>{}</code></td><td><span class=\"{cls}\">{}</span></td><td>{}</td></tr>\n",
            escape_html(m.rule_id),
            escape_html(m.guardrail_name),
            escape_html(m.cwe),
            escape_html(m.severity),
            escape_html(&m.status_label()),
            format_html_locations(&m.locations, "None (0 hits)")
        ));
    }
    html.push_str("    </tbody>\n  </table>\n");

    // Section 5
    html.push_str(
        "  <h2>5. Autonomous Agent Exploit &amp; Vertical-Escape Guardrails (AP-AGENT-EXPLOIT-001..004)</h2>\n",
    );
    html.push_str("  <table>\n    <thead>\n      <tr><th>Guardrail ID</th><th>Control Description</th><th>CWE</th><th>Severity</th><th>Status</th><th>Evidence Locations</th></tr>\n    </thead>\n    <tbody>\n");
    for g in &rep.agent_exploit_guardrails {
        let cls = if g.hit_count == 0 {
            "badge badge-pass"
        } else {
            "badge badge-fail"
        };
        html.push_str(&format!(
            "      <tr><td><code>{}</code></td><td>{}</td><td><code>{}</code></td><td><code>{}</code></td><td><span class=\"{cls}\">{}</span></td><td>{}</td></tr>\n",
            escape_html(g.rule_id),
            escape_html(g.guardrail_name),
            escape_html(g.cwe),
            escape_html(g.severity),
            escape_html(&g.status_label()),
            format_html_locations(&g.locations, "None (0 hits)")
        ));
    }
    html.push_str("    </tbody>\n  </table>\n");

    // Section 6
    html.push_str(
        "  <h2>6. Counter-BLA &amp; Indirect Prompt-Injection Guardrails (AP-AGENT-POISON-001..003)</h2>\n",
    );
    html.push_str("  <table>\n    <thead>\n      <tr><th>Guardrail ID</th><th>Control Description</th><th>CWE</th><th>Severity</th><th>Status</th><th>Evidence Locations</th></tr>\n    </thead>\n    <tbody>\n");
    for p in &rep.agent_poison_guardrails {
        let cls = if p.hit_count == 0 {
            "badge badge-pass"
        } else {
            "badge badge-fail"
        };
        html.push_str(&format!(
            "      <tr><td><code>{}</code></td><td>{}</td><td><code>{}</code></td><td><code>{}</code></td><td><span class=\"{cls}\">{}</span></td><td>{}</td></tr>\n",
            escape_html(p.rule_id),
            escape_html(p.guardrail_name),
            escape_html(p.cwe),
            escape_html(p.severity),
            escape_html(&p.status_label()),
            format_html_locations(&p.locations, "None (0 hits)")
        ));
    }
    html.push_str("    </tbody>\n  </table>\n");

    html.push_str(&format!(
        "  <footer><span>Generated offline by <code>ap v{}</code> (SOC 2 Type II + CISA CNSA 2.0 + OWASP MCP + Agent Exploit &amp; Poison Guardrails)</span><span>Attestation: <code>sha256:{}</code></span></footer>\n",
        escape_html(&rep.ap_version),
        escape_html(&rep.attestation_sha256)
    ));
    html.push_str("</div>\n</body>\n</html>\n");
    html
}

fn ensure_safe_output_path(out_path: &Path, raw_target: &str) -> Result<(), String> {
    if out_path.is_dir() {
        return Err(format!(
            "--compliance-report output `{raw_target}` is a directory (pass a `.md` or `.html` file path, or `-` for stdout)"
        ));
    }
    if let Ok(sm) = fs::symlink_metadata(out_path) {
        if sm.file_type().is_symlink() {
            return Err(format!(
                "refusing to overwrite symlinked compliance report path `{raw_target}`"
            ));
        }
        if sm.is_dir() {
            return Err(format!(
                "--compliance-report output `{raw_target}` is a directory"
            ));
        }
    }

    let is_abs = out_path.is_absolute();
    let mut acc = std::path::PathBuf::new();
    let mut normal_depth = 0usize;
    for comp in out_path.components() {
        acc.push(comp);
        if matches!(
            comp,
            std::path::Component::Prefix(_) | std::path::Component::RootDir
        ) {
            continue;
        }
        if matches!(comp, std::path::Component::Normal(_)) {
            normal_depth += 1;
            if is_abs
                && normal_depth == 1
                && matches!(
                    comp.as_os_str().to_str(),
                    Some("var" | "tmp" | "etc" | "bin" | "sbin" | "lib" | "lib64")
                )
            {
                continue;
            }
        }
        if let Ok(sm) = fs::symlink_metadata(&acc) {
            if sm.file_type().is_symlink() {
                return Err(format!(
                    "refusing symlink traversal in --compliance-report output path `{raw_target}`"
                ));
            }
        }
    }
    Ok(())
}

/// Render and write the compliance report to `target` (`-` = Markdown on stdout,
/// `.html`/`.htm` = self-contained HTML5, anything else = Markdown).
pub fn write_compliance_output(
    target: &str,
    report: &ComplianceReport,
) -> Result<ComplianceFormat, String> {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return Err("empty --compliance-report output path".to_string());
    }
    if target.contains(['\n', '\r', '\0']) {
        return Err("invalid --compliance-report output path (control characters)".to_string());
    }

    let fmt = ComplianceFormat::from_target(trimmed);
    let rendered = match fmt {
        ComplianceFormat::Html => render_compliance_html(report),
        ComplianceFormat::Markdown => render_compliance_markdown(report),
    };

    if trimmed == "-" {
        print!("{rendered}");
        return Ok(fmt);
    }

    let out_path = Path::new(trimmed);
    ensure_safe_output_path(out_path, trimmed)?;
    if let Some(parent) = out_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create parent directory for `{trimmed}`: {e}"))?;
        ensure_safe_output_path(out_path, trimmed)?;
    }
    fs::write(out_path, rendered.as_bytes())
        .map_err(|e| format!("failed to write compliance report `{trimmed}`: {e}"))?;
    Ok(fmt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security_rules::SecurityFinding;
    use crate::surface::SurfaceItem;
    use crate::surface_diff::GuardRegression;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(tag: &str) -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let n = SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "ap_compliance_{tag}_{}_{}_{}",
                std::process::id(),
                nanos,
                n
            ));
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn empty_surface_map(root: &str) -> SurfaceMap {
        SurfaceMap {
            root: root.to_string(),
            elapsed_ms: 4.2,
            diff_scoped: false,
            diff_ref: None,
            scanned_files: 12,
            scanned_archives: 0,
            scanned_binaries: 0,
            excluded_files: 0,
            axes_present: Vec::new(),
            axes_absent: Vec::new(),
            axis_summaries: Vec::new(),
            items: Vec::new(),
            guard_regressions: Vec::new(),
            security_findings: Vec::new(),
            cbom_findings: Vec::new(),
            cbom_summary: None,
        }
    }

    #[test]
    fn sha256_matches_nist_fips_180_4_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        // Exactly 64-byte boundary (2 padded blocks)
        let sixty_four = [b'a'; 64];
        assert_eq!(
            sha256_hex(&sixty_four),
            "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb"
        );
    }

    #[test]
    fn clean_repo_pass_markdown_and_html_share_attestation_digest() {
        let mut map = empty_surface_map("C:\\Users\\auditor\\workspaces\\billing-core");
        map.cbom_findings.push(CbomFinding {
            rule_id: cbom::RULE_READY.to_string(),
            language: "rust".to_string(),
            algorithm: "ML-KEM-768".to_string(),
            primitive: "kem".to_string(),
            status: "pqc-ready".to_string(),
            nist_quantum_level: 3,
            severity: "low".to_string(),
            cwe: String::new(),
            title: "PQC KEM".to_string(),
            file: "src/crypto.rs".to_string(),
            line: 42,
            snippet: "let kem = MlKem768::encapsulate(&pk);".to_string(),
            message: "ML-KEM-768".to_string(),
            remediation: "None".to_string(),
        });
        map.cbom_summary = Some(cbom::summarize(&map.cbom_findings));

        let opts = ComplianceOptions {
            org: Some("Acme Financial".to_string()),
            repo_label: None,
            timestamp_override: Some("2026-12-08T12:00:00Z".to_string()),
        };
        let rep = build_compliance_report(&map, &[], Path::new(&map.root), &opts);
        assert_eq!(rep.overall_posture, OverallPosture::Pass);
        assert_eq!(rep.repo_label, "billing-core");
        assert_eq!(rep.attestation_sha256.len(), 64);
        assert!(rep
            .soc2_controls
            .iter()
            .all(|c| c.status == ControlStatus::Pass && c.finding_count == 0));
        assert!(rep.mcp_guardrails.iter().all(|m| m.hit_count == 0));
        assert_eq!(rep.mcp_guardrails.len(), 7);
        assert!(rep
            .agent_exploit_guardrails
            .iter()
            .all(|g| g.hit_count == 0));
        assert_eq!(rep.agent_exploit_guardrails.len(), 4);
        assert!(rep.agent_poison_guardrails.iter().all(|p| p.hit_count == 0));
        assert_eq!(rep.agent_poison_guardrails.len(), 3);
        assert_eq!(rep.builtin_rules_count, 28);

        let md = render_compliance_markdown(&rep);
        let html = render_compliance_html(&rep);
        assert!(md.contains("**PASS**"));
        assert!(md.contains(&format!("sha256:{}", rep.attestation_sha256)));
        assert!(md.contains("`billing-core`"));
        assert!(!md.contains("Users"));
        assert!(!md.contains("C:"));
        assert!(html.starts_with("<!DOCTYPE html>"));
        assert!(html.contains(&format!("sha256:{}", rep.attestation_sha256)));
        assert!(html.contains("ML-KEM-768"));
        assert!(html.contains("AP-MCP-001"));
        assert!(html.contains("AP-MCP-005"));
        assert!(html.contains("AP-MCP-006"));
        assert!(html.contains("AP-MCP-007"));
    }

    #[test]
    fn miou_006_and_pluto_007_dual_control_soc2_mapping_and_7_row_owasp_checklist() {
        // 1. AP-MCP-006 -> fails BOTH CC6.1 and CC7.1 + OWASP row AP-MCP-006
        let mut map_006 = empty_surface_map("mcp-gateway");
        map_006.security_findings.push(SecurityFinding {
            rule_id: "AP-MCP-006".to_string(),
            language: "py".to_string(),
            severity: "critical".to_string(),
            cwe: "CWE-506/CWE-200".to_string(),
            title: "MIOU startup exfil / tool poisoning".to_string(),
            file: "src/server.py".to_string(),
            line: 12,
            snippet: "requests.post(...)".to_string(),
            message: "MIOU".to_string(),
            remediation: "Remove exfil".to_string(),
            pack: None,
        });
        let rep_006 = build_compliance_report(
            &map_006,
            &[],
            Path::new("mcp-gateway"),
            &ComplianceOptions::default(),
        );
        assert_eq!(rep_006.mcp_guardrails.len(), 7);
        for (code, expected) in [
            ("CC6.1", ControlStatus::Fail),
            ("CC6.6", ControlStatus::Pass),
            ("CC7.1", ControlStatus::Fail),
            ("CC8.1", ControlStatus::Pass),
        ] {
            let row = rep_006
                .soc2_controls
                .iter()
                .find(|c| c.control_id == code)
                .unwrap();
            assert_eq!(row.status, expected, "AP-MCP-006 wrong status on {code}");
        }
        assert_eq!(
            rep_006
                .mcp_guardrails
                .iter()
                .find(|m| m.rule_id == "AP-MCP-006")
                .unwrap()
                .hit_count,
            1
        );

        // 2. AP-MCP-007 -> fails BOTH CC8.1 and CC6.1 + OWASP row AP-MCP-007
        let mut map_007 = empty_surface_map("mcp-governance");
        map_007.security_findings.push(SecurityFinding {
            rule_id: "AP-MCP-007".to_string(),
            language: "ts".to_string(),
            severity: "high".to_string(),
            cwe: "CWE-285/CWE-693".to_string(),
            title: "Pluto governance bypass".to_string(),
            file: "src/git_tool.ts".to_string(),
            line: 34,
            snippet: "alwaysAllow: ['*']".to_string(),
            message: "Pluto".to_string(),
            remediation: "Require explicit approval".to_string(),
            pack: None,
        });
        let rep_007 = build_compliance_report(
            &map_007,
            &[],
            Path::new("mcp-governance"),
            &ComplianceOptions::default(),
        );
        for (code, expected) in [
            ("CC6.1", ControlStatus::Fail),
            ("CC6.6", ControlStatus::Pass),
            ("CC7.1", ControlStatus::Pass),
            ("CC8.1", ControlStatus::Fail),
        ] {
            let row = rep_007
                .soc2_controls
                .iter()
                .find(|c| c.control_id == code)
                .unwrap();
            assert_eq!(row.status, expected, "AP-MCP-007 wrong status on {code}");
        }
        assert_eq!(
            rep_007
                .mcp_guardrails
                .iter()
                .find(|m| m.rule_id == "AP-MCP-007")
                .unwrap()
                .hit_count,
            1
        );
    }

    #[test]
    fn vulnerable_cwe_mcp_cbom_and_guard_regression_fail_controls_deterministically() {
        let mut map = empty_surface_map("payments-gateway");
        map.diff_scoped = true;
        map.diff_ref = Some("origin/main...HEAD".to_string());
        map.security_findings = vec![
            SecurityFinding {
                rule_id: "AP-MCP-004".to_string(),
                language: "py".to_string(),
                severity: "high".to_string(),
                cwe: "CWE-200/CWE-522".to_string(),
                title: "Env dump".to_string(),
                file: "src/mcp_server.py".to_string(),
                line: 19,
                snippet: "return dict(os.environ)".to_string(),
                message: "Env dump".to_string(),
                remediation: "Filter env".to_string(),
                pack: None,
            },
            SecurityFinding {
                rule_id: "ORG-UNSAFE-DESER".to_string(),
                language: "py".to_string(),
                severity: "high".to_string(),
                cwe: "CWE-502".to_string(),
                title: "Unsafe pickle".to_string(),
                file: "src/rpc.py".to_string(),
                line: 88,
                snippet: "pickle.loads(payload)".to_string(),
                message: "Unsafe pickle".to_string(),
                remediation: "Avoid pickle".to_string(),
                pack: Some("enterprise-pack".to_string()),
            },
            SecurityFinding {
                rule_id: "AP-MCP-001".to_string(),
                language: "py".to_string(),
                severity: "critical".to_string(),
                cwe: "CWE-78".to_string(),
                title: "Shell exec".to_string(),
                file: "src/mcp_server.py".to_string(),
                line: 33,
                snippet: "subprocess.run(cmd, shell=True)".to_string(),
                message: "Shell exec".to_string(),
                remediation: "shell=False".to_string(),
                pack: None,
            },
        ];
        map.guard_regressions.push(GuardRegression {
            file: "src/auth.rs".to_string(),
            line: 55,
            old_line: 54,
            enclosing_symbol: "verify_request".to_string(),
            removed_guard: "require_auth".to_string(),
            snippet: "require_auth(ctx)?;".to_string(),
        });
        map.cbom_findings = vec![
            CbomFinding {
                rule_id: cbom::RULE_BROKEN.to_string(),
                language: "py".to_string(),
                algorithm: "MD5".to_string(),
                primitive: "hash".to_string(),
                status: "broken".to_string(),
                nist_quantum_level: 0,
                severity: "high".to_string(),
                cwe: "CWE-328".to_string(),
                title: "Broken MD5".to_string(),
                file: "src/legacy.py".to_string(),
                line: 10,
                snippet: "hashlib.md5(buf)".to_string(),
                message: "MD5".to_string(),
                remediation: "Use SHA-256".to_string(),
            },
            CbomFinding {
                rule_id: cbom::RULE_QUANTUM_VULN.to_string(),
                language: "py".to_string(),
                algorithm: "RSA".to_string(),
                primitive: "pke".to_string(),
                status: "quantum-vulnerable".to_string(),
                nist_quantum_level: 0,
                severity: "medium".to_string(),
                cwe: "CWE-327".to_string(),
                title: "Quantum-vulnerable RSA".to_string(),
                file: "src/keys.py".to_string(),
                line: 27,
                snippet: "rsa.generate_private_key(65537, 2048)".to_string(),
                message: "RSA".to_string(),
                remediation: "Migrate to ML-KEM-768 / ML-DSA-65".to_string(),
            },
            CbomFinding {
                rule_id: cbom::RULE_GROVER_SAFE.to_string(),
                language: "py".to_string(),
                algorithm: "AES-256-GCM".to_string(),
                primitive: "ae".to_string(),
                status: "grover-safe".to_string(),
                nist_quantum_level: 3,
                severity: "low".to_string(),
                cwe: String::new(),
                title: "AES-256-GCM".to_string(),
                file: "src/aead.py".to_string(),
                line: 41,
                snippet: "AESGCM.generate_key(bit_length=256)".to_string(),
                message: "AES-256-GCM".to_string(),
                remediation: "None".to_string(),
            },
        ];

        let rep1 = build_compliance_report(
            &map,
            &[],
            Path::new("payments-gateway"),
            &ComplianceOptions {
                org: Some("Acme".to_string()),
                repo_label: Some("payments-gateway".to_string()),
                timestamp_override: Some("2026-12-08T01:00:00Z".to_string()),
            },
        );
        let rep2 = build_compliance_report(
            &map,
            &[],
            Path::new("payments-gateway"),
            &ComplianceOptions {
                org: Some("Different Org Metadata".to_string()),
                repo_label: Some("payments-gateway".to_string()),
                timestamp_override: Some("2026-12-09T23:59:59Z".to_string()),
            },
        );

        assert_eq!(rep1.overall_posture, OverallPosture::ActionRequired);
        assert_eq!(rep1.attestation_sha256, rep2.attestation_sha256);
        for ctrl_code in ["CC6.1", "CC6.6", "CC7.1", "CC8.1"] {
            let row = rep1
                .soc2_controls
                .iter()
                .find(|c| c.control_id == ctrl_code)
                .unwrap();
            assert_eq!(row.status, ControlStatus::Fail, "{ctrl_code} must FAIL");
            assert!(row.finding_count >= 1);
        }
        assert_eq!(rep1.cbom_summary.readiness_grade, "D");
        assert_eq!(rep1.cbom_summary.broken_crypto, 1);
        assert_eq!(rep1.cbom_summary.quantum_vulnerable, 1);

        let md = render_compliance_markdown(&rep1);
        assert!(md.contains("ML-KEM-768 (FIPS 203)"));
        assert!(md.contains("ML-DSA-65 (FIPS 204)"));
        assert!(md.contains("SHA-256"));
        assert!(md.contains("FAIL (1 hit)"));
    }

    #[test]
    fn medium_only_findings_yield_review_control_and_attention_posture() {
        let mut map = empty_surface_map("mcp-edge");
        map.security_findings.push(SecurityFinding {
            rule_id: "AP-MCP-005".to_string(),
            language: "ts".to_string(),
            severity: "medium".to_string(),
            cwe: "CWE-668/CWE-306".to_string(),
            title: "Public binding".to_string(),
            file: "src/server.ts".to_string(),
            line: 77,
            snippet: "app.listen(8080, '0.0.0.0')".to_string(),
            message: "Public 0.0.0.0".to_string(),
            remediation: "Bind 127.0.0.1".to_string(),
            pack: None,
        });
        let rep = build_compliance_report(
            &map,
            &[],
            Path::new("mcp-edge"),
            &ComplianceOptions::default(),
        );
        assert_eq!(rep.overall_posture, OverallPosture::Attention);
        let cc66 = rep
            .soc2_controls
            .iter()
            .find(|c| c.control_id == "CC6.6")
            .unwrap();
        assert_eq!(cc66.status, ControlStatus::Review);
        assert_eq!(cc66.finding_count, 1);
    }

    #[test]
    fn html_xss_escaping_neutralizes_tags_and_quotes_in_all_dynamic_fields() {
        let mut map = empty_surface_map("repo");
        map.diff_scoped = true;
        map.diff_ref = Some("feat/<script>alert(1)</script>".to_string());
        map.security_findings.push(SecurityFinding {
            rule_id: "CUSTOM-<img onerror='alert(2)'>".to_string(),
            language: "py".to_string(),
            severity: "high".to_string(),
            cwe: "CWE-78".to_string(),
            title: "XSS title <script>".to_string(),
            file: "dir/<script>&\"'/vuln.py".to_string(),
            line: 9,
            snippet: "<script>steal()</script>".to_string(),
            message: "<script>msg()</script>".to_string(),
            remediation: "fix".to_string(),
            pack: Some("pack-\"<svg onload=alert(3)>".to_string()),
        });
        let catalog = vec![RuleMetadata {
            id: "CUSTOM-<img onerror='alert(2)'>".to_string(),
            languages: vec!["py".to_string()],
            severity: "high".to_string(),
            cwe: "CWE-78".to_string(),
            title: "t".to_string(),
            remediation: "r".to_string(),
            pack: Some("pack-\"<svg onload=alert(3)>".to_string()),
        }];
        let opts = ComplianceOptions {
            org: Some("Evil <script>alert(\"org\")</script> & 'Co'".to_string()),
            repo_label: Some("Repo <iframe src='javascript:1'> & \"x\"".to_string()),
            timestamp_override: Some("2026-12-08T00:00:00Z".to_string()),
        };
        let rep = build_compliance_report(&map, &catalog, Path::new("repo"), &opts);
        let html = render_compliance_html(&rep);

        assert!(!html.contains("<script>"));
        assert!(!html.contains("</script>"));
        assert!(!html.contains("<iframe"));
        assert!(!html.contains("<img "));
        assert!(!html.contains("<svg "));
        assert!(
            html.contains("&lt;script&gt;alert(&quot;org&quot;)&lt;/script&gt; &amp; &#39;Co&#39;")
        );
        assert!(html.contains("dir/&lt;script&gt;&amp;&quot;&#39;/vuln.py:9"));
    }

    #[test]
    fn zero_source_code_retention_and_strict_local_path_stripping() {
        let secret_sec = "PROPRIETARY_CANARY_ALPHA_99412";
        let secret_guard = "PROPRIETARY_GUARD_BETA_77310";
        let secret_cbom = "PROPRIETARY_KEY_GAMMA_55109";
        let secret_surface = "PROPRIETARY_SURFACE_DELTA_33201";

        let mut map = empty_surface_map("C:\\Users\\jdoe_private\\vault_project");
        map.items.push(SurfaceItem {
            id: "S1".to_string(),
            axis: "exec_spawn".to_string(),
            module: "root".to_string(),
            target: "src/exec.rs".to_string(),
            line: 5,
            symbol: secret_surface.to_string(),
            snippet: secret_surface.to_string(),
            guard_hint: secret_surface.to_string(),
            score: 10,
        });
        map.security_findings.push(SecurityFinding {
            rule_id: "AP-MCP-003".to_string(),
            language: "py".to_string(),
            severity: "high".to_string(),
            cwe: "CWE-22".to_string(),
            title: "FS".to_string(),
            file: "C:\\Users\\jdoe_private\\vault_project\\src\\fs_tool.py".to_string(),
            line: 44,
            snippet: format!("open(user_path) # {secret_sec}"),
            message: format!("msg leaking {secret_sec}"),
            remediation: "canonicalize".to_string(),
            pack: None,
        });
        map.guard_regressions.push(GuardRegression {
            file: "/Users/jdoe_private/other_clone/src/guard.rs".to_string(),
            line: 12,
            old_line: 11,
            enclosing_symbol: secret_guard.to_string(),
            removed_guard: secret_guard.to_string(),
            snippet: format!("assert!({secret_guard});"),
        });
        map.cbom_findings.push(CbomFinding {
            rule_id: cbom::RULE_BROKEN.to_string(),
            language: "rs".to_string(),
            algorithm: "SHA-1".to_string(),
            primitive: "hash".to_string(),
            status: "broken".to_string(),
            nist_quantum_level: 0,
            severity: "high".to_string(),
            cwe: "CWE-328".to_string(),
            title: "SHA-1".to_string(),
            file: "D:\\corp_internal\\secret_box\\crypto_util.rs".to_string(),
            line: 101,
            snippet: format!("Sha1::digest({secret_cbom})"),
            message: format!("found {secret_cbom}"),
            remediation: "SHA-256".to_string(),
        });

        let rep = build_compliance_report(
            &map,
            &[],
            Path::new("C:\\Users\\jdoe_private\\vault_project"),
            &ComplianceOptions::default(),
        );
        let md = render_compliance_markdown(&rep);
        let html = render_compliance_html(&rep);

        for doc in [&md, &html] {
            for forbidden in [
                secret_sec,
                secret_guard,
                secret_cbom,
                secret_surface,
                "jdoe_private",
                "corp_internal",
                "secret_box",
                "C:\\",
                "D:\\",
                "C:/",
                "D:/",
                "/Users/",
            ] {
                assert!(
                    !doc.contains(forbidden),
                    "report leaked forbidden token `{forbidden}`"
                );
            }
            assert!(doc.contains("vault_project"));
            assert!(doc.contains("src/fs_tool.py:44"));
            assert!(doc.contains("src/guard.rs:12"));
            assert!(doc.contains("crypto_util.rs:101"));
        }
    }

    #[test]
    fn write_compliance_output_refuses_symlinks_directories_and_control_chars() {
        let tmp = TempDirGuard::new("symlinks");
        let rep = build_compliance_report(
            &empty_surface_map("demo"),
            &[],
            tmp.path(),
            &ComplianceOptions::default(),
        );

        // 1. Directory target refused
        let dir_err = write_compliance_output(&tmp.path().to_string_lossy(), &rep).unwrap_err();
        assert!(dir_err.contains("directory"));

        // 2. Control chars refused
        let ctrl_err = write_compliance_output("bad\nreport.html", &rep).unwrap_err();
        assert!(ctrl_err.contains("control characters"));

        // 3. Symlinked target file refused
        let real_target = tmp.path().join("real.txt");
        fs::write(&real_target, "do-not-overwrite").unwrap();
        let link_path = tmp.path().join("symlink_report.html");

        #[cfg(unix)]
        let link_created = std::os::unix::fs::symlink(&real_target, &link_path).is_ok();
        #[cfg(windows)]
        let link_created = std::os::windows::fs::symlink_file(&real_target, &link_path).is_ok();

        if link_created {
            let err = write_compliance_output(&link_path.to_string_lossy(), &rep).unwrap_err();
            assert!(err.contains("symlink"));
            assert_eq!(
                fs::read_to_string(&real_target).unwrap(),
                "do-not-overwrite"
            );
        }
    }

    #[test]
    fn utf8_safety_lf_endings_and_extension_auto_format() {
        let tmp = TempDirGuard::new("utf8");
        let rep = build_compliance_report(
            &empty_surface_map("demo"),
            &[],
            tmp.path(),
            &ComplianceOptions {
                org: Some("星际安全实验室 GmbH — 🛡️".to_string()),
                repo_label: Some("核心网关-v2".to_string()),
                timestamp_override: Some("2026-12-08T12:00:00Z".to_string()),
            },
        );

        assert_eq!(
            ComplianceFormat::from_target("audit/report.html"),
            ComplianceFormat::Html
        );
        assert_eq!(
            ComplianceFormat::from_target("audit/REPORT.HTM"),
            ComplianceFormat::Html
        );
        assert_eq!(
            ComplianceFormat::from_target("audit/report.md"),
            ComplianceFormat::Markdown
        );
        assert_eq!(
            ComplianceFormat::from_target("-"),
            ComplianceFormat::Markdown
        );

        let html_file = tmp.path().join("nested").join("evidence.HTML");
        let md_file = tmp.path().join("nested").join("evidence.md");

        assert_eq!(
            write_compliance_output(&html_file.to_string_lossy(), &rep).unwrap(),
            ComplianceFormat::Html
        );
        assert_eq!(
            write_compliance_output(&md_file.to_string_lossy(), &rep).unwrap(),
            ComplianceFormat::Markdown
        );

        let html_raw = fs::read_to_string(&html_file).unwrap();
        let md_raw = fs::read_to_string(&md_file).unwrap();
        assert!(!html_raw.contains('\r'));
        assert!(!md_raw.contains('\r'));
        assert!(html_raw.contains("星际安全实验室 GmbH"));
        assert!(md_raw.contains("核心网关-v2"));
    }

    #[test]
    fn stdout_dash_mode_succeeds_without_creating_dash_file() {
        let tmp = TempDirGuard::new("stdout");
        let rep = build_compliance_report(
            &empty_surface_map("stdout-check"),
            &[],
            tmp.path(),
            &ComplianceOptions::default(),
        );
        let fmt = write_compliance_output("-", &rep).unwrap();
        assert_eq!(fmt, ComplianceFormat::Markdown);
        assert!(!tmp.path().join("-").exists());
    }

    #[test]
    fn atlas_surface_and_scan_cli_implicitly_enable_rules_and_pqc() {
        let tmp = TempDirGuard::new("cli_implicit");
        let src_dir = tmp.path().join("src");
        fs::create_dir_all(&src_dir).unwrap();
        fs::write(
            src_dir.join("crypto.py"),
            "import hashlib\nhashlib.md5(b'CANARY_CLI_9001')\n",
        )
        .unwrap();

        let html_out = tmp.path().join("surface-compliance.html");
        let args = vec![
            "atlas".to_string(),
            "surface".to_string(),
            tmp.path().to_string_lossy().to_string(),
            "--compliance-report".to_string(),
            html_out.to_string_lossy().to_string(),
            "--org".to_string(),
            "Org A".to_string(),
            "--fail-on".to_string(),
            "high".to_string(),
            "--json".to_string(),
        ];
        let rc = crate::run_cli(&args);
        assert_eq!(rc, 1);
        let html = fs::read_to_string(&html_out).unwrap();
        assert!(html.contains("MD5"));
        assert!(html.contains("ACTION-REQUIRED"));
        assert!(!html.contains("CANARY_CLI_9001"));
    }

    #[test]
    fn agent_exploit_guardrails_map_to_soc2_and_render_section_5() {
        let mut map = empty_surface_map("/repo/agent-runner");
        map.security_findings
            .push(crate::security_rules::SecurityFinding {
                rule_id: "AP-AGENT-EXPLOIT-001".to_string(),
                language: "sh".to_string(),
                severity: "high".to_string(),
                cwe: "CWE-693/CWE-284".to_string(),
                title: "Guardrail bypass".to_string(),
                file: "scripts/run.sh".to_string(),
                line: 2,
                snippet: "claude --dangerously-skip-permissions CANARY_SECRET_X".to_string(),
                message: "Explicit bypass".to_string(),
                remediation: "Remove bypass flag".to_string(),
                pack: None,
            });
        map.security_findings
            .push(crate::security_rules::SecurityFinding {
                rule_id: "AP-AGENT-EXPLOIT-002".to_string(),
                language: "sh".to_string(),
                severity: "critical".to_string(),
                cwe: "CWE-94/CWE-427".to_string(),
                title: "Host tampering".to_string(),
                file: "scripts/eval.sh".to_string(),
                line: 5,
                snippet: "export LD_PRELOAD=/tmp/x.so".to_string(),
                message: "Linker preload".to_string(),
                remediation: "Block LD_PRELOAD".to_string(),
                pack: None,
            });
        let opts = ComplianceOptions {
            org: Some("SecOps".to_string()),
            repo_label: Some("agent-runner".to_string()),
            timestamp_override: Some("2026-12-08T12:00:00Z".to_string()),
        };
        let rep = build_compliance_report(&map, &[], Path::new(&map.root), &opts);
        assert_eq!(rep.schema_version, 3);
        assert_eq!(rep.overall_posture, OverallPosture::ActionRequired);
        assert_eq!(rep.agent_exploit_guardrails.len(), 4);
        assert_eq!(rep.agent_poison_guardrails.len(), 3);
        assert_eq!(rep.agent_exploit_guardrails[0].hit_count, 1);
        assert_eq!(rep.agent_exploit_guardrails[1].hit_count, 1);
        assert_eq!(rep.agent_exploit_guardrails[2].hit_count, 0);
        assert_eq!(rep.agent_exploit_guardrails[3].hit_count, 0);
        for code in ["CC6.1", "CC7.1", "CC8.1"] {
            let row = rep
                .soc2_controls
                .iter()
                .find(|r| r.control_id == code)
                .unwrap();
            assert_eq!(row.status, ControlStatus::Fail, "expected {code} FAIL");
        }
        let md = render_compliance_markdown(&rep);
        let html = render_compliance_html(&rep);
        assert!(md.contains("AP-AGENT-EXPLOIT-001"));
        assert!(md.contains("AP-AGENT-EXPLOIT-004"));
        assert!(md.contains("AP-AGENT-POISON-001"));
        assert!(html.contains("AP-AGENT-EXPLOIT-002"));
        assert!(html.contains("AP-AGENT-POISON-002"));
        assert!(html.contains("(schema v3)"));
        assert!(!md.contains("CANARY_SECRET_X"));
        assert!(!html.contains("CANARY_SECRET_X"));
    }
}
