//! Offline EU Cyber Resilience Act (CRA — Regulation (EU) 2024/2847) evidence pack generator
//! (`ap scan --cra-pack <OUT_DIR>`).
//!
//! Produces a deterministic, 100% offline, zero-source-retention compliance directory bundle:
//! 1. `bom-cyclonedx-1.6.json`: Unified CycloneDX 1.6 SBOM + CBOM aligned with German
//!    BSI TR-03183-2 required metadata, static offline manifest parsing (`Cargo.toml`/`Cargo.lock`,
//!    `package.json`/`package-lock.json`, `go.mod`, `requirements.txt`/`pyproject.toml`), PURLs,
//!    licenses, lockfile hashes, 10-language AST PQC `cryptoProperties`, and dependency graph.
//! 2. `enisa-article14-24h-early-warning.{md,json}`: EU CRA Article 14(2)(a) 24-hour early warning
//!    notification template with auto-populated risk counts, PURLs, zero-source findings, and
//!    mandatory EU CSIRT / ENISA Single Reporting Platform (SRP) checklist placeholders.
//! 3. `enisa-article14-72h-notification.{md,json}`: EU CRA Article 14(2)(b) 72-hour vulnerability
//!    notification template with severity assessment, preliminary impact analysis, interim
//!    mitigations, patch-plan placeholders, and SOC 2 / EU CRA / CNSA 2.0 / MCP / Agent-Exploit
//!    compliance cross-mapping.
//! 4. `audit.chain.jsonl`: Pure-Rust BLAKE3 hash-chained tamper-evident audit log chaining every
//!    generated CRA evidence artifact and the compliance summary attestation digest.
//! 5. `MANIFEST.sha256`: Deterministic SHA-256 verification manifest covering every generated file.

use crate::cbom::{self, CbomSummary, CBOM_SCHEMA_URI, CBOM_SPEC_VERSION};
use crate::compliance::{
    self, civil_from_days, cnsa2_migration_target, escape_md_inline, sanitize_evidence_path,
    sanitize_org_name, sanitize_repo_label, sha256_hex, strip_controls, utc_rfc3339_now,
    ComplianceOptions, ComplianceReport, AGENT_EXPLOIT_GUARDRAIL_SPECS,
    AGENT_POISON_GUARDRAIL_SPECS,
};
use crate::sarif::GUARD_REGRESSION_RULE_ID;
use crate::security_rules::{RuleMetadata, SeverityLevel};
use crate::surface::SurfaceMap;
use crate::SKIP_DIRS;
use ignore::WalkBuilder;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;

pub const CRA_PACK_SCHEMA_VERSION: u32 = 1;
pub const CRA_REGULATION_LABEL: &str = "EU Cyber Resilience Act — Regulation (EU) 2024/2847";
pub const BSI_TR_03183_2_PROFILE: &str = "BSI TR-03183-2 v2.0.0";

pub const FILE_AUDIT_CHAIN_JSONL: &str = "audit.chain.jsonl";
pub const FILE_BOM_CYCLONEDX: &str = "bom-cyclonedx-1.6.json";
pub const FILE_ENISA_24H_JSON: &str = "enisa-article14-24h-early-warning.json";
pub const FILE_ENISA_24H_MD: &str = "enisa-article14-24h-early-warning.md";
pub const FILE_ENISA_72H_JSON: &str = "enisa-article14-72h-notification.json";
pub const FILE_ENISA_72H_MD: &str = "enisa-article14-72h-notification.md";
pub const FILE_MANIFEST_SHA256: &str = "MANIFEST.sha256";
pub const AUDIT_CHAIN_GENESIS_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

const MAX_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;
const MAX_MANIFEST_FILES: usize = 256;

// ---------------------------------------------------------------------------
// Data models
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct CraPackOptions {
    pub org: Option<String>,
    pub repo_label: Option<String>,
    pub timestamp_override: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SbomComponent {
    pub ecosystem: String,
    pub name: String,
    pub version: String,
    pub purl: String,
    pub bom_ref: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hash_alg: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hash_hex: Option<String>,
    pub manifest: String,
}

#[derive(Debug, Clone, Default)]
pub struct SbomInventory {
    pub root_name: Option<String>,
    pub root_version: Option<String>,
    pub root_license: Option<String>,
    pub root_ecosystem: Option<String>,
    pub components: Vec<SbomComponent>,
    /// Directed dependency edges `(from_bom_ref -> set of to_bom_ref)`.
    pub dep_edges: BTreeMap<String, BTreeSet<String>>,
    pub scanned_manifests: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct CraPackFile {
    pub filename: &'static str,
    pub bytes: Vec<u8>,
    pub sha256: String,
}

#[derive(Debug, Clone)]
pub struct CraPackBundle {
    pub generated_at_utc: String,
    pub org_name: String,
    pub repo_label: String,
    pub sbom_component_count: usize,
    pub cbom_asset_count: usize,
    pub files: Vec<CraPackFile>,
    pub manifest_sha256_text: String,
}

#[derive(Debug, Clone, Serialize)]
struct SanitizedFindingRow {
    rule_id: String,
    category: String,
    severity: String,
    cwe: String,
    file: String,
    line: usize,
    title: String,
    remediation: String,
}

// ---------------------------------------------------------------------------
// Timestamp arithmetic (pure-Rust RFC-3339 UTC + delta hours)
// ---------------------------------------------------------------------------

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let mp = if m > 2 { m - 3 } else { m + 9 } as u64;
    let doy = (153 * mp + 2) / 5 + u64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

fn parse_rfc3339_utc_secs(ts: &str) -> Option<i64> {
    let s = ts.trim();
    let bytes = s.as_bytes();
    if s.len() < 20
        || !s.ends_with('Z')
        || bytes.get(4) != Some(&b'-')
        || bytes.get(7) != Some(&b'-')
        || !matches!(bytes.get(10), Some(b'T' | b't'))
        || bytes.get(13) != Some(&b':')
        || bytes.get(16) != Some(&b':')
    {
        return None;
    }
    let y: i64 = s.get(0..4)?.parse().ok()?;
    let mo: u32 = s.get(5..7)?.parse().ok()?;
    let d: u32 = s.get(8..10)?.parse().ok()?;
    let hh: i64 = s.get(11..13)?.parse().ok()?;
    let mm: i64 = s.get(14..16)?.parse().ok()?;
    let ss_raw: i64 = s.get(17..19)?.parse().ok()?;
    if !(1..=12).contains(&mo)
        || !(1..=31).contains(&d)
        || !(0..=23).contains(&hh)
        || !(0..=59).contains(&mm)
        || !(0..=60).contains(&ss_raw)
    {
        return None;
    }
    // Clamp RFC-3339 leap second (:60) to :59 so CycloneDX 1.6 / strict validators never reject :60.
    let ss = ss_raw.min(59);
    let days = days_from_civil(y, mo, d);
    Some(days * 86_400 + hh * 3600 + mm * 60 + ss)
}

fn normalize_rfc3339_utc_timestamp(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.get(17..19) == Some("60") {
        if let Some(secs) = parse_rfc3339_utc_secs(trimmed) {
            return format_utc_secs(secs);
        }
    }
    trimmed.to_string()
}

fn format_utc_secs(secs: i64) -> String {
    let (y, mo, d) = civil_from_days(secs.div_euclid(86_400));
    let rem = secs.rem_euclid(86_400);
    format!(
        "{y:04}-{mo:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

fn add_hours_rfc3339(ts: &str, hours: i64) -> String {
    match parse_rfc3339_utc_secs(ts) {
        Some(secs) => format_utc_secs(secs.saturating_add(hours.saturating_mul(3600))),
        None => format!("[+{hours}h FROM SCAN TIMESTAMP]"),
    }
}

// ---------------------------------------------------------------------------
// PURL, slug, UUID & SRI base64-to-hex utilities (zero external crates)
// ---------------------------------------------------------------------------

fn purl_encode_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        let safe = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~');
        if safe {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn build_purl(ecosystem: &str, name: &str, version: &str) -> String {
    let clean_name = strip_controls(name);
    let clean_ver = strip_controls(version);
    let encoded_name = match ecosystem {
        "npm" => {
            if let Some((scope, pkg)) = clean_name.split_once('/') {
                format!(
                    "{}/{}",
                    purl_encode_component(scope),
                    purl_encode_component(pkg)
                )
            } else {
                purl_encode_component(&clean_name)
            }
        }
        "golang" => clean_name
            .split('/')
            .map(purl_encode_component)
            .collect::<Vec<_>>()
            .join("/"),
        "pypi" => {
            let norm = normalize_pypi_name(&clean_name);
            purl_encode_component(&norm)
        }
        _ => purl_encode_component(&clean_name),
    };
    if clean_ver.is_empty() || clean_ver == "unknown" {
        format!("pkg:{ecosystem}/{encoded_name}")
    } else {
        format!(
            "pkg:{ecosystem}/{encoded_name}@{}",
            purl_encode_component(&clean_ver)
        )
    }
}

fn normalize_pypi_name(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_dash = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if matches!(ch, '-' | '_' | '.') && !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    out.trim_end_matches('-').to_string()
}

fn slugify(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        "workspace".to_string()
    } else {
        trimmed.to_string()
    }
}

fn deterministic_urn_uuid(seed: &str) -> String {
    let hex = sha256_hex(seed.as_bytes());
    let p1 = hex.get(0..8).unwrap_or("00000000");
    let p2 = hex.get(8..12).unwrap_or("0000");
    let p3 = hex.get(13..16).unwrap_or("000");
    let var_nibble = hex
        .get(16..18)
        .and_then(|s| u8::from_str_radix(s, 16).ok())
        .unwrap_or(0)
        & 0x3f
        | 0x80;
    let p4 = format!("{var_nibble:02x}{}", hex.get(18..20).unwrap_or("00"));
    let p5 = hex.get(20..32).unwrap_or("000000000000");
    format!("urn:uuid:{p1}-{p2}-4{p3}-{p4}-{p5}")
}

fn sanitize_cra_supplier_name(raw: &str) -> String {
    let cleaned = strip_controls(raw);
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        "unspecified".to_string()
    } else {
        trimmed.to_string()
    }
}

fn is_valid_spdx_id_token(tok: &str, is_exception: bool) -> bool {
    if !is_exception {
        if let Some((doc_ref, lic_ref)) = tok.split_once(':') {
            return doc_ref.starts_with("DocumentRef-")
                && doc_ref.len() > "DocumentRef-".len()
                && lic_ref.starts_with("LicenseRef-")
                && lic_ref.len() > "LicenseRef-".len()
                && doc_ref
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
                && lic_ref
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'));
        }
    }
    let base = if !is_exception {
        tok.strip_suffix('+').unwrap_or(tok)
    } else {
        tok
    };
    if base.is_empty()
        || matches!(base, "AND" | "OR" | "WITH")
        || !base
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric())
        || !base
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
    {
        return false;
    }
    let upper = base.to_ascii_uppercase();
    if matches!(
        upper.as_str(),
        "UNLICENSED"
            | "NONE"
            | "NOASSERTION"
            | "UNKNOWN"
            | "PROPRIETARY"
            | "PRIVATE"
            | "CUSTOM"
            | "COMMERCIAL"
            | "INTERNAL"
            | "ALL-RIGHTS-RESERVED"
    ) {
        return false;
    }
    if base.contains(['-', '.']) || base.bytes().any(|b| b.is_ascii_digit()) {
        return true;
    }
    !is_exception
        && matches!(
            base,
            "MIT"
                | "ISC"
                | "Zlib"
                | "Unlicense"
                | "WTFPL"
                | "PostgreSQL"
                | "OpenSSL"
                | "curl"
                | "NCSA"
                | "Vim"
                | "ICU"
                | "TCL"
                | "FSFAP"
                | "JSON"
                | "Beerware"
                | "Fair"
                | "MirOS"
                | "MulanPSL"
                | "Python"
                | "Ruby"
                | "SGI"
                | "X11"
                | "Zend"
                | "bzip2"
        )
}

fn is_valid_spdx_expression(expr: &str) -> bool {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Expect {
        Operand,
        OperatorOrClose,
        ExceptionId,
    }

    let mut tokens: Vec<String> = Vec::new();
    let mut cur = String::new();
    for ch in expr.chars() {
        if ch == '(' || ch == ')' {
            if !cur.is_empty() {
                tokens.push(std::mem::take(&mut cur));
            }
            tokens.push(ch.to_string());
        } else if ch.is_ascii_whitespace() {
            if !cur.is_empty() {
                tokens.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(ch);
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    if tokens.is_empty() {
        return false;
    }

    let mut state = Expect::Operand;
    let mut depth = 0usize;
    let mut saw_any = false;
    let mut last_was_license_id = false;

    for tok in &tokens {
        match tok.as_str() {
            "(" => {
                if state != Expect::Operand {
                    return false;
                }
                depth += 1;
                last_was_license_id = false;
            }
            ")" => {
                if state != Expect::OperatorOrClose || depth == 0 {
                    return false;
                }
                depth -= 1;
                last_was_license_id = false;
            }
            "AND" | "OR" => {
                if state != Expect::OperatorOrClose {
                    return false;
                }
                state = Expect::Operand;
                last_was_license_id = false;
            }
            "WITH" => {
                if state != Expect::OperatorOrClose || !last_was_license_id {
                    return false;
                }
                state = Expect::ExceptionId;
                last_was_license_id = false;
            }
            other => match state {
                Expect::Operand => {
                    if !is_valid_spdx_id_token(other, false) {
                        return false;
                    }
                    saw_any = true;
                    state = Expect::OperatorOrClose;
                    last_was_license_id = true;
                }
                Expect::ExceptionId => {
                    if !is_valid_spdx_id_token(other, true) {
                        return false;
                    }
                    state = Expect::OperatorOrClose;
                    last_was_license_id = false;
                }
                Expect::OperatorOrClose => return false,
            },
        }
    }

    saw_any && depth == 0 && state == Expect::OperatorOrClose
}

fn cyclonedx_license_choice(raw: &str) -> Option<Value> {
    let cleaned = strip_controls(raw);
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return None;
    }
    if is_valid_spdx_expression(trimmed) {
        Some(json!([{ "expression": trimmed }]))
    } else {
        Some(json!([{ "license": { "name": trimmed } }]))
    }
}

fn decode_base64_to_hex(input: &str) -> Option<String> {
    let bytes: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if bytes.is_empty() || bytes.len() % 4 != 0 {
        return None;
    }
    let val = |b: u8| -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let mut raw = Vec::with_capacity((bytes.len() / 4) * 3);
    for chunk in bytes.chunks_exact(4) {
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        raw.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            let c = val(chunk[2])?;
            raw.push((b << 4) | (c >> 2));
            if chunk[3] != b'=' {
                let d = val(chunk[3])?;
                raw.push((c << 6) | d);
            }
        }
    }
    let mut hex = String::with_capacity(raw.len() * 2);
    for b in raw {
        hex.push_str(&format!("{b:02x}"));
    }
    Some(hex)
}

fn parse_sri_hash(integrity: &str) -> Option<(String, String)> {
    let trimmed = integrity.trim();
    let (alg_raw, b64) = trimmed.split_once('-')?;
    let alg = match alg_raw.to_ascii_lowercase().as_str() {
        "sha256" => "SHA-256",
        "sha384" => "SHA-384",
        "sha512" => "SHA-512",
        _ => return None,
    };
    let hex = decode_base64_to_hex(b64)?;
    let expected_len = match alg {
        "SHA-256" => 64,
        "SHA-384" => 96,
        "SHA-512" => 128,
        _ => return None,
    };
    if hex.len() == expected_len {
        Some((alg.to_string(), hex))
    } else {
        None
    }
}

fn is_valid_hex_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

// ---------------------------------------------------------------------------
// Static offline SBOM manifest parsers (zero network, zero external crates)
// ---------------------------------------------------------------------------

fn strip_toml_inline_comment(raw: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escape = false;
    for (idx, ch) in raw.char_indices() {
        if escape {
            escape = false;
            continue;
        }
        match ch {
            '\\' if in_double => escape = true,
            '"' if !in_single => in_double = !in_double,
            '\'' if !in_double => in_single = !in_single,
            '#' if !in_single && !in_double => return &raw[..idx],
            _ => {}
        }
    }
    raw
}

fn parse_toml_string_val(raw: &str) -> Option<String> {
    let s = strip_toml_inline_comment(raw).trim();
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        return Some(strip_controls(&s[1..s.len() - 1]));
    }
    if s.len() >= 2 && s.starts_with('\'') && s.ends_with('\'') {
        return Some(strip_controls(&s[1..s.len() - 1]));
    }
    None
}

fn extract_inline_table_field(table: &str, key: &str) -> Option<String> {
    let mut rest = table;
    while let Some(pos) = rest.find(key) {
        let before_ok = pos == 0
            || !rest.as_bytes()[pos - 1].is_ascii_alphanumeric()
                && rest.as_bytes()[pos - 1] != b'_';
        let after = &rest[pos + key.len()..];
        let trimmed = after.trim_start();
        if before_ok && trimmed.starts_with('=') {
            let val_part = trimmed[1..].trim_start();
            if let Some(q) = val_part.chars().next().filter(|c| *c == '"' || *c == '\'') {
                if let Some(end_q) = val_part[1..].find(q) {
                    return Some(strip_controls(&val_part[1..1 + end_q]));
                }
            }
        }
        rest = after;
    }
    None
}

fn clean_version_spec(raw: &str) -> String {
    let cleaned = strip_controls(raw);
    let trimmed = cleaned
        .trim()
        .trim_start_matches(['^', '~', '=', '>', '<', ' '])
        .split([',', ';', ' '])
        .next()
        .unwrap_or("")
        .trim();
    if trimmed.is_empty() || trimmed == "*" {
        "unknown".to_string()
    } else {
        trimmed.to_string()
    }
}

fn parse_cargo_toml(
    content: &str,
    rel_manifest: &str,
    is_root_level: bool,
    has_sibling_lock: bool,
    inv: &mut SbomInventory,
) {
    let mut section = String::new();
    let mut pkg_name: Option<String> = None;
    let mut pkg_version: Option<String> = None;
    let mut pkg_license: Option<String> = None;
    let mut ws_version: Option<String> = None;
    let mut ws_license: Option<String> = None;

    for raw_line in content.lines() {
        let line = strip_toml_inline_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line
                .trim_matches(|c| c == '[' || c == ']')
                .trim()
                .to_string();
            continue;
        }
        let Some((k_raw, v_raw)) = line.split_once('=') else {
            continue;
        };
        let key = k_raw.trim().trim_matches('"');
        let val = v_raw.trim();

        match section.as_str() {
            "package" => match key {
                "name" => pkg_name = parse_toml_string_val(val),
                "version" => {
                    if let Some(v) = parse_toml_string_val(val) {
                        pkg_version = Some(v);
                    }
                }
                "license" => {
                    if let Some(l) = parse_toml_string_val(val) {
                        pkg_license = Some(l);
                    }
                }
                _ => {}
            },
            "workspace.package" => match key {
                "version" => ws_version = parse_toml_string_val(val),
                "license" => ws_license = parse_toml_string_val(val),
                _ => {}
            },
            "dependencies" | "workspace.dependencies" if !has_sibling_lock => {
                if key.is_empty() || val.contains("path =") || val.contains("path=") {
                    continue;
                }
                let ver_opt = parse_toml_string_val(val)
                    .or_else(|| extract_inline_table_field(val, "version"));
                let version = ver_opt
                    .map(|v| clean_version_spec(&v))
                    .unwrap_or_else(|| "unknown".to_string());
                let purl = build_purl("cargo", key, &version);
                inv.components.push(SbomComponent {
                    ecosystem: "cargo".to_string(),
                    name: strip_controls(key),
                    version,
                    bom_ref: purl.clone(),
                    purl,
                    license: None,
                    hash_alg: None,
                    hash_hex: None,
                    manifest: rel_manifest.to_string(),
                });
            }
            _ => {}
        }
    }

    if is_root_level {
        if inv.root_name.is_none() {
            inv.root_name = pkg_name;
        }
        if inv.root_version.is_none() {
            inv.root_version = pkg_version.or(ws_version);
        }
        if inv.root_license.is_none() {
            inv.root_license = pkg_license.or(ws_license);
        }
        if inv.root_ecosystem.is_none() {
            inv.root_ecosystem = Some("cargo".to_string());
        }
    }
}

fn parse_cargo_lock(content: &str, rel_manifest: &str, inv: &mut SbomInventory) {
    #[derive(Default)]
    struct RawPkg {
        name: String,
        version: String,
        source: Option<String>,
        checksum: Option<String>,
        deps: Vec<String>,
    }

    let mut packages: Vec<RawPkg> = Vec::new();
    let mut cur: Option<RawPkg> = None;
    let mut in_deps_array = false;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line == "[[package]]" {
            if let Some(p) = cur.take() {
                if !p.name.is_empty() && !p.version.is_empty() {
                    packages.push(p);
                }
            }
            cur = Some(RawPkg::default());
            in_deps_array = false;
            continue;
        }
        let Some(pkg) = cur.as_mut() else {
            continue;
        };
        if in_deps_array {
            if line.contains(']') {
                in_deps_array = false;
            }
            for item in extract_quoted_strings(line) {
                pkg.deps.push(item);
            }
            continue;
        }
        let Some((k_raw, v_raw)) = line.split_once('=') else {
            continue;
        };
        let key = k_raw.trim();
        let val = v_raw.trim();
        match key {
            "name" => {
                if let Some(s) = parse_toml_string_val(val) {
                    pkg.name = s;
                }
            }
            "version" => {
                if let Some(s) = parse_toml_string_val(val) {
                    pkg.version = s;
                }
            }
            "source" => {
                pkg.source = parse_toml_string_val(val);
            }
            "checksum" => {
                pkg.checksum = parse_toml_string_val(val).filter(|h| is_valid_hex_sha256(h));
            }
            "dependencies" => {
                for item in extract_quoted_strings(val) {
                    pkg.deps.push(item);
                }
                if !val.contains(']') {
                    in_deps_array = true;
                }
            }
            _ => {}
        }
    }
    if let Some(p) = cur {
        if !p.name.is_empty() && !p.version.is_empty() {
            packages.push(p);
        }
    }

    // Build lookup by (name, version) and by unique name
    let mut by_name: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut by_name_ver: BTreeMap<(String, String), String> = BTreeMap::new();
    for p in &packages {
        if p.source.is_none() {
            continue; // workspace member crate, not third-party dependency
        }
        let purl = build_purl("cargo", &p.name, &p.version);
        by_name
            .entry(p.name.clone())
            .or_default()
            .push(purl.clone());
        by_name_ver.insert((p.name.clone(), p.version.clone()), purl.clone());
        inv.components.push(SbomComponent {
            ecosystem: "cargo".to_string(),
            name: p.name.clone(),
            version: p.version.clone(),
            bom_ref: purl.clone(),
            purl,
            license: None,
            hash_alg: p.checksum.as_ref().map(|_| "SHA-256".to_string()),
            hash_hex: p.checksum.clone(),
            manifest: rel_manifest.to_string(),
        });
    }

    // Populate dependency edges between third-party packages
    for p in &packages {
        if p.source.is_none() {
            continue;
        }
        let from_ref = build_purl("cargo", &p.name, &p.version);
        let entry = inv.dep_edges.entry(from_ref).or_default();
        for dep_spec in &p.deps {
            let mut parts = dep_spec.split_whitespace();
            let Some(dep_name) = parts.next() else {
                continue;
            };
            if let Some(dep_ver) = parts.next() {
                if let Some(target_ref) =
                    by_name_ver.get(&(dep_name.to_string(), dep_ver.to_string()))
                {
                    entry.insert(target_ref.clone());
                    continue;
                }
            }
            if let Some(targets) = by_name.get(dep_name) {
                if let Some(first) = targets.first() {
                    entry.insert(first.clone());
                }
            }
        }
    }
}

fn extract_quoted_strings(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quote = false;
    let mut esc = false;
    for ch in line.chars() {
        if esc {
            cur.push(ch);
            esc = false;
            continue;
        }
        if in_quote {
            if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                out.push(strip_controls(&cur));
                cur.clear();
                in_quote = false;
            } else {
                cur.push(ch);
            }
        } else if ch == '"' {
            in_quote = true;
        }
    }
    out
}

fn parse_package_json(
    content: &str,
    rel_manifest: &str,
    is_root_level: bool,
    has_sibling_lock: bool,
    inv: &mut SbomInventory,
) {
    let Ok(val) = serde_json::from_str::<Value>(content) else {
        return;
    };
    if is_root_level {
        if inv.root_name.is_none() {
            inv.root_name = val
                .get("name")
                .and_then(Value::as_str)
                .map(strip_controls)
                .filter(|s| !s.is_empty());
        }
        if inv.root_version.is_none() {
            inv.root_version = val
                .get("version")
                .and_then(Value::as_str)
                .map(strip_controls)
                .filter(|s| !s.is_empty());
        }
        if inv.root_license.is_none() {
            inv.root_license = val
                .get("license")
                .and_then(Value::as_str)
                .map(strip_controls)
                .filter(|s| !s.is_empty());
        }
        if inv.root_ecosystem.is_none() {
            inv.root_ecosystem = Some("npm".to_string());
        }
    }
    if has_sibling_lock {
        return;
    }
    for field in ["dependencies", "optionalDependencies", "peerDependencies"] {
        if let Some(map) = val.get(field).and_then(Value::as_object) {
            for (name, ver_v) in map {
                let raw_ver = ver_v.as_str().unwrap_or("");
                if raw_ver.starts_with("file:") || raw_ver.starts_with("workspace:") {
                    continue;
                }
                let version = clean_version_spec(raw_ver);
                let purl = build_purl("npm", name, &version);
                inv.components.push(SbomComponent {
                    ecosystem: "npm".to_string(),
                    name: strip_controls(name),
                    version,
                    bom_ref: purl.clone(),
                    purl,
                    license: None,
                    hash_alg: None,
                    hash_hex: None,
                    manifest: rel_manifest.to_string(),
                });
            }
        }
    }
}

fn parse_package_lock_json(content: &str, rel_manifest: &str, inv: &mut SbomInventory) {
    let Ok(val) = serde_json::from_str::<Value>(content) else {
        return;
    };
    let mut name_to_ref: BTreeMap<String, String> = BTreeMap::new();
    let mut pending_edges: Vec<(String, Vec<String>)> = Vec::new();

    if let Some(pkgs) = val.get("packages").and_then(Value::as_object) {
        for (pkg_path, meta) in pkgs {
            if pkg_path.is_empty() {
                continue;
            }
            let Some(obj) = meta.as_object() else {
                continue;
            };
            if obj.get("link").and_then(Value::as_bool) == Some(true) {
                continue;
            }
            let name = obj
                .get("name")
                .and_then(Value::as_str)
                .map(strip_controls)
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    pkg_path
                        .rsplit("node_modules/")
                        .next()
                        .map(strip_controls)
                        .filter(|s| !s.is_empty())
                });
            let Some(name) = name else { continue };
            let version = obj
                .get("version")
                .and_then(Value::as_str)
                .map(strip_controls)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "unknown".to_string());
            let license = obj
                .get("license")
                .and_then(Value::as_str)
                .map(strip_controls)
                .filter(|s| !s.is_empty());
            let (hash_alg, hash_hex) = obj
                .get("integrity")
                .and_then(Value::as_str)
                .and_then(parse_sri_hash)
                .map(|(a, h)| (Some(a), Some(h)))
                .unwrap_or((None, None));
            let purl = build_purl("npm", &name, &version);
            name_to_ref
                .entry(name.clone())
                .or_insert_with(|| purl.clone());
            if let Some(deps) = obj.get("dependencies").and_then(Value::as_object) {
                pending_edges.push((purl.clone(), deps.keys().cloned().collect()));
            }
            inv.components.push(SbomComponent {
                ecosystem: "npm".to_string(),
                name,
                version,
                bom_ref: purl.clone(),
                purl,
                license,
                hash_alg,
                hash_hex,
                manifest: rel_manifest.to_string(),
            });
        }
    } else if let Some(deps) = val.get("dependencies").and_then(Value::as_object) {
        for (name, meta) in deps {
            let Some(obj) = meta.as_object() else {
                continue;
            };
            let version = obj
                .get("version")
                .and_then(Value::as_str)
                .map(strip_controls)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "unknown".to_string());
            let (hash_alg, hash_hex) = obj
                .get("integrity")
                .and_then(Value::as_str)
                .and_then(parse_sri_hash)
                .map(|(a, h)| (Some(a), Some(h)))
                .unwrap_or((None, None));
            let purl = build_purl("npm", name, &version);
            name_to_ref
                .entry(strip_controls(name))
                .or_insert_with(|| purl.clone());
            if let Some(reqs) = obj.get("requires").and_then(Value::as_object) {
                pending_edges.push((purl.clone(), reqs.keys().cloned().collect()));
            }
            inv.components.push(SbomComponent {
                ecosystem: "npm".to_string(),
                name: strip_controls(name),
                version,
                bom_ref: purl.clone(),
                purl,
                license: None,
                hash_alg,
                hash_hex,
                manifest: rel_manifest.to_string(),
            });
        }
    }

    for (from_ref, dep_names) in pending_edges {
        let entry = inv.dep_edges.entry(from_ref).or_default();
        for dn in dep_names {
            if let Some(target) = name_to_ref.get(&dn) {
                entry.insert(target.clone());
            }
        }
    }
}

fn parse_go_mod(content: &str, rel_manifest: &str, is_root_level: bool, inv: &mut SbomInventory) {
    let mut in_require_block = false;
    for raw_line in content.lines() {
        let no_comment = raw_line.split("//").next().unwrap_or("").trim();
        if no_comment.is_empty() {
            continue;
        }
        if is_root_level && inv.root_name.is_none() {
            if let Some(rest) = no_comment.strip_prefix("module ") {
                let mod_name = strip_controls(rest.trim());
                if !mod_name.is_empty() {
                    inv.root_name = Some(mod_name);
                    if inv.root_ecosystem.is_none() {
                        inv.root_ecosystem = Some("golang".to_string());
                    }
                }
                continue;
            }
        }
        if no_comment.starts_with("require (") || no_comment == "require(" {
            in_require_block = true;
            continue;
        }
        if in_require_block {
            if no_comment == ")" {
                in_require_block = false;
                continue;
            }
            let parts: Vec<&str> = no_comment.split_whitespace().collect();
            if parts.len() >= 2 {
                let name = strip_controls(parts[0]);
                let version = strip_controls(parts[1]);
                let purl = build_purl("golang", &name, &version);
                inv.components.push(SbomComponent {
                    ecosystem: "golang".to_string(),
                    name,
                    version,
                    bom_ref: purl.clone(),
                    purl,
                    license: None,
                    hash_alg: None,
                    hash_hex: None,
                    manifest: rel_manifest.to_string(),
                });
            }
            continue;
        }
        if let Some(rest) = no_comment.strip_prefix("require ") {
            let parts: Vec<&str> = rest.split_whitespace().collect();
            if parts.len() >= 2 {
                let name = strip_controls(parts[0]);
                let version = strip_controls(parts[1]);
                let purl = build_purl("golang", &name, &version);
                inv.components.push(SbomComponent {
                    ecosystem: "golang".to_string(),
                    name,
                    version,
                    bom_ref: purl.clone(),
                    purl,
                    license: None,
                    hash_alg: None,
                    hash_hex: None,
                    manifest: rel_manifest.to_string(),
                });
            }
        }
    }
}

fn parse_pep508_requirement(spec: &str) -> Option<(String, String)> {
    let no_marker = spec.split(';').next().unwrap_or("").trim();
    if no_marker.is_empty()
        || no_marker.starts_with('-')
        || no_marker.starts_with('#')
        || no_marker.contains("://")
    {
        return None;
    }
    let name_end = no_marker
        .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')))
        .unwrap_or(no_marker.len());
    let raw_name = no_marker[..name_end].trim();
    if raw_name.is_empty() {
        return None;
    }
    let norm_name = normalize_pypi_name(raw_name);
    if norm_name.is_empty() {
        return None;
    }
    let mut rest = no_marker[name_end..].trim();
    if rest.starts_with('[') {
        if let Some(close) = rest.find(']') {
            rest = rest[close + 1..].trim();
        }
    }
    let version = if let Some(pos) = rest.find(['=', '>', '<', '~', '!']) {
        clean_version_spec(&rest[pos..])
    } else {
        "unknown".to_string()
    };
    Some((norm_name, version))
}

fn parse_requirements_txt(content: &str, rel_manifest: &str, inv: &mut SbomInventory) {
    for raw_line in content.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with('-') {
            continue;
        }
        if let Some((name, version)) = parse_pep508_requirement(line) {
            let purl = build_purl("pypi", &name, &version);
            inv.components.push(SbomComponent {
                ecosystem: "pypi".to_string(),
                name,
                version,
                bom_ref: purl.clone(),
                purl,
                license: None,
                hash_alg: None,
                hash_hex: None,
                manifest: rel_manifest.to_string(),
            });
        }
    }
}

fn parse_pyproject_toml(
    content: &str,
    rel_manifest: &str,
    is_root_level: bool,
    inv: &mut SbomInventory,
) {
    let mut section = String::new();
    let mut in_deps_array = false;
    let mut proj_name: Option<String> = None;
    let mut proj_ver: Option<String> = None;
    let mut proj_lic: Option<String> = None;

    for raw_line in content.lines() {
        let line = strip_toml_inline_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line
                .trim_matches(|c| c == '[' || c == ']')
                .trim()
                .to_string();
            in_deps_array = false;
            continue;
        }
        if in_deps_array {
            for spec in extract_quoted_strings(line) {
                if let Some((name, version)) = parse_pep508_requirement(&spec) {
                    let purl = build_purl("pypi", &name, &version);
                    inv.components.push(SbomComponent {
                        ecosystem: "pypi".to_string(),
                        name,
                        version,
                        bom_ref: purl.clone(),
                        purl,
                        license: None,
                        hash_alg: None,
                        hash_hex: None,
                        manifest: rel_manifest.to_string(),
                    });
                }
            }
            if line.contains(']') {
                in_deps_array = false;
            }
            continue;
        }
        let Some((k_raw, v_raw)) = line.split_once('=') else {
            continue;
        };
        let key = k_raw.trim().trim_matches('"');
        let val = v_raw.trim();

        match section.as_str() {
            "project" | "tool.poetry" => match key {
                "name" => proj_name = parse_toml_string_val(val),
                "version" => proj_ver = parse_toml_string_val(val),
                "license" => {
                    proj_lic = parse_toml_string_val(val)
                        .or_else(|| extract_inline_table_field(val, "text"))
                        .or_else(|| extract_inline_table_field(val, "spdx"));
                }
                "dependencies" if section == "project" => {
                    for spec in extract_quoted_strings(val) {
                        if let Some((name, version)) = parse_pep508_requirement(&spec) {
                            let purl = build_purl("pypi", &name, &version);
                            inv.components.push(SbomComponent {
                                ecosystem: "pypi".to_string(),
                                name,
                                version,
                                bom_ref: purl.clone(),
                                purl,
                                license: None,
                                hash_alg: None,
                                hash_hex: None,
                                manifest: rel_manifest.to_string(),
                            });
                        }
                    }
                    if val.contains('[') && !val.contains(']') {
                        in_deps_array = true;
                    }
                }
                _ => {}
            },
            "tool.poetry.dependencies" => {
                if key.eq_ignore_ascii_case("python") || key.is_empty() {
                    continue;
                }
                let ver_opt = parse_toml_string_val(val)
                    .or_else(|| extract_inline_table_field(val, "version"));
                let version = ver_opt
                    .map(|v| clean_version_spec(&v))
                    .unwrap_or_else(|| "unknown".to_string());
                let name = normalize_pypi_name(key);
                if name.is_empty() {
                    continue;
                }
                let purl = build_purl("pypi", &name, &version);
                inv.components.push(SbomComponent {
                    ecosystem: "pypi".to_string(),
                    name,
                    version,
                    bom_ref: purl.clone(),
                    purl,
                    license: None,
                    hash_alg: None,
                    hash_hex: None,
                    manifest: rel_manifest.to_string(),
                });
            }
            _ => {}
        }
    }

    if is_root_level {
        if inv.root_name.is_none() {
            inv.root_name = proj_name;
        }
        if inv.root_version.is_none() {
            inv.root_version = proj_ver;
        }
        if inv.root_license.is_none() {
            inv.root_license = proj_lic;
        }
        if inv.root_ecosystem.is_none() {
            inv.root_ecosystem = Some("pypi".to_string());
        }
    }
}

fn is_manifest_filename(fname: &str) -> bool {
    matches!(
        fname,
        "Cargo.toml"
            | "Cargo.lock"
            | "package.json"
            | "package-lock.json"
            | "go.mod"
            | "requirements.txt"
            | "pyproject.toml"
    )
}

fn read_bounded_utf8(path: &Path) -> Option<String> {
    let sm = fs::symlink_metadata(path).ok()?;
    if sm.file_type().is_symlink() || !sm.is_file() || sm.len() > MAX_MANIFEST_BYTES {
        return None;
    }
    let file = fs::File::open(path).ok()?;
    let mut buf = Vec::new();
    file.take(MAX_MANIFEST_BYTES + 1)
        .read_to_end(&mut buf)
        .ok()?;
    if (buf.len() as u64) > MAX_MANIFEST_BYTES {
        return None;
    }
    Some(String::from_utf8_lossy(&buf).into_owned())
}

/// Statically discover & parse repository dependency manifests offline (no network,
/// symlink-safe, root-contained, deduplicated & deterministically sorted).
pub fn collect_sbom_inventory(scanned_root: &Path, root_hints: &[&str]) -> SbomInventory {
    let mut inv = SbomInventory::default();
    let root_dir = if scanned_root.is_file() {
        scanned_root.parent().unwrap_or(scanned_root)
    } else {
        scanned_root
    };
    let Ok(canon_root) = fs::canonicalize(root_dir) else {
        return inv;
    };

    let mut manifest_paths: Vec<PathBuf> = Vec::new();
    let walker = WalkBuilder::new(root_dir)
        .hidden(false)
        .git_ignore(true)
        .git_global(false)
        .git_exclude(false)
        .filter_entry(|e| {
            if e.depth() == 0 {
                return true;
            }
            let nm = e.file_name().to_string_lossy();
            if SKIP_DIRS.contains(&nm.as_ref()) {
                return false;
            }
            if matches!(
                nm.to_ascii_lowercase().as_str(),
                "test" | "tests" | "fixtures" | "testdata" | "node_modules" | "target" | "vendor"
            ) {
                return false;
            }
            true
        })
        .build();

    for entry in walker.flatten() {
        if manifest_paths.len() >= MAX_MANIFEST_FILES {
            break;
        }
        let p = entry.path();
        let Some(fname) = p.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if !is_manifest_filename(fname) {
            continue;
        }
        let Ok(sm) = fs::symlink_metadata(p) else {
            continue;
        };
        if sm.file_type().is_symlink() || !sm.is_file() {
            continue;
        }
        let Ok(canon_p) = fs::canonicalize(p) else {
            continue;
        };
        if !canon_p.starts_with(&canon_root) {
            continue;
        }
        manifest_paths.push(p.to_path_buf());
    }

    manifest_paths.sort();

    // Index lockfile presence per directory so manifest fallback avoids noisy unpinned duplicates
    let mut dirs_with_cargo_lock: BTreeSet<PathBuf> = BTreeSet::new();
    let mut dirs_with_npm_lock: BTreeSet<PathBuf> = BTreeSet::new();
    for p in &manifest_paths {
        let Some(parent) = p.parent() else { continue };
        match p.file_name().and_then(|s| s.to_str()) {
            Some("Cargo.lock") => {
                dirs_with_cargo_lock.insert(parent.to_path_buf());
            }
            Some("package-lock.json") => {
                dirs_with_npm_lock.insert(parent.to_path_buf());
            }
            _ => {}
        }
    }

    // Parse root-level manifests first, then nested manifests
    manifest_paths.sort_by(|a, b| {
        let da = a.components().count();
        let db = b.components().count();
        da.cmp(&db).then_with(|| a.cmp(b))
    });

    for p in &manifest_paths {
        let Some(fname) = p.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let Some(content) = read_bounded_utf8(p) else {
            continue;
        };
        let rel_raw = p
            .strip_prefix(root_dir)
            .unwrap_or(p)
            .to_string_lossy()
            .replace('\\', "/");
        let rel_manifest = sanitize_evidence_path(&rel_raw, root_hints);
        let parent = p.parent().unwrap_or(root_dir);
        let is_root_level = parent == root_dir;
        inv.scanned_manifests.push(rel_manifest.clone());

        match fname {
            "Cargo.toml" => {
                let has_lock = dirs_with_cargo_lock.contains(parent)
                    || dirs_with_cargo_lock.contains(root_dir);
                parse_cargo_toml(&content, &rel_manifest, is_root_level, has_lock, &mut inv);
            }
            "Cargo.lock" => parse_cargo_lock(&content, &rel_manifest, &mut inv),
            "package.json" => {
                let has_lock = dirs_with_npm_lock.contains(parent);
                parse_package_json(&content, &rel_manifest, is_root_level, has_lock, &mut inv);
            }
            "package-lock.json" => parse_package_lock_json(&content, &rel_manifest, &mut inv),
            "go.mod" => parse_go_mod(&content, &rel_manifest, is_root_level, &mut inv),
            "requirements.txt" => parse_requirements_txt(&content, &rel_manifest, &mut inv),
            "pyproject.toml" => {
                parse_pyproject_toml(&content, &rel_manifest, is_root_level, &mut inv)
            }
            _ => {}
        }
    }

    // Deterministic dedup & sort (merge richer metadata like license/hash when same PURL appears)
    let mut by_purl: BTreeMap<String, SbomComponent> = BTreeMap::new();
    for comp in inv.components.drain(..) {
        match by_purl.get_mut(&comp.purl) {
            Some(existing) => {
                if existing.license.is_none() && comp.license.is_some() {
                    existing.license = comp.license;
                }
                if existing.hash_hex.is_none() && comp.hash_hex.is_some() {
                    existing.hash_alg = comp.hash_alg;
                    existing.hash_hex = comp.hash_hex;
                }
            }
            None => {
                by_purl.insert(comp.purl.clone(), comp);
            }
        }
    }
    inv.components = by_purl.into_values().collect();
    inv.scanned_manifests.sort();
    inv.scanned_manifests.dedup();
    inv
}

// ---------------------------------------------------------------------------
// Unified CycloneDX 1.6 SBOM + CBOM Builder (BSI TR-03183-2 aligned)
// ---------------------------------------------------------------------------

fn build_unified_cyclonedx_bom(
    inv: &SbomInventory,
    cbom_findings: &[cbom::CbomFinding],
    cbom_summary: &CbomSummary,
    org_name: &str,
    repo_label: &str,
    generated_at_utc: &str,
    root_hints: &[&str],
) -> Value {
    let root_name = inv
        .root_name
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(repo_label);
    let root_version = inv
        .root_version
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or("0.0.0-unversioned");
    let root_eco = inv.root_ecosystem.as_deref().unwrap_or("generic");
    let root_purl = build_purl(root_eco, root_name, root_version);
    let root_bom_ref = format!("root/{}", slugify(root_name));

    let mut components: Vec<Value> = Vec::with_capacity(inv.components.len() + 16);
    let mut valid_refs: BTreeSet<String> = BTreeSet::new();
    let mut root_depends_on: BTreeSet<String> = BTreeSet::new();

    for c in &inv.components {
        valid_refs.insert(c.bom_ref.clone());
        root_depends_on.insert(c.bom_ref.clone());
        let mut obj = json!({
            "type": "library",
            "bom-ref": c.bom_ref,
            "name": c.name,
            "version": c.version,
            "purl": c.purl,
            "properties": [
                {"name": "ap:sbom:ecosystem", "value": c.ecosystem},
                {"name": "ap:sbom:manifest", "value": c.manifest},
            ]
        });
        if let Some(lic_val) = c.license.as_deref().and_then(cyclonedx_license_choice) {
            obj["licenses"] = lic_val;
        }
        if let (Some(ref alg), Some(ref hex)) = (&c.hash_alg, &c.hash_hex) {
            obj["hashes"] = json!([{ "alg": alg, "content": hex }]);
        }
        components.push(obj);
    }

    // Merge 10-language AST PQC cryptographic assets (zero source snippets, sanitized paths)
    let crypto_components = cbom::build_cbom_components(cbom_findings, false, root_hints);
    for cc in crypto_components {
        if let Some(bref) = cc.get("bom-ref").and_then(Value::as_str) {
            valid_refs.insert(bref.to_string());
            root_depends_on.insert(bref.to_string());
        }
        components.push(cc);
    }

    // Build deterministic dependency graph (strictly referentially valid)
    let mut dependencies: Vec<Value> = Vec::new();
    dependencies.push(json!({
        "ref": root_bom_ref,
        "dependsOn": root_depends_on.into_iter().collect::<Vec<_>>(),
    }));
    for (from_ref, targets) in &inv.dep_edges {
        if !valid_refs.contains(from_ref) {
            continue;
        }
        let filtered: Vec<&String> = targets
            .iter()
            .filter(|t| valid_refs.contains(*t) && *t != from_ref)
            .collect();
        if !filtered.is_empty() {
            dependencies.push(json!({
                "ref": from_ref,
                "dependsOn": filtered,
            }));
        }
    }

    let supplier_name = sanitize_cra_supplier_name(org_name);
    let mut serial_seed = format!("{supplier_name}|{repo_label}|{root_purl}|{generated_at_utc}");
    for c in &inv.components {
        serial_seed.push('|');
        serial_seed.push_str(&c.purl);
    }
    for cf in cbom_findings {
        serial_seed.push('|');
        serial_seed.push_str(&cf.algorithm);
    }
    let serial_number = deterministic_urn_uuid(&serial_seed);

    let mut root_comp = json!({
        "type": "application",
        "bom-ref": root_bom_ref,
        "name": root_name,
        "version": root_version,
        "purl": root_purl,
        "supplier": { "name": supplier_name },
    });
    if let Some(lic_val) = inv
        .root_license
        .as_deref()
        .and_then(cyclonedx_license_choice)
    {
        root_comp["licenses"] = lic_val;
    }

    let tool_repo_url = {
        let pkg_repo = env!("CARGO_PKG_REPOSITORY").trim();
        if pkg_repo.is_empty() {
            "https://github.com/xgbtxy/ap"
        } else {
            pkg_repo
        }
    };

    json!({
        "$schema": CBOM_SCHEMA_URI,
        "bomFormat": "CycloneDX",
        "specVersion": CBOM_SPEC_VERSION,
        "serialNumber": serial_number,
        "version": 1,
        "metadata": {
            "timestamp": generated_at_utc,
            "lifecycles": [{ "phase": "build" }],
            "tools": {
                "components": [{
                    "type": "application",
                    "name": "ap",
                    "version": env!("CARGO_PKG_VERSION"),
                    "externalReferences": [{
                        "type": "vcs",
                        "url": tool_repo_url
                    }]
                }]
            },
            "supplier": { "name": supplier_name },
            "component": root_comp,
            "properties": [
                {"name": "bsi:tr-03183-2:profile", "value": BSI_TR_03183_2_PROFILE},
                {"name": "urn:bsi:tr-03183-2:profile", "value": BSI_TR_03183_2_PROFILE},
                {"name": "eu:cra:regulation", "value": "Regulation (EU) 2024/2847"},
                {"name": "ap:sbom:software-components", "value": inv.components.len().to_string()},
                {"name": "ap:sbom:manifests-scanned", "value": inv.scanned_manifests.len().to_string()},
                {"name": "ap:cbom:total-assets", "value": cbom_summary.total_assets.to_string()},
                {"name": "ap:cbom:broken-crypto", "value": cbom_summary.broken_crypto.to_string()},
                {"name": "ap:cbom:quantum-vulnerable", "value": cbom_summary.quantum_vulnerable.to_string()},
                {"name": "ap:cbom:grover-safe", "value": cbom_summary.grover_safe.to_string()},
                {"name": "ap:cbom:pqc-ready", "value": cbom_summary.pqc_ready.to_string()},
                {"name": "ap:cbom:readiness-score-pct", "value": format!("{:.1}", cbom_summary.readiness_score_pct)},
                {"name": "ap:cbom:readiness-grade", "value": cbom_summary.readiness_grade},
            ]
        },
        "components": components,
        "dependencies": dependencies,
    })
}

// ---------------------------------------------------------------------------
// Risk Aggregation & ENISA Article 14(2)(a) 24h + 14(2)(b) 72h Generators
// ---------------------------------------------------------------------------

struct CraRiskSummary {
    all_findings: Vec<SanitizedFindingRow>,
    critical_and_high: Vec<SanitizedFindingRow>,
    critical_count: usize,
    high_count: usize,
    medium_count: usize,
    low_count: usize,
    agent_exploit_count: usize,
    agent_poison_count: usize,
    mcp_guardrail_count: usize,
    cwe_sast_count: usize,
    guard_regression_count: usize,
    agent_exploit_by_rule: BTreeMap<String, usize>,
    agent_poison_by_rule: BTreeMap<String, usize>,
    mcp_by_rule: BTreeMap<String, usize>,
    cwe_inventory: Vec<String>,
    impacted_files: Vec<String>,
}

fn categorize_rule(rule_id: &str) -> &'static str {
    if rule_id.starts_with("AP-AGENT-POISON-") {
        "agent-poison"
    } else if rule_id.starts_with("AP-AGENT-EXPLOIT-") {
        "agent-exploit"
    } else if rule_id.starts_with("AP-MCP-") {
        "mcp-guardrail"
    } else if rule_id == GUARD_REGRESSION_RULE_ID {
        "guard-regression"
    } else if rule_id.starts_with("PQC-") {
        "pqc-crypto"
    } else {
        "cwe-sast"
    }
}

fn collect_cra_risk_summary(map: &SurfaceMap, root_hints: &[&str]) -> CraRiskSummary {
    let mut all_findings: Vec<SanitizedFindingRow> = Vec::new();
    let mut cwe_set: BTreeSet<String> = BTreeSet::new();
    let mut file_set: BTreeSet<String> = BTreeSet::new();
    let mut agent_exploit_by_rule: BTreeMap<String, usize> = BTreeMap::new();
    let mut agent_poison_by_rule: BTreeMap<String, usize> = BTreeMap::new();
    let mut mcp_by_rule: BTreeMap<String, usize> = BTreeMap::new();

    for (rid, _, _, _) in AGENT_EXPLOIT_GUARDRAIL_SPECS {
        agent_exploit_by_rule.insert(rid.to_string(), 0);
    }
    for (rid, _, _, _) in AGENT_POISON_GUARDRAIL_SPECS {
        agent_poison_by_rule.insert(rid.to_string(), 0);
    }

    let mut agent_exploit_count = 0usize;
    let mut agent_poison_count = 0usize;
    let mut mcp_guardrail_count = 0usize;
    let mut cwe_sast_count = 0usize;

    for f in &map.security_findings {
        let clean_rule = strip_controls(&f.rule_id);
        let clean_sev = SeverityLevel::parse(&f.severity)
            .unwrap_or(SeverityLevel::High)
            .as_str()
            .to_string();
        let clean_cwe = strip_controls(&f.cwe);
        let clean_file = sanitize_evidence_path(&f.file, root_hints);
        let cat = categorize_rule(&clean_rule);
        match cat {
            "agent-exploit" => {
                agent_exploit_count += 1;
                *agent_exploit_by_rule.entry(clean_rule.clone()).or_insert(0) += 1;
            }
            "agent-poison" => {
                agent_poison_count += 1;
                *agent_poison_by_rule.entry(clean_rule.clone()).or_insert(0) += 1;
            }
            "mcp-guardrail" => {
                mcp_guardrail_count += 1;
                *mcp_by_rule.entry(clean_rule.clone()).or_insert(0) += 1;
            }
            _ => {
                cwe_sast_count += 1;
            }
        }
        for tok in clean_cwe.split(['/', ',', ';', ' ']) {
            let t = tok.trim();
            if t.starts_with("CWE-") {
                cwe_set.insert(t.to_string());
            }
        }
        file_set.insert(clean_file.clone());
        all_findings.push(SanitizedFindingRow {
            rule_id: clean_rule,
            category: cat.to_string(),
            severity: clean_sev,
            cwe: clean_cwe,
            file: clean_file,
            line: f.line.max(1),
            title: strip_controls(&f.title),
            remediation: strip_controls(&f.remediation),
        });
    }

    let guard_regression_count = map.guard_regressions.len();
    for gr in &map.guard_regressions {
        let clean_file = sanitize_evidence_path(&gr.file, root_hints);
        file_set.insert(clean_file.clone());
        cwe_set.insert("CWE-284".to_string());
        cwe_set.insert("CWE-693".to_string());
        all_findings.push(SanitizedFindingRow {
            rule_id: GUARD_REGRESSION_RULE_ID.to_string(),
            category: "guard-regression".to_string(),
            severity: "high".to_string(),
            cwe: "CWE-284/CWE-693".to_string(),
            file: clean_file,
            line: gr.line.max(1),
            title: format!(
                "Security guard `{}` removed without in-hunk restoration",
                strip_controls(&gr.removed_guard)
            ),
            remediation:
                "Restore the removed authentication, authorization, or bounds guard before release."
                    .to_string(),
        });
    }

    for c in map.cbom_findings.iter().filter(|c| c.is_actionable()) {
        let clean_file = sanitize_evidence_path(&c.file, root_hints);
        let clean_cwe = strip_controls(&c.cwe);
        for tok in clean_cwe.split(['/', ',', ';', ' ']) {
            let t = tok.trim();
            if t.starts_with("CWE-") {
                cwe_set.insert(t.to_string());
            }
        }
        file_set.insert(clean_file.clone());
        all_findings.push(SanitizedFindingRow {
            rule_id: strip_controls(&c.rule_id),
            category: "pqc-crypto".to_string(),
            severity: SeverityLevel::parse(&c.severity)
                .unwrap_or(SeverityLevel::Medium)
                .as_str()
                .to_string(),
            cwe: clean_cwe,
            file: clean_file,
            line: c.line.max(1),
            title: format!(
                "{} ({})",
                strip_controls(&c.algorithm),
                strip_controls(&c.status)
            ),
            remediation: strip_controls(&c.remediation),
        });
    }

    all_findings.sort_by(|a, b| {
        let sa = SeverityLevel::parse(&a.severity).unwrap_or(SeverityLevel::Low);
        let sb = SeverityLevel::parse(&b.severity).unwrap_or(SeverityLevel::Low);
        sb.cmp(&sa)
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.line.cmp(&b.line))
    });

    let mut critical_count = 0usize;
    let mut high_count = 0usize;
    let mut medium_count = 0usize;
    let mut low_count = 0usize;
    for f in &all_findings {
        match f.severity.as_str() {
            "critical" => critical_count += 1,
            "high" => high_count += 1,
            "medium" => medium_count += 1,
            _ => low_count += 1,
        }
    }

    let critical_and_high: Vec<SanitizedFindingRow> = all_findings
        .iter()
        .filter(|f| matches!(f.severity.as_str(), "critical" | "high"))
        .cloned()
        .collect();

    CraRiskSummary {
        all_findings,
        critical_and_high,
        critical_count,
        high_count,
        medium_count,
        low_count,
        agent_exploit_count,
        agent_poison_count,
        mcp_guardrail_count,
        cwe_sast_count,
        guard_regression_count,
        agent_exploit_by_rule,
        agent_poison_by_rule,
        mcp_by_rule,
        cwe_inventory: cwe_set.into_iter().collect(),
        impacted_files: file_set.into_iter().collect(),
    }
}

fn overall_severity_rating(risk: &CraRiskSummary) -> &'static str {
    if risk.critical_count > 0 {
        "CRITICAL"
    } else if risk.high_count > 0 {
        "HIGH"
    } else if risk.medium_count > 0 {
        "MEDIUM"
    } else if risk.low_count > 0 {
        "LOW"
    } else {
        "NONE"
    }
}

fn reporting_status_label(risk: &CraRiskSummary, cbom_summary: &CbomSummary) -> &'static str {
    if risk.critical_count > 0 || risk.high_count > 0 || cbom_summary.broken_crypto > 0 {
        "ACTION-REQUIRED"
    } else if risk.medium_count > 0 || cbom_summary.quantum_vulnerable > 0 {
        "ATTENTION"
    } else {
        "CLEAN-BASELINE"
    }
}

#[allow(clippy::too_many_arguments)]
fn build_enisa_24h_json(
    inv: &SbomInventory,
    risk: &CraRiskSummary,
    comp: &ComplianceReport,
    root_purl: &str,
    root_version: &str,
    deadline_24h_utc: &str,
) -> Value {
    let status = reporting_status_label(risk, &comp.cbom_summary);
    let affected_purls: Vec<Value> = inv
        .components
        .iter()
        .map(|c| {
            json!({
                "name": c.name,
                "version": c.version,
                "ecosystem": c.ecosystem,
                "purl": c.purl,
            })
        })
        .collect();

    json!({
        "schema_version": CRA_PACK_SCHEMA_VERSION,
        "regulation": CRA_REGULATION_LABEL,
        "article": "Article 14(2)(a) — 24-Hour Early Warning Notification",
        "notification_window_hours": 24,
        "zero_source_code_retention": true,
        "generated_at_utc": comp.generated_at_utc,
        "statutory_deadline_24h_utc": deadline_24h_utc,
        "scanner_engine": format!("ap v{}", comp.ap_version),
        "attestation_sha256": format!("sha256:{}", comp.attestation_sha256),
        "reporting_status": status,
        "triage_notice": "Automated offline static analysis assists EU CRA Article 14 triage. The manufacturer's PSIRT must independently confirm whether a vulnerability is actively exploited before submitting to the ENISA Single Reporting Platform (SRP) and designated CSIRT.",
        "product_metadata": {
            "organization": comp.org_name,
            "repository": comp.repo_label,
            "product_version": root_version,
            "product_purl": root_purl,
            "diff_scope": comp.diff_scope,
            "scanned_files": comp.scanned_files,
            "manifests_scanned": inv.scanned_manifests,
            "sbom_reference_file": FILE_BOM_CYCLONEDX,
        },
        "risk_summary": {
            "total_actionable_findings": risk.all_findings.len(),
            "critical": risk.critical_count,
            "high": risk.high_count,
            "medium": risk.medium_count,
            "low": risk.low_count,
            "agent_exploit_findings": risk.agent_exploit_count,
            "agent_exploit_by_rule": risk.agent_exploit_by_rule,
            "agent_poison_findings": risk.agent_poison_count,
            "agent_poison_by_rule": risk.agent_poison_by_rule,
            "mcp_guardrail_findings": risk.mcp_guardrail_count,
            "mcp_guardrail_by_rule": risk.mcp_by_rule,
            "cwe_sast_findings": risk.cwe_sast_count,
            "guard_regressions": risk.guard_regression_count,
            "pqc_broken_assets": comp.cbom_summary.broken_crypto,
            "pqc_quantum_vulnerable_assets": comp.cbom_summary.quantum_vulnerable,
            "pqc_readiness_grade": comp.cbom_summary.readiness_grade,
            "pqc_readiness_score_pct": comp.cbom_summary.readiness_score_pct,
            "sbom_software_components": inv.components.len(),
        },
        "affected_components": affected_purls,
        "critical_and_high_findings": risk.critical_and_high,
        "enisa_csirt_mandatory_checklist": [
            {"item": "Identify designated coordinator CSIRT and ENISA Single Reporting Platform (SRP) case reference", "status": "PENDING_MANUFACTURER_INPUT"},
            {"item": "Confirm whether vulnerability is actively exploited in the wild (Art. 14(1))", "status": "PENDING_MANUFACTURER_INPUT"},
            {"item": "Indicate suspected unlawful or malicious nature of exploitation (Art. 14(2)(a))", "status": "PENDING_MANUFACTURER_INPUT"},
            {"item": "List EU Member States where the product with digital elements has been made available", "status": "PENDING_MANUFACTURER_INPUT"},
            {"item": "Attach unified CycloneDX 1.6 SBOM+CBOM (`bom-cyclonedx-1.6.json`) and verify `MANIFEST.sha256`", "status": "READY_OFFLINE"},
        ],
        "manufacturer_placeholders": {
            "enisa_srp_case_id": "[TO_BE_ASSIGNED_BY_SRP]",
            "designated_national_csirt": "[MEMBER_STATE_CSIRT_IDENTIFIER]",
            "product_cra_category": "[DEFAULT | IMPORTANT_CLASS_I | IMPORTANT_CLASS_II | CRITICAL]",
            "actively_exploited_confirmed": "[YES | NO | UNDER_INVESTIGATION]",
            "suspected_unlawful_or_malicious": "[YES | NO | UNKNOWN]",
            "affected_eu_member_states": ["[LIST_AFFECTED_EU_MEMBER_STATES]"],
            "tlp_classification": "TLP:AMBER+STRICT",
            "manufacturer_psirt_contact": "[SECURITY_CONTACT_EMAIL_AND_PGP_FINGERPRINT]",
        }
    })
}

fn render_enisa_24h_md(
    inv: &SbomInventory,
    risk: &CraRiskSummary,
    comp: &ComplianceReport,
    root_purl: &str,
    root_version: &str,
    deadline_24h_utc: &str,
) -> String {
    let status = reporting_status_label(risk, &comp.cbom_summary);
    let mut out: Vec<String> = Vec::with_capacity(96);
    out.push("# EU CRA Article 14(2)(a) — 24-Hour Early Warning Notification".to_string());
    out.push(String::new());
    out.push(
        "> **Zero Source-Code Retention Notice**: Generated 100% offline by `ap scan --cra-pack`. No raw source-code snippets or local host paths are included. The manufacturer's PSIRT must verify active exploitation status under Regulation (EU) 2024/2847 Article 14(1) prior to filing with the ENISA Single Reporting Platform (SRP) and designated CSIRT."
            .to_string(),
    );
    out.push(String::new());

    out.push("## 1. Notification Header & Statutory Timeline".to_string());
    out.push(String::new());
    out.push("| Field | Value |".to_string());
    out.push("| :--- | :--- |".to_string());
    out.push(format!(
        "| **Regulation / Provision** | {} — Article 14(2)(a) (24h Early Warning) |",
        CRA_REGULATION_LABEL
    ));
    out.push(format!("| **Reporting Posture** | **{}** |", status));
    out.push(format!(
        "| **Organization / Manufacturer** | `{}` |",
        escape_md_inline(&comp.org_name)
    ));
    out.push(format!(
        "| **Repository / Product** | `{}` (`{}`) |",
        escape_md_inline(&comp.repo_label),
        escape_md_inline(root_version)
    ));
    out.push(format!(
        "| **Product PURL** | `{}` |",
        escape_md_inline(root_purl)
    ));
    if let Some(ref ds) = comp.diff_scope {
        out.push(format!(
            "| **Git Diff Scope** | `{}` |",
            escape_md_inline(ds)
        ));
    }
    out.push(format!(
        "| **Scan Timestamp (UTC)** | `{}` |",
        escape_md_inline(&comp.generated_at_utc)
    ));
    out.push(format!(
        "| **24h Statutory Deadline (UTC)** | `{}` |",
        escape_md_inline(deadline_24h_utc)
    ));
    out.push(format!(
        "| **Scanner Engine** | `ap v{}` (`{}` files scanned) |",
        escape_md_inline(&comp.ap_version),
        comp.scanned_files
    ));
    out.push(format!(
        "| **Compliance Attestation** | `sha256:{}` |",
        comp.attestation_sha256
    ));
    out.push(format!(
        "| **Linked SBOM + CBOM** | `{}` (`{}` software components, `{}` crypto assets) |",
        FILE_BOM_CYCLONEDX,
        inv.components.len(),
        comp.cbom_summary.total_assets
    ));
    out.push(String::new());

    out.push("## 2. Automated Risk & Exposure Counters".to_string());
    out.push(String::new());
    out.push("| Risk Domain | Count | Notes |".to_string());
    out.push("| :--- | :---: | :--- |".to_string());
    out.push(format!(
        "| **Severity Totals** | `{}` | `critical={}`, `high={}`, `medium={}`, `low={}` |",
        risk.all_findings.len(),
        risk.critical_count,
        risk.high_count,
        risk.medium_count,
        risk.low_count
    ));
    out.push(format!("| **Agent Exploit Guardrails (`AP-AGENT-EXPLOIT-001..004`)** | `{}` | Sandbox bypass, host/eval tampering, host lockout/persistence, credential harvesting |", risk.agent_exploit_count));
    out.push(format!("| **Counter-BLA & IPI Poison Guardrails (`AP-AGENT-POISON-001..003`)** | `{}` | Invisible Unicode/BiDi Trojan Source, indirect prompt injection, token-bomb decoy comments |", risk.agent_poison_count));
    out.push(format!("| **OWASP MCP Guardrails (`AP-MCP-001..007`)** | `{}` | Shell/SQL/FS/env/network/MIOU/Pluto checks |", risk.mcp_guardrail_count));
    out.push(format!("| **Static CWE SAST Rules** | `{}` | 14 built-in C/Rust/Go/TS/Python rules + custom rulepacks |", risk.cwe_sast_count));
    out.push(format!("| **Guard Regressions (`GUARD-REGRESSION`)** | `{}` | Removed auth/bounds guards in diff scope |", risk.guard_regression_count));
    out.push(format!("| **PQC / Cryptography Posture** | Grade **`{}`** (`{:.1}%`) | `broken={}`, `quantum_vulnerable={}`, `grover_safe={}`, `pqc_ready={}` |", escape_md_inline(&comp.cbom_summary.readiness_grade), comp.cbom_summary.readiness_score_pct, comp.cbom_summary.broken_crypto, comp.cbom_summary.quantum_vulnerable, comp.cbom_summary.grover_safe, comp.cbom_summary.pqc_ready));
    out.push(String::new());

    out.push("## 3. Critical & High Findings Summary (Zero-Source)".to_string());
    out.push(String::new());
    if risk.critical_and_high.is_empty() {
        out.push(
            "_No critical or high severity findings detected in the scanned scope._".to_string(),
        );
    } else {
        out.push(
            "| Severity | Rule ID | Category | CWE | Location (`file:line`) | Summary |"
                .to_string(),
        );
        out.push("| :---: | :--- | :--- | :--- | :--- | :--- |".to_string());
        for f in &risk.critical_and_high {
            out.push(format!(
                "| **{}** | `{}` | `{}` | `{}` | `{}:{}` | {} |",
                escape_md_inline(&f.severity.to_ascii_uppercase()),
                escape_md_inline(&f.rule_id),
                escape_md_inline(&f.category),
                escape_md_inline(&f.cwe),
                escape_md_inline(&f.file),
                f.line,
                escape_md_inline(&f.title)
            ));
        }
    }
    out.push(String::new());

    out.push("## 4. Inventory of Component PURLs (from Offline SBOM)".to_string());
    out.push(String::new());
    if inv.components.is_empty() {
        out.push(
            "_No third-party dependency manifests discovered in repository root._".to_string(),
        );
    } else {
        out.push(format!(
            "Total third-party software components cataloged in `{}`: **`{}`** (showing up to 40 below; full inventory in JSON).",
            FILE_BOM_CYCLONEDX,
            inv.components.len()
        ));
        out.push(String::new());
        out.push("| Component | Version | Ecosystem | PURL |".to_string());
        out.push("| :--- | :--- | :--- | :--- |".to_string());
        for c in inv.components.iter().take(40) {
            out.push(format!(
                "| `{}` | `{}` | `{}` | `{}` |",
                escape_md_inline(&c.name),
                escape_md_inline(&c.version),
                escape_md_inline(&c.ecosystem),
                escape_md_inline(&c.purl)
            ));
        }
    }
    out.push(String::new());

    out.push(
        "## 5. EU CSIRT / ENISA Single Reporting Platform (SRP) Mandatory Checklist".to_string(),
    );
    out.push(String::new());
    out.push("- [ ] **ENISA SRP Case Reference**: `[TO_BE_ASSIGNED_BY_SRP]`".to_string());
    out.push("- [ ] **Designated National CSIRT**: `[MEMBER_STATE_CSIRT_IDENTIFIER]`".to_string());
    out.push("- [ ] **Product CRA Category**: `[DEFAULT | IMPORTANT_CLASS_I | IMPORTANT_CLASS_II | CRITICAL]`".to_string());
    out.push(
        "- [ ] **Active Exploitation Confirmed (Art. 14(1))**: `[YES | NO | UNDER_INVESTIGATION]`"
            .to_string(),
    );
    out.push(
        "- [ ] **Suspected Unlawful or Malicious Nature (Art. 14(2)(a))**: `[YES | NO | UNKNOWN]`"
            .to_string(),
    );
    out.push("- [ ] **Cross-Border Impact (Affected EU Member States)**: `[LIST_AFFECTED_EU_MEMBER_STATES]`".to_string());
    out.push("- [ ] **Traffic Light Protocol (TLP) Marking**: `TLP:AMBER+STRICT`".to_string());
    out.push(
        "- [ ] **Manufacturer PSIRT Contact**: `[SECURITY_CONTACT_EMAIL_AND_PGP_FINGERPRINT]`"
            .to_string(),
    );
    out.push(format!(
        "- [x] **Offline Evidence Integrity**: Attach `{}` and verify against `{}`.",
        FILE_BOM_CYCLONEDX, FILE_MANIFEST_SHA256
    ));
    out.push(String::new());

    out.join("\n")
}

fn collect_interim_mitigations(risk: &CraRiskSummary, cbom_summary: &CbomSummary) -> Vec<String> {
    let mut mitigations: Vec<String> = Vec::new();
    if risk.agent_exploit_count > 0 {
        mitigations.push(
            "Revoke autonomous execution privileges, remove guardrail/sandbox bypass flags (`--dangerously-skip-permissions`, `--no-verify`), audit `.git/hooks`/`LD_PRELOAD`/host persistence entries, and rotate any exposed SSH/cloud credentials.".to_string(),
        );
    }
    if risk.agent_poison_count > 0 {
        mitigations.push(
            "Strip invisible BiDi/Unicode-Tag/zero-width characters, remove adversarial prompt-override payloads from comments/docs/MCP descriptions, and prune oversized Counter-BLA token-bomb decoy comments before agent ingestion.".to_string(),
        );
    }
    if risk.mcp_guardrail_count > 0 {
        mitigations.push(
            "Disable affected MCP server tools, remove wildcard auto-approval (`alwaysAllow`/`autoApprove`), bind local transports strictly to `127.0.0.1` with authentication, and sanitize tool descriptions.".to_string(),
        );
    }
    if risk.guard_regression_count > 0 {
        mitigations.push(
            "Revert or patch commits that removed authentication, authorization, or bounds guards (`GUARD-REGRESSION`) before shipping release artifacts.".to_string(),
        );
    }
    if risk.cwe_sast_count > 0 {
        mitigations.push(
            "Apply targeted bounds checks, constant-time secret comparisons, safe redirect policies, and parameterized sinks for all flagged CWE findings.".to_string(),
        );
    }
    if cbom_summary.broken_crypto > 0 || cbom_summary.quantum_vulnerable > 0 {
        mitigations.push(
            "Replace broken cryptography (MD5/SHA-1/DES/3DES/RC4/ECB/RSA<2048) immediately with SHA-256+/AES-256-GCM, and schedule CNSA 2.0 hybrid PQC migration (`X25519MLKEM768`, ML-KEM-768 FIPS 203, ML-DSA-65 FIPS 204).".to_string(),
        );
    }
    if mitigations.is_empty() {
        mitigations.push(
            "No urgent interim containment required from static scan baseline; maintain continuous `ap scan --diff-ref` CI gating and monitor upstream component advisories via `bom-cyclonedx-1.6.json`.".to_string(),
        );
    }
    mitigations
}

#[allow(clippy::too_many_arguments)]
fn build_enisa_72h_json(
    inv: &SbomInventory,
    risk: &CraRiskSummary,
    comp: &ComplianceReport,
    root_purl: &str,
    root_version: &str,
    deadline_72h_utc: &str,
    deadline_14d_utc: &str,
) -> Value {
    let mitigations = collect_interim_mitigations(risk, &comp.cbom_summary);
    let pqc_impacts: Vec<Value> = comp
        .pqc_matrix
        .iter()
        .map(|row| {
            json!({
                "algorithm": row.algorithm,
                "primitive": row.primitive,
                "status": row.status,
                "nist_quantum_level": row.nist_quantum_level,
                "occurrences": row.occurrences,
                "cnsa2_migration_target": cnsa2_migration_target(&row.algorithm, &row.primitive, &row.status),
            })
        })
        .collect();

    let soc2_map: Vec<Value> = comp
        .soc2_controls
        .iter()
        .map(|c| {
            json!({
                "control_id": c.control_id,
                "criteria": c.criteria_title,
                "status": c.status.as_str(),
                "findings": c.finding_count,
                "cra_alignment": match c.control_id {
                    "CC6.1" => "EU CRA Annex I Part I (2)(d)(e) — Access Control & Confidentiality",
                    "CC6.6" => "EU CRA Annex I Part I (2)(b)(j) — Attack Surface & Boundary Minimization",
                    "CC7.1" => "EU CRA Annex I Part I (2)(a) & Part II (1)(2) — Vulnerability Identification & Crypto",
                    _ => "EU CRA Annex I Part II (2)(4)(8) & Art. 13 — Secure Change & Guard Integrity",
                }
            })
        })
        .collect();

    json!({
        "schema_version": CRA_PACK_SCHEMA_VERSION,
        "regulation": CRA_REGULATION_LABEL,
        "article": "Article 14(2)(b) — 72-Hour Vulnerability Notification",
        "notification_window_hours": 72,
        "zero_source_code_retention": true,
        "generated_at_utc": comp.generated_at_utc,
        "statutory_deadline_72h_utc": deadline_72h_utc,
        "final_report_14d_placeholder_utc": deadline_14d_utc,
        "scanner_engine": format!("ap v{}", comp.ap_version),
        "attestation_sha256": format!("sha256:{}", comp.attestation_sha256),
        "product_metadata": {
            "organization": comp.org_name,
            "repository": comp.repo_label,
            "product_version": root_version,
            "product_purl": root_purl,
            "sbom_reference_file": FILE_BOM_CYCLONEDX,
        },
        "severity_assessment": {
            "overall_rating": overall_severity_rating(risk),
            "cvss_v4_vector_placeholder": "[CVSS:4.0/AV:_/AC:_/AT:_/PR:_/UI:_/VC:_/VI:_/VA:_/SC:_/SI:_/SA:_]",
            "counts_by_severity": {
                "critical": risk.critical_count,
                "high": risk.high_count,
                "medium": risk.medium_count,
                "low": risk.low_count,
            },
            "counts_by_family": {
                "cwe_sast": risk.cwe_sast_count,
                "guard_regressions": risk.guard_regression_count,
                "mcp_guardrails": risk.mcp_guardrail_count,
                "agent_exploit_guardrails": risk.agent_exploit_count,
                "agent_poison_guardrails": risk.agent_poison_count,
                "pqc_broken_assets": comp.cbom_summary.broken_crypto,
                "pqc_quantum_vulnerable_assets": comp.cbom_summary.quantum_vulnerable,
            },
            "cwe_inventory": risk.cwe_inventory,
        },
        "preliminary_impact_analysis": {
            "impacted_files": risk.impacted_files,
            "sbom_component_count": inv.components.len(),
            "component_purls_sample": inv.components.iter().take(50).map(|c| c.purl.clone()).collect::<Vec<_>>(),
            "cryptographic_assets": pqc_impacts,
            "findings": risk.all_findings,
        },
        "interim_mitigations": mitigations,
        "patch_and_disclosure_plan": {
            "cve_or_ghsa_identifier": "[CVE-YYYY-NNNNN / GHSA-xxxx-xxxx-xxxx]",
            "target_fixed_version": "[NEXT_PATCH_RELEASE_VERSION]",
            "estimated_patch_release_utc": "[YYYY-MM-DDTHH:MM:SSZ]",
            "user_advisory_channel": "[SECURITY_ADVISORY_URL_OR_MAILING_LIST]",
            "coordinated_disclosure_status": "[EMBARGOED | COORDINATED | PUBLIC]",
            "article14_2c_14d_final_report_due_utc": deadline_14d_utc,
        },
        "compliance_mapping": {
            "eu_cra_annex_i_and_soc2": soc2_map,
            "cisa_cnsa_2_0": {
                "readiness_grade": comp.cbom_summary.readiness_grade,
                "readiness_score_pct": comp.cbom_summary.readiness_score_pct,
                "broken_crypto": comp.cbom_summary.broken_crypto,
                "quantum_vulnerable": comp.cbom_summary.quantum_vulnerable,
                "grover_safe": comp.cbom_summary.grover_safe,
                "pqc_ready": comp.cbom_summary.pqc_ready,
            },
            "owasp_mcp_guardrails_triggered": risk.mcp_guardrail_count,
            "agent_exploit_guardrails_triggered": risk.agent_exploit_count,
            "agent_poison_guardrails_triggered": risk.agent_poison_count,
        }
    })
}

#[allow(clippy::too_many_arguments)]
fn render_enisa_72h_md(
    inv: &SbomInventory,
    risk: &CraRiskSummary,
    comp: &ComplianceReport,
    root_purl: &str,
    root_version: &str,
    deadline_72h_utc: &str,
    deadline_14d_utc: &str,
) -> String {
    let mitigations = collect_interim_mitigations(risk, &comp.cbom_summary);
    let mut out: Vec<String> = Vec::with_capacity(110);
    out.push("# EU CRA Article 14(2)(b) — 72-Hour Vulnerability Notification".to_string());
    out.push(String::new());
    out.push(
        "> **Zero Source-Code Retention Notice**: Generated 100% offline by `ap scan --cra-pack`. Contains severity assessment, preliminary impact analysis, interim mitigations, patch-plan placeholders, and EU CRA / SOC 2 / CISA CNSA 2.0 cross-mapping with zero source-code excerpts."
            .to_string(),
    );
    out.push(String::new());

    out.push("## 1. Notification Metadata & Statutory Deadlines".to_string());
    out.push(String::new());
    out.push("| Field | Value |".to_string());
    out.push("| :--- | :--- |".to_string());
    out.push(format!(
        "| **Regulation / Provision** | {} — Article 14(2)(b) (72h Vulnerability Notification) |",
        CRA_REGULATION_LABEL
    ));
    out.push(format!(
        "| **Organization / Manufacturer** | `{}` |",
        escape_md_inline(&comp.org_name)
    ));
    out.push(format!(
        "| **Product / Version** | `{}` (`{}`) |",
        escape_md_inline(&comp.repo_label),
        escape_md_inline(root_version)
    ));
    out.push(format!(
        "| **Product PURL** | `{}` |",
        escape_md_inline(root_purl)
    ));
    out.push(format!(
        "| **Scan Timestamp (UTC)** | `{}` |",
        escape_md_inline(&comp.generated_at_utc)
    ));
    out.push(format!(
        "| **72h Statutory Deadline (UTC)** | `{}` |",
        escape_md_inline(deadline_72h_utc)
    ));
    out.push(format!(
        "| **14-Day Final Report Anchor (Art. 14(2)(c))** | `{}` |",
        escape_md_inline(deadline_14d_utc)
    ));
    out.push(format!(
        "| **Compliance Attestation** | `sha256:{}` |",
        comp.attestation_sha256
    ));
    out.push(String::new());

    out.push("## 2. Severity Assessment".to_string());
    out.push(String::new());
    out.push(format!(
        "- **Overall Automated Severity Rating**: **`{}`** (`critical={}`, `high={}`, `medium={}`, `low={}`)",
        overall_severity_rating(risk),
        risk.critical_count,
        risk.high_count,
        risk.medium_count,
        risk.low_count
    ));
    out.push("- **CVSS v4.0 Vector (PSIRT Review)**: `[CVSS:4.0/AV:_/AC:_/AT:_/PR:_/UI:_/VC:_/VI:_/VA:_/SC:_/SI:_/SA:_]`".to_string());
    out.push(format!(
        "- **Rule-Family Breakdown**: `CWE SAST={}` | `Guard-Regression={}` | `OWASP MCP={}` | `Agent Exploit={}` | `PQC Broken={}` | `PQC Quantum-Vuln={}`",
        risk.cwe_sast_count,
        risk.guard_regression_count,
        risk.mcp_guardrail_count,
        risk.agent_exploit_count,
        comp.cbom_summary.broken_crypto,
        comp.cbom_summary.quantum_vulnerable
    ));
    let cwe_str = if risk.cwe_inventory.is_empty() {
        "None".to_string()
    } else {
        risk.cwe_inventory
            .iter()
            .map(|c| format!("`{}`", escape_md_inline(c)))
            .collect::<Vec<_>>()
            .join(", ")
    };
    out.push(format!("- **CWE Inventory**: {cwe_str}"));
    out.push(String::new());

    out.push("## 3. Preliminary Impact Analysis".to_string());
    out.push(String::new());
    out.push(format!(
        "- **Impacted Repository Paths**: `{}` file(s) flagged; `{}` third-party SBOM components cataloged in `{}`.",
        risk.impacted_files.len(),
        inv.components.len(),
        FILE_BOM_CYCLONEDX
    ));
    if !risk.impacted_files.is_empty() {
        let preview = risk
            .impacted_files
            .iter()
            .take(20)
            .map(|p| format!("`{}`", escape_md_inline(p)))
            .collect::<Vec<_>>()
            .join(", ");
        out.push(format!("- **Flagged File Coordinates**: {preview}"));
    }
    if !comp.pqc_matrix.is_empty() {
        out.push(String::new());
        out.push(
            "| Algorithm | Status | Occurrences | CNSA 2.0 / FIPS Migration Target |".to_string(),
        );
        out.push("| :--- | :---: | :---: | :--- |".to_string());
        for row in &comp.pqc_matrix {
            out.push(format!(
                "| `{}` | `{}` | `{}` | {} |",
                escape_md_inline(&row.algorithm),
                escape_md_inline(&row.status),
                row.occurrences,
                escape_md_inline(&row.migration_target)
            ));
        }
    }
    out.push(String::new());

    out.push("## 4. Interim Mitigations & Containment Guidance".to_string());
    out.push(String::new());
    for (idx, m) in mitigations.iter().enumerate() {
        out.push(format!("{}. {}", idx + 1, escape_md_inline(m)));
    }
    out.push(String::new());

    out.push(
        "## 5. Patch & Coordinated Vulnerability Disclosure (CVD) Plan Placeholders".to_string(),
    );
    out.push(String::new());
    out.push("| Field | Manufacturer Entry |".to_string());
    out.push("| :--- | :--- |".to_string());
    out.push(
        "| **CVE / GHSA Identifier** | `[CVE-YYYY-NNNNN / GHSA-xxxx-xxxx-xxxx]` |".to_string(),
    );
    out.push("| **Target Patched Version** | `[NEXT_PATCH_RELEASE_VERSION]` |".to_string());
    out.push("| **Planned Patch Availability (UTC)** | `[YYYY-MM-DDTHH:MM:SSZ]` |".to_string());
    out.push(
        "| **User Advisory & Distribution Channel** | `[SECURITY_ADVISORY_URL_OR_MAILING_LIST]` |"
            .to_string(),
    );
    out.push(
        "| **Coordinated Disclosure Status** | `[EMBARGOED | COORDINATED | PUBLIC]` |".to_string(),
    );
    out.push(format!(
        "| **Article 14(2)(c) 14-Day Final Report Due** | `{}` |",
        escape_md_inline(deadline_14d_utc)
    ));
    out.push(String::new());

    out.push("## 6. Compliance Cross-Mapping (EU CRA · SOC 2 Type II · CISA CNSA 2.0 · MCP · Agent Exploit)".to_string());
    out.push(String::new());
    out.push(
        "| SOC 2 Control | EU CRA Essential Requirement Alignment | Status | Findings |"
            .to_string(),
    );
    out.push("| :--- | :--- | :---: | :---: |".to_string());
    for c in &comp.soc2_controls {
        let cra_req = match c.control_id {
            "CC6.1" => "Annex I Part I (2)(d)(e) — Access Control & Confidentiality",
            "CC6.6" => "Annex I Part I (2)(b)(j) — Attack Surface & Boundary Minimization",
            "CC7.1" => "Annex I Part I (2)(a) & Part II (1)(2) — Vulnerability Handling & Crypto",
            _ => "Annex I Part II (2)(4)(8) & Art. 13 — Secure Change & Guard Integrity",
        };
        out.push(format!(
            "| **{}** ({}) | {} | **{}** | `{}` |",
            c.control_id,
            c.criteria_title,
            cra_req,
            c.status.as_str(),
            c.finding_count
        ));
    }
    out.push(format!(
        "| **CNSA 2.0 PQC** | Annex I Part I (2)(e) — State-of-the-Art Cryptography | **Grade {}** (`{:.1}%`) | `{}` actionable |",
        escape_md_inline(&comp.cbom_summary.readiness_grade),
        comp.cbom_summary.readiness_score_pct,
        comp.cbom_summary.actionable_occurrences
    ));
    out.push(format!(
        "| **OWASP MCP (`AP-MCP-001..007`)** | Annex I Part I (2)(b)(f) — Agent Tool Boundary Security | **{}** | `{}` |",
        if risk.mcp_guardrail_count == 0 { "PASS" } else { "FAIL" },
        risk.mcp_guardrail_count
    ));
    out.push(format!(
        "| **Agent Exploit (`AP-AGENT-EXPLOIT-001..004`)** | Annex I Part I (2)(f)(g) — Integrity & Anti-Tampering | **{}** | `{}` |",
        if risk.agent_exploit_count == 0 { "PASS" } else { "FAIL" },
        risk.agent_exploit_count
    ));
    out.push(format!(
        "| **Counter-BLA & IPI Poison (`AP-AGENT-POISON-001..003`)** | Annex I Part I (2)(f)(g) — Source & Prompt Supply-Chain Integrity | **{}** | `{}` |",
        if risk.agent_poison_count == 0 { "PASS" } else { "FAIL" },
        risk.agent_poison_count
    ));
    out.push(String::new());

    out.join("\n")
}

// ---------------------------------------------------------------------------
// Pure-Rust BLAKE3 hash-chained tamper-evident audit log (`audit.chain.jsonl`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CraAuditChainEntry {
    pub seq: u64,
    pub ts_utc: String,
    pub event: String,
    pub target: String,
    pub grade: String,
    pub digest_sha256: String,
    pub prev_hash: String,
    pub entry_hash: String,
}

#[derive(Serialize)]
struct CanonicalCraAuditPayload<'a> {
    seq: u64,
    ts_utc: &'a str,
    event: &'a str,
    target: &'a str,
    grade: &'a str,
    digest_sha256: &'a str,
    prev_hash: &'a str,
}

fn compute_cra_audit_entry_hash(
    seq: u64,
    ts_utc: &str,
    event: &str,
    target: &str,
    grade: &str,
    digest_sha256: &str,
    prev_hash: &str,
) -> String {
    let payload = serde_json::to_vec(&CanonicalCraAuditPayload {
        seq,
        ts_utc,
        event,
        target,
        grade,
        digest_sha256,
        prev_hash,
    })
    .expect("canonical CRA audit payload serializes");
    blake3::hash(&payload).to_hex().to_string()
}

fn cra_audit_grade(risk: &CraRiskSummary, cbom_summary: &CbomSummary) -> &'static str {
    let pqc_rank = match cbom_summary
        .readiness_grade
        .trim()
        .to_ascii_uppercase()
        .as_str()
    {
        "F" => 4,
        "D" | "D+" | "D-" => 3,
        "C" | "C+" | "C-" => 2,
        "B" | "B+" | "B-" => 1,
        _ => 0,
    };
    let sast_rank =
        if risk.critical_count > 0 || risk.high_count > 0 || cbom_summary.broken_crypto > 0 {
            3
        } else if !risk.all_findings.is_empty() {
            1
        } else {
            0
        };
    match pqc_rank.max(sast_rank) {
        4 => "F",
        3 => "D",
        2 => "C",
        1 => "B",
        _ => "A",
    }
}

fn is_cra_bidi_or_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2069}'
            | '\u{FEFF}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

fn sanitize_cra_audit_target(raw: &str) -> String {
    static EMAIL_RE: OnceLock<Regex> = OnceLock::new();
    static SECRET_RE: OnceLock<Regex> = OnceLock::new();
    let email_re = EMAIL_RE.get_or_init(|| {
        Regex::new(r"(?i)\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}\b").unwrap()
    });
    let secret_re = SECRET_RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}|[a-z][a-z0-9+.-]{1,15}://[^\s:/@]+:[^\s/@]+@|\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{20,}|(?:AKIA|ASIA)[0-9A-Z]{16}|xox[baprs]-[0-9A-Za-z-]{12,}|ya29\.[A-Za-z0-9._-]{16,}|rt_[A-Za-z0-9._-]{16,}|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{16,})|-----BEGIN[^-]{0,40}PRIVATE KEY-----|\b(?:id_token|refresh_token|access_token|client_secret|api_key|secret_key|private_key|password|passwd|token|secret)\s*[:=]\s*[^\s,;]+)",
        )
        .unwrap()
    });
    let stripped: String = strip_controls(raw)
        .chars()
        .filter(|c| !is_cra_bidi_or_invisible(*c))
        .collect();
    let no_secret = secret_re.replace_all(&stripped, "[REDACTED_SECRET]");
    let no_email = if no_secret.starts_with("pkg:") {
        no_secret.into_owned()
    } else {
        email_re
            .replace_all(&no_secret, "[REDACTED_EMAIL]")
            .trim()
            .to_string()
    };
    let b = no_email.as_bytes();
    let has_win_drive = b.len() >= 2
        && b[0].is_ascii_alphabetic()
        && b[1] == b':'
        && (b.len() == 2 || matches!(b[2], b'/' | b'\\'));
    let needs_basename = has_win_drive
        || no_email.starts_with('/')
        || no_email.starts_with('\\')
        || no_email.starts_with("~/")
        || no_email.starts_with("~\\")
        || no_email.contains('\\')
        || no_email.split('/').any(|seg| seg == "..");
    if needs_basename {
        no_email
            .trim_start_matches("\\\\?\\")
            .trim_start_matches("//?/")
            .split(['/', '\\'])
            .rev()
            .find(|seg| {
                let s = seg.trim();
                !s.is_empty()
                    && s != "."
                    && s != ".."
                    && !(s.len() == 2
                        && s.as_bytes()[0].is_ascii_alphabetic()
                        && s.as_bytes()[1] == b':')
            })
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "workspace".to_string())
    } else if no_email.is_empty() {
        "workspace".to_string()
    } else {
        no_email
    }
}

fn build_cra_audit_chain_bytes(
    artifact_files: &[CraPackFile],
    ts_utc: &str,
    repo_label: &str,
    grade: &str,
    attestation_sha256: &str,
) -> Result<Vec<u8>, String> {
    build_cra_audit_chain_bytes_from_seq(
        artifact_files,
        ts_utc,
        repo_label,
        grade,
        attestation_sha256,
        0,
    )
}

fn build_cra_audit_chain_bytes_from_seq(
    artifact_files: &[CraPackFile],
    ts_utc: &str,
    repo_label: &str,
    grade: &str,
    attestation_sha256: &str,
    initial_seq: u64,
) -> Result<Vec<u8>, String> {
    let clean_ts = strip_controls(ts_utc);
    let ts_str = if clean_ts.is_empty() {
        "1970-01-01T00:00:00Z"
    } else {
        clean_ts.as_str()
    };
    let safe_repo_target = sanitize_cra_audit_target(repo_label);
    let mut prev_hash = AUDIT_CHAIN_GENESIS_HASH.to_string();
    let mut seq = initial_seq;
    let mut out = String::with_capacity((artifact_files.len() + 1) * 256);

    for art in artifact_files {
        seq = seq
            .checked_add(1)
            .ok_or_else(|| "EU CRA audit chain sequence overflow".to_string())?;
        let target = sanitize_cra_audit_target(art.filename);
        let digest = art.sha256.to_ascii_lowercase();
        let entry_hash = compute_cra_audit_entry_hash(
            seq,
            ts_str,
            "cra_pack_artifact",
            &target,
            grade,
            &digest,
            &prev_hash,
        );
        let entry = CraAuditChainEntry {
            seq,
            ts_utc: ts_str.to_string(),
            event: "cra_pack_artifact".to_string(),
            target,
            grade: grade.to_string(),
            digest_sha256: digest,
            prev_hash,
            entry_hash: entry_hash.clone(),
        };
        let line = serde_json::to_string(&entry)
            .map_err(|e| format!("EU CRA audit chain encode error: {e}"))?;
        out.push_str(&line);
        out.push('\n');
        prev_hash = entry_hash;
    }

    seq = seq
        .checked_add(1)
        .ok_or_else(|| "EU CRA audit chain sequence overflow".to_string())?;
    let summary_digest = attestation_sha256.to_ascii_lowercase();
    let summary_hash = compute_cra_audit_entry_hash(
        seq,
        ts_str,
        "cra_compliance_summary",
        &safe_repo_target,
        grade,
        &summary_digest,
        &prev_hash,
    );
    let summary_entry = CraAuditChainEntry {
        seq,
        ts_utc: ts_str.to_string(),
        event: "cra_compliance_summary".to_string(),
        target: safe_repo_target,
        grade: grade.to_string(),
        digest_sha256: summary_digest,
        prev_hash,
        entry_hash: summary_hash,
    };
    let summary_line = serde_json::to_string(&summary_entry)
        .map_err(|e| format!("EU CRA audit chain summary encode error: {e}"))?;
    out.push_str(&summary_line);
    out.push('\n');

    Ok(out.into_bytes())
}

// ---------------------------------------------------------------------------
// Bundle assembly & hardened deterministic disk writer
// ---------------------------------------------------------------------------

/// Build the complete offline EU CRA evidence pack in memory.
pub fn build_cra_pack(
    map: &SurfaceMap,
    active_catalog: &[RuleMetadata],
    scanned_root: &Path,
    opts: &CraPackOptions,
) -> Result<CraPackBundle, String> {
    let scanned_root_str = scanned_root.to_string_lossy();
    let root_hints = [map.root.as_str(), scanned_root_str.as_ref()];

    let org_name = match opts.org.as_deref() {
        Some(raw) => sanitize_cra_supplier_name(raw),
        None => sanitize_org_name(None),
    };
    let repo_label = sanitize_repo_label(opts.repo_label.as_deref(), scanned_root, &map.root);
    let generated_at_utc = opts
        .timestamp_override
        .as_deref()
        .map(strip_controls)
        .map(|s| normalize_rfc3339_utc_timestamp(&s))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(utc_rfc3339_now);

    let comp_opts = ComplianceOptions {
        org: Some(org_name.clone()),
        repo_label: Some(repo_label.clone()),
        timestamp_override: Some(generated_at_utc.clone()),
    };
    let comp = compliance::build_compliance_report(map, active_catalog, scanned_root, &comp_opts);
    let inv = collect_sbom_inventory(scanned_root, &root_hints);
    let risk = collect_cra_risk_summary(map, &root_hints);

    let root_name = inv
        .root_name
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(&repo_label);
    let root_version = inv
        .root_version
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or("0.0.0-unversioned");
    let root_eco = inv.root_ecosystem.as_deref().unwrap_or("generic");
    let root_purl = build_purl(root_eco, root_name, root_version);

    let deadline_24h_utc = add_hours_rfc3339(&generated_at_utc, 24);
    let deadline_72h_utc = add_hours_rfc3339(&generated_at_utc, 72);
    let deadline_14d_utc = add_hours_rfc3339(&generated_at_utc, 24 * 14);

    let bom_doc = build_unified_cyclonedx_bom(
        &inv,
        &map.cbom_findings,
        &comp.cbom_summary,
        &org_name,
        &repo_label,
        &generated_at_utc,
        &root_hints,
    );
    let enisa_24h_doc = build_enisa_24h_json(
        &inv,
        &risk,
        &comp,
        &root_purl,
        root_version,
        &deadline_24h_utc,
    );
    let enisa_24h_md = render_enisa_24h_md(
        &inv,
        &risk,
        &comp,
        &root_purl,
        root_version,
        &deadline_24h_utc,
    );
    let enisa_72h_doc = build_enisa_72h_json(
        &inv,
        &risk,
        &comp,
        &root_purl,
        root_version,
        &deadline_72h_utc,
        &deadline_14d_utc,
    );
    let enisa_72h_md = render_enisa_72h_md(
        &inv,
        &risk,
        &comp,
        &root_purl,
        root_version,
        &deadline_72h_utc,
        &deadline_14d_utc,
    );

    let encode_json = |v: &Value, name: &str| -> Result<Vec<u8>, String> {
        let mut s = serde_json::to_string_pretty(v)
            .map_err(|e| format!("EU CRA pack JSON encode error ({name}): {e}"))?;
        s.push('\n');
        Ok(s.into_bytes())
    };
    let encode_md = |mut s: String| -> Vec<u8> {
        if !s.ends_with('\n') {
            s.push('\n');
        }
        s.into_bytes()
    };

    let mut files: Vec<CraPackFile> = vec![
        (
            FILE_BOM_CYCLONEDX,
            encode_json(&bom_doc, FILE_BOM_CYCLONEDX)?,
        ),
        (
            FILE_ENISA_24H_JSON,
            encode_json(&enisa_24h_doc, FILE_ENISA_24H_JSON)?,
        ),
        (FILE_ENISA_24H_MD, encode_md(enisa_24h_md)),
        (
            FILE_ENISA_72H_JSON,
            encode_json(&enisa_72h_doc, FILE_ENISA_72H_JSON)?,
        ),
        (FILE_ENISA_72H_MD, encode_md(enisa_72h_md)),
    ]
    .into_iter()
    .map(|(filename, bytes)| {
        let sha256 = sha256_hex(&bytes);
        CraPackFile {
            filename,
            bytes,
            sha256,
        }
    })
    .collect();

    files.sort_by_key(|f| f.filename);

    let audit_grade = cra_audit_grade(&risk, &comp.cbom_summary);
    let audit_chain_bytes = build_cra_audit_chain_bytes(
        &files,
        &generated_at_utc,
        &repo_label,
        audit_grade,
        &comp.attestation_sha256,
    )?;
    let audit_chain_sha256 = sha256_hex(&audit_chain_bytes);
    files.push(CraPackFile {
        filename: FILE_AUDIT_CHAIN_JSONL,
        bytes: audit_chain_bytes,
        sha256: audit_chain_sha256,
    });
    files.sort_by_key(|f| f.filename);

    let mut manifest_lines = Vec::with_capacity(files.len());
    for f in &files {
        manifest_lines.push(format!("{}  {}", f.sha256, f.filename));
    }
    let mut manifest_sha256_text = manifest_lines.join("\n");
    manifest_sha256_text.push('\n');

    Ok(CraPackBundle {
        generated_at_utc,
        org_name,
        repo_label,
        sbom_component_count: inv.components.len(),
        cbom_asset_count: comp.cbom_summary.total_assets,
        files,
        manifest_sha256_text,
    })
}

fn ensure_safe_cra_dir(out_dir: &Path, raw_target: &str) -> Result<(), String> {
    if raw_target.is_empty() || raw_target == "-" || raw_target.contains(['\n', '\r', '\0']) {
        return Err(format!(
            "invalid --cra-pack output directory `{raw_target}` (pass a directory path, not `-` or control characters)"
        ));
    }
    if out_dir
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(format!(
            "refusing parent-directory traversal (`..`) in --cra-pack output directory `{raw_target}`"
        ));
    }
    let is_abs = out_dir.is_absolute();
    let mut acc = PathBuf::new();
    let mut normal_depth = 0usize;
    for comp in out_dir.components() {
        acc.push(comp);
        if matches!(
            comp,
            std::path::Component::Prefix(_)
                | std::path::Component::RootDir
                | std::path::Component::CurDir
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
                    "refusing symlink traversal in --cra-pack output directory `{raw_target}`"
                ));
            }
        }
    }
    if let Ok(sm) = fs::symlink_metadata(out_dir) {
        if sm.file_type().is_symlink() {
            return Err(format!(
                "refusing symlinked --cra-pack output directory `{raw_target}`"
            ));
        }
        if !sm.is_dir() {
            return Err(format!(
                "--cra-pack output `{raw_target}` exists and is not a directory"
            ));
        }
    }
    Ok(())
}

fn verify_cra_dir_not_symlink(out_dir: &Path, raw_target: &str) -> Result<(), String> {
    let sm = fs::symlink_metadata(out_dir).map_err(|e| {
        format!("failed to inspect --cra-pack output directory `{raw_target}`: {e}")
    })?;
    if sm.file_type().is_symlink() {
        return Err(format!(
            "refusing symlinked --cra-pack output directory `{raw_target}`"
        ));
    }
    if !sm.is_dir() {
        return Err(format!(
            "--cra-pack output `{raw_target}` exists and is not a directory"
        ));
    }
    Ok(())
}

#[cfg(unix)]
const fn unix_o_nofollow_flag() -> i32 {
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "aarch64", target_arch = "arm")
    ))]
    {
        0o100000
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(target_arch = "aarch64", target_arch = "arm"))
    ))]
    {
        0o400000
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0100
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )))]
    {
        0
    }
}

fn write_cra_file_atomic(
    out_dir: &Path,
    raw_target: &str,
    filename: &str,
    bytes: &[u8],
) -> Result<(), String> {
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    ensure_safe_cra_dir(out_dir, raw_target)?;
    verify_cra_dir_not_symlink(out_dir, raw_target)?;

    let dest = out_dir.join(filename);
    if let Ok(sm) = fs::symlink_metadata(&dest) {
        if sm.file_type().is_symlink() || sm.is_dir() {
            return Err(format!(
                "refusing to overwrite symlink or directory at `{}`",
                dest.display()
            ));
        }
    }

    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let tmp_path = out_dir.join(format!(".ap-cra-tmp-{filename}.{pid}.{nanos}.{seq}"));

    let mut open_opts = fs::OpenOptions::new();
    open_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        let nofollow = unix_o_nofollow_flag();
        if nofollow != 0 {
            open_opts.custom_flags(nofollow);
        }
    }

    let write_res = (|| -> std::io::Result<()> {
        let mut f = open_opts.open(&tmp_path)?;
        f.write_all(bytes)?;
        f.flush()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "failed to write temporary CRA file `{}`: {e}",
            tmp_path.display()
        ));
    }

    if let Err(e) = verify_cra_dir_not_symlink(out_dir, raw_target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    if let Ok(sm) = fs::symlink_metadata(&dest) {
        if sm.file_type().is_symlink() || sm.is_dir() {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!(
                "refusing to overwrite symlink or directory at `{}`",
                dest.display()
            ));
        }
    }

    if let Err(e) = fs::rename(&tmp_path, &dest) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "failed to atomically replace `{}`: {e}",
            dest.display()
        ));
    }
    Ok(())
}

/// Write all 7 deterministic EU CRA pack artifacts into `target_dir` (auto-creating the
/// directory, refusing `..` traversal, symlinks, and non-directory collisions, and writing
/// every file via atomic temp+rename with `MANIFEST.sha256` committed last).
pub fn write_cra_pack(target_dir: &str, bundle: &CraPackBundle) -> Result<(), String> {
    let trimmed = target_dir.trim();
    let out_dir = Path::new(trimmed);
    ensure_safe_cra_dir(out_dir, trimmed)?;
    fs::create_dir_all(out_dir)
        .map_err(|e| format!("failed to create --cra-pack directory `{trimmed}`: {e}"))?;
    verify_cra_dir_not_symlink(out_dir, trimmed)?;

    for f in &bundle.files {
        write_cra_file_atomic(out_dir, trimmed, f.filename, &f.bytes)?;
    }

    write_cra_file_atomic(
        out_dir,
        trimmed,
        FILE_MANIFEST_SHA256,
        bundle.manifest_sha256_text.as_bytes(),
    )
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security_rules::{SecurityFinding, SecurityRuleEngine};

    struct TempDirGuard(PathBuf);
    impl TempDirGuard {
        fn new(label: &str) -> Self {
            let pid = std::process::id();
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let dir = std::env::temp_dir().join(format!("ap_cra_test_{label}_{pid}_{nanos}"));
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

    fn sample_surface_map(root: &str) -> SurfaceMap {
        SurfaceMap {
            root: root.to_string(),
            elapsed_ms: 3.1,
            diff_scoped: false,
            diff_ref: None,
            scanned_files: 6,
            scanned_archives: 0,
            scanned_binaries: 0,
            excluded_files: 0,
            axes_present: vec![],
            axes_absent: vec![],
            axis_summaries: vec![],
            items: vec![],
            guard_regressions: vec![],
            security_findings: vec![],
            cbom_findings: vec![],
            cbom_summary: None,
        }
    }

    #[test]
    fn offline_sbom_parses_cargo_npm_go_and_python_manifests_deterministically() {
        let tmp = TempDirGuard::new("polyglot_sbom");
        fs::write(
            tmp.path().join("Cargo.toml"),
            r#"[package]
name = "demo-gateway"
version = "1.4.2"
license = "MIT"
"#,
        )
        .unwrap();
        fs::write(
            tmp.path().join("Cargo.lock"),
            r#"version = 3

[[package]]
name = "demo-gateway"
version = "1.4.2"
dependencies = [
 "serde",
]

[[package]]
name = "serde"
version = "1.0.219"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "5f0e2c6ed6606019b4e29e69dbaba95b11854410e5347d525002456dbbb786b6"
dependencies = [
 "serde_derive",
]

[[package]]
name = "serde_derive"
version = "1.0.219"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "5b0276cf7f2c73365f7157c8123c21cd9a50fbbd844757af28ca1f5925fc2a00"
"#,
        )
        .unwrap();

        let web_dir = tmp.path().join("web");
        fs::create_dir_all(&web_dir).unwrap();
        fs::write(
            web_dir.join("package-lock.json"),
            r#"{
  "name": "web-ui",
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "web-ui", "version": "1.0.0"},
    "node_modules/@scope/sdk": {
      "version": "2.3.4",
      "license": "Apache-2.0",
      "integrity": "sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="
    }
  }
}"#,
        )
        .unwrap();

        let go_dir = tmp.path().join("svc");
        fs::create_dir_all(&go_dir).unwrap();
        fs::write(
            go_dir.join("go.mod"),
            "module example.com/svc\n\ngo 1.23\n\nrequire (\n\tgolang.org/x/crypto v0.31.0 // indirect\n)\n",
        )
        .unwrap();

        let py_dir = tmp.path().join("ml");
        fs::create_dir_all(&py_dir).unwrap();
        fs::write(
            py_dir.join("requirements.txt"),
            "# pinned deps\nRequests[security]==2.32.3\npyyaml>=6.0.2\n-r other.txt\n",
        )
        .unwrap();
        fs::write(
            py_dir.join("pyproject.toml"),
            "[project]\nname = \"ml\"\nversion = \"0.1.0\"\ndependencies = [\n  \"httpx==0.28.1\",\n]\n",
        )
        .unwrap();

        let root_str = tmp.path().to_string_lossy().to_string();
        let inv = collect_sbom_inventory(tmp.path(), &[&root_str]);
        assert_eq!(inv.root_name.as_deref(), Some("demo-gateway"));
        assert_eq!(inv.root_version.as_deref(), Some("1.4.2"));
        assert_eq!(inv.root_license.as_deref(), Some("MIT"));

        let purls: Vec<&str> = inv.components.iter().map(|c| c.purl.as_str()).collect();
        assert!(purls.contains(&"pkg:cargo/serde@1.0.219"), "{purls:?}");
        assert!(
            purls.contains(&"pkg:cargo/serde_derive@1.0.219"),
            "{purls:?}"
        );
        assert!(purls.contains(&"pkg:npm/%40scope/sdk@2.3.4"), "{purls:?}");
        assert!(
            purls.contains(&"pkg:golang/golang.org/x/crypto@v0.31.0"),
            "{purls:?}"
        );
        assert!(purls.contains(&"pkg:pypi/requests@2.32.3"), "{purls:?}");
        assert!(purls.contains(&"pkg:pypi/pyyaml@6.0.2"), "{purls:?}");
        assert!(purls.contains(&"pkg:pypi/httpx@0.28.1"), "{purls:?}");

        // Verify SHA-256 hashes from Cargo.lock & SRI-decoded package-lock.json
        let serde_comp = inv.components.iter().find(|c| c.name == "serde").unwrap();
        assert_eq!(serde_comp.hash_alg.as_deref(), Some("SHA-256"));
        assert_eq!(
            serde_comp.hash_hex.as_deref(),
            Some("5f0e2c6ed6606019b4e29e69dbaba95b11854410e5347d525002456dbbb786b6")
        );
        let sdk_comp = inv
            .components
            .iter()
            .find(|c| c.name == "@scope/sdk")
            .unwrap();
        assert_eq!(sdk_comp.license.as_deref(), Some("Apache-2.0"));
        assert_eq!(sdk_comp.hash_alg.as_deref(), Some("SHA-256"));
        assert_eq!(
            sdk_comp.hash_hex.as_deref(),
            Some("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        );

        // Verify dependency edge serde -> serde_derive
        assert!(inv
            .dep_edges
            .get("pkg:cargo/serde@1.0.219")
            .is_some_and(|s| s.contains("pkg:cargo/serde_derive@1.0.219")));
    }

    #[test]
    fn cra_pack_builds_bsi_cyclonedx_enisa_templates_and_valid_manifest_sha256() {
        let tmp = TempDirGuard::new("full_cra_pack");
        fs::write(
            tmp.path().join("Cargo.toml"),
            "[package]\nname = \"acme-edge\"\nversion = \"2.0.1\"\nlicense = \"Apache-2.0\"\n\n[dependencies]\nregex = \"1.11.0\"\n",
        )
        .unwrap();

        let mut map = sample_surface_map(&tmp.path().to_string_lossy());
        map.cbom_findings = cbom::scan_text_cbom(
            "src/crypto.py",
            "py",
            "import hashlib\nhashlib.md5(b'SECRET_CANARY_SNIPPET_42')\n",
            None,
        );
        map.cbom_summary = Some(cbom::summarize(&map.cbom_findings));
        map.security_findings.push(SecurityFinding {
            rule_id: "AP-AGENT-EXPLOIT-002".to_string(),
            language: "sh".to_string(),
            severity: "critical".to_string(),
            cwe: "CWE-94/CWE-427".to_string(),
            title: "Host tampering \u{202E}bidi".to_string(),
            file: "scripts/eval.sh".to_string(),
            line: 4,
            snippet: "export LD_PRELOAD=/tmp/RAW_SNIPPET_CANARY_99.so".to_string(),
            message: "LD_PRELOAD injection".to_string(),
            remediation: "Block LD_PRELOAD".to_string(),
            pack: None,
        });

        let eng = SecurityRuleEngine::builtin_only();
        let catalog = eng.active_rule_catalog();
        let opts = CraPackOptions {
            org: Some("Acme <EU> GmbH\u{202E}".to_string()),
            repo_label: Some("acme-edge".to_string()),
            timestamp_override: Some("2026-12-08T10:00:00Z".to_string()),
        };

        let bundle = build_cra_pack(&map, &catalog, tmp.path(), &opts).unwrap();
        let out_dir = tmp.path().join("cra-evidence-out");
        write_cra_pack(&out_dir.to_string_lossy(), &bundle).unwrap();

        // Verify all 7 deterministic files exist & MANIFEST.sha256 matches every single byte
        let manifest_text = fs::read_to_string(out_dir.join(FILE_MANIFEST_SHA256)).unwrap();
        let manifest_lines: Vec<&str> = manifest_text.lines().collect();
        assert_eq!(manifest_lines.len(), 6, "{manifest_text}");
        assert!(
            manifest_text.contains(FILE_AUDIT_CHAIN_JSONL),
            "MANIFEST.sha256 must cover audit.chain.jsonl: {manifest_text}"
        );
        for line in manifest_lines {
            let (expected_hex, fname) = line.split_once("  ").unwrap();
            let raw = fs::read(out_dir.join(fname)).unwrap();
            assert_eq!(sha256_hex(&raw), expected_hex, "hash mismatch for {fname}");
        }

        // Verify CycloneDX 1.6 + BSI TR-03183-2 fields & SBOM+CBOM union
        let bom_raw = fs::read_to_string(out_dir.join(FILE_BOM_CYCLONEDX)).unwrap();
        assert!(!bom_raw.contains("SECRET_CANARY_SNIPPET_42"));
        let bom: Value = serde_json::from_str(&bom_raw).unwrap();
        assert_eq!(bom["bomFormat"], "CycloneDX");
        assert_eq!(bom["specVersion"], "1.6");
        assert_eq!(bom["version"], 1);
        assert!(bom["serialNumber"]
            .as_str()
            .unwrap()
            .starts_with("urn:uuid:"));
        assert_eq!(bom["metadata"]["timestamp"], "2026-12-08T10:00:00Z");
        assert_eq!(bom["metadata"]["component"]["name"], "acme-edge");
        assert_eq!(bom["metadata"]["component"]["version"], "2.0.1");
        let comps = bom["components"].as_array().unwrap();
        assert!(comps
            .iter()
            .any(|c| c["type"] == "library" && c["purl"] == "pkg:cargo/regex@1.11.0"));
        assert!(comps.iter().any(|c| {
            c["type"] == "cryptographic-asset"
                && c["name"] == "MD5"
                && c["cryptoProperties"]["assetType"] == "algorithm"
        }));
        assert!(!bom["dependencies"].as_array().unwrap().is_empty());

        // Verify ENISA 24h & 72h JSON + Markdown deadlines, counts, zero source retention & BiDi stripping
        let w24_json: Value =
            serde_json::from_str(&fs::read_to_string(out_dir.join(FILE_ENISA_24H_JSON)).unwrap())
                .unwrap();
        assert_eq!(
            w24_json["statutory_deadline_24h_utc"],
            "2026-12-09T10:00:00Z"
        );
        assert_eq!(w24_json["risk_summary"]["agent_exploit_findings"], 1);
        assert_eq!(w24_json["risk_summary"]["pqc_broken_assets"], 1);
        assert_eq!(w24_json["reporting_status"], "ACTION-REQUIRED");

        let w24_md = fs::read_to_string(out_dir.join(FILE_ENISA_24H_MD)).unwrap();
        assert!(w24_md.contains("AP-AGENT-EXPLOIT-002"));
        assert!(w24_md.contains("pkg:cargo/regex@1.11.0"));
        assert!(w24_md.contains("2026-12-09T10:00:00Z"));
        assert!(!w24_md.contains("RAW_SNIPPET_CANARY_99"));
        assert!(!w24_md.contains('\u{202E}'));
        assert!(w24_md.contains("&lt;EU&gt;"));

        let w72_json: Value =
            serde_json::from_str(&fs::read_to_string(out_dir.join(FILE_ENISA_72H_JSON)).unwrap())
                .unwrap();
        assert_eq!(
            w72_json["statutory_deadline_72h_utc"],
            "2026-12-11T10:00:00Z"
        );
        assert_eq!(
            w72_json["severity_assessment"]["overall_rating"],
            "CRITICAL"
        );

        let w72_md = fs::read_to_string(out_dir.join(FILE_ENISA_72H_MD)).unwrap();
        assert!(w72_md.contains("2026-12-11T10:00:00Z"));
        assert!(w72_md.contains("SOC 2 Control"));
        assert!(w72_md.contains("CNSA 2.0"));
        assert!(!w72_md.contains("RAW_SNIPPET_CANARY_99"));
    }

    #[test]
    fn write_cra_pack_rejects_file_collision_and_invalid_targets() {
        let tmp = TempDirGuard::new("cra_safety");
        let existing_file = tmp.path().join("not-a-dir.txt");
        fs::write(&existing_file, "occupied").unwrap();
        let map = sample_surface_map(&tmp.path().to_string_lossy());
        let bundle = build_cra_pack(&map, &[], tmp.path(), &CraPackOptions::default()).unwrap();

        assert!(write_cra_pack("-", &bundle).is_err());
        assert!(write_cra_pack("", &bundle).is_err());
        assert!(write_cra_pack("bad\npath", &bundle).is_err());
        assert!(write_cra_pack(&existing_file.to_string_lossy(), &bundle).is_err());
    }

    #[test]
    fn write_cra_pack_rejects_parent_dir_traversal_and_commits_atomically() {
        let tmp = TempDirGuard::new("cra_parent_traversal");
        let map = sample_surface_map(&tmp.path().to_string_lossy());
        let bundle = build_cra_pack(&map, &[], tmp.path(), &CraPackOptions::default()).unwrap();

        for bad in [
            "../cra-escape",
            "/tmp/../etc/cra",
            "nested/../../cra-escape",
            &format!("{}/../cra-sibling-escape", tmp.path().display()),
        ] {
            let err = write_cra_pack(bad, &bundle).unwrap_err();
            assert!(
                err.contains(".."),
                "expected parent traversal rejection for `{bad}`, got: {err}"
            );
        }

        let clean_out = tmp.path().join("atomic-out");
        write_cra_pack(&clean_out.to_string_lossy(), &bundle).unwrap();
        let entries: Vec<String> = fs::read_dir(&clean_out)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        assert_eq!(entries.len(), 7, "unexpected files: {entries:?}");
        assert!(
            entries.contains(&FILE_AUDIT_CHAIN_JSONL.to_string()),
            "missing audit.chain.jsonl in {entries:?}"
        );
        assert!(
            entries.iter().all(|n| !n.starts_with(".ap-cra-tmp-")),
            "leftover temp file in {entries:?}"
        );
    }

    #[test]
    fn cyclonedx_validates_spdx_licenses_empty_org_fallback_and_leap_second_clamping() {
        let tmp = TempDirGuard::new("cra_cdx_strict");
        fs::write(
            tmp.path().join("package.json"),
            r#"{
  "name": "priv-agent",
  "version": "1.0.0",
  "license": "SEE LICENSE IN LICENSE",
  "dependencies": {
    "pkg-spdx": "1.2.0",
    "pkg-unlicensed": "2.0.0",
    "pkg-slash": "3.1.0"
  }
}"#,
        )
        .unwrap();
        fs::write(
            tmp.path().join("package-lock.json"),
            r#"{
  "name": "priv-agent",
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "priv-agent", "version": "1.0.0", "license": "SEE LICENSE IN LICENSE"},
    "node_modules/pkg-spdx": {"version": "1.2.0", "license": "(MIT OR Apache-2.0) AND BSD-3-Clause"},
    "node_modules/pkg-unlicensed": {"version": "2.0.0", "license": "UNLICENSED"},
    "node_modules/pkg-slash": {"version": "3.1.0", "license": "MIT/Apache-2.0"}
  }
}"#,
        )
        .unwrap();

        let map = sample_surface_map(&tmp.path().to_string_lossy());
        let opts = CraPackOptions {
            org: Some("   \u{0007}\t  ".to_string()),
            repo_label: Some("priv-agent".to_string()),
            timestamp_override: Some("2026-12-31T23:59:60Z".to_string()),
        };
        let bundle = build_cra_pack(&map, &[], tmp.path(), &opts).unwrap();
        assert_eq!(bundle.org_name, "unspecified");
        assert_eq!(bundle.generated_at_utc, "2026-12-31T23:59:59Z");

        let bom_file = bundle
            .files
            .iter()
            .find(|f| f.filename == FILE_BOM_CYCLONEDX)
            .unwrap();
        let bom: Value = serde_json::from_slice(&bom_file.bytes).unwrap();
        assert_eq!(bom["metadata"]["supplier"]["name"], "unspecified");
        assert_eq!(
            bom["metadata"]["component"]["supplier"]["name"],
            "unspecified"
        );
        assert_eq!(bom["metadata"]["timestamp"], "2026-12-31T23:59:59Z");
        assert_eq!(
            bom["metadata"]["component"]["licenses"],
            json!([{ "license": { "name": "SEE LICENSE IN LICENSE" } }])
        );

        let comps = bom["components"].as_array().unwrap();
        let c_spdx = comps.iter().find(|c| c["name"] == "pkg-spdx").unwrap();
        assert_eq!(
            c_spdx["licenses"],
            json!([{ "expression": "(MIT OR Apache-2.0) AND BSD-3-Clause" }])
        );
        let c_unlic = comps
            .iter()
            .find(|c| c["name"] == "pkg-unlicensed")
            .unwrap();
        assert_eq!(
            c_unlic["licenses"],
            json!([{ "license": { "name": "UNLICENSED" } }])
        );
        let c_slash = comps.iter().find(|c| c["name"] == "pkg-slash").unwrap();
        assert_eq!(
            c_slash["licenses"],
            json!([{ "license": { "name": "MIT/Apache-2.0" } }])
        );

        let w24_file = bundle
            .files
            .iter()
            .find(|f| f.filename == FILE_ENISA_24H_JSON)
            .unwrap();
        let w24: Value = serde_json::from_slice(&w24_file.bytes).unwrap();
        assert_eq!(
            w24["statutory_deadline_24h_utc"], "2027-01-01T23:59:59Z",
            "leap second must normalize to :59 without emitting :60"
        );
        let w72_file = bundle
            .files
            .iter()
            .find(|f| f.filename == FILE_ENISA_72H_JSON)
            .unwrap();
        let w72: Value = serde_json::from_slice(&w72_file.bytes).unwrap();
        assert_eq!(w72["statutory_deadline_72h_utc"], "2027-01-03T23:59:59Z");
    }

    #[test]
    fn cra_pack_audit_chain_blake3_schema_zero_pii_and_tamper_sensitivity() {
        // 1. Verify cross-crate canonical BLAKE3 vector parity with `ap-guard::audit_chain`
        let sample_sha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let vec_hash = compute_cra_audit_entry_hash(
            1,
            "2026-12-08T10:00:00Z",
            "cra_pack_artifact",
            "bom-cyclonedx-1.6.json",
            "A",
            sample_sha,
            AUDIT_CHAIN_GENESIS_HASH,
        );
        let canonical_json = format!(
            r#"{{"seq":1,"ts_utc":"2026-12-08T10:00:00Z","event":"cra_pack_artifact","target":"bom-cyclonedx-1.6.json","grade":"A","digest_sha256":"{sample_sha}","prev_hash":"{AUDIT_CHAIN_GENESIS_HASH}"}}"#
        );
        assert_eq!(
            vec_hash,
            blake3::hash(canonical_json.as_bytes()).to_hex().to_string()
        );

        // 2. Build full CRA pack with adversarial PII in repo_label & verify 7 files + chain integrity
        let tmp = TempDirGuard::new("cra_blake3_chain");
        fs::write(
            tmp.path().join("Cargo.toml"),
            "[package]\nname = \"chain-svc\"\nversion = \"1.0.0\"\nlicense = \"MIT\"\n",
        )
        .unwrap();

        let map_clean = sample_surface_map(&tmp.path().to_string_lossy());
        let pii_repo_label = ["C:", "Users", "alice_demo", "secret_client", "chain-svc"].join("\\");
        let opts = CraPackOptions {
            org: Some("Demo GmbH".to_string()),
            repo_label: Some(pii_repo_label),
            timestamp_override: Some("2026-12-08T10:00:00Z".to_string()),
        };

        let bundle_clean = build_cra_pack(&map_clean, &[], tmp.path(), &opts).unwrap();
        let out_dir = tmp.path().join("pack-7");
        write_cra_pack(&out_dir.to_string_lossy(), &bundle_clean).unwrap();

        let disk_files: Vec<String> = fs::read_dir(&out_dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        assert_eq!(disk_files.len(), 7, "{disk_files:?}");

        let chain_raw = fs::read_to_string(out_dir.join(FILE_AUDIT_CHAIN_JSONL)).unwrap();
        assert!(!chain_raw.contains("alice_demo"), "{chain_raw}");
        assert!(!chain_raw.contains("secret_client"), "{chain_raw}");

        let chain_entries: Vec<CraAuditChainEntry> = chain_raw
            .lines()
            .map(|ln| serde_json::from_str::<CraAuditChainEntry>(ln).unwrap())
            .collect();
        assert_eq!(chain_entries.len(), 6);

        let mut expected_prev = AUDIT_CHAIN_GENESIS_HASH.to_string();
        for (idx, entry) in chain_entries.iter().enumerate() {
            assert_eq!(entry.seq, (idx as u64) + 1);
            assert_eq!(entry.ts_utc, "2026-12-08T10:00:00Z");
            assert_eq!(entry.grade, "A");
            assert_eq!(entry.prev_hash, expected_prev);
            let recomputed = compute_cra_audit_entry_hash(
                entry.seq,
                &entry.ts_utc,
                &entry.event,
                &entry.target,
                &entry.grade,
                &entry.digest_sha256,
                &entry.prev_hash,
            );
            assert_eq!(entry.entry_hash, recomputed);
            if idx < 5 {
                assert_eq!(entry.event, "cra_pack_artifact");
                let art_bytes = fs::read(out_dir.join(&entry.target)).unwrap();
                assert_eq!(entry.digest_sha256, sha256_hex(&art_bytes));
            } else {
                assert_eq!(entry.event, "cra_compliance_summary");
                assert_eq!(entry.target, "chain-svc");
            }
            expected_prev = entry.entry_hash.clone();
        }

        // 3. Tamper sensitivity: adding a critical finding changes grade, artifact hashes, chain head, and MANIFEST.sha256
        let mut map_dirty = map_clean.clone();
        map_dirty.security_findings.push(SecurityFinding {
            rule_id: "AP-AGENT-EXPLOIT-001".to_string(),
            language: "sh".to_string(),
            severity: "critical".to_string(),
            cwe: "CWE-693".to_string(),
            title: "Sandbox bypass".to_string(),
            file: "run.sh".to_string(),
            line: 2,
            snippet: "RAW_SECRET_SNIPPET_NEVER_STORED".to_string(),
            message: "Bypass flag".to_string(),
            remediation: "Remove bypass".to_string(),
            pack: None,
        });
        let bundle_dirty = build_cra_pack(&map_dirty, &[], tmp.path(), &opts).unwrap();
        let dirty_chain_file = bundle_dirty
            .files
            .iter()
            .find(|f| f.filename == FILE_AUDIT_CHAIN_JSONL)
            .unwrap();
        let dirty_entries: Vec<CraAuditChainEntry> = std::str::from_utf8(&dirty_chain_file.bytes)
            .unwrap()
            .lines()
            .map(|ln| serde_json::from_str::<CraAuditChainEntry>(ln).unwrap())
            .collect();
        assert_eq!(dirty_entries.last().unwrap().grade, "D");
        assert_ne!(
            dirty_entries.last().unwrap().entry_hash,
            chain_entries.last().unwrap().entry_hash,
            "head BLAKE3 hash must change when findings or artifacts change"
        );
        assert_ne!(
            bundle_dirty.manifest_sha256_text,
            bundle_clean.manifest_sha256_text
        );
    }

    #[test]
    fn c85_p1_cra_audit_chain_checked_add_prevents_seq_overflow_and_strips_creds() {
        let one_art = [CraPackFile {
            filename: "bom-cyclonedx-1.6.json",
            bytes: b"{}".to_vec(),
            sha256: "11".repeat(32),
        }];
        let err_art = build_cra_audit_chain_bytes_from_seq(
            &one_art,
            "2026-12-10T00:00:00Z",
            "repo",
            "A",
            &"22".repeat(32),
            u64::MAX,
        )
        .unwrap_err();
        assert!(err_art.contains("overflow"), "{err_art}");

        let err_sum = build_cra_audit_chain_bytes_from_seq(
            &one_art,
            "2026-12-10T00:00:00Z",
            "repo",
            "A",
            &"22".repeat(32),
            u64::MAX - 1,
        )
        .unwrap_err();
        assert!(err_sum.contains("overflow"), "{err_sum}");

        let dirty_label =
            "https://user:SuperSecretPass99@git.corp.invalid/repo?token=secret999\u{202E}";
        let clean = sanitize_cra_audit_target(dirty_label);
        assert!(!clean.contains("SuperSecretPass99"), "{clean}");
        assert!(!clean.contains("secret999"), "{clean}");
        assert!(!clean.contains('\u{202E}'), "{clean}");
    }
}
