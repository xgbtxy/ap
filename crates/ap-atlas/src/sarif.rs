use crate::security_rules::{RuleMetadata, SeverityLevel};
use crate::surface::SurfaceMap;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs;
use std::path::Path;

pub const SARIF_SCHEMA_URI: &str = "https://json.schemastore.org/sarif-2.1.0.json";
pub const SARIF_VERSION: &str = "2.1.0";
pub const GUARD_REGRESSION_RULE_ID: &str = "GUARD-REGRESSION";

fn fnv1a_64_hex(input: &str) -> String {
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in input.as_bytes() {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!("{hash:016x}")
}

pub fn normalize_sarif_uri(raw_path: &str) -> String {
    let norm = raw_path.replace('\\', "/");
    let stripped = norm.strip_prefix("./").unwrap_or(&norm);
    stripped.trim_start_matches('/').to_string()
}

fn guard_regression_rule_meta() -> RuleMetadata {
    RuleMetadata {
        id: GUARD_REGRESSION_RULE_ID.to_string(),
        languages: vec!["*".to_string()],
        severity: "high".to_string(),
        cwe: "CWE-284/CWE-693".to_string(),
        title: "Security or bounds guard removed in diff without in-hunk restoration".to_string(),
        remediation: "Restore the removed authentication, authorization, origin, reentrancy, or bounds guard before merging.".to_string(),
        pack: None,
    }
}

fn build_sarif_rule_entry(meta: &RuleMetadata) -> Value {
    let sev = SeverityLevel::parse(&meta.severity).unwrap_or(SeverityLevel::High);
    let mut tags = vec!["security".to_string()];
    for part in meta.cwe.split('/') {
        let trimmed = part.trim();
        if !trimmed.is_empty() {
            tags.push(trimmed.to_string());
        }
    }
    for lang in &meta.languages {
        if lang != "*" && !tags.contains(lang) {
            tags.push(lang.clone());
        }
    }
    let help_md = match meta.pack.as_deref() {
        Some(pack) => format!(
            "**CWE**: `{}`  \n**Rulepack**: `{pack}`\n\n**Remediation**: {}",
            meta.cwe, meta.remediation
        ),
        None => format!(
            "**CWE**: `{}`\n\n**Remediation**: {}",
            meta.cwe, meta.remediation
        ),
    };

    json!({
        "id": meta.id,
        "name": meta.id,
        "shortDescription": {
            "text": meta.title
        },
        "fullDescription": {
            "text": format!("{} ({})", meta.title, meta.cwe)
        },
        "help": {
            "text": meta.remediation,
            "markdown": help_md
        },
        "defaultConfiguration": {
            "level": sev.sarif_level()
        },
        "properties": {
            "tags": tags,
            "security-severity": sev.security_severity_score(),
            "precision": "high"
        }
    })
}

pub fn build_sarif_document(map: &SurfaceMap, active_catalog: &[RuleMetadata]) -> Value {
    let mut rules_vec: Vec<Value> = Vec::new();
    let mut rule_idx_map: HashMap<String, usize> = HashMap::new();

    for meta in active_catalog {
        if !rule_idx_map.contains_key(&meta.id) {
            let idx = rules_vec.len();
            rule_idx_map.insert(meta.id.clone(), idx);
            rules_vec.push(build_sarif_rule_entry(meta));
        }
    }

    // Ensure every finding rule_id is registered in driver.rules even if build_sarif_document
    // was invoked with a partial catalog.
    for f in &map.security_findings {
        if !rule_idx_map.contains_key(&f.rule_id) {
            let idx = rules_vec.len();
            let fallback = RuleMetadata {
                id: f.rule_id.clone(),
                languages: vec![f.language.clone()],
                severity: f.severity.clone(),
                cwe: f.cwe.clone(),
                title: f.title.clone(),
                remediation: f.remediation.clone(),
                pack: f.pack.clone(),
            };
            rule_idx_map.insert(f.rule_id.clone(), idx);
            rules_vec.push(build_sarif_rule_entry(&fallback));
        }
    }

    if !map.guard_regressions.is_empty() && !rule_idx_map.contains_key(GUARD_REGRESSION_RULE_ID) {
        let idx = rules_vec.len();
        let gr_meta = guard_regression_rule_meta();
        rule_idx_map.insert(GUARD_REGRESSION_RULE_ID.to_string(), idx);
        rules_vec.push(build_sarif_rule_entry(&gr_meta));
    }

    let actionable_cbom: Vec<&crate::cbom::CbomFinding> = map
        .cbom_findings
        .iter()
        .filter(|c| c.is_actionable())
        .collect();
    for c in &actionable_cbom {
        if !rule_idx_map.contains_key(&c.rule_id) {
            let idx = rules_vec.len();
            let meta = crate::cbom::PqcStatus::parse(&c.status)
                .map(crate::cbom::sarif_rule_meta)
                .unwrap_or_else(|| RuleMetadata {
                    id: c.rule_id.clone(),
                    languages: vec![c.language.clone()],
                    severity: c.severity.clone(),
                    cwe: c.cwe.clone(),
                    title: c.title.clone(),
                    remediation: c.remediation.clone(),
                    pack: Some("pqc-cbom".to_string()),
                });
            rule_idx_map.insert(c.rule_id.clone(), idx);
            rules_vec.push(build_sarif_rule_entry(&meta));
        }
    }

    let mut results: Vec<Value> = Vec::with_capacity(
        map.security_findings.len() + map.guard_regressions.len() + actionable_cbom.len(),
    );

    for f in &map.security_findings {
        let sev = SeverityLevel::parse(&f.severity).unwrap_or(SeverityLevel::High);
        let uri = normalize_sarif_uri(&f.file);
        let start_line = f.line.max(1);
        let fp = fnv1a_64_hex(&format!(
            "{}:{}:{}:{}",
            f.rule_id,
            uri,
            start_line,
            f.snippet.trim()
        ));
        let rule_index = rule_idx_map.get(&f.rule_id).copied().unwrap_or(0);

        results.push(json!({
            "ruleId": f.rule_id,
            "ruleIndex": rule_index,
            "level": sev.sarif_level(),
            "message": {
                "text": format!("[{}] {} Remediation: {}", f.cwe, f.message, f.remediation)
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": uri,
                            "uriBaseId": "%SRCROOT%"
                        },
                        "region": {
                            "startLine": start_line,
                            "snippet": {
                                "text": f.snippet
                            }
                        }
                    }
                }
            ],
            "partialFingerprints": {
                "primaryLocationLineHash": fp
            }
        }));
    }

    for gr in &map.guard_regressions {
        let uri = normalize_sarif_uri(&gr.file);
        let start_line = gr.line.max(1);
        let fp = fnv1a_64_hex(&format!(
            "{}:{}:{}:{}:{}",
            GUARD_REGRESSION_RULE_ID,
            uri,
            start_line,
            gr.removed_guard,
            gr.snippet.trim()
        ));
        let rule_index = rule_idx_map
            .get(GUARD_REGRESSION_RULE_ID)
            .copied()
            .unwrap_or(0);

        results.push(json!({
            "ruleId": GUARD_REGRESSION_RULE_ID,
            "ruleIndex": rule_index,
            "level": "error",
            "message": {
                "text": format!(
                    "Removed security/bounds guard `{}` in `{}` (old line {}) without in-hunk restoration.",
                    gr.removed_guard, gr.enclosing_symbol, gr.old_line
                )
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": uri,
                            "uriBaseId": "%SRCROOT%"
                        },
                        "region": {
                            "startLine": start_line,
                            "snippet": {
                                "text": gr.snippet
                            }
                        }
                    }
                }
            ],
            "partialFingerprints": {
                "primaryLocationLineHash": fp
            }
        }));
    }

    for c in actionable_cbom {
        let sev = SeverityLevel::parse(&c.severity).unwrap_or(SeverityLevel::Medium);
        let uri = normalize_sarif_uri(&c.file);
        let start_line = c.line.max(1);
        let fp = fnv1a_64_hex(&format!(
            "{}:{}:{}:{}:{}",
            c.rule_id,
            c.algorithm,
            uri,
            start_line,
            c.snippet.trim()
        ));
        let Some(&rule_index) = rule_idx_map.get(&c.rule_id) else {
            continue;
        };
        let msg = if c.cwe.is_empty() {
            format!("{} Remediation: {}", c.message, c.remediation)
        } else {
            format!("[{}] {} Remediation: {}", c.cwe, c.message, c.remediation)
        };
        results.push(json!({
            "ruleId": c.rule_id,
            "ruleIndex": rule_index,
            "level": sev.sarif_level(),
            "message": {
                "text": msg
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": uri,
                            "uriBaseId": "%SRCROOT%"
                        },
                        "region": {
                            "startLine": start_line,
                            "snippet": {
                                "text": c.snippet
                            }
                        }
                    }
                }
            ],
            "partialFingerprints": {
                "primaryLocationLineHash": fp
            }
        }));
    }

    json!({
        "$schema": SARIF_SCHEMA_URI,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "ap",
                        "informationUri": "https://github.com/xgbtxy/ap",
                        "version": env!("CARGO_PKG_VERSION"),
                        "rules": rules_vec
                    }
                },
                "results": results
            }
        ]
    })
}

pub fn write_sarif_file(
    out_path: &Path,
    map: &SurfaceMap,
    active_catalog: &[RuleMetadata],
) -> Result<(), String> {
    if let Ok(sm) = fs::symlink_metadata(out_path) {
        if sm.file_type().is_symlink() {
            return Err(format!(
                "refusing to overwrite symlinked SARIF output path `{}`",
                out_path.display()
            ));
        }
    }
    if let Some(parent) = out_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|e| {
            format!(
                "failed to create parent directory for `{}`: {e}",
                out_path.display()
            )
        })?;
    }
    let doc = build_sarif_document(map, active_catalog);
    let mut rendered =
        serde_json::to_string_pretty(&doc).map_err(|e| format!("SARIF encode error: {e}"))?;
    rendered.push('\n');
    fs::write(out_path, rendered.as_bytes())
        .map_err(|e| format!("failed to write SARIF `{}`: {e}", out_path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security_rules::{SecurityFinding, SecurityRuleEngine};
    use crate::surface_diff::GuardRegression;

    #[test]
    fn sarif_2_1_0_exports_security_findings_and_guard_regressions() {
        let eng = SecurityRuleEngine::builtin_only();
        let catalog = eng.active_rule_catalog();
        let map = SurfaceMap {
            root: ".".to_string(),
            elapsed_ms: 4.2,
            diff_scoped: true,
            diff_ref: Some("HEAD~1..HEAD".to_string()),
            scanned_files: 3,
            scanned_archives: 0,
            scanned_binaries: 0,
            excluded_files: 0,
            axes_present: vec![],
            axes_absent: vec![],
            axis_summaries: vec![],
            items: vec![],
            guard_regressions: vec![GuardRegression {
                file: "src\\vault.rs".to_string(),
                line: 42,
                old_line: 41,
                enclosing_symbol: "withdraw".to_string(),
                removed_guard: "require_auth".to_string(),
                snippet: "require_auth(&caller)?;".to_string(),
            }],
            security_findings: vec![SecurityFinding {
                rule_id: "C-UNBOUNDED-COPY".to_string(),
                language: "c".to_string(),
                severity: "high".to_string(),
                cwe: "CWE-120".to_string(),
                title: "Unbounded C buffer copy".to_string(),
                file: "./src\\copy.c".to_string(),
                line: 17,
                snippet: "strcpy(dst, src);".to_string(),
                message: "Unbounded C copy `strcpy(...)`".to_string(),
                remediation: "Use snprintf or strlcpy.".to_string(),
                pack: None,
            }],
            cbom_findings: vec![],
            cbom_summary: None,
        };

        let doc = build_sarif_document(&map, &catalog);
        assert_eq!(doc["$schema"], SARIF_SCHEMA_URI);
        assert_eq!(doc["version"], "2.1.0");
        let run = &doc["runs"][0];
        let rules = run["tool"]["driver"]["rules"].as_array().unwrap();
        // 25 builtin + 1 GUARD-REGRESSION
        assert_eq!(rules.len(), 26);
        assert!(rules.iter().any(|r| r["id"] == "GUARD-REGRESSION"));

        let results = run["results"].as_array().unwrap();
        assert_eq!(results.len(), 2);

        let r0 = &results[0];
        assert_eq!(r0["ruleId"], "C-UNBOUNDED-COPY");
        assert_eq!(r0["level"], "error");
        assert_eq!(
            r0["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "src/copy.c"
        );
        assert_eq!(
            r0["locations"][0]["physicalLocation"]["region"]["startLine"],
            17
        );
        assert!(r0["partialFingerprints"]["primaryLocationLineHash"]
            .as_str()
            .map(|s| s.len() == 16)
            .unwrap_or(false));

        let r1 = &results[1];
        assert_eq!(r1["ruleId"], "GUARD-REGRESSION");
        assert_eq!(r1["level"], "error");
        assert_eq!(
            r1["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "src/vault.rs"
        );
        assert_eq!(
            r1["locations"][0]["physicalLocation"]["region"]["startLine"],
            42
        );
    }

    #[test]
    fn sarif_includes_only_actionable_cbom_findings() {
        let cbom_findings = crate::cbom::scan_text_cbom(
            "src/crypto.py",
            "py",
            "import hashlib, oqs\nfrom cryptography.hazmat.primitives.asymmetric import rsa\nhashlib.md5(b'x')\nrsa.generate_private_key(public_exponent=65537, key_size=3072)\nhashlib.sha256(b'x')\noqs.KeyEncapsulation(\"ML-KEM-768\")\n",
            None,
        );
        assert_eq!(cbom_findings.len(), 4);
        let summary = crate::cbom::summarize(&cbom_findings);
        let map = SurfaceMap {
            root: ".".to_string(),
            elapsed_ms: 1.0,
            diff_scoped: false,
            diff_ref: None,
            scanned_files: 1,
            scanned_archives: 0,
            scanned_binaries: 0,
            excluded_files: 0,
            axes_present: vec![],
            axes_absent: vec![],
            axis_summaries: vec![],
            items: vec![],
            guard_regressions: vec![],
            security_findings: vec![],
            cbom_findings,
            cbom_summary: Some(summary),
        };
        let doc = build_sarif_document(&map, &[]);
        let run = &doc["runs"][0];
        let results = run["results"].as_array().unwrap();
        assert_eq!(results.len(), 2);
        assert!(results
            .iter()
            .any(|r| r["ruleId"] == "PQC-BROKEN-CRYPTO" && r["level"] == "error"));
        assert!(results
            .iter()
            .any(|r| r["ruleId"] == "PQC-QUANTUM-VULN" && r["level"] == "warning"));
    }
}
