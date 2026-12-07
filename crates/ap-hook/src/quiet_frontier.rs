//! Quiet Frontier 1-line factual meter and O(1) zero-allocation JSONL integer prefilter
//! for sub-millisecond transcript scanning.

use crate::diagnostics::is_factual_diagnostic_advisory;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MeterSnapshot {
    pub turn: u64,
    pub turn_cap: u64,
    pub tool_calls: u64,
    pub denies: u64,
    pub context_k: Option<u64>,
    pub context_cap_k: u64,
    pub cache_hit_pct: Option<u8>,
}

/// Format a single compact factual status line for frontier coordinators.
pub fn format_quiet_frontier_meter(snap: &MeterSnapshot) -> String {
    let mut parts = vec![format!("turn={}/{}", snap.turn, snap.turn_cap)];
    if snap.tool_calls > 0 {
        parts.push(format!("calls={}", snap.tool_calls));
    }
    if let Some(ctx_k) = snap.context_k {
        parts.push(format!("ctx={ctx_k}K/{}K", snap.context_cap_k));
    }
    if let Some(pct) = snap.cache_hit_pct {
        parts.push(format!("cache={pct}%"));
    }
    if snap.denies > 0 {
        parts.push(format!("denies={}", snap.denies));
    }
    format!("[meter] {}", parts.join(" | "))
}

/// Concise `[meter] turn=N | calls=M | denies=D` line (all three fields always present).
pub fn format_user_markdown_meter(turn: u64, calls: u64, denies: u64) -> String {
    format!("[meter] turn={turn} | calls={calls} | denies={denies}")
}

/// Build the `PreInvocation` output with explicit `emit_metadata_map` control.
///
/// When `emit_metadata_map` is `false` (the safe default, preventing the Antigravity v2.38.0
/// `hookcaller.go:56` `utils.scrubMessage` panic on non-empty `metadata` maps):
/// - Empty or whitespace-only `alert` emits `{}` (zero tokens, zero `metadata` map, zero panic).
/// - Non-empty `alert` emits `injectSteps` with scalar `"systemMessage"` only and strictly NO
///   `"metadata"` key.
///
/// When `emit_metadata_map` is `true` (opt-in for runtimes that safely accept `map<string,string>`
/// metadata), routine ticks carry the meter in `metadata.user_markdown` alongside `"systemMessage"`.
pub fn pre_invocation_output_with_options(
    turn: u64,
    calls: u64,
    denies: u64,
    alert: Option<&str>,
    emit_metadata_map: bool,
) -> serde_json::Value {
    let msg = alert.map(str::trim).unwrap_or("");
    if !emit_metadata_map {
        if msg.is_empty() {
            return serde_json::json!({});
        }
        return serde_json::json!({
            "injectSteps": [{
                "systemMessage": {
                    "systemMessage": msg
                }
            }]
        });
    }
    let meter = format_user_markdown_meter(turn, calls, denies);
    serde_json::json!({
        "injectSteps": [{
            "systemMessage": {
                "systemMessage": msg,
                "metadata": { "user_markdown": meter }
            }
        }]
    })
}

/// Build the default panic-free `PreInvocation` output (`emit_metadata_map = false`).
///
/// Emits `{}` when `alert` is empty/blank (zero model tokens, zero `metadata` map) and a
/// scalar-only `"systemMessage"` step when `alert` is non-empty. Use
/// [`pre_invocation_output_with_options`] with `emit_metadata_map = true` to opt into
/// `metadata.user_markdown`.
pub fn pre_invocation_output(
    turn: u64,
    calls: u64,
    denies: u64,
    alert: Option<&str>,
) -> serde_json::Value {
    pre_invocation_output_with_options(turn, calls, denies, alert, false)
}

/// Separate safety-critical and factual zero-turn diagnostic advisories (always delivered
/// verbatim) from verbose coaching advisories (folded when `quiet_mode && !is_subworker`).
pub fn fold_frontier_advisories(
    advisories: &[String],
    quiet_mode: bool,
    is_subworker: bool,
    meter: Option<&MeterSnapshot>,
) -> Vec<String> {
    if !quiet_mode || is_subworker {
        return advisories.to_vec();
    }
    let mut out = Vec::new();
    let mut folded_any = false;
    for msg in advisories {
        let lo = msg.to_ascii_lowercase();
        let safety_critical = lo.contains("camel")
            || lo.contains("prompt-injection")
            || lo.contains("trojan")
            || lo.contains("hard-denied")
            || lo.contains("airgap")
            || lo.contains("privacy");
        if safety_critical || is_factual_diagnostic_advisory(msg) {
            out.push(msg.clone());
        } else {
            folded_any = true;
        }
    }
    if let Some(m) = meter {
        if folded_any || m.turn > 0 {
            out.push(format_quiet_frontier_meter(m));
        }
    }
    out
}

/// O(1) zero-allocation integer field extractor for JSONL lines (`"key": 123`),
/// avoiding multi-KB `serde_json::Value` DOM parsing on non-matching transcript lines.
pub fn extract_json_u64_field(line: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{key}\"");
    let mut offset = 0usize;
    while let Some(rel) = line[offset..].find(&needle) {
        let mut pos = offset + rel + needle.len();
        let bytes = line.as_bytes();
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos < bytes.len() && bytes[pos] == b':' {
            pos += 1;
            while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
                pos += 1;
            }
            let start = pos;
            while pos < bytes.len() && bytes[pos].is_ascii_digit() {
                pos += 1;
            }
            if pos > start {
                if let Ok(v) = line[start..pos].parse::<u64>() {
                    return Some(v);
                }
            }
        }
        offset += rel + needle.len();
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn meter_formatting_includes_present_fields_only() {
        let minimal = MeterSnapshot {
            turn: 1,
            turn_cap: 50,
            tool_calls: 0,
            denies: 0,
            context_k: None,
            context_cap_k: 200,
            cache_hit_pct: None,
        };
        assert_eq!(format_quiet_frontier_meter(&minimal), "[meter] turn=1/50");

        let full = MeterSnapshot {
            turn: 40,
            turn_cap: 140,
            tool_calls: 62,
            denies: 1,
            context_k: Some(215),
            context_cap_k: 500,
            cache_hit_pct: Some(97),
        };
        assert_eq!(
            format_quiet_frontier_meter(&full),
            "[meter] turn=40/140 | calls=62 | ctx=215K/500K | cache=97% | denies=1"
        );
    }

    #[test]
    fn pre_invocation_default_is_zero_panic_and_never_emits_metadata() {
        // Routine tick without alert: empty object (zero tokens, zero metadata map)
        let v = pre_invocation_output(3, 7, 1, None);
        assert_eq!(v, serde_json::json!({}));
        assert!(!v.to_string().contains("\"metadata\""));

        // Blank/whitespace alert: also empty object, zero metadata map
        let blank = pre_invocation_output(1, 0, 0, Some("   \t\n  "));
        assert_eq!(blank, serde_json::json!({}));
        assert!(!blank.to_string().contains("\"metadata\""));

        // Non-empty alert: delivers scalar systemMessage ONLY, strictly NO metadata key
        let a = pre_invocation_output(3, 7, 1, Some("  budget 90% used  "));
        let sm = &a["injectSteps"][0]["systemMessage"];
        assert_eq!(sm["systemMessage"], "budget 90% used");
        assert!(sm.get("metadata").is_none());
        assert!(!a.to_string().contains("\"metadata\""));
    }

    #[test]
    fn pre_invocation_opt_in_emits_metadata_user_markdown() {
        let v = pre_invocation_output_with_options(3, 7, 1, None, true);
        let sm = &v["injectSteps"][0]["systemMessage"];
        assert_eq!(sm["systemMessage"], "");
        assert_eq!(
            sm["metadata"]["user_markdown"],
            "[meter] turn=3 | calls=7 | denies=1"
        );

        let a = pre_invocation_output_with_options(3, 7, 1, Some("budget 90% used"), true);
        assert_eq!(
            a["injectSteps"][0]["systemMessage"]["systemMessage"],
            "budget 90% used"
        );
        assert_eq!(
            a["injectSteps"][0]["systemMessage"]["metadata"]["user_markdown"],
            "[meter] turn=3 | calls=7 | denies=1"
        );

        let blank = pre_invocation_output_with_options(1, 0, 0, Some("   "), true);
        assert_eq!(
            blank["injectSteps"][0]["systemMessage"]["systemMessage"],
            ""
        );
        assert_eq!(
            blank["injectSteps"][0]["systemMessage"]["metadata"]["user_markdown"],
            "[meter] turn=1 | calls=0 | denies=0"
        );
    }

    #[test]
    fn fold_advisories_preserves_safety_critical_and_subworker_messages() {
        let snap = MeterSnapshot {
            turn: 12,
            turn_cap: 80,
            tool_calls: 15,
            denies: 0,
            context_k: Some(100),
            context_cap_k: 500,
            cache_hit_pct: Some(95),
        };
        let advs = vec![
            "[hook] Prefer ap search over serial read_file".to_string(),
            "[hook camel-ipi] Untrusted prompt-injection pattern detected".to_string(),
            "[hook airgap] Hard-denied protected path".to_string(),
            "[ap-hook path-heal] 'foo.rs' not found. Closest existing: src/foo.rs".to_string(),
            "[ap-hook read-cap outline] 'lib.rs' (12KB, capped L1-120)\nL130: pub fn run"
                .to_string(),
        ];

        // Quiet coordinator: coaching folded to [meter], safety-critical & factual diagnostics preserved verbatim
        let folded = fold_frontier_advisories(&advs, true, false, Some(&snap));
        assert_eq!(folded.len(), 5);
        assert!(folded[0].contains("camel-ipi"));
        assert!(folded[1].contains("airgap"));
        assert!(folded[2].starts_with("[ap-hook path-heal]"));
        assert!(folded[3].starts_with("[ap-hook read-cap outline]"));
        assert!(folded[4].starts_with("[meter] "));

        // Subworker: keeps full coaching crutches verbatim
        let kept = fold_frontier_advisories(&advs, true, true, Some(&snap));
        assert_eq!(kept, advs);

        // Non-quiet mode: keeps full advisories verbatim
        let non_quiet = fold_frontier_advisories(&advs, false, false, Some(&snap));
        assert_eq!(non_quiet, advs);
    }

    #[test]
    fn jsonl_u64_prefilter_extracts_integers_and_rejects_non_numeric() {
        assert_eq!(
            extract_json_u64_field(r#"{"step_index": 17, "ok": true}"#, "step_index"),
            Some(17)
        );
        assert_eq!(
            extract_json_u64_field(r#"{"stepIdx":42}"#, "stepIdx"),
            Some(42)
        );
        assert_eq!(
            extract_json_u64_field(
                r#"{"note":"\"step_index\" fake","step_index": 99}"#,
                "step_index"
            ),
            Some(99)
        );
        assert_eq!(
            extract_json_u64_field(r#"{"step_index": "bad"}"#, "step_index"),
            None
        );
        assert_eq!(
            extract_json_u64_field(r#"{"other": 5}"#, "step_index"),
            None
        );
    }
}
