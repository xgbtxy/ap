//! `PreInvocation.invocationNum` turn-start debouncing, immediate security-critical alert
//! delivery with per-turn SHA-256 deduplication, and strict protojson `PreInvocationHookResult`
//! validation.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fmt::Write as _;

pub const MAX_TURN_SECURITY_ALERT_KEYS: usize = 16;

/// Parsed `PreInvocation` cadence metadata supporting both camelCase (`invocationNum`,
/// `initialNumSteps`) and snake_case (`invocation_num`, `initial_num_steps`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreInvocationMeta {
    pub invocation_num: Option<u64>,
    pub initial_num_steps: Option<u64>,
}

fn parse_invocation_num_lenient(val: &Value) -> Option<u64> {
    if val.is_null() {
        return None;
    }
    if let Some(n) = val.as_u64() {
        return Some(n);
    }
    if let Some(s) = val.as_str() {
        let t = s.trim();
        if let Ok(n) = t.parse::<u64>() {
            return Some(n);
        }
        // Present but malformed (e.g. "-1", "1.5", ">u64::MAX", "abc"): never treat as turn start 0
        if !t.is_empty() {
            return Some(u64::MAX);
        }
        return None;
    }
    Some(u64::MAX)
}

fn parse_json_u64_lenient(val: &Value) -> Option<u64> {
    val.as_u64()
        .or_else(|| val.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
}

impl PreInvocationMeta {
    pub fn from_payload(payload: &Value) -> Self {
        let invocation_num = payload
            .get("invocationNum")
            .filter(|v| !v.is_null())
            .and_then(parse_invocation_num_lenient)
            .or_else(|| {
                payload
                    .get("invocation_num")
                    .filter(|v| !v.is_null())
                    .and_then(parse_invocation_num_lenient)
            });
        let initial_num_steps = payload
            .get("initialNumSteps")
            .and_then(parse_json_u64_lenient)
            .or_else(|| {
                payload
                    .get("initial_num_steps")
                    .and_then(parse_json_u64_lenient)
            });
        Self {
            invocation_num,
            initial_num_steps,
        }
    }

    /// True at the start of a turn (`invocationNum == 0`, or omitted for legacy callers).
    pub fn is_turn_start(self) -> bool {
        self.invocation_num.unwrap_or(0) == 0
    }

    pub fn effective_invocation_num(self) -> u64 {
        self.invocation_num.unwrap_or(0)
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PreInvocationDebounceState {
    pub turn_security_alert_keys: Vec<String>,
    pub turn_debounce_logged: bool,
    pub debounced_skips: u32,
    pub last_initial_num_steps: u64,
    pub deferred_routine_advisories: Vec<String>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PreInvocationDebounceOutcome {
    pub is_turn_start: bool,
    pub allow_turn_start_injections: bool,
    pub deliver_now: Vec<String>,
    pub deferred_routine: Vec<String>,
    pub emit_debounce_telemetry: bool,
}

/// Returns `true` for high-risk security alerts (CaMeL prompt-injection quarantine,
/// BiDi trojan source, air-gap/privacy/OAuth credential shield, or TOCTOU drift notices)
/// that MUST bypass mid-turn `invocationNum >= 1` debouncing.
pub fn is_security_critical_advisory(msg: &str) -> bool {
    let low = msg.to_ascii_lowercase();
    low.contains("camel-ipi")
        || low.contains("[ap-hook ipi")
        || low.contains("[hook ipi")
        || low.contains("prompt-injection")
        || low.contains("bidi_trojan")
        || low.contains("trojan")
        || low.contains("airgap")
        || low.contains("privacy")
        || low.contains("oauth-credential-shield")
        || low.contains("oauth_credential")
        || low.contains("toctou-drift")
        || low.contains("toctou_drift")
        || low.contains("hard-denied")
        || low.contains("security-critical")
}

/// Deterministic 16-hex-char SHA-256 dedup key for normalized security alert text.
pub fn security_alert_dedup_key(msg: &str) -> String {
    let normalized: String = msg
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();
    let digest = Sha256::digest(normalized.as_bytes());
    let mut hex = String::with_capacity(16);
    for b in &digest[..8] {
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

fn push_unique_bounded(vec: &mut Vec<String>, item: String, max_len: usize) {
    if max_len == 0 || vec.contains(&item) {
        return;
    }
    if vec.len() >= max_len {
        let drain_n = vec.len() + 1 - max_len;
        vec.drain(0..drain_n);
    }
    vec.push(item);
}

/// Apply turn-start debounce gating to queued `PreInvocation` advisories.
pub fn apply_pre_invocation_debounce(
    meta: PreInvocationMeta,
    pending_advisories: Vec<String>,
    state: &mut PreInvocationDebounceState,
    max_pending: usize,
) -> PreInvocationDebounceOutcome {
    let is_turn_start = meta.is_turn_start();
    if let Some(steps) = meta.initial_num_steps {
        state.last_initial_num_steps = steps;
    }
    let replayed = if is_turn_start {
        state.turn_security_alert_keys.clear();
        state.turn_debounce_logged = false;
        std::mem::take(&mut state.deferred_routine_advisories)
    } else {
        Vec::new()
    };

    let mut deliver_now: Vec<String> = Vec::new();
    let mut deferred_routine: Vec<String> = Vec::new();

    for adv in replayed.into_iter().chain(pending_advisories) {
        if adv.trim().is_empty() {
            continue;
        }
        let is_sec = is_security_critical_advisory(&adv);
        if !is_turn_start && !is_sec {
            push_unique_bounded(&mut deferred_routine, adv.clone(), max_pending);
            push_unique_bounded(&mut state.deferred_routine_advisories, adv, max_pending);
            continue;
        }
        if is_sec {
            let key = security_alert_dedup_key(&adv);
            if state.turn_security_alert_keys.contains(&key) {
                continue;
            }
            push_unique_bounded(
                &mut state.turn_security_alert_keys,
                key,
                MAX_TURN_SECURITY_ALERT_KEYS,
            );
        }
        if !deliver_now.contains(&adv) {
            deliver_now.push(adv);
        }
    }

    let mut emit_debounce_telemetry = false;
    if !is_turn_start {
        state.debounced_skips = state.debounced_skips.saturating_add(1);
        if !state.turn_debounce_logged {
            state.turn_debounce_logged = true;
            emit_debounce_telemetry = true;
        }
    }

    PreInvocationDebounceOutcome {
        is_turn_start,
        allow_turn_start_injections: is_turn_start,
        deliver_now,
        deferred_routine,
        emit_debounce_telemetry,
    }
}

/// Build a strictly protojson-compliant `PreInvocationHookResult` JSON value.
pub fn build_pre_invocation_result(messages: &[String]) -> Value {
    if messages.is_empty() {
        return json!({});
    }
    let steps: Vec<Value> = messages
        .iter()
        .map(|txt| {
            json!({
                "systemMessage": {
                    "systemMessage": txt
                }
            })
        })
        .collect();
    json!({ "injectSteps": steps })
}

/// Validate a JSON value against the strict protojson `PreInvocationHookResult` contract.
pub fn validate_pre_invocation_hook_result(output: &Value) -> Result<(), String> {
    let obj = output
        .as_object()
        .ok_or_else(|| "PreInvocationHookResult must be a JSON object".to_string())?;
    for key in obj.keys() {
        if !matches!(key.as_str(), "injectSteps" | "terminationBehavior") {
            return Err(format!(
                "forbidden top-level key '{key}' (allowed: injectSteps, terminationBehavior)"
            ));
        }
    }
    if let Some(tb) = obj.get("terminationBehavior") {
        let s = tb
            .as_str()
            .ok_or_else(|| "terminationBehavior must be a string".to_string())?;
        if !matches!(s, "" | "terminate") {
            return Err(format!(
                "invalid terminationBehavior '{s}' (allowed: \"\" or \"terminate\")"
            ));
        }
    }
    if let Some(steps_val) = obj.get("injectSteps") {
        let steps = steps_val
            .as_array()
            .ok_or_else(|| "injectSteps must be an array".to_string())?;
        for (idx, step) in steps.iter().enumerate() {
            let step_obj = step
                .as_object()
                .ok_or_else(|| format!("injectSteps[{idx}] must be an object"))?;
            if step_obj.is_empty() {
                return Err(format!("injectSteps[{idx}] must not be empty"));
            }
            for sk in step_obj.keys() {
                if !matches!(
                    sk.as_str(),
                    "systemMessage" | "userMessage" | "ephemeralMessage" | "errorMessage"
                ) {
                    return Err(format!("injectSteps[{idx}] has unknown step key '{sk}'"));
                }
            }
            if let Some(sm) = step_obj.get("systemMessage") {
                let sm_obj = sm
                    .as_object()
                    .ok_or_else(|| format!("injectSteps[{idx}].systemMessage must be an object"))?;
                for smk in sm_obj.keys() {
                    if !matches!(smk.as_str(), "systemMessage" | "metadata") {
                        return Err(format!(
                            "injectSteps[{idx}].systemMessage has unknown key '{smk}'"
                        ));
                    }
                }
                if !sm_obj.get("systemMessage").is_some_and(Value::is_string) {
                    return Err(format!(
                        "injectSteps[{idx}].systemMessage.systemMessage must be a string"
                    ));
                }
                if let Some(meta) = sm_obj.get("metadata") {
                    if !meta.is_object() {
                        return Err(format!(
                            "injectSteps[{idx}].systemMessage.metadata must be an object"
                        ));
                    }
                }
            }
            if let Some(um) = step_obj.get("userMessage") {
                if !um.is_string() {
                    return Err(format!("injectSteps[{idx}].userMessage must be a string"));
                }
            }
            if let Some(em) = step_obj.get("ephemeralMessage") {
                if !em.is_string() {
                    return Err(format!(
                        "injectSteps[{idx}].ephemeralMessage must be a string"
                    ));
                }
            }
            if let Some(err) = step_obj.get("errorMessage") {
                let err_obj = err
                    .as_object()
                    .ok_or_else(|| format!("injectSteps[{idx}].errorMessage must be an object"))?;
                for ek in err_obj.keys() {
                    if ek != "userMessage" {
                        return Err(format!(
                            "injectSteps[{idx}].errorMessage has unknown key '{ek}'"
                        ));
                    }
                }
                if !err_obj.get("userMessage").is_some_and(Value::is_string) {
                    return Err(format!(
                        "injectSteps[{idx}].errorMessage.userMessage must be a string"
                    ));
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debounce_and_strict_protojson_contract() {
        let m_camel = PreInvocationMeta::from_payload(&json!({
            "invocationNum": 3,
            "initialNumSteps": 10
        }));
        assert_eq!(m_camel.invocation_num, Some(3));
        assert_eq!(m_camel.initial_num_steps, Some(10));
        assert!(!m_camel.is_turn_start());

        assert!(PreInvocationMeta::from_payload(&json!({ "invocationNum": 0 })).is_turn_start());
        assert!(PreInvocationMeta::from_payload(&json!({})).is_turn_start());
        for bad_inv in [
            json!({ "invocationNum": -1 }),
            json!({ "invocationNum": 1.5 }),
            json!({ "invocationNum": "abc" }),
            json!({ "invocationNum": "99999999999999999999999" }),
        ] {
            assert!(!PreInvocationMeta::from_payload(&bad_inv).is_turn_start());
        }

        let mut state = PreInvocationDebounceState::default();
        let routine = "[ap-hook] Prefer targeted symbol reads.".to_string();
        let toctou =
            "[ap-hook toctou-drift] PostToolUse(write_file) arg digest drifted.".to_string();

        let out1 = apply_pre_invocation_debounce(
            m_camel,
            vec![routine.clone(), toctou.clone()],
            &mut state,
            6,
        );
        assert!(!out1.allow_turn_start_injections);
        assert_eq!(out1.deliver_now, vec![toctou.clone()]);
        assert_eq!(out1.deferred_routine, vec![routine.clone()]);
        assert!(out1.emit_debounce_telemetry);
        assert_eq!(state.debounced_skips, 1);

        let wire = build_pre_invocation_result(&out1.deliver_now);
        assert_eq!(validate_pre_invocation_hook_result(&wire), Ok(()));
        assert!(
            validate_pre_invocation_hook_result(&json!({ "additionalContext": "bad" })).is_err()
        );
    }

    #[test]
    fn deferred_routine_advisories_persist_bounded_and_replay_at_next_turn_start() {
        let mut state = PreInvocationDebounceState::default();
        let out_mid1 = apply_pre_invocation_debounce(
            PreInvocationMeta::from_payload(&json!({ "invocationNum": 1 })),
            vec!["hint-1".into(), "hint-2".into(), "hint-1".into()],
            &mut state,
            2,
        );
        assert_eq!(out_mid1.deferred_routine, vec!["hint-1", "hint-2"]);
        assert_eq!(state.deferred_routine_advisories, vec!["hint-1", "hint-2"]);

        // Bounded queue evicts oldest when exceeding max_pending=2 and deduplicates
        let out_mid2 = apply_pre_invocation_debounce(
            PreInvocationMeta::from_payload(&json!({ "invocationNum": 2 })),
            vec!["hint-2".into(), "hint-3".into()],
            &mut state,
            2,
        );
        assert_eq!(out_mid2.deferred_routine, vec!["hint-2", "hint-3"]);
        assert_eq!(state.deferred_routine_advisories, vec!["hint-2", "hint-3"]);

        // Next turn start (invocationNum == 0) merges replayed + new advisories and clears queue
        let out_start = apply_pre_invocation_debounce(
            PreInvocationMeta::from_payload(&json!({ "invocationNum": 0 })),
            vec!["hint-3".into(), "hint-4".into()],
            &mut state,
            2,
        );
        assert!(out_start.is_turn_start);
        assert_eq!(out_start.deliver_now, vec!["hint-2", "hint-3", "hint-4"]);
        assert!(state.deferred_routine_advisories.is_empty());

        // Subsequent turn start does not replay already delivered advisories
        let out_next = apply_pre_invocation_debounce(
            PreInvocationMeta::from_payload(&json!({ "invocationNum": 0 })),
            Vec::new(),
            &mut state,
            2,
        );
        assert!(out_next.deliver_now.is_empty());
    }
}
