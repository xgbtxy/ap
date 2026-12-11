//! Generic swarm governance primitives:
//! - [`effective_polecat_turns`] & [`effective_polecat_turn_caps`] — prevents `invocationNum > 0`
//!   mid-turn continuation debouncing from bypassing worker turn caps.
//! - [`check_swarm_babysitter_shield`] — blocks always-on LLM `monitor`/`narrator` babysitters.
//! - [`check_swarm_worker_self_model_shield`] — fail-closed shield against subworker model self-switching.

use serde_json::Value;

pub const BABYSITTER_ESCAPE_HATCH: &str = "[USER_REQUESTED_BABYSITTER]";
pub const WORKER_MODEL_SWITCH_ESCAPE_HATCH: &str = "[USER_REQUESTED_MODEL_SWITCH]";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerSelfModelDeny {
    pub target_name: String,
    pub requested_model: String,
    pub reason: String,
}

fn is_babysitter_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    let rest = if let Some(r) = lower.strip_prefix("monitor") {
        r
    } else if let Some(r) = lower.strip_prefix("narrator") {
        r
    } else {
        return false;
    };
    if rest.is_empty() {
        return true;
    }
    if let Some(digits) = rest.strip_prefix('-') {
        !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
    } else {
        false
    }
}

fn is_babysitter_role(role: &str) -> bool {
    let r = role.trim();
    r.eq_ignore_ascii_case("monitor") || r.eq_ignore_ascii_case("narrator")
}

/// Blocks `swarm` `action == "add"` when `name` matches `^(monitor|narrator)(-\d+)?$`
/// (case-insensitive) or `role` is `monitor`/`narrator`. Escape hatch is NEVER read from
/// worker-controlled `args`; callers must pass trusted `user_approved_escape`.
pub fn check_swarm_babysitter_shield(tool_name: &str, args: &Value) -> Option<(String, String)> {
    check_swarm_babysitter_shield_with_escape(tool_name, args, false)
}

/// Trusted-escape variant of [`check_swarm_babysitter_shield`].
pub fn check_swarm_babysitter_shield_with_escape(
    tool_name: &str,
    args: &Value,
    user_approved_escape: bool,
) -> Option<(String, String)> {
    if user_approved_escape || !tool_name.trim().eq_ignore_ascii_case("swarm") {
        return None;
    }
    let action = args
        .get("action")
        .or_else(|| args.get("Action"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    if !action.eq_ignore_ascii_case("add") {
        return None;
    }
    let name = args
        .get("name")
        .or_else(|| args.get("Name"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let role = args
        .get("role")
        .or_else(|| args.get("Role"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    if is_babysitter_name(name) || is_babysitter_role(role) {
        let target = if !name.is_empty() { name } else { role };
        let reason = format!(
            "[ap-hook swarm-babysitter-shield] Blocked always-on LLM '{target}' babysitter; use deterministic 0-token watchdogs instead (operator escape requires --user-approved-escape or host policy)."
        );
        return Some((target.to_string(), reason));
    }
    None
}

/// Fail-closed `swarm_worker_self_model_shield`:
/// Blocks `swarm{action:"model"}` (and malformed/missing `action` on `swarm`) when invoked by
/// a positive subworker (`is_subworker == true`), NEVER blocking coordinators or standalone
/// non-subworker sessions. Escape hatch is NEVER read from worker-controlled `args`.
pub fn check_swarm_worker_self_model_shield(
    tool_name: &str,
    args: &Value,
    is_subworker: bool,
) -> Option<WorkerSelfModelDeny> {
    check_swarm_worker_self_model_shield_with_escape(tool_name, args, is_subworker, false)
}

/// Trusted-escape variant of [`check_swarm_worker_self_model_shield`].
pub fn check_swarm_worker_self_model_shield_with_escape(
    tool_name: &str,
    args: &Value,
    is_subworker: bool,
    user_approved_escape: bool,
) -> Option<WorkerSelfModelDeny> {
    if user_approved_escape || !is_subworker || !tool_name.trim().eq_ignore_ascii_case("swarm") {
        return None;
    }
    if !args.is_object() {
        return Some(WorkerSelfModelDeny {
            target_name: "self".to_string(),
            requested_model: "malformed_args".to_string(),
            reason: "[ap-hook swarm-worker-self-model-shield] Fail-closed: subworker `swarm` call received non-object args; model routing belongs strictly to coordinator (operator escape requires --user-approved-escape or host policy).".to_string(),
        });
    }
    let action_opt = args
        .get("action")
        .or_else(|| args.get("Action"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let Some(action) = action_opt else {
        return Some(WorkerSelfModelDeny {
            target_name: "self".to_string(),
            requested_model: "malformed_action".to_string(),
            reason: "[ap-hook swarm-worker-self-model-shield] Fail-closed: subworker `swarm` call missing valid `action` string; model routing belongs strictly to coordinator (operator escape requires --user-approved-escape or host policy).".to_string(),
        });
    };
    if !action.eq_ignore_ascii_case("model") {
        return None;
    }
    let target_name = args
        .get("name")
        .or_else(|| args.get("Name"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("self")
        .to_string();
    let requested_model = args
        .get("model")
        .or_else(|| args.get("Model"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("omitted")
        .to_string();
    let reason = format!(
        "[ap-hook swarm-worker-self-model-shield] Blocked subworker `swarm{{action:\"model\"}}` (target='{target_name}', model='{requested_model}'): subworkers must not self-switch models on low-quota warnings. Stay on the assigned model or escalate to coordinator (operator escape requires --user-approved-escape or host policy)."
    );
    Some(WorkerSelfModelDeny {
        target_name,
        requested_model,
        reason,
    })
}

/// Enforces hard worker turn cap (`hard_cap > 0 && effective_turns >= hard_cap`) unless
/// explicitly overridden by trusted `user_approved_escape`.
pub fn check_swarm_turn_cap_shield(
    effective_turns: u32,
    hard_cap: u32,
    user_approved_escape: bool,
) -> Option<String> {
    if user_approved_escape || hard_cap == 0 || effective_turns < hard_cap {
        return None;
    }
    Some(format!(
        "[ap-hook swarm-turn-cap-shield] Blocked tool invocation: effective turns ({effective_turns}) reached hard cap ({hard_cap}); wrap up and hand off to coordinator (operator escape requires --user-approved-escape or host policy)."
    ))
}

/// Compute effective `(soft_warn_turns, hard_cap_turns)` for worker turn budgets, clamping
/// `policy_hard_cap` with an optional wave override when present (e.g. `40` -> `(35, 40)`).
pub fn effective_polecat_turn_caps(
    policy_hard_cap: u32,
    wave_hard_cap: Option<u32>,
    default_soft: u32,
    default_hard: u32,
) -> (u32, u32) {
    if policy_hard_cap == 0 {
        return (default_soft, 0);
    }
    let hard = match wave_hard_cap {
        Some(w) if w > 0 => policy_hard_cap.min(w),
        _ => policy_hard_cap,
    };
    let soft = if hard == default_hard {
        default_soft
    } else if hard <= 45 {
        hard.saturating_sub(5).max(1)
    } else {
        hard.saturating_sub(15).max(1)
    };
    (soft, hard)
}

/// Compute effective LLM invocation turns burned by a worker across both turn-start
/// (`invocationNum == 0`, counted in `turn_count`) and mid-turn tool continuations
/// (`invocationNum >= 1`, counted in `pre_invoc_debounced`). The two branches are mutually
/// exclusive per `PreInvocation` event, so their sum matches planner steps 1-to-1 without
/// double-counting.
pub fn effective_polecat_turns(turn_count: u32, pre_invoc_debounced: u32) -> u32 {
    turn_count.saturating_add(pre_invoc_debounced)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pre_invocation_debounce::{
        apply_pre_invocation_debounce, PreInvocationDebounceState, PreInvocationMeta,
    };
    use serde_json::json;

    #[test]
    fn effective_polecat_turns_accounts_for_debounced_mid_turn_continuations() {
        assert_eq!(effective_polecat_turns(1, 39), 40);
        assert_eq!(effective_polecat_turns(12, 0), 12);
        assert_eq!(effective_polecat_turns(u32::MAX, 5), u32::MAX);
        assert_eq!(effective_polecat_turn_caps(55, Some(40), 40, 55), (35, 40));
        assert_eq!(effective_polecat_turn_caps(55, None, 40, 55), (40, 55));
        assert_eq!(effective_polecat_turn_caps(0, Some(40), 40, 55), (40, 0));

        // Simulate 1 turn start (invocationNum=0) + 39 mid-turn tool continuations (invocationNum=1..=39)
        let mut turn_count = 0u32;
        let mut state = PreInvocationDebounceState::default();
        for inv in 0u64..40 {
            let meta = PreInvocationMeta::from_payload(&json!({ "invocationNum": inv }));
            let out = apply_pre_invocation_debounce(meta, Vec::new(), &mut state, 6);
            if out.is_turn_start {
                turn_count = turn_count.saturating_add(1);
            }
        }
        assert_eq!(turn_count, 1);
        assert_eq!(state.debounced_skips, 39);
        assert_eq!(
            effective_polecat_turns(turn_count, state.debounced_skips),
            40
        );
    }

    #[test]
    fn worker_self_model_babysitter_and_turn_cap_shields_enforce_fail_closed() {
        assert!(check_swarm_babysitter_shield(
            "swarm",
            &json!({ "action": "add", "name": "monitor-1", "brief": "poll" })
        )
        .is_some());
        // Worker-controlled tool_input MUST NOT bypass babysitter or self-model shields
        assert!(check_swarm_babysitter_shield(
            "swarm",
            &json!({ "action": "add", "name": "monitor-1", "brief": format!("poll {BABYSITTER_ESCAPE_HATCH}") })
        )
        .is_some());
        assert!(check_swarm_babysitter_shield_with_escape(
            "swarm",
            &json!({ "action": "add", "name": "monitor-1", "brief": "poll" }),
            true
        )
        .is_none());

        assert!(check_swarm_worker_self_model_shield(
            "swarm",
            &json!({ "action": "model", "model": "tier2-worker" }),
            true
        )
        .is_some());
        assert!(check_swarm_worker_self_model_shield(
            "swarm",
            &json!({
                "action": "model",
                "model": "tier2-worker",
                "brief": WORKER_MODEL_SWITCH_ESCAPE_HATCH,
                "reason": WORKER_MODEL_SWITCH_ESCAPE_HATCH
            }),
            true
        )
        .is_some());
        assert!(check_swarm_worker_self_model_shield_with_escape(
            "swarm",
            &json!({ "action": "model", "model": "tier2-worker" }),
            true,
            true
        )
        .is_none());
        assert!(check_swarm_worker_self_model_shield(
            "swarm",
            &json!({ "action": "model", "model": "tier2-worker" }),
            false
        )
        .is_none());

        assert!(check_swarm_turn_cap_shield(39, 40, false).is_none());
        assert!(check_swarm_turn_cap_shield(40, 40, false).is_some());
        assert!(check_swarm_turn_cap_shield(40, 40, true).is_none());
        assert!(check_swarm_turn_cap_shield(100, 0, false).is_none());
    }
}
