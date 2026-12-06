//! Generic policy-driven, strictly non-looping `Stop` guard.
//!
//! Fires only when `terminationReason == "NO_TOOL_CALL"`, `fullyIdle == true` and
//! `continuationActive == false`. Everything else (including a missing policy) is a no-op.
//! It may ask the agent to continue when a handoff file exceeds a configured size cap or the
//! last assistant message contains a configured blocked phrase.

use crate::policy_loader::ActivePolicy;
use serde_json::{json, Value};
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

pub const DEFAULT_HANDOFF_PATH: &str = ".baton/HANDOFF.md";
const TRANSCRIPT_TAIL_BYTES: u64 = 256 * 1024;

fn get_bool(v: &Value, keys: &[&str]) -> Option<bool> {
    keys.iter().find_map(|k| v.get(*k).and_then(Value::as_bool))
}

fn get_str<'a>(v: &'a Value, keys: &[&str]) -> Option<&'a str> {
    keys.iter().find_map(|k| v.get(*k).and_then(Value::as_str))
}

/// True only for the one non-looping state in which a stop may be challenged.
pub fn stop_gate_eligible(input: &Value) -> bool {
    get_str(input, &["terminationReason", "termination_reason"]) == Some("NO_TOOL_CALL")
        && get_bool(input, &["fullyIdle", "fully_idle"]) == Some(true)
        && get_bool(input, &["continuationActive", "continuation_active"]) == Some(false)
}

fn content_text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Array(a) => a.iter().map(content_text).collect::<Vec<_>>().join("\n"),
        Value::Object(_) => ["text", "content", "message"]
            .iter()
            .find_map(|k| v.get(*k).map(content_text))
            .unwrap_or_default(),
        _ => String::new(),
    }
}

fn is_assistant_line(v: &Value) -> bool {
    ["role", "type", "source", "author"].iter().any(|k| {
        v.get(*k)
            .and_then(Value::as_str)
            .map(|s| {
                let lo = s.to_ascii_lowercase();
                lo == "assistant" || lo == "model"
            })
            .unwrap_or(false)
    })
}

/// Last assistant message text found in the tail of a JSONL transcript.
pub fn last_assistant_message(transcript: &Path) -> Option<String> {
    let mut f = fs::File::open(transcript).ok()?;
    let len = f.metadata().ok()?.len();
    let start = len.saturating_sub(TRANSCRIPT_TAIL_BYTES);
    f.seek(SeekFrom::Start(start)).ok()?;
    let mut buf = Vec::new();
    f.take(TRANSCRIPT_TAIL_BYTES).read_to_end(&mut buf).ok()?;
    let text = String::from_utf8_lossy(&buf);
    let mut last = None;
    for (i, line) in text.lines().enumerate() {
        if i == 0 && start > 0 {
            continue; // possibly truncated first line
        }
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if !is_assistant_line(&v) {
            continue;
        }
        let body = ["content", "text", "message"]
            .iter()
            .find_map(|k| v.get(*k).map(content_text))
            .unwrap_or_default();
        if !body.trim().is_empty() {
            last = Some(body);
        }
    }
    last
}

/// Evaluate a `Stop` event. Returns `Some({"decision":"continue","reason":..})` or `None`.
pub fn evaluate_stop(input: &Value, workspace: &Path, policy: &ActivePolicy) -> Option<Value> {
    if !stop_gate_eligible(input) {
        return None;
    }
    if let Some(cap) = policy.handoff_max_chars {
        let rel = policy
            .handoff_path
            .as_deref()
            .unwrap_or(DEFAULT_HANDOFF_PATH);
        if let Ok(body) = fs::read_to_string(workspace.join(rel)) {
            let n = body.chars().count() as u64;
            if n > cap {
                return Some(json!({
                    "decision": "continue",
                    "reason": format!("handoff file '{rel}' is {n} chars (cap {cap}); compact it before stopping")
                }));
            }
        }
    }
    if !policy.blocked_stop_phrases.is_empty() {
        let tp = get_str(input, &["transcriptPath", "transcript_path"])?;
        let msg = last_assistant_message(Path::new(tp))?.to_lowercase();
        if let Some(p) = policy
            .blocked_stop_phrases
            .iter()
            .find(|p| msg.contains(p.as_str()))
        {
            return Some(json!({
                "decision": "continue",
                "reason": format!("last message matched blocked stop phrase '{p}'; finish the work instead of stopping")
            }));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(reason: &str, idle: bool, cont: bool, tp: &str) -> Value {
        json!({"terminationReason": reason, "fullyIdle": idle, "continuationActive": cont, "transcriptPath": tp})
    }

    fn policy_cap(cap: u64) -> ActivePolicy {
        ActivePolicy {
            handoff_max_chars: Some(cap),
            ..ActivePolicy::default()
        }
    }

    #[test]
    fn default_policy_is_noop() {
        let tmp = tempfile::tempdir().unwrap();
        let i = input("NO_TOOL_CALL", true, false, "/tmp/demo-app/t.jsonl");
        assert!(evaluate_stop(&i, tmp.path(), &ActivePolicy::default()).is_none());
    }

    #[test]
    fn handoff_cap_fires_only_when_eligible() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir_all(tmp.path().join(".baton")).unwrap();
        fs::write(tmp.path().join(".baton/HANDOFF.md"), "x".repeat(50)).unwrap();
        let p = policy_cap(10);
        let ok = input("NO_TOOL_CALL", true, false, "");
        let r = evaluate_stop(&ok, tmp.path(), &p).unwrap();
        assert_eq!(r["decision"], "continue");
        // Non-looping contract: any deviation is a no-op.
        for bad in [
            input("MAX_TURNS", true, false, ""),
            input("NO_TOOL_CALL", false, false, ""),
            input("NO_TOOL_CALL", true, true, ""),
        ] {
            assert!(evaluate_stop(&bad, tmp.path(), &p).is_none());
        }
        assert!(evaluate_stop(&ok, tmp.path(), &policy_cap(100)).is_none());
        assert!(evaluate_stop(&json!({}), tmp.path(), &p).is_none());
    }

    #[test]
    fn custom_handoff_path_is_honoured() {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(tmp.path().join("NOTES.md"), "y".repeat(30)).unwrap();
        let p = ActivePolicy {
            handoff_max_chars: Some(5),
            handoff_path: Some("NOTES.md".into()),
            ..ActivePolicy::default()
        };
        assert!(evaluate_stop(&input("NO_TOOL_CALL", true, false, ""), tmp.path(), &p).is_some());
    }

    #[test]
    fn blocked_phrase_matches_last_assistant_message_only() {
        let tmp = tempfile::tempdir().unwrap();
        let t = tmp.path().join("t.jsonl");
        fs::write(
            &t,
            concat!(
                r#"{"role":"assistant","content":"I will stop here, TODO later"}"#,
                "\n",
                r#"{"role":"user","content":"ok"}"#,
                "\n",
                r#"{"role":"assistant","content":[{"text":"all done and verified"}]}"#,
                "\n"
            ),
        )
        .unwrap();
        let p = ActivePolicy {
            blocked_stop_phrases: vec!["todo later".into()],
            ..ActivePolicy::default()
        };
        let i = input("NO_TOOL_CALL", true, false, t.to_str().unwrap());
        assert!(evaluate_stop(&i, tmp.path(), &p).is_none());
        fs::write(&t, r#"{"role":"assistant","content":"Will do TODO later"}"#).unwrap();
        assert!(evaluate_stop(&i, tmp.path(), &p).is_some());
    }
}
