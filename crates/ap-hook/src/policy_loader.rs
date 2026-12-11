//! Generic Engine-vs-Policy loader & validator (`schema_version: 1`) for `ap-hook`.
//!
//! Resolution precedence:
//! 1. Explicit CLI flag (`--policy <path>`)
//! 2. Environment variable (`AGENT_OS_POLICY`)
//! 3. `$XDG_CONFIG_HOME/agent-os/policy.json`
//! 4. `~/.config/agent-os/policy.json` (`$HOME` / `%USERPROFILE%`)
//!
//! Runtime loading is strictly fail-open to safe in-memory defaults when the file is absent
//! or malformed, while `--validate-policy` performs strict schema validation (exit 0 / exit 2).

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};

pub const DEFAULT_TELEMETRY_ROTATE_BYTES: u64 = 10 * 1024 * 1024;
pub const SUPPORTED_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PolicyIsolation {
    pub denied_path_patterns: Vec<String>,
    pub denied_content_indicators: Vec<String>,
    pub exempt_meta_paths: Vec<String>,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PolicyHooks {
    pub extra_sieve_prefixes: Vec<String>,
    pub telemetry_rotate_mb: Option<u64>,
    /// Stop guard: max chars allowed in the handoff file (default OFF).
    pub handoff_max_chars: Option<u64>,
    /// Stop guard: handoff file path (relative to workspace root); default .baton/HANDOFF.md.
    pub handoff_path: Option<String>,
    /// Stop guard: case-insensitive phrases that block a stop when found in the last assistant message.
    pub blocked_stop_phrases: Vec<String>,
    /// WAL undo directory override.
    pub wal_dir: Option<String>,
    /// Opt-in emission of `metadata.user_markdown` map in `PreInvocation` output.
    /// Defaults to `false` to prevent runtime panics on Antigravity v2.38.0 (`hookcaller.go:56`).
    pub emit_metadata_map: bool,
    /// Explicitly authorized non-loopback destination hosts permitted for `Authorization: Bearer`
    /// or `access_token` requests in `oauth_credential_shield`.
    pub oauth_allowed_bearer_hosts: Vec<String>,
    /// Host-trusted operator escape hatch for `swarm_shield` (never read from worker tool args).
    pub swarm_user_approved_escape: bool,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PolicyFile {
    pub schema_version: Option<u32>,
    pub isolation: PolicyIsolation,
    pub hooks: PolicyHooks,
    // Optional flat aliases merged additively with nested sections
    pub denied_path_patterns: Vec<String>,
    pub denied_content_indicators: Vec<String>,
    pub extra_sieve_prefixes: Vec<String>,
    pub telemetry_rotate_mb: Option<u64>,
    pub emit_metadata_map: Option<bool>,
    pub oauth_allowed_bearer_hosts: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ActivePolicy {
    pub denied_path_patterns: Vec<String>,
    pub denied_content_indicators: Vec<String>,
    pub exempt_meta_paths: Vec<String>,
    pub extra_sieve_prefixes: Vec<String>,
    pub telemetry_rotate_bytes: u64,
    pub handoff_max_chars: Option<u64>,
    pub handoff_path: Option<String>,
    pub blocked_stop_phrases: Vec<String>,
    pub wal_dir: Option<String>,
    pub emit_metadata_map: bool,
    pub oauth_allowed_bearer_hosts: Vec<String>,
    pub swarm_user_approved_escape: bool,
}

impl ActivePolicy {
    pub fn oauth_shield_policy(&self) -> crate::OauthShieldPolicy {
        crate::OauthShieldPolicy {
            allowed_bearer_hosts: self.oauth_allowed_bearer_hosts.clone(),
        }
    }
}

impl Default for ActivePolicy {
    fn default() -> Self {
        Self {
            denied_path_patterns: Vec::new(),
            denied_content_indicators: Vec::new(),
            exempt_meta_paths: vec![".agents".into(), ".baton".into()],
            extra_sieve_prefixes: Vec::new(),
            telemetry_rotate_bytes: DEFAULT_TELEMETRY_ROTATE_BYTES,
            handoff_max_chars: None,
            handoff_path: None,
            blocked_stop_phrases: Vec::new(),
            wal_dir: None,
            emit_metadata_map: false,
            oauth_allowed_bearer_hosts: Vec::new(),
            swarm_user_approved_escape: false,
        }
    }
}

pub fn expand_tilde_prefix(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed
        .strip_prefix("~/")
        .or_else(|| trimmed.strip_prefix("~\\"))
    {
        if let Some(home) = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")) {
            let h = home.to_string_lossy();
            let h_clean = h.trim_end_matches(['\\', '/']);
            let sep = if cfg!(windows) { '\\' } else { '/' };
            return format!("{h_clean}{sep}{rest}");
        }
    }
    trimmed.to_string()
}

pub fn normalize_pattern(text: &str) -> String {
    let lower = text.trim().to_lowercase();
    let mut out = String::with_capacity(lower.len());
    let mut prev_sep = false;
    for ch in lower.chars() {
        if ch == '/' || ch == '\\' {
            if !prev_sep {
                out.push('/');
                prev_sep = true;
            }
        } else {
            out.push(ch);
            prev_sep = false;
        }
    }
    out.trim_end_matches('/').to_string()
}

fn has_unsafe_shell_metachar(s: &str) -> bool {
    s.contains('\n')
        || s.contains('\r')
        || s.contains('|')
        || s.contains('>')
        || s.contains('<')
        || s.contains(';')
        || s.contains('&')
        || s.contains("$(")
        || s.contains('`')
        || s.contains('(')
        || s.contains(')')
}

pub fn default_policy_path() -> Option<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
        let s = xdg.to_string_lossy();
        if !s.trim().is_empty() {
            return Some(PathBuf::from(s.trim()).join("agent-os").join("policy.json"));
        }
    }
    let home = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME"))?;
    let h = home.to_string_lossy();
    if h.trim().is_empty() {
        return None;
    }
    Some(
        PathBuf::from(h.trim())
            .join(".config")
            .join("agent-os")
            .join("policy.json"),
    )
}

pub fn resolve_policy_path(cli_override: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = cli_override {
        return Some(p.to_path_buf());
    }
    if let Some(env_p) = std::env::var_os("AGENT_OS_POLICY") {
        let s = env_p.to_string_lossy();
        if !s.trim().is_empty() {
            return Some(PathBuf::from(expand_tilde_prefix(s.trim())));
        }
    }
    default_policy_path()
}

pub fn compile_policy(pf: &PolicyFile) -> ActivePolicy {
    let mut denied_path_patterns = Vec::new();
    for raw in pf
        .isolation
        .denied_path_patterns
        .iter()
        .chain(pf.denied_path_patterns.iter())
    {
        let clean = normalize_pattern(&expand_tilde_prefix(raw));
        if !clean.is_empty() && !denied_path_patterns.contains(&clean) {
            denied_path_patterns.push(clean);
        }
    }

    let mut denied_content_indicators = Vec::new();
    for raw in pf
        .isolation
        .denied_content_indicators
        .iter()
        .chain(pf.denied_content_indicators.iter())
    {
        let clean = normalize_pattern(raw);
        if !clean.is_empty() && !denied_content_indicators.contains(&clean) {
            denied_content_indicators.push(clean);
        }
    }

    let mut exempt_meta_paths = Vec::new();
    for raw in &pf.isolation.exempt_meta_paths {
        let clean = normalize_pattern(raw);
        if !clean.is_empty() && !exempt_meta_paths.contains(&clean) {
            exempt_meta_paths.push(clean);
        }
    }
    if exempt_meta_paths.is_empty() {
        exempt_meta_paths = vec![".agents".into(), ".baton".into()];
    }

    let mut extra_sieve_prefixes = Vec::new();
    for raw in pf
        .hooks
        .extra_sieve_prefixes
        .iter()
        .chain(pf.extra_sieve_prefixes.iter())
    {
        let clean = raw
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .to_ascii_lowercase();
        if !clean.is_empty()
            && !has_unsafe_shell_metachar(&clean)
            && !extra_sieve_prefixes.contains(&clean)
        {
            extra_sieve_prefixes.push(clean);
        }
    }

    let rot_mb = pf.hooks.telemetry_rotate_mb.or(pf.telemetry_rotate_mb);
    let telemetry_rotate_bytes = match rot_mb {
        Some(mb) if (1..=1024).contains(&mb) => mb * 1024 * 1024,
        _ => DEFAULT_TELEMETRY_ROTATE_BYTES,
    };

    let mut blocked_stop_phrases = Vec::new();
    for raw in &pf.hooks.blocked_stop_phrases {
        let clean = raw.trim().to_lowercase();
        if !clean.is_empty() && !blocked_stop_phrases.contains(&clean) {
            blocked_stop_phrases.push(clean);
        }
    }
    let non_empty = |o: &Option<String>| {
        o.as_ref()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };

    let mut oauth_allowed_bearer_hosts = Vec::new();
    for raw in pf
        .hooks
        .oauth_allowed_bearer_hosts
        .iter()
        .chain(pf.oauth_allowed_bearer_hosts.iter())
    {
        let clean = raw.trim().to_ascii_lowercase();
        if crate::is_valid_allowed_bearer_host_pattern(&clean)
            && !oauth_allowed_bearer_hosts.contains(&clean)
        {
            oauth_allowed_bearer_hosts.push(clean);
        }
    }

    ActivePolicy {
        denied_path_patterns,
        denied_content_indicators,
        exempt_meta_paths,
        extra_sieve_prefixes,
        telemetry_rotate_bytes,
        handoff_max_chars: pf.hooks.handoff_max_chars.filter(|n| *n > 0),
        handoff_path: non_empty(&pf.hooks.handoff_path),
        blocked_stop_phrases,
        wal_dir: non_empty(&pf.hooks.wal_dir).map(|s| expand_tilde_prefix(&s)),
        emit_metadata_map: pf.hooks.emit_metadata_map || pf.emit_metadata_map.unwrap_or(false),
        oauth_allowed_bearer_hosts,
        swarm_user_approved_escape: pf.hooks.swarm_user_approved_escape,
    }
}

/// Fail-open runtime loader: returns `ActivePolicy::default()` on missing/malformed files.
pub fn load_policy_from_path_fail_open(path: Option<&Path>) -> ActivePolicy {
    let Some(p) = path else {
        return ActivePolicy::default();
    };
    let Ok(raw) = fs::read_to_string(p) else {
        return ActivePolicy::default();
    };
    let Ok(val) = serde_json::from_str::<Value>(&raw) else {
        return ActivePolicy::default();
    };
    if !val.is_object() {
        return ActivePolicy::default();
    }
    let Ok(pf) = serde_json::from_value::<PolicyFile>(val) else {
        return ActivePolicy::default();
    };
    compile_policy(&pf)
}

/// Strict validator for `--validate-policy [path]`. Returns `(exit_code, json_report)`.
pub fn validate_policy_file(path: &Path) -> (i32, Value) {
    let path_str = path.to_string_lossy().into_owned();
    let raw = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) => {
            return (
                2,
                json!({
                    "ok": false,
                    "path": path_str,
                    "error": format!("failed to read policy file: {e}")
                }),
            );
        }
    };
    let val: Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(e) => {
            return (
                2,
                json!({
                    "ok": false,
                    "path": path_str,
                    "error": format!("invalid JSON: {e}")
                }),
            );
        }
    };
    if !val.is_object() {
        return (
            2,
            json!({
                "ok": false,
                "path": path_str,
                "error": "policy root must be a JSON object"
            }),
        );
    }
    let pf: PolicyFile = match serde_json::from_value(val) {
        Ok(p) => p,
        Err(e) => {
            return (
                2,
                json!({
                    "ok": false,
                    "path": path_str,
                    "error": format!("schema type error: {e}")
                }),
            );
        }
    };
    let Some(sv) = pf.schema_version else {
        return (
            2,
            json!({
                "ok": false,
                "path": path_str,
                "error": "missing required integer field 'schema_version'"
            }),
        );
    };
    if sv != SUPPORTED_SCHEMA_VERSION {
        return (
            2,
            json!({
                "ok": false,
                "path": path_str,
                "error": format!(
                    "unsupported schema_version {sv} (expected {SUPPORTED_SCHEMA_VERSION})"
                )
            }),
        );
    }
    if let Some(mb) = pf.hooks.telemetry_rotate_mb.or(pf.telemetry_rotate_mb) {
        if !(1..=1024).contains(&mb) {
            return (
                2,
                json!({
                    "ok": false,
                    "path": path_str,
                    "error": format!("telemetry_rotate_mb={mb} out of valid range 1..=1024")
                }),
            );
        }
    }
    for raw in pf
        .hooks
        .oauth_allowed_bearer_hosts
        .iter()
        .chain(pf.oauth_allowed_bearer_hosts.iter())
    {
        if !crate::is_valid_allowed_bearer_host_pattern(raw) {
            return (
                2,
                json!({
                    "ok": false,
                    "path": path_str,
                    "error": format!("invalid oauth_allowed_bearer_hosts entry '{raw}'")
                }),
            );
        }
    }
    let compiled = compile_policy(&pf);
    (
        0,
        json!({
            "ok": true,
            "path": path_str,
            "schema_version": sv,
            "emit_metadata_map": compiled.emit_metadata_map,
            "counts": {
                "denied_path_patterns": compiled.denied_path_patterns.len(),
                "denied_content_indicators": compiled.denied_content_indicators.len(),
                "extra_sieve_prefixes": compiled.extra_sieve_prefixes.len(),
                "telemetry_rotate_mb": compiled.telemetry_rotate_bytes / (1024 * 1024)
            }
        }),
    )
}

impl ActivePolicy {
    pub fn find_denied_path<'a>(&'a self, candidate: &str) -> Option<&'a str> {
        let norm = normalize_pattern(candidate);
        self.denied_path_patterns
            .iter()
            .find(|pat| !pat.is_empty() && norm.contains(pat.as_str()))
            .map(String::as_str)
    }

    pub fn find_denied_content<'a>(&'a self, body: &str) -> Option<&'a str> {
        let norm = normalize_pattern(body);
        self.denied_content_indicators
            .iter()
            .find(|ind| !ind.is_empty() && norm.contains(ind.as_str()))
            .map(String::as_str)
    }

    pub fn matches_extra_sieve_prefix(&self, cmd: &str) -> bool {
        let norm = cmd
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .to_ascii_lowercase();
        self.extra_sieve_prefixes.iter().any(|pref| {
            norm == *pref
                || (norm.starts_with(pref.as_str())
                    && norm.as_bytes().get(pref.len()) == Some(&b' '))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_policy_compiles_and_matches_generic_patterns() {
        let dir = std::env::temp_dir().join(format!("ap_policy_test_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let p = dir.join("policy.json");
        fs::write(
            &p,
            r#"{
              "schema_version": 1,
              "unknown_future_key": { "ok": true },
              "isolation": {
                "denied_path_patterns": ["/mnt/restricted-zone/"],
                "denied_content_indicators": ["CONFIDENTIAL_EXAMPLE_MARKER"]
              },
              "hooks": {
                "extra_sieve_prefixes": ["mvn test"],
                "telemetry_rotate_mb": 16
              }
            }"#,
        )
        .unwrap();

        let (code, rep) = validate_policy_file(&p);
        assert_eq!(code, 0, "rep={rep}");
        assert_eq!(rep["ok"], true);
        assert_eq!(rep["counts"]["telemetry_rotate_mb"], 16);

        let pol = load_policy_from_path_fail_open(Some(&p));
        assert_eq!(
            pol.find_denied_path("/mnt/restricted-zone/a.txt"),
            Some("/mnt/restricted-zone")
        );
        assert_eq!(
            pol.find_denied_content("contains CONFIDENTIAL_EXAMPLE_MARKER"),
            Some("confidential_example_marker")
        );
        assert!(pol.matches_extra_sieve_prefix("mvn test -DskipITs"));
        assert!(!pol.matches_extra_sieve_prefix("mvn install"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn invalid_or_missing_policy_fails_validate_and_fails_open_at_runtime() {
        let missing = std::env::temp_dir().join("ap_policy_missing_999999.json");
        assert_eq!(validate_policy_file(&missing).0, 2);
        assert_eq!(
            load_policy_from_path_fail_open(Some(&missing)),
            ActivePolicy::default()
        );
    }

    #[test]
    fn canonical_repo_example_policy_passes_strict_validation() {
        let example = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("examples")
            .join("policy.example.json");
        let (code, rep) = validate_policy_file(&example);
        assert_eq!(code, 0, "rep={rep}");
        assert_eq!(rep["ok"], true);
        assert_eq!(rep["schema_version"], 1);
        assert_eq!(rep["emit_metadata_map"], false);
        assert_eq!(rep["counts"]["extra_sieve_prefixes"], 2);
        let pol = load_policy_from_path_fail_open(Some(&example));
        assert!(!pol.emit_metadata_map);
        assert!(pol.matches_extra_sieve_prefix("mvn test -q"));
        assert!(pol.matches_extra_sieve_prefix("gradle test --info"));
        assert_eq!(
            pol.find_denied_path("/mnt/restricted-zone/sample.txt"),
            Some("/mnt/restricted-zone")
        );
    }

    #[test]
    fn rejects_shell_metacharacters_in_extra_sieve_prefixes() {
        let pf = PolicyFile {
            schema_version: Some(1),
            hooks: PolicyHooks {
                extra_sieve_prefixes: vec![
                    "cargo test".into(),
                    "rm -rf /; echo bad".into(),
                    "pytest | tee log".into(),
                ],
                telemetry_rotate_mb: Some(10),
                ..Default::default()
            },
            ..Default::default()
        };
        let compiled = compile_policy(&pf);
        assert_eq!(compiled.extra_sieve_prefixes, vec!["cargo test"]);
    }

    #[test]
    fn emit_metadata_map_defaults_false_and_honours_opt_in() {
        assert!(!ActivePolicy::default().emit_metadata_map);
        assert!(!PolicyHooks::default().emit_metadata_map);

        let dir = std::env::temp_dir().join(format!("ap_policy_meta_test_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);

        // Omitted -> defaults to false
        let p_default = dir.join("default.json");
        fs::write(&p_default, r#"{"schema_version": 1, "hooks": {}}"#).unwrap();
        let (code, rep) = validate_policy_file(&p_default);
        assert_eq!(code, 0, "rep={rep}");
        assert_eq!(rep["emit_metadata_map"], false);
        assert!(!load_policy_from_path_fail_open(Some(&p_default)).emit_metadata_map);

        // Explicit opt-in via hooks.emit_metadata_map -> true
        let p_opt_in = dir.join("opt_in.json");
        fs::write(
            &p_opt_in,
            r#"{"schema_version": 1, "hooks": {"emit_metadata_map": true}}"#,
        )
        .unwrap();
        let (code, rep) = validate_policy_file(&p_opt_in);
        assert_eq!(code, 0, "rep={rep}");
        assert_eq!(rep["emit_metadata_map"], true);
        assert!(load_policy_from_path_fail_open(Some(&p_opt_in)).emit_metadata_map);

        // Flat top-level alias -> true
        let p_flat = dir.join("flat.json");
        fs::write(
            &p_flat,
            r#"{"schema_version": 1, "emit_metadata_map": true}"#,
        )
        .unwrap();
        assert!(load_policy_from_path_fail_open(Some(&p_flat)).emit_metadata_map);

        let _ = fs::remove_dir_all(&dir);
    }
}
