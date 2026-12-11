pub mod camel_ipi;
pub mod canonical_path_shield;
pub mod command_healer;
pub mod diagnostics;
pub mod error_classifier;
pub mod file_lease;
pub mod oauth_credential_shield;
pub mod policy_loader;
pub mod pre_invocation_debounce;
pub mod quiet_frontier;
pub mod stop_gate;
pub mod swarm_shield;
pub mod toctou_digest;
pub mod wal_undo;

pub use camel_ipi::{detect_camel_ipi, quarantine_advisory, SCAN_MAX_BYTES};
pub use canonical_path_shield::{
    expand_canonical_candidates, resolve_canonical_path_with_tail, MAX_CANON_ANCESTOR_DEPTH,
};
pub use command_healer::{
    decode_pwsh_encoded_command, encode_base64, extract_pwsh_encoded_commands, heal_command,
    heal_curl_local_noproxy, heal_pwsh_python_c_b64, heal_python_utf8, is_pwsh_encoded_flag,
};
pub use diagnostics::{
    build_edit_heal_advisory, build_path_heal_advisory, build_read_cap_outline_advisory,
    build_read_cap_outline_advisory_with_policy, is_factual_diagnostic_advisory,
    looks_like_sensitive_path, EDIT_HEAL_PREFIX, PATH_HEAL_PREFIX, READ_CAP_OUTLINE_PREFIX,
};
pub use error_classifier::{
    classify_post_tool_error, is_benign_search_no_match, is_quoting_error_text,
};
pub use file_lease::{
    check_and_acquire_file_lease, extract_swarm_root_for_subworker, is_file_lease_exempt_path,
    lease_file_path, load_lease_map, normalize_lease_path, prune_expired_leases,
    release_swarm_file_leases, sanitize_lease_label, swarm_root_short_hash, FileLeaseConfig,
    FileLeaseConflict, FileLeaseEntry, FileLeaseOutcome, DEFAULT_FILE_LEASE_LOCK_STALE_SECS,
    DEFAULT_FILE_LEASE_TTL_SECS,
};
pub use oauth_credential_shield::{
    check_oauth_credential_shield, check_oauth_credential_shield_with_policy,
    is_valid_allowed_bearer_host_pattern, OauthCredentialDeny, OauthShieldPolicy,
};
pub use policy_loader::{
    compile_policy, default_policy_path, expand_tilde_prefix, load_policy_from_path_fail_open,
    normalize_pattern, resolve_policy_path, validate_policy_file, ActivePolicy, PolicyFile,
    PolicyHooks, PolicyIsolation, DEFAULT_TELEMETRY_ROTATE_BYTES, SUPPORTED_SCHEMA_VERSION,
};
pub use pre_invocation_debounce::{
    apply_pre_invocation_debounce, build_pre_invocation_result, is_security_critical_advisory,
    security_alert_dedup_key, validate_pre_invocation_hook_result, PreInvocationDebounceOutcome,
    PreInvocationDebounceState, PreInvocationMeta,
};
pub use quiet_frontier::{
    extract_json_u64_field, fold_frontier_advisories, format_quiet_frontier_meter,
    format_user_markdown_meter, pre_invocation_output, pre_invocation_output_with_options,
    MeterSnapshot,
};
pub use swarm_shield::{
    check_swarm_babysitter_shield, check_swarm_babysitter_shield_with_escape,
    check_swarm_turn_cap_shield, check_swarm_worker_self_model_shield,
    check_swarm_worker_self_model_shield_with_escape, effective_polecat_turn_caps,
    effective_polecat_turns, WorkerSelfModelDeny, BABYSITTER_ESCAPE_HATCH,
    WORKER_MODEL_SWITCH_ESCAPE_HATCH,
};
pub use toctou_digest::{
    acquire_state_lock, atomic_write_bytes, compute_toctou_arg_digest,
    effective_args_with_overwrite, extract_tool_call_id, inspect_toctou_binding,
    inspect_toctou_binding_strict, is_toctou_bound_tool, load_toctou_bindings,
    record_toctou_binding, save_toctou_bindings, toctou_canon_string, upsert_fifo_binding,
    StateFileLockGuard, ToctouDrift, MAX_TOCTOU_BINDINGS, MAX_TOCTOU_CALL_ID_BYTES,
    MAX_TOCTOU_CANON_INPUT_BYTES, TOCTOU_DRIFT_KIND,
};
