pub mod camel_ipi;
pub mod canonical_path_shield;
pub mod command_healer;
pub mod diagnostics;
pub mod error_classifier;
pub mod file_lease;
pub mod policy_loader;
pub mod quiet_frontier;
pub mod stop_gate;
pub mod wal_undo;

pub use camel_ipi::{detect_camel_ipi, quarantine_advisory, SCAN_MAX_BYTES};
pub use canonical_path_shield::{expand_canonical_candidates, resolve_canonical_path_with_tail};
pub use command_healer::{
    encode_base64, heal_command, heal_curl_local_noproxy, heal_pwsh_python_c_b64, heal_python_utf8,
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
pub use policy_loader::{
    compile_policy, default_policy_path, expand_tilde_prefix, load_policy_from_path_fail_open,
    normalize_pattern, resolve_policy_path, validate_policy_file, ActivePolicy, PolicyFile,
    PolicyHooks, PolicyIsolation, DEFAULT_TELEMETRY_ROTATE_BYTES, SUPPORTED_SCHEMA_VERSION,
};
pub use quiet_frontier::{
    extract_json_u64_field, fold_frontier_advisories, format_quiet_frontier_meter,
    format_user_markdown_meter, pre_invocation_output, pre_invocation_output_with_options,
    MeterSnapshot,
};
