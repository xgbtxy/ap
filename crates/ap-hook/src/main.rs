//! `ap-hook` — Engine-vs-Policy CLI (`--policy`, `--validate-policy`, `--print-effective`),
//! intra-swarm same-file collision lease CLI (`--lease-acquire`, `--lease-release`, `--lease-list`),
//! CaMeL IPI / BiDi Trojan Source scanner (`--scan-ipi`), 16-class `PostToolUse` error classifier
//! (`--classify-error`), safe shell command healer (`--heal-command`), OAuth credential shield
//! (`--check-oauth-shield`), swarm governance shield (`--check-swarm-shield`), TOCTOU arg-digest
//! binding (`--toctou-decide`, `--toctou-inspect`), and `PreInvocation` turn-start debouncing
//! (`--pre-invocation-debounce`).

use ap_hook::camel_ipi::{detect_camel_ipi, quarantine_advisory};
use ap_hook::canonical_path_shield::expand_canonical_candidates;
use ap_hook::command_healer::heal_command;
use ap_hook::diagnostics::{
    build_edit_heal_advisory, build_path_heal_advisory, build_read_cap_outline_advisory_with_policy,
};
use ap_hook::error_classifier::{classify_post_tool_error, is_benign_search_no_match};
use ap_hook::file_lease::{
    check_and_acquire_file_lease, lease_file_path, load_lease_map, prune_expired_leases,
    release_swarm_file_leases, FileLeaseConfig, FileLeaseOutcome, DEFAULT_FILE_LEASE_TTL_SECS,
};
use ap_hook::oauth_credential_shield::{
    check_oauth_credential_shield_with_policy, KIND as OAUTH_SHIELD_KIND,
};
use ap_hook::policy_loader::{
    load_policy_from_path_fail_open, resolve_policy_path, validate_policy_file,
};
use ap_hook::pre_invocation_debounce::{
    apply_pre_invocation_debounce, build_pre_invocation_result,
    validate_pre_invocation_hook_result, PreInvocationDebounceState, PreInvocationMeta,
};
use ap_hook::quiet_frontier::pre_invocation_output_with_options;
use ap_hook::stop_gate::evaluate_stop;
use ap_hook::swarm_shield::{
    check_swarm_babysitter_shield_with_escape, check_swarm_turn_cap_shield,
    check_swarm_worker_self_model_shield_with_escape, effective_polecat_turn_caps,
    effective_polecat_turns,
};
use ap_hook::toctou_digest::{
    acquire_state_lock, atomic_write_bytes, effective_args_with_overwrite, extract_tool_call_id,
    inspect_toctou_binding_strict, is_toctou_bound_tool, load_toctou_bindings,
    record_toctou_binding, save_toctou_bindings, TOCTOU_DRIFT_KIND,
};
use ap_hook::wal_undo::{
    extract_edit_target, is_file_modifying_tool, list_entries, resolve_wal_dir, restore_entry,
    snapshot_before_edit, SnapshotOutcome,
};
use serde_json::{json, Value};
use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, PartialEq, Eq)]
struct LeaseAcquireOpts {
    state_dir: PathBuf,
    root_cid: String,
    conv_id: String,
    path: String,
    agent: String,
    base_dir: Option<String>,
    ttl_secs: u64,
    exempt_prefixes: Vec<String>,
}

#[derive(Debug, PartialEq, Eq)]
struct LeaseReleaseOpts {
    state_dir: PathBuf,
    root_cid: String,
    conv_id: String,
    ttl_secs: u64,
}

#[derive(Debug, PartialEq, Eq)]
struct LeaseListOpts {
    state_dir: PathBuf,
    root_cid: String,
    ttl_secs: u64,
}

#[derive(Debug, PartialEq, Eq)]
struct ScanIpiOpts {
    tool_name: String,
    text: Option<String>,
    file: Option<PathBuf>,
    strict: bool,
}

#[derive(Debug, PartialEq, Eq)]
struct ClassifyErrorOpts {
    tool_name: String,
    text: Option<String>,
    cmd: Option<String>,
    exit_code: Option<i32>,
}

#[derive(Debug, PartialEq, Eq)]
struct HealCommandOpts {
    cmd: String,
}

#[derive(Debug, PartialEq, Eq)]
struct DiagnoseReadCapOpts {
    file: PathBuf,
    cap_line: usize,
    bytes: Option<u64>,
    policy: Option<PathBuf>,
}

#[derive(Debug, PartialEq, Eq)]
struct DiagnosePathOpts {
    file: PathBuf,
    policy: Option<PathBuf>,
}

#[derive(Debug, PartialEq, Eq)]
struct DiagnoseEditOpts {
    file: PathBuf,
    target: Option<String>,
    policy: Option<PathBuf>,
}

#[derive(Debug, PartialEq, Eq)]
struct WalOpts {
    wal_dir: Option<PathBuf>,
    policy: Option<PathBuf>,
    id: String,
}

#[derive(Debug, PartialEq, Eq)]
struct PreInvocationOpts {
    turn: u64,
    calls: u64,
    denies: u64,
    alert: Option<String>,
    policy: Option<PathBuf>,
    emit_metadata_map: bool,
}

#[derive(Debug, PartialEq, Eq)]
struct StopGateOpts {
    workspace: PathBuf,
    policy: Option<PathBuf>,
}

#[derive(Debug, PartialEq, Eq)]
struct CheckOauthShieldOpts {
    tool_name: Option<String>,
    policy: Option<PathBuf>,
}

#[derive(Debug, PartialEq, Eq)]
struct CheckSwarmShieldOpts {
    tool_name: Option<String>,
    is_subworker: bool,
    turn_count: u32,
    debounced: u32,
    policy_hard_cap: u32,
    wave_hard_cap: Option<u32>,
    user_approved_escape: bool,
    policy: Option<PathBuf>,
}

#[derive(Debug, PartialEq, Eq)]
struct ToctouOpts {
    state_file: PathBuf,
    tool_name: Option<String>,
    strict: bool,
}

#[derive(Debug, PartialEq, Eq)]
struct PreInvocationDebounceOpts {
    state_file: Option<PathBuf>,
    max_pending: usize,
}

#[derive(Debug, PartialEq, Eq)]
enum HookAction {
    WalSnapshot(WalOpts),
    WalList(WalOpts),
    WalRestore(WalOpts),
    PreInvocation(PreInvocationOpts),
    PreInvocationDebounce(PreInvocationDebounceOpts),
    StopGate(StopGateOpts),
    CheckOauthShield(CheckOauthShieldOpts),
    CheckSwarmShield(CheckSwarmShieldOpts),
    ToctouDecide(ToctouOpts),
    ToctouInspect(ToctouOpts),
    Version,
    Help,
    ValidatePolicy(Option<PathBuf>),
    PrintEffective(Option<PathBuf>),
    LeaseAcquire(LeaseAcquireOpts),
    LeaseRelease(LeaseReleaseOpts),
    LeaseList(LeaseListOpts),
    ScanIpi(ScanIpiOpts),
    ClassifyError(ClassifyErrorOpts),
    HealCommand(HealCommandOpts),
    DiagnoseReadCap(DiagnoseReadCapOpts),
    DiagnosePath(DiagnosePathOpts),
    DiagnoseEdit(DiagnoseEditOpts),
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn read_stdin_lossy() -> String {
    let mut buf = Vec::new();
    let _ = io::stdin().read_to_end(&mut buf);
    String::from_utf8_lossy(&buf).into_owned()
}

fn parse_args<I>(iter: I) -> Result<HookAction, String>
where
    I: IntoIterator<Item = String>,
{
    let items: Vec<String> = iter.into_iter().collect();
    let mut policy_override: Option<PathBuf> = None;
    let mut validate_target: Option<Option<PathBuf>> = None;
    let mut print_effective = false;

    let mut lease_mode: Option<&'static str> = None;
    let mut state_dir: Option<PathBuf> = None;
    let mut root_cid = String::new();
    let mut conv_id = String::new();
    let mut target_path = String::new();
    let mut agent = String::new();
    let mut base_dir: Option<String> = None;
    let mut ttl_secs = DEFAULT_FILE_LEASE_TTL_SECS;
    let mut exempt_prefixes: Vec<String> = Vec::new();

    let mut scan_ipi = false;
    let mut classify_error = false;
    let mut heal_cmd_mode = false;
    let mut diag_mode: Option<&'static str> = None;
    let mut cap_line: usize = 120;
    let mut bytes_override: Option<u64> = None;
    let mut tool_name = String::new();
    let mut text_arg: Option<String> = None;
    let mut file_arg: Option<PathBuf> = None;
    let mut strict = false;
    let mut cmd_arg: Option<String> = None;
    let mut exit_code_arg: Option<i32> = None;

    let mut wal_mode: Option<&'static str> = None;
    let mut wal_dir: Option<PathBuf> = None;
    let mut wal_id = String::new();
    let mut pre_inv = false;
    let mut pre_inv_debounce = false;
    let mut stop_gate = false;
    let mut check_oauth_shield = false;
    let mut check_swarm_shield = false;
    let mut toctou_mode: Option<&'static str> = None;
    let mut state_file: Option<PathBuf> = None;
    let mut is_subworker = false;
    let mut user_approved_escape = false;
    let mut turn_count: u32 = 0;
    let mut debounced: u32 = 0;
    let mut policy_hard_cap: u32 = 55;
    let mut wave_hard_cap: Option<u32> = None;
    let mut max_pending: usize = 6;
    let mut workspace: Option<PathBuf> = None;
    let (mut turn, mut calls, mut denies) = (0u64, 0u64, 0u64);
    let mut alert: Option<String> = None;
    let mut emit_metadata_map = false;

    let take_val = |items: &[String], idx: usize, flag: &str| -> Result<String, String> {
        items
            .get(idx + 1)
            .cloned()
            .ok_or_else(|| format!("missing value for {flag}"))
    };

    let mut i = 0usize;
    while i < items.len() {
        let tok = &items[i];
        match tok.as_str() {
            "--version" | "-V" => return Ok(HookAction::Version),
            "--help" | "-h" => return Ok(HookAction::Help),
            "--policy" => {
                policy_override = Some(PathBuf::from(take_val(&items, i, "--policy")?));
                i += 2;
            }
            other if other.starts_with("--policy=") => {
                policy_override = Some(PathBuf::from(&other["--policy=".len()..]));
                i += 1;
            }
            "--validate-policy" => {
                let next = items.get(i + 1).filter(|s| !s.starts_with('-'));
                if let Some(p) = next {
                    validate_target = Some(Some(PathBuf::from(p)));
                    i += 2;
                } else {
                    validate_target = Some(None);
                    i += 1;
                }
            }
            other if other.starts_with("--validate-policy=") => {
                let raw = &other["--validate-policy=".len()..];
                validate_target = Some(if raw.is_empty() {
                    None
                } else {
                    Some(PathBuf::from(raw))
                });
                i += 1;
            }
            "--print-effective" => {
                print_effective = true;
                i += 1;
            }
            "--lease-acquire" => {
                lease_mode = Some("acquire");
                i += 1;
            }
            "--lease-release" => {
                lease_mode = Some("release");
                i += 1;
            }
            "--lease-list" => {
                lease_mode = Some("list");
                i += 1;
            }
            "--state-dir" => {
                state_dir = Some(PathBuf::from(take_val(&items, i, "--state-dir")?));
                i += 2;
            }
            "--root" => {
                root_cid = take_val(&items, i, "--root")?;
                i += 2;
            }
            "--cid" => {
                conv_id = take_val(&items, i, "--cid")?;
                i += 2;
            }
            "--path" => {
                target_path = take_val(&items, i, "--path")?;
                i += 2;
            }
            "--agent" => {
                agent = take_val(&items, i, "--agent")?;
                i += 2;
            }
            "--base-dir" => {
                base_dir = Some(take_val(&items, i, "--base-dir")?);
                i += 2;
            }
            "--ttl" => {
                let raw = take_val(&items, i, "--ttl")?;
                ttl_secs = raw
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --ttl '{raw}'"))?
                    .max(1);
                i += 2;
            }
            "--exempt-prefix" => {
                exempt_prefixes.push(take_val(&items, i, "--exempt-prefix")?);
                i += 2;
            }
            "--wal-snapshot" => {
                wal_mode = Some("snapshot");
                i += 1;
            }
            "wal-list" | "--wal-list" => {
                wal_mode = Some("list");
                i += 1;
            }
            "wal-restore" | "--wal-restore" => {
                wal_mode = Some("restore");
                wal_id = take_val(&items, i, "wal-restore")?;
                i += 2;
            }
            "--wal-dir" => {
                wal_dir = Some(PathBuf::from(take_val(&items, i, "--wal-dir")?));
                i += 2;
            }
            "--pre-invocation" => {
                pre_inv = true;
                i += 1;
            }
            "--pre-invocation-debounce" => {
                pre_inv_debounce = true;
                i += 1;
            }
            "--stop-gate" => {
                stop_gate = true;
                i += 1;
            }
            "--check-oauth-shield" => {
                check_oauth_shield = true;
                i += 1;
            }
            "--check-swarm-shield" => {
                check_swarm_shield = true;
                i += 1;
            }
            "--toctou-decide" => {
                toctou_mode = Some("decide");
                i += 1;
            }
            "--toctou-inspect" => {
                toctou_mode = Some("inspect");
                i += 1;
            }
            "--state-file" => {
                state_file = Some(PathBuf::from(take_val(&items, i, "--state-file")?));
                i += 2;
            }
            "--subworker" => {
                is_subworker = true;
                i += 1;
            }
            "--user-approved-escape" => {
                user_approved_escape = true;
                i += 1;
            }
            "--turn-count" | "--debounced" | "--policy-hard-cap" | "--wave-hard-cap" => {
                let raw = take_val(&items, i, tok)?;
                let n = raw
                    .parse::<u32>()
                    .map_err(|_| format!("invalid {tok} '{raw}'"))?;
                match tok.as_str() {
                    "--turn-count" => turn_count = n,
                    "--debounced" => debounced = n,
                    "--policy-hard-cap" => policy_hard_cap = n,
                    _ => wave_hard_cap = Some(n),
                }
                i += 2;
            }
            "--max-pending" => {
                let raw = take_val(&items, i, "--max-pending")?;
                max_pending = raw
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --max-pending '{raw}'"))?;
                i += 2;
            }
            "--workspace" => {
                workspace = Some(PathBuf::from(take_val(&items, i, "--workspace")?));
                i += 2;
            }
            "--turn" | "--calls" | "--denies" => {
                let raw = take_val(&items, i, tok)?;
                let n = raw
                    .parse::<u64>()
                    .map_err(|_| format!("invalid {tok} '{raw}'"))?;
                match tok.as_str() {
                    "--turn" => turn = n,
                    "--calls" => calls = n,
                    _ => denies = n,
                }
                i += 2;
            }
            "--alert" => {
                alert = Some(take_val(&items, i, "--alert")?);
                i += 2;
            }
            "--emit-metadata-map" => {
                emit_metadata_map = true;
                i += 1;
            }
            "--scan-ipi" => {
                scan_ipi = true;
                i += 1;
            }
            "--classify-error" => {
                classify_error = true;
                i += 1;
            }
            "--heal-command" => {
                heal_cmd_mode = true;
                i += 1;
            }
            "--diagnose-read-cap" => {
                diag_mode = Some("read_cap");
                i += 1;
            }
            "--diagnose-path" => {
                diag_mode = Some("path");
                i += 1;
            }
            "--diagnose-edit" => {
                diag_mode = Some("edit");
                i += 1;
            }
            "--cap-line" => {
                let raw = take_val(&items, i, "--cap-line")?;
                cap_line = raw
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --cap-line '{raw}'"))?;
                i += 2;
            }
            "--bytes" => {
                let raw = take_val(&items, i, "--bytes")?;
                bytes_override = Some(
                    raw.parse::<u64>()
                        .map_err(|_| format!("invalid --bytes '{raw}'"))?,
                );
                i += 2;
            }
            "--tool" => {
                tool_name = take_val(&items, i, "--tool")?;
                i += 2;
            }
            "--text" => {
                text_arg = Some(take_val(&items, i, "--text")?);
                i += 2;
            }
            "--file" => {
                file_arg = Some(PathBuf::from(take_val(&items, i, "--file")?));
                i += 2;
            }
            "--strict" => {
                strict = true;
                i += 1;
            }
            "--cmd" => {
                cmd_arg = Some(take_val(&items, i, "--cmd")?);
                i += 2;
            }
            "--exit-code" => {
                let raw = take_val(&items, i, "--exit-code")?;
                exit_code_arg = Some(
                    raw.parse::<i32>()
                        .map_err(|_| format!("invalid --exit-code '{raw}'"))?,
                );
                i += 2;
            }
            other => {
                return Err(format!("unknown argument '{other}' (try --help)"));
            }
        }
    }

    if let Some(mode) = wal_mode {
        let o = WalOpts {
            wal_dir,
            policy: policy_override,
            id: wal_id,
        };
        return Ok(match mode {
            "snapshot" => HookAction::WalSnapshot(o),
            "list" => HookAction::WalList(o),
            _ => HookAction::WalRestore(o),
        });
    }
    if pre_inv_debounce {
        return Ok(HookAction::PreInvocationDebounce(
            PreInvocationDebounceOpts {
                state_file,
                max_pending,
            },
        ));
    }
    if pre_inv {
        return Ok(HookAction::PreInvocation(PreInvocationOpts {
            turn,
            calls,
            denies,
            alert,
            policy: policy_override,
            emit_metadata_map,
        }));
    }
    if check_oauth_shield {
        return Ok(HookAction::CheckOauthShield(CheckOauthShieldOpts {
            tool_name: if tool_name.trim().is_empty() {
                None
            } else {
                Some(tool_name)
            },
            policy: policy_override,
        }));
    }
    if check_swarm_shield {
        return Ok(HookAction::CheckSwarmShield(CheckSwarmShieldOpts {
            tool_name: if tool_name.trim().is_empty() {
                None
            } else {
                Some(tool_name)
            },
            is_subworker,
            turn_count,
            debounced,
            policy_hard_cap,
            wave_hard_cap,
            user_approved_escape,
            policy: policy_override,
        }));
    }
    if let Some(mode) = toctou_mode {
        let sf = state_file
            .ok_or_else(|| format!("missing required --state-file <path> for --toctou-{mode}"))?;
        let opts = ToctouOpts {
            state_file: sf,
            tool_name: if tool_name.trim().is_empty() {
                None
            } else {
                Some(tool_name)
            },
            strict,
        };
        return Ok(match mode {
            "decide" => HookAction::ToctouDecide(opts),
            _ => HookAction::ToctouInspect(opts),
        });
    }
    if stop_gate {
        return Ok(HookAction::StopGate(StopGateOpts {
            workspace: workspace.unwrap_or_else(|| PathBuf::from(".")),
            policy: policy_override,
        }));
    }
    if scan_ipi {
        return Ok(HookAction::ScanIpi(ScanIpiOpts {
            tool_name: if tool_name.is_empty() {
                "tool".to_string()
            } else {
                tool_name
            },
            text: text_arg,
            file: file_arg,
            strict,
        }));
    }
    if classify_error {
        return Ok(HookAction::ClassifyError(ClassifyErrorOpts {
            tool_name: if tool_name.is_empty() {
                "run_command".to_string()
            } else {
                tool_name
            },
            text: text_arg,
            cmd: cmd_arg,
            exit_code: exit_code_arg,
        }));
    }
    if heal_cmd_mode {
        let cmd = cmd_arg.ok_or_else(|| "missing required --cmd <command>".to_string())?;
        return Ok(HookAction::HealCommand(HealCommandOpts { cmd }));
    }
    if let Some(mode) = diag_mode {
        let file = file_arg
            .or_else(|| {
                if target_path.trim().is_empty() {
                    None
                } else {
                    Some(PathBuf::from(target_path.trim()))
                }
            })
            .ok_or_else(|| format!("missing required --file <path> for --diagnose-{mode}"))?;
        return Ok(match mode {
            "read_cap" => HookAction::DiagnoseReadCap(DiagnoseReadCapOpts {
                file,
                cap_line,
                bytes: bytes_override,
                policy: policy_override,
            }),
            "path" => HookAction::DiagnosePath(DiagnosePathOpts {
                file,
                policy: policy_override,
            }),
            _ => HookAction::DiagnoseEdit(DiagnoseEditOpts {
                file,
                target: text_arg,
                policy: policy_override,
            }),
        });
    }

    if let Some(mode) = lease_mode {
        let sdir = state_dir.ok_or_else(|| "missing required --state-dir <dir>".to_string())?;
        if root_cid.trim().is_empty() {
            return Err("missing required --root <root_cid>".to_string());
        }
        return match mode {
            "acquire" => {
                if conv_id.trim().is_empty() {
                    return Err("missing required --cid <worker_cid>".to_string());
                }
                if target_path.trim().is_empty() {
                    return Err("missing required --path <file>".to_string());
                }
                Ok(HookAction::LeaseAcquire(LeaseAcquireOpts {
                    state_dir: sdir,
                    root_cid,
                    conv_id,
                    path: target_path,
                    agent,
                    base_dir,
                    ttl_secs,
                    exempt_prefixes,
                }))
            }
            "release" => {
                if conv_id.trim().is_empty() {
                    return Err("missing required --cid <worker_cid>".to_string());
                }
                Ok(HookAction::LeaseRelease(LeaseReleaseOpts {
                    state_dir: sdir,
                    root_cid,
                    conv_id,
                    ttl_secs,
                }))
            }
            _ => Ok(HookAction::LeaseList(LeaseListOpts {
                state_dir: sdir,
                root_cid,
                ttl_secs,
            })),
        };
    }

    if let Some(opt_path) = validate_target {
        return Ok(HookAction::ValidatePolicy(opt_path.or(policy_override)));
    }
    if print_effective || policy_override.is_some() {
        return Ok(HookAction::PrintEffective(policy_override));
    }
    Ok(HookAction::Help)
}

fn print_help() {
    println!(
        "ap-hook {VERSION} — Engine-vs-Policy loader/validator (schema_version: 1), swarm file-lease guard, CaMeL IPI/BiDi scanner & error classifier\n\
         \n\
         Usage:\n\
         \x20 ap-hook --validate-policy [path] [--policy <path>]\n\
         \x20 ap-hook --print-effective [--policy <path>]\n\
         \x20 ap-hook --lease-acquire --state-dir <dir> --root <root_cid> --cid <worker_cid> --path <file> [--agent <label>] [--base-dir <dir>] [--ttl <secs>] [--exempt-prefix <dir>]\n\
         \x20 ap-hook --lease-release --state-dir <dir> --root <root_cid> --cid <worker_cid> [--ttl <secs>]\n\
         \x20 ap-hook --lease-list --state-dir <dir> --root <root_cid> [--ttl <secs>]\n\
         \x20 ap-hook --scan-ipi [--tool <name>] [--text <str> | --file <path>] [--strict]\n\
         \x20 ap-hook --classify-error [--tool <name>] [--text <str>] [--cmd <str>] [--exit-code <N>]\n\
         \x20 ap-hook --heal-command --cmd <str>\n\
         \x20 ap-hook --diagnose-read-cap --file <path> [--cap-line <N>] [--bytes <N>] [--policy <path>]\n\
         \x20 ap-hook --diagnose-path --file <path> [--policy <path>]\n\
         \x20 ap-hook --diagnose-edit --file <path> [--text <target>] [--policy <path>]   (or Target/Edits JSON on stdin)\n\
         \x20 ap-hook --wal-snapshot [--wal-dir <dir>]   (PreToolUse JSON on stdin)\n\
         \x20 ap-hook wal-list [--wal-dir <dir>]\n\
         \x20 ap-hook wal-restore <id> [--wal-dir <dir>]\n\
         \x20 ap-hook --pre-invocation --turn <N> --calls <M> --denies <D> [--alert <str>] [--policy <path>] [--emit-metadata-map]\n\
         \x20 ap-hook --pre-invocation-debounce [--state-file <path>] [--max-pending <N>]   (PreInvocation JSON on stdin)\n\
         \x20 ap-hook --stop-gate [--workspace <dir>] [--policy <path>]   (Stop JSON on stdin)\n\
         \x20 ap-hook --check-oauth-shield [--tool <name>] [--policy <path>]   (PreToolUse JSON on stdin)\n\
         \x20 ap-hook --check-swarm-shield [--tool <name>] [--subworker] [--turn-count <N>] [--debounced <M>] [--policy-hard-cap <H>] [--wave-hard-cap <W>] [--user-approved-escape] [--policy <path>]   (PreToolUse JSON on stdin)\n\
         \x20 ap-hook --toctou-decide --state-file <path> [--tool <name>] [--strict]   (PreToolUse JSON on stdin)\n\
         \x20 ap-hook --toctou-inspect --state-file <path> [--tool <name>] [--strict]   (PostToolUse/execution JSON drift audit on stdin; exits 2 on drift under --strict, post-hoc audit cannot undo prior side effects)\n\
         \x20 ap-hook --version\n\
         \n\
         Policy resolution precedence:\n\
         \x20 1. --policy <path>\n\
         \x20 2. $AGENT_OS_POLICY\n\
         \x20 3. $XDG_CONFIG_HOME/agent-os/policy.json\n\
         \x20 4. ~/.config/agent-os/policy.json"
    );
}

fn render_pre_invocation(o: &PreInvocationOpts) -> serde_json::Value {
    let active =
        load_policy_from_path_fail_open(resolve_policy_path(o.policy.as_deref()).as_deref());
    let emit_metadata = o.emit_metadata_map || active.emit_metadata_map;
    pre_invocation_output_with_options(o.turn, o.calls, o.denies, o.alert.as_deref(), emit_metadata)
}

fn is_path_blocked_by_policy(
    policy: &ap_hook::policy_loader::ActivePolicy,
    path: &std::path::Path,
) -> bool {
    let raw = path.to_string_lossy().into_owned();
    expand_canonical_candidates(std::slice::from_ref(&raw))
        .iter()
        .any(|cand| policy.find_denied_path(cand).is_some())
}

fn extract_hook_tool_and_args(payload: &Value, tool_override: Option<&str>) -> (String, Value) {
    let tc = payload.get("toolCall").filter(|v| v.is_object());
    let tool = tool_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            tc.and_then(|o| o.get("name"))
                .or_else(|| payload.get("tool"))
                .or_else(|| payload.get("tool_name"))
                .or_else(|| payload.get("toolName"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .unwrap_or("")
        .to_string();
    let args = tc
        .and_then(|o| o.get("args").or_else(|| o.get("arguments")))
        .or_else(|| payload.get("args"))
        .or_else(|| payload.get("tool_input"))
        .or_else(|| payload.get("toolInput"))
        .or_else(|| payload.get("input"))
        .cloned()
        .unwrap_or_else(|| payload.clone());
    (tool, args)
}

fn extract_hook_overwrite(payload: &Value) -> Option<&Value> {
    payload
        .get("overwrite")
        .or_else(|| payload.get("toolCall").and_then(|tc| tc.get("overwrite")))
}

fn env_flag_true(name: &str) -> bool {
    env::var(name)
        .ok()
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false)
}

fn parse_stdin_json_object(kind: &str) -> Result<Value, Value> {
    let raw = read_stdin_lossy();
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(json!({
            "ok": false,
            "outcome": "error",
            "kind": kind,
            "error": "empty stdin (expected JSON object)"
        }));
    }
    let val: Value = serde_json::from_str(trimmed).map_err(|e| {
        json!({
            "ok": false,
            "outcome": "error",
            "kind": kind,
            "error": format!("invalid stdin JSON: {e}")
        })
    })?;
    if !val.is_object() {
        return Err(json!({
            "ok": false,
            "outcome": "error",
            "kind": kind,
            "error": "stdin JSON root must be an object"
        }));
    }
    Ok(val)
}

fn load_debounce_state(path: &std::path::Path) -> Result<PreInvocationDebounceState, String> {
    let raw = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(PreInvocationDebounceState::default());
        }
        Err(e) => {
            return Err(format!(
                "failed to read debounce state '{}': {e}",
                path.display()
            ));
        }
    };
    serde_json::from_str::<PreInvocationDebounceState>(&raw)
        .map_err(|e| format!("failed to parse debounce state '{}': {e}", path.display()))
}

fn save_debounce_state(
    path: &std::path::Path,
    state: &PreInvocationDebounceState,
) -> Result<(), String> {
    let text = serde_json::to_string(state)
        .map_err(|e| format!("failed to serialize debounce state: {e}"))?;
    atomic_write_bytes(path, text.as_bytes())
}

fn eval_oauth_shield(opts: &CheckOauthShieldOpts, payload: &Value) -> (i32, Value) {
    let active =
        load_policy_from_path_fail_open(resolve_policy_path(opts.policy.as_deref()).as_deref());
    let (tool, args) = extract_hook_tool_and_args(payload, opts.tool_name.as_deref());
    match check_oauth_credential_shield_with_policy(
        payload,
        &tool,
        &args,
        &active.oauth_shield_policy(),
    ) {
        Some(deny) => (
            2,
            json!({
                "ok": false,
                "outcome": "denied",
                "kind": OAUTH_SHIELD_KIND,
                "tool": tool,
                "subkind": deny.subkind,
                "matched": deny.matched,
                "reason": deny.reason
            }),
        ),
        None => (
            0,
            json!({
                "ok": true,
                "outcome": "allowed",
                "kind": OAUTH_SHIELD_KIND,
                "tool": tool
            }),
        ),
    }
}

fn eval_swarm_shield(opts: &CheckSwarmShieldOpts, payload: &Value) -> (i32, Value) {
    let active =
        load_policy_from_path_fail_open(resolve_policy_path(opts.policy.as_deref()).as_deref());
    let trusted_escape = opts.user_approved_escape
        || env_flag_true("AP_SWARM_USER_APPROVED_ESCAPE")
        || active.swarm_user_approved_escape;
    let (tool, args) = extract_hook_tool_and_args(payload, opts.tool_name.as_deref());
    let effective_turns = effective_polecat_turns(opts.turn_count, opts.debounced);
    let (soft_cap, hard_cap) =
        effective_polecat_turn_caps(opts.policy_hard_cap, opts.wave_hard_cap, 40, 55);
    if let Some((target, reason)) =
        check_swarm_babysitter_shield_with_escape(&tool, &args, trusted_escape)
    {
        return (
            2,
            json!({
                "ok": false,
                "outcome": "denied",
                "kind": "swarm_babysitter_shield",
                "target": target,
                "reason": reason,
                "effective_turns": effective_turns,
                "soft_cap": soft_cap,
                "hard_cap": hard_cap
            }),
        );
    }
    if let Some(deny) = check_swarm_worker_self_model_shield_with_escape(
        &tool,
        &args,
        opts.is_subworker,
        trusted_escape,
    ) {
        return (
            2,
            json!({
                "ok": false,
                "outcome": "denied",
                "kind": "swarm_worker_self_model_shield",
                "target_name": deny.target_name,
                "requested_model": deny.requested_model,
                "reason": deny.reason,
                "effective_turns": effective_turns,
                "soft_cap": soft_cap,
                "hard_cap": hard_cap
            }),
        );
    }
    if let Some(reason) = check_swarm_turn_cap_shield(effective_turns, hard_cap, trusted_escape) {
        return (
            2,
            json!({
                "ok": false,
                "outcome": "denied",
                "kind": "swarm_turn_cap_shield",
                "tool": tool,
                "reason": reason,
                "effective_turns": effective_turns,
                "soft_cap": soft_cap,
                "hard_cap": hard_cap
            }),
        );
    }
    (
        0,
        json!({
            "ok": true,
            "outcome": "allowed",
            "tool": tool,
            "effective_turns": effective_turns,
            "soft_cap": soft_cap,
            "hard_cap": hard_cap,
            "user_approved_escape": trusted_escape
        }),
    )
}

fn eval_toctou_decide(opts: &ToctouOpts, payload: &Value) -> (i32, Value) {
    let (tool, args) = extract_hook_tool_and_args(payload, opts.tool_name.as_deref());
    let effective = effective_args_with_overwrite(&args, extract_hook_overwrite(payload));
    let call_id = extract_tool_call_id(payload);
    let _lock = match acquire_state_lock(&opts.state_file) {
        Ok(g) => g,
        Err(e) => {
            return (
                2,
                json!({
                    "ok": false,
                    "kind": "toctou_decide",
                    "tool": tool,
                    "call_id": call_id,
                    "recorded": false,
                    "error": e
                }),
            );
        }
    };
    let mut bindings = match load_toctou_bindings(&opts.state_file, true) {
        Ok(b) => b,
        Err(e) => {
            return (
                2,
                json!({
                    "ok": false,
                    "kind": "toctou_decide",
                    "tool": tool,
                    "call_id": call_id,
                    "recorded": false,
                    "error": e
                }),
            );
        }
    };
    let digest = record_toctou_binding(&mut bindings, payload, &tool, &effective);
    if let Some(ref d) = digest {
        if let Err(e) = save_toctou_bindings(&opts.state_file, &bindings) {
            return (
                2,
                json!({
                    "ok": false,
                    "kind": "toctou_decide",
                    "tool": tool,
                    "call_id": call_id,
                    "recorded": false,
                    "digest": d,
                    "error": e
                }),
            );
        }
        return (
            0,
            json!({
                "ok": true,
                "tool": tool,
                "call_id": call_id,
                "recorded": true,
                "digest": d,
                "bindings_count": bindings.len()
            }),
        );
    }
    if opts.strict && is_toctou_bound_tool(&tool) {
        return (
            2,
            json!({
                "ok": false,
                "kind": "toctou_decide",
                "tool": tool,
                "call_id": call_id,
                "recorded": false,
                "error": "missing call_id or bound tool arguments for TOCTOU decide in strict mode"
            }),
        );
    }
    (
        0,
        json!({
            "ok": true,
            "tool": tool,
            "call_id": call_id,
            "recorded": false,
            "digest": null,
            "bindings_count": bindings.len()
        }),
    )
}

fn eval_toctou_inspect(opts: &ToctouOpts, payload: &Value) -> (i32, Value) {
    let (tool, args) = extract_hook_tool_and_args(payload, opts.tool_name.as_deref());
    let effective = effective_args_with_overwrite(&args, extract_hook_overwrite(payload));
    let call_id = extract_tool_call_id(payload);
    let _lock = match acquire_state_lock(&opts.state_file) {
        Ok(g) => g,
        Err(e) => {
            return (
                2,
                json!({
                    "ok": false,
                    "drift": false,
                    "kind": "toctou_inspect",
                    "tool": tool,
                    "call_id": call_id,
                    "error": e
                }),
            );
        }
    };
    let mut bindings = match load_toctou_bindings(&opts.state_file, false) {
        Ok(b) => b,
        Err(e) => {
            return (
                2,
                json!({
                    "ok": false,
                    "drift": false,
                    "kind": "toctou_inspect",
                    "tool": tool,
                    "call_id": call_id,
                    "error": e
                }),
            );
        }
    };
    let before_len = bindings.len();
    let drift = match inspect_toctou_binding_strict(&mut bindings, payload, &tool, &effective) {
        Ok(d) => d,
        Err(e) => {
            return (
                2,
                json!({
                    "ok": false,
                    "drift": false,
                    "kind": "toctou_inspect",
                    "tool": tool,
                    "call_id": call_id,
                    "error": e
                }),
            );
        }
    };
    if bindings.len() != before_len {
        if let Err(e) = save_toctou_bindings(&opts.state_file, &bindings) {
            return (
                2,
                json!({
                    "ok": false,
                    "drift": drift.is_some(),
                    "kind": "toctou_inspect",
                    "tool": tool,
                    "call_id": call_id,
                    "error": e
                }),
            );
        }
    }
    match drift {
        Some(d) => {
            let code = if opts.strict { 2 } else { 0 };
            (
                code,
                json!({
                    "ok": !opts.strict,
                    "drift": true,
                    "kind": TOCTOU_DRIFT_KIND,
                    "tool": tool,
                    "call_id": call_id,
                    "decide_digest": d.decide_digest,
                    "inspect_digest": d.inspect_digest,
                    "advisory": d.advisory
                }),
            )
        }
        None => (
            0,
            json!({
                "ok": true,
                "drift": false,
                "tool": tool,
                "call_id": call_id
            }),
        ),
    }
}

fn eval_pre_invocation_debounce(opts: &PreInvocationDebounceOpts, payload: &Value) -> (i32, Value) {
    let meta = PreInvocationMeta::from_payload(payload);
    let pending: Vec<String> = payload
        .get("pendingAdvisories")
        .or_else(|| payload.get("pending_advisories"))
        .or_else(|| payload.get("advisories"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default();
    let _lock = match opts.state_file.as_deref() {
        Some(sf) => match acquire_state_lock(sf) {
            Ok(g) => Some(g),
            Err(e) => {
                return (
                    2,
                    json!({
                        "ok": false,
                        "kind": "pre_invocation_debounce",
                        "error": e
                    }),
                );
            }
        },
        None => None,
    };
    let mut state = match opts.state_file.as_deref() {
        Some(sf) => match load_debounce_state(sf) {
            Ok(s) => s,
            Err(e) => {
                return (
                    2,
                    json!({
                        "ok": false,
                        "kind": "pre_invocation_debounce",
                        "error": e
                    }),
                );
            }
        },
        None => PreInvocationDebounceState::default(),
    };
    let out = apply_pre_invocation_debounce(meta, pending, &mut state, opts.max_pending);
    if let Some(sf) = opts.state_file.as_deref() {
        if let Err(e) = save_debounce_state(sf, &state) {
            return (
                2,
                json!({
                    "ok": false,
                    "kind": "pre_invocation_debounce",
                    "error": e
                }),
            );
        }
    }
    let hook_result = build_pre_invocation_result(&out.deliver_now);
    let schema_valid = validate_pre_invocation_hook_result(&hook_result).is_ok();
    (
        if schema_valid { 0 } else { 2 },
        json!({
            "ok": schema_valid,
            "is_turn_start": out.is_turn_start,
            "allow_turn_start_injections": out.allow_turn_start_injections,
            "deliver_now": out.deliver_now,
            "deferred_routine": out.deferred_routine,
            "deferred_queue_len": state.deferred_routine_advisories.len(),
            "emit_debounce_telemetry": out.emit_debounce_telemetry,
            "debounced_skips": state.debounced_skips,
            "hook_result": hook_result
        }),
    )
}

fn main() {
    let action = match parse_args(env::args().skip(1)) {
        Ok(a) => a,
        Err(msg) => {
            let _ = writeln!(io::stderr(), "ap-hook: {msg}");
            std::process::exit(2);
        }
    };

    match action {
        HookAction::Version => println!("ap-hook {VERSION}"),
        HookAction::WalSnapshot(o) => {
            let payload: serde_json::Value =
                serde_json::from_str(&read_stdin_lossy()).unwrap_or(json!({}));
            let mut out = json!({"ok": true, "saved": false});
            if let Some((tool, path)) = extract_edit_target(&payload) {
                if is_file_modifying_tool(&tool) {
                    let active = load_policy_from_path_fail_open(
                        resolve_policy_path(o.policy.as_deref()).as_deref(),
                    );
                    let dir = resolve_wal_dir(o.wal_dir.as_deref(), active.wal_dir.as_deref());
                    let ms = now_epoch_secs().saturating_mul(1000);
                    out = match snapshot_before_edit(&dir, std::path::Path::new(&path), ms) {
                        Ok(SnapshotOutcome::Saved(e)) => {
                            json!({"ok": true, "saved": true, "entry": e})
                        }
                        Ok(SnapshotOutcome::Skipped(r)) => {
                            json!({"ok": true, "saved": false, "skipped": r})
                        }
                        // Fail-open: a WAL error must never block the edit.
                        Err(e) => json!({"ok": false, "saved": false, "error": e}),
                    };
                }
            }
            println!("{out}");
        }
        HookAction::WalList(o) => {
            let active = load_policy_from_path_fail_open(
                resolve_policy_path(o.policy.as_deref()).as_deref(),
            );
            let dir = resolve_wal_dir(o.wal_dir.as_deref(), active.wal_dir.as_deref());
            let entries = list_entries(&dir);
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "ok": true,
                    "wal_dir": dir.to_string_lossy(),
                    "count": entries.len(),
                    "entries": entries
                }))
                .unwrap_or_default()
            );
        }
        HookAction::WalRestore(o) => {
            let active = load_policy_from_path_fail_open(
                resolve_policy_path(o.policy.as_deref()).as_deref(),
            );
            let dir = resolve_wal_dir(o.wal_dir.as_deref(), active.wal_dir.as_deref());
            match restore_entry(&dir, &o.id) {
                Ok(e) => println!("{}", json!({"ok": true, "restored": e})),
                Err(msg) => {
                    println!("{}", json!({"ok": false, "error": msg}));
                    std::process::exit(2);
                }
            }
        }
        HookAction::PreInvocation(o) => {
            println!("{}", render_pre_invocation(&o));
        }
        HookAction::PreInvocationDebounce(o) => {
            let input = match parse_stdin_json_object("pre_invocation_debounce") {
                Ok(v) => v,
                Err(err) => {
                    println!("{}", serde_json::to_string_pretty(&err).unwrap_or_default());
                    std::process::exit(2);
                }
            };
            let (code, rep) = eval_pre_invocation_debounce(&o, &input);
            println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
            if code != 0 {
                std::process::exit(code);
            }
        }
        HookAction::StopGate(o) => {
            let input: serde_json::Value =
                serde_json::from_str(&read_stdin_lossy()).unwrap_or(json!({}));
            let active = load_policy_from_path_fail_open(
                resolve_policy_path(o.policy.as_deref()).as_deref(),
            );
            match evaluate_stop(&input, &o.workspace, &active) {
                Some(v) => println!("{v}"),
                None => println!("{{}}"),
            }
        }
        HookAction::CheckOauthShield(o) => {
            let input = match parse_stdin_json_object(OAUTH_SHIELD_KIND) {
                Ok(v) => v,
                Err(err) => {
                    println!("{}", serde_json::to_string_pretty(&err).unwrap_or_default());
                    std::process::exit(2);
                }
            };
            let (code, rep) = eval_oauth_shield(&o, &input);
            println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
            if code != 0 {
                std::process::exit(code);
            }
        }
        HookAction::CheckSwarmShield(o) => {
            let input = match parse_stdin_json_object("swarm_shield") {
                Ok(v) => v,
                Err(err) => {
                    println!("{}", serde_json::to_string_pretty(&err).unwrap_or_default());
                    std::process::exit(2);
                }
            };
            let (code, rep) = eval_swarm_shield(&o, &input);
            println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
            if code != 0 {
                std::process::exit(code);
            }
        }
        HookAction::ToctouDecide(o) => {
            let input = match parse_stdin_json_object("toctou_decide") {
                Ok(v) => v,
                Err(err) => {
                    println!("{}", serde_json::to_string_pretty(&err).unwrap_or_default());
                    std::process::exit(2);
                }
            };
            let (code, rep) = eval_toctou_decide(&o, &input);
            println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
            if code != 0 {
                std::process::exit(code);
            }
        }
        HookAction::ToctouInspect(o) => {
            let input = match parse_stdin_json_object("toctou_inspect") {
                Ok(v) => v,
                Err(err) => {
                    println!("{}", serde_json::to_string_pretty(&err).unwrap_or_default());
                    std::process::exit(2);
                }
            };
            let (code, rep) = eval_toctou_inspect(&o, &input);
            println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
            if code != 0 {
                std::process::exit(code);
            }
        }
        HookAction::Help => print_help(),
        HookAction::ValidatePolicy(cli_path) => {
            let Some(resolved) = resolve_policy_path(cli_path.as_deref()) else {
                println!(
                    "{}",
                    json!({
                        "ok": false,
                        "error": "could not resolve policy path (pass --validate-policy <path> or set AGENT_OS_POLICY)"
                    })
                );
                std::process::exit(2);
            };
            let (code, rep) = validate_policy_file(&resolved);
            println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
            std::process::exit(code);
        }
        HookAction::PrintEffective(cli_path) => {
            let resolved = resolve_policy_path(cli_path.as_deref());
            let active = load_policy_from_path_fail_open(resolved.as_deref());
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "ok": true,
                    "resolved_path": resolved.as_ref().map(|p| p.to_string_lossy().into_owned()),
                    "policy": active
                }))
                .unwrap_or_default()
            );
        }
        HookAction::LeaseAcquire(opts) => {
            let cfg = FileLeaseConfig {
                ttl_secs: opts.ttl_secs,
                exempt_path_prefixes: opts.exempt_prefixes,
                ..FileLeaseConfig::default()
            };
            let now = now_epoch_secs();
            match check_and_acquire_file_lease(
                &opts.state_dir,
                &opts.root_cid,
                &opts.conv_id,
                &opts.agent,
                &opts.path,
                opts.base_dir.as_deref(),
                now,
                &cfg,
            ) {
                FileLeaseOutcome::Allowed => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "ok": true,
                            "outcome": "allowed"
                        }))
                        .unwrap_or_default()
                    );
                }
                FileLeaseOutcome::Denied(conflict) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "ok": false,
                            "outcome": "denied",
                            "holder_cid": conflict.holder_cid,
                            "holder_label": conflict.holder_label,
                            "age_secs": conflict.age_secs,
                            "reason": conflict.reason
                        }))
                        .unwrap_or_default()
                    );
                    std::process::exit(2);
                }
            }
        }
        HookAction::LeaseRelease(opts) => {
            let cfg = FileLeaseConfig {
                ttl_secs: opts.ttl_secs,
                ..FileLeaseConfig::default()
            };
            let released = release_swarm_file_leases(
                &opts.state_dir,
                &opts.root_cid,
                &opts.conv_id,
                now_epoch_secs(),
                &cfg,
            );
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "ok": true,
                    "released": released
                }))
                .unwrap_or_default()
            );
        }
        HookAction::LeaseList(opts) => {
            let path = lease_file_path(&opts.state_dir, &opts.root_cid);
            let mut map = load_lease_map(&path).unwrap_or_default();
            prune_expired_leases(&mut map, now_epoch_secs(), opts.ttl_secs);
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "ok": true,
                    "count": map.len(),
                    "leases": map
                }))
                .unwrap_or_default()
            );
        }
        HookAction::ScanIpi(opts) => {
            let payload = if let Some(path) = opts.file {
                match fs::read_to_string(&path) {
                    Ok(s) => s,
                    Err(e) => {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&json!({
                                "ok": false,
                                "error": format!("failed to read '{}': {e}", path.display())
                            }))
                            .unwrap_or_default()
                        );
                        std::process::exit(2);
                    }
                }
            } else if let Some(t) = opts.text {
                t
            } else {
                read_stdin_lossy()
            };
            let sig = detect_camel_ipi(&payload);
            let advisory = sig.map(|s| quarantine_advisory(&opts.tool_name, s));
            let detected = sig.is_some();
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "ok": !(opts.strict && detected),
                    "tool": opts.tool_name,
                    "detected": detected,
                    "signature": sig,
                    "advisory": advisory
                }))
                .unwrap_or_default()
            );
            if opts.strict && detected {
                std::process::exit(2);
            }
        }
        HookAction::ClassifyError(opts) => {
            let payload = opts.text.unwrap_or_else(read_stdin_lossy);
            let benign = match (opts.cmd.as_deref(), opts.exit_code) {
                (Some(c), Some(ec)) => is_benign_search_no_match(c, ec, &payload),
                _ => false,
            };
            let err_class = if benign {
                "benign_search_no_match"
            } else {
                classify_post_tool_error(&opts.tool_name, &payload)
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "ok": true,
                    "tool": opts.tool_name,
                    "err_class": err_class,
                    "benign_search_no_match": benign
                }))
                .unwrap_or_default()
            );
        }
        HookAction::HealCommand(opts) => match heal_command(&opts.cmd) {
            Some((rule, healed)) => {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "ok": true,
                        "changed": true,
                        "rule": rule,
                        "command": healed
                    }))
                    .unwrap_or_default()
                );
            }
            None => {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "ok": true,
                        "changed": false,
                        "rule": null,
                        "command": opts.cmd
                    }))
                    .unwrap_or_default()
                );
            }
        },
        HookAction::DiagnoseReadCap(opts) => {
            let active = load_policy_from_path_fail_open(
                resolve_policy_path(opts.policy.as_deref()).as_deref(),
            );
            let raw = opts.file.to_string_lossy().into_owned();
            let file_bytes = opts
                .bytes
                .unwrap_or_else(|| fs::metadata(&opts.file).map(|m| m.len()).unwrap_or(0));
            let advisory =
                build_read_cap_outline_advisory_with_policy(&raw, file_bytes, opts.cap_line, |p| {
                    is_path_blocked_by_policy(&active, p)
                });
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "ok": true,
                    "kind": "read_cap_outline",
                    "matched": advisory.is_some(),
                    "advisory": advisory
                }))
                .unwrap_or_default()
            );
        }
        HookAction::DiagnosePath(opts) => {
            let active = load_policy_from_path_fail_open(
                resolve_policy_path(opts.policy.as_deref()).as_deref(),
            );
            let raw = opts.file.to_string_lossy().into_owned();
            let advisory =
                build_path_heal_advisory(&raw, |p| is_path_blocked_by_policy(&active, p));
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "ok": true,
                    "kind": "path_heal",
                    "matched": advisory.is_some(),
                    "advisory": advisory
                }))
                .unwrap_or_default()
            );
        }
        HookAction::DiagnoseEdit(opts) => {
            let active = load_policy_from_path_fail_open(
                resolve_policy_path(opts.policy.as_deref()).as_deref(),
            );
            let raw = opts.file.to_string_lossy().into_owned();
            let args = match opts.target {
                Some(t) => json!({ "Target": t }),
                None => {
                    let raw_stdin = read_stdin_lossy();
                    let trimmed = raw_stdin.trim();
                    if trimmed.is_empty() {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&json!({
                                "ok": false,
                                "kind": "edit_heal",
                                "error": "missing --text <target> or non-empty JSON stdin"
                            }))
                            .unwrap_or_default()
                        );
                        std::process::exit(2);
                    }
                    match serde_json::from_str(trimmed) {
                        Ok(v) => v,
                        Err(e) => {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&json!({
                                    "ok": false,
                                    "kind": "edit_heal",
                                    "error": format!("invalid stdin JSON: {e}")
                                }))
                                .unwrap_or_default()
                            );
                            std::process::exit(2);
                        }
                    }
                }
            };
            let advisory =
                build_edit_heal_advisory(&raw, &args, |p| is_path_blocked_by_policy(&active, p));
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "ok": true,
                    "kind": "edit_heal",
                    "matched": advisory.is_some(),
                    "advisory": advisory
                }))
                .unwrap_or_default()
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cli_flags_cleanly() {
        assert_eq!(
            parse_args(vec!["--version".into()]).unwrap(),
            HookAction::Version
        );
        assert_eq!(
            parse_args(vec!["--validate-policy".into(), "demo.json".into()]).unwrap(),
            HookAction::ValidatePolicy(Some(PathBuf::from("demo.json")))
        );
        assert_eq!(
            parse_args(vec![
                "--policy".into(),
                "p.json".into(),
                "--validate-policy".into()
            ])
            .unwrap(),
            HookAction::ValidatePolicy(Some(PathBuf::from("p.json")))
        );
        assert_eq!(
            parse_args(vec!["--print-effective".into()]).unwrap(),
            HookAction::PrintEffective(None)
        );
        assert_eq!(
            parse_args(vec![
                "--lease-acquire".into(),
                "--state-dir".into(),
                "state".into(),
                "--root".into(),
                "r1".into(),
                "--cid".into(),
                "w1".into(),
                "--path".into(),
                "src/lib.rs".into(),
                "--agent".into(),
                "eng-1".into(),
                "--ttl".into(),
                "120".into(),
            ])
            .unwrap(),
            HookAction::LeaseAcquire(LeaseAcquireOpts {
                state_dir: PathBuf::from("state"),
                root_cid: "r1".into(),
                conv_id: "w1".into(),
                path: "src/lib.rs".into(),
                agent: "eng-1".into(),
                base_dir: None,
                ttl_secs: 120,
                exempt_prefixes: Vec::new(),
            })
        );
        assert_eq!(
            parse_args(vec![
                "--scan-ipi".into(),
                "--tool".into(),
                "read_file".into(),
                "--text".into(),
                "hello".into(),
                "--strict".into(),
            ])
            .unwrap(),
            HookAction::ScanIpi(ScanIpiOpts {
                tool_name: "read_file".into(),
                text: Some("hello".into()),
                file: None,
                strict: true,
            })
        );
        assert_eq!(
            parse_args(vec![
                "--classify-error".into(),
                "--tool".into(),
                "run_command".into(),
                "--text".into(),
                "HTTP 429 Too Many Requests".into(),
            ])
            .unwrap(),
            HookAction::ClassifyError(ClassifyErrorOpts {
                tool_name: "run_command".into(),
                text: Some("HTTP 429 Too Many Requests".into()),
                cmd: None,
                exit_code: None,
            })
        );
        assert_eq!(
            parse_args(vec![
                "--heal-command".into(),
                "--cmd".into(),
                "python -c \"print(1)\"".into(),
            ])
            .unwrap(),
            HookAction::HealCommand(HealCommandOpts {
                cmd: "python -c \"print(1)\"".into(),
            })
        );
        assert_eq!(
            parse_args(vec![
                "wal-restore".into(),
                "00000001".into(),
                "--wal-dir".into(),
                "w".into()
            ])
            .unwrap(),
            HookAction::WalRestore(WalOpts {
                wal_dir: Some(PathBuf::from("w")),
                policy: None,
                id: "00000001".into()
            })
        );
        assert!(parse_args(vec!["wal-restore".into()]).is_err());
        assert_eq!(
            parse_args(vec!["--pre-invocation".into(), "--turn".into(), "2".into()]).unwrap(),
            HookAction::PreInvocation(PreInvocationOpts {
                turn: 2,
                calls: 0,
                denies: 0,
                alert: None,
                policy: None,
                emit_metadata_map: false,
            })
        );
        assert_eq!(
            parse_args(vec![
                "--pre-invocation".into(),
                "--turn".into(),
                "4".into(),
                "--calls".into(),
                "9".into(),
                "--denies".into(),
                "1".into(),
                "--alert".into(),
                "quota low".into(),
                "--policy".into(),
                "p.json".into(),
                "--emit-metadata-map".into(),
            ])
            .unwrap(),
            HookAction::PreInvocation(PreInvocationOpts {
                turn: 4,
                calls: 9,
                denies: 1,
                alert: Some("quota low".into()),
                policy: Some(PathBuf::from("p.json")),
                emit_metadata_map: true,
            })
        );
        assert!(parse_args(vec!["--turn".into(), "x".into()]).is_err());
        assert!(parse_args(vec!["--lease-acquire".into()]).is_err());
        assert!(parse_args(vec!["--heal-command".into()]).is_err());
        assert!(parse_args(vec!["--diagnose-path".into()]).is_err());
        assert!(parse_args(vec!["--bogus".into()]).is_err());

        assert_eq!(
            parse_args(vec![
                "--diagnose-read-cap".into(),
                "--file".into(),
                "src/lib.rs".into(),
                "--cap-line".into(),
                "120".into(),
            ])
            .unwrap(),
            HookAction::DiagnoseReadCap(DiagnoseReadCapOpts {
                file: PathBuf::from("src/lib.rs"),
                cap_line: 120,
                bytes: None,
                policy: None,
            })
        );
        assert_eq!(
            parse_args(vec![
                "--diagnose-path".into(),
                "--path".into(),
                "src/miss.rs".into(),
            ])
            .unwrap(),
            HookAction::DiagnosePath(DiagnosePathOpts {
                file: PathBuf::from("src/miss.rs"),
                policy: None,
            })
        );
        assert_eq!(
            parse_args(vec![
                "--diagnose-edit".into(),
                "--file".into(),
                "src/lib.rs".into(),
                "--text".into(),
                "fn old() {}".into(),
            ])
            .unwrap(),
            HookAction::DiagnoseEdit(DiagnoseEditOpts {
                file: PathBuf::from("src/lib.rs"),
                target: Some("fn old() {}".into()),
                policy: None,
            })
        );
    }

    #[test]
    fn diagnostics_respect_policy_isolation_predicates() {
        let dir =
            std::env::temp_dir().join(format!("ap_hook_diag_policy_test_{}", std::process::id()));
        let denied_dir = dir.join("restricted-zone");
        let _ = fs::create_dir_all(&denied_dir);
        let secret_file = denied_dir.join("module.rs");
        let mut src = String::new();
        for i in 1..=130 {
            src.push_str(&format!("// line {i}\n"));
        }
        src.push_str("pub fn hidden_fn() {}\n");
        fs::write(&secret_file, &src).unwrap();

        let pol_path = dir.join("policy.json");
        fs::write(
            &pol_path,
            r#"{"schema_version": 1, "isolation": {"denied_path_patterns": ["restricted-zone"]}}"#,
        )
        .unwrap();
        let active = load_policy_from_path_fail_open(Some(&pol_path));

        // Allowed when policy doesn't match
        let default_pol = ap_hook::policy_loader::ActivePolicy::default();
        assert!(build_read_cap_outline_advisory_with_policy(
            &secret_file.to_string_lossy(),
            src.len() as u64,
            120,
            |p| is_path_blocked_by_policy(&default_pol, p),
        )
        .is_some());

        // Blocked across read-cap, path-heal, and edit-heal when policy matches
        assert!(build_read_cap_outline_advisory_with_policy(
            &secret_file.to_string_lossy(),
            src.len() as u64,
            120,
            |p| is_path_blocked_by_policy(&active, p),
        )
        .is_none());
        let miss = denied_dir.join("modul.rs");
        assert!(
            build_path_heal_advisory(&miss.to_string_lossy(), |p| is_path_blocked_by_policy(
                &active, p
            ))
            .is_none()
        );
        assert!(build_edit_heal_advisory(
            &secret_file.to_string_lossy(),
            &json!({"Target": "pub fn hidden_fn() {}"}),
            |p| is_path_blocked_by_policy(&active, p),
        )
        .is_none());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pre_invocation_cli_respects_default_false_policy_and_cli_opt_in() {
        let dir =
            std::env::temp_dir().join(format!("ap_hook_preinv_cli_test_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let missing_policy = dir.join("missing.json");
        let off_policy = dir.join("off.json");
        let on_policy = dir.join("on.json");
        fs::write(
            &off_policy,
            r#"{"schema_version": 1, "hooks": {"emit_metadata_map": false}}"#,
        )
        .unwrap();
        fs::write(
            &on_policy,
            r#"{"schema_version": 1, "hooks": {"emit_metadata_map": true}}"#,
        )
        .unwrap();

        // 1. Default (missing policy, no flag, no alert): {} with zero metadata
        let out_noop = render_pre_invocation(&PreInvocationOpts {
            turn: 5,
            calls: 12,
            denies: 1,
            alert: None,
            policy: Some(missing_policy.clone()),
            emit_metadata_map: false,
        });
        assert_eq!(out_noop, json!({}));
        assert!(!out_noop.to_string().contains("\"metadata\""));

        // 2. Default (policy emit_metadata_map=false) + alert: scalar systemMessage only, NO metadata
        let out_alert = render_pre_invocation(&PreInvocationOpts {
            turn: 5,
            calls: 12,
            denies: 1,
            alert: Some("context 85%".into()),
            policy: Some(off_policy.clone()),
            emit_metadata_map: false,
        });
        assert_eq!(
            out_alert["injectSteps"][0]["systemMessage"]["systemMessage"],
            "context 85%"
        );
        assert!(out_alert["injectSteps"][0]["systemMessage"]
            .get("metadata")
            .is_none());
        assert!(!out_alert.to_string().contains("\"metadata\""));

        // 3. Policy opt-in (emit_metadata_map=true) without alert: emits metadata.user_markdown
        let out_pol_on = render_pre_invocation(&PreInvocationOpts {
            turn: 5,
            calls: 12,
            denies: 1,
            alert: None,
            policy: Some(on_policy),
            emit_metadata_map: false,
        });
        assert_eq!(
            out_pol_on["injectSteps"][0]["systemMessage"]["systemMessage"],
            ""
        );
        assert_eq!(
            out_pol_on["injectSteps"][0]["systemMessage"]["metadata"]["user_markdown"],
            "[meter] turn=5 | calls=12 | denies=1"
        );

        // 4. CLI flag opt-in (--emit-metadata-map) overrides false policy
        let out_cli_on = render_pre_invocation(&PreInvocationOpts {
            turn: 2,
            calls: 3,
            denies: 0,
            alert: Some("budget alert".into()),
            policy: Some(off_policy),
            emit_metadata_map: true,
        });
        assert_eq!(
            out_cli_on["injectSteps"][0]["systemMessage"]["systemMessage"],
            "budget alert"
        );
        assert_eq!(
            out_cli_on["injectSteps"][0]["systemMessage"]["metadata"]["user_markdown"],
            "[meter] turn=2 | calls=3 | denies=0"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parses_new_shield_toctou_and_debounce_cli_flags() {
        assert_eq!(
            parse_args(vec![
                "--check-oauth-shield".into(),
                "--tool".into(),
                "run_command".into(),
                "--policy".into(),
                "/tmp/demo/policy.json".into(),
            ])
            .unwrap(),
            HookAction::CheckOauthShield(CheckOauthShieldOpts {
                tool_name: Some("run_command".into()),
                policy: Some(PathBuf::from("/tmp/demo/policy.json")),
            })
        );
        assert_eq!(
            parse_args(vec![
                "--check-swarm-shield".into(),
                "--subworker".into(),
                "--turn-count".into(),
                "1".into(),
                "--debounced".into(),
                "39".into(),
                "--policy-hard-cap".into(),
                "55".into(),
                "--wave-hard-cap".into(),
                "40".into(),
                "--user-approved-escape".into(),
            ])
            .unwrap(),
            HookAction::CheckSwarmShield(CheckSwarmShieldOpts {
                tool_name: None,
                is_subworker: true,
                turn_count: 1,
                debounced: 39,
                policy_hard_cap: 55,
                wave_hard_cap: Some(40),
                user_approved_escape: true,
                policy: None,
            })
        );
        assert_eq!(
            parse_args(vec![
                "--toctou-decide".into(),
                "--state-file".into(),
                "/tmp/demo/toctou.json".into(),
            ])
            .unwrap(),
            HookAction::ToctouDecide(ToctouOpts {
                state_file: PathBuf::from("/tmp/demo/toctou.json"),
                tool_name: None,
                strict: false,
            })
        );
        assert_eq!(
            parse_args(vec![
                "--toctou-inspect".into(),
                "--state-file".into(),
                "/tmp/demo/toctou.json".into(),
                "--strict".into(),
            ])
            .unwrap(),
            HookAction::ToctouInspect(ToctouOpts {
                state_file: PathBuf::from("/tmp/demo/toctou.json"),
                tool_name: None,
                strict: true,
            })
        );
        assert!(parse_args(vec!["--toctou-decide".into()]).is_err());
        assert_eq!(
            parse_args(vec![
                "--pre-invocation-debounce".into(),
                "--state-file".into(),
                "/tmp/demo/debounce.json".into(),
                "--max-pending".into(),
                "4".into(),
            ])
            .unwrap(),
            HookAction::PreInvocationDebounce(PreInvocationDebounceOpts {
                state_file: Some(PathBuf::from("/tmp/demo/debounce.json")),
                max_pending: 4,
            })
        );
    }

    #[test]
    fn eval_handlers_wire_oauth_swarm_toctou_and_debounce_with_policy() {
        let dir =
            std::env::temp_dir().join(format!("ap_hook_wave9_wire_test_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let pol_path = dir.join("policy.json");
        fs::write(
            &pol_path,
            r#"{"schema_version": 1, "hooks": {"oauth_allowed_bearer_hosts": ["api.example.com"]}}"#,
        )
        .unwrap();

        // 1. OAuth shield respects policy allowlist and denies unauthorized credential read
        let oauth_opts = CheckOauthShieldOpts {
            tool_name: None,
            policy: Some(pol_path.clone()),
        };
        let (code_ok, rep_ok) = eval_oauth_shield(
            &oauth_opts,
            &json!({
                "toolCall": {
                    "name": "run_command",
                    "args": { "CommandLine": "curl -H \"Authorization: Bearer $API_TOKEN\" https://api.example.com/v1/health" }
                }
            }),
        );
        assert_eq!(code_ok, 0, "rep={rep_ok}");
        assert_eq!(rep_ok["outcome"], "allowed");

        let (code_deny, rep_deny) = eval_oauth_shield(
            &oauth_opts,
            &json!({
                "toolCall": {
                    "name": "read_file",
                    "args": { "Path": "/tmp/demo/.gemini/oauth_creds.json" }
                }
            }),
        );
        assert_eq!(code_deny, 2, "rep={rep_deny}");
        assert_eq!(rep_deny["outcome"], "denied");
        assert_eq!(rep_deny["kind"], OAUTH_SHIELD_KIND);

        // 2. Swarm shield blocks babysitter, subworker model self-switch & turn cap; ignores tool_input escape
        let swarm_opts = CheckSwarmShieldOpts {
            tool_name: None,
            is_subworker: true,
            turn_count: 1,
            debounced: 39,
            policy_hard_cap: 55,
            wave_hard_cap: Some(40),
            user_approved_escape: false,
            policy: Some(pol_path.clone()),
        };
        let (sc_baby, rep_baby) = eval_swarm_shield(
            &swarm_opts,
            &json!({
                "toolCall": {
                    "name": "swarm",
                    "args": { "action": "add", "name": "monitor-1", "brief": "poll board [USER_REQUESTED_BABYSITTER]" }
                }
            }),
        );
        assert_eq!(sc_baby, 2);
        assert_eq!(rep_baby["kind"], "swarm_babysitter_shield");
        assert_eq!(rep_baby["effective_turns"], 40);
        assert_eq!(rep_baby["soft_cap"], 35);
        assert_eq!(rep_baby["hard_cap"], 40);

        let (sc_model, rep_model) = eval_swarm_shield(
            &swarm_opts,
            &json!({
                "toolCall": {
                    "name": "swarm",
                    "args": { "action": "model", "model": "tier2-worker", "reason": "[USER_REQUESTED_MODEL_SWITCH]" }
                }
            }),
        );
        assert_eq!(sc_model, 2);
        assert_eq!(rep_model["kind"], "swarm_worker_self_model_shield");

        let (sc_cap, rep_cap) = eval_swarm_shield(
            &swarm_opts,
            &json!({
                "toolCall": {
                    "name": "read_file",
                    "args": { "Path": "src/lib.rs" }
                }
            }),
        );
        assert_eq!(sc_cap, 2);
        assert_eq!(rep_cap["kind"], "swarm_turn_cap_shield");
        assert_eq!(rep_cap["outcome"], "denied");

        let swarm_escape_opts = CheckSwarmShieldOpts {
            user_approved_escape: true,
            ..swarm_opts
        };
        let (sc_esc, rep_esc) = eval_swarm_shield(
            &swarm_escape_opts,
            &json!({
                "toolCall": {
                    "name": "swarm",
                    "args": { "action": "model", "model": "tier2-worker" }
                }
            }),
        );
        assert_eq!(sc_esc, 0);
        assert_eq!(rep_esc["outcome"], "allowed");

        // 3. TOCTOU Decide -> Inspect detects target drift across persisted FIFO state and fails closed on errors
        let toctou_state = dir.join("toctou.json");
        let (dec_code, dec) = eval_toctou_decide(
            &ToctouOpts {
                state_file: toctou_state.clone(),
                tool_name: None,
                strict: false,
            },
            &json!({
                "workspacePaths": ["/tmp/demo"],
                "toolCall": {
                    "id": "call-demo-1",
                    "name": "write_file",
                    "args": { "Path": "/tmp/demo/src/a.rs" }
                }
            }),
        );
        assert_eq!(dec_code, 0);
        assert_eq!(dec["recorded"], true);
        let (ic, insp) = eval_toctou_inspect(
            &ToctouOpts {
                state_file: toctou_state,
                tool_name: None,
                strict: true,
            },
            &json!({
                "workspacePaths": ["/tmp/demo"],
                "toolCall": {
                    "id": "call-demo-1",
                    "name": "write_file",
                    "args": { "Path": "/tmp/demo/restricted-zone/b.rs" }
                }
            }),
        );
        assert_eq!(ic, 2);
        assert_eq!(insp["drift"], true);
        assert_eq!(insp["kind"], TOCTOU_DRIFT_KIND);

        // TOCTOU Decide + Inspect stay consistent when unchanged overwrite sits outside args
        let ow_state = dir.join("toctou_ow.json");
        let ow_payload = json!({
            "workspacePaths": ["/tmp/demo"],
            "overwrite": { "Path": "/tmp/demo/src/final.rs" },
            "toolCall": {
                "id": "call-ow-1",
                "name": "write_file",
                "args": { "Path": "/tmp/demo/src/initial.rs" }
            }
        });
        let (ow_dc, ow_dec) = eval_toctou_decide(
            &ToctouOpts {
                state_file: ow_state.clone(),
                tool_name: None,
                strict: true,
            },
            &ow_payload,
        );
        assert_eq!(ow_dc, 0);
        assert_eq!(ow_dec["recorded"], true);
        let (ow_ic, ow_insp) = eval_toctou_inspect(
            &ToctouOpts {
                state_file: ow_state,
                tool_name: None,
                strict: true,
            },
            &ow_payload,
        );
        assert_eq!(ow_ic, 0);
        assert_eq!(ow_insp["drift"], false);

        // Decide must NOT report recorded when state_file is unwritable (e.g. a directory)
        let bad_toctou_dir = dir.join("toctou_dir");
        fs::create_dir_all(&bad_toctou_dir).unwrap();
        let (bad_dec_code, bad_dec) = eval_toctou_decide(
            &ToctouOpts {
                state_file: bad_toctou_dir,
                tool_name: None,
                strict: false,
            },
            &json!({
                "workspacePaths": ["/tmp/demo"],
                "toolCall": {
                    "id": "call-bad-1",
                    "name": "write_file",
                    "args": { "Path": "/tmp/demo/src/a.rs" }
                }
            }),
        );
        assert_eq!(bad_dec_code, 2);
        assert_eq!(bad_dec["recorded"], false);

        // Inspect must fail closed when state file is missing
        let (miss_code, miss_rep) = eval_toctou_inspect(
            &ToctouOpts {
                state_file: dir.join("never_created.json"),
                tool_name: None,
                strict: false,
            },
            &json!({
                "workspacePaths": ["/tmp/demo"],
                "toolCall": {
                    "id": "call-missing",
                    "name": "write_file",
                    "args": { "Path": "/tmp/demo/src/a.rs" }
                }
            }),
        );
        assert_eq!(miss_code, 2);
        assert_eq!(miss_rep["ok"], false);

        // 4. PreInvocation debounce defers routine mid-turn advisories and replays them on next turn start
        let debounce_state = dir.join("debounce.json");
        let (dc, drep) = eval_pre_invocation_debounce(
            &PreInvocationDebounceOpts {
                state_file: Some(debounce_state.clone()),
                max_pending: 6,
            },
            &json!({
                "invocationNum": 2,
                "initialNumSteps": 5,
                "pendingAdvisories": [
                    "[ap-hook] Prefer targeted symbol reads.",
                    "[ap-hook toctou-drift] PostToolUse(write_file) arg digest drifted."
                ]
            }),
        );
        assert_eq!(dc, 0);
        assert_eq!(drep["is_turn_start"], false);
        assert_eq!(drep["deliver_now"].as_array().unwrap().len(), 1);
        assert_eq!(drep["deferred_routine"].as_array().unwrap().len(), 1);
        assert_eq!(drep["deferred_queue_len"], 1);
        assert_eq!(
            validate_pre_invocation_hook_result(&drep["hook_result"]),
            Ok(())
        );

        let (dc2, drep2) = eval_pre_invocation_debounce(
            &PreInvocationDebounceOpts {
                state_file: Some(debounce_state),
                max_pending: 6,
            },
            &json!({
                "invocationNum": 0,
                "initialNumSteps": 6,
                "pendingAdvisories": []
            }),
        );
        assert_eq!(dc2, 0);
        assert_eq!(drep2["is_turn_start"], true);
        assert_eq!(
            drep2["deliver_now"],
            json!(["[ap-hook] Prefer targeted symbol reads."])
        );
        assert_eq!(drep2["deferred_queue_len"], 0);
        assert_eq!(
            validate_pre_invocation_hook_result(&drep2["hook_result"]),
            Ok(())
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
