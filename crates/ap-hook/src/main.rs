//! `ap-hook` — Engine-vs-Policy CLI (`--policy`, `--validate-policy`, `--print-effective`)
//! and intra-swarm same-file collision lease CLI (`--lease-acquire`, `--lease-release`, `--lease-list`).

use ap_hook::file_lease::{
    check_and_acquire_file_lease, lease_file_path, load_lease_map, prune_expired_leases,
    release_swarm_file_leases, FileLeaseConfig, FileLeaseOutcome, DEFAULT_FILE_LEASE_TTL_SECS,
};
use ap_hook::policy_loader::{
    load_policy_from_path_fail_open, resolve_policy_path, validate_policy_file,
};
use serde_json::json;
use std::env;
use std::io::{self, Write};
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
enum HookAction {
    Version,
    Help,
    ValidatePolicy(Option<PathBuf>),
    PrintEffective(Option<PathBuf>),
    LeaseAcquire(LeaseAcquireOpts),
    LeaseRelease(LeaseReleaseOpts),
    LeaseList(LeaseListOpts),
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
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
            other => {
                return Err(format!("unknown argument '{other}' (try --help)"));
            }
        }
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
        "ap-hook {VERSION} — Engine-vs-Policy loader/validator (schema_version: 1) & swarm file-lease guard\n\
         \n\
         Usage:\n\
         \x20 ap-hook --validate-policy [path] [--policy <path>]\n\
         \x20 ap-hook --print-effective [--policy <path>]\n\
         \x20 ap-hook --lease-acquire --state-dir <dir> --root <root_cid> --cid <worker_cid> --path <file> [--agent <label>] [--base-dir <dir>] [--ttl <secs>] [--exempt-prefix <dir>]\n\
         \x20 ap-hook --lease-release --state-dir <dir> --root <root_cid> --cid <worker_cid> [--ttl <secs>]\n\
         \x20 ap-hook --lease-list --state-dir <dir> --root <root_cid> [--ttl <secs>]\n\
         \x20 ap-hook --version\n\
         \n\
         Policy resolution precedence:\n\
         \x20 1. --policy <path>\n\
         \x20 2. $AGENT_OS_POLICY\n\
         \x20 3. $XDG_CONFIG_HOME/agent-os/policy.json\n\
         \x20 4. ~/.config/agent-os/policy.json"
    );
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
        assert!(parse_args(vec!["--lease-acquire".into()]).is_err());
        assert!(parse_args(vec!["--bogus".into()]).is_err());
    }
}
