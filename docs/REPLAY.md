# Replay and measurements

[English](REPLAY.md) · [简体中文](REPLAY.zh-CN.md) · [Home](../README.md)

## Check the active build

```powershell
Get-Command ap
ap --version
ap demo --help
```

Preview builds can share a version number. If demo is missing, run `cargo build --locked --release --bin ap` from this branch, then `.\target\release\ap.exe demo`. With CARGO_TARGET_DIR set, use the release binary there instead. You can keep your global installation.

To compare the preview with the copy installed by `ap init`, run `cargo run --locked --bin ap -- doctor --json` from the preview checkout. The check targets `~/.local/bin/ap` (`ap.exe` on Windows). Your shell may resolve another copy. `global_bin_demo_help_ok` reports whether `demo --help` exited successfully, or `null` if the check was unavailable. `global_bin_up_to_date` requires both a matching version and a successful help check. Look at `global_bin_hint` for recovery steps. The check never runs the replay or changes the installation. A missing or stale copy leaves the core health result unchanged.

## Two local experiments

- `ap demo` reads a compiled-in synthetic log and exercises the standard digest and built-in Cargo/pytest filter in separate temporary archives. It checks both failure names, source line, assertion, byte-for-byte archive contents, shorter output, two failures in the standard summary and actual selection of the filter. Choose either `--json` for structured results or `--html` for a script-free HTML page with no external resources. A simulated failing suite still produces a successful demo when all checks pass.
- `ap demo --python` additionally invokes Python from PATH, using python on Windows and python3 elsewhere. The same fixed script prints Chinese text in child processes with a forced cp1252 environment. The direct call should produce UnicodeEncodeError. The ap exec call should return the original text and exit successfully. The setup deliberately reproduces an encoding mismatch and does not measure how often it occurs.

The demo leaves personal statistics and harness configuration untouched. Real commands write local records and archives. The underlying process still has its ordinary side effects, including file writes and network access. Run only commands you intend to execute.

## Apply a tool rule to a live command

```powershell
ap sieve run --mod builtin:cargo-pytest-sieve -- cargo test
ap mod install mods/tools/cargo-pytest-sieve
ap sieve run --mod cargo-pytest-sieve -- cargo test
```

Choose either the first or third command for built-in or installed rules. Installation does not activate a rule. The second command requires a source checkout. Custom installation destinations are outside the runtime search path. Only the explicitly requested filter or sieve manifest at `.ap/mods/tools/NAME/ap-mod.toml` under the current directory is loaded. This never executes a manifest entrypoint or changes global settings. This feature covers the main binary's `ap sieve run` and `ap sieve pipe` paths only. It does not automatically intercept `ap exec`, MCP, standalone sieve or harness commands.

| Result | Meaning |
|---|---|
| `mode=mod:…` | The transformed body was used. The original was archived separately. |
| `fallback=unchanged` | No substantive change. |
| `fallback=budget` | Result plus footer exceeded the budget or input length. |
| `fallback=rejected` or `diagnostic` | Empty result, missing declared signal or missing common failure marker line. The regular digest is used. |
| `mode=unarchived` | The original could not be written. Output remains bounded without a usable lookup ID. |

Fallback reasons appear in the footer. Very small budgets can clip it. Marker checks are heuristics and cannot cover every runner, language or custom format. The original here means the UTF-8 text received. Captured command output combines stdout followed by stderr as separate blocks. User logs can be private or truncated. Check archive location and contents and keep logs out of commits.

## Inspect actual use

`ap gain --observed --since-hours 24 --json` reads the local ledger tail only, at most 32 MiB and 250,000 events, filtered by record time. It never backfills origin labels or converts bytes into revenue or retries. The original `ap gain` estimates are available separately.

| Variable | Explicit labels |
|---|---|
| AP_HARNESS | codex, pi, antigravity, claude-code, opencode, terminal |
| AP_MODEL_FAMILY | gpt, gemini, claude, deepseek, local |

Set these in the appropriate launcher's child environment. Unknown or missing values are unattributed. The caller supplies these labels. They establish neither harness connectivity nor model quality. Only recorded exec and sieve events contribute. Legacy zero-byte sieve placeholders are excluded. The nonzero field counts recorded unsuccessful calls, which can include failing tests. mod_applied counts calls that returned a transformed result. Output bytes cover the digest and archive footer, excluding JSON wrapping. To roll back, omit --mod and the labels. Installed rule files remain inactive without selection.

## Maintainer checks

```sh
cargo test --test agent_replay
cargo test --bin ap pi_accelerator_adversarial_metamorphic_and_live_ap_cli_suite
```

The second check needs Node.js. Use a hyphenated temporary directory to exercise the Pi adapter on cat, head, tail and sed paths. Existing Pi extensions keep their previous template until you update them.
