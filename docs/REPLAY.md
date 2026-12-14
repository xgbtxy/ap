# Replay and measurements

[English](REPLAY.md) · [简体中文](REPLAY.zh-CN.md) · [Home](../README.md)

## Check the active build

```powershell
Get-Command ap -All
ap --version
ap demo --help
```

Preview builds can share a version number. If demo is missing, run `cargo build --locked --release --bin ap` from a source checkout, then `.\target\release\ap.exe demo`. With CARGO_TARGET_DIR set, use the release binary there instead. You can keep your global installation.

Run `cargo run --locked --release --bin ap -- doctor --json` from this checkout to compare that build with the copy installed by `ap init` in `~/.local/bin`. The downloadable Windows preview predates the file and PATH checks. Missing fields in an older report mean the checks were unavailable.

| Field | What it tells you |
|---|---|
| `global_bin_demo_help_ok` | The installed copy accepted `demo --help`. |
| `global_bin_matches_running` | Both paths refer to the same executable or the files have identical bytes. Debug and release builds can differ even at the same revision. |
| `global_bin_first_on_path` | The first ap file found on PATH resolves to the installed path. Another copy with identical bytes can still take precedence. Check the shell for aliases, functions or custom extension order. |
| `global_bin_up_to_date` | The version, help check and file comparison all match the running build. This is a local comparison. It never queries releases. |

The first three checks return `null` when unavailable. Follow `global_bin_hint` or invoke the intended executable by its full path. Doctor leaves the installation and core health status unchanged. On the next global `ap init`, generated rules and skills use the installed path unless it comes first on PATH. Windows rules use PowerShell syntax for quoted paths. Bash examples keep Bash quoting.

## Read a UTF-8 file in Windows PowerShell

After a release build, run this in the repository root. The script sent over the pipe is ASCII. Compare the first three lines with the UTF-8 file, including its Chinese heading. Adjust the executable path if you set `CARGO_TARGET_DIR`.

```powershell
'Get-Content -LiteralPath README.zh-CN.md -TotalCount 3' | .\target\release\ap.exe exec --lang powershell --run-stdin
```

On Windows, `--lang powershell`, `pwsh` and `ps1` use Windows PowerShell 5.1 for both stdin and base64 scripts. Older builds could return success with unreadable text. These scripts now default `Get-Content` to UTF-8 for files without a byte order mark. For legacy text in the system code page, use `-Encoding Default`. An explicit encoding takes precedence. Write commands retain their original defaults. The setting only lasts for that child process.

## pytest

The Windows x64 3.0.0-rc.1 download can show the second assertion twice. [PR #29](https://github.com/xgbtxy/ap/pull/29) fixed this on main. Use the same example to check which behavior your copy has.

Put the selected `ap.exe` in an empty folder and save the code below as `test_sums.py`. We used pytest 9.2.0 with automatic third-party plugin loading disabled. In a fresh PowerShell window, first run `$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD = "1"`.

```python
import pytest

@pytest.mark.parametrize("i", range(100))
def test_count(i):
    assert i >= 0

def test_first():
    assert 1 == 2

def test_second():
    assert 3 == 4
```

```powershell
python -m pytest -v --color=no -p no:cacheprovider test_sums.py
$LASTEXITCODE
.\ap.exe sieve run -- python -m pytest -v --color=no -p no:cacheprovider test_sums.py
$LASTEXITCODE
```

Both commands should return 1 and report 100 passes and 2 failures. In the digest's `Failure Details` section, look for the source line containing `assert 3 == 4`. The old preview printed the same line number twice. The number varies with the environment.

In the [fixed digest](../crates/ap-sieve/src/lib.rs), each source line number appears once in the details, with both failed names and assertions preserved. Identical text on two distinct source lines stays visible twice.

For a completed pytest run, the default test digest uses the runner's totals. Compare `-q`, `-v` and `-v -rA` on the same suite. Repeated status lines should not change the counts. A fixture can fail after a test passed. In that case the header includes both the pass and a separate `errors` count. Check the exit code even if `failed=0`. Without a complete, consistent footer the digest can count only observed rows. Use the archive for the full traceback.

## Two local experiments

- `ap demo` reads a compiled-in synthetic log and exercises the standard digest and built-in Cargo/pytest filter in separate temporary archives. It checks both failure names, source line, assertion, byte-for-byte archive contents, shorter output, two failures in the standard summary and actual selection of the filter. Choose either `--json` for structured results or `--html` for a script-free HTML page with no external resources. A simulated failing suite still produces a successful demo when all checks pass.
- `ap demo --python` additionally invokes Python from PATH, using python on Windows and python3 elsewhere. The same fixed script prints Chinese text in child processes with a forced cp1252 environment. The direct call should produce UnicodeEncodeError. The ap exec call should return the original text and exit successfully. The setup deliberately reproduces an encoding mismatch and does not measure how often it occurs.

The demo leaves personal statistics and harness configuration untouched. Real commands write local records and archives. The underlying process still has its ordinary side effects, including file writes and network access. Run only commands you intend to execute.

## What gets lost at the end of the log

Run `cargo run --locked --bin ap -- demo` from main. The last 655 bytes contain the Python test name and `503 == 200`. They miss the Rust test name, source location and reason. The built-in rule returns both failures in 655 bytes including the archive hint. The demo cleans up its temporary archives.

Check `demo --json` against the raw bytes from `demo --sample`. The cap `truncation.budget_bytes` comes from `filtered.bytes`. Count complete matches of the four strings in `signals`. The first and last 655 bytes score 0 and 2 respectively (`head` and `tail`). Taking the first 327 and last 328 scores 2 (`head_tail`). Matches cannot span the gap. The rule scores 4 (`filtered.retained`). Both summaries must also keep `backoff 8200ms exceeded cap 5000ms`, checked separately as `panic_reason_retained`. These scores measure retention on this sample only.

## Check the fix before comparing speed

Some panic messages resemble build progress. With `Checking cart limit: got 149, cap 100`, the v3.0.0 rule can keep the panic location and lose the reason. Main checks that each recognized Rust panic location and the message immediately below it stay together. Otherwise it falls back to the standard digest. This covers one adjacent line in familiar formats. Long messages may still be clipped. Read the original with `ap sieve peek ID --lines A:B`.

To check two trusted ap builds, use Python 3.9+ and Rust from the repository root. On Windows, adjust the path to your earlier executable.

```powershell
cargo build --locked --bin ap
python bench/check_repair.py .\old\ap.exe .\target\debug\ap.exe
```

On Linux or macOS use `python3 bench/check_repair.py ./old/ap ./target/debug/ap`. Adjust paths if you use `CARGO_TARGET_DIR`. The script compiles a Rust test in a temporary directory and feeds identical stdout to both builds. A different message beginning with `Compiling template` tests `--compare`, `--mod`, the message and exit code 101 on a fresh run, and archive retrieval. A separate control checks that the shorter summary still wins. An unexpected command failure on either side aborts the run. On completion, exit 0 requires all five checks on the right to pass. The script tests program behavior without a model.

To assess **code written by an agent**, use two clean copies of [c83aa5f](https://github.com/xgbtxy/ap/tree/c83aa5f0abe326e1e0f02880f9b0beedb024142f) with the same model and task. Give only one side access to ap tools. Try this prompt.

> The built-in Cargo rule sometimes keeps only the Rust panic location. Preserve the actual message without disabling normal filtering. Add regression coverage and keep the CLI unchanged.

From an independent checkout of main, pass the two reviewed builds to the checker. Run the full tests, review scope and assess maintenance cost. Compare time, calls and reruns only after comparable acceptance results. Repeat in reverse order and record failures too. Comparing two binaries alone cannot establish the effect of ap on model output quality.

## Compare two digests on a single run

```sh
ap demo --sample | ap sieve pipe --compare builtin:cargo-pytest-sieve --keep "503 == 200" --json
ap demo --sample | ap sieve pipe --compare builtin:cargo-pytest-sieve --keep "Compiling" --json
ap sieve run --compare builtin:cargo-pytest-sieve -- cargo test
ap gain --observed --json
```

`demo --sample` alone prints the built-in UTF-8 fixture with LF endings without reading a project or archiving it. The receiving `sieve pipe` writes local history and an archive. To pipe arbitrary UTF-8 files from Windows PowerShell 5.1, use `cmd.exe /d /c "ap sieve pipe --compare builtin:cargo-pytest-sieve < build.log"` to avoid pipeline re-encoding. `pipe` cannot infer the upstream exit code. Use `run` when the exit code matters.

Each invocation starts the target program once. ap validates options and resolves the rule first, then compares results using the same captured text, archive ID and byte budget. Omit `--compare` to revert. The mutually exclusive `--mod` applies a filter without comparing against the standard digest. Comparisons cannot be combined with line, section or query modes in `pipe`.

`--keep` requires a case-sensitive literal in the ANSI-stripped input and candidate body. The archive footer cannot satisfy a match. Supply up to 32 nonblank checks of at most 512 UTF-8 bytes each. The standard digest may omit that text. Literal matches cannot establish semantic equivalence. Inspect the original using the returned ID with `ap sieve peek ID --lines 40:70`.

| `comparison.decision` | Result |
|---|---|
| `selected` | The candidate passed checks and was strictly shorter including the archive footer. |
| `no_gain` | The candidate passed but was no shorter. Return the standard digest. |
| `missing_input` / `missing_signal` | A required literal is missing in the input or candidate body. Return the standard digest. |
| `unchanged` / `budget` | No change, over budget or larger than input. Return the standard digest. |
| `rejected` / `diagnostic` | Empty output, missing manifest signals or missing common diagnostic lines. Return the standard digest. |

The first two commands should yield `selected` and `missing_signal` respectively. Text mode sends the decision to stderr and only the chosen digest to stdout. JSON includes `baseline_bytes`, `candidate_bytes` for a candidate passing checks (`null` otherwise) and `required` for the number of literal checks. With `mode=unarchived` there is no `comparison` and the call does not count as a comparison.

`ap gain --observed` counts completed comparisons in `compared`, accepted candidates in `selected` and the total difference from their corresponding standard digests in `bytes_avoided`. Plain `--mod` calls do not contribute to these three fields. Each comparison records one event without the literal values. The archive still holds original text. Keep sensitive values out of arguments and public logs.

### Reproduce the exact bytes on Windows

The v3.0.0 Windows download produced the following results on the same machine. The filter selected the shorter candidate when asked to keep `503 == 200`. Requiring `Compiling` returned the standard digest on both shells.

| Path | Input | Standard | Candidate |
|---|---:|---:|---:|
| Built-in demo, cmd.exe or PowerShell 7.6.9 native pipe | 2,641 B | 762 B | 655 B |
| Windows PowerShell 5.1 native pipe in this test | 2,711 B | 762 B | 658 B |

The 5.1 pipe added a three-byte UTF-8 BOM and converted 67 line endings to CRLF. The received text is what gets archived. Exact behavior can depend on shell encoding settings. To preserve the original sample, run the following from the unpacked directory in either PowerShell version.

```powershell
.\ap.exe demo
cmd.exe /d /c ".\ap.exe demo --sample | .\ap.exe sieve pipe --compare builtin:cargo-pytest-sieve"
```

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

## Preview an edit and hand it off

Use a build from this branch for both the CLI and the MCP server. The published v3.0.0 lacks these options. Check that `ap_edit` advertises `preview` before trying it. **Never put `dry_run: true` beside top-level edits.** Older servers can ignore it and write the file.

In a disposable project, create `报价.py` with this content. Use UTF-8 or UTF-16 with a BOM.

```python
# 商品报价
price = 4800
# 已复核
```

Save the following UTF-8 JSON as `change.json` in the same directory.

```json
[{"op":"replace","path":"报价.py","old":"4800","new":"4900"}]
```

```sh
ap splice apply --spec change.json --dry-run --json
```

Expect `files_updated: 0` and `first_changed_line: 2`. Check the proposed encoding, BOM, line endings and byte counts in `files`. Preview stages the edit and checks syntax without writing targets, saving undo files or running tests. Normal local call statistics still apply. To make the change, review the request, then rerun without `--dry-run`. The apply step reads the current file again.

For MCP, send this **entire argument object** to `ap_edit`. Older builds have no top-level changes to execute.

```json
{"preview":{"edits":[{"path":"报价.py","old":"4800","new":"4900"}]}}
```

To apply after review, send just the inner object as a separate call. A real run of the DSH client plugin read the file, previewed the edit, applied it and read it again. With UTF-8 BOM and mixed CRLF/LF only the requested digit changed. In an isolated journal `ap gain --observed --json` showed two `ap_read` calls, two `ap_edit` calls and one successful preview included in those four calls. This checks the tool path without a model.

**Encoding limits.** UTF-8 with or without a BOM and UTF-16LE/BE with a BOM retain their encoding. Mixed LF/CRLF separators stay in their original positions. A change in newline count or final newline on a mixed file stops the transaction. If the bytes fail UTF-8 decoding, check for a legacy encoding such as GBK and convert a copy explicitly. Reading a file is insufficient evidence that it can be safely rewritten. There is no general encoding detector.

**Switch clients.** Pack the current state after checking the file. At the next session, select one target such as `pi`, `codex` or `antigravity`.

```sh
ap relay pack --watch 报价.py
ap relay resume --to pi --watch 报价.py --json
```

Both commands require the same workspace-relative path. Changing even one line ending blocks a watched resume with a nonzero exit and no snippet. Read and verify the current file before repacking. A match covers one file, up to 16 MiB, at the instant of the check. It does not lock the workspace, execute the suggested checks or start an agent. Review the local handoff before sharing it.

## Inspect actual use

`ap gain --observed --since-hours 24 --json` reads the local ledger tail only, at most 32 MiB and 250,000 events, filtered by record time. It never backfills origin labels or converts bytes into revenue or retries. The original `ap gain` estimates are available separately.

| Variable | Explicit labels |
|---|---|
| AP_HARNESS | codex, pi, antigravity, dsh, claude-code, opencode, terminal |
| AP_MODEL_FAMILY | gpt, gemini, claude, deepseek, local |

Use `AP_HARNESS=pi` for Pi and `AP_HARNESS=dsh` for [DeepSeek Harness](PLAYBOOK.md#deepseek-harness). Set `AP_MODEL_FAMILY=deepseek` when that family is in use. The `dsh` label requires a source build on this branch. v3.0.0 groups it under `unattributed`. [Verify the call in the client](PLAYBOOK.md#check-the-connection).

Set these in the appropriate launcher's child environment. Unknown or missing values are unattributed. The caller supplies these labels. They establish neither harness connectivity nor model quality. Only recorded exec and sieve events contribute to `rows`. Legacy zero-byte sieve placeholders are excluded. The nonzero field counts recorded unsuccessful calls, which can include failing tests. mod_applied counts calls that returned a transformed result. Output bytes cover the digest and archive footer, excluding JSON wrapping. To roll back, omit --mod, --compare, --keep and the labels. Installed rule files remain inactive without selection.

The separate `mcp` table groups recorded top-level ap tool calls by harness, model family and tool. `calls` includes failures and previews. `failed` counts failures and `previews` counts successful direct `ap_edit` previews. `elapsed_ms` sums server processing time and `returned_bytes` sums response text bytes. An `ap_call` dispatch counts once under its outer name. Do not add this table to `rows`. To isolate a task, point its MCP server and reporting CLI at the same fresh `AP_HOME` outside the repository. Measure task time, acceptance and other host tools separately.

## Where did the time go?

Build from this branch for `timings`. Start in a scratch directory. For a real project replace `ap --version` with its test command.

```sh
ap sieve run -- ap --version
ap gain --observed --since-hours 1 --json
```

Find `sieve run` in `timings`. Check `calls` before reading p50 or p95. A single call has identical percentiles. `slow` counts calls taking at least 30 seconds. `slow_nonzero` counts unsuccessful calls in that subset, including failed tests.

For runs with phase data, `breakdown.capture_ms` totals time launching the command and collecting its output. `processing_ms` totals the remaining time through digest creation, including setup and archiving. Compare those two totals over `breakdown.calls`. If capture dominates, start with the command. If processing dominates, try the same non-sensitive output through `ap sieve pipe` and check archive time separately.

Older records may contribute timings without contributing bytes or a breakdown. A plain `sieve` row means the original action is unknown. A tool name such as `ap_read` measures server work only. Never add these counts to `mcp` or `rows`. [Set client labels](PLAYBOOK.md#label-calls-by-client) for future calls. Unlabelled history stays `unattributed`.

## Maintainer checks

```sh
cargo test --test agent_replay
cargo test --bin ap pi_accelerator_adversarial_metamorphic_and_live_ap_cli_suite
```

The second check needs Node.js. Use a hyphenated temporary directory to exercise the Pi adapter on cat, head, tail and sed paths. Existing Pi extensions keep their previous template until you update them.

## Other installation options

To verify v3.0.0, start with the [published downloads and checksums](https://github.com/xgbtxy/ap/releases/tag/v3.0.0). Package managers may lag. Confirm with `ap --version`.

- Windows Scoop users can run `scoop bucket add xgbtxy-ap https://github.com/xgbtxy/ap` followed by `scoop install xgbtxy-ap/ap`.
- With Homebrew on macOS or Linux, run `brew tap xgbtxy/ap` followed by `brew install ap`.
- For Antigravity, review configuration changes in the [PowerShell installer](../plugin/install.ps1) or [shell installer](../plugin/install.sh) before running it.
