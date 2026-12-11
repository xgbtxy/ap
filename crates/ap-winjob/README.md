# `ap-winjob` — Zero-Race Win32 Job Object Sandbox & Process-Tree Runner

A zero-dependency Rust executable (`0` external crates, pure `kernel32` + `advapi32` Win32 FFI) that supervises child process trees on Windows using native Win32 Job Objects and fail-closed sandbox guards.

## Key Guarantees

- **Zero Spawn-to-Assign Race**: Launches the child with `CREATE_SUSPENDED`, attaches it to an unnamed Job Object configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` (no breakaway), and only then calls `ResumeThread`.
- **Pre-Spawn Reparse-Point Guard (`--no-reparse-cwd`, `--check-dir <path>`)**: Walks every path component of CWD (and any additional `--check-dir` paths) via `GetFileAttributesW` checking `FILE_ATTRIBUTE_REPARSE_POINT` (`0x0400`) without calling `canonicalize`. Fails closed (`exit 126`) before spawning if any NTFS junction, symlink, or inaccessible component is detected.
- **Injection & Secret Env Scrubbing (`--clean-env`, `--keep-env <KEY>`)**: Ephemerally scrubs 14 injection and credential variables (`NODE_OPTIONS`, `ELECTRON_RUN_AS_NODE`, `PYTHONSTARTUP`, `PYTHONPATH`, `LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, `GH_TOKEN`, `GITHUB_TOKEN`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`, `DEEPSEEK_API_KEY`) from the child environment unless explicitly whitelisted by `--keep-env`, counting `scrubbed_env_count`.
- **Fail-Closed Offline Proxy Blackhole (`--no-net`, `--allow-loopback`, `--no-loopback`)**: Without requiring elevated WFP admin, injects RFC 863 discard-port proxy blackhole env vars (`HTTP_PROXY=http://127.0.0.1:9`, `HTTPS_PROXY=http://127.0.0.1:9`, `ALL_PROXY=socks5://127.0.0.1:9`, overwriting any inherited `http_proxy`/`https_proxy`/`all_proxy`) plus offline tool flags (`AGENT_OS_NO_NET=1`, `PIP_NO_INDEX=1`, `NPM_CONFIG_OFFLINE=true`, `CARGO_NET_OFFLINE=true`). Loopback is allowed by default (`NO_PROXY=127.0.0.1,localhost`, or explicit `--allow-loopback`), or fully blackholed with `--no-net --no-loopback` (`NO_PROXY=""`).
- **Atomic Process-Tree Timeout Reaping (`--timeout-sec <N>` / `--timeout <N>`)**: Uses `WaitForSingleObject(hProcess, N*1000)` + immediate `TerminateJobObject(hJob, 124)` on timeout — killing every nested child and grandchild atomically with exit code `124` and `0` orphans.
- **Kernel Resource Cage**:
  - `--memory-limit-mb <N>`: Hard Win32 `JOB_OBJECT_LIMIT_JOB_MEMORY` RAM ceiling across the entire process tree.
  - `--cpu-rate <1..100>`: Hard Win32 `JobObjectCpuRateControlInformation` CPU percentage cap (`ENABLE | HARD_CAP`).
- **Restricted Token (`--restricted-token`)**: Opens the current process token, calls `CreateRestrictedToken(DISABLE_MAX_PRIVILEGE)` and spawns the child with `CreateProcessAsUserW` — still `CREATE_SUSPENDED` -> Job assignment -> `ResumeThread`, so there is no race window. Works for non-elevated users; any token failure is fail-closed (no fallback to an unrestricted spawn).
- **Low Mandatory Integrity Control (`--low-integrity`)**: Lowers the child primary token to Windows Low Mandatory Level (`S-1-16-4096`) via `DuplicateTokenEx` / `ConvertStringSidToSidW` / `SetTokenInformation(TokenIntegrityLevel)` + `CreateProcessAsUserW` (combinable with `--restricted-token`), kernel-blocking writes to Medium/High Integrity files, directories, and registry keys without requiring admin privileges. Fail-closed on any Win32 token error.
- **UI Restrictions (`--ui-restrictions`)**: Applies `JobObjectBasicUIRestrictions` with `DESKTOP | READCLIPBOARD | WRITECLIPBOARD | SYSTEMPARAMETERS | EXITWINDOWS | GLOBALATOMS | HANDLES`, so caged tools cannot touch the clipboard, other desktop windows, global atoms, foreign USER handles, or shut down Windows.
- **Fork-Bomb Ceiling (`--max-processes <N>`)**: Sets `JOB_OBJECT_LIMIT_ACTIVE_PROCESS` (`ActiveProcessLimit = N`, root counts as 1) so a runaway process tree cannot exceed N live processes.
- **Output-Bomb DoS Cage (`--max-output-bytes <N>`)**: Caps captured or forwarded `stdout` and `stderr` independently at `N` bytes per stream using concurrently drained pipes so noisy children never deadlock on a full Win32 pipe buffer, while recording `stdout_bytes`, `stderr_bytes`, and `output_truncated`.
- **Orphan-Pipe Anti-Hang (`--pipe-grace-ms <ms>`, default `150`)**: After the root process exits, waits at most `<ms>` for stdout/stderr readers to hit EOF and for descendants to finish; if a detached descendant still holds inherited pipe write-ends, the Job tree is terminated and any reader blocked on an escaped holder is cancelled (`CancelIoEx`) after draining already-buffered bytes, so commands return in well under 400ms instead of hanging until the orphan exits. `0` = immediate cut on root exit. Receipts add `pipe_grace_ms` and `pipe_cut`.
- **Anti-Lag Scheduling & EcoQoS (`--priority <idle|below-normal|normal>`, `--eco-qos`)**: Applies job-wide `JOB_OBJECT_LIMIT_PRIORITY_CLASS` across the entire process tree (preventing background builds/tests from starving interactive desktop responsiveness) and optionally enables fail-soft Windows 10/11 Efficiency Mode via `SetProcessInformation(ProcessPowerThrottling)` before `ResumeThread`.
- **Compact JSON Receipts (`--json-receipt <path-or-stderr>`)**: Queries `QueryInformationJobObject(JobObjectExtendedLimitInformation)` (`PeakJobMemoryUsed`) before closing the job handle and emits a single-line JSON receipt:
  `{"version","exit_code","elapsed_ms","timed_out","peak_memory_mb","reparse_blocked","scrubbed_env_count","job_terminated","restricted_token","ui_restrictions","max_processes","no_net","no_loopback","priority","eco_qos","low_integrity","max_output_bytes","stdout_bytes","stderr_bytes","output_truncated"}` (append-only, backwards-compatible).

## Usage

```text
ap-winjob [--timeout-sec <sec>] [--memory-limit-mb <N>] [--cpu-rate <1..100>] [--cwd <dir>] [--no-reparse-cwd] [--check-dir <dir>] [--clean-env] [--keep-env <KEY>] [--sanitize-env] [--restricted-token] [--low-integrity] [--ui-restrictions] [--max-processes <N>] [--max-output-bytes <N>] [--pipe-grace-ms <ms>] [--priority <idle|below-normal|normal>] [--eco-qos] [--no-net] [--allow-loopback|--no-loopback] [--json] [--json-receipt <path|stderr>] -- <cmd> [args...]
ap-winjob --version
```

### Example

```bash
ap-winjob --timeout-sec 30 --memory-limit-mb 512 --cpu-rate 50 --priority below-normal --eco-qos --no-reparse-cwd --clean-env --keep-env PYTHONPATH --restricted-token --low-integrity --ui-restrictions --max-processes 32 --max-output-bytes 65536 --no-net --json-receipt stderr -- cmd.exe /c echo ok
```

## Cross-OS Workspace Compatibility

On non-Windows targets, `ap-winjob` compiles cleanly with a lightweight platform stub returning exit code `2` so multi-OS Cargo workspaces pass `cargo clippy --workspace` and `cargo test --workspace` without target-specific exclusions.
