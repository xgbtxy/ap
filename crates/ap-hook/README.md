# `ap-hook` — Engine-vs-Policy Loader, Swarm File-Lease Guard, CaMeL IPI/BiDi Scanner & Error Classifier

A lightweight, cross-platform Rust crate and CLI enforcing:
1. Strict separation between **generic public hook Engine logic** and **user-local runtime Policy** (`schema_version: 1`).
2. **Intra-swarm same-file collision leases** (`leases_<root8>.json`) with atomic lockfile coordination, TTL expiration, stale-lock recovery, policy-driven path exemptions, and clean `Stop` release.
3. **Sub-millisecond, zero-regex CaMeL IPI & BiDi Trojan Source (`CVE-2021-42574`) detection** (`--scan-ipi`), catching Unicode BiDi overrides, invisible Unicode Tag smuggling (`U+E0000..=U+E007F`), excessive zero-width smuggling (Emoji ZWJ safe), role-delimiter spoofs, instruction overrides, exfil lures, and tool-hijack directives.
4. **Deterministic 16-class `PostToolUse` error taxonomy & benign search exit-1 filter** (`--classify-error`), plus **safe shell command normalizers** (`--heal-command`: quoting-proof `pwsh_python_c_b64` RFC 4648 Base64 exec rewrite for nested-quote/multiline `python -c`, `python -X utf8 -c`, loopback `curl --noproxy '*'`).

## Key Guarantees

- **Zero Localisms in Code**: All workspace rosters, restricted path patterns, content indicators, extra sieve prefixes, and telemetry rotation budgets are loaded externally from JSON at runtime.
- **Fail-Open Runtime / Fail-Closed Validator**:
  - Runtime policy loading (`load_policy_from_path_fail_open`) falls back cleanly to safe in-memory defaults when a policy file is absent or malformed.
  - `--validate-policy [path]` performs strict schema validation (`schema_version: 1`, range checks) and exits `0` on valid config or `2` on invalid/missing config.
- **Zero-Collision Swarm File Leases**:
  - Concurrent sub-workers editing the same normalized path under a shared swarm root (`rootConversationId != conv_id`) are blocked with exit code `2` and peer attribution (`holder_label`, `age_secs`), while the owning worker refreshes freely and releases all leases atomically on `Stop`.
- **Zero-Regex Security & Classification Primitives**:
  - Bounded 32 KiB char-boundary-safe CaMeL IPI + BiDi Trojan Source scanning runs in `<0.05 ms` with zero backtracking risk (`--strict` returns exit `2` for CI gates; default exits `0` with CaMeL quarantine advisory for fail-open PostToolUse hooks).
  - Quote-aware shell pipeline parsing prevents empty `rg`/`grep`/`findstr`/`Select-String` exit-1 results from inflating error telemetry while classifying genuine failures into 16 deterministic classes (`hook_denied`, `timeout`, `rate_limit_quota`, `import`, `json_parse`, `quoting`, `patch`, `git_conflict`, `auth_401_403`, `network_tls`, `permission`, `file_not_found`, `oom`, `syntax`, `exit_nonzero`, `other`).
- **Zero Sibling Dependencies**: Uses only `serde`, `serde_json`, and `sha2` from the workspace lockfile.

## Usage

```bash
# Validate a policy file strictly (exit 0 = valid, exit 2 = invalid/missing)
ap-hook --validate-policy examples/policy.example.json

# Inspect effective compiled runtime policy (fail-open)
ap-hook --policy examples/policy.example.json --print-effective

# Acquire / check a per-file swarm write lease (exit 0 = allowed, exit 2 = collision denied)
ap-hook --lease-acquire --state-dir /tmp/hook-state --root swarm-1 --cid worker-a --agent eng-a --path src/lib.rs

# List active non-expired leases for a swarm root
ap-hook --lease-list --state-dir /tmp/hook-state --root swarm-1

# Release all leases held by a finishing worker on Stop
ap-hook --lease-release --state-dir /tmp/hook-state --root swarm-1 --cid worker-a

# Scan untrusted tool output or a file for BiDi Trojan Source / Indirect Prompt Injection
ap-hook --scan-ipi --tool read_file --file untrusted.txt --strict

# Classify PostToolUse failure text into 16 deterministic err_class buckets
ap-hook --classify-error --tool run_command --text "HTTP/2 429 Too Many Requests"

# Normalize bare `python -c` or loopback `curl http://127.0.0.1...` commands
ap-hook --heal-command --cmd "curl -s http://127.0.0.1:8080/health"
```

See [`examples/policy.example.json`](../../examples/policy.example.json) for the canonical `schema_version: 1` reference policy template.

## v2.97.0 shields

| Capability | CLI | Policy (`hooks.*`) |
|---|---|---|
| Pre-edit WAL undo (50 circular slots, text <= 512 KiB, skips binary and secret-named files) | `ap-hook --wal-snapshot` (PreToolUse JSON on stdin), `ap-hook wal-list`, `ap-hook wal-restore <id>`, `--wal-dir <dir>` / `AP_HOOK_WAL_DIR` | `wal_dir` |
| Zero-token meter (`injectSteps[].systemMessage.metadata.user_markdown`, empty `systemMessage` unless `--alert`) | `ap-hook --pre-invocation --turn N --calls M --denies D [--alert TEXT]` | - |
| Non-looping Stop guard (only when `terminationReason == NO_TOOL_CALL`, `fullyIdle`, not `continuationActive`; default OFF) | `ap-hook --stop-gate [--workspace DIR]` (Stop JSON on stdin) | `handoff_max_chars`, `handoff_path`, `blocked_stop_phrases` |

## v2.108.0 zero-turn diagnostics & quoting healer

| Capability | CLI | Details |
|---|---|---|
| Read-cap zero-subprocess structural outline (12 languages, `<= 1.5 MiB`) | `ap-hook --diagnose-read-cap --file <path> --cap-line <N> [--policy <path>]` | Emits sampled post-cap symbol lines (`[ap-hook read-cap outline]`) |
| Missing-path bounded sibling/subdir recovery (`<= 250` entries, no symlink traversal) | `ap-hook --diagnose-path --file <path> [--policy <path>]` | Top-3 closest existing paths (`[ap-hook path-heal]`), policy-isolated |
| Fuzzy edit-target sliding window (`cargo fmt` reflow + `&amp;` entity normalization) | `ap-hook --diagnose-edit --file <path> [--text <target>] [--policy <path>]` | Closest actual lines (`[ap-hook edit-heal]`) |
| PowerShell single-quote `'...'`, `;` compound chains & `ap sieve run --` healer | `ap-hook --heal-command --cmd <str>` | Idempotent Base64 UTF-8 exec + `cd`/`$env:` prefix chains |

Example policy: `{"schema_version":1,"hooks":{"handoff_max_chars":1750,"blocked_stop_phrases":["todo later"]}}`.
