# `ap-offload` — Elastic Compute Spillover, Air-Gap Guard, Secret Scrubber & Strict JSON Schema Validation

Zero-dependency Python 3.10+ portable toolkit in `xgbtxy/ap` (`toolkits/offload/`).

## Motivation

Multi-agent workstations frequently exhaust primary model quotas during bulk triage, structured extraction, or batch verification. `ap-offload` provides a single deterministic CLI and validation kernel to route structured prompt workloads across heterogeneous spillover backends without sacrificing OS isolation, secret hygiene, or output contract rigor:

1. **Fail-Closed Air-Gap, Path-Traversal & Denylist Guard**: Validates `cwd`, `prompt`, `prompt_file`, `schema_path`, and `receipt_path` **before** any filesystem read or subprocess spawn — rejecting restricted prefixes (including Win32 `\\?\` / `\\.\` device prefixes), `..` / percent-encoded path traversal, control/NUL bytes, policy-denied markers, and live-managed `config.json` references with `exit 2` and `zone0_touched: false`.
2. **Linear-Time Secret Scrubber (`scrub_secrets`)**: Idempotent, ReDoS-safe redaction for PEM private key blocks, HTTP `Bearer` credentials, generic `sk-...` / `sk_live_...` / `sk_test_...` API keys, GitHub tokens (`ghp_` / `gho_` / `ghu_` / `ghs_` / `ghr_` / `github_pat_`), AWS access key IDs (`AKIA` / `ASIA`), and `0x`-prefixed 64-hex private keys (while leaving 40-hex addresses intact).
3. **OS Process Caging (`ap-winjob` / `win-job-run`)**: Wraps subprocess backends with `--memory-limit-mb`, `--timeout-sec`, `--cwd`, `--no-reparse-cwd`, `--sanitize-env`, optional `--scrub-secrets`, and `--json-receipt`, returning structured sandbox telemetry alongside the payload.
4. **3 Pluggable Backends**:
   - `pi-clean`: Isolated local CLI worker (`PI_ZONE=clean`, lean tool profile, 0% primary host quota).
   - `grant-api`: OpenAI-compatible HTTP JSON POST reading exclusively from `AGENT_OS_GRANT_API_URL`, `AGENT_OS_GRANT_API_KEY`, and `AGENT_OS_GRANT_API_MODEL` (zero hardcoded credentials; structured actionable error when unset).
   - `agy-cli`: Headless non-interactive `--print` wrapper with native `--json-schema` pass-through.
5. **Strict Depth-Bounded JSON Schema Validation**: Parses direct or Markdown-fenced JSON output in `O(L)` linear time (bounded payload size, zero regex backtracking) and validates required fields, primitive/composite types (`object`, `array`, `string`, `number`, `integer`, `boolean`, `null`), `additionalProperties`, `enum`, `items`, and bounds with recursion-depth and error-count caps into one compact deterministic envelope.

## Engine-vs-Policy Design

All site-specific restricted drive/directory prefixes, confidential project tokens, and binary paths are externalized into a local `AirGapPolicy` JSON file (e.g., `~/.config/agent-os/policy.json`) instead of being hardcoded in the engine.

## Deterministic Output Envelope

```json
{
  "ok": true,
  "version": "1.1.0",
  "backend": "pi-clean",
  "dry_run": true,
  "elapsed_ms": 18,
  "schema_valid": true,
  "schema_errors": [],
  "sandbox_receipt": {
    "sandbox_bin": "win-job-run",
    "caged": true,
    "memory_limit_mb": 1024,
    "timeout_sec": 180,
    "no_reparse_cwd": true,
    "scrub_secrets": false,
    "json_receipt": true
  },
  "zone0_touched": false,
  "output": {}
}
```

## Quickstart & Tests

```bash
# Run the full zero-dependency unit test suite (without bytecode leakage)
python -X utf8 -B -m unittest discover -s . -v

# Validate a JSON payload against a JSON Schema file
python -X utf8 -B offload_schema.py validate --schema sample_schema.json --input output.json

# Check air-gap / path-traversal / denylist guard fail-closed (exit 0 allowed, exit 2 blocked)
python -X utf8 -B offload_schema.py guard --cwd /workspace/app --prompt "Summarize build status"

# Scrub API keys, Bearer tokens, PEM blocks, and 0x 64-hex private keys
python -X utf8 -B offload_schema.py scrub --text "Authorization: Bearer example-token-123456"

# Preview a caged backend invocation plan (dry-run, optional --scrub-secrets)
python -X utf8 -B offload_schema.py plan --backend pi-clean --cwd /workspace/app --prompt "Check health" --scrub-secrets
```
