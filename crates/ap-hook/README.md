# `ap-hook` — Engine-vs-Policy Loader, Validator & Intra-Swarm File-Lease Guard

A lightweight, cross-platform Rust crate and CLI enforcing:
1. Strict separation between **generic public hook Engine logic** and **user-local runtime Policy** (`schema_version: 1`).
2. **Intra-swarm same-file collision leases** (`leases_<root8>.json`) with atomic lockfile coordination, TTL expiration, stale-lock recovery, policy-driven path exemptions, and clean `Stop` release.

## Key Guarantees

- **Zero Localisms in Code**: All workspace rosters, restricted path patterns, content indicators, extra sieve prefixes, and telemetry rotation budgets are loaded externally from JSON at runtime.
- **Fail-Open Runtime / Fail-Closed Validator**:
  - Runtime policy loading (`load_policy_from_path_fail_open`) falls back cleanly to safe in-memory defaults when a policy file is absent or malformed.
  - `--validate-policy [path]` performs strict schema validation (`schema_version: 1`, range checks) and exits `0` on valid config or `2` on invalid/missing config.
- **Zero-Collision Swarm File Leases**:
  - Concurrent sub-workers editing the same normalized path under a shared swarm root (`rootConversationId != conv_id`) are blocked with exit code `2` and peer attribution (`holder_label`, `age_secs`), while the owning worker refreshes freely and releases all leases atomically on `Stop`.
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
```

See [`examples/policy.example.json`](../../examples/policy.example.json) for the canonical `schema_version: 1` reference policy template.
