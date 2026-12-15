# `ap` v3.1.0 System Architecture

[English](./ARCHITECTURE.md) · [简体中文](./ARCHITECTURE.zh-CN.md) · [Process-RSI Spec](./PROCESS_RSI_SPEC.md) · [Windows process RSI](./DESIGN.md) · [R&D Handbook](./HANDBOOK.md) · [Benchmarks](./BENCHMARKS.md)

---

## 1. Three-Layer Process-RSI Kernel Synthesis

`ap` separates durable physical primitives from fast-moving CLI hosts, tools, and model families:

```text
+-----------------------------------------------------------------------------+
| Layer 3 · Tool Mods & Model Packs (`mods/tools/*`, `mods/packs/*`)          |
|   - Tool Mods: 10 categories (cli, browser, database, office, build, ...)   |
|     & 5 modes (filter, sieve, wrapper, bridge, mcp)                         |
|   - Model Packs: context budget, strict JSON Schema & MCP/reasoning presets |
|     (`gpt-6-3`, `gemini-4`, `deepseek`)                                     |
+-----------------------------------------------------------------------------+
| Layer 2 · Upgrade-Safe Harness Mods (`mods/harnesses/*`)                    |
|   - External hooks, extensions & `.ap/RELAY.md` bridges that survive        |
|     upstream CLI updates (`codex`, `antigravity`, `pi`, `claude-code`,      |
|     `opencode`)                                                             |
+-----------------------------------------------------------------------------+
| Layer 1 · Universal Pure-Rust Kernel (`ap` / `ap.exe` single binary)        |
|   - Front-door CLI (`init`, `relay`, `gain`, `atlas`, `undo`, `exec`,       |
|     `mine`, `mod`) + `read`, `ls`, `diff`, `search`, `query`, `scan`, `mcp` |
|   - 7 isolated `crates/ap-*` + standalone `ap-winjob` & `ap-hook`           |
+-----------------------------------------------------------------------------+
```

See [Windows process RSI](./DESIGN.md) for the product direction and a runnable example. The [earlier handbook](./HANDBOOK.md) documents the original engineering rationale.

---

## 2. Seven Physically Isolated Primitive Crates (`0` Sibling Coupling)

All seven workspace primitive crates under `crates/` compile independently with **zero sibling `ap-*` dependencies** (enforced by `test_crate_physical_isolation_and_frontmatter_budget` in `tests/integration_primitives.rs`) and keep `skills/<name>/SKILL.md` frontmatter strictly `< 85` tokens per folder:

| Crate | Responsibility | Key Mechanisms |
| :--- | :--- | :--- |
| **`crates/ap-atlas`** | Structural orientation & static security/CBOM | Personalized PageRank map, 10-language AST (`Py`/`TS`/`JS`/`Go`/`Rust`/`C`/`C++20`/`Solidity` via Tree-sitter + native `Vyper` & `Move`), `deps`/`impact`/`trace`/`history`/`locate`/`surface`, 28-rule `ap scan`, CycloneDX 1.6 PQC CBOM, SARIF 2.1.0, `--compliance-report`, `--cra-pack` |
| **`crates/ap-splice`** | Deterministic AST editing & search | Hashline (`L:HH\|`) & 4-tier patch `apply`, Tree-sitter `rename`/`rewrite`, `--ast` structural search, UTF-8/16 BOM & mode preservation, `< 5ms` `PostToolUse` syntax check |
| **`crates/ap-probe`** | Live runtime, network, browser & Win32 QA | Ephemeral-port `smoke`, headless Edge/Chrome dual-viewport `ui` & live `cdp`, `http` AuthZ/CORS/race/HAR, RFC 6455 `ws`, `tls`/`tcp`/`listen`/`ports`/`ps`/`fs`, Win32 `win`, AST `mutate` & `fuzz` |
| **`crates/ap-sieve`** | Lossless log compression & spill isolation | Compiler/test diagnostic extraction, bounded error-storm windowing, FTS5 spill `search`/`peek` |
| **`crates/ap-guard`** | Verification gates & supply-chain/audit integrity | 6-gate `verify --deep`, `sec`, `ai-surface`, `diff`, `pack`, `3x` retry loop-breaker, BLAKE3 hash-chained `audit.chain.jsonl` |
| **`crates/ap-recall`** | Sub-millisecond associative rule memory | Bundled SQLite FTS5 + co-read transition graph (`< 1ms` warm), Laplace utility feedback, negative-slot guarantee |
| **`crates/ap-baton`** | Compaction-proof handoff & exploration graph | Structured investigation graph (`observe`/`hypothesis`/`revise`/`promote`), orthogonal `frontier`, atomic `claim` leases, CJK+BM25 `dedup` |

---

## 3. Standalone OS & Hook Crates (`ap-winjob` + `ap-hook`)

Also isolated with zero sibling `ap-*` crate dependencies:

- **`crates/ap-winjob`** ([README](../crates/ap-winjob/README.md)): Pure `kernel32` + `advapi32` Win32 Job Object supervisor (`0` external crates). Uses `CREATE_SUSPENDED` -> Job Object assignment (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) -> `ResumeThread`, pre-spawn NTFS reparse/symlink blocking (`--no-reparse-cwd`), injection/secret env scrubbing (`--clean-env`), `--no-net` proxy blackhole, `--restricted-token`, `--low-integrity`, `--ui-restrictions`, `--max-processes`, `--max-output-bytes`, `150ms` orphan-pipe drain (`--pipe-grace-ms`), and compact JSON receipts.
- **`crates/ap-hook`** ([README](../crates/ap-hook/README.md)): Engine-vs-Policy `schema_version: 1` runtime hook loader, intra-swarm atomic file-lease guard (`exit 2` on peer collision), `<0.05ms` zero-regex CaMeL IPI & BiDi Trojan Source (`CVE-2021-42574`) scanner, deterministic 16-class `PostToolUse` error classifier, PowerShell/Python command healer, 50-slot circular WAL undo (`--wal-snapshot`), and sub-4ms zero-subprocess diagnostics (`--diagnose-read-cap`, `--diagnose-path`, `--diagnose-edit`).

---

## 4. `ap mcp` Server & Token-Budget Profiles (39 Typed Tools)

`ap mcp` implements stdio JSON-RPC (`2025-11-25` / `2025-06-18`) exposing **39 strongly-typed `outputSchema` tools** (and `ap_discover` / `ap_call` meta-tools):

| Profile (`--profile` / `AP_MCP_PROFILE`) | Exposed Tools | Intended Use |
| :--- | :--- | :--- |
| **`full`** (default) | All 39 `ap_*` tools | Full catalog when schema budget is unrestricted |
| **`core`** | 9 core tools (`ap_orient`, `ap_read`, `ap_search`, `ap_edit`, `ap_verify`, `ap_smoke`, `ap_exec`, `ap_sieve`, `ap_run_batch`) + `ap_discover` & `ap_call` (`11` total) | Everyday default with on-demand specialist discovery |
| **`scoped`** *(aliases: `slim`, `subagent`)* | 6 alphabetically sorted tools (`ap_edit`, `ap_exec`, `ap_orient`, `ap_read`, `ap_search`, `ap_verify`) | Prompt-cache-pinned subagent coding loop |
| **`audit`** *(alias: `security`)* | 6 alphabetically sorted tools (`ap_audit`, `ap_orient`, `ap_read`, `ap_search`, `ap_sieve`, `ap_trace`) | Prompt-cache-pinned security & smart-contract audit |
| **`deferred`** *(aliases: `minimal`, `lazy`)* | 2 meta-tools (`ap_discover`, `ap_call`) | Minimal upfront schema tax (`ap mcp --list-tools --json` reports exact `schema_bytes` & `prefix_sha256`) |

Custom exact subsets can also be pinned via `--tools <csv>` or `AP_MCP_TOOLS`.

---

## 5. `ap scan` Security, PQC CBOM & EU CRA Subsystem

Built into the same single binary (zero LLM tokens, 100% offline):
- **28 Built-in Zero-FP Rules**: `14` CWE rules (`C`/`Rust`/`Go`/`TS-JS`/`Python`) + `7` MCP context-gated guardrails (`AP-MCP-001..007`) + `4` Agent-Exploit guardrails (`AP-AGENT-EXPLOIT-001..004`) + `3` Counter-BLA / Indirect Prompt-Injection rules (`AP-AGENT-POISON-001..003`), plus `GUARD-REGRESSION` on Git diffs.
- **10-Language PQC CBOM (`--pqc` / `--cbom`)**: Emits CycloneDX 1.6 CBOM (`broken`, `quantum-vulnerable`, `grover-safe`, `pqc-ready` including ML-KEM/ML-DSA/SLH-DSA) + readiness grade (`A`–`F`).
- **Compliance & EU CRA Evidence (`--compliance-report`, `--cra-pack <DIR>`)**: Offline SOC 2 Type II + CISA CNSA 2.0 + OWASP MCP reports and 7-file EU CRA bundles (unified BSI TR-03183-2 CycloneDX 1.6 SBOM+CBOM, ENISA Art. 14 24h/72h templates, BLAKE3 `audit.chain.jsonl`, and `MANIFEST.sha256`). See [Security Scanner Spec](./SECURITY_SCANNER.md).
