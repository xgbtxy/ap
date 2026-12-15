# Changelog

## v3.1.0

- **Pick up a failing test.** Run an approved test with `ap check`, inspect the last result with `ap check last` and read the original bytes with `--raw`. A recorded pass never verifies the current change.
- **Locate the code.** Use `ap orient . --task NAME` or pass a task to `ap_orient` to find relevant code, tests and suggested arguments. With a fresh Python unittest record, `--failure 1` finds the first failure without starting another test. Check the suggested target before executing it.
- **Use the right environment.** Pass literal arguments and input through `ap_exec`. On Windows, check Python module availability and use `ap compat` to test how PowerShell writes JSON.
- **Upgrade.** Replace the executable and restart your MCP client to discover the updated tools. Test output may contain private data. Review the [local retention and verification rules](docs/CHECK.md) before recording a run.

## v3.0.1

- **Keep the failure reason.** On recognized Rust panics, `sieve` keeps the source location with its adjacent reason. The Cargo/pytest comparison falls back if a shorter candidate drops that evidence. `ap demo` now compares equally sized views of the sample.
- **See where the time went.** `ap gain --observed` shows call timing percentiles and separates command capture from the remaining processing on new `sieve run` records. Valid single-stream output reuses its buffer.
- **Check the connection.** `ap doctor` recognizes manually registered MCP servers. Fixed resources now have an empty template list, so clients can enumerate them without a method error.
- **Review edits before applying them.** `ap_edit` supports an explicit `preview` request. File edits preserve mixed line endings and UTF-8 BOMs. `ap relay pack --watch` and `ap relay resume --watch` can flag changes to a watched file during handoff.
- **Read spreadsheets.** `ap read` decodes numeric character references in XLSX text.
- Replace the executable and restart the MCP client. Check `ap --version` and [verify the active build](docs/REPLAY.md#check-the-active-build) before using preview requests.

## v3.0.0

- First stable release of the process RSI workflow. Run `ap demo` offline, inspect the HTML report or pipe the built-in fixture from `ap demo --sample` to your own checks.
- Compare a local tool rule with the standard digest on one command or stream using `ap sieve run|pipe --compare NAME`. Require literal evidence with repeatable `--keep TEXT`. Unchanged, larger or rejected candidates leave the default digest intact.
- Measure comparisons, selections and additional bytes avoided by harness and model family in `ap gain --observed`. Existing statistics remain readable. No new runtime dependencies.
- Includes Windows PowerShell UTF-8 file reads, installation and PATH diagnostics, pytest totals, source-line detail deduplication and Rust panic context fixes since the Windows preview.
- Keep existing CLI usage. Try the [replay guide](docs/REPLAY.md) before changing any host configuration.

## v3.0.0-rc.1
- feat(v3,process-rsi): introduce the 3-layer Open Process-RSI Kernel (`ap init`, `ap relay`, `ap gain`, `ap atlas`, `ap undo`, `ap exec`, `ap mine`, `ap mod`) while preserving all specialist and compatibility commands.
- feat(relay): add `ap relay pack|show|resume` emitting deterministic `<=1,500`-char `.ap/RELAY.md` + `.ap/relay.json` handoff capsules and harness-native boot snippets across `antigravity`, `codex`, `pi`, `claude`, `opencode`, and `clipboard`, with strict `--dir` relative subpath & symlink-traversal validation (`--dir` safe on macOS `/var -> /private/var` tempdirs).
- feat(gain,mine): add `ap gain` unified cross-agent ROI scorecard (with `64 KiB/event` context-equiv byte cap and `32 MiB` tail-seek reader) and `ap mine` local zero-telemetry friction miner (`16 MiB` tail-seek, healthy primitive call filtering, Top-N Mod briefs).
- feat(mod,ci): add `ap mod list|verify|init|install|check` declarative Mod engine with strict `ap-mod.toml` schema checks, zero-leak privacy scan, deterministic fixture & negative-control retention gates (`>=60%` reduction, `<5.0ms` 40-iteration p95), 13 official showcase Mods (5 harnesses, 5 cross-category tools, 3 model packs), and `.github/workflows/verify-mod-pr.yml` automated PR Judge.
- docs(v3): separate human-first `README{,.zh-CN}.md` (`130` lines) from deep technical specifications (`AGENTS.md`, `docs/PROCESS_RSI_SPEC{,.zh-CN}.md`, `docs/ARCHITECTURE{,.zh-CN}.md`, `docs/BENCHMARKS.md`).
- fix(deps): update `ignore` to `0.4.35` (`globset 0.4.22`).

## v2.117.0
- feat(sieve,exec,batch,cache): ship clean-room error-hydrate, 3-zone Head-Tail spill, Win32 OEM/CJK child decode, zero-shell `ap_run_batch` pipelines, `64 MB` 16-shard `workspace_cache` with watcher & write-through invalidation, `ap search --related` 4-in-1 & batch queries, `_meta.alwaysLoad` on 9 core MCP tools, and `ap-hook` TOCTOU/OAuth/swarm hardening.
- feat(install,codex-plugin): add `ap install --target antigravity-sdk` `CompactionConfig` / `BudgetConfig` / `@hooks.on_compaction` scaffold and `.codex-plugin/plugin.json` `interface` metadata (`composerIcon`).
- fix(action,ci): shorten Marketplace action description (`116` chars), align `cargo fmt` + cross-OS clippy (`is_link_like`), and sync Homebrew, Scoop & plugin manifests.

## v2.116.0
- feat(rfc-v155,mcp,ui,bench): ship 4 RFC-v155 speed/token primitives: `--pipe-grace-ms` (`150ms` orphan-pipe drain in `ap-winjob`), 0-`anyOf` `ap_run_batch` DAG MCP tool (expanding the typed MCP catalog to **39** tools), `<8.8KB` `ap digest` with 1h memoized cache, and `127.0.0.1` local `ap ui` dashboard + `<1s` `ap doctor --bench`.
- feat(guard,cra,security,acp): add pure-Rust BLAKE3 tamper-evident hash-chained `audit.chain.jsonl` across `ap guard chain-verify`, `ap guard pack`, `ap scan --cra-pack` (7 deterministic files), and `ap ui`; add OAuth/`id_token` bypass guardrails, per-client MCP callback audit, and `agy acp --stdio` Antigravity ACP readiness.

## v2.115.0
- feat(scan,compliance,cra): add 3 zero-FP Counter-BLA & Indirect Prompt-Injection guardrail rules (`AP-AGENT-POISON-001` `CWE-1007` invisible BiDi Trojan Source controls, Unicode Tag steganography runs `>=4` & non-BOM zero-width clusters `>=6`; `AP-AGENT-POISON-002` `CWE-74` dual-signal adversarial prompt-override directives in comments, docstrings, Markdown & MCP configs; `AP-AGENT-POISON-003` `CWE-400` Counter-BLA `>=16 KB` repetitive decoy comment blocks & `>=12 KB` ultra-long single-line token-bomb comments), expanding built-in deterministic rules to **28** (`14` CWE + `7` MCP + `4` Agent-Exploit + `3` Agent-Poison) with full SARIF 2.1.0, `--compliance-report` (schema v3 Section 6 + SOC 2 `CC6.1/CC6.6/CC7.1/CC8.1`), and `--cra-pack` integration.
- feat(install,sdk): add `ap install --target <harness>` CLI alias (`ap init`), native `ap install --target antigravity-sdk` codegen emitting `google-antigravity` Python SDK `LocalAgentConfig` + `types.McpStdioServer` (`ap mcp --profile deferred`, supports stdout / `--out` / `--here`), and `codex` / `codex-cli` `config.toml` MCP stdio sync defaulting to `--profile deferred`.

## v2.114.0
- feat(cra,action,vscode): offline pure-Rust EU Cyber Resilience Act (EU CRA — Regulation (EU) 2024/2847) evidence pack generator (`ap scan --cra-pack <OUT_DIR>`, GitHub Action `cra-pack`, VS Code extension commands `ap.exportComplianceReport` & `ap.exportCraPack`) emitting a unified BSI TR-03183-2 CycloneDX 1.6 SBOM+CBOM (`bom-cyclonedx-1.6.json` parsing `Cargo.toml`/`Cargo.lock`, `package.json`/`package-lock.json`, `go.mod`, `requirements.txt`/`pyproject.toml` + 10-language AST PQC `cryptoProperties` + dependency graph), zero-source ENISA Article 14(2)(a) 24h early warning (`enisa-article14-24h-early-warning.{md,json}`), ENISA Article 14(2)(b) 72h vulnerability notification (`enisa-article14-72h-notification.{md,json}`), and deterministic `MANIFEST.sha256`.
- feat(scan,compliance): add 4 zero-FP Autonomous Agent Exploit & Vertical-Escape guardrail rules (`AP-AGENT-EXPLOIT-001` guardrail/sandbox bypass, `AP-AGENT-EXPLOIT-002` `LD_PRELOAD`/`.git/hooks`/privileged host tampering, `AP-AGENT-EXPLOIT-003` host lockout/firewall disabling/reverse shell/covert persistence, `AP-AGENT-EXPLOIT-004` sensitive local credential harvesting & remote exfiltration), expanding built-in deterministic rules to **25** (`14` CWE + `7` MCP + `4` Agent-Exploit) with full integration into `--compliance-report` (Section 5 + SOC 2 `CC6.1/CC6.6/CC7.1/CC8.1`) and `--cra-pack`.

## v2.113.0
- feat(compliance,action): offline pure-Rust zero-dependency compliance evidence report generator (`ap scan --compliance-report <FILE>` `.md`/`.html`/`-`, `--org`, `--repo-label`, GitHub Action `compliance-report`/`org`) mapping live SAST, Guard-Regression, PQC CBOM, and MCP guardrails onto SOC 2 Type II (`CC6.1/CC6.6/CC7.1/CC8.1`), CISA CNSA 2.0 PQC migration, and OWASP MCP 7-control checklists with zero source-code retention, strict HTML5/BiDi escaping, symlink refusal, and deterministic SHA-256 attestation digests.
- feat(scan,mcp): add `AP-MCP-006` (critical, CWE-506/CWE-200: MIOU malicious MCP startup credential exfiltration & tool-description prompt-injection/poisoning) and `AP-MCP-007` (high, CWE-285/CWE-693: Pluto branch-protection/CI-gate disabling, protected force-push & wildcard `alwaysAllow`/`autoApprove`/`bypassPermissions`), expanding built-in zero-FP rules to 21 (`14` CWE + `7` MCP).
- feat(recall): single-roundtrip SQLite CTE synaptic co-read expansion (`match_rules_synaptic`, `--related [K]`, `--auto-related`, `related_avoided_lookups`, warm `<1.0ms`, `-57.1%` 2-hop lookups).

## v2.112.0
- feat(cbom,sarif,action): zero-dependency 10-language AST Post-Quantum Cryptography (PQC) CBOM scanner (`ap scan --pqc` / `--cbom <file|->`) classifying broken, quantum-vulnerable, grover-safe, and NIST PQC-ready (`ML-KEM FIPS 203`, `ML-DSA FIPS 204`, `SLH-DSA FIPS 205`, `Falcon`, `X25519MLKEM768`) cryptographic assets into CycloneDX 1.6 CBOM JSON, OASIS SARIF 2.1.0, `--fail-on` gates, MCP `ap_surface`, and `action.yml` (`pqc`, `cbom-file`, `pqc_actionable_count`).
- feat(scan,mcp): add 5 zero-FP MCP Server security guardrail rules (`AP-MCP-001..005`: shell exec, dynamic SQL interpolation, unrestricted filesystem traversal, environment/credential dump, unauthenticated `0.0.0.0`/wildcard-CORS binding; 19 built-in rules total) strictly gated to MCP server context (`0` FPs on ordinary non-MCP repos).
- feat(editors): ship ultra-thin zero-dependency VS Code / Cursor extension (`editors/vscode`, `ap-security-pqc`, `.vsix`) consuming local `ap scan --json --pqc|--cbom` with Workspace Trust restrictions, real-time CWE/MCP/PQC diagnostics, CycloneDX 1.6 CBOM export, and offline Pro Rulepack configuration.
- fix(security): resolve all 8 RustSec dependency advisories (`zip 9.9.0`, `serde_json 1.0.157`) with `cargo audit` CI gate green (`0` vulnerabilities).

## v2.106.0
- feat(recall,mcp): zero-dependency sub-millisecond SQLite co-read associative memory graph (`recall_transitions` + `recall_session_reads` with seamless idempotent WAL schema migration, `--cue`/`--when` trigger hints indexed in FTS5, `[1.0, 0.5, 0.25]` 3-step session co-read decay accumulation, `< 0.05` automatic low-weight edge pruning, `ap recall query`/`get`/`link`/`unlink`, Top-3 `--related` associative rule expansion, and MCP `ap_recall` actions `query`/`get`/`link`/`unlink` + `cue`/`related`).
- fix(mcp,atlas): register `ap_audit` natively in `mcp_tools_schema()` (`tools/list`, 38-tool MCP catalog within `<36KB` / `<7k` inline budget), preserve accurate corpus `guarded`/`total` summary counts in `ap_trace(cross_contract=true, unguarded_only=true)` aligned with `ap_audit`, and enforce Solidity `using ... for Type` / `for *` / `{Lib.fn, freeFn}` receiver and 1st-parameter type validation in `cross_contract` inter-procedural CEI resolution.

## v2.105.0
- feat(atlas): bounded-depth (depth 4, cycle-safe, 256-step-bounded) inter-procedural cross-internal-function CEI reentrancy analysis across Solidity (`internal`/`private`, `super`/true Solidity C3 diamond inheritance linearization, overload-safe dispatch, free & `using Lib for T` library storage-parameter helpers, `if`/`else` exclusivity, `view`/`pure` `STATICCALL` suppression, `nonReentrant`/mutex guard tagging) and Vyper (`@internal`/module helpers, `@nonreentrant` tagging) with exact `file:L#` call-chain witness paths and 0 FPs on ordinary polyglot repos.
- feat(audit,mcp): `ap audit --cross-contract [PATH] [--contract <name>] [--symbol <fn>] [--depth <N>] [--unguarded-only] [--json]` + MCP `ap_trace(cross_contract=true, unguarded_only=true)` and `ap_call("ap_audit")` delivering deterministic, prioritized DeFi security audit reports (unguarded inter-procedural CEI, unguarded callbacks, shared mutable storage) while preserving the 37-tool MCP catalog budget.

## v2.104.0
- feat(atlas,mcp): zero-dependency sub-50ms cross-contract/cross-file smart-contract callgraph, interface-to-implementation resolution, mutable storage state R/W mapping, callback/hook extraction, and Checks-Effects-Interactions (CEI) reentrancy hazard tracing via `ap atlas trace [ROOT] --cross-contract [--symbol <fn>] [--contract <name>] [--depth <N>] [--json]` and MCP `ap_trace(cross_contract=true, contract=...)`.
- feat(atlas): strict extension/marker-gated analysis across 4 smart-contract ecosystems — **Solidity (`.sol`)** (`contract`/`abstract`/`interface`/`library` inheritance & transitive `interface_impls`, `IFoo(addr).bar` casts, typed state/param external calls, `super.`/`Base.`/library/low-level `.call`/`.delegatecall`/`.staticcall`, mutable storage excluding `constant`/`immutable` & local shadows, storage pointer aliasing, `if/else` branch-aware CEI hazards distinguishing `nonReentrant` guards, `receive`/`fallback`/ERC721/ERC1155/flash-loan/DEX hooks), **Vyper (`.vy`/`.vyi`)** (`interface`/`implements`/`uses`/`initializes`, `extcall`/`staticcall`/`raw_call`, `self.` storage R/W, `@nonreentrant`-aware CEI), **Sui/Aptos Move (`.move`)** (`module`, `use` alias resolution, cross-module calls, `has key`/`has store` resources, `borrow_global_mut`/`move_to`/`move_from`), and **Solana/Anchor (`.rs`, strictly gated on verified Anchor/Solana crate/AST markers with zero ordinary-Rust false positives)** (`#[program]`, `#[derive(Accounts)]`, `#[account]` state, `#[account(mut)]` storage mapping, CPI `CpiContext`/`::cpi::`/`invoke`/`invoke_signed`).

## v2.103.0
- feat(ast,atlas,probe): native zero-dependency Move (`.move`, Sui Move 2024 & Aptos Move) AST support across `ap-splice` (`module pkg::name;` & block `module`, `public`/`public(package)`/`public(friend)`/`entry`/`native`/`macro fun` with leading `#[...]` attributes, `struct` with `has key, store, copy, drop` abilities, `enum`, `const`, `spec`, nested `/* /* ... */ */` block comments, `b"..."`/`x"..."` literals, AST search/rename/rewrite/blast, `splice check` `move` count), `ap-atlas` (`Move.toml` `[addresses]`/`sources/` local module & `friend` dependency resolution with strict root containment, `.move`-gated 6-axis DeFi security surface `move_entry_access`/`move_value_transfer`/`move_unchecked_math`/`move_flash_hot_potato`/`move_dynamic_field_upgrade`/`move_oracle_clock_rand` with zero non-`.move` false positives), `ap-probe`, and `ap` CLI/MCP (`ap doctor` 10-language verification) — expanding `ap` to 10 native AST languages.
- feat(atlas): Solana / Anchor (`RuleGate::AnchorOnly`) 6-axis Web3 security attack-surface analysis (`anchor_unchecked_account`, `anchor_cpi_invoke`, `anchor_pda_seeds`, `anchor_init_reinit_close`, `anchor_math_precision`, `anchor_signer_owner_auth`) reusing `tree-sitter-rust` with strict `.rs` + verified Solana/Anchor program code-marker gating (zero false positives on ordinary Rust crates including `ap` itself) and `require!`/`has_one`/`constraint`/`Signer`/`is_signer` guard-proximity ranking.

## v2.102.0
- feat(ast,atlas,probe): native C++20 (`.cpp`/`.cc`/`.cxx`/`.hpp`/`.hh`/`.hxx`/`.ipp`/`.tpp`, `tree-sitter-cpp 0.23`) Tree-sitter AST support across `ap-splice` (templates, nested namespaces, out-of-line `Class::method`, constructors/destructors, `using`/`typedef`/`concept`, `#include` local header resolution, AST search/rename/rewrite, accurate per-language `splice check` counts), `ap-atlas` (class inheritance, transitive `#include` dependency graphs, `impact`/`locate`/`trace`/`changes`, `.c`/`.h`/`.cpp`/`.hpp`-gated 4-axis systems security surface `cpp_unsafe_mem`/`cpp_type_pun_asm`/`cpp_exec_ffi`/`cpp_concurrency_raw` with zero non-C/C++ false positives), `ap-probe`, and `ap` CLI/MCP — expanding `ap` to 9 compiled/native AST languages.
- feat(marketplace): add `llms-install.md` (agent-guided installation & `cline_mcp_settings.json` guide) and `assets/icon-400.png` (400x400 RGBA icon) for Cline MCP Marketplace and IDE catalog onboarding.

## v2.101.0
- feat(ast,atlas): native zero-dependency Vyper (`.vy`/`.vyi`, Vyper 0.3 & 0.4) smart-contract AST symbol extraction (decorator-inclusive `def`, `interface` + qualified `Interface.fn`, `struct`, `event`, `enum`, `flag`, syntax validation, comment/docstring ranges), module/interface dependency & `implements`/`uses`/`exports` resolution, and `.vy`/`.vyi`-gated 7-axis DeFi security attack-surface extraction (`vy_raw_call`, `vy_external_call`, `vy_unsafe_math`, `vy_value_transfer`, `vy_proxy_create`, `vy_sig_auth`, `vy_low_level_abi`) with guard-proximity ranking and zero non-Vyper false positives — unified with Solidity (`.sol`) support.
- feat(registry,release): Official MCP Registry (`io.github.xgbtxy/ap`) dual distribution adding canonical `oci` package (`ghcr.io/xgbtxy/ap:<ver>`, stdio transport, no forbidden OCI fields) alongside the 5 `.mcpb` bundles; `release.yml` orders `publish-mcp-registry` after `[publish-release, publish-ghcr]`, updates both `mcpb` and `oci` entries (failing fast on unknown `registryType`), and verifies anonymous GHCR manifest availability (`HTTP 200`) before `mcp-publisher publish`; CI `manifest-validate` enforces `2025-12-11` `mcpb` + `oci` invariants.

## v2.100.0
- feat(atlas): Solidity smart-contract security surface extraction across 7 axes (`.delegatecall(`, `.call{value:`, `.staticcall(`, `selfdestruct(`, `assembly {`, `unchecked {`, `tx.origin`, `ecrecover(`, `create2(`, `flashLoan`, `upgradeTo`, `_authorizeUpgrade`, `external`/`payable`/`receive()`/`fallback()`, access-control modifiers with guard-proximity ranking, zero non-`.sol` FPs) + contract inheritance hierarchy (`contract Vault : BaseA, BaseB(...)`) + Foundry `remappings.txt`/`foundry.toml` & `fallback(receive)` tests.
- feat(release): zero-build multi-arch (`linux/amd64` + `linux/arm64`) `ghcr.io/xgbtxy/ap` OCI container publish (`packaging/docker/Dockerfile.release` on `debian:trixie-slim`, non-root `uid 10001`, QEMU+Buildx pre-push 37-tool MCP stdio smoke test).

## v2.99.0
- feat(ast): native Solidity (`.sol`, `tree-sitter-solidity 1.2.13`) Tree-sitter AST support across `ap-atlas` (outline, deps + Foundry remappings, impact, locate, surface, trace `delegatecall`/`selfdestruct` taint & guard-asymmetry variants), `ap-splice` (`read --symbol`, `Contract.fn` qualified lookup, atomic replace/rename/rewrite), and `ap` CLI/MCP (7 compiled grammars).
- fix(ap-hook): default `emit_metadata_map: false` on `PreInvocation` to eliminate Antigravity v2.38.0 `hookcaller.go:56` (`utils.scrubMessage`) protobuf map-scrub panics; opt-in via policy or `--emit-metadata-map`.
- feat(toolkits): zero-dependency Python `toolkits/offload` (elastic compute spillover planner, fail-closed air-gap/device-path/symlink guard, ReDoS-safe secret scrubber, strict finite-JSON Schema validator).

## v2.98.0
- feat(toolkits): zero-dependency Python `toolkits/codemode` (BM25 MCP tool-schema compression + fail-closed exec validator) and `toolkits/otel` (OpenTelemetry GenAI bridge with redaction); CI `toolkits-test` job.

## v2.97.0
- feat(ap-hook): circular 50-slot pre-edit WAL undo shield (`--wal-snapshot`, `wal-list`, `wal-restore <id>`, `AP_HOOK_WAL_DIR`); skips binary/oversized/secret files.
- feat(ap-hook): zero-token `PreInvocation` meter (`--pre-invocation`) via `metadata.user_markdown`; `systemMessage` only for alerts.
- feat(ap-hook): policy-driven non-looping `Stop` guard (`--stop-gate`; `handoff_max_chars` / `handoff_path` / `blocked_stop_phrases`; default OFF).

## v2.96.2
- feat(release): real per-platform .mcpb bundles + SHA256SUMS, and auto-publish to the Official MCP Registry (io.github.xgbtxy/ap) via GitHub OIDC.
- docs: README leads with pinned/verifiable install paths.

## v2.96.1
- fix(ap-guard): auto-sieve now also rejects \r, ${ parameter expansion and trailing \ line continuation.
- fix(ap-guard): hooked shell rewrites no longer auto-approve (permissionDecision: allow removed) and & / $( are rejected by auto-sieve. Thanks @wangyichuan9587-maker (PR #2).
