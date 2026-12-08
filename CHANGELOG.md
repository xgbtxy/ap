# Changelog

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

