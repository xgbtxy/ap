# Changelog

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

