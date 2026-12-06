# Changelog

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

