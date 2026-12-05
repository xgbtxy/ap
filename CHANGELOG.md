# Changelog

## v2.96.2
- feat(release): real per-platform .mcpb bundles + SHA256SUMS, and auto-publish to the Official MCP Registry (io.github.xgbtxy/ap) via GitHub OIDC.
- docs: README leads with pinned/verifiable install paths.

## v2.96.1
- fix(ap-guard): auto-sieve now also rejects \r, ${ parameter expansion and trailing \ line continuation.
- fix(ap-guard): hooked shell rewrites no longer auto-approve (permissionDecision: allow removed) and & / $( are rejected by auto-sieve. Thanks @wangyichuan9587-maker (PR #2).

