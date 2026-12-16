# Agent Primitives Runtime Routing (`ap` v2.48+)

For a saved Python unittest failure, if the tool advertises `failure`, start with `ap_orient({"path":".","failure":1})` or `ap orient . --failure 1 --json`. Require a `failure` object and a matching test excerpt. A saved failure cannot verify a fix. If this option is absent, use `ap check last` when supported.

For a concrete coding task, use `ap_orient(path, task)` when available. Check the returned implementation and test excerpts before broader discovery. For an approved test, resolve the proposed cwd against path and pass the reviewed argv unchanged to `ap_exec`. Keep the full verification step.

In Pi code mode, when the project already identifies one approved ap namespace, use `await searchTools("ap_orient", {namespace, limit: 1})` so discovery waits for that connection. Check the qualified name and its `task` parameter. Use the same connection for verification. If the source is unclear, avoid guessing from the first result.

1. **Orient & Read (`ls` / `atlas` / `read` / `search` / `query` / `ap_orient`)**: Bounded listing -> `ap ls <dir> --depth 2 --max 25` (also accepts Git Bash `/c/...` paths); repo overview -> `ap atlas map .` + `ap atlas surface . --include-binaries`; fault localization -> `ap atlas locate`; clean code & token mining -> `ap search <pat> [-o -u --no-filename -F -i --include] --code-only --no-tests`; Markdown `--section` / `--around` / AST / C++ outline / Office / binaries -> `ap read`.
2. **Edit & Refactor (`splice` / `ap_edit`)**: Inspect symbols via `ap splice view <file> --symbol <Sym>`; AST rename via `ap splice rename`; atomic AST-gated edits via `ap splice apply --cwd . --stdin --test` (supports `@L<start>-L<end>` disambiguation & read-gutter auto-strip).
3. **Verify (`probe` + `guard verify --deep`)**: Web/API/UI/AuthZ QA via `ap probe smoke|ui|http|ws|cdp`; finish with `ap guard verify --deep`; MCP supports `ap mcp --profile core|deferred` (`ap_discover` + `ap_call`).
4. **Diagnose, Persist & Adapt (`sieve` / `baton` / `recall` / `audit` / `profile`)**: Compress logs via `ap sieve run -- <cmd>`; track cross-session work via `ap baton frontier` & `ap recall`; inspect zero-PII multi-harness/model bottlenecks via `ap audit --maintainer`; manage Layer 3 on-demand adapters via `ap profile show|set|recommend|reset`.
