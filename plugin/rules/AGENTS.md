# Agent Primitives (`ap`) Usage Rules

Prefer native `ap` primitives over blind full-file reads, noisy recursive `grep`, and raw verbose build logs:

1. **Orient first**: Run `ap orient .` (or `ap atlas map .`) on an unfamiliar codebase to get a compact structural map before reading files.
2. **Targeted search**: Use `ap search "<pattern>" .` (supports `--ast`, `--code-only`, `--no-tests`) instead of broad recursive grep.
3. **Symbol & anchored reads**: Use `ap read --symbol <name> <file>` or `ap read --hashline <file>` instead of dumping entire large files.
4. **Safe edits**: Use `ap splice --hashline` (or `ap_edit` with hashline anchors) so edits fail closed on stale context.
5. **Compress noisy commands**: Wrap long build/test commands with `ap sieve run -- <cmd>` to avoid terminal log floods.
6. **Lean MCP & tool pruning**: Keep `mcp_config.json` on `--profile deferred` (`ap_discover` + `ap_call`, -96% schema tokens) and prune unused built-ins via SDK `disabled_tools` on subagents/headless runs for stable Turn-0 KV prefixes.
