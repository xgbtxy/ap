# `claude-code` Harness Mod (Layer 2)

Starter Process-RSI adapter for **Claude Code**, wired via `.claude/settings.json`, `.claude/CLAUDE.md`, and `ap mcp --profile scoped`.

## External Wiring Contract

- **Prompt-Cache Pinning**: exposes the deterministic 6-tool `scoped` MCP profile (`ap mcp --profile scoped`) so tool schema prefixes remain byte-identical across turns.
- **Hook Pipeline**: compresses noisy Bash test output through `ap sieve`, snapshots file mutations for `ap undo`, and syncs `.ap/RELAY.md` on stop.

## Verify

```bash
ap mod verify mods/harnesses/claude-code --json
```
