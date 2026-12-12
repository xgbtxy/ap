# `opencode` Harness Mod (Layer 2)

Starter Process-RSI adapter for **OpenCode**, wired via `.config/opencode/AGENTS.md`, `.agents/skills`, and `ap mcp --profile core`.

## External Wiring Contract

- **AST-First Navigation**: prioritizes `ap atlas` and `ap read --symbol` over full-file reads.
- **Cross-Platform Shell & Relay**: routes commands through `ap exec` and shares `.ap/RELAY.md` handoff state with Codex, Antigravity, Pi, and Claude Code.

## Verify

```bash
ap mod verify mods/harnesses/opencode --json
```
