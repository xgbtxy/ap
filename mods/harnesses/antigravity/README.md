# `antigravity` Harness Mod (Layer 2)

External, upgrade-safe Process-RSI integration for **Antigravity (`>=2.39.0`)**. Delivered strictly through `.gemini/config/hooks.json`, `.agents/skills`, and `ap mcp --profile core` so IDE updates never overwrite local customization.

## External Wiring Contract

- **Hook Events (`<5ms` p95)**:
  - `SessionStart`: injects compact `.ap/RELAY.md` capsule when switching from Codex, Pi, or Claude Code.
  - `PreToolUse`: enforces UTF-8 / Bash-in-PowerShell shell healing (`ap exec`) and guards against full-resolution raster image reads above `150K` active context tokens.
  - `PostToolUse`: routes noisy build/test stdout through `ap sieve` while pinning compiler diagnostics and failure spans.
  - `Stop`: refreshes `.ap/RELAY.md` (`<= 1,500` chars) for zero-token cross-agent handoff.
- **MCP Profile**: `ap mcp --profile core` (deterministic tool ordering for prompt-cache prefix stability).

## Verify

```bash
ap mod verify mods/harnesses/antigravity --json
```
