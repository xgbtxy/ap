# `codex` Harness Mod (Layer 2)

Upgrade-safe external Process-RSI integration informed by **`openai/codex`**, wired through `.codex/hooks.json`, `.codex/AGENTS.md`, and `ap mcp --profile core`.

## External Wiring Contract

- **Empty-CWD Scan Timeout Guard**: prevents recursive directory scans when `codex` is launched from an uninitialized or root directory without a project manifest.
- **Workload Reasoning Presets**: selects structured verification gates across `math_algo` (high-effort formal proof/invariants), `review` (diff-scoped `ap atlas` + security surface), and `bulk` (fast AST batch `ap splice`).
- **Day-0 Frontier Model Probe**: detects `gpt-6.3` / `codex` capabilities cleanly without hardcoding brittle internal config overrides.
- **Cross-Harness Relay**: reads and emits `.ap/RELAY.md` (`<= 1,500` chars) for 1-second handoff with Antigravity, Pi, Claude Code, and OpenCode.

## Verify

```bash
ap mod verify mods/harnesses/codex --json
```
