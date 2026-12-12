# `pi` Harness Mod (Layer 2)

External Extension and reproducible patch-check contract informed by **`pi-coding-agent` (`>=1.5.0`)**, built for rock-solid Windows & cross-platform execution.

## External Wiring Contract

- **Extension Wire (`.pi/agent/extensions/ap-accelerator.ts`)**:
  - Intercepts shell execution with Windows command-length spill protection, UTF-8 codepage lock, and immediate `stdin` EOF closure so interactive prompts never hang headless turns.
  - Wraps spawned build/test trees in Windows Job Object / process-group tracking so timed-out subtrees reap cleanly with zero orphan file locks.
  - Puts tool definitions into lean, strict JSON Schema mode (`ap mcp --profile scoped`) for high KV prompt-cache hit rates.
- **Reproducible Patch-Check (`ap pi status --json`)**:
  - Audits optional runtime patches against pristine backups in `~/.ap/pi-backups/` and restores cleanly via `ap pi restore`.
- **Cross-Harness Relay**: loads `.ap/RELAY.md` on `before_agent_start`.

## Verify

```bash
ap mod verify mods/harnesses/pi --json
```
