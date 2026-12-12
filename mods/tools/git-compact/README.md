# `git-compact` Tool Mod (`category = "cli"`)

Agentifies noisy `git status` and `git diff` output by stripping build-artifact spam (`target/`, `node_modules/`, `.next/`) and package lockfile hash walls (`resolved` / `integrity`) while preserving branch state, source diff hunks, and merge conflict markers.

## Verify

```bash
ap mod verify mods/tools/git-compact --json
```
