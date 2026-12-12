# `gpt-6-3` Model Pack (Layer 3)

Declarative Model Pack for **`gpt-6.3`** workloads, pairing a `256,000`-token context budget and `core` MCP profile with `high-effort` reasoning and deterministic streaming delta/heartbeat compression.

## Pack Contract

- **Context Budget & MCP**: `256000` tokens with `mcp_profile = "core"` and `strict_json_schema = true`.
- **Verify Gates**: `schema`, `negative-control`, `p95-5ms`, and `empty-cwd-guard`.
- **Stream Compaction**: strips repetitive `response.output_text.delta`, `response.reasoning_summary.delta`, and `stream.heartbeat` frames while preserving errors, schema violations, and `response.completed`.

## Verify

```bash
ap mod verify mods/packs/gpt-6-3 --json
```
