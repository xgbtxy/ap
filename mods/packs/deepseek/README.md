# `deepseek` Model Pack (Layer 3)

Declarative Model Pack for **`deepseek`** workloads, pairing a `128,000`-token context budget and `deferred` MCP profile with `reasoning` preset and deterministic SSE `reasoning_content`/keep-alive compression.

## Pack Contract

- **Context Budget & MCP**: `128000` tokens with `mcp_profile = "deferred"` and `strict_json_schema = true`.
- **Verify Gates**: `schema`, `negative-control`, `p95-5ms`, and `json-repair`.
- **Stream Compaction**: strips repetitive `delta.reasoning_content` chunks, `: keep-alive` SSE comments, and empty completion chunks while preserving `tool_calls`, `json_repair` notices, errors, and `finish_reason:"stop"`.

## Verify

```bash
ap mod verify mods/packs/deepseek --json
```
