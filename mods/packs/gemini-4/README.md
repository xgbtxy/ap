# `gemini-4` Model Pack (Layer 3)

Declarative Model Pack for **`gemini-4`** workloads, pairing a `1,000,000`-token context budget and `scoped` MCP profile with `balanced` reasoning and deterministic thought-stream/keepalive compression.

## Pack Contract

- **Context Budget & MCP**: `1000000` tokens with `mcp_profile = "scoped"` and `strict_json_schema = true`.
- **Verify Gates**: `schema`, `negative-control`, `p95-5ms`, and `raster-guard`.
- **Stream Compaction**: strips repetitive `thought:true` candidate chunks, `usageMetadata` tickers, and `serverEvent:"keepalive"` frames while preserving `functionCall`, `raster_guard`, errors, and `finishReason`.

## Verify

```bash
ap mod verify mods/packs/gemini-4 --json
```
