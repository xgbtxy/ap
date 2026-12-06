# `ap-codemode` — Code Mode Schema Compression & Caged Fused Execution

Zero-dependency portable reference adapter and specification staged for upstream integration into `xgbtxy/ap` (`ap codemode`).

## Motivation

Loading 80-150 MCP / CLI tool definitions upfront into an LLM context window consumes 15,000-35,000 tokens per session before a single tool runs, and chaining multi-step read-only diagnostics across separate LLM turns multiplies latency and context bloat.

Inspired by **Cloudflare Code Mode**, `ap-codemode` splits tool interaction into three deterministic primitives:

1. **`catalog`**: Indexes local CLI subcommands, scripts, workflows, and MCP tool definitions into a portable, sanitized `codemode_catalog.json` containing full JSON Schemas and a precomputed BM25 inverted index.
2. **`search`**: Runs sub-25ms local BM25 + multi-term coverage retrieval over `codemode_catalog.json`, returning only the top-K compact descriptors (`id`, `kind`, `name`, `usage`, `summary`, `params`) with an exact empirical compression ratio (`1 - returned_tokens / full_schema_est_tokens`, typically **96-99%**).
3. **`exec`**: Validates and runs a bounded multi-step (1-5 steps) read-only allowlisted command pipeline inside an OS resource cage (e.g., `ap-winjob --memory-limit-mb 512` on Windows), failing closed (`exit 2`) on any restricted path, managed config reference, mutating flag, or shell metacharacter (`;`, `|`, `&`, `` ` ``, `$(`, `${`, `<`, `>`), and returning one compact fused JSON envelope.

## Engine-vs-Policy Design

All site-specific deny-lists, restricted drive/directory patterns, workspace roots, and allowlisted commands are externalized into a local policy object (or `~/.config/ap/policy.json`) rather than hardcoded in the engine.

## Catalog Format (`schema_version: 1`)

```json
{
  "schema_version": 1,
  "version": "1.0.0",
  "token_estimator": "ceil(utf8_chars / 4)",
  "total_tools": 100,
  "full_schema_est_tokens": 17500,
  "bm25_index": {
    "k1": 1.5,
    "b": 0.75,
    "doc_count": 100,
    "avgdl": 82.4,
    "doc_lens": [64, 91],
    "postings": { "lease": [[0, 6]], "404": [[0, 4]] }
  },
  "tools": [
    {
      "id": "cli:coord",
      "kind": "cli-cmd",
      "name": "coord",
      "usage": "coord [pulse|leases|plan-lint] [--json]",
      "summary": "Coordinator telemetry, file lease inspection, and 404/429 health checks.",
      "params": ["action", "json"],
      "tags": ["coord", "lease", "404"],
      "input_schema": { "type": "object", "properties": {}, "additionalProperties": false },
      "full_schema_chars": 680,
      "full_schema_est_tokens": 170
    }
  ]
}
```

## Quickstart & Tests

```bash
# Run the full zero-dependency unit test suite
python -X utf8 -m unittest discover -s . -v

# Build an index from a JSON tool list and run a BM25 search
python -X utf8 codemode_index.py search --catalog catalog.json --query "lease 404" --top 3

# Validate a bounded pipeline fail-closed (exit 0 valid, exit 2 blocked)
python -X utf8 codemode_index.py validate --steps-json '[{"cmd":"dag","args":["status"]},{"cmd":"guard","args":["--dry-run"]}]'
```
