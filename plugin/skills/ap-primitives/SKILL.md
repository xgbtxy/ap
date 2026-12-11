---
name: ap-primitives
description: Quick cheatsheet for `ap` CLI primitives, `--profile deferred` MCP schema pruning, and `disabled_tools` Turn-0 KV prefix stability.
---

# Agent Primitives (`ap`) Cheatsheet

Use `ap` to navigate, read, edit, and verify codebases with minimal context churn.

## Core Commands

```bash
# 1. Workspace orientation (<15ms structural map)
ap orient .

# 2. Filtered & AST-aware search
ap search "fn main" . --code-only --no-tests
ap search --ast "fetch($URL, $$$)" .

# 3. Symbol-level or Hashline-anchored reads
ap read --symbol handle_request src/server.rs
ap read --hashline src/server.rs --start 1 --end 80

# 4. Safe atomic edits
ap splice apply --hashline <patch-file>

# 5. Compressed command output & 6-gate verification
ap sieve run -- cargo test --workspace
ap guard verify
```

## MCP Schema & Turn-0 Prefix Pruning

- **Deferred MCP (`-96.0%` schema tokens)**: `plugin/mcp_config.json` defaults to `ap mcp --profile deferred` (only `ap_discover` + `ap_call`, `~366` schema tokens). Use `--profile scoped` for 6 fixed everyday tools or `--profile core` for 11 tools.
- **Deterministic Turn-0 Prefix**: `scripts/session-boot.mjs` emits static guidance first with zero volatile counters/timestamps; set `AP_STABLE_PREFIX_ONLY=1` (automatic for subagents) to omit even the trailing `git:<branch>` tag.
- **Python SDK `disabled_tools` pruning**: Pair `--profile deferred` with `disabled_tools` on `LocalAgentConfig` / `SubagentCapabilities` to drop unused built-ins (for example browser/UI tools during pure code tasks):

```python
from google.antigravity import LocalAgentConfig, types

ap_server = types.McpStdioServer(
    name="ap",
    command="ap",
    args=["mcp", "--profile", "deferred"],
)
config = LocalAgentConfig(
    mcp_servers=[ap_server],
    capabilities=types.CapabilitiesConfig(
        disabled_tools=[
            types.BuiltinTools.BROWSER_SUBAGENT,
            types.BuiltinTools.GENERATE_IMAGE,
        ],
    ),
)
```
