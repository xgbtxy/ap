# Installing `ap` (Agent Primitives) MCP Server

`ap` is a zero-dependency, single-binary Rust CLI and 37-tool Model Context Protocol (MCP) stdio server (`io.github.xgbtxy/ap`) providing native 10-language AST reading/editing (Python, TypeScript, JavaScript, Rust, Go, C, C++20, Solidity, Vyper, Move), SQLite FTS5 log compression, headless CDP QA, and Win32 Job Object sandboxing. It runs 100% locally with **zero API keys required**.

## Step 1 — Install Binary (Choose One)

### Windows (PowerShell)
```powershell
# Recommended (Scoop, SHA-256 verified):
scoop install https://raw.githubusercontent.com/xgbtxy/ap/main/packaging/scoop/ap.json

# Or quick one-liner:
curl.exe -fsSL https://raw.githubusercontent.com/xgbtxy/ap/main/install.ps1 | iex
```

### macOS / Linux
```bash
# Recommended (Homebrew, SHA-256 verified):
brew install --formula https://raw.githubusercontent.com/xgbtxy/ap/main/packaging/homebrew/ap.rb

# Or quick one-liner:
curl -fsSL https://raw.githubusercontent.com/xgbtxy/ap/main/install.sh | sh
```

### Docker / Multi-Arch OCI (`linux/amd64` + `linux/arm64`)
```bash
docker pull ghcr.io/xgbtxy/ap:2.104.0
```

## Step 2 — Verify Installation

Run both commands and confirm exit code `0`:
```bash
ap --version
ap doctor
```

## Step 3 — Configure Cline (`cline_mcp_settings.json`)

Add `ap` to your Cline MCP configuration file (`cline_mcp_settings.json`):

### Option A: Native Local Binary (Fastest, Recommended)
```json
{
  "mcpServers": {
    "ap": {
      "command": "ap",
      "args": ["mcp"],
      "disabled": false,
      "autoApprove": []
    }
  }
}
```

### Option B: Docker OCI Container (Sandboxed Read-Only Workspace)
```json
{
  "mcpServers": {
    "ap": {
      "command": "docker",
      "args": [
        "run",
        "-i",
        "--rm",
        "-v",
        "${workspaceFolder}:/workspace:ro",
        "ghcr.io/xgbtxy/ap:latest"
      ],
      "disabled": false,
      "autoApprove": []
    }
  }
}
```

## Step 4 — Smoke Test

In Cline, verify the server is connected and responsive by invoking `ap_orient` on the current workspace directory (or checking that all 37 tools are listed under the `ap` server entry).
