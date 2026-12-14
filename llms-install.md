# Connect Agent Primitives (ap) to an MCP client

ap is a local CLI and MCP server for coding agents. It can read documents, trace callers and retrieve the original lines behind a test failure. The registry name is `io.github.xgbtxy/ap`. See the [English](docs/PLAYBOOK.md) or [Chinese](docs/PLAYBOOK.zh-CN.md) guide for terminal use and optional setup.

For client-specific commands and a first task, see [Codex](docs/PLAYBOOK.md#codex), [Antigravity](docs/PLAYBOOK.md#antigravity), [Pi + DeepSeek](docs/PLAYBOOK.md#pi--deepseek) or [DeepSeek Harness](docs/PLAYBOOK.md#deepseek-harness). Use one connection method. Check for an existing server named `ap` before changing its configuration.

## 1. Choose the executable or the container

- **Native.** Download the [v3.0.0 archive](https://github.com/xgbtxy/ap/releases/tag/v3.0.0) for your operating system and architecture. Check it against `SHA256SUMS` and unpack it. The same executable provides the CLI and MCP. Package managers can lag behind the release.
- **Container.** With Docker available, pull `ghcr.io/xgbtxy/ap:3.0.0`. Its entrypoint already starts `ap mcp`. Pass only the profile arguments after the image name.

## 2. Check the native executable

Use its full path if `ap` is not on PATH. In the unpacked directory, use `.\ap.exe` in PowerShell or `./ap` on macOS or Linux in place of `ap`.

```sh
ap --version
ap demo
ap mcp --profile core --list-tools --json
```

Expect version `3.0.0`, two failures in the offline sample and an `ap_read` entry in the tool list. These commands require no agent configuration. You can skip this step for Docker.

## 3. Configure one MCP server

For clients using `mcpServers`, merge **one** entry into the existing JSON. Use the full path for `command` if the client cannot find the executable. Manual configuration needs no `ap init`.

### Native

```json
{
  "mcpServers": {
    "ap": {
      "command": "ap",
      "args": ["mcp", "--profile", "core"]
    }
  }
}
```

### Docker with a read-only project mount

Replace `PROJECT_PATH` with the absolute path to the project you want to share. Inside the container, files appear under `/workspace`. Tools that write to that mount will fail.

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
        "PROJECT_PATH:/workspace:ro",
        "ghcr.io/xgbtxy/ap:3.0.0",
        "--profile",
        "core"
      ]
    }
  }
}
```

## 4. Confirm the connection

Restart the client and [verify a real read](docs/PLAYBOOK.md#check-the-connection). Check the tool name and returned text. A build from this branch lists configured clients in `ap doctor`. The v3.0.0 binary can miss a manually added server named `ap`. Always verify in the client before adding another entry. Removing the entry you added disconnects the server.
