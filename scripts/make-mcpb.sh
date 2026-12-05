#!/usr/bin/env bash
# Build per-platform .mcpb bundles from release archives in ./artifacts.
# Usage: scripts/make-mcpb.sh <version-without-v>
set -euo pipefail
VER="${1:?version required}"
OUT="$PWD/artifacts"

build() { # target plat exe ext label
  local target="$1" plat="$2" exe="$3" ext="$4" label="$5"
  local w; w="$(mktemp -d)"
  mkdir -p "$w/x" "$w/b/server"
  if [ "$ext" = "zip" ]; then
    unzip -q "$OUT/ap-$target.zip" -d "$w/x"
  else
    tar -xzf "$OUT/ap-$target.tar.gz" -C "$w/x"
  fi
  cp "$w/x/$exe" "$w/b/server/$exe"
  chmod +x "$w/b/server/$exe"
  python3 - "$w/b/manifest.json" "$VER" "$plat" "$exe" <<'PY'
import json, sys
out, ver, plat, exe = sys.argv[1:5]
m = {
    "manifest_version": "0.3",
    "name": "ap",
    "display_name": "Agent Primitives (ap)",
    "version": ver,
    "description": "Pure-Rust MCP server and CLI: AST read/edit, FTS5 log sieve, headless CDP and Win32 sandbox.",
    "author": {"name": "xgbtxy", "url": "https://github.com/xgbtxy"},
    "repository": {"type": "git", "url": "https://github.com/xgbtxy/ap.git"},
    "license": "MIT",
    "compatibility": {"platforms": [plat]},
    "server": {
        "type": "binary",
        "entry_point": "server/" + exe,
        "mcp_config": {"command": "${__dirname}/server/" + exe, "args": ["mcp"]},
    },
}
json.dump(m, open(out, "w"), indent=2)
PY
  (cd "$w/b" && zip -qr -X "$OUT/ap-mcp-$label.mcpb" manifest.json server)
  rm -rf "$w"
}

build x86_64-pc-windows-msvc    win32  ap.exe zip    windows-x64
build aarch64-apple-darwin      darwin ap     tar.gz darwin-arm64
build x86_64-apple-darwin       darwin ap     tar.gz darwin-x64
build x86_64-unknown-linux-musl linux  ap     tar.gz linux-x64
build aarch64-unknown-linux-gnu linux  ap     tar.gz linux-arm64
ls -l "$OUT"/ap-mcp-*.mcpb
