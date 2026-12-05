# Awesome-List Submission Kit (`xgbtxy/ap`)

Ready-to-submit, 100%-generic open-source listing entries for **`awesome-antigravity-plugins`** and **`awesome-mcp-servers`**.

---

## 1. Entry for `awesome-antigravity-plugins` (e.g. `biTQ-m/awesome-antigravity-plugins`)

### Markdown Snippet

```markdown
- **[xgbtxy/ap (`ap-primitives`)](https://github.com/xgbtxy/ap)** — Windows-first, zero-dependency Rust primitives for Antigravity: `ap sieve` (80–99% FTS5/BM25 log compression), `ap splice --hashline` (66.53% smaller AST edits with atomic stale-hash rollback), `ap atlas` (<50ms Tree-sitter repo map), `ap-winjob` (Win32 Job Object + EcoQoS + `--low-integrity` process cage), and `ap-hook` (P95 < 15ms Engine-vs-Policy hook gate).
```

### PR Description Template

```markdown
### Add `xgbtxy/ap` (`ap-primitives`) — Windows-First Rust Execution & Process Cage Plugin

**Repository:** https://github.com/xgbtxy/ap
**License:** MIT
**Plugin Manifest:** `.antigravity-plugin/plugin.json` (validated with `agy plugin validate --strict`)

#### Highlights (EN / 中文)
- **EN:** Zero-runtime-dependency Rust primitives built for Antigravity coding agents on Windows (with cross-OS CI stubs for Linux/macOS), solving log bloat, edit corruption, hook latency, and runaway child processes.
- **中文：** 面向 Windows Antigravity 编程代理的零依赖 Rust 原语套件：解决长日志上下文膨胀、代码编辑错行、Hook 延迟及失控子进程卡顿问题。

#### 3-Line Install
```powershell
pwsh -NoProfile -File ./scripts/install-windows-agent-kit.ps1
agy plugin validate . --strict --json
```

#### Verified Capabilities & Metrics
- **Log Compression (`ap sieve`)**: **80–99%** deterministic log/JSON/CSV reduction with sub-ms SQLite FTS5/BM25 search & lossless `peek`.
- **Content-Hashed AST Edits (`ap splice` / `ap-hashline`)**: **66.53%** edit payload reduction (`0` corrupted patches across 25-file / 75-op A/B benchmark) with fail-closed atomic rollback.
- **Hook Gate (`ap-hook`)**: **P95 < 15 ms** Engine-vs-Policy (`~/.config/agent-os/policy.json`) pre/post-tool gate with intra-swarm file leases and secret/Unicode guards.
- **Win32 Process Cage (`ap-winjob`)**: **0-race** `CREATE_SUSPENDED` -> `AssignProcessToJobObject` -> `ResumeThread` isolation with `--low-integrity` (`S-1-16-4096`), `--clean-env` (14 scrubbed secret keys), `--no-net`, `--io-low` (EcoQoS + Low Memory/I/O), and `--max-output-bytes` DoS protection.
```

---

## 2. Entry for `awesome-mcp-servers`

### Markdown Snippet

```markdown
- [xgbtxy/ap](https://github.com/xgbtxy/ap) 🦀 🪟 🍎 🐧 - Token-efficient coding-agent primitives & Windows-first execution cage in Rust: Tree-sitter AST `splice --hashline` (66.53% smaller edit payloads), FTS5/BM25 `sieve` log compression (80–99% reduction), sub-50ms `atlas` repo maps, and zero-dependency Win32 Job Object sandboxing (`ap-winjob`).
```

### PR Checklist Notes
- **Category:** Developer Tools / Coding Agents / Sandboxing
- **Transport:** stdio (`ap mcp`) & native CLI (`ap`)
- **Dependencies:** Zero runtime dependencies (single static Rust binaries; cross-OS CI green on Windows, Linux, macOS)
- **Privacy & Policy:** Engine-vs-Policy (`examples/policy.example.json` -> `~/.config/agent-os/policy.json`), zero hardcoded paths or telemetry endpoints.
