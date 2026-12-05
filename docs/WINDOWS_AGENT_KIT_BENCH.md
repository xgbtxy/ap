# `xgbtxy/ap` — Windows-First Coding-Agent Execution & Cage Kit

> **Windows 原生编程代理执行与进程笼套件** | Zero-Dependency Rust Primitives · Engine-vs-Policy · MIT

Modern coding agents on Windows face three chronic bottlenecks: **context-window bloat** from verbose CLI/build logs, **prompt-injection & secret-leakage risk** in unsupervised tool calls, and **desktop UI freezes / runaway child processes** during parallel builds. `xgbtxy/ap` solves all three with standalone, zero-runtime-dependency native binaries.

---

## 1. Core Quantitative Benchmarks (实测量化收益)

| Dimension (维度) | Primitive | Measured Result (实测收益) | Mechanism (核心机制) |
|---|---|---|---|
| **Output Compression (输出压缩)** | `ap sieve` / `ap-hashline` | **80–99%** log reduction; **66.53%** edit payload reduction | Deterministic FTS5/BM25 digest + 2-char content-hashed line anchors (`0` corrupted patches in 75-op A/B bench) |
| **Hook Latency (钩子延迟)** | `ap-hook v0.9.0` | **P95 < 15 ms** fail-open / fail-closed gate | Pre-compiled Rust binary: policy loader, file leases, MemRL recall cache, CaMeL & Unicode/BiDi sentinel |
| **Process Cage (进程隔离笼)** | `ap-winjob v0.8.0` | **0 race**, **0** external Cargo/runtime deps | `CREATE_SUSPENDED` -> Win32 Job Object -> `ResumeThread`; `KILL_ON_JOB_CLOSE`, RAM/CPU/proc caps |
| **Privilege & Secret Isolation** | `ap-winjob v0.8.0` | **Low MIC (`S-1-16-4096`)** + **14** scrubbed env keys | `--low-integrity`, `--restricted-token`, `--clean-env` (`API_KEY`/`TOKEN`/`NODE_OPTIONS`), `--no-net` |
| **Desktop Smoothness (零卡顿调度)** | `ap-winjob v0.8.0` | **EcoQoS + Low Memory/I/O** (`--io-low`) | `BELOW_NORMAL_PRIORITY_CLASS`, `ProcessPowerThrottling`, `ProcessMemoryPriority=2`, `NtSetInformationProcess` |
| **Output-Bomb DoS Protection** | `ap-winjob v0.8.0` | Bounded capture without pipe deadlock | `--max-output-bytes <N>` concurrent pipe draining per stream + atomic timeout reaping (`--timeout-sec`) |

---

## 2. Architecture: Engine-vs-Policy (架构：引擎与策略解耦)

- **Generic Open-Source Engine (`xgbtxy/ap`)**: Ships zero hardcoded local paths, credentials, or org rules. All binaries (`ap.exe`, `ap-winjob.exe`, `ap-hook.exe`) compile cleanly with `0` clippy warnings (`-D warnings`) and pass cross-OS CI stubs on Linux/macOS.
- **User-Owned Policy (`~/.config/agent-os/policy.json`)**: Workspace boundaries, model-tier routing, file-lease exemptions, and protected paths live outside the repository, initialized from `examples/policy.example.json`.
- **One-Command Windows Setup (`scripts/install-windows-agent-kit.ps1`)**:
  - Audits `LongPathsEnabled`, `UTF-8` (`CP 65001` / `PYTHONUTF8`), `NO_PROXY` loopback bypass, and `rust-lld`.
  - Installs `ap.exe` + `ap-winjob.exe` from GitHub Releases or local Cargo source and seeds `policy.json` safely (`-DryRun -Json` supported).

---

## 3. Quick Start (快速上手)

```powershell
# 1. Dry-run environment health check (JSON)
pwsh -NoProfile -File ./scripts/install-windows-agent-kit.ps1 -DryRun -Json

# 2. Install binaries + initialize ~/.config/agent-os/policy.json
pwsh -NoProfile -File ./scripts/install-windows-agent-kit.ps1

# 3. Run an untrusted build/test command inside the Win32 cage
ap-winjob --low-integrity --clean-env --no-net --io-low --max-ram-mb 2048 --timeout-sec 60 --json-receipt -- cargo test
```

## 4. Verification Snapshot (验证门禁)

- **Stage Gate (`verify_all_stage.ps1 -Json`)**: 9/9 modules (3 Rust crates + 6 Python suites), `0` clippy warnings, `hygiene_clean: true` (isolated `CARGO_TARGET_DIR`, zero `target/` or `__pycache__/` leakage), and `0` privacy hits.
