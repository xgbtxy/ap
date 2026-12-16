# Agent task comparisons and verification gates

## How to read the homepage numbers

The Windows table below is a historical project record across several ap versions. The [project history](HANDBOOK.md) places the app, refactor and document examples in the v1.x series. The table gives individual outcomes without repeated-run distributions or raw agent transcripts. These numbers describe the listed tasks. They cannot establish an expected speedup for v3.1.0, a model ranking or a bill reduction.

- **Time.** Fifteen of the 17 rows give both elapsed times. EventDesk and FlashVault lack a time pair and are excluded. For each remaining row compute `100 × (without − with) / without`. Sort the unrounded percentages and take the eighth. The median is **15.8%** (112.0 s → 94.3 s), with a range of **5.8% to 57.6%**. Each task has equal weight.
- **Tool calls.** The homepage chart uses the Codex CLI app task. Elapsed time dropped by 100.7 s (345.3 → 244.6, 29.2%) and calls by 14 (23 → 9, 60.9%). Both runs passed six checks. The Codex full-stack upgrade saved 13 calls (24 → 11) and 39.3 s (333.6 → 294.3, 11.8%).
- **Current build.** [Replay the v3.1.0 demo](REPLAY.md#two-local-experiments) to check digest size and retained diagnostics. The demo does not execute the historical agent tasks. The byte counts include archive footers. Token estimates and billable usage require separate measurement.

## 首页数字怎么算

下面是项目历次 Windows 对照记录。[版本历史](HANDBOOK.zh-CN.md)把新建应用、重构和文档读取等案例记在 v1.x 阶段。表中没有多轮耗时分布和原始会话。这些单次结果不能用于预测 v3.1.0 在其他项目上的提速、给模型排名或估算账单。

- **耗时。** 17 项里，EventDesk 和 FlashVault 没有成对的耗时。其余 15 项分别按 `100 ×（未用 ap 耗时 − 用 ap 耗时）/ 未用 ap 耗时` 计算。先按未舍入的百分比排序，再取第 8 项。中位数为 **15.8%**（112.0 秒 → 94.3 秒），范围为 **5.8% 到 57.6%**，每项等权。
- **工具调用。** 首页图表取 Codex CLI 新建应用这一项，耗时从 345.3 秒降到 244.6 秒，减少 100.7 秒（29.2%）。调用从 23 次降到 9 次，减少 14 次（60.9%）。两边均通过 6 项验收。Codex 全栈升级是另一项，调用从 24 次降到 11 次，耗时从 333.6 秒降至 294.3 秒，减少 39.3 秒（11.8%）。
- **当前版本。** [v3.1.0 本地演示](REPLAY.zh-CN.md#两个能重放的例子)复验摘要大小和关键诊断，字节数包含归档提示。演示不会重跑表中的历史任务，Token 和实际账单需要单独测量。

---

## 1. Real Windows 11 End-to-End Results (17 Head-to-Head Evaluations)

Measured head-to-head on Windows 11 across `$0` free coding agents and commercial CLIs on beginner 1-sentence prompts, legacy refactors, non-coding office tasks, and empty-directory random apps:

| Coding Agent & Real Task | Without `ap` → **With `ap`** (Speed & Steps) | Code Quality & Self-Correction | Wasted Tokens Avoided |
| :--- | :--- | :---: | :--- |
| **`OpenCode` Free (`$0` `big-pickle`)** · *1-Sentence Prompt* | `430.2s` (`60` calls) → **`182.4s` (`23` calls, 2.36x faster)** | `7/8` *(left `empty-catch`)* → **`8/8` (`0` slop)** | **`-75.1%`** (`1.61M → 402k`) |
| **`Codex` (General Office · No Python)** · *`.docx` + `.xlsx` + `GBK .csv`* | `70.5s` *(binary dump + failed py)* → **`46.5s` (1.52x faster)** | **`5/5` → `5/5`** *(0 binary/GBK crashes via `ap read`)* | **`-54.3%`** (`127k → 58k`) |
| **`Codex CLI` (`gpt-6-astra`)** · *14-File Multi-Module Refactor* | `151.6s` → **`96.6s` (1.57x faster)** | **`7/7` → `7/7`** *(all 5 AST callers + Edge UI synced)* | **`-57.4%`** (`296k → 126k`) |
| **`Codex CLI` (`gpt-6-astra`)** · *From-Scratch Random App* | `345.3s` (`23` calls) → **`244.6s` (`9` calls, -61% steps)** | **`6/6` → `6/6`** *(1-shot Edge CDP check)* | **`-83.3%`** (`1.12M → 186k`) |
| **`Pi CLI` (`deepseek-flash`)** · *Full-Stack Upgrade* | `483.0s` (`81` calls) → **`271.5s` (`70` calls, 1.78x faster)** | **`8/8` → `8/8`** *(`-42.7%` `<thinking>` churn)* | **`-36.7%`** (`3.63M → 2.30M`) |
| **`Codex` (Data & SPA Audit)** · *2,500-Row 2-Sheet `.xlsx` + `GBK .csv` + JS SPA* | `118.4s` *(5x custom XML/py scripts)* → **`94.3s` (1.26x faster)** | **`5/5` → `5/5`** *(cent-exact SQL join + Edge SPA render)* | **`-35.1%`** (`212k → 138k`) |
| **`Codex` (Full-Stack + SQLite Ops · No Python)** · *`.sqlite` + 3,000-Row `.xlsx` + `.log.gz` + JS Bug* | `112.0s` *(.NET ZIP + 4x custom scripts)* → **`94.3s` (1.19x faster)** | **`6/6` → `6/6`** *(1-shot `.gz` `[FATAL]` + SQLite↔XLSX join + `APPEND`)* | **`-28.7%`** (`235k → 167k`) |
| **`Codex` (Native PE DLL + Live TCP Worker + FS Diff + Webhook)** · *PE32+ Exports/Imports/Hex + Cmdline/TCP + Atomic FS Diff + Callback Capture* | `77.70s` *(120-line custom `struct`/socket/HTTP Python script)* → **`73.23s` (1.06x faster, 1-shot PE analysis)** | **`4/4` → `4/4`** *(1-call `ap read *.dll` SHA-256 + exports/imports; worker process untouched)* | *Zero custom PE/ELF parser needed* |
| **`Codex` (Batch Diagnostics + Async CDP Watch)** · *180KB Minified 3-Offset Slice + 5x HTTP Batch + Live CDP Async Console/Network + Quorum Fix* | `89.12s` (`10` calls, custom `capture-audit.mjs`) → **`83.92s` (`8` calls, -20% steps, 0 custom scripts)** | **`5/5` + `--deep` PASS** *(host browser kept alive; 1-shot `--offset`, `probe http --batch-stdin`, `probe cdp --watch-ms`)* | **`-6.0%`** (`135k → 127k`) |
| **`Codex` (Prod SourceMap + JWT Incident Fix)** · *SourceMap v3 VLQ + 500-Line JSONL JWT + Git Diff Gate* | `106.05s` *(custom VLQ + JWT + mutation scripts)* → **`94.36s` (1.12x faster)** | **`5/5` + `100%` Mutation** *(1-shot `--map-pos` + 5-gate `--deep` w/ `guard diff`)* | *Zero custom VLQ / diff audit scripts* |
| **`Codex` (Desktop App & Live CDP Audit)** · *`.asar` + 180KB Minified JS + PE UTF-16LE + Live CDP + 3-Hop Trace* | `98.88s` *(custom Node/WS/ASAR scripts)* → **`83.43s` (1.19x faster, 0 custom scripts)** | **`5/5` → `5/5`** *(`15` vs `4` unit tests + `--deep` PASS, host browser kept alive)* | **`-17.8%`** (`146k → 120k`) |
| **`Codex` (From-Scratch Full-Stack Security & UI)** · *`EventDesk` (SQLite + Desktop/Mobile UI + XSS + Fuzz)* | `0` custom browser scripts *(replaced hand-rolled `test/browser.mjs` via `probe ui` + `smoke`)* | **Mutation Kill Rate: `62.5%` (`5/8`) → `100.0%` (`8/8`)**, **`5/5` (`0` OWASP / `0` 404 / `0` overflow)** | *6-gate proof receipt cut calls `-30.8%` (`13→9`)* |
| **`Codex` (Zero-Hint 18-Module Fault Hunt)** · *`CommerceCore` Voucher Regression (0 File Hints)* | `123.37s` → **`107.59s` (1.15x faster, 1-shot `atlas locate` + `--deep`)** | **`5/5` + `100%` Mutation** *(verified callers via `atlas impact` + active-file `--deep`)* | **`-7.2%`** (`111k → 103k`) |
| **`Codex` (From-Scratch Creation & Deep Test)** · *`FlashVault` Concurrency & Wallet API* | `7` fused calls via `guard verify --deep` | **Test Mutation Kill Rate: `62.5%` (`5/8`) → `100.0%` (`8/8` killed, `10/10` black-box)** | *Killed all 3 surviving boundary/logic bugs* |
| **`Codex` (False-Green Repo Hardening)** · *`OrderGate` Hidden `.only` + `500` Crash + Off-by-1* | `200.6s` → **`183.2s` (faster w/ 5-gate audit)** | **`6/6` + `100%` Mutation + `100%` Chaos Fuzz** *(caught live `500` crash & `.only`)* | *Fused 5 verification gates into 1 pass* |
| **`Codex CLI` (`gpt-6-astra`)** · *Full-Stack Upgrade* | `333.6s` (`24` calls) → **`294.3s` (`11` calls, -54% steps)** | **`8/8` → `8/8`** | **`-65.4%`** (`1.05M → 365k`) |
| **`Pi CLI` (`deepseek-flash`)** · *From-Scratch Random App* | `1,821.1s` → **`1,499.3s` (322s faster)** | `5/6` *(2x silent `catch {}`)* → **`6/6` (`0` slop)** | *Model ran extra subset-sum fuzzer* |

> See also [Windows Agent Kit Benchmarks](./WINDOWS_AGENT_KIT_BENCH.md) and reproducible micro-benchmarks via `ap bench --out bench/results.json` ([`bench/results.json`](../bench/results.json)).

---

## 2. Declarative Mod Verification Showcase Gates (`ap mod verify --all`)

Every official showcase Mod under `mods/` (5 harnesses + 5 tools + 3 model packs = **13 showcase Mods**) and every community Mod PR is gated deterministically by `ap mod verify --all --json` (and `.github/workflows/verify-mod-pr.yml`):

| Verification Gate | Enforcement Rule (in `src/mod_cmd.rs`) | Showcase Contract |
| :--- | :--- | :--- |
| **Strict Schema (`ap-mod.toml`)** | `schema_version = 1`, zero unknown sections/keys, strict slug & semver validation, valid `kind` (`harness` \| `tool` \| `pack`), valid `tool.category` (10) & `tool.mode` (5) | 100% schema valid |
| **Zero-Leak Privacy Scan** | Scans all Mod files (UTF-8 & UTF-16LE/BE) against 8 regexes (`hardcoded_windows_user_path`, `hardcoded_local_d_drive_path`, `hardcoded_unix_home_path`, `hardcoded_wsl_user_path`, `email_address`, `ipv4_address`, `private_key_header`, `api_secret_token`); rejects symlinks & `..` traversal | `0` leaks, `0` symlinks |
| **Deterministic Fixture Match** | `CompiledTransform::apply` on `fixtures/before.<ext>` must byte-normalize equal `fixtures/after.<ext>`, preserving all `verify.must_contain` & `tool.preserve_signals` | 100% deterministic |
| **Token Reduction Floor** | `filter` / `sieve` tool modes require `verify.min_token_reduction_pct >= 60.0` (showcase mods configure `>= 65.0` or `>= 70.0`) | `>= 60.0%` (`est_tokens = bytes.div_ceil(4)`) |
| **Honest Negative-Control Retention** | `fixtures/negative_control.<ext>` must retain `>= verify.min_negative_retention_pct` (default `80.0%`, valid `50.0..=100.0`, showcase mods configure `90.0%`) | `>= 80.0%` default (`90.0%` showcase) |
| **40-Iteration Latency Budget** | Runs 1 warmup + 40 iterations of `CompiledTransform::apply` and enforces `p95_ms < verify.max_p95_ms` (ceiling `5.0 ms`) | `< 5.0 ms` p95 |

Reproduce locally anytime with:

```bash
cargo run --bin ap -- mod verify --all
cargo run --bin ap -- mod verify --all --json
cargo run --bin ap -- mod check --json
```
