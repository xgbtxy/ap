# Process-RSI 技术规范（`ap` v3.0.1）

[回放与运行时过滤器选择](REPLAY.zh-CN.md)

[English](./PROCESS_RSI_SPEC.md) · [简体中文](./PROCESS_RSI_SPEC.zh-CN.md) · [架构设计](./ARCHITECTURE.zh-CN.md) · [实测基准](./BENCHMARKS.md) · [AGENTS.md](../AGENTS.md)

本规范定义 `ap relay`、`ap gain`、`ap mine`、声明式三层 Mod 引擎（`src/mod_cmd.rs`）以及自动化 PR 评审门禁（`.github/workflows/verify-mod-pr.yml`）的可机检工程契约。

---

## 1. 零 Token 跨智能体交接胶囊（`ap relay`）

实现位于 `src/relay.rs`。在 `<dir>/.ap/` 下确定性打包工作区状态，使开发者或编排器在约 1 秒内无损切换编程智能体，无需消耗大模型摘要 Token。

### 1.1 CLI 契约
```bash
ap relay pack [--out .ap/RELAY.md | --watch FILE] [--dir .] [--json]
ap relay show [--dir .] [--json]
ap relay resume --to <antigravity|codex|pi|claude|opencode|clipboard> [--watch FILE] [--dir .] [--json]
```

可选的 `--watch FILE` 只支持默认交接文件。打包时把工作区内一个不超过 16 MiB 的普通文件的相对路径和字节一起计算 BLAKE3 摘要，保存在 `watch_fingerprint` 及 Markdown 第二行。恢复时由调用方再次提供路径。缺少路径、文件不可读或摘要不符时，退出码为 1，不生成片段也不复制到剪贴板。`watch_verified: true` 仅代表该文件匹配。未设置时沿用原有流程。

- **路径安全（`validate_safe_path`）**：拒绝空路径、父级目录穿越（`..`）以及任何符号链接路径/输出目录。
- **字符上限（`RELAY_MD_MAX_CHARS = 1500`）**：`render_relay_markdown` 通过 `enforce_char_cap` 强制不超过 `1500` 字符（超出时截断并追加 `\n...[truncated]`）。

### 1.2 胶囊产物（`.ap/RELAY.md` 与 `.ap/relay.json`）
`ap relay pack` 同时生成 `.ap/RELAY.md`（`<= 1,500` 字符）和 `.ap/relay.json`（`RelayPayload`，`schema_version: 1`）：
- **Git 状态**：`is_git`、`git_branch`、`git_head`（10 位短提交号）、`changed_files`（来自 `git status --porcelain`，最多 10 项）。
- **AST 热点**：通过 `ap_atlas::scan_workspace` 提取前 6 个高权重文件（`path`、`dirty` 及最多 3 个 `symbols`）。
- **Baton 记忆**：读取 `.baton/state.json`（`goal`、`next_step`、最近 3 条 `facts` 与 `deadends`）及 `.baton/graph.json`（最近 3 条 `claims` 或 `evidence`），跳过符号链接。
- **统计快照**：读取 `stats.jsonl`（上限 `4 MiB` / `100,000` 条事件）生成 `total_calls`、`error_count`、`windows_heals`。
- **自动推导 `verify_cmd`**（按优先级）：`Cargo.toml` -> `cargo test`、`pyproject.toml`/`pytest.ini` -> `pytest`、`package.json` -> `npm test`、`go.mod` -> `go test ./...`、`Makefile` -> `make test`，否则回退 `git status -s`（Git 仓）或 `ap atlas .`（非 Git 目录）。

### 1.3 六种 `RelayTarget` 渲染器（`ap relay resume --to <target>`）
| 目标宿主 | 渲染封装格式 |
| :--- | :--- |
| `antigravity` | `[Antigravity Relay Handoff]\n{md}\n\nNext: Resume from Goal/Verify above using \`ap splice\` / \`ap sieve\`.` |
| `codex` | `<INSTRUCTIONS>\n# Codex Session Handoff\n{md}\n</INSTRUCTIONS>` |
| `pi` | `## Pi Session Relay\n{md}\n\nTip: Run the Verify command above before final report.` |
| `claude` | `<handoff source="ap-relay">\n{md}\n</handoff>` |
| `opencode` | `# OpenCode Context Relay\n{md}` |
| `clipboard` | 原始 `{md}` |

---

## 2. 跨智能体统一收益账单（`ap gain` / `ap stats`）

实现位于 `src/stats.rs`。

```bash
ap gain [--json] [--reset] [--since-hours <N>] [--home <DIR>]
```

将本地 `stats.jsonl` 节省统计（尾部截断 `32 MiB` / `250,000` 条事件）与 `compute_cross_harness_gain`（`harnesses_detected`、`prompt_cache_hit_pct`、`cache_savings_usd`、`total_tokens`、`turns_with_usage`、`kv_cache_cold_drops`、`prevented_derailments` 以及单事件上限 `64 KiB` 的 `context_tokens_saved`/`context_usd_saved`/`context_raw_bytes`，防止全盘扫描虚高金额）合并输出。全程 100% 本地运行，零云端请求。

---

### 2.1 同输入对照

`ap sieve run|pipe --compare NAME [--keep TEXT]...` 将一次调用记为一条 sieve 事件。归档成功时附加可选的 `baseline_bytes`，表示同一次输入的默认摘要字节数。只有候选正文满足检查且含提示的完整结果严格更短时，才以 `mod:NAME` 返回它。普通调用及旧记录不需要此字段。原文和匹配条件不会复制到对照统计字段中。

`ap gain --observed --json` 按调用方标注的宿主、模型家族、命令聚合。`compared` 是有默认字节数的 sieve 事件数，`selected` 是其中采纳候选的次数，`bytes_avoided` 是采纳时相对默认摘要少返回的总字节数。它们不参与费用推算。完整判断和回滚见[同一次命令，比较两种摘要](REPLAY.zh-CN.md#同一次命令比较两种摘要)。

`mcp` 与 `rows` 分开，按已知的顶层工具名、宿主和模型家族汇总 `calls`、`failed`、`previews`、`elapsed_ms` 和 `returned_bytes`。只统计已落盘且带有成功状态的 MCP 事件。`previews` 是成功的直接 `ap_edit` 预览次数，包含在 `calls` 中。[复验一个编辑任务](REPLAY.zh-CN.md#预览一次中文改动再交接)。

v3.0.1 的 `timings` 按显式来源标签、命令或工具名汇总 `exec`、sieve 操作和已知顶层 MCP 工具。它与另两张表有重叠。只统计同时有 `ms` 和 `ok` 的记录，0 毫秒有效。分位数采用最近秩。`nonzero` 表示未成功次数，`slow_nonzero` 表示其中达到 `slow` 门槛的次数，含恰好等于 `slow_ms` 的记录，门槛目前为 30000 毫秒。旧记录中占位字节不影响耗时统计。

已测量的 sieve 摘要新增 `sieve_timing.action`（`run` 或 `pipe`），仅 `run` 记录 `capture_ms`。`breakdown` 只统计有完整分段且采集时间不超过总耗时的记录。每条记录将耗时减去采集时间，累加到 `processing_ms`，不含写统计日志和最终打印。缺少分段时省略该字段。[复验一次运行](REPLAY.zh-CN.md#时间花在哪了)。

## 3. 本地零遥测摩擦挖掘器（`ap mine`）

实现位于 `src/mine.rs`。

```bash
ap mine [--home <DIR>] [--top 5] [--max-sessions 50] [--format md|json] [--json]
```

- **读取边界**：通过 `audit_home_ex` 每个检测到的宿主最多扫描 `max_sessions` 个会话，并读取 `stats.jsonl` 尾部最新 `16 MiB`（`MAX_MINE_STATS_BYTES`）/ `200,000` 条事件（`MAX_MINE_STATS_EVENTS`）。
- **隐私红线**：仅输出严格脱敏的聚合计数（`Counters` 与合规化后的 `stat-<kind>` 标识 `^[a-z0-9_-]{1,32}$`），绝不输出提示词、文件路径、原始命令或密钥。
- **候选排序**：按 `friction_score` 对 7 类内置摩擦桶与高噪 `stat-<kind>`（仅统计报错、自愈及超出每调用 `8 KiB` 健康基线的溢写字节，排除正常高频调用干扰）排序，直接生成 `ap mod init tool <name>` 指令与 `agent_brief`。

---

## 4. 声明式 Mod 引擎（`ap mod`）与 `ap-mod.toml` v1 规范

实现位于 `src/mod_cmd.rs`。

### 4.1 CLI 子命令
```bash
ap mod list [--dir <PATH>] [--json]
ap mod verify [<DIR>] [--all] [--dir <PATH>] [--json]
ap mod init <harness|tool|pack> <slug> [--category <CAT>] [--dir <PATH>] [--json]
ap mod install <SRC_DIR> [--dir <DEST>] [--json]   # 验证通过后安装至 .ap/mods/<slot>/<name>
ap mod check [--dir <PATH>] [--json]               # 检查健康度、重名冲突、符号链接与契约
```

### 4.2 `ap-mod.toml` 规范（`schema_version = 1`）
允许的顶层表：根表（仅允许 `schema_version`）、`[mod]`、与 `mod.kind` 唯一对应的插槽表（`[harness]` | `[tool]` | `[pack]`），以及可选的 `[transform]` 和 `[verify]`。任何未知表或未知键均直接报错。

- **`[mod]`（必填）**：
  - `name` *（必填，字符串）*：匹配 `^[a-z0-9][a-z0-9_-]{0,63}$` 的小写 slug。
  - `version` *（必填，字符串）*：语义化版本 `MAJOR.MINOR.PATCH`。
  - `kind` *（必填，字符串）*：`"harness"` | `"tool"` | `"pack"`。
  - `summary` *（必填，非空字符串）*。
  - `schema_version` *（可选，整数）*：必须为 `1`（默认继承根 `schema_version` 或 `1`）。
  - `license` *（可选，非空字符串）*、`authors` *（可选，字符串数组）*、`tags` *（可选，字符串数组）*、`min_ap_version` *（可选，semver）*。
- **`[harness]`（`kind = "harness"` 时必填，禁止同时存在 `[tool]`/`[pack]`）**：
  - `target` *（必填，slug）*、`upstream_compat` *（必填，非空字符串）*、`config_paths` *（必填，非空相对路径数组）*、`relay_wire` *（必填，相对路径）*。
  - 可选：`cli_bin`、`hook_wire` *（相对路径）*、`extension_wire` *（相对路径）*、`mcp_wire`、`patch_check`、`hook_events` *（字符串数组）*、`capabilities` *（字符串数组）*。
  - 所有相对契约路径（`config_paths`、`relay_wire`、`hook_wire`、`extension_wire`）均拒绝空串、`..`、前导 `/` 或 `\` 以及 Windows 盘符前缀。
- **`[tool]`（`kind = "tool"` 时必填，禁止同时存在 `[harness]`/`[pack]`）**：
  - `category` *（必填）*：属于 **10 大分类**之一：`cli`、`browser`、`database`、`gui`、`debugger`、`office`、`build`、`cloud`、`mcp`、`custom`。
  - `mode` *（可选，默认 `"filter"`）*：属于 **5 种模式**之一：`filter`、`sieve`、`wrapper`、`bridge`、`mcp`。（其中 `wrapper`、`bridge`、`mcp` 要求 `entrypoint` 或 `mcp_tool` 至少一项非空。）
  - `target_commands` *（必填，非空字符串数组）*。
  - 可选：`entrypoint`、`mcp_tool`、`preserve_signals` *（字符串数组）*。
- **`[pack]`（`kind = "pack"` 时必填，禁止同时存在 `[harness]`/`[tool]`）**：
  - `model_family` *（必填，非空字符串）*、`context_budget_tokens` *（必填，整数 `>= 1024`）*。
  - 可选：`strict_json_schema` *（布尔，默认 `true`）*、`mcp_profile` *（`full` | `core` | `scoped` | `audit` | `deferred`）*、`verify_gates` *（字符串数组）*、`reasoning_preset` *（字符串）*。
- **`[transform]`（可选）**：
  - `drop_line_regexes` *（字符串数组）*、`keep_line_regexes` *（字符串数组）*、`collapse_repeats` *（布尔，默认 `false`）*、`max_lines` *（整数 `>= 1`）*、`json_keep_keys` *（字符串数组）*。
- **`[verify]`（可选）**：
  - `min_token_reduction_pct` *（浮点 `0.0..=99.9`）*：`tool.mode = "filter" | "sieve"` 强制要求 `>= 60.0`；`filter`/`sieve` 或 `[transform]` 含规则时默认 `60.0`，否则默认 `0.0`。
  - `max_p95_ms` *（浮点，范围 `(0.0, 5.0]`）*：默认 `5.0`。
  - `min_negative_retention_pct` *（浮点，范围 `50.0..=100.0`）*：默认 `80.0`。
  - `must_contain` *（字符串数组）*：转换输出必须包含的字面量信号。

---

## 5. 确定性转换流水线（`CompiledTransform::apply`）

所有正则在 `CompiledTransform::compile` 中一次性预编译。`apply(input)` 按以下 5 个确定性阶段执行：
1. **换行归一化**：将 `\r\n` 统一替换为 `\n`。
2. **可选 JSON/JSONL 键裁剪（`json_keep_keys`）**：当 `json_keep_keys` 非空且输入可解析为 JSON 对象/数组或 `>= 2` 行 `{...}` JSONL 时，递归移除 `null` 值并仅保留 `json_keep_keys` 中的字段（JSON 美化输出，JSONL 单行输出）。非 JSON 文本原样透传至下一阶段。
3. **行级正则过滤（`drop_line_regexes` / `keep_line_regexes`）**：
   - 匹配 `keep_line_regexes` 的行无条件保留（优先级高于 `drop_line_regexes`）。
   - 若 `drop_line_regexes` 非空，丢弃匹配且未被 `keep` 命中的行。
   - 若 `drop_line_regexes` 为空而 `keep_line_regexes` 非空，仅保留被 `keep` 命中的行。
4. **重复折叠（`collapse_repeats = true`）**：连续重复的非空行合并为 `<line> (x<count>)`，连续空行合并为 1 个空行，并裁剪末尾多余空行。
5. **行数封顶（`max_lines`）**：当 `lines.len() > limit` 且 `limit >= 4` 时，保留 `head = limit - tail - 1` 与 `tail = limit / 3`，中间插入 `... [truncated <omitted> lines by ap-mod max_lines=<limit>] ...`；`limit < 4` 时直接截断。非空结果末尾保留 `\n`。

---

## 6. 验收门禁、负向对照组与隐私正则契约

`ap mod verify` 对每个 Mod 执行以下确定性门禁：
1. **防符号链接与有界遍历**：根目录、`ap-mod.toml`、`mods/` 及任意子目录/文件禁止符号链接（`discover_mod_dirs` 最大深度 3；`validate_safe_user_path` 拒绝 `..` 与 NUL 字节）。
2. **隐私正则扫描（`scan_mod_files_for_privacy`）**：自动解码 UTF-8 与 UTF-16LE/BE，使用 8 条静态正则扫描 Mod 目录内全部文件（每个 Mod 最多报告 10 条违规）：
   - `hardcoded_windows_user_path`：`(?i)\b[cd]:[\\/](?:users|documents and settings)[\\/][a-z0-9._-]+`
   - `hardcoded_local_d_drive_path`：`(?i)(?:^|[\s\x22'=:(])d:[\\/][a-z0-9._-]+`
   - `hardcoded_unix_home_path`：`(?i)(?:^|[\s\x22'=:(])/(?:users|home)/[a-z0-9._-]+`
   - `hardcoded_wsl_user_path`：`(?i)/mnt/[cd]/users/[a-z0-9._-]+`
   - `email_address`：`(?i)\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,12}\b`
   - `ipv4_address`：`\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b`
   - `private_key_header`：`BEGIN\s+(?:[A-Z0-9]+\s+)?PRIVATE\s+KEY`
   - `api_secret_token`：`\b(?:gh[opusr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|AIzaSy[0-9A-Za-z_-]{33}|xox[baprs]-[0-9A-Za-z-]{20,}|sk-(?:proj-|live-)?[A-Za-z0-9_-]{20,})\b`
3. **用例匹配（`fixtures/before.<ext>`、`fixtures/after.<ext>`）**：
   - 当 `tool.mode` 为 `filter`/`sieve` 或 `[transform]` 含规则时必填。
   - 要求 `normalize_fixture_text(actual) == normalize_fixture_text(expected_after)`，且保留全部 `verify.must_contain` 与 `tool.preserve_signals`。
   - Token 估算公式：`est_tokens(s) = if s.is_empty() { 0 } else { s.len().div_ceil(4).max(1) }`，强制 `token_reduction_pct >= verify.min_token_reduction_pct`（`filter`/`sieve` 下限 `60.0%`）。
4. **40 次迭代延迟门禁（`VERIFY_BENCH_ITERS = 40`）**：先预热 1 次再执行 40 次 `compiled.apply(&before_raw)`，取第 `((40 * 95).div_ceil(100)).saturating_sub(1)` 项为 `p95_ms`（精度 0.001 ms），要求 `p95_ms < verify.max_p95_ms`（上限 `5.0 ms`）。
5. **诚实负向对照组（`fixtures/negative_control.<ext>`）**：存在时对其执行 `compiled.apply`，要求输出非空且 `retention >= verify.min_negative_retention_pct`（默认 `80.0%`，合法区间 `50.0..=100.0`）。

---

## 7. 上游宿主挂载面（`mods/harnesses/`）

| 宿主 Mod | 上游兼容版本 | 配置与扩展挂载面 | Hook / 补丁契约 |
| :--- | :--- | :--- | :--- |
| **`codex`** (`openai/codex`) | `openai/codex >=0.1.0` | `.codex/hooks.json`、`.codex/AGENTS.md`、`.agents/skills`、`ap mcp --profile core` | `SessionStart`、`PreToolUse`、`PostToolUse`；空目录扫描超时守卫、`gpt-6.3` 探测、Relay 桥 |
| **`antigravity`** | `antigravity >=2.39.0` | `.gemini/config/hooks.json`、`.gemini/config/GEMINI.md`、`.agents/skills`、`ap mcp --profile core` | `SessionStart`、`PreToolUse`、`PostToolUse`、`Stop`；`<5ms` Hook 护盾、`>150K` 栅格图拦截 |
| **`pi`** (`pi-coding-agent`) | `pi-coding-agent >=1.5.0` | `.pi/agent/AGENTS.md`、`.pi/agent/extensions/ap-accelerator.ts`、`.agents/skills`、`ap mcp --profile scoped` | `before_agent_start`、`tool_call`、`tool_result`；`patch_check = "ap pi status --json"` |
| **`claude-code`** | `claude-code >=1.0.0` | `.claude/settings.json`、`.claude/CLAUDE.md`、`.claude/skills`、`ap mcp --profile scoped` | `PreToolUse`、`PostToolUse`、`Stop`；缓存前缀固化的精简 MCP、Undo 快照 |
| **`opencode`** | `opencode >=0.1.0` | `.config/opencode/AGENTS.md`、`.config/opencode/skills`、`.agents/skills`、`ap mcp --profile core` | AST 优先 `ap atlas` 导航、UTF-8 Shell 自愈、Relay 桥 |

---

## 8. 自动化 PR 评审门禁（`.github/workflows/verify-mod-pr.yml`）

当 `push` 至 `main` 或 `pull_request` 改动 `mods/**`、`src/mod_cmd.rs` 或 `.github/workflows/verify-mod-pr.yml` 时自动触发：
1. `cargo fmt --all -- --check`
2. `cargo clippy --workspace --all-targets -- -D warnings`
3. `cargo test --workspace -- --test-threads=2`
4. `cargo build --bin ap && ./target/debug/ap mod verify --all --json > mod-verify-report.json`
5. 生成 `mod-scorecard.md`（带 `<!-- ap-mod-verify-scorecard -->` 标记，逐 Mod 列出 `Token Savings`、`Neg-Control Retention` 与 `20-Iter p95`），写入 `GITHUB_STEP_SUMMARY` 并幂等更新 PR 评论（Fork 只读令牌时自动降级为仅 Job Summary）。
