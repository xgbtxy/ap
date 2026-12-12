# 实战提效手册：免费与主流编程智能体的一行纯 Rust 接入指南（`ap` v2.94）

[English](./PLAYBOOK.md) | [简体中文](./PLAYBOOK.zh-CN.md) · [演进总手册](./HANDBOOK.zh-CN.md) · [架构深潜](./DESIGN.zh-CN.md) · [共同维护](../CONTRIBUTING.zh-CN.md) · [PR 模板](../.github/PULL_REQUEST_TEMPLATE.md)

`agent-primitives`（`v2.94`）交付为**单个零依赖原生 Rust 可执行文件（`ap` / `ap.exe`）**，静态内嵌 **6 语言 Tree-sitter 语法器**（`Py`/`TS`/`JS`/`Go`/`Rust`/`C`）、**内置 SQLite FTS5/BM25**、**纯 Rust 无头 Edge/Chrome CDP 引擎**、**万能文件/二进制/归档/网络审计器**以及**完整 MCP `2025-11-25` / `2025-06-18`（37 工具）标准服务端（`ap mcp`）**——用户电脑**无需安装 Python、Node、Playwright 或 Rust 编译器**。

---

## 1. 零配置一行命令接入（15+ 智能体开箱即用）

```bash
# macOS / Linux（自动识别并接线 OpenCode、Qwen、Gemini CLI、Goose、Pi、Codex、Antigravity、Claude、Grok、Cursor、Windsurf、VS Code、OpenClaw、Hermes）：
curl -fsSL https://raw.githubusercontent.com/xgbtxy/ap/main/install.sh | sh
```

```powershell
# Windows PowerShell：
curl.exe -fsSL https://raw.githubusercontent.com/xgbtxy/ap/main/install.ps1 | iex
```

```bash
# 仅接入当前项目目录，按需挂载第 3 层模型 × 框架适配，或应用 Pi 补丁：
ap init --here -a opencode --mcp-profile core
ap init -a cursor --mcp-profile deferred --model-profile small
ap profile show                            # 查看第 1 层底座 + 第 3 层按需模型/宿主参数
ap profile set --model deepseek --apply    # 按需组装 Core + DeepSeek 缓存/脱水配置
ap profile recommend                       # 基于本地零隐私多宿主日志推荐按需适配组合
ap profile reset                           # 一键清除声明式覆盖配置，恢复底座默认
ap pi patch                                # 幂等应用 22 项 Pi v1.5+/v1.6 运行时补丁

# 随时一行无损卸载（完整保留你原有的个人配置）：
ap uninstall          # 或卸载当前项目：ap uninstall --here
```

### 原生支持的免费开源与商业智能体矩阵（$0 零 Key 即可提效）

使用当前用户的默认主目录时，`ap init --agent auto` 和 `ap doctor` 通过 PATH 中的 `gemini` 或已有的 `~/.gemini/settings.json` 识别 Gemini CLI。Antigravity 也会创建 `~/.gemini`，因此仅有这个目录时不会再选中 Gemini CLI。首次接入且两项条件都不满足时，可显式运行 `ap init --agent gemini-cli`。

- **OpenCode（`opencode`）**：自动写入 `opencode.json` 启用 `ap mcp`。哪怕使用 `$0` 免费模型（`opencode/big-pickle`、`glm-5.3-flash-free`、`deepseek-flash`），也能直接调用结构化工具，彻底告别 Windows 引号报错。
- **Qwen Code（`qwen`）与 Google Gemini CLI（`gemini`）**：自动向 `~/.qwen/settings.json` 与 `~/.gemini/settings.json` 注入 `"trust": true` 的 `ap mcp` 配置，免去每次弹窗确认。
- **Pi（`pi`）与 Goose（`goose`）**：自动同步 `~/.pi/agent/skills/`、`"exposure": "codemode"` 的 `mcp.json`、零前导词膨胀的 `zz-ap-accelerator.ts`，以及 **`ap pi status|patch|restore` 22 项运行时补丁**。
- **Claude Code、Codex、Antigravity、Grok、Cursor、Windsurf、VS Code、Claude Desktop、OpenClaw、Hermes**：自动接入 MCP（`--mcp-profile full|core|deferred`）、极简路由及 `<2ms` `exit 2` / JSON Hook（含 `rtk` 式测试日志自动脱水）。

---

## 2. 37 个原生 MCP 2025-06-18 工具（`--profile full|core|deferred`）与 CLI 原语协同矩阵

| 能力域（`ap mcp` + CLI） | 直接消除的模型思考与 OS 卡点 | 典型延迟 |
| :--- | :--- | ---: |
| **万能直读 / 结构化 AST 检索 / SQL**（`ap read`、`ap search --ast --pat`、`ap query`） | Tree-sitter `--symbol`/`--outline` + 12 文件批读；`--ast` 元变量与节点检索（`fetch($URL, $$$)`、`$X == $X`、`kind:call`）+ `--code-only --no-tests --exclude` 过滤注释/字符串/单测噪音；Office/PDF/SQLite/`.asar`/`.map` VLQ；PE32+/ELF64（`--xref`/缓解审计/MS-RPC UUID/Go `.gopclntab`）；Java `.class`/`.jar`/`.NET CLR`/`--proto`/`--diff`/`--hex`；JS `--routes`/chunks/`--jwt`/脱敏 `--secrets`；免 Python 跨表 SQLite SQL。 | `1–20 ms` |
| **定向 / 依赖图 / 死代码审计 / 单测**（`ap_orient`、`ap_impact(file=..., dead=true)`、`atlas deps/changes/history`） | Personalized PageRank 核心地图、`<40ms` 跨文件 `atlas deps --dead`（出站导入/多跳被引用/循环依赖 + 孤立模块与未用符号）、`<60ms` 9 轴表面图、`<25ms` 故障定位、`atlas changes` 精选单测及 `atlas history`。 | `6–60 ms` |
| **AST 改写、Hashline 锚点、Codex Diff 与检查点**（`ap_edit`、`ap read --hashline`、`ap splice view/apply --hashline/rename/rewrite/check --hook`、`ap undo`） | 纯 Rust Hashline（`11:a3\|...` / `@@ HASHLINE:` / `anchor`，过期哈希闭环拦截与同文件多 Hunk 自底向上原子批改）、Codex `*** Begin Patch` 与 Unified Diff、Tree-sitter `rename` 与 `rewrite`（`, $$$ARGS` 自动消去）、6 语言预检、`<5ms` `PostToolUse` 钩子，以及 `ap undo --save/--diff/--keep` 命名快照。 | `0.7–15 ms` |
| **运行时、资源笼、网络与双端 UI 质检**（`ap_smoke`、`ap probe smoke/ui/cdp/http/ws/tls/tcp/listen/ps/fs/mutate/fuzz`、`ap-winjob`） | 空闲端口托管 + 进程树清零；独立零依赖 `ap-winjob` Win32 Job Object 内存/CPU 内核笼；无头 Edge/Chrome 桌面+移动 UI/4xx-5xx 巡检；非侵入式实时 `cdp --watch-ms`；单发/批量/并发竞态/CORS/CDP 会话复用 `http` 质检；RFC 6455 `ws --origin-matrix`；AST 变异测试与接口混沌 Fuzz。 | `0.2–4.5 s` |
| **深度六门禁、策略 Hook、供应链与压缩**（`ap_verify`、`ap guard verify --deep/sec/ai-surface/diff/pack`、`ap-hook`、`ap exec`、`ap sieve`） | 单次跑通 6 重门禁（测试 + `.only` 拦截 + OWASP/供应链 `sec` + `<50ms` `ai-surface` 信任边界审计 + 含破坏性 API 变更预警的语义 `diff` + 契约 + `mutate`）、引擎-策略分离 `ap-hook --validate-policy`（`examples/policy.example.json`）、`3x` 熔断、Windows/PS/`sed`/`head`/`tail` 自愈与 `-98.8%` 脱水。 | `<2 ms` (+测试) |
| **Pi 运行时、证据图与微记忆**（`ap pi`、`ap baton observe/hypothesis/revise/graph/promote/frontier`、`ap recall match/sync/feedback`） | 22 项幂等 Pi v1.5+/v1.6 运行时补丁与缓存中立 `zz-ap-accelerator.ts`、证据驱动调查图含漂移失效（`0.53ms` / `<500` tok）、两阶段 FTS5 微记忆含 Laplace 效用反馈与负向规则保底槽、增量 `recall sync` 及正交探索前沿。 | `<15 ms` |

---

## 3. 自检体检与基于本地日志的共同维护（`ap doctor` / `ap stats` / `ap audit`）

```bash
# 1. 一键核验运行环境、6 语言语法器、无头浏览器、智能体接线与 Pi 22 项补丁状态：
ap doctor

# 2. 查看 100% 本地离线省流与防翻车账本：
ap stats

# 3. 多 Agent 横向对比过程损耗（0 字节外传）：
ap audit --compare

# 4. 生成 100% 离线、零隐私泄露的纯数字“卡点→源码”共同维护简报（覆盖 6 款 Agent）：
ap audit --maintainer
```

如果你想让自己的 AI 基于「四源递归自我改进闭环 + 高可读性 PR 规范」一起维护 `ap`，请看 **[CONTRIBUTING.zh-CN.md](../CONTRIBUTING.zh-CN.md)** 与 **[.github/PULL_REQUEST_TEMPLATE.md](../.github/PULL_REQUEST_TEMPLATE.md)**。
