<div align="center">
  <img src="./assets/logo.svg" width="60" height="60" alt="ap logo" />
  <h1>ap</h1>
  <p><strong>模型厂商迭代权重（RSI Weights），<code>ap</code> 进化执行闭环（RSI Loop）。</strong></p>
  <p>单个零依赖 Rust 二进制：把冗长日志、Windows/Shell 报错与跨框架摩擦转化为秒级提速、1 秒交接胶囊与声明式 Mod。</p>
  <p>
    <a href="https://github.com/xgbtxy/ap/actions/workflows/ci.yml"><img src="https://github.com/xgbtxy/ap/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
    <a href="https://github.com/xgbtxy/ap/releases/latest"><img src="https://img.shields.io/github/v/release/xgbtxy/ap?color=22c55e&label=%E7%9B%B4%E6%8E%A5%E4%B8%8B%E8%BD%BD" alt="Latest Release" /></a>
    <img src="https://img.shields.io/badge/%E5%B9%B3%E5%8F%B0-Windows%20%7C%20macOS%20%7C%20Linux-0ea5e9" alt="Platform" />
    <img src="https://img.shields.io/badge/%E8%BF%90%E8%A1%8C%E6%97%B6%E4%BE%9D%E8%B5%96-0%20(Rust%20%E5%8D%95%E6%96%87%E4%BB%B6)-f59e0b" alt="Zero Dependencies" />
    <a href="./LICENSE"><img src="https://img.shields.io/badge/license-MIT-64748b" alt="MIT License" /></a>
    <a href="https://glama.ai/mcp/servers/xgbtxy/ap"><img src="https://glama.ai/mcp/servers/xgbtxy/ap/badges/score.svg" alt="ap MCP server on Glama" /></a>
  </p>
  <p>
    <a href="./README.md"><strong>English</strong></a> · <strong>简体中文</strong> · <a href="./docs/BENCHMARKS.md">实测基准</a> · <a href="./CONTRIBUTING.zh-CN.md">参与共建</a> · <a href="https://github.com/xgbtxy/ap/releases/latest">安装包下载</a>
  </p>
  <img src="./assets/ap-demo.svg" width="640" alt="ap terminal demo: atlas, splice, sieve" />
  <img src="./assets/hero-comparison.zh-CN.svg" width="100%" alt="未装 ap 与安装 ap 对比" />
</div>

---

## 一眼看懂的实测效果

**噪声脱水前后对比（`cargo test` 刷屏在 `< 2 ms` 内压缩，真实报错一条不丢）：**

```text
压缩前（原始构建输出：184 行，约 2,400 tokens）            压缩后（ap sieve / Mod 过滤：4 行，节省 -95% tokens）
  Compiling serde v1.0.219 ...                           panicked at src/retry.rs:64:9: backoff overflow
  test net::pool::tests::keepalive ... ok                test result: FAILED. 18 passed; 1 failed
  ...（180+ 行通过项与下载刷屏）...
```

**跨智能体本地收益账单（`ap gain` —— 演示输出，100% 离线，零云端上传）：**

```text
+----------------------------------------------------------------------+
|  ap gain — Unified Process-RSI Scorecard (100% Local, Zero Upload)   |
+----------------------------------------------------------------------+
  Harnesses Detected   : codex, antigravity, pi, claude-code
  Tokens Saved         : ~186,800 (142,300 diet + 44,500 retry avoided)
  Est. USD Saved       : Gemini $0.2335 | GPT $0.4670 | Claude $0.5604 (+$1.84 KV cache)
  KV Prompt Cache Hit  : 96.4% (312 turns, 2 cold drops)
  Prevented Derailments: 19 total (11 Windows heals, 8 quality gates)
  Log Clutter Filtered : 612.4 KB -> 19.2 KB (-96.9%, ~18.4s wall time saved)
+----------------------------------------------------------------------+
```

---

## 15 秒极速上手

不需要 Python、Node 或 Docker。一行命令装好单文件 `ap`，现有编程工具自动接管提速：

```powershell
# Windows（PowerShell）
curl.exe -fsSL https://raw.githubusercontent.com/xgbtxy/ap/main/install.ps1 | iex
```

```bash
# macOS / Linux
curl -fsSL https://raw.githubusercontent.com/xgbtxy/ap/main/install.sh | sh
```

<details>
<summary><strong>更多安装方式（Scoop、Homebrew、Docker、官方 MCP Registry、Antigravity 插件）</strong></summary>

- **Scoop（Windows）：** `scoop bucket add xgbtxy-ap https://github.com/xgbtxy/ap && scoop install xgbtxy-ap/ap`
- **Homebrew（macOS/Linux）：** `brew tap xgbtxy/ap https://github.com/xgbtxy/ap && brew install ap`
- **Docker / GHCR MCP（`linux/amd64` + `linux/arm64`）：** `docker run -i --rm ghcr.io/xgbtxy/ap:latest`
- **官方 MCP Registry：** `io.github.xgbtxy/ap`（[Glama 页面](https://glama.ai/mcp/servers/xgbtxy/ap)）
- **Antigravity 插件：** 运行 [`plugin/plugin.json`](./plugin/plugin.json) 同目录下的 [`plugin/install.ps1`](./plugin/install.ps1) 或 [`plugin/install.sh`](./plugin/install.sh)

</details>

日常只需记住这四句（其余全自动在后台生效）：

```bash
ap init                          # 自动识别本机智能体、挂载 Hook 与 MCP 档位
ap gain                          # 查看省下的 Token、费用、KV 缓存命中与拦截崩溃数
ap relay pack && ap relay resume --to codex   # 1 秒生成 <=1,500 字符跨工具交接胶囊
ap mine                          # 离线挖掘本机最高频浪费点并生成 Mod 脚手架指令
```

---

## 三层解耦架构（为什么 `ap` 越用越强、永不过时）

### 第 1 层：日常开箱即用提速底座
跑完 `ap init` 后照常对话即可，底层物理瓶颈由单个 Rust 核心自动兜底：
- **`init` / `relay` / `gain`**：一键接好 15+ 宿主，打包 `<=1,500` 字符交接胶囊（`.ap/RELAY.md`），量化离线收益。
- **`atlas` / `undo` / `exec`**：`<50ms` Tree-sitter 代码结构图、无 Git 安全快照撤回、UTF-8/PowerShell 防崩溃执行与日志脱水。
- **内置专业工具**：`scan`（28 条零误报安全与后量子 CBOM 规则）、`mcp`（39 个强类型工具及瘦身 `--profile`）、`read`（直读 `.docx`/`.xlsx`/`.pdf`/二进制）、`query`（免 Python SQL）、`probe`（HTTP/WS/CDP/Win32）。

### 第 2 层：抗升级的宿主 Mod（`mods/harnesses/`）
官方 CLI 迭代极快，外部插槽能解决的绝不侵入核心二进制。[`mods/harnesses/`](./mods/harnesses) 为 **Codex**、**Antigravity**、**Pi**、**Claude Code**、**OpenCode** 提供声明式外部 Hook、扩展与 `.ap/RELAY.md` 桥接，官方更新后依然稳固。

### 第 3 层：按需适配任意工具与模型（`mods/tools/` & `mods/packs/`）
**不必等模型厂商更新。用 `ap mine` 挖出卡点，用 `ap mod verify` 验通，直接发一个 Mod。**
- **工具 Mod（[`mods/tools/`](./mods/tools)）**：封装高噪 CLI、Chrome CDP DOM 快照、SQLite 转储、Office 文档与 Cargo/pytest 构建输出（覆盖 `cli`、`browser`、`database`、`office`、`build` 等 10 大类）。
- **模型 Pack（[`mods/packs/`](./mods/packs)）**：按模型家族锁定上下文预算、严格 JSON Schema 与推理预设（`gpt-6-3`、`gemini-4`、`deepseek`）。

---

## 复制这段话，让你的 AI 替你写一个 Mod 或 PR

把下面几句话粘贴到本仓库中的 **Codex 6.3**、**Antigravity**、**Claude Code** 或 **Pi**：

> 请阅读 [`AGENTS.md`](./AGENTS.md) 与 [`docs/PROCESS_RSI_SPEC.zh-CN.md`](./docs/PROCESS_RSI_SPEC.zh-CN.md)。运行 `ap mine` 找出我近期本地会话中浪费 Token 最多的工具或刷屏输出，用 `ap mod init` 创建 Mod 脚手架，补齐真实的 `before`/`after`/`negative_control` 用例，并确保通过 `ap mod verify`（压缩率 `>=60%`、负向对照组保留 `>=80%`、40 次 p95 `<5ms` 且零隐私泄露）后再整理 PR。

---

## 工程规范与深度文档

| 文档 | 适用对象与内容 |
| :--- | :--- |
| [**`docs/PROCESS_RSI_SPEC.zh-CN.md`**](./docs/PROCESS_RSI_SPEC.zh-CN.md) · [EN](./docs/PROCESS_RSI_SPEC.md) | `ap relay`、`ap gain`、`ap mine`、完整 `ap-mod.toml` v1 规范、验收门禁与 PR Judge |
| [**`docs/ARCHITECTURE.zh-CN.md`**](./docs/ARCHITECTURE.zh-CN.md) · [EN](./docs/ARCHITECTURE.md) | 三层内核、7 个隔离 `crates/ap-*` + `ap-winjob`/`ap-hook`、39 个 MCP 工具与 `ap scan` |
| [**`docs/BENCHMARKS.md`**](./docs/BENCHMARKS.md) | 17 项 Windows 11 端到端真机 A/B 实测表 + `ap mod verify --all` 展示门禁 |
| [**`AGENTS.md`**](./AGENTS.md) | 面向编码智能体的仓库操作契约与必跑 CI 门禁 |
| [**`docs/PLAYBOOK.zh-CN.md`**](./docs/PLAYBOOK.zh-CN.md) · [EN](./docs/PLAYBOOK.md) | 覆盖 15+ 编程工具的日常 CLI 与 MCP 实战手册 |
| [**`docs/SECURITY_SCANNER.md`**](./docs/SECURITY_SCANNER.md) | 零 Token 静态安全扫描、PQC CBOM、EU CRA 证据包与 Pro Rulepack（`--rulepack`） |
| [**`CONTRIBUTING.zh-CN.md`**](./CONTRIBUTING.zh-CN.md) · [EN](./CONTRIBUTING.md) | 四源递归共建指南与审阅友好型 PR 流程 |

---

## 隐私边界与开源协议

- **100% 本地离线、零云端上传**：`ap gain`、`ap mine`、`ap scan` 与 `ap mod verify` 全程在本机离线运行，绝不上传提示词、源码、本机路径或密钥。
- **开源协议**：[MIT](./LICENSE)
