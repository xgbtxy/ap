<img src="./assets/logo.svg" width="52" alt="ap">

# ap · 让编程 Agent 在 Windows 上少重跑一次

[English](README.md) · **简体中文** · [版本下载](https://github.com/xgbtxy/ap/releases) · [参与共建](CONTRIBUTING.zh-CN.md)

在 Windows 上用 Codex、Pi 或 Antigravity 写代码，遇到过中文输出报错、测试日志太长，Agent 漏看一条失败又跑一遍吗？ap 是个本地命令行工具，帮你处理编码问题，把失败用例和出错位置从长日志里挑出来。

我们就漏过一条。Rust 和 Python 各有一个测试失败，摘要里却只看得到 Rust。现在你可以用同一份样本检查两条报错还在不在。

## 先跑一次，无需配置 Agent

[下载 Windows x64 便携预览版 3.0.0-rc.1](https://github.com/xgbtxy/ap/releases/download/windows-preview-3.0.0-rc.1/ap-x86_64-pc-windows-msvc.zip) · [校验和与源码](https://github.com/xgbtxy/ap/releases/tag/windows-preview-3.0.0-rc.1)

解压到空目录，在该目录打开 PowerShell，执行下面这行。无需安装 Rust、配置 PATH 或运行 `ap init`。

```powershell
.\ap.exe demo --zh
```

稳定版安装器仍可能装到没有 `demo` 的版本。下文的 `ap` 在解压目录里请写成 `.\ap.exe`。从源码体验可在仓库根目录执行 `cargo run --locked --bin ap -- demo --zh`。

从同一份 [67 行合成日志](mods/tools/cargo-pytest-sieve/fixtures/before.txt) 出发，程序在本地生成两份结果。一次 Windows 实测如下。

| 结果 | 输出字节 | 失败用例名 | 源码位置和断言 | 归档原文 |
|---|---:|---:|---|---|
| 原始日志 | 2,641 | 2 | 齐全 | 输入 |
| 默认摘要 | 762 | 2 | 齐全 | 逐字节一致 |
| 指定工具 Mod | 655 | 2 | 齐全 | 逐字节一致 |

字节数包括归档提示。回放要求两处失败、源码位置和断言都能找回，还会校验默认摘要的失败计数。任何一项不符合预期，命令退出码为 1。演示结束后清理临时目录，不安装 Hook，不读取聊天记录，不调用模型。没有测量真实模型重试次数或账单。

```powershell
cmd.exe /d /c ".\ap.exe demo --zh --html > local-report.html"
.\ap.exe demo --python --zh
.\ap.exe demo --json
```

第二条额外调用 PATH 上的 Python，给子进程设置 cp1252，比较直接运行与经 `ap exec` 运行同一个中文输出脚本。系统编码保持不变。

只想看看效果？直接打开压缩包里的 `report.zh-CN.html`。它记录了构建时的回放结果，在你机器上运行的结果请看 `local-report.html`。

## 用在自己的任务里

```powershell
ap sieve run -- cargo test
ap sieve run --mod builtin:cargo-pytest-sieve -- python -m pytest -v
ap gain --observed --since-hours 24
```

- `run` 只执行一次目标命令，并保留退出码。摘要末尾给出原文 ID，执行 `ap sieve peek ID --lines 40:70` 查看指定行。把 ID 换成实际值。
- 已有 UTF-8 日志可用 `cmd.exe /d /c "ap sieve pipe < build.log"`，避免 Windows PowerShell 5.1 在管道中把中文转换成问号。管道只能看到传入的内容，无法得知上游测试退出码。
- 原文会保存在本地归档中。处理私有项目时设置独立的 `SIEVE_HOME`，避免把日志放入版本控制。请勿把敏感日志用于公开复现。

## 接入你使用的 Agent

先运行 `ap doctor --json`。有多个副本时，先[确认正在运行哪个版本](docs/REPLAY.zh-CN.md#先确认正在运行哪个版本)，再决定是否更改配置。直接用命令行无需初始化。`ap init` 可以写入规则和技能，Hook 和 MCP 有独立开关。先看 `ap init --help`，按需选择。

| 宿主 | 第一项检查 |
|---|---|
| [Pi](docs/PI_RUNTIME.zh-CN.md) | 查看扩展版本，用带连字符的路径验证命令改写 |
| [Codex](mods/harnesses/codex/) | 区分 MCP 可用和命令实际经过 ap |
| [Antigravity](mods/harnesses/antigravity/) | 确认正在运行的是哪个 Hook，避免把其他插件的效果算给 ap |

配置存在、调用发生、任务完成是三个不同的状态。要按来源统计，请由启动器给 ap 子进程设置 `AP_HARNESS` 和 `AP_MODEL_FAMILY`。没有标签的历史记录归入 `unattributed`。详情见[使用和回滚说明](docs/REPLAY.zh-CN.md)。

## 把你的失败样本变成可复用的改进

你最想让 ap 先解决哪个问题？欢迎[说说你卡住的那一步](https://github.com/xgbtxy/ap/issues/new?template=windows-feedback.yml)，也欢迎直接提 PR。一个能复现问题的小测试就很有用。

- **pytest 相邻报错**。用同一组断言[对比预览包和主干的修复结果](docs/REPLAY.zh-CN.md#pytest)。
- **中文管道**。用中文测试名给 Windows PowerShell 5.1 和 PowerShell 7 加回放测试，检查传入的原文和归档是否逐字节一致。
- **Pester 5**。给[工具 Mod](mods/tools/) 加一组虚构的测试输出，试着滤掉重复的成功行，保留失败名称、期望值、实际值和行号。

社区友链 · [LINUX DO](https://linux.do/)

在仓库根目录运行以下命令。安装只会校验和复制文件。通过 `--mod` 指定后，这一次调用才会使用该过滤器。下次省略参数就恢复默认行为。

```powershell
ap mod install mods/tools/cargo-pytest-sieve
Get-Content -Raw mods/tools/cargo-pytest-sieve/fixtures/before.txt | ap sieve pipe --mod cargo-pytest-sieve --json
```

输出里查找 `"mode": "mod:cargo-pytest-sieve"`。如果没有改善、超出预算或丢失受保护的信息，会回到标准处理路径。查看 `rendered` 的回退原因。

**最小贡献只需三样东西**。一段手写合成输入、必须保留的内容、一个不应触发改写的反例。不要提交真实会话、客户文件或机器信息。参见[贡献指南](CONTRIBUTING.zh-CN.md)。

<details>
<summary><strong>更多安装方式（Scoop、Homebrew、Docker、官方 MCP Registry、Antigravity 插件）</strong></summary>

- **Scoop（Windows）：** `scoop bucket add xgbtxy-ap https://github.com/xgbtxy/ap && scoop install xgbtxy-ap/ap`
- **Homebrew（macOS/Linux）：** `brew tap xgbtxy/ap https://github.com/xgbtxy/ap && brew install ap`
- **Docker / GHCR MCP（`linux/amd64` + `linux/arm64`）：** `docker run -i --rm ghcr.io/xgbtxy/ap:latest`
- **官方 MCP Registry：** `io.github.xgbtxy/ap`（[Glama 页面](https://glama.ai/mcp/servers/xgbtxy/ap)）
- **Antigravity 插件：** 运行 [`plugin/plugin.json`](./plugin/plugin.json) 同目录下的 [`plugin/install.ps1`](./plugin/install.ps1) 或 [`plugin/install.sh`](./plugin/install.sh)

</details>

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
- **开源协议**：[MIT](./LICENSE)。上面的回放和命令行工具可从本仓库构建。文档中另列的商业 Pro Rulepack 是外部可选数据包，未随预览版分发，运行演示无需购买。
