# ap · 长日志，短摘要

[English](README.md) · [Codex](docs/PLAYBOOK.zh-CN.md#codex) · [Antigravity](docs/PLAYBOOK.zh-CN.md#antigravity) · [Pi&nbsp;+&nbsp;DeepSeek](docs/PLAYBOOK.zh-CN.md#pi--deepseek)

**测试跑一次，报错按行查。** ap 是给编程 Agent 用的本地 CLI 和 MCP 服务。Agent 先看报错摘要，需要上下文时再从本机取原文，不用重跑整套测试。

**[下载 v3.0.1](#让我的-agent-试一次)**，解压后离线试跑，无需 API 密钥。<br>
PowerShell · `.\ap.exe demo`<br>
macOS / Linux · `./ap demo`

[样本](mods/tools/cargo-pytest-sieve/fixtures/before.txt)的最后 655 字节里只有 Python 的 503 报错。内置 Cargo/pytest 规则用 **655 字节保留了两处报错**。Rust 失败的原因也能看到，重试等了 8.2 秒，超过了 5 秒上限。

[![两边都能看出 Python 预期 200、实际收到 503。只有 ap 的规则摘要保留了 Rust 等待 8200 毫秒、上限 5000 毫秒的原因。](assets/failure-lines.svg)](docs/REPLAY.zh-CN.md#只看日志末尾会漏掉什么)

规则把这份日志从 **2,641 字节缩到 655 字节，减少 75.2%**。默认摘要为 762 字节，带日志行号，也保留了两处报错。[复验这个例子](docs/REPLAY.zh-CN.md#两个能重放的例子)。

## 让我的 Agent 试一次

选择对应平台的 [v3.0.1 压缩包](https://github.com/xgbtxy/ap/releases/tag/v3.0.1)，解压后就能运行，无需安装 Rust。

[Windows x64](https://github.com/xgbtxy/ap/releases/download/v3.0.1/ap-x86_64-pc-windows-msvc.zip) · Linux [x64](https://github.com/xgbtxy/ap/releases/download/v3.0.1/ap-x86_64-unknown-linux-musl.tar.gz) / [ARM64](https://github.com/xgbtxy/ap/releases/download/v3.0.1/ap-aarch64-unknown-linux-gnu.tar.gz) · macOS [Apple 芯片](https://github.com/xgbtxy/ap/releases/download/v3.0.1/ap-aarch64-apple-darwin.tar.gz) / [Intel](https://github.com/xgbtxy/ap/releases/download/v3.0.1/ap-x86_64-apple-darwin.tar.gz) · [SHA256SUMS](https://github.com/xgbtxy/ap/releases/download/v3.0.1/SHA256SUMS)

演示使用内置日志，结束后自动清理临时归档。试自己的项目时，先让终端能找到 `ap`，或换成程序完整路径。按项目选一条让 Agent 执行。

Rust

```sh
ap sieve run -- cargo test
```

Python

```sh
ap sieve run -- python -m pytest
```

`sieve run` 保留原命令的退出码。让 Agent 报出失败的测试名、源码位置和错误原因。假如摘要标了 `L50`，用本次返回的归档 ID 回查附近的**日志行**。

```sh
ap sieve peek ID --lines 48:51
```

把 `ID` 和行号范围换成实际值。真实测试可能写入文件或访问网络。私有项目请先把 `SIEVE_HOME` 设为仓库外的私有目录。

**使用 MCP？** 在客户端配置服务，让它用 `ap mcp --profile core` 启动 Agent Primitives，再[核对一次真实调用](docs/PLAYBOOK.zh-CN.md#怎么确认接上了)。

## 怎么判断对我有没有用？

用两份干净的项目副本，固定任务、模型和验收标准。先看结果是否正确，再对比总耗时、工具调用次数和重跑次数。交替顺序多跑几次。仅凭输出字节数无法推算任务提速或账单降幅。

用 `ap gain --observed --since-hours 24` [查看已记录的调用](docs/REPLAY.zh-CN.md#核对真实使用)。v3.0.1 还可以[分清等命令和处理输出各花了多久](docs/REPLAY.zh-CN.md#时间花在哪了)。

<details>
<summary>历史任务对照 · 15 组有完整耗时的 Windows 测试</summary>

[15 组历史对照](docs/BENCHMARKS.md)的任务耗时降幅中位数为 **15.8%**。这些记录跨越多个早期版本和不同任务，不能预测 v3.0.1 在你项目里的提速幅度。

一次从零开发应用的对照中，Codex 的工具调用从 **23 次降到 9 次**，少等 100.7 秒，两次验收都是 6/6。另一次全栈升级中，Pi + DeepSeek 从 483 秒缩短到 271.5 秒，两次验收都是 8/8。

[![Codex 新建应用的历史对照。耗时从 345.3 秒降到 244.6 秒，工具调用从 23 次降到 9 次，两次验收均为 6/6。](assets/codex-task.zh-CN.svg)](docs/BENCHMARKS.md)

</details>

<details>
<summary>在真实命令上对比更短的摘要</summary>

用 `ap demo --json` 查看两份摘要，`standard.text` 是默认结果，`filtered.text` 是规则结果。用 `ap demo --sample` 查看原文。

先试默认摘要。要用一次运行对比两份摘要，执行 `ap sieve run --compare builtin:cargo-pytest-sieve -- cargo test`。如果规则漏掉已识别的 Rust panic 原因（如 `Checking cart limit`），v3.0.1 会退回默认摘要。[复验这个修复](docs/REPLAY.zh-CN.md#先验收修复再比速度)。

用 `--keep` 指定候选摘要必须保留的文字。Windows PowerShell 5.1 可能改变管道字节。[复验规则的采纳与回退](docs/REPLAY.zh-CN.md#同一次命令比较两种摘要)，需要原文时用 `ap sieve peek`。

</details>

<details>
<summary>查代码影响范围、读文档</summary>

- 改函数前，`ap atlas impact calculate_total` 列出可能的调用点和测试。
- `ap read brief.docx sales.xlsx orders.csv` 一次读取 Word、Excel 和 CSV。
- v3.0.1 支持[预览中文改动、回读并交接](docs/REPLAY.zh-CN.md#预览一次中文改动再交接)。

</details>

## 让下一次任务也受益

厂商迭代模型，我们迭代模型工作的环境和过程。我们把这种做法叫**过程 RSI（递归自改进）**。

**摘要漏了关键报错？** 欢迎[给一个最小复现](https://github.com/xgbtxy/ap/issues/new/choose)，附上合成样本、漏掉的那一行和 ap 版本。请勿提交私有日志、会话原文或本机信息。也欢迎[提 PR](CONTRIBUTING.zh-CN.md)，把这条报错保留下来，再加一个规则不该改写的相似例子。

<details>
<summary>为常用工具写一条可验证的规则</summary>

把一次返工变成可重放的样本。用同一份输入对比新旧规则，确认关键证据还在，再决定是否复用。模型权重保持不变。

| 层次 | 可以动手的地方 | 如何确认有用 |
|---|---|---|
| 执行基础 | `ap exec` 运行命令，`ap atlas` 看代码结构，`ap undo` 恢复有快照的编辑 | [让 Windows PowerShell 读中文文件](docs/REPLAY.zh-CN.md#在-windows-powershell-里读取-utf-8-文件)，对照原字和退出码 |
| 宿主（Harness）× 模型 | 选择 [Codex](mods/harnesses/codex/)、[Antigravity](mods/harnesses/antigravity/)、[Pi](docs/PI_RUNTIME.zh-CN.md) + [DeepSeek](mods/packs/deepseek/) 等[宿主接法](mods/harnesses/)和[模型配置模板](mods/packs/)，从 `ap mcp --profile core` 开始 | 在启动器里标记 `AP_HARNESS` 和 `AP_MODEL_FAMILY`，用 `ap gain --observed` 查看真正经过 ap 的调用。标签由调用方提供 |
| 日常工具二开 | 为 Git、构建或团队 CLI 写[工具规则](mods/tools/)，用 `ap mod verify` 跑正反样本 | 用 `--compare` 看它在你的工作里被选中了几次，多省了多少字节。下次省略参数即可停用 |

在源码目录[试用 Git 规则](mods/tools/git-compact/)。安装会写入当前目录的 `.ap` 文件夹。只有显式选中的规则才会运行。

```sh
ap mod verify --all
ap mod install mods/tools/git-compact
ap sieve run --compare git-compact -- git status --short --untracked-files=all
```

</details>

## 接入与文档

命令行无需初始化。另见 [DeepSeek Harness 接法](docs/PLAYBOOK.zh-CN.md#deepseek-harness)和[确认本机版本](docs/REPLAY.zh-CN.md#先确认正在运行哪个版本)。

`ap init` 会写入文件。即使省略 `--with-mcp`，在项目中指定某个客户端或已有配置时也可能更新 MCP 配置。先查看 `ap init --help`，在空目录试用后再决定。

- [回放、统计与回滚](docs/REPLAY.zh-CN.md) · [历史实测](docs/BENCHMARKS.md)
- [过程 RSI 与 Mod 规范](docs/PROCESS_RSI_SPEC.zh-CN.md) · [架构](docs/ARCHITECTURE.zh-CN.md) · [维护要求](AGENTS.md) · [更新记录](CHANGELOG.md)
- MCP Registry `io.github.xgbtxy/ap` · [容器](https://github.com/xgbtxy/ap/pkgs/container/ap) `docker run -i --rm ghcr.io/xgbtxy/ap:3.0.1` · [其他安装方式](docs/REPLAY.zh-CN.md#更多安装方式)

[MIT 开源](LICENSE)。上述功能无需付费。文档另列的商业 Pro Rulepack 为独立可选数据包，不随本版分发。

社区友链 · [LINUX DO](https://linux.do/)
