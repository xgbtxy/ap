<img src="./assets/logo.svg" width="52" alt="ap">

# ap · 让 Agent 干活的方式也能升级

[English](README.md) · **简体中文** · [下载 v3.0.0](https://github.com/xgbtxy/ap/releases/tag/v3.0.0) · [回放手册](docs/REPLAY.zh-CN.md) · [参与共建](CONTRIBUTING.zh-CN.md)

**厂商迭代模型，我们迭代模型工作的环境和过程。**

有次测试挂了两处，Rust 一处，Python 一处。Agent 看到的摘要里只剩 Rust。换个更强的模型，它能看见那条消失的断言吗？

我们把这次漏报做成了 ap 的第一道测试。你可以下载一个程序，断开网络，亲手检查它有没有把两处失败都留下来。

ap 是一个本地运行的 Rust 命令行工具和 MCP 服务。我们把这种做法叫 **过程 RSI（递归自改进）**。把一次返工变成能重放的样本，让新旧规则处理同一份输入，验证有效再复用。下一次遇到反例，就用它改进规则和验收标准。规则由你决定，模型权重保持不变。

## 一条命令，看看 Agent 能看到什么

[Windows x64](https://github.com/xgbtxy/ap/releases/download/v3.0.0/ap-x86_64-pc-windows-msvc.zip) · Linux [x64](https://github.com/xgbtxy/ap/releases/download/v3.0.0/ap-x86_64-unknown-linux-musl.tar.gz) / [ARM64](https://github.com/xgbtxy/ap/releases/download/v3.0.0/ap-aarch64-unknown-linux-gnu.tar.gz) · macOS [Apple 芯片](https://github.com/xgbtxy/ap/releases/download/v3.0.0/ap-aarch64-apple-darwin.tar.gz) / [Intel](https://github.com/xgbtxy/ap/releases/download/v3.0.0/ap-x86_64-apple-darwin.tar.gz) · [SHA256SUMS](https://github.com/xgbtxy/ap/releases/download/v3.0.0/SHA256SUMS)

解压后在所在目录运行。无需安装 Rust、配置 Agent 或提供 API Key。

```powershell
.\ap.exe demo --zh
```

Linux 或 macOS 用 `./ap demo --zh`。下文把可执行文件简写为 `ap`。从源码体验可运行 `cargo run --locked --bin ap -- demo --zh`。

| 同一份 [67 行合成日志](mods/tools/cargo-pytest-sieve/fixtures/before.txt) | 字节数 | 两个失败名、源码位置、断言 | 归档原文 |
|---|---:|---|---|
| 输入 | 2,641 | 4 项 | 原文 |
| 默认摘要 | 762 | 4/4 | 逐字节一致 |
| Cargo / pytest 规则 | 655 | 4/4 | 逐字节一致 |

这条规则在默认摘要的基础上又省下 **107 字节**。字节数包括归档提示。演示会核对 `src/retry.rs:64:9` 和 `503 == 200` 等证据，失败时返回非零状态。它会清理临时归档，不记录使用统计。这组数字只描述这份样本，无法推算模型费用或任务成功率。

想看两份结果并排显示？在 Windows PowerShell 中运行 `cmd.exe /d /c ".\ap.exe demo --zh --html > report.html"`，再打开文件。Linux 和 macOS 用 `./ap demo --zh --html > report.html`。装了 Python 还可以用 `ap demo --python --zh` 重放一次中文编码错误。

## 换成自己的命令，试试规则何时该退让

```sh
ap sieve run --compare builtin:cargo-pytest-sieve -- cargo test
ap sieve run --compare builtin:cargo-pytest-sieve -- python -m pytest -v
ap gain --observed --since-hours 24
```

选一条你本来就要跑的测试。`run` 只执行一次，保留退出码。只有候选摘要更短、符合预算且通过诊断检查，ap 才会采用它。原文 ID 在末尾，`ap sieve peek ID --lines 40:70` 可以找回细节。命令仍可能修改文件或访问网络。原文会落盘，私有项目请把 `SIEVE_HOME` 指向仓库外的专用目录。

不用自己的项目也能故意让规则失败。先要求保留断言，再试着保留一条会被过滤的编译进度。

```sh
ap demo --sample | ap sieve pipe --compare builtin:cargo-pytest-sieve --keep "503 == 200"
ap demo --sample | ap sieve pipe --compare builtin:cargo-pytest-sieve --keep "Compiling"
```

第一条应显示 `selected`，第二条应显示 `missing_signal` 并返回默认摘要。`--keep` 约束候选规则，默认摘要也可能省略这行，需要时查原文。`pipe` 会写入本地归档和统计，无法获知上游退出码。处理含中文的文件请看[原文回放与管道说明](docs/REPLAY.zh-CN.md)。

## 从哪一层开始改进，由你决定

| 层次 | 可以动手的地方 | 如何确认有用 |
|---|---|---|
| 执行基础 | `ap exec` 运行命令，`ap atlas` 看代码结构，`ap undo` 恢复有快照的编辑 | [让 Windows PowerShell 读中文文件](docs/REPLAY.zh-CN.md#在-windows-powershell-里读取-utf-8-文件)，对照原字和退出码 |
| 宿主（Harness）× 模型 | 选择 [Codex](mods/harnesses/codex/)、[Pi](docs/PI_RUNTIME.zh-CN.md)、[Antigravity](mods/harnesses/antigravity/) 等[宿主接法](mods/harnesses/)和[模型配置模板](mods/packs/)，从 `ap mcp --profile core` 开始 | 在启动器里标记 `AP_HARNESS` 和 `AP_MODEL_FAMILY`，用 `ap gain --observed` 查看真正经过 ap 的调用。标签由调用方提供 |
| 日常工具二开 | 为 Git、构建或团队 CLI 写[工具规则](mods/tools/)，用 `ap mod verify` 跑正反样本 | 用 `--compare` 看它在你的工作里被选中了几次，多省了多少字节。下次省略参数即可停用 |

**想贡献一个改进？** 先给出一段合成输入、必须留下的证据和一个不该改写的反例。可以从 [Git 规则](mods/tools/git-compact/) 入手，在源码目录运行以下命令。安装会在当前目录的 `.ap` 下写入文件，不自动接管 Git。

```sh
ap mod verify --all
ap mod install mods/tools/git-compact
ap sieve run --compare git-compact -- git status --short --untracked-files=all
```

运行时只加载显式指定的 filter 和 sieve 类型工具规则。宿主与模型模板供适配和验证，不会自动启动 Agent 或训练模型。欢迎带上[可复现的反馈](https://github.com/xgbtxy/ap/issues/new/choose)。请勿上传真实会话、私有日志或本机信息。

## 接入与文档

命令行无需初始化。先运行 `ap doctor --json`，[确认本机用的是哪个副本](docs/REPLAY.zh-CN.md#先确认正在运行哪个版本)。`ap init` 可以写入规则和技能，Hook 与 MCP 有独立开关。请先查看 `ap init --help`。

- [回放、统计与回滚](docs/REPLAY.zh-CN.md) · [CLI 与 MCP 手册](docs/PLAYBOOK.zh-CN.md) · [历史实测](docs/BENCHMARKS.md)
- [过程 RSI 与 Mod 规范](docs/PROCESS_RSI_SPEC.zh-CN.md) · [架构](docs/ARCHITECTURE.zh-CN.md) · [维护要求](AGENTS.md) · [更新记录](CHANGELOG.md)
- MCP Registry `io.github.xgbtxy/ap` · [容器](https://github.com/xgbtxy/ap/pkgs/container/ap) `docker run -i --rm ghcr.io/xgbtxy/ap:3.0.0` · [其他安装方式](docs/REPLAY.zh-CN.md#更多安装方式)

[MIT 开源](LICENSE)。上述功能无需付费。文档另列的商业 Pro Rulepack 为独立可选数据包，不随本版分发。

社区友链 · [LINUX DO](https://linux.do/)
