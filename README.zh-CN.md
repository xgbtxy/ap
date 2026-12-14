# ap · Agent 工具箱

[English](README.md) · **简体中文** · [下载 v3.0.0](https://github.com/xgbtxy/ap/releases/tag/v3.0.0) · [实测](docs/BENCHMARKS.md) · [过程 RSI](#让下一次任务也受益)

**让编程 Agent 少翻文件、少写脚本、少重跑测试。** ap（Agent Primitives）是本地工具箱，支持命令行（CLI）和 MCP。点你用的 Agent，查看接入命令和第一条任务。

- **[Codex](docs/PLAYBOOK.zh-CN.md#codex)** · 从零开发同一个应用，工具调用从 **23 次降到 9 次**，少等 100.7 秒，两次验收均为 6/6。
- **[Antigravity](docs/PLAYBOOK.zh-CN.md#antigravity)** · 核对预算时，一次 `ap_read` 就能读出 Word 的预算和 Excel 的报价，省去写解析脚本。
- **[Pi + DeepSeek](docs/PLAYBOOK.zh-CN.md#pi--deepseek)** · 一次全栈升级从 **483 秒缩短到 271.5 秒**，两次验收均为 8/8。

[15 组 Windows 历史对照](docs/BENCHMARKS.md)的任务耗时降幅中位数为 **15.8%**。Antigravity 示例验证了本地工具调用，未计时。

[下载解压，离线试一次](#让我的-agent-试一次) · 无需 API Key，不改 Agent 配置。<br>
PowerShell　`.\ap.exe demo --zh`<br>
macOS / Linux　`./ap demo --zh`

[![Codex 新建应用的历史对照。耗时从 345.3 秒降到 244.6 秒，工具调用从 23 次降到 9 次，两次验收均为 6/6。](assets/codex-task.zh-CN.svg)](docs/BENCHMARKS.md)

## 我的 Agent 能省多少时间？

| Agent 和任务 | 未用 ap → 用 ap | 少等多久 | 验收 |
|---|---:|---:|---:|
| Codex · 跨 14 个文件重构 | 151.6 → 96.6 秒 | **55 秒** | 7/7 → 7/7 |
| Codex · 读 Word、Excel 和 GBK CSV | 70.5 → 46.5 秒 | **24 秒** | 5/5 → 5/5 |
| Codex · 升级全栈项目 | 333.6 → 294.3 秒 | **39.3 秒** | 8/8 → 8/8 |
| Pi + DeepSeek · 升级全栈项目 | 483 → 271.5 秒 | **211.5 秒** | 8/8 → 8/8 |
| OpenCode · 按一句话需求开发 | 430.2 → 182.4 秒 | **247.8 秒** | 7/8 → 8/8 |

- **少调几次工具，能快多少？** Codex 升级全栈项目时，调用从 24 次降到 11 次，耗时缩短了 11.8%。
- **能省多少 Token？** 14 个文件的重构记录中，Token 从 296k 降到 126k。原表没有拆分输入、输出和缓存，不能按这个比例推算账单。

以上取自[项目早期的 Windows 11 对照记录](docs/BENCHMARKS.md)。17 项中有 15 项同时记录了两次耗时，降幅从 5.8% 到 57.6%。任务、模型和版本各不相同。表中是单次案例，不能预测你的项目会快多少。下面可以用 v3.0.0 自己验证。

## 让我的 Agent 试一次

下载对应平台的压缩包并解压。里面的 Rust 程序可以直接运行，无需安装 Rust。下面的演示只处理内置样本，便于先看清楚 Agent 会收到什么。

[Windows x64](https://github.com/xgbtxy/ap/releases/download/v3.0.0/ap-x86_64-pc-windows-msvc.zip) · Linux [x64](https://github.com/xgbtxy/ap/releases/download/v3.0.0/ap-x86_64-unknown-linux-musl.tar.gz) / [ARM64](https://github.com/xgbtxy/ap/releases/download/v3.0.0/ap-aarch64-unknown-linux-gnu.tar.gz) · macOS [Apple 芯片](https://github.com/xgbtxy/ap/releases/download/v3.0.0/ap-aarch64-apple-darwin.tar.gz) / [Intel](https://github.com/xgbtxy/ap/releases/download/v3.0.0/ap-x86_64-apple-darwin.tar.gz) · [SHA256SUMS](https://github.com/xgbtxy/ap/releases/download/v3.0.0/SHA256SUMS)

在解压目录打开 PowerShell，运行下面这行。Linux 或 macOS 用 `./ap demo --zh`。

```powershell
.\ap.exe demo --zh
```

[内置的 67 行测试日志](mods/tools/cargo-pytest-sieve/fixtures/before.txt)里，Rust 和 Python 各失败一次。原文 2,641 字节，默认摘要 762 字节，选用 Cargo / pytest 规则后 **655 字节，较原文少 75.2%**。只看最后 655 字节能看到 Python 返回了 503，漏掉了 Rust 重试等了 8.2 秒、上限为 5 秒。两份摘要都保留了两处报错，两个归档都与原文逐字节一致。这里测的是输出大小，不能据此换算模型费用或任务耗时。

**换个报错，原因还在吗？** v3.0.0 的规则可能把 `Checking` 开头的 Rust 报错当成编译进度。用正式版时可先用默认摘要，必要时回读原文。主干增加了这项保护。用 `cargo run --locked --bin ap -- demo --zh` 还能查看相同字节上限下的截取对照。想检验修复效果，可[对两份程序跑同一组验收](docs/REPLAY.zh-CN.md#先验收修复再比速度)。

**接着挑一件你本来就要做的事。** 让 Agent 能在终端里找到 `ap`，或把命令中的 `ap` 换成程序完整路径。把下面的文件名或函数名换成你项目里的实际名称。

| 我想做的事 | 让 Agent 先运行 | Agent 拿到什么 |
|---|---|---|
| 改一个函数的参数 | `ap atlas impact calculate_total` | 定义、可能受影响的调用方和测试，方便逐个核对 |
| 核对文档和表格 | `ap read brief.docx sales.xlsx orders.csv` | 一次读取三份文件的内容，无需先写解析脚本 |
| 找到测试失败的原因 | `ap sieve run --compare builtin:cargo-pytest-sieve -- cargo test` | 失败摘要或短日志原文、原始退出码和归档 ID |

在 Rust 项目里，可以直接把这段话交给有终端权限的 Agent。

```text
用 ap sieve run --compare builtin:cargo-pytest-sieve -- cargo test 跑一次测试。
列出失败用例、源码位置和实际报错，保留退出码。
如果摘要不够，先用 ap sieve peek ID --lines A:B 查原文，避免重跑。
用真实归档 ID 和日志行号附近的范围，例如看到 L110 就取 103:118。
```

真实命令仍可能修改文件或访问网络。`sieve` 会把原文保存在本地，私有项目请把 `SIEVE_HOME` 指向仓库外的专用目录。只做内置演示时，ap 会清理临时归档，不记录使用统计。

## 怎么判断对我有没有用？

- **看任务。** 在同一份项目的两份干净副本里，用相同模型、提示和验收条件各跑一次。先对比验收结果，再看总耗时、工具调用和重跑次数。重复几轮并交换先后顺序，减少缓存和偶然性的影响。
- **看日志。** `ap gain --observed --since-hours 24` 可以查看最近记录的调用里，多少次采用了更短的摘要、相比默认摘要少返回多少字节。任务耗时和全部工具调用请看宿主记录。 主干版还能[看 p95，分清等命令和处理输出各花了多久](docs/REPLAY.zh-CN.md#时间花在哪了)。
- **看 Agent 实际用了什么。** 主干版可[预览中文改动、回读并交接](docs/REPLAY.zh-CN.md#预览一次中文改动再交接)。`ap gain --observed --json` 的 `mcp` 表列出每个工具的调用、失败和成功预览次数。

<details>
<summary>亲手试一次规则生效，再让它回退</summary>

`--compare` 只执行一次目标命令。候选摘要必须更短、符合预算且通过诊断检查。试着分别要求保留断言和一条本来会被过滤的编译进度。

```sh
ap demo --sample | ap sieve pipe --compare builtin:cargo-pytest-sieve --keep "503 == 200"
ap demo --sample | ap sieve pipe --compare builtin:cargo-pytest-sieve --keep "Compiling"
```

第一条应显示 `selected`，第二条应显示 `missing_signal` 并返回默认摘要。`--keep` 约束候选规则，默认摘要也可能省略这行。用 `ap sieve peek ID --lines 40:70` 查原文。`pipe` 会写入本地归档和统计，无法获知上游退出码。Windows PowerShell 5.1 可能改变管道字节，参见[回放手册](docs/REPLAY.zh-CN.md)。

</details>

<details>
<summary>生成离线报告、测试中文编码或从源码运行</summary>

在 Windows PowerShell 中运行 `cmd.exe /d /c ".\ap.exe demo --zh --html > report.html"`，再打开文件。Linux 和 macOS 用 `./ap demo --zh --html > report.html`。装了 Python 可以用 `ap demo --python --zh` 重放一次中文编码错误。从源码体验可运行 `cargo run --locked --bin ap -- demo --zh`。

</details>

## 让下一次任务也受益

**厂商迭代模型，我们迭代模型工作的环境和过程。**

我们把这种做法叫 **过程 RSI（递归自改进）**。把一次返工变成能重放的样本，让新旧规则处理同一份输入，验证有效再复用。下一次遇到反例，就用它改进规则和验收标准。规则由你决定，模型权重保持不变。

| 层次 | 可以动手的地方 | 如何确认有用 |
|---|---|---|
| 执行基础 | `ap exec` 运行命令，`ap atlas` 看代码结构，`ap undo` 恢复有快照的编辑 | [让 Windows PowerShell 读中文文件](docs/REPLAY.zh-CN.md#在-windows-powershell-里读取-utf-8-文件)，对照原字和退出码 |
| 宿主（Harness）× 模型 | 选择 [Codex](mods/harnesses/codex/)、[Antigravity](mods/harnesses/antigravity/)、[Pi](docs/PI_RUNTIME.zh-CN.md) + [DeepSeek](mods/packs/deepseek/) 等[宿主接法](mods/harnesses/)和[模型配置模板](mods/packs/)，从 `ap mcp --profile core` 开始 | 在启动器里标记 `AP_HARNESS` 和 `AP_MODEL_FAMILY`，用 `ap gain --observed` 查看真正经过 ap 的调用。标签由调用方提供 |
| 日常工具二开 | 为 Git、构建或团队 CLI 写[工具规则](mods/tools/)，用 `ap mod verify` 跑正反样本 | 用 `--compare` 看它在你的工作里被选中了几次，多省了多少字节。下次省略参数即可停用 |

**想贡献一个改进？** 先给出一段合成输入、必须留下的证据和一个不该改写的反例。可以从 [Git 规则](mods/tools/git-compact/) 入手，在源码目录运行以下命令。安装会在当前目录的 `.ap` 下写入文件，不自动接管 Git。

```sh
ap mod verify --all
ap mod install mods/tools/git-compact
ap sieve run --compare git-compact -- git status --short --untracked-files=all
```

运行时只加载显式指定的 filter 和 sieve 类型工具规则。宿主与模型模板供适配和验证，不会自动启动 Agent 或训练模型。欢迎提交修复、功能或文档改进。先读[贡献指南](CONTRIBUTING.zh-CN.md)，也可以直接提供[可复现的反馈](https://github.com/xgbtxy/ap/issues/new/choose)。请勿上传真实会话、私有日志或本机信息。

## 接入与文档

命令行无需初始化。使用 MCP 时，让客户端用参数 `mcp --profile core` 启动 ap。用一个文件里的随机码[确认 Agent 真的调用了 ap](docs/PLAYBOOK.zh-CN.md#怎么确认接上了)。另见 [DeepSeek Harness 接法](docs/PLAYBOOK.zh-CN.md#deepseek-harness)和[确认本机版本](docs/REPLAY.zh-CN.md#先确认正在运行哪个版本)。

`ap init` 会写入文件。即使省略 `--with-mcp`，在项目中指定某个客户端或已有配置时也可能更新 MCP 配置。先查看 `ap init --help`，在空目录试用后再决定。

- [回放、统计与回滚](docs/REPLAY.zh-CN.md) · [历史实测](docs/BENCHMARKS.md)
- [过程 RSI 与 Mod 规范](docs/PROCESS_RSI_SPEC.zh-CN.md) · [架构](docs/ARCHITECTURE.zh-CN.md) · [维护要求](AGENTS.md) · [更新记录](CHANGELOG.md)
- MCP Registry `io.github.xgbtxy/ap` · [容器](https://github.com/xgbtxy/ap/pkgs/container/ap) `docker run -i --rm ghcr.io/xgbtxy/ap:3.0.0` · [其他安装方式](docs/REPLAY.zh-CN.md#更多安装方式)

[MIT 开源](LICENSE)。上述功能无需付费。文档另列的商业 Pro Rulepack 为独立可选数据包，不随本版分发。

社区友链 · [LINUX DO](https://linux.do/)
