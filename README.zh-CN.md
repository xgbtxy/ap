# ap · Agent Primitives

[English](README.md) · [离线试用](#离线试用) · [路线图](#一台电脑多个-agent) · [Codex](docs/PLAYBOOK.zh-CN.md#codex) · [Antigravity](docs/PLAYBOOK.zh-CN.md#antigravity) · [Pi&nbsp;+&nbsp;DeepSeek](docs/PLAYBOOK.zh-CN.md#pi--deepseek)

**让任何一台 Windows 电脑，都更适合 AI Agent 工作。**

昨天，你刚帮 Codex 解决了 Windows 终端输出中文乱码的问题。今天换 Pi 做另一个项目，同一个坑又踩了一遍。为什么还得再教一次？

我们想用 ap 这款开源软件，把你手头的普通电脑变成一台 **Agent PC**。今天在这台电脑上验证过的好办法，明天换了模型、换了 Agent，还能接着用。

## v3.1.0 · 上次失败在哪一行，换个会话也能接着查

满 50 元免运费，刚好买了 50 元，还是收了 5 元。第一个 Agent 跑出了失败，第二个 Agent 想知道该改哪一行。

在同一台电脑、同一项目目录里，第一个会话用 `ap check -- python -B -m unittest test_shipping` 跑测试。下次打开项目，直接查上一次记录里的第一处失败。

```powershell
ap orient . --failure 1
```

这个例子中能看到 `AssertionError: 5 != 0`、测试里的 `shipping(50)` 和实现里的 `total > 50`。正好差一个等号。[用两份临时文件试一次](docs/CHECK.zh-CN.md#试一次交接)。

查询不会重跑测试。目前按失败序号定位支持能识别完整用例名的 Python unittest。记录过期或监测的输入变了，ap 会拒绝沿用。原始输出保存在本机，可用 `ap check last --raw` 复查。改完代码后仍需重新跑完整测试。

| Agent 想做什么 | 可以先试 |
| --- | --- |
| 从一个函数名找到实现、测试和备选命令 | [`ap orient . --task "shipping" --json`](docs/PROCESS_RSI_SPEC.zh-CN.md#按任务定位代码) |
| 在多个 Python 环境中找到能导入所需模块的解释器 | [`ap exec --py-modules`](docs/PLAYBOOK.zh-CN.md) |
| 确认 PowerShell 写入的中文、嵌套值和数组都没变 | [`ap compat --zh`](docs/COMPAT.zh-CN.md) |

希望下一次在这台电脑上做事时，能把折腾环境的时间省下来。欢迎带一个能复现的例子来[提 Issue](https://github.com/xgbtxy/ap/issues) 或[发 PR](CONTRIBUTING.zh-CN.md)。请用虚构数据代替私有日志。

## 离线试用

[下载 Windows x64 版](https://github.com/xgbtxy/ap/releases/download/v3.1.0/ap-x86_64-pc-windows-msvc.zip) · [校验值和其他版本](#让我的-agent-试一次)

解压后在该目录打开 PowerShell。无需 API 密钥，不用配置 Agent，也不用拿自己的项目做实验。

```powershell
.\ap.exe demo
```

**终端里能运行 Python？** 再试试 `.\ap.exe demo --python`。演示故意把子进程的输出编码设为 `cp1252`，让 Python 打印“交付成功”。直接运行会报错。通过 `ap exec` 运行后，演示会同时核对退出码和这四个字。系统编码保持不变。

## 一台电脑，多个 Agent

*这是我们想实现的场景。* 假设你让 Agent 从浏览器导出一张表，和 Excel 工作簿核对。两边总数都是 26，但有两行的数量填反了。交一份“全部一致”的报告，就算做错了。

1. **按需了解这台电脑。** 在授权范围内，确认任务能用哪些软件、文件格式和接口（CLI、API 或 MCP）。一次任务可能横跨浏览器、Office、IDE 和终端。只有选方案时用得上，才查看 CPU、GPU、内存或本地模型的可用情况。
2. **每一步都选合适的工具。** 可以试试用 Playwright 下载文件，让 DuckDB 按编号逐行核对，把解释差异交给模型。先比较现成开源工具和系统自带工具的效果，再决定哪里值得二次开发。
3. **独立验收结果。** 用已知答案检查能否找出填反的两行。再换一份只调整了行序的表，这次应该通过。默认先只读，修改前给出预览，不可逆操作先确认。
4. **把方法留在这台电脑上。** 假如 Codex 没发现这两处错误，就记下改进后的检查方法和适用条件。换个项目验证通过，再推荐给 Pi。原任务的文件、对话、凭据和权限都不随方法传递。
5. **升级后重新检验。** 如果新模型或系统自带工具已经能独立做得一样好，就撤掉这条规则，留下测试。

我们把这种做法叫作**过程 RSI（递归自我改进）**。一次漏检变成一道测试，测试结果又改变 ap 下次选用的方法。整个过程无需改动模型权重。

这条原则也适用于 ap 自己的工具。如果在某项任务里，RTK 能以更低的开销保留 Agent 需要的证据，我们就希望 ap 推荐 RTK。

## 今天就能验证的效果

<details>
<summary>用 v3.1.0 和两份 CSV，找出填反的数量</summary>

新建一个只放了 `ap.exe` 的文件夹，在里面打开 PowerShell。下面的命令会新建两份小文件，按编号核对数量。参考数据和核对方法都由你指定。

```powershell
& {
    New-Item ap-ref.csv -ItemType File -Value "id,qty`nA,12`nB,14" -ErrorAction Stop | Out-Null
    New-Item ap-out.csv -ItemType File -Value "id,qty`nA,14`nB,12" -ErrorAction Stop | Out-Null
    $sql = 'SELECT e.id, e.qty AS expected, x.qty AS actual FROM e JOIN x ON e.id=x.id WHERE e.qty <> x.qty'
    .\ap.exe query -f e=ap-ref.csv -f x=ap-out.csv $sql
}
```

应该查出两处差异，A 是 12 对 14，B 是 14 对 12。再换一个只放了 `ap.exe` 的文件夹，把第二份文件里的 `A,14` 和 `B,12` 改为 `B,14` 和 `A,12` 后重跑。这次只调换了行序，应该查出零处差异。这条查询假定两份文件的编号相同且唯一，不检查缺行或重复行。

</details>

**测试跑一次，报错按行查。** Agent 先看报错摘要，需要上下文时再从本机取原文，不用重跑整套测试。

[样本](mods/tools/cargo-pytest-sieve/fixtures/before.txt)的最后 655 字节里只有 Python 的 503 报错。内置 Cargo/pytest 规则用 **655 字节保留了两处报错**。Rust 失败的原因也能看到，重试等了 8.2 秒，超过了 5 秒上限。

[![两边都能看出 Python 预期 200、实际收到 503。只有 ap 的规则摘要保留了 Rust 等待 8200 毫秒、上限 5000 毫秒的原因。](assets/failure-lines.svg)](docs/REPLAY.zh-CN.md#只看日志末尾会漏掉什么)

规则把这份日志从 **2,641 字节缩到 655 字节，减少 75.2%**。默认摘要为 762 字节，带日志行号，也保留了两处报错。[复验这个例子](docs/REPLAY.zh-CN.md#两个能重放的例子)。

## 让我的 Agent 试一次

选择对应平台的 [v3.1.0 压缩包](https://github.com/xgbtxy/ap/releases/tag/v3.1.0)，解压后就能运行，无需安装 Rust。

[Windows x64](https://github.com/xgbtxy/ap/releases/download/v3.1.0/ap-x86_64-pc-windows-msvc.zip) · Linux [x64](https://github.com/xgbtxy/ap/releases/download/v3.1.0/ap-x86_64-unknown-linux-musl.tar.gz) / [ARM64](https://github.com/xgbtxy/ap/releases/download/v3.1.0/ap-aarch64-unknown-linux-gnu.tar.gz) · macOS [Apple 芯片](https://github.com/xgbtxy/ap/releases/download/v3.1.0/ap-aarch64-apple-darwin.tar.gz) / [Intel](https://github.com/xgbtxy/ap/releases/download/v3.1.0/ap-x86_64-apple-darwin.tar.gz) · [SHA256SUMS](https://github.com/xgbtxy/ap/releases/download/v3.1.0/SHA256SUMS)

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

用 `ap gain --observed --since-hours 24` [查看已记录的调用](docs/REPLAY.zh-CN.md#核对真实使用)。v3.1.0 还可以[分清等命令和处理输出各花了多久](docs/REPLAY.zh-CN.md#时间花在哪了)。

### 我们打算怎样评测一台 Agent PC

在同一台 Windows 电脑上，固定 Agent、模型、权限和预算，选取没参与过规则开发的代码、文件和浏览器任务。分三组跑，每次还原工作环境，开启新会话。

| 测试条件 | 想弄清的问题 |
|---|---|
| 不用 ap | 只靠电脑上现有的工具，Agent 能做到什么程度？ |
| 刚装好 ap | 安装第一天就能带来哪些帮助？ |
| ap 加上在其他项目验证过的方法 | 过去的经验能不能帮 Agent 做好新任务？ |

主要指标是**无需人工接管就能通过独立验收的任务占比**。另记做错却报完成的次数、人工接管次数、重试次数和耗时。模型或软件升级后再测，公开版本和可复现的案例，包括原生工具胜出和旧规则被撤掉的情况。

<details>
<summary>历史任务对照 · 15 组有完整耗时的 Windows 测试</summary>

[15 组历史对照](docs/BENCHMARKS.md)的任务耗时降幅中位数为 **15.8%**。这些记录跨越多个早期版本和不同任务，不能预测 v3.1.0 在你项目里的提速幅度。

一次从零开发应用的对照中，Codex 的工具调用从 **23 次降到 9 次**，少等 100.7 秒，两次验收都是 6/6。另一次全栈升级中，Pi + DeepSeek 从 483 秒缩短到 271.5 秒，两次验收都是 8/8。

[![Codex 新建应用的历史对照。耗时从 345.3 秒降到 244.6 秒，工具调用从 23 次降到 9 次，两次验收均为 6/6。](assets/codex-task.zh-CN.svg)](docs/BENCHMARKS.md)

</details>

<details>
<summary>在真实命令上对比更短的摘要</summary>

用 `ap demo --json` 查看两份摘要，`standard.text` 是默认结果，`filtered.text` 是规则结果。用 `ap demo --sample` 查看原文。

先试默认摘要。要用一次运行对比两份摘要，执行 `ap sieve run --compare builtin:cargo-pytest-sieve -- cargo test`。如果规则漏掉已识别的 Rust panic 原因（如 `Checking cart limit`），v3.1.0 会退回默认摘要。[复验这个修复](docs/REPLAY.zh-CN.md#先验收修复再比速度)。

用 `--keep` 指定候选摘要必须保留的文字。Windows PowerShell 5.1 可能改变管道字节。[复验规则的采纳与回退](docs/REPLAY.zh-CN.md#同一次命令比较两种摘要)，需要原文时用 `ap sieve peek`。

</details>

<details>
<summary>查代码影响范围、读文档</summary>

- 改函数前，`ap atlas impact calculate_total` 列出可能的调用点和测试。
- `ap read brief.docx sales.xlsx orders.csv` 一次读取 Word、Excel 和 CSV。
- v3.1.0 支持[预览中文改动、回读并交接](docs/REPLAY.zh-CN.md#预览一次中文改动再交接)。

</details>

## 让下一次任务也受益

**你在 Windows 上用 Agent，哪一步还得亲自接手？** 欢迎[说说卡在哪儿](https://github.com/xgbtxy/ap/issues/new?template=windows-feedback.yml)，以及怎样才算做对了。有想法就能提。如果能复现，请用虚构数据，附上工具版本，别贴私有日志、对话或本机信息。

也欢迎[提 PR](CONTRIBUTING.zh-CN.md)。一个能复现失败的小例子、一项独立验收测试、一个现成开源工具的适配都很有用。如果是新规则，请再加一个相似的反例，说明什么时候应该让它跳过。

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
