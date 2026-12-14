# ap 回放与实测

[English](REPLAY.md) · [简体中文](REPLAY.zh-CN.md) · [返回首页](../README.zh-CN.md)

## 先确认正在运行哪个版本

```powershell
Get-Command ap -All
ap --version
ap demo --help
```

开发预览与其他构建可能共用版本号。若找不到 demo，在源码根目录用 `cargo build --locked --release --bin ap` 构建，再直接运行 `.\target\release\ap.exe demo --zh`。如果设置了 CARGO_TARGET_DIR，请使用该目录中的 release 二进制。无需替换全局安装。

在这份源码根目录运行 `cargo run --locked --release --bin ap -- doctor --json`，对比当前构建与 `ap init` 安装在 `~/.local/bin` 的副本。可下载的 Windows 预览版早于文件和 PATH 检查，旧报告缺少字段时表示未做对应检查。

| 字段 | 含义 |
|---|---|
| `global_bin_demo_help_ok` | 安装的副本能否正常执行 `demo --help`。 |
| `global_bin_matches_running` | 两条路径是否指向同一程序，或文件内容是否逐字节一致。即使源码相同，调试构建与发布构建也可能不同。 |
| `global_bin_first_on_path` | PATH 中找到的首个 ap 文件是否指向安装位置。独立副本即使内容相同，优先顺序仍可能不同。别名、函数或自定义扩展名顺序请在当前 Shell 中核对。 |
| `global_bin_up_to_date` | 版本号、帮助命令和文件对比是否都通过。只与本地运行的构建比较，不联网查版本。 |

前三项无法核对时返回 `null`。可按 `global_bin_hint` 提示处理，或直接用完整路径运行目标程序。诊断不更改安装，也不影响核心健康状态。下次全局运行 `ap init` 时，若安装位置在 PATH 中未排第一，生成的规则和技能会写入安装路径。Windows 规则按 PowerShell 语法调用带引号的路径，Bash 示例保留 Bash 引号语法。

## 在 Windows PowerShell 里读取 UTF-8 文件

完成 release 构建后，在仓库根目录运行下列命令。管道传入的脚本只有 ASCII 字符。请对照 UTF-8 文件的前三行，确认中文标题完整一致。如果设置了 `CARGO_TARGET_DIR`，请调整程序路径。

```powershell
'Get-Content -LiteralPath README.zh-CN.md -TotalCount 3' | .\target\release\ap.exe exec --lang powershell --run-stdin
```

在 Windows 上，`--lang powershell`、`pwsh` 和 `ps1` 用 Windows PowerShell 5.1 运行通过标准输入或 base64 传入的脚本。旧构建可能返回成功却读出乱码。现在这类脚本里的 `Get-Content` 默认按 UTF-8 读取没有字节顺序标记的文件。读取使用系统代码页的旧文本时，请加 `-Encoding Default`。显式指定的编码优先，写入命令的默认值保持原样。设置只在这个子进程中生效。

## pytest

Windows x64 预览包 3.0.0-rc.1 有时会把相邻两条断言中的第二条打印两次。主干已在 [PR #29](https://github.com/xgbtxy/ap/pull/29) 修复。可用同一示例核对手头的构建。

在有 pytest 的独立空目录放入待测的 `ap.exe`，把下面的代码保存为 `test_sums.py`。本例用 pytest 9.2.0，关闭第三方插件自动加载。请在新的 PowerShell 窗口中先运行 `$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD = "1"`。

```python
import pytest

@pytest.mark.parametrize("i", range(100))
def test_count(i):
    assert i >= 0

def test_first():
    assert 1 == 2

def test_second():
    assert 3 == 4
```

```powershell
python -m pytest -v --color=no -p no:cacheprovider test_sums.py
$LASTEXITCODE
.\ap.exe sieve run -- python -m pytest -v --color=no -p no:cacheprovider test_sums.py
$LASTEXITCODE
```

两次都应返回 1，包含 100 个通过和 2 个失败。看摘要的 `Failure Details` 区域，找带 `assert 3 == 4` 的那条原始行号。在旧预览版里我们看到了同一个行号两次。行号随环境变化。

[修复后的摘要](../crates/ap-sieve/src/lib.rs)应让同一原始行号在详情里只出现一次，两条失败名称和断言都保留。如果同一段文字出现在两个不同的原始行号上，两行都应保留。

pytest 完整运行后，默认测试摘要采用测试框架的最终统计。同一组测试切换 `-q`、`-v` 和 `-v -rA` 时，重复打印的状态行不应改变计数。测试通过后，夹具清理仍可能报错，这时首行会同时计入通过数和单列的 `errors`。即使 `failed=0` 也要看退出码。没有完整且一致的结束统计时，只能按看到的行计数。完整回溯可从原文归档查看。

## 两个能重放的例子

- `ap demo --zh` 从二进制内置的合成日志读取样本，分别调用标准摘要和内置的 Cargo/pytest 过滤器。两者使用不同的临时归档目录。测试检查两个失败名称、源码行、断言、归档逐字节相等、摘要比输入短、默认识别两个失败以及过滤器真正被选用。用 `--json` 生成结构化结果，或用 `--html` 输出无脚本、无远程资源的 HTML。两个参数互斥。子进程模拟失败状态不会影响成功通过的演示退出码。
- `ap demo --zh --python` 额外从 PATH 调用 Python，Windows 使用 python，其他系统使用 python3。演示让相同的固定脚本输出中文，子进程的默认环境强制为 cp1252。直接运行应出现 UnicodeEncodeError，经 ap exec 运行应得到原文并正常退出。该实验刻意构造旧编码条件，不能用来估计错误发生率。

演示不更新个人统计，也不配置任何宿主。真正的命令会写入本地统计与归档。命令自身仍拥有原有的写文件、访问网络等副作用，请只运行你原本就要执行的命令。

## 只看日志末尾会漏掉什么

在主干源码目录运行 `cargo run --locked --bin ap -- demo --zh`。内置样本有两处失败。若只读最后 655 字节，能找到 Python 用例名和 `503 == 200`，却看不到 Rust 用例名、源码位置和超时原因。内置规则返回的 655 字节包含这两处错误，已计入归档提示。演示本身会清理临时归档。

用 `demo --json` 复算。`truncation.budget_bytes` 取自 `filtered.bytes`。对 `demo --sample` 的原始字节，`head` 取前 655 字节，`tail` 取后 655 字节，`head_tail` 分别取前 327 和后 328 字节，不跨缺口匹配。按 `signals` 里的四段完整文字计数，三种截取分别命中 0、2、2 项，`filtered.retained` 为 4。两份摘要还单独检查 `panic_reason_retained`，必须保留 `backoff 8200ms exceeded cap 5000ms`。这些数只衡量本样本里的信息保留情况。

## 先验收修复再比速度

有些失败原因长得像编译进度。v3.0.0 遇到 `Checking cart limit: got 149, cap 100` 时，内置规则可能保留 panic 的源码行却删掉原因。主干在选用规则前，会检查每个识别到的 Rust panic 位置及紧随其后的原因是否仍在一起。缺失时退回默认摘要。保护范围限于常见格式的紧邻一行，长文本仍可能被截断。用 `ap sieve peek ID --lines A:B` 确认原文。

用 Python 3.9+ 和 Rust 在本仓库根目录验收两份可信的 ap 程序。只需编译一次新程序。在 Windows 上把第一条路径换成手头的旧程序。

```powershell
cargo build --locked --bin ap
python bench/check_repair.py .\old\ap.exe .\target\debug\ap.exe
```

在 Linux 或 macOS 上用 `python3 bench/check_repair.py ./old/ap ./target/debug/ap`。设置了 `CARGO_TARGET_DIR` 时请调整路径。脚本在临时目录编译一个 Rust 测试程序。它把同一份标准输出交给两边，换用 `Compiling template` 开头的报错，测试 `--compare`、`--mod`、重新执行时的原因和退出码 101、原文回读，以及正常样本能否继续选用更短的摘要。任一边命令执行异常会中止。正常完成后，右边五项全过才返回 0。脚本只测程序行为，不调用模型。

要测 **Agent 修出来的代码**，给同一模型两份 [c83aa5f](https://github.com/xgbtxy/ap/tree/c83aa5f0abe326e1e0f02880f9b0beedb024142f) 的干净副本和相同任务，只有一边可用 ap 工具。可以这样描述任务。

> Rust 测试失败时，内置 Cargo 规则有时只留下 panic 的文件位置。请保留实际原因，别关闭正常过滤。加回归测试，不改命令接口。

从独立的主干目录运行上面的脚本，分别传入两份已审查的构建。再检查完整测试、改动范围和维护成本。两边验收相当时再比较用时、调用和重跑次数。换顺序重做，记录每次失败。两版二进制的结果本身无法说明使用 ap 后模型写代码的质量变化。

## 同一次命令，比较两种摘要

```sh
ap demo --sample | ap sieve pipe --compare builtin:cargo-pytest-sieve --keep "503 == 200" --json
ap demo --sample | ap sieve pipe --compare builtin:cargo-pytest-sieve --keep "Compiling" --json
ap sieve run --compare builtin:cargo-pytest-sieve -- cargo test
ap gain --observed --json
```

`demo --sample` 单独输出内置样本的 UTF-8 原文（LF），不读项目、不存档。接收它的 `sieve pipe` 会写本地原文和统计。若要把任意 UTF-8 文件原样交给程序，在 Windows PowerShell 5.1 使用 `cmd.exe /d /c "ap sieve pipe --compare builtin:cargo-pytest-sieve < build.log"`，避免 PowerShell 对管道重新编码。`pipe` 不知道上游的退出码。需要退出码请用 `run`。

一次调用只启动一次目标程序。ap 先解析规则和参数，再用同一份捕获文本、同一个归档 ID 和相同字节预算比较结果。省略 `--compare` 可恢复原行为。`--mod` 明确应用过滤器而不比对默认摘要，两种选项互斥。`pipe` 的按行、按节或查询模式不支持对照。

`--keep` 要求去掉 ANSI 控制序列的输入和候选正文都包含指定的区分大小写的字面文本。归档提示不参与匹配。最多 32 个非空白条件，每个不超过 512 个 UTF-8 字节。它不保证默认摘要一定包含这些字，更无法判断语义是否等价。若要检查原文，请用结果中的 ID 执行 `ap sieve peek ID --lines 40:70`。

| `comparison.decision` | 返回值 |
|---|---|
| `selected` | 候选符合检查要求，且连同归档提示严格短于默认摘要。 |
| `no_gain` | 候选通过检查，但没有更短，返回默认摘要。 |
| `missing_input` / `missing_signal` | 输入或候选正文缺少指定文字，返回默认摘要。 |
| `unchanged` / `budget` | 内容未变化或超出预算、输入大小，返回默认摘要。 |
| `rejected` / `diagnostic` | 结果为空、缺少规则保护的文字或遗漏常见诊断行，返回默认摘要。 |

前两条命令分别预期 `selected` 和 `missing_signal`。文本模式把判断发到标准错误，标准输出只含返回的摘要。JSON 对照提供默认字节数 `baseline_bytes`、通过检查的候选字节数 `candidate_bytes`（否则为 `null`）及条件数 `required`。归档失败时 `mode=unarchived`，不生成 `comparison`，也不计入对照次数。

`ap gain --observed` 的 `compared` 统计有效对照，`selected` 统计采纳，`bytes_avoided` 只累加当次默认摘要与采纳结果的字节差。单用 `--mod` 不计入这三项。每次对照只记一个事件，条件内容不进入该事件。原文仍在本地，避免把敏感内容放进命令行或公开日志。

### 在 Windows 上复现相同的字节数

在同一台机器上解压 v3.0.0 的 Windows 正式包，实测结果如下。要求保留 `503 == 200` 时会选择更短的候选。改为要求保留 `Compiling` 时，两版 PowerShell 都会返回默认摘要。

| 运行方式 | 输入 | 默认摘要 | 候选摘要 |
|---|---:|---:|---:|
| 内置演示、cmd.exe 或 PowerShell 7.6.9 原生管道 | 2,641 B | 762 B | 655 B |
| 本次 Windows PowerShell 5.1 原生管道 | 2,711 B | 762 B | 658 B |

5.1 的管道增加了 3 字节的 UTF-8 BOM，并把 67 个换行改成了 CRLF。归档记录的是程序实际收到的文本。具体行为受 Shell 编码设置影响。如需保留内置样本的原始字节，两版 PowerShell 均可在解压目录运行下列命令。

```powershell
.\ap.exe demo --zh
cmd.exe /d /c ".\ap.exe demo --sample | .\ap.exe sieve pipe --compare builtin:cargo-pytest-sieve"
```

## 让工具规则真正参与执行

```powershell
ap sieve run --mod builtin:cargo-pytest-sieve -- cargo test
ap mod install mods/tools/cargo-pytest-sieve
ap sieve run --mod cargo-pytest-sieve -- cargo test
```

第一、三条为二选一，分别使用内置版本与当前目录中安装的版本。安装不自动开启规则。第二条需要源码目录。自定义目标目录不会自动加入查找范围。运行时只在当前目录的 `.ap/mods/tools/名称/ap-mod.toml` 查找用户显式指定的工具，支持 filter 和 sieve。不会执行清单里的 entrypoint，不会更改全局配置。此项仅适用于主程序的 `ap sieve run` 与 `ap sieve pipe`，不自动接管 `ap exec`、MCP、独立 sieve 程序或宿主。

| 结果 | 含义 |
|---|---|
| `mode=mod:…` | 使用过滤后的正文，原文单独归档。 |
| `fallback=unchanged` | 变换没有改变有效内容。 |
| `fallback=budget` | 包含归档提示后，结果超过预算或输入大小。 |
| `fallback=rejected` 或 `diagnostic` | 空结果、丢失清单声明的信号或丢失常见失败标记行，改用普通摘要。 |
| `mode=unarchived` | 无法写入原文。只返回预算允许的内容，没有可用的回读 ID。 |

回退提示位于摘要页脚。极小预算可以截断页脚。保护标记是启发式规则，无法涵盖所有测试框架、语言或自定义日志。原文保真范围是接收的 UTF-8 文本，命令的标准输出与错误输出按捕获顺序分块合并。普通用户输入可能被截断或含隐私，回读前检查目录和内容，不把日志带入提交。

## 预览一次中文改动再交接

命令行和 MCP 服务都使用本分支的构建。已发布的 v3.0.0 没有这些选项，先确认 `ap_edit` 的工具说明里有 `preview`。**切勿把 `dry_run: true` 和顶层编辑指令放在一起**，旧版会忽略该字段并实际写入。

在临时项目新建 `报价.py`，用 UTF-8 或带 BOM 的 UTF-16 保存。

```python
# 商品报价
price = 4800
# 已复核
```

把下面这行 JSON 以 UTF-8 保存为同目录的 `change.json`。

```json
[{"op":"replace","path":"报价.py","old":"4800","new":"4900"}]
```

```sh
ap splice apply --spec change.json --dry-run --json
```

预期 `files_updated: 0`、`first_changed_line: 2`。在 `files` 里核对预计写入的编码、BOM、换行和字节数。预览会在内存中应用改动并检查语法，不写目标文件、不建撤销快照、不运行测试。正常的本地调用统计仍会记录。确认后去掉 `--dry-run` 再执行，实际写入前会重新读取当前文件。

走 MCP 时，把下面这个**完整参数对象**交给 `ap_edit`。即使发给旧版，顶层也没有可供执行的编辑操作。

```json
{"preview":{"edits":[{"path":"报价.py","old":"4800","new":"4900"}]}}
```

确认修改后，再把 `preview` 里面的对象单独发给 `ap_edit`。用 DSH 官方客户端插件实测，依次读取、预览、写入、回读，带 BOM 的 UTF-8 文件混用 CRLF 和 LF 时也只改了目标数字。隔离统计目录的 `ap gain --observed --json` 显示 `ap_read` 和 `ap_edit` 各 2 次，其中含 1 次成功预览，共 4 次。这里没有调用模型。

**编码范围。** UTF-8（可带 BOM）和带 BOM 的 UTF-16LE/BE 保留原编码。混合换行按原位置保留。如果换行数量或末尾换行状态改变，混合换行文件会中止整批编辑。遇到非 UTF-8 字节时，先核实是否为 GBK 等编码，按需转换副本。能读取不代表能安全写回，工具无法自动判定所有编码。

**切换客户端。** 核对完文件再打包，下个会话按需选 `pi`、`codex` 或 `antigravity`。

```sh
ap relay pack --watch 报价.py
ap relay resume --to pi --watch 报价.py --json
```

两次都传同一个工作区相对路径。哪怕只改了换行，也会以非零退出码停止恢复，不输出交接片段。先复核当前文件再重新打包。该检查只核实这一刻的一份文件，大小上限 16 MiB。它不会锁住工作区、执行建议的验收命令或启动 Agent。分享交接内容前请先检查。

## 核对真实使用

`ap gain --observed --since-hours 24 --json` 仅读取本地统计尾部，最多 32 MiB、250,000 条事件，按记录时间筛选。不给历史会话补标签，不把字节换算成收入或重试次数。保留旧的 `ap gain` 估算报表，两种口径分别查看。

| 变量 | 可用的显式标签 |
|---|---|
| AP_HARNESS | codex、pi、antigravity、dsh、claude-code、opencode、terminal |
| AP_MODEL_FAMILY | gpt、gemini、claude、deepseek、local |

Pi 使用 `AP_HARNESS=pi`，[DeepSeek Harness](PLAYBOOK.zh-CN.md#deepseek-harness) 使用 `AP_HARNESS=dsh`。实际使用 DeepSeek 模型时再设 `AP_MODEL_FAMILY=deepseek`。`dsh` 标签需要本分支源码构建，v3.0.0 会将其归为 `unattributed`。请在[客户端核对工具调用](PLAYBOOK.zh-CN.md#怎么确认接上了)。

请在对应启动器的子进程中设置。未知或缺省值归入 unattributed。标签由调用方提供，不证明宿主已接入，更不证明某个模型表现更好。`rows` 只覆盖实际写入统计的 exec 和 sieve 事件。旧的零字节 sieve 占位记录不纳入。nonzero 表示被记录为不成功的调用，可包含真实测试失败。mod_applied 只统计明确输出了变换结果的调用。输出字节记录正文及其归档提示，不含 JSON 封装。回滚时去掉 --mod、--compare、--keep 和标签即可，已有安装在未指定时不会启用。

`mcp` 单独列出 ap 服务已记录的顶层工具调用，按宿主、模型家族和工具分组。`calls` 包含失败调用和预览，`failed` 是其中失败的次数，`previews` 只算成功的直接 `ap_edit` 预览。`elapsed_ms` 累加服务端处理时间，`returned_bytes` 累加返回的文本字节。`ap_call` 只计一次外层调用。不要把这张表与 `rows` 相加。要单独验一项任务，为该任务的 MCP 服务和统计命令设置同一个空的 `AP_HOME` 目录，放在版本库外。任务总耗时、验收和宿主其他工具仍需分别核对。

## 时间花在哪了

`timings` 需要本分支源码构建。在临时目录试跑。要看实际项目，可把 `ap --version` 换成项目的测试命令。

```sh
ap sieve run -- ap --version
ap gain --observed --since-hours 1 --json
```

在 `timings` 里找到 `sieve run`。先看样本数 `calls`，只有一次时 p50 和 p95 相同。`slow` 是至少耗时 30 秒的次数，`slow_nonzero` 是其中未成功的次数，包含测试本身失败。

`breakdown.capture_ms` 是启动命令到收完输出的总时间，`processing_ms` 是其余时间，包括准备、归档和生成摘要。两者只统计 `breakdown.calls` 次有分段记录的运行。前者占大头，先查原命令。后者占大头，可把同一份不含敏感信息的输出交给 `ap sieve pipe` 再测，并单独检查归档耗时。

旧日志可能只有耗时，没有字节数或分段。只写 `sieve` 表示无法确定当时的子命令。`ap_read` 这类工具名对应的是服务端处理时间。别把这些次数与 `mcp` 或 `rows` 相加。[给客户端加标签](PLAYBOOK.zh-CN.md#按客户端标记调用)只影响后续记录，未标注的历史仍显示 `unattributed`。

## 给维护者的复验路径

```sh
cargo test --test agent_replay
cargo test --bin ap pi_accelerator_adversarial_metamorphic_and_live_ap_cli_suite
```

第二项需要 Node.js，可用带连字符的临时目录验证 Pi 的 cat、head、tail、sed 路径改写。运行已有的 Pi 扩展不会自动换用新模板。

## 更多安装方式

想核对 v3.0.0，请优先使用[正式版下载和校验和](https://github.com/xgbtxy/ap/releases/tag/v3.0.0)。包管理器可能滞后，安装后检查 `ap --version`。

- Windows Scoop 可先运行 `scoop bucket add xgbtxy-ap https://github.com/xgbtxy/ap`，再运行 `scoop install xgbtxy-ap/ap`。
- macOS 和 Linux 的 Homebrew 可先运行 `brew tap xgbtxy/ap`，再运行 `brew install ap`。
- Antigravity 插件见 [PowerShell 安装脚本](../plugin/install.ps1) 和 [Shell 安装脚本](../plugin/install.sh)。运行前请检查会改写的配置。
