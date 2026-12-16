# 让编程 Agent 用上 ap

[English](./PLAYBOOK.md) · [简体中文](./PLAYBOOK.zh-CN.md) · [首页](../README.zh-CN.md) · [回放手册](./REPLAY.zh-CN.md) · [架构](./ARCHITECTURE.zh-CN.md)

**ap（Agent Primitives）是本地命令行工具，也能作为 MCP 服务。** Agent 可以用它查调用方、读文档、定位测试失败。[下载对应平台的 v3.1.0 压缩包](https://github.com/xgbtxy/ap/releases/tag/v3.1.0)，用 `SHA256SUMS` 核对文件。命令行和 MCP 共用同一个程序。

## 1. 先试一次，无需改配置

在解压目录打开 PowerShell，运行 `.\ap.exe demo --zh`。macOS 或 Linux 用 `./ap demo --zh`。检查结果里能否同时找到 Rust 的退避时间超限报错和 Python 断言 `503 == 200`。演示使用内置样本，不会启动 Agent 或运行你的项目测试。

### 让 Agent 用终端调用

如果 Agent 已经能运行命令，告诉它程序路径即可，无需 `ap init`。下面假设终端能直接找到 `ap`。在装有 Cargo 的 Rust 项目里，让 Agent 运行一次这条命令。

```sh
ap sieve run --compare builtin:cargo-pytest-sieve -- cargo test
```

测试失败时，命令仍返回非零退出码。先看失败用例、报错和归档 ID。比如摘要里有 `L110`，可把实际 ID 代入 `ap sieve peek ID --lines 103:118` 查看前后几行。这里的 `L110` 指原始日志的第 110 行，和源码行号分开看。请按实际行号调整范围。短日志可能原样返回。真实测试会执行，原始输出会在本地归档。请把 `SIEVE_HOME` 设在版本库之外。

### 分开传递参数和输入

先检查 `ap_exec` 的输入定义是否同时列出 `argv` 和 `stdin`。

假设脚本要接收一个空参数、一个带引号的标签，以及中间有空行的输入。在装有 Python 3 的电脑上，给 `ap_exec` 传入以下参数。

```json
{
  "argv": ["python", "-c", "import sys; print(repr(sys.argv[1:]), sys.stdin.buffer.read().hex())", "", "a \"b\""],
  "stdin": "A\n\nB"
}
```

预期在 `structuredContent.output` 中看到 `['', 'a "b"'] 410a0a42`。程序直接收到参数列表，UTF-8 数据末尾不会多出换行。第一项填原生可执行程序，不使用 Shell 运算符。可选项还有 `cwd`、`timeout` 和 `scrub`。同一次调用不能混用 `command`、`base64`、`lang` 或 `free_port`。

核对 `isError`、`structuredContent.exit_code` 和 `timed_out`。程序主动退出 124 时，`timed_out=false`。触发 ap 的时限时，`timed_out=true`。缺少状态时，执行结果仍未确认。长输出可能会被摘要或保存在本机。交付物本身要另行验收。

在终端管道中，`ap exec --stdin -- python report.py` 把收到的字节直接传给程序。不加 `--stdin` 时，直接启动的程序仍读到 EOF。`--run-stdin` 读取命令或脚本本身。外层 Shell 如果已经改过参数或字节，ap 无法还原。

### 让下一个客户端用上已验证的 Windows Python

已知可用的解释器时，直接把完整路径放进 `argv`。普通脚本用 `--lang py` 即可，现在也支持 Windows 的 PATH 里只有 `python3.exe` 的情况。这两条路径都不额外启动探测进程。

如果同机几个 Python 有的能跑、有的不能跑，先在装有 Python 3 的电脑上用 PowerShell 试一次。

```powershell
"print(6 * 7)" | ap exec --lang py-auto --run-stdin --json
```

换一个项目，保持相同的 ap 数据目录和解释器环境，用 Codex、Antigravity 或 Pi + DeepSeek 调用 `ap_exec`，传入下面的参数。

```json
{"lang":"py-auto","command":"print('second task', 7 * 8)"}
```

核对两次 `output` 分别是 `42` 和 `second task 56`。首次运行显示 `interpreter.source=probe`。若同时显示 `stored=true` 且条件没变，下一进程应看到 `source=recall` 和 `probes=0`。第二个任务仍会实际执行，需要单独验退出码和产物。

* 在 Windows 上，`py-auto` 按 PATH 目录顺序查找 `python.exe` 和 `python3.exe`，每个名字只取首个本地绝对路径，跳过 WindowsApps。已设置 `VIRTUAL_ENV` 或 `CONDA_PREFIX` 时只选该环境。不会安装 Python 或自行激活项目内的环境。
* 启动检查使用固定的 UTF-8 输入和隔离模式。所有候选合用最多十秒，计入命令总时限。只有选中的解释器会执行用户脚本，最多一次。这里只检查 Python 3 能否读取标准输入，项目依赖仍要单独验证。启动检查超时返回 124，未找到兼容解释器返回 127。
* 脚本成功后，独立的本机 recall 库 `python-stdin.sqlite3` 最多保留一条选择，有效期一小时。文件放在 `AP_HOME` 下，默认目录为 `~/.agent-primitives`。证据只含方法名、指纹和时间。指纹涵盖解释器文件、邻近的 `pyvenv.cfg` 和相关环境变量。规则不存脚本、输出或路径。运行失败会申请让下次重新验证。存储不可用时以本次回执为准。选择 `py` 或直接指定程序即可跳过复用。

### 为当前任务挑一个装有所需模块的 Python

在 Windows 上，两个环境都可能启动 Python 3，只有一个装了表格库。先看当前版本的 `ap exec --help` 是否列出 `--py-modules`，再在空工作目录里用 PowerShell 试一次。

```powershell
"from openpyxl import Workbook; print(Workbook().active.title)" | ap exec --lang py-auto --py-modules openpyxl --run-stdin --json
```

用 MCP 前先确认服务端的 `ap_exec` 输入定义包含 `py_modules`。旧服务端可能忽略陌生字段。

```json
{"lang":"py-auto","py_modules":"openpyxl","command":"from openpyxl import Workbook; print(Workbook().active.title)"}
```

* 传入 1 到 8 个顶层导入名，例如 `openpyxl,xlsxwriter`。每个名称须为不超过 64 个字符的 ASCII 标识符。全部模块要在同一个解释器中可找到。没有匹配时，在执行用户脚本前返回 127。清单格式错误返回 2。不会安装依赖或重跑用户脚本。
* 开启此选项后，按 PATH 顺序最多检查四个本地候选，允许不同目录中的同名程序。激活环境的范围限制仍然生效。检查时使用隔离的 Python，跳过 site 启动流程，查找标准库和常规 Windows `Lib/site-packages`。查找时不导入目标包，不采用项目目录、用户级安装、`PYTHONPATH` 或启动钩子注入的路径。
* 业务脚本使用 `-I -X utf8`，正常加载该环境的 site 启动配置。相对文件路径仍按 `cwd` 处理。需要项目本地导入、自定义启动路径或固定版本，或者已知正确程序时，直接用 `argv` 指定。包可以被找到，实际导入仍可能失败，最终要验产物或测试结果。
* 看 `interpreter.candidate`（从 1 起计）、`modules_checked` 和 `probes`。成功的选择在同一库里单独保留一条记录，有效期一小时。排序后的模块名参与条件指纹计算。即使命中也会先复查一次，因为卸载 Python 包不一定改变解释器。复查不通过会先尝试其余候选，选定后才发送业务代码。

## 选一个客户端接入 MCP

[Codex](#codex) · [Antigravity](#antigravity) · [Pi + DeepSeek](#pi--deepseek) · [DeepSeek Harness](#deepseek-harness)

以下命令会写入所选客户端的用户配置。只运行自己需要的一组。如果已有名为 `ap` 的服务，先核对配置，避免覆盖。下文假设客户端能找到 `ap`。否则把 `--` 后的 `ap` 换成带引号的程序完整路径。连接后在项目里开新会话，文件路径按实际项目调整。

### Codex

确认 [Codex CLI](https://developers.openai.com/codex/mcp/) 的用户配置中还没有 `ap`，再添加服务并检查列表。若 `ap` 不在 PATH 中，请把 `--` 后的 `ap` 换成程序完整路径。

```sh
codex mcp add ap -- ap mcp --profile core
codex mcp list
```

> 准备给 calculate_total 加一个参数。先用 ap_search 搜索函数名，列出定义和可能要跟着改的调用位置，先别改文件。

在两份示例源码中，一次搜索就找到了 `total.py` 的定义和 `cart.py` 的调用。文本命中还要核对是否指向同一个函数。移除刚添加的服务用 `codex mcp remove ap`。

### Antigravity

确认 [Antigravity CLI](https://antigravity.google/docs/mcp/) 用户配置中还没有 `ap`，再添加服务并检查是否显示 `enabled`。若 `ap` 不在 PATH 中，请把 `--` 后的 `ap` 换成程序完整路径。

```sh
agy mcp add ap -- ap mcp --profile core
agy mcp list
```

只用 IDE 时，打开 Agent 侧栏的 **MCP Servers → Manage MCP Servers → View raw config**，合并[下方 JSON](#通过-mcp-标准输入输出接入)的 `ap` 条目。两种接法选一种即可。

> 用一次 ap_read 同时读 brief.docx 和 quote.xlsx，列出预算上限、报价和差额，标出各自的文件来源。

本地示例中，`targets` 传入这两个文件名后，工具一次返回 Word 中的 5000 元和 Excel 中的 5200 元。报价超出 200 元，可据此核对 Agent 的回答。v3.0.0 读部分表格时会把中文显示成数字字符引用，v3.1.0 已修复。断开时用 `agy mcp remove ap`，手动配置的只删除新加的条目。

### Pi + DeepSeek

在 Pi 会话里用 `/model` 选择已配置的 [DeepSeek 模型](https://docs.pi.dev/latest/providers)。接入 ap 不会替你切换模型，也无需给 Pi 打补丁。

确认 [Pi](https://docs.pi.dev/latest/mcp) 用户配置中还没有 `ap`，再添加服务。若 `ap` 不在 PATH 中，请把 `--` 后的 `ap` 换成程序完整路径。`pi mcp list` 会连接已启用的服务，检查 `ap` 是否已连接，工具列表里是否有 `ap_sieve`。

```sh
pi mcp add ap -- ap mcp --profile core
pi mcp list
```

先在同一台机器上运行 `ap demo --sample | ap sieve pipe --json`，从输出中复制真实的 `id` 替换下方的 `ID`。Pi 和终端需要使用同一个本地归档目录。

> 用 ap_sieve 的 peek 读取归档 ID 的第 48 到 51 行。告诉我 Rust 重试等了多久、上限是多少，不要重新跑测试。

原文里应有 `backoff 8200ms exceeded cap 5000ms`。可以用 `ap sieve peek ID --lines 48:51` 自己核对。移除服务用 `pi mcp remove ap`。

**实测范围。** Windows 上用 Codex CLI 0.177.3、Antigravity CLI 1.5.28、Pi 1.9.0 在临时配置中验证了添加、列出和移除。按三份配置分别通过标准输入输出直接回放了上述工具调用。Pi 还连接并列出了 11 个工具。这里没有调用模型或操作 IDE。[历史任务数据](BENCHMARKS.md)另有记录，其中 Pi 使用 `deepseek-flash`。

### 怎么确认接上了

1. **配置写对了吗？** 用 v3.1.0 的 `ap doctor` 看 `MCP configured` 一行。接哪端就找哪端的 `codex=core`、`antigravity=core` 或 `pi=core`。v3.0.0 可能漏报叫 `ap` 的服务，先去客户端确认，避免重复添加。
2. **客户端连上了吗？** 看客户端里的服务状态。如果只显示 `enabled`，开新会话，检查能否看到 `ap_read`。终端里的 `ap mcp --profile core --list-tools --json` 只能检查程序本身。
3. **Agent 真用了吗？** 在临时项目里新建 `ap-check.txt`，写一个只有你知道的随机码。请 Agent **调用 ap_read 读取 ap-check.txt，只返回里面的随机码**。核对工具记录里确实用了 `ap_read`，再比对原文。单靠猜对或用 Shell 读出来不能证明接入成功。试完删除样本。

`ap doctor --json` 检查默认用户配置里直接启动 `ap mcp` 的条目。`wired_mcp_count` 按客户端计数。看 `adapter_layers.wired_harnesses[].mcp_entries` 能发现重复配置，`adapter_layers.mcp_config_issues` 会标出禁用、无法读取或解析的配置。项目级配置、自定义配置目录和包装脚本请在客户端确认。仅用 MCP 无需安装 Pi 加速扩展。

### 按客户端标记调用

想看哪一端在用 ap，首次添加服务时可用下面对应的**一行**替换前面的添加命令。已有 `ap` 的话，把相同的环境变量写到已有服务里，避免重复注册。Pi 经常换模型就省掉第二个标签。设置标签不会切换模型。

```sh
codex mcp add ap --env AP_HARNESS=codex -- ap mcp --profile core
agy mcp add --env AP_HARNESS=antigravity ap -- ap mcp --profile core
pi mcp add ap --env AP_HARNESS=pi --env AP_MODEL_FAMILY=deepseek -- ap mcp --profile core
```

重启服务，调用一次真实工具，然后[查看耗时](REPLAY.zh-CN.md#时间花在哪了)。这些变量只传给 MCP 服务。另行启动的 ap 命令需要在各自的启动器里设置。要撤销，移除变量并重启服务。

用 v3.1.0 的 `core` 接入 Codex app-server，可列出 11 个工具、3 个固定资源和 0 个模板。`resourceTemplates` 为空是正常结果。如果 `resources/templates/list` 返回 `-32601`，先检查客户端启动的是哪份 ap。资源发现请求不计入工具调用。

### DeepSeek Harness

如果当前配置已有 [DSH 官方 MCP 客户端](https://github.com/deepseek-ai/deepseek-harness/blob/master/packages/mcp/mcp-client/README.md)，在 `cordis.yml` 的插件列表中加下面这一项。使用 [MCP Manager](https://github.com/deepseek-ai/deepseek-harness/blob/master/packages/mcp/mcp-manager/README.md) 时，在管理器里添加名为 `ap` 的服务，填入对应启动参数即可，不要重复添加插件。客户端找不到 `ap` 时，把 `command` 换成程序完整路径。

```yaml
- id: mcp-ap
  name: '@deepseek-ai/dsh-mcp-client'
  config:
    serverName: ap
    transport: stdio
    command: ap
    args: ['mcp', '--profile', 'core']
```

`ap doctor` 不检查 DSH 的配置。打开临时项目，按[上面的步骤](#怎么确认接上了)验一次，把工具名换成 `mcp__ap__ap_read`，文件用完整路径。开启按需加载时，先让 DSH 加载 ap 工具。断开时只移除自己添加的条目。

在 Windows 隔离的 Cordis 环境里，`@deepseek-ai/dsh-mcp-client@0.3.0-rc.1` 分别挂载 ap v3.0.0 和本分支构建，两次都注册了 11 个 `core` 工具，实际读回中文和随机码，卸载后 11 个工具全部移除。验证范围是官方客户端插件，未启动桌面界面或调用模型。要查测试失败，`core` 也能直接调用 `ap_sieve`。`deferred` 起初只列出两个工具，可能需要先查找再调用。

### 通过 MCP 标准输入输出接入

在客户端把启动命令设为程序路径，依次传入 `mcp`、`--profile`、`core` 三个参数。如果客户端使用 `mcpServers` 格式且能在 PATH 中找到 `ap`，配置如下。

```json
{
  "mcpServers": {
    "ap": {
      "command": "ap",
      "args": ["mcp", "--profile", "core"]
    }
  }
}
```

将条目合并进已有设置。重启客户端，确认能看到 `ap_read`，然后请它读一个你熟悉的项目文件。本地可以用 `ap mcp --profile core --list-tools --json` 核对。v3.1.0 的 `core` 列出 11 个工具，`full` 列出 39 个。另见[其他模式](ARCHITECTURE.zh-CN.md)。

### 可选的初始化会写入文件

[Shell](../install.sh) 和 [PowerShell](../install.ps1) 安装脚本都会调用 `ap init`。仅试用时，直接运行解压后的程序即可。需要初始化时先看 `ap init --help`。想知道会写哪些项目文件，可在**空的临时目录**运行 `ap init --here -a opencode --mcp-profile core`。

- 这个例子会写入规则、技能、本地程序和 OpenCode 的 MCP 配置。即使省略 `--with-mcp`，指定客户端或目录中已有客户端配置也可能触发项目内的 MCP 更新。
- 在项目模式下，即便 `-a` 只指定一个客户端，`--with-mcp` 也可能写入多个客户端的设置。`--with-hooks` 会启用额外的 Hook 配置。先检查生成的文件，再决定是否在工作项目里使用。
- 诊断可用 `ap doctor --json` 并[确认本机版本](REPLAY.zh-CN.md#先确认正在运行哪个版本)。如果只手动添加了 MCP 条目，移除该条目即可断开连接。

---

## 2. 按任务查找工具

以下示例和耗时来自早期版本。请按[回放手册](REPLAY.zh-CN.md)在自己的项目上测量。

| 能力域（`ap mcp` + CLI） | 直接消除的模型思考与 OS 卡点 | 典型延迟 |
| :--- | :--- | ---: |
| **万能直读 / 结构化 AST 检索 / SQL**（`ap read`、`ap search --ast --pat`、`ap query`） | Tree-sitter `--symbol`/`--outline` + 12 文件批读；`--ast` 元变量与节点检索（`fetch($URL, $$$)`、`$X == $X`、`kind:call`）+ `--code-only --no-tests --exclude` 过滤注释/字符串/单测噪音；Office/PDF/SQLite/`.asar`/`.map` VLQ；PE32+/ELF64（`--xref`/缓解审计/MS-RPC UUID/Go `.gopclntab`）；Java `.class`/`.jar`/`.NET CLR`/`--proto`/`--diff`/`--hex`；JS `--routes`/chunks/`--jwt`/脱敏 `--secrets`；免 Python 跨表 SQLite SQL。 | `1–20 ms` |
| **定向 / 依赖图 / 死代码审计 / 单测**（`ap_orient`、`ap_impact(file=..., dead=true)`、`atlas deps/changes/history`） | Personalized PageRank 核心地图、`<40ms` 跨文件 `atlas deps --dead`（出站导入/多跳被引用/循环依赖 + 孤立模块与未用符号）、`<60ms` 9 轴表面图、`<25ms` 故障定位、`atlas changes` 精选单测及 `atlas history`。 | `6–60 ms` |
| **AST 改写、Hashline 锚点、Codex Diff 与检查点**（`ap_edit`、`ap read --hashline`、`ap splice view/apply --hashline/rename/rewrite/check --hook`、`ap undo`） | 纯 Rust Hashline（`11:a3\|...` / `@@ HASHLINE:` / `anchor`，过期哈希闭环拦截与同文件多 Hunk 自底向上原子批改）、Codex `*** Begin Patch` 与 Unified Diff、Tree-sitter `rename` 与 `rewrite`（`, $$$ARGS` 自动消去）、6 语言预检、`<5ms` `PostToolUse` 钩子，以及 `ap undo --save/--diff/--keep` 命名快照。 | `0.7–15 ms` |
| **运行时、资源笼、网络与双端 UI 质检**（`ap_smoke`、`ap probe smoke/ui/cdp/http/ws/tls/tcp/listen/ps/fs/mutate/fuzz`、`ap-winjob`） | 空闲端口托管 + 进程树清零；独立零依赖 `ap-winjob` Win32 Job Object 内存/CPU 内核笼；无头 Edge/Chrome 桌面+移动 UI/4xx-5xx 巡检；非侵入式实时 `cdp --watch-ms`；单发/批量/并发竞态/CORS/CDP 会话复用 `http` 质检；RFC 6455 `ws --origin-matrix`；AST 变异测试与接口混沌 Fuzz。 | `0.2–4.5 s` |
| **深度六门禁、策略 Hook、供应链与压缩**（`ap_verify`、`ap guard verify --deep/sec/ai-surface/diff/pack`、`ap-hook`、`ap exec`、`ap sieve`） | 单次跑通 6 重门禁（测试 + `.only` 拦截 + OWASP/供应链 `sec` + `<50ms` `ai-surface` 信任边界审计 + 含破坏性 API 变更预警的语义 `diff` + 契约 + `mutate`）、引擎-策略分离 `ap-hook --validate-policy`（`examples/policy.example.json`）、`3x` 熔断、Windows/PS/`sed`/`head`/`tail` 自愈与 `-98.8%` 脱水。 | `<2 ms` (+测试) |
| **Pi 运行时、证据图与微记忆**（`ap pi`、`ap baton observe/hypothesis/revise/graph/promote/frontier`、`ap recall match/sync/feedback`） | 22 项幂等 Pi v1.5+/v1.6 运行时补丁与缓存中立 `zz-ap-accelerator.ts`、证据驱动调查图含漂移失效（`0.53ms` / `<500` tok）、两阶段 FTS5 微记忆含 Laplace 效用反馈与负向规则保底槽、增量 `recall sync` 及正交探索前沿。 | `<15 ms` |

---

## 3. 核对结果

- `ap gain --observed --since-hours 24` 会显示更短的摘要被选中了多少次、相比默认摘要少返回多少字节。只运行离线演示不会产生统计记录。
- 任务耗时、工具调用和验收结果请看宿主记录。先[对照同一项任务](../README.zh-CN.md#怎么判断对我有没有用)，再决定是否采用新规则。
- 更多接法见[宿主适配](../mods/harnesses/)、[Pi 运行时手册](PI_RUNTIME.zh-CN.md)和[模型模板](../mods/packs/)。

反馈问题或提交改进前，请阅读[贡献指南](../CONTRIBUTING.zh-CN.md)和 [PR 模板](../.github/PULL_REQUEST_TEMPLATE.md)。用最小合成样本说明问题，真实日志、客户端设置和私人会话留在本地。
