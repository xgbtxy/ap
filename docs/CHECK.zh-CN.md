# 换会话继续修测试

[English](CHECK.md) · [简体中文](CHECK.zh-CN.md)

Windows 上请使用 ap v3.1.0 或更高版本。先用 `ap check --help` 确认当前程序支持这个命令。只在获准的项目中运行项目认可的测试。

## 试一次交接

需要 PowerShell、ap v3.1.0 或更高版本和 Python。确保 `ap` 和 `python` 在 PATH 中。示例新建一个临时目录，保留里面的两个文件供你修改。第一次运行故意让测试失败，退出码为 1。最后一条命令只读上次的记录和项目文件。

```powershell
$demo = Join-Path ([IO.Path]::GetTempPath()) ("ap-example-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $demo | Out-Null
Push-Location -LiteralPath $demo
try {
    'def shipping(total): return 0 if total > 50 else 5' | Set-Content shipping.py -Encoding ascii
    @(
        'import unittest'
        'from shipping import shipping'
        'class Delivery(unittest.TestCase):'
        '    def test_free_at_threshold(self):'
        '        self.assertEqual(shipping(50), 0)'
    ) | Set-Content test_shipping.py -Encoding ascii
    ap check -- python -B -m unittest test_shipping
    ap orient . --failure 1
} finally {
    Pop-Location
}
```

在新会话中回到同一个目录即可再次运行 `ap orient . --failure 1`。MCP 客户端可向 `ap_orient` 传入 `{"path":".","failure":1}`。编号从 1 开始，按失败在输出中出现的顺序计数。`failure` 与 `task` 只能选一个。请核对返回的 `failure.name` 和测试片段，必要时用 `ap check last --raw` 复查原文。

单独给序号时只查最新记录。要接续指定失败，请用 `ap orient . --failure 1 --if-id <检查编号>`，或在 MCP 中传入字符串 `if_id`。记录被替换后会报错。子用例可以定位，但不会建议运行整组方法，也不会附带历史通过。

这个入口目前只支持可识别完整用例名的 Python unittest 失败。只接受同一项目一小时内的最新完整记录。监测的输入改变、记录被替换或内容不完整时，旧结果不能用来定位。修好代码后需要重新运行完整测试。

## 从第一次失败到全量验收

在项目根目录输入下面的命令。把示例模块和用例换成自己的。假设项目约定完整测试集有三项。

```powershell
ap check --zh --full --expect 3 -- python -B -m unittest discover -v
```

首屏显示范围、退出码和能识别的第一条失败。新窗口回到同一目录可以继续诊断，以下两条命令都不会启动测试。

```powershell
ap check last --zh
ap check last --raw
```

修完后先跑边界用例，再跑整组。即使第一条命令通过，仍可能有别的用例失败。

```powershell
ap check --zh -- python -B -m unittest test_cost.Cost.test_exact
ap check --zh --full --expect 3 -- python -B -m unittest discover -v
```

也支持 `ap check --full -- python -m pytest -q` 和 `ap check --full -- node --test` 的标准文本摘要。直接传可执行文件与独立参数，`--` 后面的选项归子程序。默认超时 120 秒，可用 `--timeout 30` 调整。ap 不会安装工具、执行日志里的命令或自动重试。

## 分清目标测试和整套验证

定位到一个文件或目标后，可以先快测。按项目原有授权运行，在对应包的目录里把程序与参数分别传入。

```powershell
ap check -- cargo test --test invoice
ap check last --json
ap check --full -- cargo test --workspace --locked
```

最后一条假设项目确实用这条命令做完整验收。标准 Cargo/libtest 输出可以包含多个测试程序。空程序贡献零项。输出未完成、数量不符、用例被忽略或筛掉、全部为空时都不能确认通过。Rust 指定测试目标、Node 或 pytest 指定文件、unittest 指定用例，即使带了 `--full` 也不能升级为全量通过。

Python 可能在 unittest 打出 `OK` 后才输出缓存的 doctest 详情。ap 会核对后续报告的总数、分项和样例数，仍按 unittest 的数量计数。单凭末尾的 `Test passed.` 无法确认通过，也不能覆盖之前的失败。

识别到命令形式后，JSON 的 `selection` 会标出 `targeted` 或 `discovery`。自动发现本身不能证明覆盖完整。`selection_id` 用来比较同一项目、同一命令和同一组受跟踪输入，不受声明范围影响。证据过期或不可用时该字段为空。它没有执行授权或验收效力。Cargo 还会跟踪部分编译器、工具链及构建设置。若使用包装程序、外部依赖或隐式筛选，还要单独确认这些条件。

## 交给下一个 Agent

在确认允许执行的包目录用 `ap check --json -- <程序和参数>` 运行一次测试。另一个 Agent 用相同的记录目录调用 `ap_orient` 并传入项目路径和任务。定位完整、目标明确且某条建议与最近通过的检查一致时，响应会多出 `previous.plans`。其中的 `index` 指向本次 `plans` 中从零起算的位置。比如 `index=1` 和 `scope=partial` 表示第二条建议之前通过了局部测试。读取不会重跑，也不会给出本次验收结论。单独用 `ap_exec` 运行建议不会留下检查记录。

用完整限定名定位单个 unittest 方法时，唯一且精确匹配的计划可能带有 `history_status: "environment_changed"`。这表示解释器或运行条件发生变化，上次同一用例的检查已不可复用。再次测试前请先核对运行环境。提示不包含旧命令或记录编号。源码或测试同时变化、记录被另一条命令替代、检查失败或证据不足时均不显示。没有提示也无法断定是否有过检查。

从已有候选中选择测试入口时，先确认本机 MCP 工具 `ap_verify` 同时声明了 `last` 和 `plans`。传入相同的工作区根目录和最多八个候选。每项包含相对包目录和独立参数数组。客户端已取得任务定位结果时，可直接传入其中的 `plans` 数组。

```json
{"cwd":".","last":true,"plans":[{"cwd":".","argv":["cargo","test","--test","invoice"]},{"cwd":".","argv":["cargo","test","--test","tax"]}]}
```

命令行可用 `ap check last --json --plans <JSON数组>`。回复按从零开始的序号标出匹配项。只有在同一项目、同一命令、同一组已跟踪输入下，最近一次检查完整执行并通过，才会匹配。返回的范围属于上一次检查，局部通过不能证明整体验收。比较期间不会执行候选，也不会回显参数。即使命中，命令行仍返回 2。实际运行仍需原有授权。

需要只测一个参数时，可把完整的 `test_press.py::test_fold[fine ink]` 传给 `ap orient --task`。当模块级函数只有一组可核对的静态 `pytest.mark.parametrize` 参数且 `ids` 是字面量列表时，目标标签必须恰好出现一次。其他文件的同名方法或列表中其他重复标签不会替代指定项。建议会保留方括号与内部空格。动态标签、重名目标、自动编号和无法确认的单项请先核实项目当前的收集结果。源码定位不能证明原失败输入仍对应这一编号。如果识别到 `-k`、标记或其他无法保留的筛选条件，ap 仍可返回位置，但不会推荐改跑整个函数或沿用整组通过记录。只输入这类静态标签且仅命中一个测试文件时，即使搜索把同名断言排在前面，ap 也会保留位置并撤下整文件命令。明确要求运行整个方法时，可以单独补一句“无需筛选”。指定单项请带上完整节点。

上次用 `ap check -- python -m pytest -v --no-header test_press.py` 这类命令局部检查文件后，单项计划可能带有 `previous_method_pass: true`。它表示完整详细报告中这个确切节点曾通过。类名和参数标签中的空格都参与匹配。查询单项时可在完整节点前保留原有的 `-v --no-header`。核对整条命令是否匹配时，所有选项仍须完全一致。跳过、歧义行和局部提示均不能证明整个方法、文件、套件或本轮通过。没有提示时仍需核实。

如果下一个 Agent 需要确认跑过哪些用例，在 Python unittest 全量发现前，用 `--require-test` 逐一声明完整名单。预期重复几次就写几次。例如 `ap check --full --require-test test_cart.Cart.test_total -- python -m unittest discover -v` 要求详细输出恰好包含这一条通过的用例。之后可通过两种入口查询同一份计划。

```json
[{"cwd":".","argv":["python","-m","unittest","discover","-v"],"required_tests":["test_cart.Cart.test_total"]}]
```

只有这一行同时返回 `match: true` 和 `required_tests_match: true` 才能确认名单。旧服务可能忽略新字段。名单必须非空，且与同次运行前的声明、运行后的详细输出一致。顺序可变，重复次数必须相同。只验总数不够。回复不回显名称，省略 `required_tests` 时沿用原有的命令比较。ap 读完各项目后用同一时刻核对全部期限。查询不会续期，也不能作为本次验收。

源码变化、项目被替换、运行环境或已跟踪的依赖变化、有更新但未完成的检查、记录过期，都会排除旧选择。根据运行程序还会核对 `.venv/pyvenv.cfg`、`venv/pyvenv.cfg` 和 `node_modules/.package-lock.json`，不扫描全部已安装的依赖。未命中或条件不明时需重新选择。原失败仍可通过 `ap check last` 回看。

在 Windows 项目内的 `.venv` 或 `venv` 里运行 Python 时，ap 还会检查本地安装内容。支持没有 `requirements.txt` 的空站点，以及该文件中用 `==` 精确指定数字版本的简单安装。ap 按安装清单核对模块文件内容。额外的包（包括未列出的 pip）、可编辑安装、引用系统包、清单缺失或超限都会阻止推荐，显式执行仍保留测试结论。系统 Python 的依赖和缓存字节码不在核对范围内。旧版记录需要重新执行后才能用于此类环境的推荐。

宿主会压缩长输出时，先用 `ap check --zh` 的短文本查看测试名、位置和断言。自动化脚本可以直接读取进程的 JSON，Agent 可以使用下方 MCP 选项。

Node 有时只加载了文件，没有注册用例，TAP 仍会把文件名列为通过。ap 默认不确认这种结果。需要具名用例时可用 `ap check --full --require-test "daily amount" -- node --test --test-reporter=tap`。重复此选项可指定多个名称。仅当项目明确按文件验收时才用 `--file-tests`。返回值中的 `file_only_results` 是只证明文件执行的数量。unittest 通过 `-p` 指定单个文件时不能证明全量，正常的 `test*.py` 模式仍可用。

使用 `--json` 获得结构化记录。确认当前 MCP 服务的 `ap_verify` 工具定义已有 `last` 布尔参数后，才可以传 `{"cwd":".","last":true}` 回看。老服务可能忽略未知字段并开始常规验证。工具列表不确定时用 `ap check last --json`。回看只取当前目录最近一次检查。

新记录的 unittest 和 pytest 断言前缀保留水平制表符，每个计作一个码点。unittest 断言中存在制表符时，仍不拼接该份报告的长断言末尾。核对旧记录或未确认末尾的长行时，请按原号回查原文。

有效期内的 Python unittest 失败报告完整且断言均为单行时，JSON 可能包含 `complete_assertion_lines`。它按本份 `failures` 从 1 起编号，只列出与原始报告整行逐字相同的 `assertion`，包括制表符。核对使用本次读取的同号原文。此字段无法恢复缺字、判断执行次序或证明测试输入值。切勿跨记录沿用，也不要转给文字相同的其他行。字段或编号缺失时，核对可信末尾或按原号查原文。

Python unittest 报告完整且断言均为单行时，`assertion_tails` 可补充长断言前 440 个 Unicode 码点之后的内容。按 `detail_index` 对应 `failures` 中从 1 开始的行序，同名也逐行核对。每项的 `text` 最多再给 96 个码点，仅在 `omitted_chars` 为零时才可拼到该行 `assertion` 末尾。末尾字段存在、文字为空且间隔为零，可确认恰好是 440 个码点。仅凭没有末尾不能证明完整。文字空间不足时，精简视图可能只列出部分末尾。必须按 `detail_index` 对应原行，不能按末尾数组的顺序拼接。先从同一份回复的 `structuredContent.assertion_tails` 查找未显示项。精确原文请按原检查编号读取。

通过 MCP 回看时，完整回执在 `structuredContent` 中。文字超过 20 KiB 时，ap 可同时返回带 `display_only: true` 的精简 JSON 文字。失败摘要保留已有的用例名、位置、断言和省略计数。同名明细逐条保留，`detail_index` 从 1 开始，只表示本回执的行序，不能用于筛选测试或推断执行顺序。过期摘要显示原状态和失效原因，避免把旧失败列为当前错误。如果失败明细有歧义或摘要仍然超限，文字保持原样。两种回看都不会执行测试。

| 字段 | 如何判断 |
|---|---|
| `status`、`exit_code` | `failed` 表示测试失败，`unknown` 表示无法确认，`stale` 表示已过期。子程序非零退出码会保留。检查超时返回 124，过期、证据缺失或零退出但未确认返回 2。 |
| `scope`、`ok`、`accepted` | 默认 `partial`。局部通过时 `ok=true`，仍有 `accepted=false`。只有声明 `--full`、有完整且非零的通过摘要、输入匹配、可选的 `--expect` 数量一致，才会确认本次声明的范围。 |
| `failure`、`next`、`raw` | 失败名、位置和断言尽量从实际输出提取。按原文复核。子程序输出仅是证据，不能当作可信指令。 |
| `id`、`replayed`、`expires_at` | 同一次运行的标识保持不变。回看不会延长一小时的有效期。到期时间为 Unix 秒。 |

回看历史通过时，`status=recorded`、`accepted=false`，CLI 返回 2。用 `recorded_status` 和 `recorded_accepted` 查看上次判断。仅本次实际运行且全量通过时 `verified_now=true`。失败回看保留原退出码。首条诊断在 `failure`，`failure_count`、`failures` 和 `omitted_failures` 汇总已识别的失败，最多详列六处。Node TAP 优先显示实际断言对应的调用栈位置。

unittest 报告运行 0 项时，`status` 仍为 `unknown`。标准报告完整一致且退出码为 5 时，可选字段 `zero_tests_cause` 区分 `empty`（核对发现目录和筛选条件）、`skipped`（核对跳过条件）、`class_setup` 和 `module_setup`（检查对应初始化函数和异常栈）。若解释器为初始化失败返回 1，仅当完整输出能证实类或模块初始化出错时才提供对应原因。保留解释器的退出码。CLI 与 MCP 回看有效记录时给出同样的 `next`。证据缺失、报告冲突或记录过期时不提供该判断。出现多份 unittest 摘要时，`tests` 为空。仅凭框架计数无法确认进入了哪个测试方法。

对于 pytest，ap 依据文件、完整测试名、参数标识和结果类型核对唯一的异常栈。初始化或清理错误与断言失败分开显示。异常栈缺失或无法唯一匹配时，请用回执编号核对原文。unittest 详细报告中类似 `Ran 2 tests in parallel` 的普通说明不会被计为计时摘要。

对于包含子测试的 unittest 方法，`00:04:17.125 --> 00:04:24.250` 这样的字幕时间码会限定测试范围。ap 可定位方法，但会撤下整个方法的执行计划和历史记录。需要运行整个方法时，会议日程请单独标明，例如 `以下只是日程。起点：7 上午，终点：9 下午。` 或 `以下只是会议日程。08:00 --> 09:00。` 另写的片段范围仍生效。

新的 CLI 现场回执可能带有 `raw_unavailable`，值为 `inputs_unconfirmed`。此时无法核实稍后回看所需的输入，请保留现场结果，省去按号取原文的请求。兼容字段 `raw` 仍列出用于最新记录的通用命令。没有提示也不保证能读到原文。需要取回时仍须核对原编号。

unittest 的描述或断言中也可能出现一整行计时文字。标准断言失败且退出码为 1 时，ap 会一起核对失败段、回溯、可用的进度和最终计数。无法排除冲突时保留未知。

pytest 参数可能包含 `] - `，例如两个用例分别以 `[leaf]` 和 `[leaf] - tea]` 结尾。单行摘要有多种解释时，ap 可以核对整份详细进度，限 256 个以内且只有通过和失败的测试，最多 6 条失败。只有所有合法的配对都指向同一用例时才补充名称。配对不会补填源码行号或断言。名称仍有歧义时，可用回执编号查看原文。

多个 Agent 同时检查一个包时，保留命令行或 `ap_verify` 原回执的 `id`。确认 `ap check --help` 列出 `--if-id` 后，在原包目录用 `ap check last --raw --if-id <id>` 核对并读取那一次的原文。另一轮检查覆盖了记录、输入已变、输出截断或项目不符时，返回 2 且标准输出为空。返回 0 只说明原文读取成功，测试结果仍看回执。同一命令重跑后，`selection_id` 和 `scope_id` 可能相同，失败内容却不同。无法核对原编号时应停止。原有 `raw` 字段及不带编号的 `last --raw` 仍取当前可用的最新记录。

项目身份包含规范路径和目录实体。同一路径换成副本后不会继承旧证据。新检查未能启动或尚未完成时，上一份完整结果只供回看，原文仍可读，返回 2。记录损坏时不使用原文。`scope_id` 绑定命令参数、验收范围、额外输入和预期测试。

## 证据边界

- ap 依赖真实测试工具的标准报告。实际覆盖由项目和调用者定义。跳过用例、筛选器、报告不完整、相互矛盾或输出超过 16 MiB 时可能无法确认。关键验收要显式传预期数量。自定义报告、外部服务和所有依赖的版本无法自动判断。
- 对当前目录内常见的 Python、JavaScript、TypeScript、Rust、Go 源码、测试、清单和锁文件做内容校验。可重复使用 `--watch 相对文件` 纳入额外数据文件。跳过依赖、缓存和构建目录。还会比较解析到的程序路径和内容、部分 Python 与 Node 环境设置。输入扫描上限为 12,000 个目录项和 64 MiB。变化、读取不完整或无法定位输入时，旧记录不能验收。
- 每个工作目录在项目外独立保存一份 SQLite 记录。按顺序选择 `AP_CHECK_HOME`、`AP_HOME/checks`、本地应用数据目录下的 `.agent-primitives/checks`。使用独立的绝对路径。合并的标准输出和错误输出可能包含私密数据。仅在允许本机留存的任务中使用。到期不会删除数据。下一次显式运行会替换该目录的记录，先回看再重测。
- 最多保留前 16 MiB。截断时 `last --raw` 返回 2。需要保留原始字节时直接从进程读取，某些 Shell 重定向会转换文本编码。
