# 在 Windows 上实测 PowerShell 写 JSON

[English](COMPAT.md) · [简体中文](COMPAT.zh-CN.md) · [设计目标](DESIGN.zh-CN.md)

需要 Windows 和 ap v3.1.0 或更高版本。在 PowerShell 中进入解压后的目录。

```powershell
.\ap.exe compat --zh
.\ap.exe compat --json
```

## 先看哪种写法在本机通过

ap 在标准安装位置查找 Windows PowerShell 和 PowerShell 7，分别启动无配置文件、非交互的进程。每个进程限时 10 秒。只用临时目录中的合成样本，不遍历项目，不向客户端写入规则，不改默认编码。其他安装位置可能显示 `not_found`。

样本是一个只有一项的数组，包含中文、表情、多层对象、整数、布尔值和空值。PowerShell 写文件后，由 ap 的 Rust 进程严格解析原始字节，逐字段比对。验收要求无 BOM 的 UTF-8 JSON。检测不会替读取端修正数据。

| 输出字段 | 解释 |
|---|---|
| `native` | 用 `-InputObject` 保留数组，显式指定深度 32，再用 `Set-Content -Encoding UTF8` 写文件 |
| `explicit` | 使用相同的序列化方法，显式用 .NET 写无 BOM 的 UTF-8 文件 |
| `pipeline`、`default_depth` | 分别检验管道展开单元素数组、默认深度丢失嵌套值的风险 |
| `bom_control` | 故意写入带 BOM 的样本，必须识别为 `bom` |
| `selected`、`recipe` | 两种方法都通过时选原生命令。没有可信结果时，选择为空，省略写法 |

只使用与当前 **Shell 和版本** 相符的那一行。示例中的 `$Value` 是待写对象，`$Path` 是允许写入的绝对文件路径。运行写法会覆盖目标文件。探测本身不会将它用于你的文件。不要自动执行从其他来源取得的命令文本。这一检查不涵盖标准输入输出、超深数据、特定应用的格式约束或内容正确性。

## 在下一次任务中复核

```powershell
$first = .\ap.exe compat --json | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'No verified writer' }
$next = .\ap.exe compat --expect $first.fingerprint --json | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'Review the changed or unavailable environment' }
$next.items | Select-Object shell, version, selected
```

调用方可以保存 `fingerprint`。每次调用都重测。指纹覆盖两种 Shell 的可用性、版本、系统版本、默认及控制台编码页、检测脚本、候选写法和结果。任一项变化时，`--expect` 会让本次输出标记 `stale=true`，拒绝提供全部写法并返回 1。检查新结果再决定是否采纳。指纹只用于比较两次探测。

退出码 0 表示至少一种 Shell 有可用写法，仍要逐项检查。退出码 1 表示证据不符或没有通过的写法。非 Windows 平台返回 `windows_only`。参数错误返回 2。

在已有的 MCP `ap_exec` 上单独传入以下参数。允许再传一个字符串 `expect`。不能与命令、脚本或其他执行参数混用。成功时从 `structuredContent` 取相同报告，失败时检查 `isError` 和返回文本。

```json
{"compat":"powershell-json"}
```

另一个验收改进涉及 [表格比对](DESIGN.zh-CN.md#用现有版本验证表格)。如果 SQLite 在取行时出错，新版 `ap query` 返回失败，保留原有输出文件，不把已读取的部分行当成完整结果。合法查询返回零行仍可成功。
