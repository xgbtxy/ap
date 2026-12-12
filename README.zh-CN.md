<img src="./assets/logo.svg" width="52" alt="ap">

# ap · 让编程 Agent 在 Windows 上少重跑一次

[English](README.md) · **简体中文** · [版本下载](https://github.com/xgbtxy/ap/releases) · [参与共建](CONTRIBUTING.zh-CN.md)

你让 Agent 跑了一组测试。它看到了 Rust 的报错，却漏掉同一份日志里的 Python 失败。下一轮它修完 Rust 又跑了一遍，才发现还有问题。

我们在自己的测试样本里就遇到了这件事。所以 `ap` 的第一项体验是让你亲自检查一份摘要。

## 先跑一次，无需配置 Agent

```powershell
ap demo --zh
```

此页对应 **v3 开发预览**。如果 `ap --help` 里没有 `demo`，请在本分支源码根目录执行 `cargo run --locked --bin ap -- demo --zh`。稳定安装包和开发分支可能不同。下文的 `ap` 均指这个预览版。

从同一份 [67 行合成日志](mods/tools/cargo-pytest-sieve/fixtures/before.txt) 出发，程序在本地生成两份结果。一次 Windows 实测如下。

| 结果 | 输出字节 | 失败用例名 | 源码位置和断言 | 归档原文 |
|---|---:|---:|---|---|
| 原始日志 | 2,641 | 2 | 齐全 | 输入 |
| 默认摘要 | 716 | 2 | 齐全 | 逐字节一致 |
| 指定工具 Mod | 655 | 2 | 齐全 | 逐字节一致 |

字节数包括归档提示。回放要求两处失败、源码位置和断言都能找回，还会校验默认摘要的失败计数。任何一项不符合预期，命令退出码为 1。演示结束后清理临时目录，不安装 Hook，不读取聊天记录，不调用模型。没有测量真实模型重试次数或账单。

```powershell
ap demo --zh --html | Set-Content -Encoding utf8 report.html
ap demo --python --zh
ap demo --json
```

第二条额外调用 PATH 上的 Python，给子进程设置 cp1252，比较直接运行与经 `ap exec` 运行同一个中文输出脚本。系统编码保持不变。

## 用在自己的任务里

```powershell
ap sieve run -- cargo test
ap sieve run --mod builtin:cargo-pytest-sieve -- python -m pytest -v
ap gain --observed --since-hours 24
```

- `run` 只执行一次目标命令，并保留退出码。摘要末尾给出原文 ID，执行 `ap sieve peek ID --lines 40:70` 查看指定行。把 ID 换成实际值。
- 已有日志可用 `Get-Content -Raw build.log | ap sieve pipe`。输入为 UTF-8 文本。管道只能看到传入的内容，无法得知上游测试退出码。
- 原文会保存在本地归档中。处理私有项目时设置独立的 `SIEVE_HOME`，避免把日志放入版本控制。请勿把敏感日志用于公开复现。

## 接入你使用的 Agent

先运行 `ap doctor --json`，再决定是否更改配置。直接用命令行无需初始化。`ap init` 可以写入规则和技能，Hook 和 MCP 有独立开关。先看 `ap init --help`，按需选择。

| 宿主 | 第一项检查 |
|---|---|
| [Pi](docs/PI_RUNTIME.zh-CN.md) | 查看扩展版本，用带连字符的路径验证命令改写 |
| [Codex](mods/harnesses/codex/) | 区分 MCP 可用和命令实际经过 ap |
| [Antigravity](mods/harnesses/antigravity/) | 确认正在运行的是哪个 Hook，避免把其他插件的效果算给 ap |

配置存在、调用发生、任务完成是三个不同的状态。要按来源统计，请由启动器给 ap 子进程设置 `AP_HARNESS` 和 `AP_MODEL_FAMILY`。没有标签的历史记录归入 `unattributed`。详情见[使用和回滚说明](docs/REPLAY.zh-CN.md)。

## 把你的失败样本变成可复用的改进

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
- **开源协议**：[MIT](./LICENSE)
