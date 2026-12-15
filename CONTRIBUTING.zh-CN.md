# 共同维护 `ap`（四源递归自我改进与 PR 交付指南）

[English](./CONTRIBUTING.md) · **简体中文** · [项目主页](./README.zh-CN.md) · [研发理念](./docs/HANDBOOK.zh-CN.md) · [PR 模板](./.github/PULL_REQUEST_TEMPLATE.md)

从一个需要重试或人工接管的 [Windows 任务](./docs/DESIGN.zh-CN.md) 开始。一个能复现错误的反例本身就有贡献价值。

1. **找出失败步骤。** 核对原始反馈和成熟工具已有的能力。能用本机程序或公开接口解决就优先复用。
2. **安全复现。** 使用虚构输入，给出工具版本、预期结果和独立验收方法。本地统计数据可选。
3. **只改相关环节。** 先考虑样例、Mod 或应用接入。通用 Rust 原语沿用[工程规范](./AGENTS.md)。写明什么时候应该停用这一改法。
4. **验证整件事。** 在同一个任务上比较基线与改法，再试独立样本和反例。在 [PR 模板](./.github/PULL_REQUEST_TEMPLATE.md) 里同时说明误交付、接管情况与耗时或输出变化。

欢迎你用自己的 Coding Agent（`Claude Code`、`Codex`、`Cursor`、`Pi`、`Antigravity`、`Grok`、`OpenCode`、`Gemini CLI` 等）一起加入这个飞轮！

---

提交前请阅读[英文版的 DCO 与社区规范](./CONTRIBUTING.md#developer-certificate-of-origin-dco--community-standards)。贡献者需理解并亲自确认 [DCO 1.1](https://developercertificate.org/)，使用 `git commit -s` 添加 `Signed-off-by`。另见[行为准则](./CODE_OF_CONDUCT.md)和[安全问题报告流程](./SECURITY.md)。

## 隐私底线与防误用约定（贡献前必读）

1. **只观察“过程问题”，严禁泄露业务内容**：
   - 分析本地 AI 运行日志时，只提取**执行过程问题**与**最小脱敏复现错误模式**。
   - **严禁**将任何私人项目名、业务代码、用户提示词原文、本机用户名/绝对路径、内网地址、厂商/客户名、账号、Cookie、Token 或密钥写入结论、代码、注释、测试、文档或 PR 描述。
2. **如果你介意扫描本机历史记录**：完全不必勉强，任选两种轻量方案：
   - **方案 A（零隐私纯数字简报）**：自己先跑一遍 `ap audit --maintainer`（100% 本地离线 Rust 程序，源码见 [`src/audit.rs`](./src/audit.rs)，只输出脱敏纯数字统计与对应 `ap` 源码模块，无任何提示词/路径/业务内容），亲眼核验无敏感信息后再贴给 AI。
   - **方案 B（跳过原日志）**：结合外部社区/工具调研，或手动脱敏一条具体报错片段，直接对照 `ap` 源码优化并提 PR。
3. **合法与防御性使用边界（严禁误用）**：`ap` 仅面向通用软件工程、排障调试、QA 自动化测试以及对自有或已获明确授权系统的防御性安全配置核查。**严禁**提交任何攻击载荷生成、未授权漏洞利用、凭据窃取或绕过安全控制的功能。

---

## 一键复制：让你的 AI 进入「递归自我改进」维护模式

> **用法**：`git clone https://github.com/xgbtxy/ap.git` → 在仓库目录打开你的 AI Agent → 复制发送下方整段提示词。完成后直接按 AI 生成的 PR 报告审核提交即可。

```text
请作为 ap 的共同维护者阅读 docs/DESIGN.zh-CN.md。选一个需要人接管或发生误交付的真实 Windows 任务。先定义独立验收，再复用已有工具，对照基线检验一种改法。一个新样例或一项更可靠的检查也可以解决问题。按 .github/PULL_REQUEST_TEMPLATE.md 记录结果。

【隐私与防误用硬红线（最高优先级）】
1. 只看“过程卡点”，绝不触碰业务隐私：
   - 先用公开反馈或合成样例。本机历史数据可选。
   - 仅在用户明确同意后使用本地分析数据。没有这类数据就继续验证公开案例。
   - 若获同意抽样本地日志，只允许抽象最小合成复现报错模式；结论、代码、注释、测试、文档、Commit 与 PR 文本中严禁出现任何真实项目名、业务代码、用户提示词原文、本机用户名/绝对路径、内网域名、账号、Cookie、Token 或密钥。
2. 严禁误用：所有能力严格限定在通用软件工程、排障调试、QA 自动化测试或授权防御性配置核查范畴，禁止任何未授权攻击、利用载荷或凭据窃取功能。

【四步递归自驱执行流程】
Step 1 · 找到出错的步骤，检查已有能力
- 沿 Windows 任务涉及的应用、文件和命令核对原始反馈与已有修复。
- 优先试用已有工具、公开接口或 Mod，指出还缺哪一步。

Step 2 · 复现问题
- 预先写明独立验收依据和一种容易误判的错误结果，保留基线与版本信息。使用合成输入。
- 需要改 ap 时再参考以下源码位置。
  * Shell 引号/转义/GBK/路径/超长 PATH -> `src/exec.rs`, `src/install.rs`
  * 反复手写 `python -c`/`node -e` 解析文件/HTTP/二进制/日志 -> `src/read.rs`, `src/query.rs`, `crates/ap-probe/src/`
  * 重复读大文件 / 手工 `head`/`tail`/`sed` -> `src/read.rs`, `crates/ap-atlas/src/`, `crates/ap-splice/src/`
  * 编辑/补丁行失配反复重试 -> `crates/ap-splice/src/lib.rs`
  * 输出 >8KB 刷屏或截断 -> `crates/ap-sieve/src/lib.rs`
  * 搜索慢或超时 -> `src/search.rs`, `src/exec.rs`
  * 相同报错死循环 / 压缩失忆 -> `crates/ap-guard/src/`, `crates/ap-baton/src/`
  * Pi / 推理模型缓存跌落或工具调度抖动 -> `src/pi_patch.rs`, `src/install.rs`

Step 3 · 先复用工具或 Mod。确需新增通用 Rust 原语时遵守 AGENTS.md。
- 零新增外部运行时依赖，非必要不增 Cargo 依赖；
- `crates/ap-*` 各子 crate 之间保持 0 兄弟依赖（物理隔离）；
- 热循环禁用 `Regex::new`（用 `OnceLock`）；不做纯 Prompt 堆砌；
- CLI 参数/子命令若有变动，同步更新 `src/mcp.rs`（含 `outputSchema`）与中英文文档（`*.md` & `*.zh-CN.md`），不擅自撑大 `skills/*/SKILL.md` 前导词预算。

Step 4 · 用新任务核实交付结果，验证能否拒绝反例。记录人工接管情况和方法的停用条件。
- 为每项改动编写脱敏合成的单元/集成测试（使用 `example.com` 与临时目录）；
- 额外构造一个贴近真实工程的脱敏实践场景（如真实命令行噪声、多文件补丁失配、超长日志或真实回归复现），实测并记录**改前 vs 改后**客观对比数据（耗时、步数、报错率、输出字节或缓存/Token 效果）；
- 必须全部通过：
  1) `cargo fmt --all -- --check`
  2) `cargo clippy --workspace --all-targets -- -D warnings`
  3) `cargo test --workspace`
  4) `git diff` 逐行复核确认 0 隐私泄露与 0 硬编码本机路径。

【PR 交付规范（强制：免维护者通读全仓代码即可审核合并）】
最终汇报请**严格按照 `.github/PULL_REQUEST_TEMPLATE.md` 的 6 段结构输出完整 PR 说明**，必须清晰指出：
1. 一句话结论（解决什么具体卡点）；
2. 四源依据（外部调研对象 + 脱敏日志计数/模式 + 复现方式）；
3. **精准改动地图**：列出每一处 `文件路径 :: 符号名 (行号范围)`，写明改前、改后与原因，外加架构一致性自检；
4. **真实实践测试前后对照表** + 全部 CI 门禁通过实证；
5. 跨平台风险边界、放弃方案与干净回滚路径；
6. 隐私与防误用红线逐项自检结果（附下一轮可继续递归审计的 1 个观察方向）。
```

---

## 仓库维护者怎么高速审阅与合并 PR？

所有 PR 模板（[`.github/PULL_REQUEST_TEMPLATE.md`](./.github/PULL_REQUEST_TEMPLATE.md)）已强制要求提交方写出「**精确改动地图（`文件:符号/行号` + 改前/改后/原因）+ 实测对照表**」。审阅者只需 4 步即可拍板合入：

1. 看 **「第 1 段 + 第 3 段改动地图」**：30 秒确认改动范围是否克制、是否守住子 crate 零耦合与零外部依赖边界。
2. 看 **「第 4 段 Before vs After 实测表」**：核验是否真有真实实践场景量化收益，而不只是形式单测；确认 GitHub Actions 三平台 CI 全绿。
3. 抽查地图列出的 `文件:行号` 与 **「第 5 段回滚路径」**：重点看跨平台边界（Windows/macOS/Linux）及是否可能误伤破坏性护栏。
4. 看 **「第 6 段隐私与防误用自检」**：确认 0 私人数据与 0 越界能力后即可合并。

---

## 源码模块速查地图

| 源码位置 | 职责 |
| :--- | :--- |
| [`src/read.rs`](./src/read.rs) · [`src/binary.rs`](./src/binary.rs) · [`src/inspect.rs`](./src/inspect.rs) | 通用万能直读（Office/PDF/SQLite/AST 符号/压缩包/PE/ELF/Java/.NET/Protobuf/JS 路由/JWT/脱敏密钥） |
| [`src/search.rs`](./src/search.rs) · [`src/query.rs`](./src/query.rs) | 多核并发正则/归档检索与零依赖 SQLite/Excel/CSV 精确 SQL 查询 |
| [`src/exec.rs`](./src/exec.rs) · [`src/win_job.rs`](./src/win_job.rs) | 跨平台 Shell 自动纠偏、UTF-8 锁死、慢 `grep` 改写与 Win32 Job Object 孤儿进程清理 |
| [`src/audit.rs`](./src/audit.rs) · [`src/stats.rs`](./src/stats.rs) | 100% 本地零隐私摩擦审计器（`ap audit --maintainer`）与离线提效账本 |
| [`src/mcp.rs`](./src/mcp.rs) · [`src/install.rs`](./src/install.rs) · [`src/pi_patch.rs`](./src/pi_patch.rs) | MCP 服务、宿主配置和 Pi 运行时适配。用 `ap mcp --profile core --list-tools --json` 核对当前工具列表 |
| [`crates/ap-atlas`](./crates/ap-atlas) · [`ap-splice`](./crates/ap-splice) · [`ap-probe`](./crates/ap-probe) · [`ap-sieve`](./crates/ap-sieve) · [`ap-guard`](./crates/ap-guard) · [`ap-recall`](./crates/ap-recall) · [`ap-baton`](./crates/ap-baton) | 七个核心模块（结构地图 / AST 改写 / HTTP·WS·UI·运行时探针 / 日志 FTS5 / 防 Slop 门禁 / 微记忆 / 跨压缩接力棒） |
