<div align="center">
  <img src="./assets/logo.svg" width="60" height="60" alt="ap logo" />
  <h1>ap</h1>
  <p><strong>一条命令装上 39 个 MCP 工具：让编程与桌面智能体在 Windows / Mac 上快 2 倍、稳如磐石。</strong></p>
  <p>
    <a href="https://github.com/xgbtxy/ap/actions/workflows/ci.yml"><img src="https://github.com/xgbtxy/ap/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
    <a href="https://github.com/xgbtxy/ap/releases/latest"><img src="https://img.shields.io/github/v/release/xgbtxy/ap?color=22c55e&label=%E7%9B%B4%E6%8E%A5%E4%B8%8B%E8%BD%BD" alt="Latest Release" /></a>
    <img src="https://img.shields.io/badge/%E5%B9%B3%E5%8F%B0-Windows%20%7C%20macOS%20%7C%20Linux-0ea5e9" alt="Platform" />
    <img src="https://img.shields.io/badge/%E8%BF%90%E8%A1%8C%E6%97%B6%E4%BE%9D%E8%B5%96-0%20(Rust%20%E5%8D%95%E6%96%87%E4%BB%B6)-f59e0b" alt="Zero Dependencies" />
    <a href="./LICENSE"><img src="https://img.shields.io/badge/license-MIT-64748b" alt="MIT License" /></a>
    <a href="https://glama.ai/mcp/servers/xgbtxy/ap"><img src="https://glama.ai/mcp/servers/xgbtxy/ap/badges/score.svg" alt="ap MCP server on Glama" /></a>
  </p>
  <p>
    <a href="./README.md"><strong>English</strong></a> · <strong>简体中文</strong> · <a href="./CONTRIBUTING.zh-CN.md"><strong>一起维护 / 贡献指南</strong></a> · <a href="./docs/HANDBOOK.zh-CN.md">核心研发理念</a> · <a href="https://github.com/xgbtxy/ap/releases/latest">安装包下载</a>
  </p>
  <img src="./assets/ap-demo.svg" width="640" alt="ap terminal demo: orient, splice, sieve" />
  <img src="./assets/hero-comparison.zh-CN.svg" width="100%" alt="ap 如何顺着 AI 思考过程解决卡点并提效" />
</div>

---

## 10 秒一行安装，装完即忘

不需要装 `Python`、不需要装 `Node`、不需要装 400MB `Playwright`，**更不需要你背任何新命令**。复制一行执行，自动识别并接好你电脑上的通用桌面助手、AI 编辑器与终端 Agent（`Claude Desktop`、`OpenClaw`、`Hermes`、`Cursor`、`Windsurf`、`VS Code`、`Claude Code`、`Codex`、`OpenCode`、`Gemini CLI`、`Qwen Code`、`Pi`、`Goose`、`Antigravity`、`Grok`）：

**固定版本、可校验（推荐）：**
- **官方 MCP Registry：** `io.github.xgbtxy/ap`（[搜索](https://registry.modelcontextprotocol.io/v0/servers?search=io.github.xgbtxy/ap)）—— 双轨分发：五平台 `.mcpb` 包（SHA-256 固化）+ 多架构 `oci` 镜像（`ghcr.io/xgbtxy/ap`），统一声明在 `server.json`。
- **在线试用与检视（Glama）：** 在 [glama.ai/mcp/servers/xgbtxy/ap](https://glama.ai/mcp/servers/xgbtxy/ap) 浏览全部 39 个工具、查看质量评分，或用 [MCP Inspector](https://glama.ai/mcp/inspector) 在线测试。
- **Scoop（Windows 原生 Bucket）：** `scoop bucket add xgbtxy-ap https://github.com/xgbtxy/ap && scoop install xgbtxy-ap/ap` *（支持 `scoop update ap` 自动更新）*
- **Homebrew（macOS/Linux 原生 Tap）：** `brew tap xgbtxy/ap https://github.com/xgbtxy/ap && brew install ap`
- **Docker / GHCR MCP（`linux/amd64` + `linux/arm64`，39 个工具）：** `docker run -i --rm ghcr.io/xgbtxy/ap:latest`（挂载本地仓库可附加 `-v "$PWD:/workspace:ro"`）。
- **Cargo：** `cargo install --git https://github.com/xgbtxy/ap --tag v2.110.0 --locked`
- **发布二进制 + 校验和：** 从 [v2.110.0](https://github.com/xgbtxy/ap/releases/tag/v2.110.0) 下载，对照 `SHA256SUMS` 校验（`sha256sum -c SHA256SUMS --ignore-missing`，Windows 用 `Get-FileHash -Algorithm SHA256`）。
- **Antigravity：** 复制自包含 [`plugin/`](./plugin/plugin.json) 包并运行 `plugin/install.ps1` / `plugin/install.sh`。

**一行快装（跟随 `main`，未固定版本）：**

**Windows（打开 PowerShell 粘贴回车）：**
```powershell
curl.exe -fsSL https://raw.githubusercontent.com/xgbtxy/ap/main/install.ps1 | iex
```

**macOS / Linux：**
```bash
curl -fsSL https://raw.githubusercontent.com/xgbtxy/ap/main/install.sh | sh
```

> **喜欢直接下载单文件？** 点击直链下载（**[Windows 64位 `ap.exe` (.zip)](https://github.com/xgbtxy/ap/releases/latest/download/ap-x86_64-pc-windows-msvc.zip)** · **[macOS M芯片](https://github.com/xgbtxy/ap/releases/latest/download/ap-aarch64-apple-darwin.tar.gz)** · **[macOS Intel](https://github.com/xgbtxy/ap/releases/latest/download/ap-x86_64-apple-darwin.tar.gz)** · **[Linux x64](https://github.com/xgbtxy/ap/releases/latest/download/ap-x86_64-unknown-linux-musl.tar.gz)** · **[Linux ARM64](https://github.com/xgbtxy/ap/releases/latest/download/ap-aarch64-unknown-linux-gnu.tar.gz)**），解压运行 `ap init` 即可。随时可用 `ap uninstall` 一键干净还原。

> **v2.116.0 RFC-v155 极速/省 Token 四原语、BLAKE3 防篡改哈希审计链（`audit.chain.jsonl`）与 Antigravity ACP 就绪（`agy acp --stdio`）：** 落地 4 项 RFC-v155 原语——`ap-winjob` `150ms` 孤儿管道排空（`--pipe-grace-ms`）、零 `anyOf` 的 **`ap_run_batch`** DAG MCP 工具（全量扩展至 **39** 个强类型 MCP 工具）、`<8.8KB` **`ap digest`**（带 1 小时缓存），以及 `127.0.0.1` 本地 **`ap ui`** 面板 + `<1s` **`ap doctor --bench`**；同步内置纯 Rust **BLAKE3 哈希链 `audit.chain.jsonl`**（贯通 **`ap guard chain-verify`**、`ap guard pack`、**`ap scan --cra-pack`** 7 个确定性产物与 `ap ui`）、**OAuth/`id_token` 绕过护栏**、**按客户端隔离的 MCP 回调审计**，以及 **`agy acp --stdio`** Antigravity ACP 协议就绪支持。

> **v2.115.0 Counter-BLA 投毒与间接提示词注入护栏（`AP-AGENT-POISON-001..003`）及 `google-antigravity` Python SDK / `codex-cli` 一键集成：** 内置零误报确定性规则扩展至 **28 条**（`14` CWE + `7` MCP + `4` Agent 越界 + `3` Counter-BLA/IPI 投毒护栏：`AP-AGENT-POISON-001` `CWE-1007` 隐形 BiDi 双向控制符/Unicode Tag 隐写/零宽字符簇、`AP-AGENT-POISON-002` `CWE-74` 注释/文档/Markdown/MCP 配置双信号间接提示词注入、`AP-AGENT-POISON-003` `CWE-400` Counter-BLA `>=16 KB` 高重复诱饵注释与 `>=12 KB` 超长单行 Token-Bomb），全量接入 SARIF 2.1.0、`--compliance-report`（schema v3）与 `--cra-pack`；新增 `ap install --target antigravity-sdk`（一键生成 `google-antigravity` Python SDK `LocalAgentConfig` + `ap mcp --profile deferred` 接入代码）与 `ap install --target codex`（`config.toml` 默认同步 `deferred` profile）。

> **v2.114.0 离线欧盟《网络弹性法案》(EU CRA) 证据包（`ap scan --cra-pack <DIR>`）与 Agent 垂直越界/护栏绕过规则族（`AP-AGENT-EXPLOIT-001..004`）：** 新增纯 Rust 零依赖离线 **EU CRA（Regulation (EU) 2024/2847）** 合规证据包生成器（**`ap scan --cra-pack <OUT_DIR>`**，同步接入 GitHub Action `cra-pack` 与 VS Code 插件命令），一键输出对齐德国 **BSI TR-03183-2** 的合一 **CycloneDX 1.6 SBOM + CBOM**（`bom-cyclonedx-1.6.json`，静态离线解析 `Cargo.toml`/`Cargo.lock`、`package.json`/`package-lock.json`、`go.mod`、`requirements.txt`/`pyproject.toml` 并合并 10 语言 AST PQC 加密资产 `cryptoProperties` 与依赖图）、**ENISA Article 14(2)(a) 24 小时早期预警**与 **Article 14(2)(b) 72 小时漏洞通告**（`.md` + `.json`，零源码片段外泄与 BiDi/注入转义）及确定性 **`MANIFEST.sha256`**；内置零误报规则升级至 **25 条**（新增 `AP-AGENT-EXPLOIT-001..004` 覆盖护栏/沙箱绕过、`LD_PRELOAD`/`.git/hooks`/宿主篡改、锁宿主/关防火墙/反连与持久化、Agent 敏感凭证打包外传），全面接入 `--compliance-report` 与 `--cra-pack`。

> **v2.113.0 离线 SOC 2 + CISA CNSA 2.0 + OWASP MCP 合规证据报告（`ap scan --compliance-report`）、MIOU/Pluto MCP 护栏（`AP-MCP-006..007`）与单次往返突触记忆（`ap recall --auto-related`）：** 新增纯 Rust 零依赖离线合规证据报告生成器（**`ap scan --compliance-report <report.html|report.md|->`**，支持 `--org`/`--repo-label`、GitHub Action `compliance-report` 输出、严格 HTML5/BiDi 防注入、零源码外传与确定性 **SHA-256 存证摘要**，完整映射 **SOC 2 Type II `CC6.1/CC6.6/CC7.1/CC8.1`**、**CISA CNSA 2.0 后量子迁移**与 **OWASP MCP 7 项护栏清单**）；内置零误报规则升级至 **21 条**（新增 `AP-MCP-006` MIOU 启动即窃密/工具描述投毒与 `AP-MCP-007` Pluto 关分支保护/强推/通配 `autoApprove` 检测）；`ap recall` 升级单次 SQLite CTE 突触共读预取（热查 `<1.0ms`，两跳查库减少 `57.1%`）。

> **v2.112.0 10 语言 AST 后量子加密 CBOM 扫描（`ap scan --pqc|--cbom`）、5 条零误报 MCP Server 安全护栏（`AP-MCP-001..005`）与极薄 VS Code / Cursor 插件（`editors/vscode`）：** 确定性零 Token **10 语言 AST 后量子密码（PQC）CBOM 扫描器**（`ap scan --pqc` / `--cbom <文件|->`），精准识别已破解算法（`MD5`/`SHA-1`/`DES`/`3DES`/`RC4`/`AES-ECB`/`RSA<2048`）、量子易受攻击非对称算法（`RSA`/`ECDSA`/`ECDH`/`X25519`/`Ed25519`/`DH`/`DSA`）、Grover 安全原语（`AES-256-GCM`/`ChaCha20-Poly1305`/`SHA-256..512`/`BLAKE3`/`Argon2`）及 NIST 后量子标准（`ML-KEM FIPS 203`/`ML-DSA FIPS 204`/`SLH-DSA FIPS 205`/`Falcon`/`X25519MLKEM768`），一键导出 **CycloneDX 1.6 CBOM JSON + OASIS SARIF 2.1.0 + GitHub Action（`pqc`/`cbom-file`）**；新增 **5 条严格上下文门控零误报 MCP Server 安全护栏规则**（`AP-MCP-001..005`：Shell 注入、SQL 拼接、无 containment 校验路径穿越、环境变量/凭据透传、无鉴权 `0.0.0.0`/通配 CORS 绑定，内置规则升级至 **19 条**），并附零运行时依赖的 **VS Code / Cursor `.vsix` 插件**（`editors/vscode`）。

> **v2.111.0 8 大 AI 编程工具全满贯、Cursor `state.vscdb`、多机零上传 `--merge` 与 `<5m` 掉缓存断崖检测（`ap usage`）：** 将 **`ap usage`**（`ap audit --usage`）升级至 **8/8 主流 AI 编程工具全覆盖**，新增 **Cursor IDE（`state.vscdb`）** 严格只读 SQLite 扫描（`cursorDiskKV` / `ItemTable`，跨平台自动探测与 `--dir <PATH>` 自定义路径）、零上传离线多机账单合并（**`ap usage --merge hostA.json hostB.json`**，支持按 harness / 模型家族 / UTC 日期 `per_date` 分桶汇总、32 MiB 与符号链接越界防护及 SHA-256 幂等去重），以及请求级 **`<5m` Prompt-Cache 断崖掉缓存**（`short_interval_cache_drops`：`prev_cache_read >= 25k`、`dt <= 300s`、无压缩突降 `>50%`）与**会话内非预期模型漂移**（`mid_session_model_drifts`）检测——纯 Rust 零新增依赖。

> **v2.109.0 Git-Diff 10 语言 AST 增量安全面、守卫移除回归检测与零摩擦 CLI（`ap atlas surface --diff-days|--diff-ref`、`ap orient`、`ap read --start/--end`）：** 确定性 0-Token 增量安全攻击面扫描（CLI 与 MCP `ap_surface` 均支持 `--diff-days N` / `--diff-ref BASE..HEAD`），将 10 语言 Tree-sitter AST 命中严格收敛至近期改动行/符号，并自动捕获 hunk 内被移除且未恢复的鉴权/边界/来源/重入守卫（`guard_regressions`，内置测试块/注释/同 hunk 恢复防误报及严格 Git 参数注入与符号链接路径隔离防护）；同步新增 `ap orient` 原生别名、`ap read --start/--end` 与可重复 `--symbol`，以及 `ap-hook` Python 参数与正则 `$` 命令自愈强化。

> **v2.108.0 纯 Rust 零回合钩子诊断与 PowerShell 单引号/复合链自愈（`ap-hook` `--diagnose-*` & `--heal-command`）：** 在 `ap-hook` 内置亚 4ms 零子进程诊断原语——**12 语言超限读取结构大纲**（`--diagnose-read-cap`）、**严格有界且禁止符号链接追踪的缺失路径拼写/迁址建议**（`--diagnose-path`）、**模糊滑窗编辑失配自愈**（`--diagnose-edit`），统一强制 `ActivePolicy` 隔离与跨平台 `file:///` URI 校验；配套 `quiet_frontier` 事实性诊断直通，以及 PowerShell 单引号（`'...'`/`''`）、复合 `;`、前置 `cd`/`$env:`、`ap sieve run --` 与管道尾部命令的 Base64 防转义修复（`ap-hook` `49` 项测试全过）。

> **v2.107.0 6 工具精简 MCP 档位、Prompt-Cache 前缀固化与 100% 本地零上传多 Agent 用量分析（`ap mcp --profile scoped|audit --tools` & `ap usage`）：** 新增面向子代理的高效 **6 工具** 档位（`--profile scoped` 日常编码 / `--profile audit` Web3 与安全审计）及自定义 `--tools <csv>` / `AP_MCP_TOOLS` 白名单，按字典序稳定输出工具定义并固化 LLM Prompt-Cache 前缀（`ap mcp --list-tools --json` 离线输出精确 `schema_bytes`、`est_schema_tokens` 与 `prefix_sha256`，较全量减少约 79% Schema 税（`scoped` `-78.8%` / `audit` `-78.9%` / 4 工具 `--tools` `-82.8%`）且零发现往返）；同步推出 **`ap usage`**（`ap audit --usage`）纯 Rust 零上传本地用量与缓存命中率体检，覆盖 **7 大 Agent**（`Claude Code`、`Codex CLI`、`Antigravity CLI + Desktop`、`Pi`、`Gemini CLI`、`Grok`），自动定位 `<95%` 缓存泄漏，并新增仓库根目录原生 Homebrew Tap（`Formula/ap.rb`）与 Scoop Bucket（`bucket/ap.json`）。

> **v2.106.0 亚毫秒级 SQLite 共读联想记忆图（`ap recall` & `ap_recall`）：** 零外部依赖内置 SQLite 共读转移图（`recall_transitions` + `recall_session_reads`，`<1ms` WAL 执行，旧库无缝幂等迁移），支持 `--cue`/`--when` 触发提示词（纳入 FTS5 索引）、最近 3 步会话共读 `[1.0, 0.5, 0.25]` 衰减累加、`< 0.05` 低权边自动修剪、`ap recall query`/`get`/`link`/`unlink`、Top-3 `--related` 跨模块关联规则连带召回，以及 `ap_audit` 原生接入 MCP `tools/list`（38 工具仍严控 `<36KB` 内联预算）。

> **跨合约调用图、存储读写映射与过程间 CEI 重入风险审计（`ap atlas trace --cross-contract` & `ap audit --cross-contract`）：** 零外部依赖、亚 50ms 跨合约/跨文件调用图、接口-实现解析（`interface_impls`）、可变存储状态变量读写映射（`shared_storage`）、回调/Hook 入口提取与 CEI 重入风险追踪（区分 `nonReentrant`/`@nonreentrant` 防护状态），覆盖 **Solidity（`.sol`）**、**Vyper（`.vy`/`.vyi`）**、**Sui/Aptos Move（`.move`）** 与严格门控的 **Solana/Anchor（`.rs`，普通 Rust 0 误报）**，同步接入 `ap atlas trace [ROOT] --cross-contract` 与 MCP `ap_trace(cross_contract=true)`。

> **v2.103.0 原生 Move（Sui/Aptos）AST 与 Move + Solana/Anchor 12 轴 Web3 安全攻击面：** 零外部依赖全链路支持 **Move（`.move`，Sui Move 2024 与 Aptos Move）** 原生 AST（`module`、`public`/`entry`/`native`/`macro fun`、`struct` 能力约束、`enum`、`const`、`spec`、嵌套 `/* /* ... */ */` 注释、`Move.toml` `[addresses]`/`sources/` 模块依赖解析、`splice check` `move` 精确计数）、`.move` 门控 6 轴 Move DeFi 安全攻击面（`move_entry_access`/`move_value_transfer`/`move_unchecked_math`/`move_flash_hot_potato`/`move_dynamic_field_upgrade`/`move_oracle_clock_rand`）以及 Solana/Anchor 门控 6 轴 Rust 安全攻击面（`anchor_unchecked_account`/`anchor_cpi_invoke`/`anchor_pda_seeds`/`anchor_init_reinit_close`/`anchor_math_precision`/`anchor_signer_owner_auth`，普通 Rust 仓 0 误报），原生 AST 扩展至 **10 种语言**。

> **v2.102.0 原生 C++20 Tree-sitter AST 与 4 轴系统安全攻击面：** 全链路支持 **C++20（`.cpp`/`.cc`/`.cxx`/`.hpp`/`.hh`/`.hxx`/`.ipp`/`.tpp`）** 原生 Tree-sitter AST（模板、嵌套命名空间、类外 `Class::method`、构造/析构、`concept`/`using`/`typedef`、`#include` 跨目录依赖与防路径穿越门禁、`splice check` 分语言精确计数）、`.c`/`.h`/`.cpp`/`.hpp` 门控 4 轴系统安全攻击面（`cpp_unsafe_mem`/`cpp_type_pun_asm`/`cpp_exec_ffi`/`cpp_concurrency_raw`）及 Cline MCP Marketplace 资产（`llms-install.md` + `assets/icon-400.png`），原生 AST 扩展至 **9 种语言**。

> **v2.101.0 智能合约 AST 与双轨 MCP 分发：** 统一支持 **Solidity（`.sol`）+ Vyper（`.vy`/`.vyi`）** 智能合约 AST 符号提取、接口/模块依赖解析与 7 轴 DeFi 安全攻击面分析（含权限守卫邻近度排序），并在官方 MCP Registry 实现 `.mcpb` + 多架构 `oci`（`ghcr.io/xgbtxy/ap`）双轨分发。

> **v2.97.0 官方 Antigravity 插件包：** 新增自包含 [`plugin/`](./plugin/plugin.json) 插件包（`mcp_config.json` `--profile core`、`<15ms` `SessionStart` 仓库快照钩子、`rules/AGENTS.md`、`skills/ap-primitives` 与一键 [`plugin/install.ps1`](./plugin/install.ps1) / [`plugin/install.sh`](./plugin/install.sh) 安装脚本），并为 `ap-winjob` 同步 `--max-mem-mb` / `--max-ram-mb` 内存上限别名。

> **v2.95.0 Windows Agent Kit 亮点：** 提供 [`scripts/install-windows-agent-kit.ps1`](./scripts/install-windows-agent-kit.ps1) 一键环境体检与安装、`ap-winjob` 低内存/低 I/O 优先级（`--io-low`）+ EcoQoS 进程笼，以及 `ap-hook` 的 `quiet_frontier` 单行协调器仪表盘与 `canonical_path_shield` NTFS 联接/符号链接规范路径护盾。详见 [Windows Agent Kit 实测基准](./docs/WINDOWS_AGENT_KIT_BENCH.md)。

---

## 我们的核心理念：不是为了“抠 Token”，而是解决 AI 思考过程中的真实卡点

省 Token 只是水到渠成的副产物。**AI Coding 真正决定体验的，是模型能不能不卡壳、不被带偏、写错了也能自己发现并改过来。**

复盘本机 **101,108 次真实工具调用** 与大模型原始 `<thinking>` 轨迹后，我们发现 AI 变慢、变蠢、写出烂代码（AI Slop），往往不是因为模型智商不够，而是它在干活的 **5 个关键节点被打断了工作记忆**：

| AI `<thinking>` 真实卡点 | 没装 `ap` 时为什么会越干越乱？ | `ap` 怎么自动铺平？（完整命令清单见 [实战手册](./docs/PLAYBOOK.zh-CN.md)） |
| :--- | :--- | :--- |
| **1. 复杂代码、办公文档与二进制精准读写搜**<br>*(AST、Hashline、语义 Diff、Office、PE/ELF、前端)* | 缺 Python/`pefile` 读不了文档和二进制，传统 `grep` 搜出大量注释/字符串/单测噪音，或被 GNU `grep -rn` 卡死。 | **`ap ls` / `ap read` / `ap diff` / `ap search` / `ap query`**：限深列目录 `ap ls`；`--hashline`（`11:a3\|...`）内容哈希锚点直读、Markdown `--section`/`--around`/AST `--symbol`/C++ `--outline` 与 12 文件批读；`--ast` 元变量/节点结构搜索（`fetch($URL, $$$)`、`$X == $X`）及 `-o`/`-u`/`-F`/`--code-only --no-tests` 去噪；PE·ELF·Java·.NET·Protobuf 与 JS `--routes`/`--jwt`/`--secrets`；免 Python SQL。 |
| **2. 开局盲猜、守卫不对称与接口/Win32 质检**<br>*(定向、依赖图、HTTP 角色/HAR、WS、Win32)* | 面对多文件客诉靠 `ls`/`rg` 盲搜，漏看守卫不对称、循环依赖与死代码，或手写 HTTP/WS/CDP/Win32 探测脚本。 | **`ap atlas` + `ap probe`**：`<15 ms` 全局骨架图、`<40 ms` `atlas deps --dead`、`atlas variants` 守卫不对称扫描、`<60 ms` 9 轴表面图、并行 `impact`/`trace`/`changes`，及 `http --roles-matrix/--flow/--from-har`、`ws --replay-har`、`cdp --export-role` 与 `win --all`。 |
| **3. 安全创造、Hashline 零歧义锚点与命名检查点**<br>*(Hashline 锚点、Codex Diff、AST 重写与差异回滚)* | 全局替换误伤注释/字符串，多 Hunk Diff 撞重复代码块失配，或改码丢失 BOM/CRLF/文件权限、缺少命名快照。 | **`ap splice` + `ap undo`**：纯 Rust Hashline（`ap read/splice view --hashline` + `@@ HASHLINE:` / `ap splice apply --hashline` / `ap_edit` `anchor`，支持过期哈希闭环拦截与同文件多 Hunk 自底向上原子批改）、`*** Begin Patch` 与 Unified Diff、Tree-sitter `rename`/`rewrite`/`INSERT_AFTER`/`DELETE_SYMBOL`、BOM 与权限位保留、10 语言预检、`<5 ms` Hook 及 `ap undo --save/--diff/--keep`。 |
| **4. 终端水土不服、资源笼与死循环**<br>*(Windows/Mac Shell、Win32 Job 笼、策略 Hook 与编译噪音)* | 撞上 **`528+` 次 OS/Shell 崩溃**（GBK/BOM、PS `&&`/`$_` 剥离、`rg` 报错、`dir /b`、`sed -n`、`head`/`tail -n`、`Select-String`、`Get-Content`、`Get-ChildItem`）、孤儿进程泄漏与构建刷屏。 | **`ap exec` + `ap-winjob` + `ap-hook` + `ap sieve` + `ap guard`**：透明 Shell 自愈、单错脱水 **-98.8%** 与 `3x` 熔断；零依赖独立 `ap-winjob`（`CREATE_SUSPENDED` Win32 Job Object 内存/CPU 硬限与原子孤儿清零）；以及 `ap-hook` 通用 `schema_version: 1` 引擎-策略分离加载校验器（`examples/policy.example.json`）。 |
| **5. 深度门禁、亚毫秒万级记忆、Worktree 共库与 Pi 缓存**<br>*(六重质检、AI 表面、0.33ms 万级记忆、Worktree 共库、22 项 Pi 补丁)* | 全量 MCP 空烧 **11k+ Token**，遗漏供应链/AI 信任边界风险，多 Worktree 割裂 `.baton`/`.recall`，或中途打穿 KV-Cache。 | **MCP（`--profile full\|core\|deferred`）** + **`ap guard scrub`/`ai-surface`/`sec`/`diff`/`verify --deep`** + **`ap baton`** &amp; **`ap recall`**（`0.33ms` 万级规则 `AND` 优先 FTS5、`--by human`/`--pin` 锁定保护、零子进程 `.git/commondir` Worktree 自动共库）+ **`ap audit`**（增量游标缓存）+ **`ap pi`（22 项补丁）**。 |

---

## 架构分层与演进方向：通用底座 + 真实运行日志 + 按需「模型 × 框架」适配

```text
+-------------------------------------------------------------------+
|  3. 按需适配层（按当前使用的 Agent 框架 x 模型家族按需装配）         |
|     - 宿主接线与 MCP 档位：`ap init -a <harness>` / `--mcp-profile` |
|     - 声明式档位管理：`ap profile show|set|recommend|reset`        |
|     - 可选运行时补丁包：`ap pi patch`（22 项 Pi 运行时增强）        |
|     - 模型特性经济学：KV-Cache 续热、快模型脱水阈值与 Schema 裁剪   |
+-------------------------------------------------------------------+
|  2. 实证驱动层：各家 Harness 与模型的真实运行过程日志                |
|     - 100% 离线零隐私轨迹审计（`ap audit --maintainer`）            |
|     - 从真实报错、重试、截断与缓存跌落中定位高杠杆改进点            |
+-------------------------------------------------------------------+
|  1. 通用能力底座（`ap` / `ap.exe` 单文件纯 Rust 核心）              |
|     - 与模型/框架解耦的物理原子能力：读写搜、语法树、二进制/归档、    |
|       SQLite、HTTP/WS/CDP 验证与 `39` 工具强类型 `ap mcp`          |
+-------------------------------------------------------------------+
```

- **通用能力底座放最底层**：把文件/Office/二进制/归档直读、Tree-sitter 语义搜索与安全改码、Shell/编码护盾、SQLite 查询及无头浏览器/接口门禁沉淀在零依赖纯 Rust 内核里，所有宿主通过统一 CLI 与 `ap mcp` 无差别复用。
- **由各家 Harness 与模型真实过程日志驱动演进**：通过离线零隐私 `ap audit --maintainer` 持续观察不同框架（`Claude Code`、`Codex`、`Pi`、`OpenCode`、`Cursor`、`Gemini CLI`、`Antigravity`、`Grok` 等）与不同模型档位的真实过程摩擦，共性痛点反哺通用底座，个性痛点精准归类。
- **「通用 `ap` + 特定模型/框架按需适配」组合使用**：用户只启用自己当前宿主与模型所需的薄适配（如 `ap init -a <harness>`、`ap pi patch` 或 `--profile deferred`），未使用的框架和模型零 Token 税、零运行时负担，也可随上游模型/框架升级随时安全退场。
- **极简 / Freehand 式 Agent 框架在 Windows 与 Linux 上的原生 CLI 过滤与进程笼**：专为拒绝 MCP Schema 前缀膨胀的极简运行时而生——为顶级主脑提供零前缀开销的原生观测与编辑原语（`ap sieve` 磁盘过滤、`ap read --symbol`/`--hashline`、`ap splice`），并以 `ap-winjob` 补齐 Windows 原生进程组超时强杀与 `--scrub-secrets`（`*KEY*`/`*SECRET*`/`*TOKEN*` 环境变量剥离）短板。

---

## 装完之后怎么用？（零学习成本）

1. **完全不用改变习惯**：像平时一样打开你的 Coding Agent，哪怕用大白话提一句需求（甚至用 `$0` 免费模型），`ap` 都会在后台自动托底。
2. **想看它帮 AI 少踩了多少坑**，随时敲一下 **`ap stats`**（或 `ap doctor` 体检环境）：

```text
$ ap stats
[ap stats] Coding-Agent Efficiency & Thinking-Flow Ledger (100% offline)
------------------------------------------------------------------------
  Accelerated Agent Steps      : 28 actions
  Thinking Derailments Healed  : 11 Windows/shell crashes prevented before retry loops
  1-Shot Edits & Browser Gates : 14 verified (Tree-sitter AST + Headless Edge/Chrome + 0-slop)
  Working-Memory Noise Filtered: 612.4 KB -> 19.2 KB (-96.9% log/context clutter)
  Byproduct Token Savings      : ~186,800 wasted tokens avoided
```

---

## Windows 11 真机端到端提效实测（零水分）

在 Windows 11 真机上用 `$0` 免费智能体与主流商业 CLI 同题盲测（覆盖小白一句话需求、无 Python 非编程办公、存量跨模块重构、空目录从零新建与专项全栈实测）：

| 测试 Agent 与真实任务 | 未装 `ap` → **安装 `ap` 后**（速度与步数） | 代码质量与自纠错结果 | 顺带避免的冤枉 Token |
| :--- | :--- | :---: | :--- |
| **`OpenCode` 免费版 (`$0` `big-pickle`)** · *小白一句话需求* | `430.2s`（乱撞 `60` 步）→ **`182.4s`（`23` 步直达，快 2.36 倍）** | `7/8` *(留吞错 Slop)* → **`8/8`（0 Slop）** | **`-75.1%`** (`1.61M → 402k`) |
| **非编程日常办公（无 Python 电脑）** · *核对 `.docx` + `.xlsx` + `GBK` 流水* | `70.5s` *(读出乱码+调 Python 报错)* → **`46.5s`（快 1.52 倍）** | **`5/5` → `5/5`** *(`ap read` 一次直读零报错)* | **`-54.3%`** (`127k → 58k`) |
| **`Codex CLI` (`gpt-6-astra`)** · *14 文件跨模块函数签名重构* | `151.6s` → **`96.6s`（快 1.57 倍）** | **`7/7` → `7/7`** *(5 处下游调用与无头 Edge 一次全通)* | **`-57.4%`** (`296k → 126k`) |
| **`Codex CLI` (`gpt-6-astra`)** · *空目录随机新项目* | `345.3s`（`23` 步）→ **`244.6s`（`9` 步完成，少走 61% 弯路）** | **`6/6` → `6/6`** *(1 次无头 Edge 验通)* | **`-83.3%`** (`1.12M → 186k`) |
| **`Pi CLI` (`deepseek-flash`)** · *全栈功能升级* | `483.0s`（`81` 步）→ **`271.5s`（`70` 步，提速 1.78 倍）** | **`8/8` → `8/8`** *(`<thinking>` 空转降 42.7%)* | **`-36.7%`** (`3.63M → 2.30M`) |

<details>
<summary><strong>展开查看其余 12 项专项真机实测（SQL 对账、PE/ELF、异步 CDP、SourceMap、变异测试等）</strong></summary>

<br/>

| 测试 Agent 与真实任务 | 未装 `ap` → **安装 `ap` 后**（速度与步数） | 代码质量与自纠错结果 | 顺带避免的冤枉 Token |
| :--- | :--- | :---: | :--- |
| **复杂财务跨表与动态内网对账** · *2500 行双表 `.xlsx` + `GBK` 流水 + 动态 SPA* | `118.4s` *(连写 5 遍 XML 解析脚本)* → **`94.3s`（快 1.26 倍）** | **`5/5` → `5/5`** *(`ap query` 精确到分 + 无头 Edge 渲染)* | **`-35.1%`** (`212k → 138k`) |
| **无 Python 全栈排障与跨库稽核** · *`.sqlite` + 3000 行 `.xlsx` + `.log.gz` + 代码单测* | `112.0s` *(手拼 .NET 解压+4 遍脚本)* → **`94.3s`（快 1.19 倍）** | **`6/6` → `6/6`** *(`.gz` 首屏抓 `[FATAL]` + SQLite↔Excel 联表 + `APPEND`)* | **`-28.7%`** (`235k → 167k`) |
| **原生 PE 插件、在线 TCP Worker、目录 Diff 与 Webhook 捕获** · *PE32+ 导出/导入/Hex + 命令行/TCP + 原子目录对比 + 回调捕获* | `77.70s` *(手写 120 行 Python `struct`/socket/HTTP 脚本)* → **`73.23s`（快 1.06 倍，单步直出 PE 导入导出与 SHA-256）** | **`4/4` → `4/4`** *（`ap read *.dll` 一次直出导出/导入表；Worker 进程零中断）* | *免手写 PE/ELF 解析器* |
| **批量诊断、异步 CDP 监听与 HTTP 批探** · *180KB 压缩 JS 三偏移批切 + 5 路 HTTP 批探 + 实时 CDP 异步日志/网络捕获 + 边界修复* | `89.12s`（`10` 步，手写 `capture-audit.mjs`）→ **`83.92s`（`8` 步，步数 `-20%`，零手写脚本）** | **`5/5` + `--deep` 全绿** *（宿主浏览器零中断；`--offset` 批切 + `probe http --batch-stdin` + `probe cdp --watch-ms`）* | **`-6.0%`** (`135k → 127k`) |
| **线上 SourceMap 崩溃与嵌套 JWT 日志排障修复** · *VLQ 栈还原 + 500 行 JSONL JWT + Git Diff 门禁* | `106.05s` *(手写 VLQ + JWT + 变异脚本)* → **`94.36s`（快 1.12 倍）** | **`5/5` + 变异率 `100%`** *(`--map-pos` 一次直出源码行 + `--deep` 含 `guard diff` 全通)* | *零手写 VLQ/Diff 审计脚本* |
| **桌面端归档、二进制与运行中 CDP 全栈审计** · *`.asar` + 180KB 单行压缩 JS + PE 宽字符 + 运行中 CDP + 3 跳追踪* | `98.88s` *(手写 Node/WS/ASAR 解析脚本)* → **`83.43s`（快 1.19 倍，零手写脚本）** | **`5/5` → `5/5`** *（`15` vs `4` 条单测 + `--deep` 全绿，宿主浏览器零中断）* | **`-17.8%`** (`146k → 120k`) |
| **全栈安全与双端 UI 创造验收** · *`EventDesk`（SQLite + 桌面/移动布局 + XSS + 并发 Fuzz）* | 零手写浏览器脚本 *(`probe ui` + `smoke` 替代手写 `test/browser.mjs`)* | **单测变异杀伤率：`62.5%` (`5/8`) → `100.0%` (`8/8`)**，**`5/5`（0 安全缺陷 / 0 404 / 0 溢出）** | *6 门禁实证回执将调用步数压降 `-30.8%` (`13→9`)* |
| **18 模块零提示客诉排障定位** · *`CommerceCore` 优惠券叠加资损（零文件名提示）* | `123.37s` → **`107.59s`（快 1.15 倍，`atlas locate` + `--deep` 一次直通）** | **`5/5` + 变异率 `100%`** *（联动 `atlas impact` 与活跃文件变异门禁）* | **`-7.2%`** (`111k → 103k`) |
| **从零创造高并发服务与深度自测** · *秒杀与钱包引擎 `FlashVault`（10 路并发压测）* | 仅 `7` 步完成创造 + 五合一深度门禁 | **单测变异杀伤率：`62.5%` (`5/8`) → `100.0%` (`8/8` 全杀，黑盒 `10/10`)** | *自主揪出并消灭 3 处漏测边界缺陷* |
| **“假绿灯”存量仓库排雷加固** · *`OrderGate`（含 `.only` 跳测 + 损坏 JSON `500` + 差一错误）* | `200.6s` → **`183.2s`（反超原生且多跑 5 重门禁）** | **`6/6` + 变异率 `100%` + 接口混沌 Fuzz 全绿** | *单次 `--deep` 替代 5 轮串行验证（步数 `-43%`）* |
| **`Codex CLI` (`gpt-6-astra`)** · *全栈功能升级* | `333.6s`（`24` 步）→ **`294.3s`（`11` 步，少调 54% 工具）** | **`8/8` → `8/8`** | **`-65.4%`** (`1.05M → 365k`) |
| **`Pi CLI` (`deepseek-flash`)** · *空目录随机新项目* | `1,821.1s` → **`1,499.3s`（快 322 秒）** | `5/6` *(2 处空 `catch {}`)* → **`6/6`（0 Slop）** | *模型主动加跑了子集和暴力对拍* |

</details>

---

## 和你的 AI 一起维护 `ap`

`ap` 依靠一条**四源递归自我改进闭环**持续进化：调研外部社区与成熟工具经验 → 离线分析本地 AI 运行过程卡点（只看过程、不碰业务）→ 纯 Rust 最小化沉淀 → 脱敏真实实践对照验证并提交可秒审的 PR：

```bash
# 先在本机离线生成脱敏纯数字“卡点→源码”简报（覆盖 6 款智能体，零提示词/路径/业务内容，安全可先自查）：
ap audit --maintainer
```

- **复制现成提示词让你的 AI 参与维护**：查看 **[CONTRIBUTING.zh-CN.md](./CONTRIBUTING.zh-CN.md)**（内置完整「四源递归自我改进」提示词、**“介意扫本机日志”**的零隐私替代方案，以及**严禁误用**红线）。
- **PR 规范免读全仓**：提 PR 严格对齐 **[.github/PULL_REQUEST_TEMPLATE.md](./.github/PULL_REQUEST_TEMPLATE.md)**，由提交方 AI 标注精确到 `文件:符号/行号` 的改动地图与前后实测对照表，维护者几分钟即可拍板合入。

---

<details>
<summary><strong>给想看源码的开发者：纯 Rust 架构、微基准与研发手册</strong></summary>

<br/>

- **纯 Rust 零耦合单文件架构**：1 个原生二进制内聚 7 个物理隔离 crate（`crates/ap-{atlas,splice,probe,sieve,guard,recall,baton}`），子 crate 之间 `0` 相互依赖，内置 SQLite FTS5、10 语言 AST（8 语言编译态 Tree-sitter C 语法树：Python、TypeScript、JavaScript、Go、Rust、C、C++20、Solidity + 原生零依赖 Vyper `.vy`/`.vyi` 与 Move `.move` AST）及 C/C++、Solidity、Vyper、Move 与 Solana/Anchor 安全攻击面分析，常驻提示词仅 `390` Tokens。
- **一键复现底层微基准**：运行 `ap bench`（详见 [`bench/results.json`](./bench/results.json)）。
- **深度工程文档**：
  - [四源递归共维护指南与一键提示词 (`CONTRIBUTING.zh-CN.md`)](./CONTRIBUTING.zh-CN.md) | [Contributing (`CONTRIBUTING.md`)](./CONTRIBUTING.md) | [PR 交付规范 (`.github/PULL_REQUEST_TEMPLATE.md`)](./.github/PULL_REQUEST_TEMPLATE.md)
  - [核心研发理念与演进手册 (`docs/HANDBOOK.zh-CN.md`)](./docs/HANDBOOK.zh-CN.md) | [R&D Philosophy (`docs/HANDBOOK.md`)](./docs/HANDBOOK.md)
  - [系统架构设计 (`docs/DESIGN.zh-CN.md`)](./docs/DESIGN.zh-CN.md) | [Architecture (`docs/DESIGN.md`)](./docs/DESIGN.md)
  - [高阶实战手册 (`docs/PLAYBOOK.zh-CN.md`)](./docs/PLAYBOOK.zh-CN.md) | [Playbook (`docs/PLAYBOOK.md`)](./docs/PLAYBOOK.md)
  - [Pi 运行时维护 (`docs/PI_RUNTIME.zh-CN.md`)](./docs/PI_RUNTIME.zh-CN.md) | [Pi Runtime Maintenance (`docs/PI_RUNTIME.md`)](./docs/PI_RUNTIME.md)

</details>

## 零 Token 确定性静态安全扫描（`ap scan`、SARIF 2.1.0 与 GitHub Action）

无需消耗任何大模型 Token、**100% 本地离线零上传**，毫秒级完成跨 C/C++、Rust、Go、TypeScript/JavaScript 与 Python 的高置信度防御性静态安全扫描，支持全仓扫描或仅针对 PR 变更行精准门禁：

```bash
# 全仓或 Git 增量变更行扫描，原生导出 OASIS SARIF 2.1.0 并按 High 级别拦截 CI：
ap scan . --sarif ap-scan.sarif --fail-on high
ap scan . --diff-ref origin/main...HEAD --sarif pr.sarif --fail-on high
```

- **免费开源核（`MIT`）**：内置 14 条带上下文守卫与标准 CWE 映射的零误报安全规则（覆盖整数截断/下溢、前缀比较越界、AEAD 失败未清零、无界拷贝、Rust 窄化强转/FFI 恐慌/重定向凭据泄漏、Go 符号翻转/gRPC 空指针/非常量时间密钥比较/无界分配、TS 签名可塑性/URL 路径注入、Python 重定向凭据泄漏）、`GUARD-REGRESSION` 守卫移除检测、10 语言 AST 攻击面（`ap atlas surface --rules`）、SARIF 2.1.0 导出、自定义 JSON 规则包引擎（[`examples/custom-rulepack.example.json`](./examples/custom-rulepack.example.json)）与强制 `SHA256SUMS` 校验的官方 GitHub Action（[`action.yml`](./action.yml)）。
- **Pro Rulepack 商业扩展包（`--rulepack`）**：通过 `ap scan . --rulepack ./pro-rules.json` 本地加载深度审计规则包，**源码零上传**（预留 Creem.io 结账入口，支持国际银行卡与支付宝 Alipay 直付，详见 **[docs/SECURITY_SCANNER.md](./docs/SECURITY_SCANNER.md)**）。

## 零依赖 Python 工具包

- `toolkits/codemode`：BM25 MCP 工具 schema 压缩 + 失败即拒绝的执行校验器（仅标准库）。
- `toolkits/otel`：OpenTelemetry GenAI 桥，含脱敏与策略化路径校验（仅标准库）。
- `toolkits/offload`：弹性算力外溢规划器，含失败即拒绝隔离/符号链接守卫、线性时间密钥脱敏与严格 JSON Schema 校验器（仅标准库）。

运行：`python3 -m unittest discover -s toolkits -v`。

## 隐私边界与合法使用声明

- **100% 本地离线、零云端上传**：`ap stats` 与 `ap audit --maintainer` 完全在本机离线运行；`ap audit --maintainer` 仅输出脱敏后的纯数字过程卡点统计，绝不输出或上传任何提示词、业务源码、本机路径或凭据。
- **合理使用边界（严禁误用）**：`ap` 仅用于通用软件工程、排障调试、QA 自动化测试以及对自有或已获明确授权系统的防御性安全配置核查，严禁用于未授权访问或恶意用途。

## 开源协议

[MIT](./LICENSE)
