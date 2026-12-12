# `ap` v3.0.0-rc1 系统架构

[English](./ARCHITECTURE.md) · [简体中文](./ARCHITECTURE.zh-CN.md) · [Process-RSI 技术规范](./PROCESS_RSI_SPEC.zh-CN.md) · [反淘汰设计理念](./DESIGN.zh-CN.md) · [研发手册](./HANDBOOK.zh-CN.md) · [实测基准](./BENCHMARKS.md)

---

## 1. 三层 Process-RSI 内核架构

`ap` 将长久稳固的物理原语与高频迭代的 Agent 宿主、工具链及模型家族解耦：

```text
+-----------------------------------------------------------------------------+
| 第 3 层 · 工具 Mod 与模型 Pack（`mods/tools/*`、`mods/packs/*`）            |
|   - 工具 Mod：10 大分类（cli, browser, database, office, build 等）          |
|     与 5 种模式（filter, sieve, wrapper, bridge, mcp）                      |
|   - 模型 Pack：按模型家族配置上下文预算、严格 JSON Schema 与 MCP/推理预设    |
|     （`gpt-6-3`、`gemini-4`、`deepseek`）                                    |
+-----------------------------------------------------------------------------+
| 第 2 层 · 抗升级的宿主 Mod（`mods/harnesses/*`）                             |
|   - 外挂式 Hook、扩展与 `.ap/RELAY.md` 桥接，官方 CLI 更新后依然稳固         |
|     （`codex`、`antigravity`、`pi`、`claude-code`、`opencode`）             |
+-----------------------------------------------------------------------------+
| 第 1 层 · 通用纯 Rust 内核（`ap` / `ap.exe` 单文件二进制）                   |
|   - 门面 CLI（`init`、`relay`、`gain`、`atlas`、`undo`、`exec`、`mine`、    |
|     `mod`）+ `read`、`ls`、`diff`、`search`、`query`、`scan`、`mcp`         |
|   - 7 个物理隔离 `crates/ap-*` + 独立 `ap-winjob` 与 `ap-hook`               |
+-----------------------------------------------------------------------------+
```

关于认知与物理边界的详细论证，请参阅 [反淘汰架构设计（`docs/DESIGN.zh-CN.md`）](./DESIGN.zh-CN.md) 与 [核心研发手册（`docs/HANDBOOK.zh-CN.md`）](./HANDBOOK.zh-CN.md)。

---

## 2. 七个物理隔离原语 Crate（`0` 兄弟依赖）

`crates/` 下全部 7 个核心原语 Crate 之间保持 **0 相互依赖**（由 `tests/integration_primitives.rs` 中的 `test_crate_physical_isolation_and_frontmatter_budget` 强制校验），且每个 `skills/<name>/SKILL.md` 的 YAML frontmatter 严格控制在 `< 85` Tokens 以内：

| Crate | 核心职责 | 关键工程机制 |
| :--- | :--- | :--- |
| **`crates/ap-atlas`** | 结构化定向、静态安全扫描与 CBOM | Personalized PageRank 代码骨架、10 语言 AST（Tree-sitter 编译态 `Py`/`TS`/`JS`/`Go`/`Rust`/`C`/`C++20`/`Solidity` + 原生 `Vyper` 与 `Move`）、`deps`/`impact`/`trace`/`history`/`locate`/`surface`、28 条规则 `ap scan`、CycloneDX 1.6 PQC CBOM、SARIF 2.1.0、`--compliance-report`、`--cra-pack` |
| **`crates/ap-splice`** | 确定性 AST 编辑与结构检索 | Hashline（`L:HH\|`）与四级容错补丁 `apply`、Tree-sitter `rename`/`rewrite`、`--ast` 结构化搜索、UTF-8/16 BOM 与权限保留、`< 5ms` `PostToolUse` 语法门禁 |
| **`crates/ap-probe`** | 运行时、网络、浏览器与 Win32 实测探针 | 空闲端口 `smoke`、无头 Edge/Chrome 双端 `ui` 与实时 `cdp`、`http` 鉴权/CORS/并发/HAR、RFC 6455 `ws`、`tls`/`tcp`/`listen`/`ports`/`ps`/`fs`、Win32 `win`、AST 变异 `mutate` 与 `fuzz` |
| **`crates/ap-sieve`** | 无损日志脱水与溢出隔离 | 构建/单测诊断提取、有界错误风暴窗口封顶、FTS5 溢出磁盘文件 `search`/`peek` |
| **`crates/ap-guard`** | 深度验证门禁与供应链/审计链完整性 | 六合一 `verify --deep`、`sec`、`ai-surface`、`diff`、`pack`、3 次死循环熔断、BLAKE3 哈希审计链 `audit.chain.jsonl` |
| **`crates/ap-recall`** | 亚毫秒级关联规则记忆 | 内置 SQLite FTS5 + 共读转移图（热查 `< 1ms`）、Laplace 效用反馈、负向槽位保底 |
| **`crates/ap-baton`** | 抗压缩交接状态与正交探索图 | 结构化证据图（`observe`/`hypothesis`/`revise`/`promote`）、正交 `frontier`、原子 `claim` 租约、CJK+BM25 `dedup` |

---

## 3. 独立系统与 Hook Crate（`ap-winjob` + `ap-hook`）

同样严格保持零兄弟 `ap-*` 依赖：

- **`crates/ap-winjob`**（[README](../crates/ap-winjob/README.md)）：纯 `kernel32` + `advapi32` Win32 Job Object 进程树沙箱（`0` 外部 Crate）。采用 `CREATE_SUSPENDED` -> 绑定 Job Object（`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`）-> `ResumeThread` 零竞态启动，内置重解析点/符号链接拦截（`--no-reparse-cwd`）、注入与密钥环境变量清理（`--clean-env`）、`--no-net` 代理黑洞、`--restricted-token`、`--low-integrity`、`--ui-restrictions`、`--max-processes`、`--max-output-bytes`、`150ms` 孤儿管道排空（`--pipe-grace-ms`）与 JSON 回执。
- **`crates/ap-hook`**（[README](../crates/ap-hook/README.md)）：引擎-策略分离（`schema_version: 1`）运行时加载器、Swarm 同文件写租约冲突锁（碰撞返回 `exit 2`）、`<0.05ms` 零正则 CaMeL IPI 与 BiDi Trojan Source（`CVE-2021-42574`）扫描、16 类确定性 `PostToolUse` 错误分类、PowerShell/Python 命令自愈、50 槽环形 WAL 撤回快照（`--wal-snapshot`）以及亚 4ms 零子进程诊断（`--diagnose-read-cap`、`--diagnose-path`、`--diagnose-edit`）。

---

## 4. `ap mcp` 服务与 Token 档位（39 个强类型工具）

`ap mcp` 实现 stdio JSON-RPC（`2025-11-25` / `2025-06-18`），全量提供 **39 个强类型 `outputSchema` 工具**（外加 `ap_discover` / `ap_call` 元工具）：

| 档位（`--profile` / `AP_MCP_PROFILE`） | 暴露工具集 | 适用场景 |
| :--- | :--- | :--- |
| **`full`**（默认） | 全量 39 个 `ap_*` 工具 | 不限制 Schema 上下文预算时的全功能模式 |
| **`core`** | 9 个常用工具（`ap_orient`、`ap_read`、`ap_search`、`ap_edit`、`ap_verify`、`ap_smoke`、`ap_exec`、`ap_sieve`、`ap_run_batch`）+ `ap_discover` & `ap_call`（共 `11` 个） | 日常默认档位，按需发现其余专业工具 |
| **`scoped`** *（别名：`slim`、`subagent`）* | 按字典序固定排序的 6 个工具（`ap_edit`、`ap_exec`、`ap_orient`、`ap_read`、`ap_search`、`ap_verify`） | 固化 Prompt-Cache 前缀的子智能体编码循环 |
| **`audit`** *（别名：`security`）* | 按字典序固定排序的 6 个工具（`ap_audit`、`ap_orient`、`ap_read`、`ap_search`、`ap_sieve`、`ap_trace`） | 固化 Prompt-Cache 前缀的安全与智能合约审计 |
| **`deferred`** *（别名：`minimal`、`lazy`）* | 2 个元工具（`ap_discover`、`ap_call`） | 极简前置 Schema 占用（`ap mcp --list-tools --json` 输出精确 `schema_bytes` 与 `prefix_sha256`） |

亦可通过 `--tools <csv>` 或 `AP_MCP_TOOLS` 精确锁定白名单工具子集。

---

## 5. `ap scan` 静态安全、PQC CBOM 与 EU CRA 子系统

直接内置于同一单文件二进制（零大模型 Token、100% 本地离线）：
- **28 条内置零误报规则**：`14` 条 CWE 规则（`C`/`Rust`/`Go`/`TS-JS`/`Python`）+ `7` 条 MCP 上下文门控护栏（`AP-MCP-001..007`）+ `4` 条 Agent 越界护栏（`AP-AGENT-EXPLOIT-001..004`）+ `3` 条 Counter-BLA / 间接提示词注入规则（`AP-AGENT-POISON-001..003`），以及 Git Diff 守卫移除检测 `GUARD-REGRESSION`。
- **10 语言 PQC CBOM（`--pqc` / `--cbom`）**：输出 CycloneDX 1.6 CBOM（区分 `broken`、`quantum-vulnerable`、`grover-safe` 与 `pqc-ready`，覆盖 ML-KEM/ML-DSA/SLH-DSA）及就绪度评级（`A`–`F`）。
- **合规与 EU CRA 证据包（`--compliance-report`、`--cra-pack <DIR>`）**：离线生成 SOC 2 Type II + CISA CNSA 2.0 + OWASP MCP 合规报告与 7 文件 EU CRA 证据包（BSI TR-03183-2 CycloneDX 1.6 SBOM+CBOM、ENISA Art. 14 24h/72h 模板、BLAKE3 `audit.chain.jsonl` 与 `MANIFEST.sha256`）。详见 [安全扫描器规范](./SECURITY_SCANNER.md)。
