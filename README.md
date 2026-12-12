<div align="center">
  <img src="./assets/logo.svg" width="60" height="60" alt="ap logo" />
  <h1>ap</h1>
  <p><strong>Install AI-agent superpowers in one command: 39 MCP tools that make coding &amp; desktop agents 2x faster and rock-solid on Windows &amp; macOS.</strong></p>
  <p>
    <a href="https://github.com/xgbtxy/ap/actions/workflows/ci.yml"><img src="https://github.com/xgbtxy/ap/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
    <a href="https://github.com/xgbtxy/ap/releases/latest"><img src="https://img.shields.io/github/v/release/xgbtxy/ap?color=22c55e&label=download" alt="Latest Release" /></a>
    <img src="https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-0ea5e9" alt="Platform" />
    <img src="https://img.shields.io/badge/dependencies-0%20(single%20Rust%20binary)-f59e0b" alt="Zero Dependencies" />
    <a href="./LICENSE"><img src="https://img.shields.io/badge/license-MIT-64748b" alt="MIT License" /></a>
    <a href="https://glama.ai/mcp/servers/xgbtxy/ap"><img src="https://glama.ai/mcp/servers/xgbtxy/ap/badges/score.svg" alt="ap MCP server on Glama" /></a>
  </p>
  <p>
    <strong>English</strong> · <a href="./README.zh-CN.md"><strong>简体中文</strong></a> · <a href="./CONTRIBUTING.md"><strong>Co-Maintain / Contribute</strong></a> · <a href="./docs/HANDBOOK.md">Core R&amp;D Philosophy</a> · <a href="https://github.com/xgbtxy/ap/releases/latest">Prebuilt Downloads</a>
  </p>
  <img src="./assets/ap-demo.svg" width="640" alt="ap terminal demo: orient, splice, sieve" />
  <img src="./assets/hero-comparison.svg" width="100%" alt="Without ap vs With ap comparison" />
</div>

---

## Install in 10 Seconds, Then Forget About It

No `Python`, no `Node`, no `Playwright`, no `Docker`, and **zero new commands to memorize**. One line installs the native `ap` binary and automatically wires your AI Desktop Assistants, IDEs &amp; CLIs (`Claude Desktop`, `OpenClaw`, `Hermes`, `Cursor`, `Windsurf`, `VS Code`, `Claude Code`, `Codex`, `OpenCode`, `Gemini CLI`, `Qwen Code`, `Pi`, `Goose`, `Antigravity`, `Grok`):

**Pinned & verifiable (recommended):**
- **Official MCP Registry:** `io.github.xgbtxy/ap` ([search](https://registry.modelcontextprotocol.io/v0/servers?search=io.github.xgbtxy/ap)) — dual distribution via five cross-platform `.mcpb` bundles (SHA-256 pinned) and the multi-arch `oci` image (`ghcr.io/xgbtxy/ap`) in `server.json`.
- **Try & Inspect Online (Glama):** browse all 39 tools, check the quality score and test the server in the browser at [glama.ai/mcp/servers/xgbtxy/ap](https://glama.ai/mcp/servers/xgbtxy/ap) or with the [MCP Inspector](https://glama.ai/mcp/inspector).
- **Scoop (Windows native bucket):** `scoop bucket add xgbtxy-ap https://github.com/xgbtxy/ap && scoop install xgbtxy-ap/ap` *(auto-updates via `scoop update ap`)*
- **Homebrew (macOS/Linux native tap):** `brew tap xgbtxy/ap https://github.com/xgbtxy/ap && brew install ap`
- **Docker / GHCR MCP (`linux/amd64` + `linux/arm64`, 39 tools):** `docker run -i --rm ghcr.io/xgbtxy/ap:latest` (add `-v "$PWD:/workspace:ro"` to inspect a local repository).
- **Cargo:** `cargo install --git https://github.com/xgbtxy/ap --tag v2.110.0 --locked`
- **Release binary + checksum:** download from [v2.110.0](https://github.com/xgbtxy/ap/releases/tag/v2.110.0), then verify against `SHA256SUMS` (`sha256sum -c SHA256SUMS --ignore-missing`, or `Get-FileHash -Algorithm SHA256` on Windows).
- **Antigravity:** copy the self-contained [`plugin/`](./plugin/plugin.json) bundle and run `plugin/install.ps1` / `plugin/install.sh`.

**Quick one-liner (tracks `main`, unpinned):**

**Windows (PowerShell):**
```powershell
curl.exe -fsSL https://raw.githubusercontent.com/xgbtxy/ap/main/install.ps1 | iex
```

**macOS / Linux:**
```bash
curl -fsSL https://raw.githubusercontent.com/xgbtxy/ap/main/install.sh | sh
```

> **Prefer direct download?** Grab the standalone binary (**[Windows x64 `.zip`](https://github.com/xgbtxy/ap/releases/latest/download/ap-x86_64-pc-windows-msvc.zip)** · **[macOS Apple Silicon](https://github.com/xgbtxy/ap/releases/latest/download/ap-aarch64-apple-darwin.tar.gz)** · **[macOS Intel](https://github.com/xgbtxy/ap/releases/latest/download/ap-x86_64-apple-darwin.tar.gz)** · **[Linux x64](https://github.com/xgbtxy/ap/releases/latest/download/ap-x86_64-unknown-linux-musl.tar.gz)** · **[Linux ARM64](https://github.com/xgbtxy/ap/releases/latest/download/ap-aarch64-unknown-linux-gnu.tar.gz)**) and run `ap init`. Remove cleanly anytime via `ap uninstall`.

> **v2.116.0 RFC-v155 Primitives, BLAKE3 Tamper-Evident Audit Chain (`audit.chain.jsonl`) & Antigravity ACP Readiness (`agy acp --stdio`):** Ships 4 RFC-v155 speed/token primitives — `150ms` orphan-pipe drain (`--pipe-grace-ms` in `ap-winjob`), 0-`anyOf` **`ap_run_batch`** DAG MCP tool (**39** typed MCP tools), `<8.8KB` **`ap digest`** with 1h cache, and `127.0.0.1` **`ap ui`** local dashboard + `<1s` **`ap doctor --bench`** — paired with pure-Rust **BLAKE3 hash-chained `audit.chain.jsonl`** across **`ap guard chain-verify`**, `ap guard pack`, **`ap scan --cra-pack`** (7 deterministic files), and `ap ui`, **OAuth/`id_token` bypass guardrails**, **per-client MCP callback audit**, and **`agy acp --stdio`** Antigravity Agent Client Protocol readiness.

> **v2.115.0 Counter-BLA & Indirect Prompt-Injection Guardrails (`AP-AGENT-POISON-001..003`) & One-Command `google-antigravity` Python SDK / `codex-cli` Setup:** Expands built-in 0-token deterministic rules to **28 zero-FP rules** (`14` CWE + `7` MCP + `4` Agent-Exploit + `3` Counter-BLA/IPI Poison guardrails: `AP-AGENT-POISON-001` `CWE-1007` invisible BiDi Trojan Source / Unicode Tag steganography / zero-width clusters, `AP-AGENT-POISON-002` `CWE-74` dual-signal prompt-override directives in comments/docstrings/Markdown/MCP configs, and `AP-AGENT-POISON-003` `CWE-400` `>=16 KB` repetitive decoy & `>=12 KB` single-line token-bomb comments), wired into SARIF 2.1.0, `--compliance-report` (schema v3), and `--cra-pack`; adds `ap install --target antigravity-sdk` (`google-antigravity` Python SDK `LocalAgentConfig` stdio snippet with `CompactionConfig`, `BudgetConfig(FORWARD_LOOKING)`, and `@hooks.on_compaction` baton checkpoint) and `ap install --target codex` (`config.toml` `--profile deferred`):
> ```python
> from google.antigravity import Agent, LocalAgentConfig, hooks, types
> from google.antigravity.types import BudgetConfig, BudgetScope, CompactionConfig
>
> ap_server = types.McpStdioServer(name="agent-primitives", command="ap", args=["mcp", "--profile", "deferred"])
> config = LocalAgentConfig(
>     mcp_servers=[ap_server],
>     compaction_config=CompactionConfig(token_threshold=120_000),
>     budget_config=BudgetConfig(max_input_tokens=80_000, scope=BudgetScope.FORWARD_LOOKING),
> )
> # Run `ap install --target antigravity-sdk --out agent_ap.py` to generate the full async runner + `@hooks.on_compaction` baton hook.
> ```

> **v2.114.0 Offline EU CRA Evidence Pack (`ap scan --cra-pack <DIR>`) & Autonomous Agent Exploit Guardrails (`AP-AGENT-EXPLOIT-001..004`):** Adds zero-dependency offline **EU Cyber Resilience Act (Regulation (EU) 2024/2847)** evidence bundling (**`ap scan --cra-pack <OUT_DIR>`**, GitHub Action `cra-pack`, and VS Code commands) generating a unified **BSI TR-03183-2 CycloneDX 1.6 SBOM + CBOM** (`bom-cyclonedx-1.6.json` statically parsing `Cargo.toml`/`Cargo.lock`, `package.json`/`package-lock.json`, `go.mod`, `requirements.txt`/`pyproject.toml` + 10-language AST PQC `cryptoProperties` + dependency graph), **ENISA Article 14(2)(a) 24h early warning** and **Article 14(2)(b) 72h vulnerability notification** templates (`.md` + `.json`, zero source retention, BiDi/injection-escaped), and deterministic **`MANIFEST.sha256`**; expands built-in zero-FP rules to **25 rules** (`14` CWE + `7` MCP + `4` Agent Exploit guardrails: guardrail/sandbox bypass, `LD_PRELOAD`/`.git/hooks`/host tampering, host lockout/persistence/reverse shells, and credential harvesting exfiltration) mapped into both `--compliance-report` and `--cra-pack`.

> **v2.113.0 Offline SOC 2 + CISA CNSA 2.0 + OWASP MCP Compliance Evidence Reports (`ap scan --compliance-report`), MIOU/Pluto MCP Guardrails (`AP-MCP-006..007`) & 1-Roundtrip Synaptic Recall (`ap recall --auto-related`):** Adds pure-Rust zero-dependency offline compliance evidence generation (**`ap scan --compliance-report <report.html|report.md|->`** with `--org` / `--repo-label`, GitHub Action `compliance-report` output, strict HTML5/BiDi escaping, Zero Source-Code Retention, and deterministic **SHA-256 attestation digest** across **SOC 2 Type II `CC6.1/CC6.6/CC7.1/CC8.1`**, **CISA CNSA 2.0 PQC**, and **OWASP MCP 7-control matrix**); expands built-in rules to **21 zero-FP rules** (`14` CWE + `7` MCP guardrails adding `AP-MCP-006` MIOU startup credential exfil/tool-description poisoning & `AP-MCP-007` Pluto branch-protection/CI disabling & wildcard `autoApprove`/`bypassPermissions`); and upgrades `ap recall` with single-roundtrip SQLite CTE synaptic co-read expansion (`<1.0ms` warm, cutting 2-hop lookups by `57.1%`).

> **v2.112.0 Post-Quantum Cryptography CBOM (`ap scan --pqc|--cbom`), 5 Zero-FP MCP Server Security Guardrails (`AP-MCP-001..005`) & Ultra-Thin VS Code / Cursor Extension (`editors/vscode`):** Zero-token deterministic **10-language AST Post-Quantum Cryptography (PQC) CBOM scanner** (`ap scan --pqc` / `--cbom <file|->`) classifying broken crypto (`MD5`/`SHA-1`/`DES`/`3DES`/`RC4`/`AES-ECB`/`RSA<2048`), Shor-vulnerable asymmetric crypto (`RSA`/`ECDSA`/`ECDH`/`X25519`/`Ed25519`/`DH`/`DSA`), Grover-safe primitives (`AES-256-GCM`/`ChaCha20-Poly1305`/`SHA-256..512`/`BLAKE3`/`Argon2`), and NIST PQC standards (`ML-KEM FIPS 203`/`ML-DSA FIPS 204`/`SLH-DSA FIPS 205`/`Falcon`/`X25519MLKEM768`) into **CycloneDX 1.6 CBOM JSON + OASIS SARIF 2.1.0 + GitHub Action (`pqc`, `cbom-file`)**, paired with **5 MCP-context-gated zero-FP security guardrail rules** (`AP-MCP-001..005`: shell exec, SQL interpolation, unguarded FS traversal, env/credential dump, unauthenticated `0.0.0.0`/wildcard-CORS transport — `19` built-in rules total) and a zero-dependency **VS Code / Cursor `.vsix` extension** (`editors/vscode`).

> **v2.111.0 8/8 Coding-Agent Ledger, Cursor `state.vscdb`, Multi-Machine `--merge` & `<5m` Prompt-Cache Cliff Detection (`ap usage`):** Upgrades **`ap usage`** (`ap audit --usage`) to **8/8 mainstream coding agents** by adding strictly read-only SQLite scanning for **Cursor IDE (`state.vscdb`)** (`cursorDiskKV` / `ItemTable`, cross-platform auto-discovery + `--dir <PATH>` override), zero-upload offline multi-machine ledger merging (**`ap usage --merge hostA.json hostB.json`** with `per_harness`/`per_model_family`/`per_date` aggregation, 32 MiB & symlink boundary guards, and SHA-256 report idempotency), and request-level **`<5m` prompt-cache cliff drop** (`short_interval_cache_drops`, `prev_cache_read >= 25k`, `dt <= 300s`, `>50%` drop without compaction) plus **mid-session model drift** (`mid_session_model_drifts`) detection — all pure Rust with zero new crates.

> **v2.109.0 Git-Diff AST Security Surface, Guard-Regression Detector & Zero-Friction CLI (`ap atlas surface --diff-days|--diff-ref`, `ap orient`, `ap read --start/--end`):** Deterministic 0-LLM-token incremental security surface scanning (`--diff-days N` / `--diff-ref BASE..HEAD` across CLI & MCP `ap_surface`) scoping 10-language Tree-sitter AST hits strictly to recently changed lines/symbols while detecting removed auth/bounds/origin/reentrancy guards (`guard_regressions`, skipping test blocks, comments, and in-hunk restorations with strict git argument-injection & symlink/path-containment hardening), plus first-class `ap orient` alias, `ap read --start/--end` & repeatable `--symbol`, and upgraded `ap-hook` Python flag/regex-`$` command healing.

> **v2.108.0 Pure-Rust Zero-Turn Hook Diagnostics & PowerShell Quoting Healer (`ap-hook` `--diagnose-*` & `--heal-command`):** Sub-4ms zero-subprocess diagnostics directly inside `ap-hook` — **12-language read-cap AST outlines** (`--diagnose-read-cap`), **bounded no-symlink missing-path typo/move healing** (`--diagnose-path`), and **fuzzy sliding-window edit-mismatch recovery** (`--diagnose-edit`) enforcing `ActivePolicy` isolation and cross-platform `file:///` URI guards — paired with `quiet_frontier` factual passthrough (`[ap-hook read-cap outline|path-heal|edit-heal]`) and upgraded PowerShell single-quote (`'...'`/`''`), compound `;`, prefix-chain (`cd`/`$env:`), `ap sieve run --`, and pipe-tail base64 command healing (`49` `ap-hook` tests).

> **v2.107.0 6-Tool Scoped MCP Profiles, Prompt-Cache Prefix Pinning & 100% Local Multi-Harness Usage Analytics (`ap mcp --profile scoped|audit --tools` & `ap usage`):** Empirically tuned **6-tool** MCP profiles (`--profile scoped` everyday coding & `--profile audit` Web3/security) plus custom `--tools <csv>` / `AP_MCP_TOOLS` allowlists sorted alphabetically for deterministic LLM prompt-cache prefixes (`ap mcp --list-tools --json` reports exact `schema_bytes`, `est_schema_tokens` & `prefix_sha256`, cutting full-catalog schema tax by ~79% (`-78.8%` `scoped` / `-78.9%` `audit` / `-82.8%` 4-tool `--tools`) with zero discovery roundtrips), paired with **`ap usage`** (`ap audit --usage`) — a zero-upload, strictly anonymized pure-Rust token spend, prompt-cache hit-rate & `<95%` cache-leak auditor across **7 harnesses** (`Claude Code`, `Codex CLI`, `Antigravity CLI + Desktop`, `Pi`, `Gemini CLI`, `Grok`) plus native root Homebrew Tap (`Formula/ap.rb`) and Scoop Bucket (`bucket/ap.json`).

> **v2.106.0 Sub-Millisecond SQLite Co-Read Associative Memory Graph (`ap recall` & `ap_recall`):** Zero-dependency bundled-SQLite co-read transition graph (`recall_transitions` + `recall_session_reads`, `<1ms` WAL execution, seamless idempotent schema migration) with `--cue`/`--when` trigger hints indexed in FTS5, `[1.0, 0.5, 0.25]` 3-step session co-read decay accumulation, `< 0.05` automatic low-weight edge pruning, `ap recall query`/`get`/`link`/`unlink`, Top-3 `--related` cross-module associative rule expansion, and native `ap_audit` discovery in MCP `tools/list` (38 tools within `<36KB` inline budget).

> **Cross-Contract Callgraph, Storage R/W & Inter-Procedural CEI Auditor (`ap atlas trace --cross-contract` & `ap audit --cross-contract`):** Zero-dependency sub-50ms cross-contract callgraph, interface-to-implementation resolution, mutable storage state R/W mapping (`shared_storage`), callback/hook extraction, and bounded depth-4 inter-procedural Checks-Effects-Interactions (CEI) reentrancy tracing (across internal/private/inherited/library helpers, with `nonReentrant`/`@nonreentrant`/mutex guard classification and `file:line` witness paths) across **Solidity (`.sol`)**, **Vyper (`.vy`/`.vyi`)**, **Sui/Aptos Move (`.move`)**, and strictly-gated **Solana/Anchor (`.rs`, zero ordinary-Rust false positives)** via `ap audit --cross-contract [PATH] [--unguarded-only] [--json]`, `ap atlas trace [ROOT] --cross-contract`, and MCP `ap_trace(cross_contract=true)`.

> **v2.103.0 Native Move (Sui/Aptos) AST & Move + Solana/Anchor 12-Axis Web3 Security Surfaces:** Zero-dependency native **Move (`.move`, Sui Move 2024 & Aptos Move)** AST across `ap-splice`, `ap-atlas`, and `ap-probe` (`module`, `public`/`entry`/`native`/`macro fun`, `struct` abilities, `enum`, `const`, `spec`, nested `/* /* ... */ */` comments, `Move.toml` `[addresses]`/`sources/` dependency graphs, `splice check` `move` counts), `.move`-gated 6-axis Move DeFi security surface (`move_entry_access`, `move_value_transfer`, `move_unchecked_math`, `move_flash_hot_potato`, `move_dynamic_field_upgrade`, `move_oracle_clock_rand`), and Solana/Anchor-gated 6-axis Rust security surface (`anchor_unchecked_account`, `anchor_cpi_invoke`, `anchor_pda_seeds`, `anchor_init_reinit_close`, `anchor_math_precision`, `anchor_signer_owner_auth` with zero ordinary-Rust false positives) — expanding `ap` to **10 native AST languages**.

> **v2.102.0 Native C++20 Tree-sitter AST & 4-Axis Systems Security Surface:** Native **C++20 (`.cpp`/`.cc`/`.cxx`/`.hpp`/`.hh`/`.hxx`/`.ipp`/`.tpp`)** Tree-sitter AST across `ap-splice`, `ap-atlas`, and `ap-probe` (templates, nested namespaces, out-of-line `Class::method`, constructors/destructors, `concept`/`using`/`typedef`, `#include` dependency & anti-traversal checks, per-language `splice check` counts), `.c`/`.h`/`.cpp`/`.hpp`-gated 4-axis systems security surface (`cpp_unsafe_mem`, `cpp_type_pun_asm`, `cpp_exec_ffi`, `cpp_concurrency_raw`), and Cline MCP Marketplace onboarding (`llms-install.md` + `assets/icon-400.png`) — expanding `ap` to **9 AST languages**.

> **v2.101.0 Smart-Contract AST & Dual MCP Registry Distribution:** Unified **Solidity (`.sol`) + Vyper (`.vy`/`.vyi`)** smart-contract AST symbol extraction, dependency/interface resolution, and 7-axis DeFi security attack-surface analysis with guard-proximity ranking, plus Official MCP Registry dual distribution (`.mcpb` + multi-arch `oci` `ghcr.io/xgbtxy/ap`).

> **v2.97.0 Official Antigravity Plugin Bundle:** Install the self-contained [`plugin/`](./plugin/plugin.json) bundle (`mcp_config.json` `--profile core`, `<15ms` `SessionStart` repo snapshot hook, `rules/AGENTS.md`, `skills/ap-primitives`, and 1-command [`plugin/install.ps1`](./plugin/install.ps1) / [`plugin/install.sh`](./plugin/install.sh)), plus `--max-mem-mb` / `--max-ram-mb` aliases in `ap-winjob`.

> **v2.95.0 Windows Agent Kit:** One-command Windows setup & health audit via [`scripts/install-windows-agent-kit.ps1`](./scripts/install-windows-agent-kit.ps1), `ap-winjob` Low Memory/I/O Priority (`--io-low`) + EcoQoS process cage, `ap-hook` `quiet_frontier` 1-line coordinator meter & `canonical_path_shield` NTFS junction/symlink resolution. See [Windows Agent Kit Benchmarks](./docs/WINDOWS_AGENT_KIT_BENCH.md).

---

## Why We Built `ap`: Fixing Where AI `<thinking>` Derails

Saving tokens is **not** the primary goal—it is a natural byproduct.

When we audited **101,108 real tool calls** and raw `<thinking>` traces across coding agents on Windows and macOS, we found that models rarely fail because they "lack intelligence." They get slow, confused, and write sloppy code because **5 real-world bottlenecks hijack their working memory**:

| Where AI `<thinking>` Gets Stuck | What Happens Without `ap` | How `ap` Solves It Automatically (Full CLI Ref: [Playbook](./docs/PLAYBOOK.md)) |
| :--- | :--- | :--- |
| **1. Reading, Diffing &amp; Searching Code, Data &amp; Binaries**<br>*(AST, Hashline, Semantic Diff, Archives, PE/ELF, IPC)* | Chokes on Word/Excel/PDF/SQLite/`.asar`/binaries without `python`/`pefile`, drowns in comment/test hits on search, or hangs on GNU `grep -rn`. | **`ap ls` / `ap read` / `ap diff` / `ap search` / `ap query`**: Bounded `ap ls --depth`; `--hashline` (`11:a3\|...`) anchored reads, `--section`/`--around`/`--symbol`/`--surface`/`--ipc-graph`/AST-CFG semantic diff &amp; 12-file batch reads; `--ast` structural metavar/kind patterns (`fetch($URL, $$$)`, `$X == $X`), `-F`/`--code-only --no-tests`; PE/ELF/Java/.NET/Proto/firmware &amp; JS `--routes`/`--jwt`/`--secrets`; zero-Python SQLite SQL. |
| **2. Orientation, Surface, Variants &amp; Browser/API/Win32 QA**<br>*(Mapping, Deps, HTTP Roles/HAR, WS, Win32)* | Blind `ls`/`rg` across modules, missing guard-asymmetry &amp; cycle graphs, accumulating orphan files, or hand-rolled HTTP/WS/CDP/Win32 scripts. | **`ap atlas` + `ap probe`**: `<15 ms` PageRank map, `<40 ms` `atlas deps --dead`, `atlas variants` guard-asymmetry sweeper, `<60 ms` 9-axis surface frontier, parallel `impact`/`trace`/`changes`, plus `http --roles-matrix/--flow/--from-har`, `ws --replay-har`, `cdp --export-role`, &amp; `win --all`. |
| **3. Safe Creation &amp; Multi-File Refactors**<br>*(Hashline Anchors, Codex Diffs, AST Codemod &amp; Checkpoints)* | Naive find-replace corrupts comments/strings, multi-hunk diffs fail on duplicate blocks, or edits lose BOM/CRLF/modes or lack named checkpoints. | **`ap splice` + `ap undo`**: Pure-Rust Hashline (`ap read/splice view --hashline` + `@@ HASHLINE:` / `ap splice apply --hashline` / `ap_edit` `anchor` w/ fail-closed stale-hash guard &amp; bottom-up multi-hunk batching), `*** Begin Patch` + unified diffs, Tree-sitter `rename`/`rewrite`/`INSERT_AFTER`/`DELETE_SYMBOL`, UTF-8/16 BOM &amp; mode preservation, 10-lang+JSON/TOML AST gate, `<5 ms` `PostToolUse` hook, plus named `ap undo --save/--diff/--keep`. |
| **4. OS Quoting Crashes, Resource Cages &amp; Doom Loops**<br>*(Windows/Mac Shell, Win32 Job Cage, Policy Hooks &amp; Log Noise)* | Hits **`528+` Windows OS/shell crashes** (GBK/BOM, PS `&&`, `rg` errors, `dir /b`, `sed -n`, `head`/`tail -n`, `Select-String`, `Get-Content`, `Get-ChildItem`, slow `grep`), orphan child trees &amp; log floods. | **`ap exec` + `ap-winjob` + `ap-hook` + `ap sieve` + `ap guard`**: Transparent shell auto-heal &amp; log compression **-98.8%**, `3x` loop-breaker, standalone zero-dep `ap-winjob` (`CREATE_SUSPENDED` Win32 Job Object RAM/CPU cage &amp; atomic orphan reaping), and `ap-hook` generic `schema_version: 1` Engine-vs-Policy loader (`examples/policy.example.json`). |
| **5. Deep Verification, Structured Memory &amp; Pi Cache**<br>*(6-Gate QA, AI-Surface, 0.33ms 10K-Rule Memory, Worktree Auto-ID, 22 Pi Patches)* | Burns **11k+ schema tokens/turn**, misses supply-chain/AI-surface risks, fragments `.baton`/`.recall` across linked git worktrees, or busts KV-caches mid-run. | **MCP (`--profile full\|core\|deferred`)** + **`ap guard scrub`/`ai-surface`/`sec`/`diff`/`verify --deep`** + **`ap baton`** &amp; **`ap recall`** (0.33ms 10K-rule `AND`-first FTS5, `--by human`/`--pin` immutability, zero-spawn `.git/commondir` worktree sharing) + **`ap audit`** (memoized cursor cache) + **`ap pi` (22 patches)**. |

---

## Architecture &amp; Direction: Universal Core + On-Demand Harness &amp; Model Adapters

```text
+-------------------------------------------------------------------+
|  3. On-Demand Adapters (Selected per Harness x Model Family)      |
|     - Harness hooks/MCP wiring: `ap init -a <harness>` / profiles |
|     - Declarative profile CLI: `ap profile show|set|recommend|reset` |
|     - Optional runtime patches: `ap pi patch` (Pi v1.5+/v1.6)    |
|     - Model-tier economics: KV-cache TTL keep, sieve limits,      |
|       `--profile core|deferred` schema slimming                   |
+-------------------------------------------------------------------+
|  2. Empirical Driver: Real Harness &amp; Model Execution Telemetry    |
|     - Offline zero-PII process logs (`ap audit --maintainer`)     |
|     - Pinpoints where real agents stall across harnesses &amp; models |
+-------------------------------------------------------------------+
|  1. Universal Core (`ap` / `ap.exe` Single Pure-Rust Binary)      |
|     - Model- &amp; harness-agnostic physical primitives: files, AST,  |
|       binaries/archives, SQLite, HTTP/WS/CDP, OS shield, `ap mcp` |
+-------------------------------------------------------------------+
```

- **Universal Core First**: Keep durable physical primitives—reading/searching code, docs, binaries &amp; archives, Tree-sitter AST navigation &amp; safe patching, OS/shell quoting recovery, SQLite SQL, and browser/API verification—inside one dependency-free Rust core usable everywhere via CLI and `39` typed `ap mcp` tools.
- **Driven by Multi-Harness &amp; Multi-Model Reality**: Prioritize work from empirical execution friction logs across real harnesses (`Claude Code`, `Codex`, `Pi`, `OpenCode`, `Cursor`, `Gemini CLI`, `Antigravity`, `Grok`, etc.) and model tiers via offline, zero-PII `ap audit --maintainer` rather than speculative prompting.
- **Composed On Demand**: End users run **Universal `ap` + only the adapters for their chosen harness and model** (e.g., `ap init -a <harness>`, `ap pi patch`, or `--profile deferred`), incurring zero token or runtime tax for unused frameworks and allowing adapters to retire cleanly as upstream hosts or models evolve.
- **Native CLI Layer for Minimal / Freehand-Style Harnesses (Windows &amp; Linux)**: Built for minimalist agent loops that deliberately avoid MCP tool-schema bloat—giving frontier models zero-prefix CLI observation &amp; editing primitives (`ap sieve` disk-filtering, `ap read --symbol`/`--hashline`, `ap splice`) alongside `ap-winjob` native Windows process-group timeout/kill and `--scrub-secrets` (`*KEY*`/`*SECRET*`/`*TOKEN*`) parity.

---

## How Do I Use It? (Zero Workflow Change)

1. **Just talk to your coding agent in plain language**—even a 1-sentence beginner request on a `$0` free agent works out of the box.
2. **Whenever you want to inspect the efficiency gains**, run **`ap stats`** (or `ap doctor` for an environment check):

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

## Real Windows 11 End-to-End Results (Zero Fabrication)

Measured head-to-head on Windows 11 across `$0` free coding agents and commercial CLIs on beginner 1-sentence prompts, legacy refactors, non-coding office tasks, and empty-directory random apps:

| Coding Agent & Real Task | Without `ap` → **With `ap`** (Speed & Steps) | Code Quality & Self-Correction | Wasted Tokens Avoided |
| :--- | :--- | :---: | :--- |
| **`OpenCode` Free (`$0` `big-pickle`)** · *1-Sentence Prompt* | `430.2s` (`60` calls) → **`182.4s` (`23` calls, 2.36x faster)** | `7/8` *(left `empty-catch`)* → **`8/8` (`0` slop)** | **`-75.1%`** (`1.61M → 402k`) |
| **`Codex` (General Office · No Python)** · *`.docx` + `.xlsx` + `GBK .csv`* | `70.5s` *(binary dump + failed py)* → **`46.5s` (1.52x faster)** | **`5/5` → `5/5`** *(0 binary/GBK crashes via `ap read`)* | **`-54.3%`** (`127k → 58k`) |
| **`Codex CLI` (`gpt-6-astra`)** · *14-File Multi-Module Refactor* | `151.6s` → **`96.6s` (1.57x faster)** | **`7/7` → `7/7`** *(all 5 AST callers + Edge UI synced)* | **`-57.4%`** (`296k → 126k`) |
| **`Codex CLI` (`gpt-6-astra`)** · *From-Scratch Random App* | `345.3s` (`23` calls) → **`244.6s` (`9` calls, -61% steps)** | **`6/6` → `6/6`** *(1-shot Edge CDP check)* | **`-83.3%`** (`1.12M → 186k`) |
| **`Pi CLI` (`deepseek-flash`)** · *Full-Stack Upgrade* | `483.0s` (`81` calls) → **`271.5s` (`70` calls, 1.78x faster)** | **`8/8` → `8/8`** *(`-42.7%` `<thinking>` churn)* | **`-36.7%`** (`3.63M → 2.30M`) |

<details>
<summary><strong>Show all 12 specialized Windows 11 benchmarks (SQL/SPA, PE/ELF, CDP/HTTP, SourceMap, Mutation &amp; Creation)</strong></summary>

<br/>

| Coding Agent & Real Task | Without `ap` → **With `ap`** (Speed & Steps) | Code Quality & Self-Correction | Wasted Tokens Avoided |
| :--- | :--- | :---: | :--- |
| **`Codex` (Data &amp; SPA Audit)** · *2,500-Row 2-Sheet `.xlsx` + `GBK .csv` + JS SPA* | `118.4s` *(5x custom XML/py scripts)* → **`94.3s` (1.26x faster)** | **`5/5` → `5/5`** *(cent-exact SQL join + Edge SPA render)* | **`-35.1%`** (`212k → 138k`) |
| **`Codex` (Full-Stack + SQLite Ops · No Python)** · *`.sqlite` + 3,000-Row `.xlsx` + `.log.gz` + JS Bug* | `112.0s` *(.NET ZIP + 4x custom scripts)* → **`94.3s` (1.19x faster)** | **`6/6` → `6/6`** *(1-shot `.gz` `[FATAL]` + SQLite↔XLSX join + `APPEND`)* | **`-28.7%`** (`235k → 167k`) |
| **`Codex` (Native PE DLL + Live TCP Worker + FS Diff + Webhook)** · *PE32+ Exports/Imports/Hex + Cmdline/TCP + Atomic FS Diff + Callback Capture* | `77.70s` *(120-line custom `struct`/socket/HTTP Python script)* → **`73.23s` (1.06x faster, 1-shot PE analysis)** | **`4/4` → `4/4`** *(1-call `ap read *.dll` SHA-256 + exports/imports; worker process untouched)* | *Zero custom PE/ELF parser needed* |
| **`Codex` (Batch Diagnostics + Async CDP Watch)** · *180KB Minified 3-Offset Slice + 5x HTTP Batch + Live CDP Async Console/Network + Quorum Fix* | `89.12s` (`10` calls, custom `capture-audit.mjs`) → **`83.92s` (`8` calls, -20% steps, 0 custom scripts)** | **`5/5` + `--deep` PASS** *(host browser kept alive; 1-shot `--offset`, `probe http --batch-stdin`, `probe cdp --watch-ms`)* | **`-6.0%`** (`135k → 127k`) |
| **`Codex` (Prod SourceMap + JWT Incident Fix)** · *SourceMap v3 VLQ + 500-Line JSONL JWT + Git Diff Gate* | `106.05s` *(custom VLQ + JWT + mutation scripts)* → **`94.36s` (1.12x faster)** | **`5/5` + `100%` Mutation** *(1-shot `--map-pos` + 5-gate `--deep` w/ `guard diff`)* | *Zero custom VLQ / diff audit scripts* |
| **`Codex` (Desktop App &amp; Live CDP Audit)** · *`.asar` + 180KB Minified JS + PE UTF-16LE + Live CDP + 3-Hop Trace* | `98.88s` *(custom Node/WS/ASAR scripts)* → **`83.43s` (1.19x faster, 0 custom scripts)** | **`5/5` → `5/5`** *(`15` vs `4` unit tests + `--deep` PASS, host browser kept alive)* | **`-17.8%`** (`146k → 120k`) |
| **`Codex` (From-Scratch Full-Stack Security &amp; UI)** · *`EventDesk` (SQLite + Desktop/Mobile UI + XSS + Fuzz)* | `0` custom browser scripts *(replaced hand-rolled `test/browser.mjs` via `probe ui` + `smoke`)* | **Mutation Kill Rate: `62.5%` (`5/8`) → `100.0%` (`8/8`)**, **`5/5` (`0` OWASP / `0` 404 / `0` overflow)** | *6-gate proof receipt cut calls `-30.8%` (`13→9`)* |
| **`Codex` (Zero-Hint 18-Module Fault Hunt)** · *`CommerceCore` Voucher Regression (0 File Hints)* | `123.37s` → **`107.59s` (1.15x faster, 1-shot `atlas locate` + `--deep`)** | **`5/5` + `100%` Mutation** *(verified callers via `atlas impact` + active-file `--deep`)* | **`-7.2%`** (`111k → 103k`) |
| **`Codex` (From-Scratch Creation &amp; Deep Test)** · *`FlashVault` Concurrency &amp; Wallet API* | `7` fused calls via `guard verify --deep` | **Test Mutation Kill Rate: `62.5%` (`5/8`) → `100.0%` (`8/8` killed, `10/10` black-box)** | *Killed all 3 surviving boundary/logic bugs* |
| **`Codex` (False-Green Repo Hardening)** · *`OrderGate` Hidden `.only` + `500` Crash + Off-by-1* | `200.6s` → **`183.2s` (faster w/ 5-gate audit)** | **`6/6` + `100%` Mutation + `100%` Chaos Fuzz** *(caught live `500` crash &amp; `.only`)* | *Fused 5 verification gates into 1 pass* |
| **`Codex CLI` (`gpt-6-astra`)** · *Full-Stack Upgrade* | `333.6s` (`24` calls) → **`294.3s` (`11` calls, -54% steps)** | **`8/8` → `8/8`** | **`-65.4%`** (`1.05M → 365k`) |
| **`Pi CLI` (`deepseek-flash`)** · *From-Scratch Random App* | `1,821.1s` → **`1,499.3s` (322s faster)** | `5/6` *(2x silent `catch {}`)* → **`6/6` (`0` slop)** | *Model ran extra subset-sum fuzzer* |

</details>

---

## Co-Maintain `ap` With Your Own AI

`ap` improves through a **4-Source Recursive Self-Improvement Loop**: (1) survey external community issues &amp; mature OSS tools, (2) measure local execution friction (**100% offline, zero private data**), (3) craft minimal Pure-Rust primitives, and (4) prove real Before-vs-After gains via a reviewer-first PR map:

```bash
# Preview your local zero-PII numeric bottlenecks mapped to ap source files (6 harnesses; safe to inspect first):
ap audit --maintainer
```

- **Want your AI to co-maintain with you?** Grab the ready-to-paste prompt in **[CONTRIBUTING.md](./CONTRIBUTING.md)** (includes privacy-first opt-outs if you prefer not to scan raw local logs + strict anti-misuse guardrails).
- **Submitting a PR?** Use **[.github/PULL_REQUEST_TEMPLATE.md](./.github/PULL_REQUEST_TEMPLATE.md)** — it requires an exact `file:symbol/line` Change Map and Before/After table so maintainers can review and merge in minutes.

---

<details>
<summary><strong>For Systems Engineers: Pure-Rust Architecture, Micro-Benchmarks &amp; R&amp;D Docs</strong></summary>

<br/>

- **Zero-Coupling Single Binary**: 1 native Rust binary backed by 7 isolated crates (`crates/ap-{atlas,splice,probe,sieve,guard,recall,baton}`) with `0` sibling crate dependencies, bundled SQLite FTS5, 10-language AST support (8 compiled Tree-sitter C grammars: Python, TypeScript, JavaScript, Go, Rust, C, C++20, Solidity + native zero-dependency Vyper `.vy`/`.vyi` & Move `.move` AST), domain-gated C/C++, Solidity, Vyper, Move & Solana/Anchor security attack-surface analysis, and `390` total idle frontmatter tokens.
- **Reproduce Micro-Benchmarks**: Run `ap bench` (see [`bench/results.json`](./bench/results.json)).
- **Engineering Docs**:
  - [Co-Maintaining `ap` &amp; 4-Source Recursive Prompt (`CONTRIBUTING.md`)](./CONTRIBUTING.md) | [共同维护指南 (`CONTRIBUTING.zh-CN.md`)](./CONTRIBUTING.zh-CN.md) | [PR Spec (`.github/PULL_REQUEST_TEMPLATE.md`)](./.github/PULL_REQUEST_TEMPLATE.md)
  - [Core R&amp;D Philosophy &amp; Evolution (`docs/HANDBOOK.md`)](./docs/HANDBOOK.md) | [中文研发手册 (`docs/HANDBOOK.zh-CN.md`)](./docs/HANDBOOK.zh-CN.md)
  - [System Architecture (`docs/DESIGN.md`)](./docs/DESIGN.md) | [架构设计 (`docs/DESIGN.zh-CN.md`)](./docs/DESIGN.zh-CN.md)
  - [Workflow Playbook (`docs/PLAYBOOK.md`)](./docs/PLAYBOOK.md) | [实战手册 (`docs/PLAYBOOK.zh-CN.md`)](./docs/PLAYBOOK.zh-CN.md)
  - [Pi Runtime Maintenance (`docs/PI_RUNTIME.md`)](./docs/PI_RUNTIME.md) | [Pi 运行时维护 (`docs/PI_RUNTIME.zh-CN.md`)](./docs/PI_RUNTIME.zh-CN.md)

</details>

## Zero-Token Deterministic Security Scanner (`ap scan`, SARIF 2.1.0 & GitHub Action)

Run millisecond, zero-false-positive defensive static analysis at **0 LLM tokens** and **100% offline** across C/C++, Rust, Go, TypeScript/JavaScript, and Python — scoped to your full repo or strictly to Pull Request diff lines:

```bash
# Scan full workspace or recent Git diff, export OASIS SARIF 2.1.0 & gate CI on High findings:
ap scan . --sarif ap-scan.sarif --fail-on high
ap scan . --diff-ref origin/main...HEAD --sarif pr.sarif --fail-on high
```

- **Open-Source Core (`MIT`, Free)**: 14 CWE-mapped context-guarded security rules (`C-INT-TRUNC`, `C-PREFIX-CMP`, `C-AEAD-RESIDUAL`, `C-UNBOUNDED-COPY`, `RS-CAST-TRUNC`, `RS-FFI-PANIC`, `RS-REDIRECT-LEAK`, `GO-UINT64-SIGNWRAP`, `GO-GRPC-NIL-DEREF`, `GO-NONCT-SECRET`, `GO-P2P-UNBOUNDED-ALLOC`, `TS-LOWS-MALLEABLE`, `TS-URL-PATH-INJECT`, `PY-REDIRECT-LEAK`), `GUARD-REGRESSION` diff detection, 10-language AST attack surface (`ap atlas surface --rules`), native SARIF 2.1.0 export, custom JSON rulepack engine ([`examples/custom-rulepack.example.json`](./examples/custom-rulepack.example.json)), and official SHA-256-verified Composite GitHub Action ([`action.yml`](./action.yml)).
- **EU CRA CI Workflow Template (`--cra-pack`)**: Drop-in offline GitHub Action generating BSI TR-03183-2 CycloneDX 1.6 SBOM+CBOM, ENISA Art. 14 24h/72h templates, `MANIFEST.sha256`, and SARIF artifact upload ([`examples/eu-cra-compliance.yml`](./examples/eu-cra-compliance.yml)).
- **Pro Rulepack (`--rulepack`, Commercial Extension)**: Load extended offline audit rulepacks via `ap scan . --rulepack ./pro-rules.json` with **zero source-code upload** (Creem.io checkout slot supporting international cards & Alipay: see **[docs/SECURITY_SCANNER.md](./docs/SECURITY_SCANNER.md)**).

## Zero-Dep Python Toolkits

- `toolkits/codemode`: BM25 MCP tool-schema compression and a fail-closed exec validator (stdlib only).
- `toolkits/otel`: OpenTelemetry GenAI bridge with redaction and policy-driven path validation (stdlib only).
- `toolkits/offload`: Elastic compute spillover planner with fail-closed air-gap/symlink guard, linear-time secret scrubber, and strict JSON Schema validator (stdlib only).

Run: `python3 -m unittest discover -s toolkits -v`.

## Privacy, Scope & Responsible Use

- **100% Local & Offline Telemetry**: `ap stats` and `ap audit --maintainer` run strictly locally with zero cloud uploads; `ap audit --maintainer` emits anonymized numeric friction counters only (never prompts, code, file paths, or credentials).
- **Responsible Engineering Scope & Anti-Misuse**: `ap` is built exclusively for software engineering, debugging, QA verification, and authorized defensive security/configuration hygiene on systems you own or have permission to test. Do not misuse it for unauthorized access or harmful activity.

## License

[MIT](./LICENSE)
