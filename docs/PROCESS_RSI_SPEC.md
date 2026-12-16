# Process-RSI Technical Specification (`ap` v3.1.0)

[Replay and live filter selection](REPLAY.md)

The [test evidence preview](CHECK.md) introduces `ap check`, `ap check last` and the read-only `last=true` option on `ap_verify`.

[PowerShell JSON file verification](COMPAT.md) documents `ap compat` and the optional `compat` mode of `ap_exec`.

[English](./PROCESS_RSI_SPEC.md) · [简体中文](./PROCESS_RSI_SPEC.zh-CN.md) · [Architecture](./ARCHITECTURE.md) · [Benchmarks](./BENCHMARKS.md) · [AGENTS.md](../AGENTS.md)

This specification defines the machine-verifiable contracts for `ap relay`, `ap gain`, `ap mine`, the declarative 3-layer Mod engine (`src/mod_cmd.rs`), and the automated PR Judge (`.github/workflows/verify-mod-pr.yml`).

---

## 1. Zero-Token Cross-Agent Handoff (`ap relay`)

Implemented in `src/relay.rs`. Generates a deterministic, path-safe handoff capsule inside `<dir>/.ap/` so a user or orchestrator can switch coding agents in ~1 second without burning LLM summarization tokens.

### 1.1 CLI Contract
```bash
ap relay pack [--out .ap/RELAY.md | --watch FILE] [--dir .] [--json]
ap relay show [--dir .] [--json]
ap relay resume --to <antigravity|codex|pi|claude|opencode|clipboard> [--watch FILE] [--dir .] [--json]
```

Optional `--watch FILE` uses the default handoff location. Pack hashes one workspace-relative path and its file bytes (regular file, up to 16 MiB) with BLAKE3. The result appears in `watch_fingerprint` and the second Markdown line. The caller supplies the path again on resume. Omission, unreadable input or a mismatch returns exit 1 before rendering or copying a snippet. `watch_verified: true` covers only that file. Unwatched handoffs retain their existing flow.

- **Path Safety (`validate_safe_path`)**: Rejects empty paths, parent traversal (`..`), and any symlink along the path or target directories.
- **Character Cap (`RELAY_MD_MAX_CHARS = 1500`)**: `render_relay_markdown` enforces a strict `1500`-character ceiling via `enforce_char_cap` (appending `\n...[truncated]` if exceeded).

### 1.2 Capsule Artifacts (`.ap/RELAY.md` & `.ap/relay.json`)
`ap relay pack` writes both `.ap/RELAY.md` (`<= 1,500` chars) and `.ap/relay.json` (`RelayPayload`, `schema_version: 1`):
- **Git state**: `is_git`, `git_branch`, `git_head` (10-char short SHA), `changed_files` (up to 10 entries from `git status --porcelain`).
- **AST hotspots**: Up to 6 top-ranked files (`ast_hotspots` with `path`, `dirty`, and up to 3 `symbols`) via `ap_atlas::scan_workspace`.
- **Baton memory**: Reads `.baton/state.json` (`goal`, `next_step`, last 3 `facts`, last 3 `deadends`) and `.baton/graph.json` (last 3 `claims` or `evidence` summaries), skipping symlinks.
- **Stats snapshot**: Reads `stats.jsonl` (capped at `4 MiB` / `100,000` events) for `total_calls`, `error_count`, `windows_heals`.
- **Inferred `verify_cmd`** (priority order): `Cargo.toml` -> `cargo test`, `pyproject.toml`/`pytest.ini` -> `pytest`, `package.json` -> `npm test`, `go.mod` -> `go test ./...`, `Makefile` -> `make test`, else `git status -s` (git) or `ap atlas .` (non-git).

### 1.3 Six `RelayTarget` Renderers (`ap relay resume --to <target>`)
| Target | Output Wrapper |
| :--- | :--- |
| `antigravity` | `[Antigravity Relay Handoff]\n{md}\n\nNext: Resume from Goal/Verify above using \`ap splice\` / \`ap sieve\`.` |
| `codex` | `<INSTRUCTIONS>\n# Codex Session Handoff\n{md}\n</INSTRUCTIONS>` |
| `pi` | `## Pi Session Relay\n{md}\n\nTip: Run the Verify command above before final report.` |
| `claude` | `<handoff source="ap-relay">\n{md}\n</handoff>` |
| `opencode` | `# OpenCode Context Relay\n{md}` |
| `clipboard` | Raw `{md}` |

---

## 2. Unified Cross-Agent ROI Scorecard (`ap gain` / `ap stats`)

Implemented in `src/stats.rs`.

```bash
ap gain [--json] [--reset] [--since-hours <N>] [--home <DIR>]
```

Combines local `stats.jsonl` savings (tail-bounded at `32 MiB` / `250,000` events) with `compute_cross_harness_gain` (`harnesses_detected`, `prompt_cache_hit_pct`, `cache_savings_usd`, `total_tokens`, `turns_with_usage`, `kv_cache_cold_drops`, `prevented_derailments`, plus per-event `64 KiB`-capped `context_tokens_saved`, `context_usd_saved`, and `context_raw_bytes` so disk scans never inflate USD estimates). Runs 100% locally with zero network calls.

---

### 2.1 Same-input comparisons

`ap sieve run|pipe --compare NAME [--keep TEXT]...` records one sieve event per call. A successful archive adds optional `baseline_bytes` for the standard digest on this input. The candidate is returned as `mod:NAME` only if the body passes checks and the complete result including the footer is strictly shorter. Ordinary and historical records need no such field. Comparison metrics contain neither raw text nor match literals.

`ap gain --observed --json` groups by caller-supplied harness, model family and command. `compared` counts sieve events with a baseline, `selected` counts accepted candidates within them and `bytes_avoided` sums the decrease from each corresponding standard digest. These metrics do not estimate billing. See [decisions and rollback](REPLAY.md#compare-two-digests-on-a-single-run).

Separate from `rows`, `mcp` groups `calls`, `failed`, `previews`, `elapsed_ms` and `returned_bytes` by known top-level tool, harness and model family. Only persisted MCP events with an explicit outcome contribute. `previews` counts successful direct `ap_edit` previews within `calls`. [Replay an edit](REPLAY.md#preview-an-edit-and-hand-it-off).

In v3.1.0 `timings` is an overlapping view of recorded `exec`, sieve operations and known top-level MCP tools with both `ms` and `ok`. Groups use explicit origin labels and the command or tool name. Zero milliseconds is valid. Percentiles use nearest rank. `nonzero` counts negative outcomes and `slow_nonzero` is their intersection with `slow` (duration at least `slow_ms`, currently 30000). Historical placeholders can supply time without supplying bytes.

Measured sieve digests add `sieve_timing.action` (`run` or `pipe`). Only `run` records `capture_ms`. `breakdown` includes only paired samples with capture no greater than elapsed. Each adds its elapsed minus capture to `processing_ms`, excluding the journal write and final printing. Missing phase data stays absent. [Check a run](REPLAY.md#where-did-the-time-go).

## 3. Local Process-RSI Friction Miner (`ap mine`)

Implemented in `src/mine.rs`.

```bash
ap mine [--home <DIR>] [--top 5] [--max-sessions 50] [--format md|json] [--json]
```

- **Bounds**: Scans up to `max_sessions` per detected harness via `audit_home_ex` and up to the newest `16 MiB` (`MAX_MINE_STATS_BYTES`) / `200,000` events (`MAX_MINE_STATS_EVENTS`) of `stats.jsonl`.
- **Privacy Guarantee**: Emits strictly anonymized aggregate counts (`Counters` and sanitized `stat-<kind>` slugs `^[a-z0-9_-]{1,32}$`). Zero prompts, file paths, raw commands, or secrets are emitted.
- **Scored Friction Candidates**: Ranks 7 canonical audit buckets (`unfiltered-cli-output`, `blind-file-reread`, `broad-shell-search`, `inline-probe-script`, `fragile-patch-edit`, `unbounded-retry-loop`, `hanging-shell-command`) alongside noisy `stat-<kind>` buckets (scoring errors, heals, and excess output above `8 KiB/call` so healthy high-volume calls are excluded) by `friction_score`, emitting ready-to-run `ap mod init tool <name>` commands and an `agent_brief`.

---

## 4. Declarative Mod Engine (`ap mod`) & `ap-mod.toml` v1 Schema

Implemented in `src/mod_cmd.rs`.

### 4.1 CLI Subcommands
```bash
ap mod list [--dir <PATH>] [--json]
ap mod verify [<DIR>] [--all] [--dir <PATH>] [--json]
ap mod init <harness|tool|pack> <slug> [--category <CAT>] [--dir <PATH>] [--json]
ap mod install <SRC_DIR> [--dir <DEST>] [--json]   # installs verified Mod into .ap/mods/<slot>/<name>
ap mod check [--dir <PATH>] [--json]               # validates health, duplicates, symlinks & contracts
```

### 4.2 `ap-mod.toml` Schema (`schema_version = 1`)
Allowed top-level tables: root (`schema_version` only), `[mod]`, plus exactly one slot table matching `mod.kind` (`[harness]` | `[tool]` | `[pack]`), optional `[transform]`, and optional `[verify]`. Unknown sections or keys are rejected.

- **`[mod]` (Required)**:
  - `name` *(required, string)*: Slug matching `^[a-z0-9][a-z0-9_-]{0,63}$`.
  - `version` *(required, string)*: Semver `MAJOR.MINOR.PATCH`.
  - `kind` *(required, string)*: `"harness"` | `"tool"` | `"pack"`.
  - `summary` *(required, non-empty string)*.
  - `schema_version` *(optional, int)*: Must be `1` (defaults to root `schema_version` or `1`).
  - `license` *(optional, non-empty string)*, `authors` *(optional, string[])*, `tags` *(optional, string[])*, `min_ap_version` *(optional, semver string)*.
- **`[harness]` (Required when `kind = "harness"`, forbids `[tool]`/`[pack]`)**:
  - `target` *(required, slug)*, `upstream_compat` *(required, non-empty string)*, `config_paths` *(required, non-empty relative path[])*, `relay_wire` *(required, relative path)*.
  - Optional: `cli_bin`, `hook_wire` *(relative path)*, `extension_wire` *(relative path)*, `mcp_wire`, `patch_check`, `hook_events` *(string[])*, `capabilities` *(string[])*.
  - All relative contract paths (`config_paths`, `relay_wire`, `hook_wire`, `extension_wire`) reject empty strings, `..`, leading `/` or `\`, and Windows drive prefixes.
- **`[tool]` (Required when `kind = "tool"`, forbids `[harness]`/`[pack]`)**:
  - `category` *(required)*: One of **10 categories**: `cli`, `browser`, `database`, `gui`, `debugger`, `office`, `build`, `cloud`, `mcp`, `custom`.
  - `mode` *(optional, default `"filter"`)*: One of **5 modes**: `filter`, `sieve`, `wrapper`, `bridge`, `mcp`. (Modes `wrapper`, `bridge`, `mcp` require non-empty `entrypoint` or `mcp_tool`.)
  - `target_commands` *(required, non-empty string[])*.
  - Optional: `entrypoint`, `mcp_tool`, `preserve_signals` *(string[])*.
- **`[pack]` (Required when `kind = "pack"`, forbids `[harness]`/`[tool]`)**:
  - `model_family` *(required, non-empty string)*, `context_budget_tokens` *(required, int `>= 1024`)*.
  - Optional: `strict_json_schema` *(bool, default `true`)*, `mcp_profile` *(`full` | `core` | `scoped` | `audit` | `deferred`)*, `verify_gates` *(string[])*, `reasoning_preset` *(string)*.
- **`[transform]` (Optional)**:
  - `drop_line_regexes` *(string[])*, `keep_line_regexes` *(string[])*, `collapse_repeats` *(bool, default `false`)*, `max_lines` *(int `>= 1`)*, `json_keep_keys` *(string[])*.
- **`[verify]` (Optional)**:
  - `min_token_reduction_pct` *(float `0.0..=99.9`)*: Required `>= 60.0` for `tool.mode = "filter" | "sieve"`; defaults to `60.0` when `filter`/`sieve` or `[transform]` has rules, else `0.0`.
  - `max_p95_ms` *(float in `(0.0, 5.0]`)*: Defaults to `5.0`.
  - `min_negative_retention_pct` *(float `50.0..=100.0`)*: Defaults to `80.0`.
  - `must_contain` *(string[])*: Required literal substrings in transformed output.

---

## 5. Deterministic Transform Pipeline (`CompiledTransform::apply`)

All regexes compile once in `CompiledTransform::compile`. `apply(input)` executes 5 deterministic stages:
1. **Line-Ending Normalization**: Replaces `\r\n` with `\n`.
2. **Optional JSON/JSONL Key Pruning (`json_keep_keys`)**: If `json_keep_keys` is non-empty and input parses as a JSON object/array OR as `>= 2` non-empty `{...}` JSONL lines, recursively removes `null` values and keeps only keys in `json_keep_keys` (pretty-printed for JSON, compact single-line per record for JSONL). Non-JSON text passes through unchanged.
3. **Line Filtering (`drop_line_regexes` / `keep_line_regexes`)**:
   - A line matching any `keep_line_regexes` is always preserved (overrides `drop_line_regexes`).
   - If `drop_line_regexes` is non-empty, matching non-kept lines are dropped.
   - If `drop_line_regexes` is empty and `keep_line_regexes` is non-empty, only kept lines remain.
4. **Repeat Collapsing (`collapse_repeats = true`)**: Collapses consecutive identical non-empty lines into `<line> (x<count>)`, collapses consecutive blank lines into one blank line, and trims trailing blank lines.
5. **Line Cap (`max_lines`)**: If `lines.len() > limit`: when `limit >= 4`, keeps `head = limit - tail - 1` and `tail = limit / 3` separated by `... [truncated <omitted> lines by ap-mod max_lines=<limit>] ...`; when `limit < 4`, truncates to `limit`. Emits trailing `\n` when non-empty.

---

## 6. Verification Gates, Negative Control & Privacy Regex Contract

`ap mod verify` runs the following deterministic gates on every Mod:
1. **No-Symlink & Bounded Tree Walk**: Rejects symlinks at root, `ap-mod.toml`, `mods/`, or any nested file/dir (`discover_mod_dirs` bounded to depth 3; `validate_safe_user_path` rejects `..` and NUL bytes).
2. **Privacy Regex Scanner (`scan_mod_files_for_privacy`)**: Decodes UTF-8 and UTF-16LE/BE across every file in the Mod directory against 8 static regexes (reporting up to 10 violations per Mod):
   - `hardcoded_windows_user_path`: `(?i)\b[cd]:[\\/](?:users|documents and settings)[\\/][a-z0-9._-]+`
   - `hardcoded_local_d_drive_path`: `(?i)(?:^|[\s\x22'=:(])d:[\\/][a-z0-9._-]+`
   - `hardcoded_unix_home_path`: `(?i)(?:^|[\s\x22'=:(])/(?:users|home)/[a-z0-9._-]+`
   - `hardcoded_wsl_user_path`: `(?i)/mnt/[cd]/users/[a-z0-9._-]+`
   - `email_address`: `(?i)\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,12}\b`
   - `ipv4_address`: `\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b`
   - `private_key_header`: `BEGIN\s+(?:[A-Z0-9]+\s+)?PRIVATE\s+KEY`
   - `api_secret_token`: `\b(?:gh[opusr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|AIzaSy[0-9A-Za-z_-]{33}|xox[baprs]-[0-9A-Za-z-]{20,}|sk-(?:proj-|live-)?[A-Za-z0-9_-]{20,})\b`
3. **Fixture Verification (`fixtures/before.<ext>`, `fixtures/after.<ext>`)**:
   - Required whenever `tool.mode` is `filter`/`sieve` or `[transform]` has rules.
   - `normalize_fixture_text(actual) == normalize_fixture_text(expected_after)` (strips `\r\n` and trailing `\n`).
   - Verifies all `verify.must_contain` and `tool.preserve_signals` strings appear in transformed output.
   - Token estimator: `est_tokens(s) = if s.is_empty() { 0 } else { s.len().div_ceil(4).max(1) }`. Enforces `token_reduction_pct >= verify.min_token_reduction_pct` (floor `60.0%` for `filter`/`sieve`).
4. **Latency Benchmark (`VERIFY_BENCH_ITERS = 40`)**: Runs 1 untimed warmup plus 40 measured runs of `compiled.apply(&before_raw)`, selects 95th percentile index `((40 * 95).div_ceil(100)).saturating_sub(1)`, rounds to 0.001 ms, and enforces `p95_ms < verify.max_p95_ms` (`<= 5.0 ms`).
5. **Honest Negative Control (`fixtures/negative_control.<ext>`)**: When present, applies `compiled.apply` to `negative_control` and enforces non-empty output and `retention >= verify.min_negative_retention_pct` (default `80.0%`, valid `50.0..=100.0`).

---

## 7. Upstream Harness Attachment Surfaces (`mods/harnesses/`)

| Harness Mod | Upstream Compat | Config & Extension Surfaces | Hook / Patch Contract |
| :--- | :--- | :--- | :--- |
| **`codex`** (`openai/codex`) | `openai/codex >=0.1.0` | `.codex/hooks.json`, `.codex/AGENTS.md`, `.agents/skills`, `ap mcp --profile core` | `SessionStart`, `PreToolUse`, `PostToolUse`; empty-cwd timeout guard, `gpt-6.3` probe, relay bridge |
| **`antigravity`** | `antigravity >=2.39.0` | `.gemini/config/hooks.json`, `.gemini/config/GEMINI.md`, `.agents/skills`, `ap mcp --profile core` | `SessionStart`, `PreToolUse`, `PostToolUse`, `Stop`; `<5ms` hook shield, `>150K` raster guard |
| **`pi`** (`pi-coding-agent`) | `pi-coding-agent >=1.5.0` | `.pi/agent/AGENTS.md`, `.pi/agent/extensions/ap-accelerator.ts`, `.agents/skills`, `ap mcp --profile scoped` | `before_agent_start`, `tool_call`, `tool_result`; `patch_check = "ap pi status --json"` |
| **`claude-code`** | `claude-code >=1.0.0` | `.claude/settings.json`, `.claude/CLAUDE.md`, `.claude/skills`, `ap mcp --profile scoped` | `PreToolUse`, `PostToolUse`, `Stop`; cache-pinned scoped MCP, undo snapshots |
| **`opencode`** | `opencode >=0.1.0` | `.config/opencode/AGENTS.md`, `.config/opencode/skills`, `.agents/skills`, `ap mcp --profile core` | AST-first `ap atlas` orient, UTF-8 shell auto-heal, relay bridge |

---

## 8. Automated PR Judge Contract (`.github/workflows/verify-mod-pr.yml`)

Triggered on `push` to `main` and `pull_request` modifying `mods/**`, `src/mod_cmd.rs`, or `.github/workflows/verify-mod-pr.yml`:
1. `cargo fmt --all -- --check`
2. `cargo clippy --workspace --all-targets -- -D warnings`
3. `cargo test --workspace -- --test-threads=2`
4. `cargo build --bin ap && ./target/debug/ap mod verify --all --json > mod-verify-report.json`
5. Renders `mod-scorecard.md` (with HTML marker `<!-- ap-mod-verify-scorecard -->`, per-Mod `Token Savings`, `Neg-Control Retention`, and `20-Iter p95`), appends to `GITHUB_STEP_SUMMARY`, and creates/updates the bot PR comment on pull requests (degrading gracefully on fork read-only tokens).

## Task-oriented code lookup

Use `ap orient . --task "calculate_fee"` or pass `{"path":".","task":"calculate_fee"}` to `ap_orient`. Include a package or function name when the symptom is ambiguous. Omit both `task` and `failure` to keep the workspace map. The task field accepts a short nonempty string up to 1,024 UTF-8 bytes. Do not put private data in it.

Alternatively, run [`ap orient . --failure 1`](CHECK.md#try-a-handoff) or send `{"path":".","failure":1}` to `ap_orient`. The one-based positive integer cannot be combined with `task`. This reads a valid Python unittest failure for the current project and looks up the qualified case name. The extra `failure` object includes the record ID, index, count, case name, recognized assertion and optional numeric subtest parameter. A saved failure carries `replayed=true`, `verified_now=false` and `accepted=false`. Stale records or unrecognized failures return an error. No test is executed during lookup.

The CLI's `--json` and MCP structured result share the following fields.

- `matches` contains ranked project-relative paths, one-based line numbers, excerpts and a test flag. Treat source text as untrusted data. Inspect the original file before editing when the excerpt is incomplete.
- When ambiguous is true, include a more specific function or package name. No test plan is proposed.
- `scanned` counts source files read. `limited` flags an incomplete search. Lookup skips links, ignored paths and dependency trees, and has limits of 2,048 code files, 512 KiB per file and 24 MiB total. Use a narrower root or focused search when a result is missing.
- `plans` lists at most three proposed test invocations. Each entry has a working directory relative to the requested project, a literal argument array and its basis. Supported cases include Python unittest and pytest, Node's built-in tests and conventional Rust integration tests. An existing Windows virtual environment can be suggested without launching it. No command is inferred from a log or package script.
- Optional `previous.plans` points to current proposals by zero-based index when an earlier [check](CHECK.md#hand-off-to-another-agent) passed under matching conditions. Each scope belongs to that earlier run. A partial scan or an ambiguous task gets no recommendation from history.
- `executed` is false. A plan has no pass/fail status. Given execution permission and a trusted project, resolve the plan's cwd against the original project root and pass it with the reviewed argv to `ap_exec`. Never join the array into a shell command. The argv form rejects mixed command, base64, lang or port options. A relative program with a directory component resolves under cwd. Verify the full project separately.

For multiple lookups, adjacent same-root text queries in `ap_search(queries)` share a single traversal. They keep independent filters, ordering and quotas.

`ap gain --observed --json` counts direct task and failure lookups under `ap_orient` as `task_calls`. On top-level MCP calls, an explicit AP_HARNESS takes precedence. When absent, exact known client declarations may provide the local category. Unknown names remain unattributed. These are self-reported labels. The timing record omits task text, source excerpts and raw client names. Existing logs do not acquire a label retroactively.
