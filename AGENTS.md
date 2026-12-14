# `agent-primitives` (`ap`) v3.0.0 — Repository Operating Contract

Read **[docs/PROCESS_RSI_SPEC.md](./docs/PROCESS_RSI_SPEC.md)**, **[docs/ARCHITECTURE.md](./docs/ARCHITECTURE.md)**, **[CONTRIBUTING.md](./CONTRIBUTING.md)**, and **[.github/PULL_REQUEST_TEMPLATE.md](./.github/PULL_REQUEST_TEMPLATE.md)** before proposing or modifying code or Mods.

---

## 1. CLI overview

Run `ap --help` for the main commands in `src/main.rs`. Specialist commands are also available directly with `ap <command> --help`.

- **Main commands**
  - `ap demo`: replay a built-in test log offline without configuring an agent
  - `ap init` (alias `install`): write rules, skills and client settings. See [setup effects](docs/PLAYBOOK.md#optional-setup-writes-files) before using it
  - `ap relay`: 0-token cross-agent handoff capsule (`pack`, `show`, `resume --to <antigravity|codex|pi|claude|opencode|clipboard>`)
  - `ap gain` (alias `stats`): inspect recorded comparisons with `--observed` or view usage estimates
  - `ap atlas` (alias `orient`): sub-50ms Tree-sitter structural map, surface, impact & tracer
  - `ap undo`: restore files from agent edit snapshots (works inside or outside Git)
  - `ap exec`: UTF-8 lock, Bash/PowerShell auto-heal, port unlock & log compression
  - `ap mine`: local zero-telemetry Process-RSI friction miner (Top-N wasted-token targets + Mod briefs)
  - `ap mod`: declarative 3-layer Mod manager (`list`, `verify`, `init`, `install`, `check`)
- **Built-in Specialist & Hidden Commands**: `doctor`, `read`, `ls`, `diff`, `query`, `search`, `scan`, `status`, `uninstall`, `usage`, `mcp`, `bench`, `sieve`, `baton`, `recall`, `guard`, `probe` (`win`, `cdp`, `http`, `ws`, `tls`, `tcp`, `listen`, `ports`, `ps`, `ui`, `smoke`, `fuzz`, `mutate`), `pi`, `profile`, `audit`, `digest`, `dashboard`.

---

## 2. Three-Layer Declarative Extension Slots (`mods/`)

Never hardcode harness-specific, tool-specific, or model-specific logic inside the universal core when a declarative Mod suffices:

| Slot | Path | Purpose | Required Manifest Section |
| :--- | :--- | :--- | :--- |
| **Layer 2 · Harness** | `mods/harnesses/<name>/` | External hooks, extensions, MCP wires & `.ap/RELAY.md` bridges that survive CLI updates (`codex`, `antigravity`, `pi`, `claude-code`, `opencode`) | `[mod]` (`kind = "harness"`) + `[harness]` |
| **Layer 3 · Tool** | `mods/tools/<name>/` | CLI/browser/database/office/build noise filters, sieves, wrappers, bridges & MCP adapters | `[mod]` (`kind = "tool"`) + `[tool]` |
| **Layer 3 · Pack** | `mods/packs/<name>/` | Model-family context budgets, strict JSON Schema & reasoning/MCP presets (`gpt-6-3`, `gemini-4`, `deepseek`) | `[mod]` (`kind = "pack"`) + `[pack]` |

---

## 3. Non-Negotiable Engineering Invariants

1. **MSRV `1.80` Compatibility**: `Cargo.toml` pins `rust-version = "1.80"`. Never use Rust `1.82+` APIs such as `Option::is_none_or` (use `.map_or(true, ...)` or `.is_some_and(...)` instead).
2. **Zero Crate Coupling**: All `crates/ap-*` crates (`ap-atlas`, `ap-baton`, `ap-guard`, `ap-probe`, `ap-recall`, `ap-sieve`, `ap-splice`, plus standalone `ap-winjob` and `ap-hook`) MUST maintain **0 sibling `ap-*` dependencies** (enforced by `test_crate_physical_isolation_and_frontmatter_budget`).
3. **Hard Context & Latency Budgets**:
   - `skills/<name>/SKILL.md` YAML frontmatter strictly `< 85` tokens per folder (target `< 65`).
   - `ap-mod` deterministic transforms MUST run at `< 5.0 ms` 40-iteration p95; `filter`/`sieve` tool mods MUST achieve `>= 60.0%` token reduction without stripping negative-control signals (`>= 80.0%` default retention).
4. **Zero AI Slop & Hot-Loop Regex Discipline**: Never compile `Regex::new` inside hot loops (compile once in `OnceLock` or `CompiledTransform::compile`). Zero swallowed errors, zero `clippy -D warnings`.
5. **Privacy & Symlink Safety**: Zero local host paths (`C:\Users\...`, `/home/...`, `D:\...`), emails, IPv4 addresses, or API tokens anywhere in code, fixtures, or docs. Never leave temporary `.ap/` directories inside the repository after tests.
6. **1:1 Bilingual Parity**: Keep English (`*.md`) and Simplified Chinese (`*.zh-CN.md`) specifications and user docs synchronized whenever CLI flags, schemas, or contracts change.

---

## 4. Mandatory Verification Gates Before Every Commit / PR

Run every gate below from the repository root and confirm `0` errors and `0` warnings:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace -- --test-threads=2
cargo run --bin ap -- mod verify --all --json
cargo run --bin ap -- mod check --json
```

If touching `mods/**` or `src/mod_cmd.rs`, `.github/workflows/verify-mod-pr.yml` automatically runs these exact gates and posts the PR scorecard (`<!-- ap-mod-verify-scorecard -->`).
