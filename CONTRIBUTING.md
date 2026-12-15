# Co-Maintaining `ap` (4-Source Recursive Self-Improvement & PR Guide)

**English** · [简体中文](./CONTRIBUTING.zh-CN.md) · [README](./README.md) · [R&D Handbook](./docs/HANDBOOK.md) · [PR Template](./.github/PULL_REQUEST_TEMPLATE.md)

Start with a [Windows task](./docs/DESIGN.md) that required a retry or human intervention. A reproducible counterexample can make a useful contribution on its own.

1. **Find the actual failure.** Check the original report and what existing tools can do. Prefer an installed program or public interface when it already solves the step.
2. **Reproduce it safely.** Use synthetic input. Describe the tool versions, expected result and an independent way to check it. Local audit data is optional.
3. **Make a focused change.** Try a fixture, a Mod or an integration first. Follow [the engineering contract](./AGENTS.md) for shared Rust primitives. Say when to stop applying the change.
4. **Verify the result.** Compare the baseline and candidate on the same task, then test a separate case and a counterexample. Report wrong results and interventions alongside time or output size in the [PR template](./.github/PULL_REQUEST_TEMPLATE.md).

Co-maintainers using any AI coding agent (`Claude Code`, `Codex`, `Cursor`, `Pi`, `Antigravity`, `Grok`, `OpenCode`, `Gemini CLI`) are warmly welcome!

---

## Privacy & Responsible-Use Charter (Read First)

1. **Observe Process Friction Only — Zero Private Content**:
   - Extract strictly **execution mechanics** and **minimal synthetic failure patterns**.
   - **Never** include real project names, private business code, user prompts, local usernames/absolute paths, internal domains, vendor/client names, accounts, cookies, tokens, or secrets in any analysis, code, comment, test, doc, commit, or PR.
2. **If You Are Uncomfortable Scanning Local History Logs**: Totally optional — choose either alternative:
   - **Option A (Zero-PII Numeric Brief)**: Run `ap audit --maintainer` locally yourself first (100% offline Pure-Rust binary, auditable in [`src/audit.rs`](./src/audit.rs) — emits anonymized numeric counters and mapped `ap` source modules ONLY, zero prompts/paths/code), inspect it yourself, and hand only that brief to your AI.
   - **Option B (Skip Local Logs)**: Work purely from external OSS/community research, a single manually sanitized error snippet, or direct source inspection.
3. **Responsible Engineering Scope (No Misuse)**: `ap` is strictly for general software engineering, debugging, automated QA, and authorized defensive security/configuration hygiene. Do **not** submit exploit payloads, unauthorized access tooling, or credential-harvesting features.

---

## Quick Start: Copy-Paste Prompt for Recursive Self-Improvement

> **How to use**: Clone `https://github.com/xgbtxy/ap.git`, open your AI coding agent inside the repo, and paste the prompt below.

```text
As an ap co-maintainer, read docs/DESIGN.md. Pick one real Windows task where an agent needed help or delivered the wrong result. Define an independent check, reuse existing tools and compare one proposed change against the baseline. A new fixture or a better check can be enough. Report the results using .github/PULL_REQUEST_TEMPLATE.md.

[PRIVACY & ANTI-MISUSE REDLINES — STRICT]
1. Process friction ONLY — zero private data:
   - Start with a public report or a synthetic example. Local history is optional.
   - Use local audit data only with the owner's explicit consent. If unavailable, continue with the public case.
   - When sampling raw logs with explicit consent, abstract ONLY minimal synthetic error patterns. NEVER include real project names, business code, prompt text, local usernames/absolute paths, internal hosts, credentials, or tokens in any summary, code, test, doc, commit, or PR.
2. Anti-misuse boundary: Every change must stay strictly within generic software engineering, debugging, QA testing, or authorized defensive configuration auditing. No offensive payloads, unauthorized exploitation, or credential harvesting.

[4-STEP RECURSIVE LOOP]
Step 1 · Find the failure and check available tools
- Trace a Windows task across the relevant apps, files and commands. Check the original report and existing fixes.
- Try a supported tool, interface or Mod first. State which step still needs work.

Step 2 · Reproduce the problem
- Define an independent reference and a plausible wrong result. Preserve the baseline and its tool versions. Use synthetic data.
- If ap needs to change, use the source map below.
  * Shell quoting/UTF-8/path/long-PATH crashes -> `src/exec.rs`, `src/install.rs`
  * Repeated inline `python -c` / `node -e` glue scripts -> `src/read.rs`, `src/query.rs`, `crates/ap-probe/src/`
  * Redundant file re-reads / manual `head`/`tail`/`sed` -> `src/read.rs`, `crates/ap-atlas/src/`, `crates/ap-splice/src/`
  * Edit/patch target mismatches -> `crates/ap-splice/src/lib.rs`
  * >8 KB noisy output spills -> `crates/ap-sieve/src/lib.rs`
  * Slow recursive `grep`/`find` or timeouts -> `src/search.rs`, `src/exec.rs`
  * Retry doom-loops / compaction amnesia -> `crates/ap-guard/src/`, `crates/ap-baton/src/`
  * Pi / reasoning-model KV-cache drops or tool churn -> `src/pi_patch.rs`, `src/install.rs`

Step 3 · Reuse a tool or Mod first. Follow AGENTS.md when a shared Rust primitive is needed.
- Zero external runtime prerequisites; avoid new Cargo dependencies unless strictly justified.
- Preserve 0 sibling dependencies across all crates under `crates/ap-*`.
- Use `OnceLock` for regexes (never `Regex::new` inside hot loops); enforce rules in deterministic code.
- Update `src/mcp.rs` (incl. `outputSchema`) if CLI flags/commands change, keep EN & zh-CN docs aligned, and preserve the `skills/*/SKILL.md` frontmatter token budget.

Step 4 · Check the deliverable on a new task and reject a counterexample. Record any human intervention and when to retire the method.
- Add sanitized synthetic unit/integration tests (`example.com` / temp dirs).
- Run a realistic sanitized practical test comparing **Before vs After** (latency, step count, error rate, output bytes, or cache/token savings).
- Pass ALL local gates before proposing a commit/PR:
  1) `cargo fmt --all -- --check`
  2) `cargo clippy --workspace --all-targets -- -D warnings`
  3) `cargo test --workspace`
  4) Line-by-line `git diff` review confirming 0 private leaks and 0 hardcoded host paths.

[REVIEWER-FIRST PR SPECIFICATION — MANDATORY]
Format your final output strictly following `.github/PULL_REQUEST_TEMPLATE.md` so maintainers can verify and merge rapidly without reading the whole repo:
1. 1-sentence Summary (`What & Why`);
2. Research & Evidence Sources (external survey + anonymized log stats + minimal repro);
3. Exact Change Map (`file :: symbol (lines)` | Before | After | Why) + Architecture Parity checklist;
4. Practical Before-vs-After benchmark table + CI gate results;
5. Cross-OS risks, rejected alternatives, and clean rollback path;
6. Line-by-line privacy & anti-misuse self-audit (+ 1 suggested next focus for the next recursive cycle).
```

---

## Maintainer Rapid-Review Workflow

Because [`.github/PULL_REQUEST_TEMPLATE.md`](./.github/PULL_REQUEST_TEMPLATE.md) enforces an **Exact Change Map (`file:symbol/line`)** and a **Before-vs-After empirical table**, reviewers can evaluate PRs in 4 quick checks:
1. Check Sections 1 & 3 to confirm tight blast radius and zero coupling across `crates/ap-*`.
2. Check Section 4 to verify real practical improvement (not just mock tests) and green Ubuntu/macOS/Windows CI.
3. Spot-check the listed `file:line` spans and Section 5 rollback/guard boundaries.
4. Confirm Section 6 privacy & anti-misuse self-audit before merging.

---

## Source Map for Human Maintainers

| Source Path | Responsibility |
| :--- | :--- |
| [`src/read.rs`](./src/read.rs) · [`src/binary.rs`](./src/binary.rs) · [`src/inspect.rs`](./src/inspect.rs) | Universal reader (Office/PDF/SQLite/AST symbols/archives/PE/ELF/Java/.NET/Protobuf/JS routes/JWT/redacted secrets) |
| [`src/search.rs`](./src/search.rs) · [`src/query.rs`](./src/query.rs) | Multi-core regex/archive search & zero-dependency SQL over SQLite/Excel/CSV/JSON |
| [`src/exec.rs`](./src/exec.rs) · [`src/win_job.rs`](./src/win_job.rs) | Cross-platform shell auto-healer, UTF-8 lock, fast `grep` rewrite & Win32 Job Object orphan cleanup |
| [`src/audit.rs`](./src/audit.rs) · [`src/stats.rs`](./src/stats.rs) | 100% offline zero-PII friction auditor (`ap audit --maintainer`) & local efficiency ledger |
| [`src/mcp.rs`](./src/mcp.rs) · [`src/install.rs`](./src/install.rs) · [`src/pi_patch.rs`](./src/pi_patch.rs) | MCP server, client setup and Pi runtime integration. Check the current tool list with `ap mcp --profile core --list-tools --json` |
| [`crates/ap-atlas`](./crates/ap-atlas) · [`ap-splice`](./crates/ap-splice) · [`ap-probe`](./crates/ap-probe) · [`ap-sieve`](./crates/ap-sieve) · [`ap-guard`](./crates/ap-guard) · [`ap-recall`](./crates/ap-recall) · [`ap-baton`](./crates/ap-baton) | Seven core crates (structural map / AST editing / HTTP·WS·UI·runtime probes / FTS5 log sieve / anti-slop guard / micro-recall / compaction baton) |

---

## Developer Certificate of Origin (DCO) & Community Standards

All contributors are expected to follow our [Code of Conduct](./CODE_OF_CONDUCT.md) and certify the [Developer Certificate of Origin (DCO 1.1)](https://developercertificate.org/) by signing off commits with `-s` / `--signoff`:

```bash
git commit -s -m "feat(scope): concise summary"
```

This adds a `Signed-off-by: Your Name <you@example.com>` trailer certifying that you have the right to submit the contribution under the repository's `MIT` license.

For security issues, never open a public issue or PR — follow our Coordinated Vulnerability Disclosure process in [SECURITY.md](./SECURITY.md).

