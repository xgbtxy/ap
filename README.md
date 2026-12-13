<img src="./assets/logo.svg" width="52" alt="ap">

# ap · Improve how coding agents work

**English** · [简体中文](README.zh-CN.md) · [Download v3.0.0](https://github.com/xgbtxy/ap/releases/tag/v3.0.0) · [Replay guide](docs/REPLAY.md) · [Contribute](CONTRIBUTING.md)

**Model builders improve the model. We improve the environment it works in and the steps it takes.**

Two tests failed, one in Rust and one in Python. The summary our agent saw only mentioned Rust. How would a better model find an assertion it never received?

We turned that miss into the first check you can run with ap. Download one executable, go offline and see whether both failures survive.

ap is a local Rust CLI and MCP server. We call this approach **process RSI (recursive self-improvement)**. Turn rework into a replayable example, compare two rules on the same input and reuse the one you can verify. The next counterexample improves both the rule and its tests. You choose which changes to keep. Model weights stay untouched.

## See what reaches the agent

[Windows x64](https://github.com/xgbtxy/ap/releases/download/v3.0.0/ap-x86_64-pc-windows-msvc.zip) · Linux [x64](https://github.com/xgbtxy/ap/releases/download/v3.0.0/ap-x86_64-unknown-linux-musl.tar.gz) / [ARM64](https://github.com/xgbtxy/ap/releases/download/v3.0.0/ap-aarch64-unknown-linux-gnu.tar.gz) · macOS [Apple Silicon](https://github.com/xgbtxy/ap/releases/download/v3.0.0/ap-aarch64-apple-darwin.tar.gz) / [Intel](https://github.com/xgbtxy/ap/releases/download/v3.0.0/ap-x86_64-apple-darwin.tar.gz) · [SHA256SUMS](https://github.com/xgbtxy/ap/releases/download/v3.0.0/SHA256SUMS)

Unpack the archive and run this in its directory. No Rust install, agent configuration or API key required.

```powershell
.\ap.exe demo
```

On Linux or macOS use `./ap demo`. Below, `ap` stands for that executable. From source, run `cargo run --locked --bin ap -- demo`.

| One [67-line synthetic log](mods/tools/cargo-pytest-sieve/fixtures/before.txt) | Bytes | Both test names, location and assertion | Archive |
|---|---:|---|---|
| Input | 2,641 | 4 checks | Original |
| Standard digest | 762 | 4/4 | Byte-for-byte match |
| Cargo / pytest rule | 655 | 4/4 | Byte-for-byte match |

The rule saved another **107 bytes** over the standard digest, including the archive footer. The demo checks evidence such as `src/retry.rs:64:9` and `503 == 200` and exits nonzero if a check fails. It removes temporary archives and records no usage. These numbers describe this fixture only. Model costs and task success are unmeasured.

For a side-by-side report, run `cmd.exe /d /c ".\ap.exe demo --html > report.html"` in Windows PowerShell or `./ap demo --html > report.html` on Linux and macOS. Open the saved file. With Python installed, `ap demo --python` also reproduces a text encoding failure.

## Try a rule on a real command

```sh
ap sieve run --compare builtin:cargo-pytest-sieve -- cargo test
ap sieve run --compare builtin:cargo-pytest-sieve -- python -m pytest -v
ap gain --observed --since-hours 24
```

Pick a test command you already intend to run. `run` executes it once and preserves its exit code. A candidate must be shorter, fit the budget and pass diagnostic checks. Use the ID in the footer with `ap sieve peek ID --lines 40:70` to recover details. The command keeps its normal side effects. Raw output goes to disk, so point `SIEVE_HOME` outside version control for private work.

You can also make a rule fail on purpose. Require the assertion first, then a progress line the rule would drop.

```sh
ap demo --sample | ap sieve pipe --compare builtin:cargo-pytest-sieve --keep "503 == 200"
ap demo --sample | ap sieve pipe --compare builtin:cargo-pytest-sieve --keep "Compiling"
```

Expect `selected` first, then `missing_signal` with the standard digest. `--keep` constrains the candidate. The standard digest may omit the line as well, so inspect the original when needed. `pipe` writes a local archive and usage event and cannot infer the upstream exit code. See [replay and piping](docs/REPLAY.md) for UTF-8 on Windows.

## Choose where to improve the process

| Layer | Where to start | How to check it |
|---|---|---|
| Execution | Run a command with `ap exec`, map code with `ap atlas`, restore edits with snapshots using `ap undo` | [Read a UTF-8 file in Windows PowerShell](docs/REPLAY.md#read-a-utf-8-file-in-windows-powershell) and check both content and exit code |
| Harness × model | Start with `ap mcp --profile core`. Explore [Codex](mods/harnesses/codex/), [Pi](docs/PI_RUNTIME.md), [Antigravity](mods/harnesses/antigravity/), [other harnesses](mods/harnesses/) and [model presets](mods/packs/) | Set `AP_HARNESS` and `AP_MODEL_FAMILY` in your launcher. `ap gain --observed` groups recorded calls by these caller-supplied labels |
| Everyday tools | Write a [tool rule](mods/tools/) for Git, a build or your team's CLI. Exercise positive and negative cases with `ap mod verify` | Use `--compare` and check how often the rule wins and how many extra bytes it saves. Omit the flag to turn it off |

**Want to contribute?** Start with synthetic input, evidence that must survive and a similar case that should stay untouched. Try the [Git rule](mods/tools/git-compact/) from a source checkout. Installation writes to the current directory's `.ap` folder and leaves normal Git commands alone.

```sh
ap mod verify --all
ap mod install mods/tools/git-compact
ap sieve run --compare git-compact -- git status --short --untracked-files=all
```

Only explicitly selected filter and sieve tool rules run in this path. Harness manifests and model presets describe integrations. They do not launch agents or train models. [Share a reproducible failure](https://github.com/xgbtxy/ap/issues/new/choose) without real sessions, private logs or machine details.

## Integration and guides

Use the CLI without initialization. Run `ap doctor --json` and [check the active build](docs/REPLAY.md#check-the-active-build) first. `ap init` can write rules and skills, with separate options for hooks and MCP. Review `ap init --help` before using it.

- [Replay, measurement and rollback](docs/REPLAY.md) · [CLI and MCP playbook](docs/PLAYBOOK.md) · [Historical benchmarks](docs/BENCHMARKS.md)
- [Process RSI and Mod specification](docs/PROCESS_RSI_SPEC.md) · [Architecture](docs/ARCHITECTURE.md) · [Maintainer contract](AGENTS.md) · [Changelog](CHANGELOG.md)
- MCP Registry `io.github.xgbtxy/ap` · [Container](https://github.com/xgbtxy/ap/pkgs/container/ap) `docker run -i --rm ghcr.io/xgbtxy/ap:3.0.0` · [Other installation options](docs/REPLAY.md#other-installation-options)

[MIT licensed](LICENSE). All features above are free to use. The optional commercial Pro Rulepack documented separately is distributed independently.

Community · [LINUX DO](https://linux.do/)
