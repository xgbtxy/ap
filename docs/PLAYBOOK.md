# Connect ap to a coding agent

[English](./PLAYBOOK.md) · [简体中文](./PLAYBOOK.zh-CN.md) · [Home](../README.md) · [Replay guide](./REPLAY.md) · [Architecture](./ARCHITECTURE.md)

**ap (Agent Primitives) is a local CLI and MCP server.** An agent can call it to find callers, read documents or inspect a failed test. Start with the [v3.1.0 archive for your platform](https://github.com/xgbtxy/ap/releases/tag/v3.1.0) and check `SHA256SUMS`. The CLI and MCP server use the same executable.

## 1. Try a task before changing any settings

In the unpacked directory, run `.\ap.exe demo` in PowerShell or `./ap demo` on macOS or Linux. Look for both the Rust error about the backoff limit and the Python assertion `503 == 200`. This uses a built-in sample. It does not start an agent or run your project's tests.

### Use the terminal

If the agent can already run terminal commands, give it the executable path. No `ap init` step is required. The examples below use `ap` on PATH. In a Rust project with Cargo installed, ask the agent to run this once.

```sh
ap sieve run --compare builtin:cargo-pytest-sieve -- cargo test
```

A failing test still produces a nonzero exit code. Look for a test name, the error and the archive ID. For a diagnostic marked `L110`, use `ap sieve peek ID --lines 103:118` with the returned ID. Adjust the range for your log. `L110` refers to the original log, not a source file. A short log can pass through unchanged. The command runs real tests and stores their output locally. Keep `SIEVE_HOME` outside version control.

### Send arguments and input separately

Before using this example, check that `ap_exec` lists both `argv` and `stdin` in its input schema.

Suppose a script needs an empty argument, a label with quotes, and two lines of input. Send the following arguments to `ap_exec` on a machine with Python 3.

```json
{
  "argv": ["python", "-c", "import sys; print(repr(sys.argv[1:]), sys.stdin.buffer.read().hex())", "", "a \"b\""],
  "stdin": "A\n\nB"
}
```

Expect `['', 'a "b"'] 410a0a42` in `structuredContent.output`. The program receives the argument strings directly and the UTF-8 data has no added newline. Use a native executable, without shell operators. You may also pass `cwd`, `timeout` and `scrub`. Keep `command`, `base64`, `lang` and `free_port` out of this call.

Check `isError`, `structuredContent.exit_code` and `timed_out`. A program that exits 124 has `timed_out=false`. An ap deadline has `timed_out=true`. Missing status means the run was unconfirmed. Large output may be summarized or stored locally. Verify the actual deliverable separately.

For a terminal pipeline, `ap exec --stdin -- python report.py` forwards the incoming bytes to the program. Without `--stdin`, direct programs still get EOF. `--run-stdin` reads the command or script itself. If the outer shell has already changed the arguments or bytes, ap cannot reconstruct them.

### Hand off a working Windows Python to the next client

If a working interpreter is already known, pass its full path in `argv`. For a normal script, `--lang py` also accepts a Windows PATH with just `python3.exe`. Neither route runs a startup check.

If several installations disagree, try this in PowerShell on a machine with Python 3.

```powershell
"print(6 * 7)" | ap exec --lang py-auto --run-stdin --json
```

In another project, send this to `ap_exec` from Codex, Antigravity or Pi + DeepSeek using the same ap home and interpreter environment.

```json
{"lang":"py-auto","command":"print('second task', 7 * 8)"}
```

Check `output` for `42` then `second task 56`. A cold run reports `interpreter.source=probe`. With `stored=true` and unchanged conditions, the next process should report `source=recall` and `probes=0`. The second task still runs. Inspect its own exit code and artifacts.

* On Windows, `py-auto` tries the first local absolute PATH match for each of `python.exe` and `python3.exe` in directory order, skipping WindowsApps. An active `VIRTUAL_ENV` or `CONDA_PREFIX` confines the search to that environment. It never installs Python or activates a project folder.
* Startup checks use fixed UTF-8 input with isolated Python. Together they get up to ten seconds within the command deadline. Only the selected interpreter receives your script, once. This checks Python 3 stdin, not project dependencies. A startup timeout returns 124. Missing or incompatible candidates return 127.
* Once the script succeeds, a separate local recall file, `python-stdin.sqlite3` under `AP_HOME` (default `~/.agent-primitives`), can keep one choice for an hour. Its evidence contains a method name, a fingerprint and a timestamp. Executable bytes, nearby `pyvenv.cfg` and relevant environment values contribute to the fingerprint. The rule stores no script, output or paths. A failed run requests revalidation next time. If storage is unavailable, rely on the receipt. Use `py` or an explicit executable to skip recall.

### Pick a Python that has the imports for this job

On Windows two environments may both run Python 3, but only one has the spreadsheet library. With a version that lists `--py-modules` in `ap exec --help`, try this from PowerShell in an empty working directory.

```powershell
"from openpyxl import Workbook; print(Workbook().active.title)" | ap exec --lang py-auto --py-modules openpyxl --run-stdin --json
```

Before using MCP, confirm `py_modules` appears in the server's `ap_exec` input schema. An older server may ignore unknown fields.

```json
{"lang":"py-auto","py_modules":"openpyxl","command":"from openpyxl import Workbook; print(Workbook().active.title)"}
```

* Pass one to eight top-level import names, e.g. `openpyxl,xlsxwriter`. Use ASCII identifiers of at most 64 characters each. All must be discoverable in one interpreter. A missing match stops before the user script with status 127. Malformed lists return 2. No installation or script retry occurs.
* This option considers up to four local PATH candidates in order, including repeated executable names in different directories. Active environment restrictions still apply. The check uses isolated Python without site startup, the standard library and the conventional Windows `Lib/site-packages` directory. It checks discoverability without importing the requested package. It skips project imports, user site, `PYTHONPATH` and paths injected by startup hooks.
* The actual script runs with `-I -X utf8` and normal environment site startup. Relative file operations still use `cwd`. For local imports, custom startup paths, version pins or a known executable, use explicit `argv`. A discoverable package can still fail to import. Verify the actual file or test result.
* Check `interpreter.candidate` (one-based), `modules_checked` and `probes`. A successful choice uses a separate one-hour rule in the same vault. The rule stores a digest of the conditions including sorted import names. A hit still checks that candidate once because a package can disappear while Python stays unchanged. If the check fails, ap tries remaining candidates before sending any business code.

## Connect one MCP client

[Codex](#codex) · [Antigravity](#antigravity) · [Pi + DeepSeek](#pi--deepseek) · [DeepSeek Harness](#deepseek-harness)

Run only the block for your client. It writes user settings. Check for an existing server named `ap` before adding one to avoid overwriting it. If the client cannot find `ap`, replace the `ap` after `--` with the quoted full path to the executable. Start a new session in your project and adapt the filenames.

### Codex

Check that [Codex CLI](https://developers.openai.com/codex/mcp/) has no user entry called `ap`, then add the server and check the list. If needed, replace `ap` after `--` with its full path.

```sh
codex mcp add ap -- ap mcp --profile core
codex mcp list
```

> I plan to add a parameter to calculate_total. Use ap_search to find the definition and possible call sites. Leave the files unchanged.

One search in a two-file example found the definition in `total.py` and a call in `cart.py`. Check that the text matches refer to the same function. To remove the new entry, run `codex mcp remove ap`.

### Antigravity

Check that [Antigravity CLI](https://antigravity.google/docs/mcp/) has no user entry called `ap`, then add the server and look for `enabled`. If needed, replace `ap` after `--` with its full path.

```sh
agy mcp add ap -- ap mcp --profile core
agy mcp list
```

If you only use the IDE, open **MCP Servers → Manage MCP Servers → View raw config** in the agent sidebar. Merge the `ap` entry from the [JSON below](#use-mcp-over-stdio). Choose one setup method.

> Read brief.docx and quote.xlsx together in one ap_read call. Give me the budget cap, the quote and the difference. Name the source file for each amount.

In a local example, passing both filenames in `targets` returned the 5,000 yuan Word budget and 5,200 yuan Excel quote in one call. The agent should report 200 yuan over budget. v3.0.0 can show numeric character references in place of Chinese text in some spreadsheets. v3.1.0 decodes these references. To disconnect, use `agy mcp remove ap` or delete only the entry you added manually.

### Pi + DeepSeek

In Pi, use `/model` to choose a [DeepSeek model](https://docs.pi.dev/latest/providers) you have set up. Adding ap leaves the model selection alone and requires no Pi patches.

Check that [Pi](https://docs.pi.dev/latest/mcp) has no user entry called `ap` before you add one. If needed, replace `ap` after `--` with its full path. `pi mcp list` connects to enabled servers. Check that `ap` is connected and offers `ap_sieve`.

```sh
pi mcp add ap -- ap mcp --profile core
pi mcp list
```

Run `ap demo --sample | ap sieve pipe --json` on the same computer. Replace `ID` below with the returned `id`. Use the same local archive directory in the terminal and Pi.

> Use ap_sieve with the peek action to read lines 48 through 51 of archive ID. Report the Rust retry delay and its cap without running the tests again.

Look for `backoff 8200ms exceeded cap 5000ms`. Verify it yourself with `ap sieve peek ID --lines 48:51`. Remove the server with `pi mcp remove ap`.

**What we checked.** We added, listed and removed the server in disposable Windows profiles using Codex CLI 0.177.3, Antigravity CLI 1.5.28 and Pi 1.9.0. We replayed the tool calls above directly over stdio with each saved configuration. Pi also connected and listed 11 tools. No model or IDE session was involved. The [historical task comparisons](BENCHMARKS.md) include separate Pi runs with `deepseek-flash`.

### Check the connection

1. **Configuration.** In v3.1.0, run `ap doctor`. Look for your client on the `MCP configured` line, for example `codex=core`, `antigravity=core` or `pi=core`. v3.0.0 can miss a server named `ap`. Check the client before adding it again.
2. **Connection.** Check the client's own server status. If it only shows `enabled`, open a fresh session and check for `ap_read`. Running `ap mcp --profile core --list-tools --json` in a terminal only checks the binary.
3. **One real call.** Create a new `ap-check.txt` in a scratch project with a random code only you know. Ask the agent to **call ap_read on ap-check.txt and return only the code**. Verify the tool name in the call history and compare the answer with the file. Remove your sample afterwards. A correct guess or a shell read alone cannot verify the integration.

`ap doctor --json` inspects default user files for direct `ap mcp` commands. Each client counts once in `wired_mcp_count`. Check `adapter_layers.wired_harnesses[].mcp_entries` for duplicates and `adapter_layers.mcp_config_issues` for disabled or unreadable configurations. Project settings, custom configuration directories and wrappers need a client-side check. A missing Pi accelerator is fine for MCP.

### Label calls by client

To track which client used ap, substitute **one** of these lines for the corresponding add command above. If `ap` already exists, set the same variables on the existing server instead of registering it twice. Omit the second Pi label when switching models. A label never selects a provider.

```sh
codex mcp add ap --env AP_HARNESS=codex -- ap mcp --profile core
agy mcp add --env AP_HARNESS=antigravity ap -- ap mcp --profile core
pi mcp add ap --env AP_HARNESS=pi --env AP_MODEL_FAMILY=deepseek -- ap mcp --profile core
```

Restart the server, make one real tool call and [inspect the timings](REPLAY.md#where-did-the-time-go). The environment applies to the MCP server. For separate ap commands set labels in their own launcher. To undo, remove those variables and restart the server.

With v3.1.0, Codex app-server discovery in `core` returns 11 tools, three fixed resources and zero templates. An empty `resourceTemplates` list is expected. If `resources/templates/list` returns `-32601`, check which ap binary the client started. This discovery request does not count as a tool call.

### DeepSeek Harness

For a [DSH MCP client](https://github.com/deepseek-ai/deepseek-harness/blob/master/packages/mcp/mcp-client/README.md) already available in your profile, add one entry to its `cordis.yml` plugin list. If you use [MCP Manager](https://github.com/deepseek-ai/deepseek-harness/blob/master/packages/mcp/mcp-manager/README.md), enter just the server settings there under `ap` and skip the extra plugin entry. Use the executable's full path if `ap` is outside the client's PATH.

```yaml
- id: mcp-ap
  name: '@deepseek-ai/dsh-mcp-client'
  config:
    serverName: ap
    transport: stdio
    command: ap
    args: ['mcp', '--profile', 'core']
```

`ap doctor` does not inspect DSH profiles. Open the scratch project and repeat the [one-file check](#check-the-connection) with `mcp__ap__ap_read` and the file's full path. If tools load on demand, ask DSH to load the ap tools first. Remove only the entry you added to disconnect.

On Windows we mounted `@deepseek-ai/dsh-mcp-client@0.3.0-rc.1` in an isolated Cordis runtime with ap v3.0.0 and the source build. Both registered 11 tools in `core`, returned Chinese text and a random code from a file, then unregistered all 11. This checks the plugin directly. It does not exercise the desktop UI or a model. For a test failure, `core` also offers `ap_sieve` directly. `deferred` starts with two tools and can require a discovery call first.

### Use MCP over stdio

Set your client's command to the path of the executable. Pass `mcp`, `--profile` and `core` as three arguments. For a client that uses `mcpServers` JSON and can find `ap` on PATH, the entry looks like this.

```json
{
  "mcpServers": {
    "ap": {
      "command": "ap",
      "args": ["mcp", "--profile", "core"]
    }
  }
}
```

Merge the entry into your existing settings. Restart the client and check that `ap_read` is available. Ask it to read a known file in your project. To inspect the same profile locally, run `ap mcp --profile core --list-tools --json`. The v3.1.0 release lists 11 tools in `core` and 39 in `full`. See [other profiles](ARCHITECTURE.md).

### Optional setup writes files

The [Shell](../install.sh) and [PowerShell](../install.ps1) installers also run `ap init`. For a trial use the unpacked executable instead. Read `ap init --help` before running setup. To see the project files it creates, run `ap init --here -a opencode --mcp-profile core` **in an empty, disposable directory**.

- This example writes rules, skills, a local executable and an OpenCode MCP entry. Selecting a client or having existing client files can cause project MCP updates even without `--with-mcp`.
- In project mode `--with-mcp` can write settings for several clients even when `-a` names one. `--with-hooks` enables additional hook setup. Inspect the generated files before using setup in a working project.
- For diagnosis use `ap doctor --json` and the [active build checks](REPLAY.md#check-the-active-build). For a manual MCP setup, removing the entry you added disconnects the server.

---

## 2. Reference by task

The following examples and timings come from earlier versions. Measure your own workload with the [replay guide](REPLAY.md).

| Capability Group (`ap mcp` + CLI) | Cognitive / OS Bottleneck Eliminated | Typical Latency |
| :--- | :--- | ---: |
| **Universal Read / AST Search / SQL** (`ap read`, `ap search --ast --pat`, `ap query`) | Tree-sitter `--symbol`/`--outline` + 12-file batch read; `--ast` metavariable/kind structural search (`fetch($URL, $$$)`, `$X == $X`, `kind:call`) + `--code-only --no-tests --exclude` AST search filtering comments/strings/tests; Office/PDF/SQLite/`.asar`/`.map` VLQ; PE32+/ELF64 (`--xref`, mitigations, MS-RPC UUID, Go `.gopclntab`); Java `.class`/`.jar`, `.NET CLR`, `--proto`, `--diff`, `--hex`; JS `--routes`/chunks/`--jwt`/redacted `--secrets`; zero-Python SQLite SQL over `.sqlite`/`.xlsx`/`GBK .csv`. | `1–20 ms` |
| **Orient / Deps / Dead-Code / History** (`ap_orient`, `ap_impact(file=..., dead=true)`, `atlas deps/changes/history`) | Personalized PageRank repo map, `<40ms` cross-file `atlas deps --dead` (outbound imports, multi-hop inbound blast radius, cycles, orphan modules &amp; unused exports), `<60ms` 9-axis surface frontier, `<25ms` fault localization, `atlas changes` selective test commands, &amp; `atlas history`. | `6–60 ms` |
| **AST Edit, Hashline Anchors, Codex Diff &amp; Checkpoints** (`ap_edit`, `ap read --hashline`, `ap splice view/apply --hashline/rename/rewrite/check --hook`, `ap undo`) | Pure-Rust Hashline (`11:a3\|...` / `@@ HASHLINE:` / `anchor` w/ fail-closed stale-hash verification &amp; multi-hunk bottom-up batching), Codex `*** Begin Patch` + unified diffs, Tree-sitter `rename` &amp; `rewrite` (`, $$$ARGS` elision), 6-lang+JSON/TOML AST gate, `<5ms` `PostToolUse` hook, plus named `ap undo --save/--diff/--keep`. | `0.7–15 ms` |
| **Runtime, Network &amp; UI QA** (`ap_smoke`, `ap probe smoke/ui/cdp/http/ws/tls/tcp/listen/ps/fs/mutate/fuzz`, `ap-winjob`) | Ephemeral `PORT` + process-tree cleanup; standalone zero-dep `ap-winjob` Win32 Job Object RAM/CPU kernel cage; headless Edge/Chrome dual-viewport UI/network audit; non-destructive live `cdp --watch-ms`; single/batch/race/CORS/CDP-session `http` QA; RFC 6455 `ws --origin-matrix`; AST mutation testing &amp; chaos fuzzing. | `0.2–4.5 s` |
| **Deep Verify, Guard, Policy Hook, Shell &amp; Sieve** (`ap_verify`, `ap guard verify --deep/sec/ai-surface/diff/pack`, `ap-hook`, `ap exec`, `ap sieve`) | 1-call fused 6-gate verification (tests + `.only` block + OWASP &amp; supply-chain `sec` + `<50ms` `ai-surface` trust-boundary audit + semantic `diff` w/ breaking-API alerts + contracts + `mutate`), Engine-vs-Policy `ap-hook --validate-policy` (`examples/policy.example.json`), `3x` loop breaker, UTF-8/PS/`sed`/`head`/`tail` healing &amp; `-98.8%` sieve. | `<2 ms` (+ tests) |
| **Pi Runtime, Baton &amp; Recall** (`ap pi`, `ap baton observe/hypothesis/revise/graph/promote/frontier`, `ap recall match/sync/feedback`) | 22 idempotent Pi v1.5+/v1.6 runtime patches + cache-neutral `zz-ap-accelerator.ts`, evidence-backed investigation graph w/ drift invalidation (`0.53ms`, `<500` tok), two-phase FTS5 recall w/ Laplace utility feedback, guaranteed negative slot, scoped `recall sync`, and orthogonal exploration frontier. | `<15 ms` |

---

## 3. Check the result

- Run `ap gain --observed --since-hours 24` to see how often ap selected a shorter digest and how many additional bytes it saved over the standard digest. An offline demo alone creates no usage events.
- Use the agent's records for task time, calls and acceptance results. [Compare like-for-like runs](../README.md#measure-the-difference-on-your-project) before adopting a rule.
- See the [agent adapters](../mods/harnesses/), [Pi runtime guide](PI_RUNTIME.md) and [model presets](../mods/packs/) for further integration options.

To report a problem or propose a change, read the [contribution guide](../CONTRIBUTING.md) and [PR template](../.github/PULL_REQUEST_TEMPLATE.md). Share a small synthetic example. Keep real logs, client settings and private sessions local.
