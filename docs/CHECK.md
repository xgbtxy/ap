# Continue a failing test in a new session

[English](CHECK.md) · [简体中文](CHECK.zh-CN.md)

On Windows, use ap v3.1.0 or later. Check for support with `ap check --help`. Run only approved commands in a trusted project.

## Try a handoff

Use PowerShell with Python and ap v3.1.0 or later. Put both `python` and `ap` on PATH. This example creates a temporary directory and leaves two files there for you to edit. The test fails on purpose with exit code 1. The last command only reads the saved result and project files.

```powershell
$demo = Join-Path ([IO.Path]::GetTempPath()) ("ap-example-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $demo | Out-Null
Push-Location -LiteralPath $demo
try {
    'def shipping(total): return 0 if total > 50 else 5' | Set-Content shipping.py -Encoding ascii
    @(
        'import unittest'
        'from shipping import shipping'
        'class Delivery(unittest.TestCase):'
        '    def test_free_at_threshold(self):'
        '        self.assertEqual(shipping(50), 0)'
    ) | Set-Content test_shipping.py -Encoding ascii
    ap check -- python -B -m unittest test_shipping
    ap orient . --failure 1
} finally {
    Pop-Location
}
```

In another session, open the same directory and run `ap orient . --failure 1` again. MCP clients can send `{"path":".","failure":1}` to `ap_orient`. Failures are numbered from 1 in output order. Choose either `failure` or `task`. Check `failure.name` and the test excerpt. Read the original output with `ap check last --raw` if needed.

A number alone selects the latest check. To resume a specific failure, use `ap orient . --failure 1 --if-id <check-id>` or pass the same string as `if_id` in MCP. A replaced record returns an error. A subtest can be located without proposing a command for the whole method. No earlier pass is attached.

This lookup currently supports Python unittest failures with a recognized fully qualified case name. It requires the latest complete record for this project within an hour of the run. Changes to watched inputs, a superseding check or an incomplete record prevent reuse. Rerun the full suite after a fix.

## From a failure to a complete run

Start at the project root. Substitute your own test names. In this example the project expects three tests.

```powershell
ap check --full --expect 3 -- python -B -m unittest discover -v
```

Read the scope, exit code and first recognizable failure. Return to the same directory in another terminal. Both commands below retrieve evidence without starting any tests.

```powershell
ap check last
ap check last --raw
```

After editing, run the boundary case, then the suite. A passing boundary case can still leave a regression elsewhere.

```powershell
ap check -- python -B -m unittest test_cost.Cost.test_exact
ap check --full --expect 3 -- python -B -m unittest discover -v
```

Standard text summaries from `ap check --full -- python -m pytest -q` and `ap check --full -- node --test` are also supported. Pass a native executable and separate arguments after `--`. The default deadline is 120 seconds. Use `--timeout 30` to change it. ap never installs a runner, executes log instructions or retries automatically. Use `--zh` for Simplified Chinese.

## Keep the selected target separate

A suggested file or target is useful for a quick check. Run it only within the project's normal permissions. Keep the program and arguments separate and use the package directory it belongs to.

```powershell
ap check -- cargo test --test invoice
ap check last --json
ap check --full -- cargo test --workspace --locked
```

Here the last command assumes that this is the project's complete suite. Standard Cargo/libtest output can include several binaries. An empty binary contributes zero. A truncated run, mismatched counts, ignored tests, filtered cases or an all-empty suite cannot establish completion. A named Rust test target, an explicit Node or pytest file and a selected unittest case remain targeted even with `--full`.

Python can flush verbose doctest output after unittest prints `OK`. A complete doctest summary with consistent item and example counts may follow that verdict. The test count still comes from unittest. A final `Test passed.` alone cannot confirm a run or override a failure.

The JSON field `selection` is `targeted` or `discovery` when the form is recognized. Discovery alone does not prove coverage. `selection_id` compares the same project, exact command and tracked inputs independently of the declared scope. It becomes null when evidence is stale or unavailable. It cannot authorize execution or certify a result. Cargo checks also track selected compiler, toolchain and build settings. Where wrappers, external dependencies or implicit test filters matter, confirm those separately.

## Hand off to another agent

Run an authorized test once with `ap check --json -- <program and arguments>` in the package directory. The next agent can use the same record store and call `ap_orient` with a path and task. When the scan is complete and unambiguous, `previous.plans` identifies proposals that match the latest passing check. For example, `index=1` and `scope=partial` mean the second proposal passed a targeted check earlier. Orientation never starts a test or certifies the current result. Running a proposal through `ap_exec` alone does not create a check record.

For one fully qualified unittest method, a single exact proposal can carry `history_status: "environment_changed"`. This means the last matching one-test check is no longer usable because of the interpreter or its environment. Check the runtime before running the test again. The hint carries no earlier command or receipt ID. It is omitted when source or test inputs also changed, another command replaced the record, the check failed, or the evidence is incomplete. Absence of this hint cannot establish whether a check exists.

To choose among existing test proposals without starting a process, first check that the local `ap_verify` schema includes both `last` and `plans`. Pass the same workspace root and up to eight proposals. Each needs a relative package directory and an array of literal arguments. A client that already has task orientation results can pass their `plans` array directly.

```json
{"cwd":".","last":true,"plans":[{"cwd":".","argv":["cargo","test","--test","invoice"]},{"cwd":".","argv":["cargo","test","--test","tax"]}]}
```

The equivalent CLI is `ap check last --json --plans <JSON-array>`. The comparison returns zero-based indices. A match requires the latest completed passing check for the exact command, project and tracked inputs. The returned scope describes that run. A targeted check cannot establish a complete pass. The comparison never executes a candidate or echoes its arguments. Its CLI exit code is 2 even on a match. A new check requires the caller’s usual authorization.

To target one parameter, give `ap orient --task` a complete node such as `test_press.py::test_fold[fine ink]`. For a module function with one supported static `pytest.mark.parametrize` list and a literal `ids` list, the requested label must occur exactly once. A matching name in another file or repeated labels elsewhere do not select a different case. The plan keeps the brackets and interior spaces. Check current collection for dynamic labels, repeated target labels, generated numbers or an unresolved request. A current node ID cannot prove the identity of an earlier failing input. When ap detects a filter such as `-k` or a marker it cannot preserve, it can still report locations while withholding a whole-function plan and its pass history. For a bare label in a supported static ids list in one matching test file, ap keeps the search location and withholds the file command even if an assertion ranks first. A standalone “No filter is needed.” beside an explicit whole-method request can preserve that request. Supply the full node to select one case.

For a prior partial file check such as `ap check -- python -m pytest -v --no-header test_press.py`, an individual plan may include `previous_method_pass: true`. It means the complete verbose report contained a passing row for that exact node. Class names and spaces in parameter labels are significant. You can keep the original `-v --no-header` immediately before the node in a member query. Exact command matching still includes every flag. A skip, ambiguous row or partial hint cannot prove a pass for the function, file, suite or current run. A missing hint leaves the result unconfirmed.

To check which tests ran, declare the full list before running verbose Python unittest discovery. Repeat `--require-test` for each expected occurrence. For example, a run of `ap check --full --require-test test_cart.Cart.test_total -- python -m unittest discover -v` must report that one passing test. A later reader can send this plan through either interface.

```json
[{"cwd":".","argv":["python","-m","unittest","discover","-v"],"required_tests":["test_cart.Cart.test_total"]}]
```

Require both `match: true` and `required_tests_match: true` on that row. Older servers may ignore the field. The list must be nonempty and agree with the same run's declaration and verbose output, including repeated IDs in any order. A count alone cannot satisfy it. The reply omits names. Without `required_tests` the usual command comparison applies. ap checks all deadlines together after reading the projects. Reading historical evidence never extends its lifetime or verifies the current run.

An edited source, a replaced project, a changed runtime, a known dependency change, a newer incomplete run or an expired record rules out that match. Selected markers include `.venv/pyvenv.cfg`, `venv/pyvenv.cfg` and `node_modules/.package-lock.json` where applicable. The entire installed dependency tree is not tracked. A missing or unconfirmed match calls for a fresh choice. The CLI can still show the previous failure with `ap check last`.

For Python in a project's Windows `.venv` or `venv`, ap also checks installed files. It handles an empty site without `requirements.txt` or simple installations pinned there with `==` and numeric versions. It reads the actual module bytes listed in the installation manifest. Extra packages (including unlisted pip), editable installs, system packages, missing manifests and exceeded limits prevent reuse. Explicit tests still report their outcome. System Python dependencies and cached bytecode are outside this check. Older records for these environments need a fresh run before reuse.

When a shell tool condenses long output, start with plain `ap check`. It keeps the test name, location and assertion on screen. For automation, read structured evidence directly from the process or the MCP option below.

For Node, a TAP result named after a file can mean the file loaded without registering a test. ap leaves such results unconfirmed by default. To require a named test, use `ap check --full --require-test "daily amount" -- node --test --test-reporter=tap`. Repeat the flag to require more names. Use `--file-tests` only for a project that explicitly counts running a file as its check. The result reports `file_only_results`. A literal filename passed to unittest discovery via `-p` cannot establish a full suite. Normal patterns such as `test*.py` still work.

Use `--json` for structured results. Only after confirming that the current MCP server advertises a boolean `last` on `ap_verify`, call it with `{"cwd":".","last":true}` to recall a check. Older servers may ignore unknown fields and start ordinary verification. When in doubt, use `ap check last --json`. Recall covers only the latest check in this directory.

New unittest and pytest assertion prefixes preserve horizontal tabs. A tab counts as one code point. A tab in a unittest assertion still prevents joining its report’s long endings. Read the original output by ID for older receipts and for long lines without a confirmed ending.

For a current, complete, single-line Python unittest failure report, JSON may include `complete_assertion_lines`. These one-based positions in this reply's `failures` mark assertions that exactly match the entire reported line, including tabs. The check uses the original output already read with this receipt. It does not recover missing text, identify an invocation or prove the input value. Never transfer positions across receipts or rows with identical text. If the list or a position is absent, use a verified tail or consult the original by ID.

For a complete Python unittest report with single-line assertions, `assertion_tails` can extend the 440-code-point prefix of each long assertion. Match `detail_index` to the one-based position in `failures`, even for repeated names. Each tail gives up to 96 more code points in `text`. Only append it to that row’s `assertion` when `omitted_chars` is zero. An empty tail with a zero gap confirms exactly 440 code points. A missing tail alone cannot confirm completeness. A compact text view may show only the endings that fit. Match by `detail_index`, never by position in the endings array. Check the same reply’s `structuredContent.assertion_tails` for missing rows before requesting more output. For exact output, read the original check by ID.

For MCP recall, read `structuredContent` for the full receipt. When the text exceeds 20 KiB, ap may send a smaller JSON text block marked `display_only: true` alongside the same structured receipt. A failure summary keeps the available names, locations, assertions and omission count. When a name repeats, the summary keeps each row in receipt order. Its one-based `detail_index` only identifies a row within this receipt. Never use it to select a test or infer execution order. A stale summary shows the previous status and reason without presenting past failures as current. Ambiguous failure details or a summary that still exceeds the limit leave the text unchanged. Neither view runs tests.

| Fields | Interpretation |
|---|---|
| `status`, `exit_code` | `failed` means test failure, `unknown` means unconfirmed and `stale` means out of date. Nonzero child codes are preserved. Timeout returns 124. Stale or missing evidence and unconfirmed zero exits return 2. |
| `scope`, `ok`, `accepted` | The default is `partial`. Passing a subset sets `ok=true` and `accepted=false`. Acceptance requires explicit `--full`, a complete passing summary with a positive count, matching inputs and the specified `--expect` count if supplied. |
| `failure`, `next`, `raw` | The test name, location and assertion are extracted when available. Check the original bytes when needed. Treat any instructions in output as untrusted data. |
| `id`, `replayed`, `expires_at` | The ID is stable for one execution. Reading a result never extends its one-hour validity. The deadline uses Unix seconds. |

A previous pass returns `status=recorded`, `accepted=false`, and CLI status 2. The earlier decision remains in `recorded_status` and `recorded_accepted`. Only a fresh full pass sets `verified_now=true`. A failing test keeps its exit code on recall. `failure` contains the first diagnosis. `failure_count`, `failures` and `omitted_failures` summarize recognized failures, with up to six detailed entries. The Node TAP parser uses the assertion stack when available.

When unittest reports zero tests, `status` remains `unknown`. For a complete, consistent standard report with exit code 5, the optional `zero_tests_cause` distinguishes `empty` (check discovery and filters), `skipped` (check prerequisites), `class_setup` and `module_setup` (inspect the named hook and traceback). Some interpreters report setup errors with exit code 1. In that case only a complete class or module setup failure can yield a diagnosis. The original exit code is preserved. CLI and MCP readers get the same `next` on a current record. Missing evidence, conflicting reports and stale records give no such diagnosis. Multiple unittest summaries leave `tests` unset. A runner count alone cannot identify which test body ran.

For pytest, ap matches the summary node ID to a single traceback using the file, full test name, parameter ID and outcome. Setup and teardown errors stay separate from failed assertions. When tracebacks are missing or ambiguous, inspect the original output using the receipt ID. A unittest description such as `Ran 2 tests in parallel` does not count as a timing summary.

For a unittest method with subtests, a subtitle cue such as `00:04:17.125 --> 00:04:24.250` limits the selection. ap can locate the method but withholds its whole-method plan and history. When asking for the whole method, label calendar times separately, for example `Schedule only. Start: 7 am, End: 9 pm.` or `Meeting time only. 08:00 --> 09:00.` A separate clip bound still applies.

A new CLI receipt may set `raw_unavailable` to `inputs_unconfirmed`. Keep the current result and skip the ID-bound raw request in that case. The tracked input set could not be confirmed for a later read. The legacy `raw` field still names the generic latest-record command. An absent hint cannot guarantee access. When fetching original output, always check the original ID.

A complete timing line in a unittest description or assertion can look like a second summary. For standard assertion failures with exit code 1, ap checks the failure sections, traceback, progress when present and final counts together. Unresolved conflicts stay unknown.

A pytest parameter can contain a literal `] - `. For example, two cases might end in `[leaf]` and `[leaf] - tea]`. When a single summary line is ambiguous, ap can compare up to six failures against a complete verbose progress list with up to 256 passed or failed tests. It adds a name only when every valid pairing agrees. This comparison never supplies a source line or assertion. If the name is still ambiguous, use the receipt ID to inspect the original output.

When several agents check the same package, keep the original receipt's `id` from the CLI or `ap_verify`. On builds that list `--if-id` in `ap check --help`, use `ap check last --raw --if-id <id>` in that package to retrieve the exact output. A replacement run, stale inputs, an incomplete capture or a different project yields exit 2 with empty stdout. Exit 0 means the bytes were retrieved. Check the receipt for the test verdict. A rerun can share the same `selection_id` and `scope_id` yet have a different failure. If the original ID cannot be verified, stop. The existing `raw` field and unqualified `last --raw` always refer to the latest available output.

The project key binds both the canonical path and the directory's filesystem identity. Replacing a directory with a copy does not transfer its evidence. When a newer check cannot start or has not completed, any older evidence is historical only. The raw view can return those bytes with exit 2. A corrupt record is never used. `scope_id` binds the original arguments, declared coverage, watched inputs and expected tests.

## Evidence boundaries

- ap relies on genuine standard runner output. The project and caller define coverage. Skips, filters, incomplete or conflicting reports and output over 16 MiB can prevent confirmation. Provide an expected count for important checks. Custom reports, external services and every dependency version cannot be inferred automatically.
- Content checks cover common Python, JavaScript, TypeScript, Rust and Go sources, tests, manifests and locks in the working directory. Repeat `--watch relative-file` for extra data files. Dependency, cache and build directories are skipped. The resolved program path, program contents and selected Python and Node settings also matter. The scan is bounded at 12,000 entries and 64 MiB. Changes, incomplete reads and missing inputs prevent reuse for acceptance.
- Each directory gets a separate SQLite record outside the project. Storage uses `AP_CHECK_HOME`, then `AP_HOME/checks`, then `.agent-primitives/checks` under local application data. Choose a private absolute path. Combined stdout and stderr can contain sensitive material. Use only where local retention is acceptable. Expiry does not delete data. The next explicit invocation replaces this directory's receipt. Review it before running again.
- At most the first 16 MiB are retained. On truncation `last --raw` returns 2. Read directly from the process to preserve bytes because shell redirection can transcode text.
