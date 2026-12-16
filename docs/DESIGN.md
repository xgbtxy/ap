# ap design · Reusing what works on a Windows PC

[English](DESIGN.md) · [简体中文](DESIGN.zh-CN.md) · [Home](../README.md) · [Architecture](ARCHITECTURE.md) · [Current specification](PROCESS_RSI_SPEC.md)

**ap improves how language model agents carry out tasks across a Windows PC.** A single change may affect tool selection, a file passed between apps or a check on the result. Measure its value against the whole job the user asked for.

Suppose a user asks for this batch of records. A click can succeed, a download can finish and the spreadsheet can open, all while the agent hands over the wrong data. Check that the file came from this action and that the batch and rows match the request. Another browser or agent can reuse the check. The new task supplies its own batch, reference data and permissions.

## How one run can improve the next

1. **Define completion first.** Specify the deliverable, an independent reference and a plausible wrong result to reject. Fix the acceptance criteria before comparing approaches.
2. **Run the existing tools.** Within the task's permissions, record relevant versions, input and output formats, exit status and outcome. Locate the first failure or human intervention.
3. **Change one step.** Prefer existing programs, public interfaces or Mods. Replay the baseline and candidate on the same input. Try a separate case and a counterexample where applying the change would be wrong.
4. **Reuse only where it applies.** Keep the conditions, method, check, counterexample and reasons to retire it together. Carry only the general method across projects. Recheck it when versions, formats or reference data change. Retire a workaround when the native tool catches up.
5. **Improve how methods are chosen.** When a suggestion leads to a wrong delivery, turn the missed case into a regression test. Revise the selection rule and evaluate it on unseen tasks. Keep the previous version for rollback.

We call this **process RSI (recursive self-improvement)**. Model weights stay fixed. Multiple apps can contribute to one task. The task limits what the agent may access. The design requires no system-wide activity recording, private conversations or hidden model reasoning.

## Check an export with the current release

Open PowerShell in the source checkout with `ap` available. The [synthetic example](../examples/windows-export/) includes an independent reference. Both exports total 26. Reordering rows is valid. Assigning the quantities to the wrong line numbers must fail.

```powershell
$d = 'examples/windows-export'
$sql = Get-Content -Raw -LiteralPath "$d/check.sql"
$result = ap query -f "expected=$d/expected.csv" -f "received=$d/swapped.csv" --json $sql
if ($LASTEXITCODE -ne 0) { throw 'ap query failed' }
$diff = ($result | ConvertFrom-Json).records[0].differences
if ($null -eq $diff) { throw 'Missing comparison' }
if ($diff -eq 0) { 'MATCH' } else { 'MISMATCH' }
```

Expect `MISMATCH`. Replace `swapped.csv` with `correct.csv` and expect `MATCH`. The [query](../examples/windows-export/check.sql) compares how often each combination of batch, line number and quantity appears. It checks only those fields and their multiplicity. The caller still needs evidence that this download produced the file. With no independent reference, report the contents as unverified.

## What works today

| Stage | Available in v3.1.0 | Decision left to the caller |
|---|---|---|
| Execute and review | `ap exec` and `ap sieve` run commands and let agents revisit test output | Did the command achieve the user's goal? |
| Pass results between apps | `ap read` and `ap query` inspect files and compare structured data | Which source, reference values and fields are authoritative? |
| Hand off and reuse | `ap relay` transfers project context, `ap recall` retrieves rules and checks provenance, and `ap mod verify` tests fixtures | Does the suggestion apply here? Skip stale suggestions. |
| Find improvements | `ap mine` summarizes recurring obstacles and `ap gain --observed` shows measured results | Did smaller outputs help more tasks pass? |

Automatic selection across projects, transfer between agents and retirement based on outcomes are research goals. The user or caller explicitly chooses the check in this example.

## Engineering choices and evaluation

New product work targets Windows. Existing releases for other platforms remain available. Let the client use installed tools through CLI or MCP first. Put host integration in [Harness Mods](../mods/harnesses/), tool behavior in [Tool Mods](../mods/tools/) and model settings in [Packs](../mods/packs/). Consider a Rust core change only for a shared need that can be independently verified across tools.

Hold the model, tools, time and budget fixed on new tasks. Compare the default path, unconditional reuse and reuse after checking applicability. Count independently accepted tasks completed without intervention. Report wrong deliveries, timeouts, human intervention and actual cost separately. For transfer between agents, isolate sessions, hold out projects and keep reference answers out of the handoff. Pause rollout and investigate missed cases if wrong deliveries increase.

[Share a Windows case](https://github.com/xgbtxy/ap/issues/new/choose) with a task, the step that went wrong, an independent check and a similar case where the method should stay off. Use invented inputs and keep private material local.
