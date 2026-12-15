# Check PowerShell JSON file output on a Windows PC

[English](COMPAT.md) · [简体中文](COMPAT.zh-CN.md) · [Design](DESIGN.md)

Use ap v3.1.0 or later on Windows. Open PowerShell in the unpacked directory.

```powershell
.\ap.exe compat
.\ap.exe compat --json
```

## Find a working method on this PC

ap checks the standard installation locations for Windows PowerShell and PowerShell 7. Each runs without a profile, non-interactively, for up to ten seconds. It uses synthetic files in temporary directories. It does not inspect projects, install rules or change default encodings. Other installations may appear as `not_found`.

The sample is a one-element array containing Chinese text, an emoji, nested objects, an integer, a Boolean and a null. After PowerShell writes the files, the Rust process parses the raw bytes as strict UTF-8 JSON without a BOM and compares every field. It makes no repairs on the reader's behalf.

| Field | Interpretation |
|---|---|
| `native` | Keep the array with `-InputObject`, specify depth 32 and write with `Set-Content -Encoding UTF8` |
| `explicit` | Apply the same serialization and write UTF-8 without a BOM using .NET |
| `pipeline`, `default_depth` | Check whether the pipeline unwraps a singleton array or default depth loses nested values |
| `bom_control` | A deliberately BOM-prefixed sample must be identified as `bom` |
| `selected`, `recipe` | Prefer native if both methods work. Without verified evidence the selection is null and the recipe is omitted |

Use only the row for the **shell and version** you will run. In each recipe `$Value` is the object and `$Path` is an approved absolute file path. Running a recipe overwrites its destination. The probe itself never applies it to your files. Never automatically execute command text copied from another source. The test covers file serialization only. Check streams, deeper input, app-specific formats and content separately.

## Recheck on a later task

```powershell
$first = .\ap.exe compat --json | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'No verified writer' }
$next = .\ap.exe compat --expect $first.fingerprint --json | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'Review the changed or unavailable environment' }
$next.items | Select-Object shell, version, selected
```

The caller can keep `fingerprint`. Every invocation retests. The fingerprint covers both shells' availability, versions, OS versions, default and console code pages, the probe script, recipes and results. If anything changes, `--expect` reports `stale=true`, withholds all recipes and exits 1. Review the new evidence before adopting a different method. The fingerprint only compares observations.

Exit 0 means at least one shell has a verified recipe. Check each entry. Exit 1 means either a mismatch or no verified recipe. Other platforms report `windows_only`. Invalid CLI arguments exit 2.

Send the following arguments to the existing MCP tool `ap_exec`. Only an optional string `expect` may accompany them. Do not combine them with commands, scripts or other execution settings. Read the same report from `structuredContent` on success or inspect `isError` and the text on failure.

```json
{"compat":"powershell-json"}
```

A separate change affects [spreadsheet checks](DESIGN.md#check-an-export-with-the-current-release). If SQLite fails while retrieving rows, `ap query` now fails before opening the output file or reporting a partial result. A valid query returning zero rows still succeeds.
