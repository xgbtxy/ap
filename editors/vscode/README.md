# ap — Zero-Token Security & Post-Quantum CBOM Scanner

Lightweight, zero-dependency VS Code and Cursor extension wrapping the local [`ap`](https://github.com/xgbtxy/ap) Rust binary for deterministic SAST, Guard-Regression detection, and Post-Quantum Cryptography (PQC) CycloneDX 1.6 CBOM scanning.

## Features

- **Zero-Token Local SAST**: Runs `ap scan` directly via `execFile` (no shell interpolation, no cloud upload, no LLM tokens).
- **25 Built-in Rules (14 CWE + 7 MCP Server guardrails `AP-MCP-001..007` + 4 Agent Exploit guardrails `AP-AGENT-EXPLOIT-001..004`) + Guard-Regression**: Surfaces inline diagnostics with CWE codes, severity mapping, and actionable remediation guidance.
- **Post-Quantum Cryptography (PQC) CBOM**: Highlights quantum-vulnerable asymmetric crypto (RSA, ECDSA, ECDH, DH) and broken crypto (MD5, SHA-1, RC4, DES) while tracking `pqc-ready` (ML-KEM, ML-DSA, SLH-DSA) and `grover-safe` (SHA-256, AES-256-GCM) assets in the status bar readiness grade.
- **One-Click CycloneDX 1.6 Export**: Generates `ap-cbom.cdx.json` at the workspace root and opens it in the editor.
- **Offline Custom & Pro Rulepacks**: Point `ap.rulepackPath` to any `schema_version: 1` JSON rulepack or Pro Rulepack from [xgbtxy.github.io/ap](https://xgbtxy.github.io/ap/).
- **Backward Compatible**: Automatically retries without `--pqc` on older `ap` binaries (`< v2.112.0`) and shows a one-time upgrade hint.
- **Safe by Design**: `execFile` only (no shell), stale scans are killed, findings above `--fail-on` (exit code 1) are still displayed, and `ap.binaryPath` / `ap.rulepackPath` are ignored in untrusted workspaces. No runtime dependencies.

## Requirements

Install the local `ap` binary (`v2.112.0+` recommended for full PQC CBOM support):

- See [github.com/xgbtxy/ap#install](https://github.com/xgbtxy/ap#install) (Homebrew, Scoop, Winget, Cargo, or prebuilt binaries).

## Install the Extension

- **VSIX (VS Code / Cursor)**: download `ap-security-pqc-2.114.0.vsix` from [GitHub Releases](https://github.com/xgbtxy/ap/releases), then run `code --install-extension ap-security-pqc-2.114.0.vsix` (or *Extensions: Install from VSIX...*).
- **Marketplace**: search for `xgbtxy.ap-security-pqc`.

## Commands

| Command | Description |
| --- | --- |
| `ap: Scan Workspace (Security + PQC CBOM)` | Scan the active workspace and refresh diagnostics + status bar grade |
| `ap: Scan Current File` | Scan only the active editor file |
| `ap: Export CycloneDX 1.6 CBOM JSON` | Write `ap-cbom.cdx.json` to the workspace root and open it |
| `ap: Export Compliance Evidence Report (HTML)` | Generate offline SOC 2 + CISA CNSA 2.0 + OWASP MCP + Agent-Exploit HTML5 report (`ap-compliance-evidence.html`) |
| `ap: Export EU CRA Offline Evidence Pack` | Generate offline EU CRA directory bundle (`ap-cra-pack/`: CycloneDX 1.6 SBOM+CBOM, ENISA Art. 14 24h/72h templates, `MANIFEST.sha256`) |
| `ap: Configure Pro Rulepack` | Open [xgbtxy.github.io/ap](https://xgbtxy.github.io/ap/), pick a local JSON rulepack (saved to `ap.rulepackPath`), or clear it |

## Settings

| Setting | Default | Description |
| --- | --- | --- |
| `ap.binaryPath` | `"ap"` | Path to the local `ap` CLI binary |
| `ap.rulepackPath` | `""` | Optional offline JSON rulepack (`schema_version: 1`) or Pro Rulepack |
| `ap.scanOnSave` | `true` | Automatically scan saved files (debounced 400ms) |
| `ap.enableCbom` | `true` | Enable Post-Quantum Cryptography CBOM asset discovery |
| `ap.failOn` | `"none"` | Severity threshold passed to `--fail-on` (`none\|low\|medium\|high\|critical`) |

## Development

```bash
npm ci
npm test
npm run compile
npm run package   # -> ap-security-pqc-<version>.vsix
```

## Links

- Repository: [https://github.com/xgbtxy/ap](https://github.com/xgbtxy/ap)
- Pro Rulepacks & Documentation: [https://xgbtxy.github.io/ap/](https://xgbtxy.github.io/ap/)
- License: MIT
