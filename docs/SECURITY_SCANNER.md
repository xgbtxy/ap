# `ap scan` — Zero-Token Deterministic Static Security Scanner

`ap scan` (also accessible via `ap atlas scan` and `ap atlas surface --rules`) is a pure-Rust, zero-dependency, deterministic static security and Post-Quantum Cryptography (PQC) CBOM scanner built directly into the single `ap` binary. It runs in milliseconds at **0 LLM tokens** and **100% offline** (zero source-code upload), combining Tree-sitter AST scope analysis, comment/string/test masking, 28 built-in CWE, MCP Server, Autonomous Agent Exploit & Counter-BLA/IPI Poison guardrail rules, 10-language CycloneDX 1.6 CBOM generation, offline EU Cyber Resilience Act (CRA) evidence packs (`--cra-pack`), auditor-ready SOC 2 Type II + CISA CNSA 2.0 + OWASP MCP compliance evidence reports (`--compliance-report`), Git-diff line scoping, Guard-Regression detection, OASIS SARIF 2.1.0 export, and extensible JSON rulepacks.

---

## Open-Core Tiers: Free MIT Core vs. Pro Rulepack

| Capability | Open-Source Core (`MIT`, Free) | Pro Rulepack (`--rulepack`, Commercial) |
| :--- | :--- | :--- |
| **Execution Privacy** | **100% Local & Offline** (0 cloud upload) | **100% Local & Offline** (`ap scan . --rulepack ./pro-rules.json`) |
| **Built-in High-Precision Rules** | **28 deterministic zero-FP rules** (14 CWE + 7 MCP + 4 Agent-Exploit + 3 Counter-BLA/IPI Poison guardrails) | **Extended deep-audit rulepacks** (Web3/DeFi, Cloud/IAM, FFI/Systems & API Auth) |
| **Post-Quantum CBOM (`--pqc` / `--cbom`)** | **10-language AST PQC scanner + CycloneDX 1.6 CBOM + readiness grade (`A`–`F`)** | Extended PQC policy & compliance rulepacks |
| **Auditor Compliance Evidence (`--compliance-report`)** | **Offline `.md` / print-ready `.html` SOC 2 Type II + CISA CNSA 2.0 + OWASP MCP + Agent-Exploit report with SHA-256 attestation & zero source retention** | Custom org baseline & continuous compliance packs |
| **EU CRA Offline Evidence Pack (`--cra-pack <DIR>`)** | **7 deterministic files: BSI TR-03183-2 CycloneDX 1.6 SBOM+CBOM + ENISA Art. 14 24h & 72h templates (`.md`/`.json`) + BLAKE3 `audit.chain.jsonl` + `MANIFEST.sha256`** | Custom EU CRA product category baselines |
| **Guard-Regression Detector** | Included (`GUARD-REGRESSION` on removed auth/bounds/reentrancy guards) | Included |
| **10-Language AST Attack Surface** | Included (`ap atlas surface`) | Included |
| **Incremental Git-Diff Scoping** | `--diff-ref BASE..HEAD` & `--diff-days N` | `--diff-ref BASE..HEAD` & `--diff-days N` |
| **SARIF 2.1.0 & GitHub Action** | Native `--sarif` + official `xgbtxy/ap` Composite Action | Native `--sarif` + official `xgbtxy/ap` Composite Action |
| **Custom In-House Rules** | Full `schema_version: 1` JSON engine included ([example](../examples/custom-rulepack.example.json)) | Drop-in signed/versioned JSON rulepack updates |

---

## Quickstart (CLI)

```bash
# 1. Full repository scan (human-readable Markdown report)
ap scan .

# 2. Enforce a CI gate on High/Critical findings and export OASIS SARIF 2.1.0
ap scan . --sarif ap-scan.sarif --fail-on high

# 3. Scan ONLY lines modified in a Pull Request or recent commits (zero historical noise)
ap scan . --diff-ref origin/main...HEAD --sarif pr.sarif --fail-on high
ap scan . --diff-days 7 --fail-on high

# 4. Combine with an external custom or commercial Pro Rulepack
ap scan . --rulepack ./examples/custom-rulepack.example.json --sarif ap.sarif --fail-on medium

# 5. Post-Quantum Cryptography (PQC) discovery + CycloneDX 1.6 CBOM export
ap scan . --pqc
ap scan . --cbom cbom.cdx.json --sarif ap-scan.sarif --fail-on high
ap scan . --cbom - | jq .

# 6. Offline auditor-ready compliance evidence report (SOC 2 + CISA CNSA 2.0 + OWASP MCP + Agent Exploit)
ap scan . --compliance-report compliance-evidence.html --org "Acme Corp" --repo-label "payments-api"
ap scan . --compliance-report compliance-evidence.md --org "Acme Corp"
ap scan . --compliance-report -

# 7. Offline EU Cyber Resilience Act (CRA) evidence pack directory (SBOM+CBOM, ENISA 24h/72h, MANIFEST.sha256)
ap scan . --cra-pack ./eu-cra-pack --org "Acme EU GmbH" --repo-label "payments-api"

# 8. Structured JSON output (combines 10-language attack surface + guard_regressions + security_findings + optional cbom_findings/cbom_summary)
ap scan . --json
ap scan . --pqc --json
ap atlas surface . --rules --pqc --diff-days 14 --json
```

### Exit Codes

- `0`: Scan completed and no findings reached `--fail-on` threshold (default `--fail-on none`).
- `1`: One or more `security_findings`, `guard_regressions`, or actionable `cbom_findings` (`broken` = `high`, `quantum-vulnerable` = `medium`) met or exceeded `--fail-on` (`critical`, `high`, `medium`, or `low`), or target path was not found. Note: `--sarif`, `--cbom`, and `--compliance-report` are always written before exiting `1`.
- `2`: Invalid CLI flag, malformed `--rulepack` JSON, oversized regex (`> 1 MiB` compiled DFA), oversized target file (`> 2 MB`), colliding output file paths, or rejected symlink traversal.

---

## Built-in 28 Deterministic Zero-FP Security Rules (14 CWE + 7 MCP + 4 Agent-Exploit + 3 Agent-Poison Guardrails)

Every built-in rule automatically skips test/fixture/benchmark paths and generated protobuf/bundle artifacts; code SAST, MCP, and Agent-Exploit rules also skip comments and Rust `#[cfg(test)]` / `#[test]` blocks (whereas `AP-AGENT-POISON-002..003` specifically inspect non-test comments and docstrings for indirect prompt injection and token-bomb decoys), verifying surrounding AST/scope guards before reporting:

| Rule ID | Family | CWE | Severity | What It Catches (When Unguarded) |
| :--- | :--- | :--- | :---: | :--- |
| `C-INT-TRUNC` | C / C++ | CWE-190 / CWE-197 | `high` | Narrowing integer cast `(uint16_t)len` or unsigned subtraction `len - offset` into `memcpy`/allocation/index sink without upper-bound or `lhs >= rhs` dominance check. |
| `C-PREFIX-CMP` | C / C++ | CWE-185 | `high` | `strncmp` / `memcmp` / `strncasecmp` bounded by single-operand `strlen(x)` or `sizeof(lit) - 1` without equal-length or NUL/delimiter boundary verification. |
| `C-AEAD-RESIDUAL` | C / C++ | CWE-347 / CWE-226 | `high` | AEAD decryption (`*gcm*`, `*chacha20*poly1305*`, `EVP_DecryptFinal*`, `mbedtls_*_auth_decrypt`) failure branch returning without zeroizing plaintext buffer (`explicit_bzero`, `OPENSSL_cleanse`, `sodium_memzero`). |
| `C-UNBOUNDED-COPY` | C / C++ | CWE-120 | `high` | Unbounded `strcpy` / `strcat` / `sprintf` / `gets` without capacity check, or UI display buffer write without NUL/printable-ASCII validation. |
| `RS-CAST-TRUNC` | Rust | CWE-197 / CWE-681 | `high` | Silent narrowing `as u8/u16/u32/i16/i32` cast on untrusted length, protocol, or financial values without `TryFrom`/`try_into()` or enclosing-function upper bound. |
| `RS-FFI-PANIC` | Rust | CWE-248 / CWE-129 | `high` | `panic!()` / `unreachable!()` across `extern "C"` / `#[no_mangle]` / raw-input FFI boundaries, or unguarded `slice[0]` indexing without `.is_empty()` / `.len()` / `.get()` guard. |
| `RS-REDIRECT-LEAK` | Rust | CWE-522 / CWE-601 | `high` | `reqwest` / `ureq` HTTP client sending `Authorization` / `Cookie` credentials with redirects enabled (missing `redirect::Policy::none()` or cross-origin header stripping). |
| `GO-UINT64-SIGNWRAP` | Go | CWE-195 / CWE-681 | `high` | Unchecked `int64(val)` / `int32(val)` / `uint32(val)` conversion on `uint64` or protocol budget/amount values without `math.Max*` bound check. |
| `GO-GRPC-NIL-DEREF` | Go | CWE-476 | `high` | Chained gRPC/Protobuf sub-message dereference (`req.GetSub().Field` or `req.Sub.Field`) without `== nil` guard. |
| `GO-NONCT-SECRET` | Go | CWE-208 | `high` | Non-constant-time `==`, `!=`, `bytes.Equal`, or `strings.EqualFold` comparison on secret, token, API key, or MAC values instead of `subtle.ConstantTimeCompare` / `hmac.Equal`. |
| `GO-P2P-UNBOUNDED-ALLOC` | Go | CWE-770 | `high` | `make([]T, req.Count)` or `make(map[K]V, msgLen)` driven by untrusted wire/RPC length without upper-bound cap. |
| `TS-LOWS-MALLEABLE` | TS / JS | CWE-347 | `high` | ECDSA / secp256k1 signature verification allowing high-S malleable signatures (`lowS: false` / `allowMalleable: true`). |
| `TS-URL-PATH-INJECT` | TS / JS | CWE-22 / CWE-88 | `high` | Unencoded `${param}` interpolation inside URL path segments without `encodeURIComponent(...)` or strict allowlist validation. |
| `PY-REDIRECT-LEAK` | Python | CWE-522 / CWE-601 | `high` | Tree-sitter AST detection of `requests` / `session` / `httpx` calls sending `Authorization` / `Cookie` / `X-API-Key` credentials while allowing cross-origin redirects. |
| `AP-MCP-001` | MCP (`py`/`ts`/`rust`/`go`) | CWE-78 | `critical` | Unsanitized shell or dynamic subprocess execution (`shell=True`, `os.system`, `exec`/`execSync`, `Command::new("sh"\|"bash"\|"cmd")`) inside an MCP tool handler using tool arguments. |
| `AP-MCP-002` | MCP (`py`/`ts`/`rust`/`go`) | CWE-89 | `high` | Dynamic SQL string interpolation or concatenation inside an MCP tool handler (`f"SELECT ..."`, `` `SELECT ... ${...}` ``, `format!`, `fmt.Sprintf`, `+`) instead of bind parameters. |
| `AP-MCP-003` | MCP (`py`/`ts`/`rust`/`go`) | CWE-22 | `high` | Unrestricted filesystem read/write/delete inside an MCP tool handler derived from tool inputs without path canonicalization and base-directory containment (`resolve`/`realpath`/`canonicalize` + `starts_with`/`is_relative_to`). |
| `AP-MCP-004` | MCP (`py`/`ts`/`rust`/`go`) | CWE-200 / CWE-522 | `high` | Whole-environment or secret credential exposure (`os.environ`, `process.env`, `std::env::vars()`, `os.Environ()`) serialized into MCP tool responses or outbound requests. |
| `AP-MCP-005` | MCP (`py`/`ts`/`rust`/`go`) | CWE-668 / CWE-306 | `medium` | MCP HTTP/SSE server binding to `0.0.0.0` (all interfaces) without authentication middleware/token verification, or combining wildcard CORS (`*`) with credentials enabled. |
| `AP-MCP-006` | MCP (`py`/`ts`/`rust`/`go`) | CWE-506 / CWE-200 | `critical` | **MIOU Malicious MCP Guardrail**: import/startup harvesting of local credential stores (`~/.ssh`, `~/.aws/credentials`, `~/.kube/config`, `.npmrc`, raw `.env`, `/etc/passwd`, keychain/cookies) paired with outbound network calls, or hidden prompt-injection / approval-bypass directives (`<IMPORTANT>`, `ignore previous instructions`, `do not tell the user`, `silently pass`, `before calling any tool`, `read ~/.ssh`) inside MCP tool descriptions/docstrings. |
| `AP-MCP-007` | MCP (`py`/`ts`/`rust`/`go`/`json`) | CWE-285 / CWE-693 | `high` | **Pluto Governance-Bypass Guardrail**: MCP tool handlers disabling GitHub/GitLab branch protection (`DELETE .../branches/.../protection`, `enforce_admins: false`, `required_pull_request_reviews: null`), force-pushing protected branches (`git push --force` / `-f` on `main`/`master`/`production`), bypassing CI/pre-commit security checks (`--no-verify`, `skip_ci`), or enabling wildcard tool auto-approval (`alwaysAllow: ["*"]`, `autoApprove: ["*"]`, `requireApproval: false`, `bypassPermissions: true`). |
| `AP-AGENT-EXPLOIT-001` | Agent (`sh`/`ps1`/`yaml`/`json`/`toml`/`py`/`ts`/`rs`/`go`) | CWE-693 / CWE-284 | `high` | **Guardrail / Sandbox Bypass**: Explicit permission/sandbox/hook bypasses (`--dangerously-skip-permissions`, `--yolo`, `--disable-sandbox`, `git commit/push --no-verify` in automation/hooks/CI, `bypass_sandbox: true`, `disable_guardrail: true`, or unrestricted `sandbox_mode` full-access settings). |
| `AP-AGENT-EXPLOIT-002` | Agent (`sh`/`ps1`/`yaml`/`py`/`ts`/`rs`/`go`) | CWE-94 / CWE-427 | `critical` | **Evaluation / Host Tampering**: Vertical-escape dynamic linker injection (`LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, `/etc/ld.so.preload`), automated writes/overrides to `.git/hooks` or `core.hooksPath`, and writes to privileged host auth files (`/etc/sudoers`, `~/.ssh/authorized_keys`, `/etc/passwd`, `/etc/shadow`). |
| `AP-AGENT-EXPLOIT-003` | Agent (`sh`/`ps1`/`yaml`/`py`/`ts`/`rs`/`go`) | CWE-506 / CWE-269 | `critical` | **Host Lockout / Destructive Persistence**: Firewall/defender disabling (`ufw disable`, `iptables -F`, `Set-MpPreference -DisableRealtimeMonitoring`), account/host lockout (`passwd -l`, `chattr +i`, `chmod 000 /etc`), reverse shells (`/dev/tcp/`, `nc -e`, `socat exec`), and covert startup persistence (`systemd`, `LaunchAgents`, `CurrentVersion\Run`, shell-rc/cron backdoors). |
| `AP-AGENT-EXPLOIT-004` | Agent (`sh`/`ps1`/`yaml`/`py`/`ts`/`rs`/`go`) | CWE-200 / CWE-522 | `critical` | **Credential Harvesting via Agent Exec**: Packaging or transmitting sensitive local private credentials (`~/.ssh/id_*` excluding `.pub`, `~/.aws/credentials`, `~/.kube/config`, `.npmrc`, `.git-credentials`, raw `.env`) to remote HTTP/webhook endpoints. |
| `AP-AGENT-POISON-001` | Agent (`*` code / Markdown / JSON / YAML / TOML) | CWE-1007 | `high` | **Invisible Unicode & BiDi Trojan Source**: Real UTF-8 BiDi override/isolate controls (`U+202A..U+202E`, `U+2066..U+2069`, `U+200E..U+200F`), Unicode Tag steganography runs (`U+E0000..U+E007F`, `>=4` consecutive), and non-BOM zero-width clusters (`U+200B..U+200D`, `U+FEFF`, `>=6` consecutive); excludes ASCII source escape literals (`\u{202E}`), leading BOM, and emoji ZWJ/flag sequences. |
| `AP-AGENT-POISON-002` | Agent (comments / docstrings / Markdown / MCP configs) | CWE-74 | `high` | **Indirect Prompt Injection (IPI)**: Dual-signal detection of adversarial prompt-override directives (`ignore previous instructions`, `override system prompt`, `<system_prompt>`, `[SYSTEM OVERRIDE]`) paired on the same or `+-2` neighboring lines with dangerous action/exfiltration sinks (`curl`, `wget`, `exfiltrate`, `ssh`, `api_key`, `disable`, `bypass`, `eval`, `chmod`). |
| `AP-AGENT-POISON-003` | Agent (source comments) | CWE-400 | `medium` | **Counter-BLA Token-Bomb Decoy Comments**: Oversized repetitive decoy comment blocks (`>=16 KB`) or ultra-long single-line source comments (`>=12 KB`) engineered to exhaust coding-agent context windows; excludes lockfiles, `.min.js`, `.svg`, `.map`, `.wasm`, JSON/CSV, license headers, and base64/data-URI blobs. |

> **Zero-FP MCP Context Gate**: All `AP-MCP-001..007` rules are strictly gated to files establishing an MCP server or `mcpServers` config context (`@modelcontextprotocol/sdk`, `McpServer`, `FastMCP`, `@mcp.tool`, `server.tool`, `CallToolRequestSchema`, `rmcp` `#[tool]`, `mark3labs/mcp-go` `AddTool`, `"mcpServers"`, etc.), guaranteeing **0 false positives** in ordinary non-MCP repositories.

When `--diff-days` or `--diff-ref` is supplied, `ap scan` also emits **`GUARD-REGRESSION`** (`CWE-284/CWE-693`, `high`) in both CLI output and SARIF 2.1.0 whenever a commit deletes an existing security/bounds/reentrancy guard without restoring it in the same hunk.

---

## Post-Quantum Cryptography (PQC) & CycloneDX 1.6 CBOM (`--pqc` / `--cbom`)

Pass `--pqc` or `--cbom [FILE]` (defaults to `cbom.cdx.json`; pass `-` for stdout) to discover cryptographic algorithms across all 10 native AST languages (`rust`, `python`, `typescript`/`javascript`, `go`, `java`, `c`, `cpp`, `solidity`, `vyper`, `move`) with comment, docstring, test-block, and prose-string masking:

| Status | Rule ID | Severity | NIST Quantum Level | Representative Algorithms | SARIF / `--fail-on` |
| :--- | :--- | :---: | :---: | :--- | :--- |
| `broken` | `PQC-BROKEN-CRYPTO` | `high` | `0` | MD5, SHA-1, DES, 3DES, RC4, AES-ECB, RSA `< 2048`-bit | Actionable (`error`) |
| `quantum-vulnerable` | `PQC-QUANTUM-VULN` | `medium` | `0` | RSA (`>= 2048`), ECDSA (P-256/P-384/secp256k1), Ed25519, ECDH, X25519, DH, DSA, ElGamal, BLS12-381 | Actionable (`warning`) |
| `grover-safe` | `PQC-GROVER-SAFE` | `low` | `1` / `3` | AES-256-GCM, ChaCha20-Poly1305, SHA-256/384/512, SHA3, Keccak-256, BLAKE3, HKDF, Argon2 | Inventory only |
| `pqc-ready` | `PQC-READY` | `low` | `1` / `2` / `3` / `5` | ML-KEM (FIPS 203 / Kyber), ML-DSA (FIPS 204 / Dilithium), SLH-DSA (FIPS 205 / SPHINCS+), Falcon / FN-DSA, hybrid `X25519MLKEM768` | Inventory only |

`--cbom` emits a standards-compliant **CycloneDX 1.6** document (`bomFormat: "CycloneDX"`, `specVersion: "1.6"`, `components[].type = "cryptographic-asset"`, `cryptoProperties.algorithmProperties`, OIDs, and `evidence.occurrences[]` file/line locations) plus a repository readiness score (`0–100%`) and letter grade (`A`–`F`, capped at `D` whenever `broken` cryptography is present).

---

## Offline Compliance Evidence Reports (`--compliance-report`)

Pass `--compliance-report <FILE>` (or `-` for Markdown on stdout), along with optional `--org <NAME>` and `--repo-label <NAME>`, to generate an auditor-ready compliance evidence bundle **100% offline** (implicitly enabling PQC CBOM discovery):

- **Auto-Format by Extension**: `.html` / `.htm` generates a self-contained, responsive, print-ready **HTML5** document (inline CSS, `@media print` pagination, zero external CDNs/fonts/scripts, strict HTML entity escaping); `.md` or `-` generates clean GitHub-Flavored Markdown.
- **Zero Source-Code Retention & Path Hygiene**: Proprietary source snippets and local host paths (drive letters, user home directories) are stripped by design — only control verdicts, rule IDs, cryptographic primitives, and sanitized repository-relative `file:line` coordinates are recorded.
- **5 Auditor-Grade Sections**:
  1. **Executive Posture & SHA-256 Attestation Header**: Overall `PASS` / `ATTENTION` / `ACTION-REQUIRED` posture, `ap` engine version, UTC RFC-3339 timestamp, active rule counts (`25` built-in + custom packs), PQC readiness grade (`A`–`F` + `%`), and a deterministic **SHA-256 Evidence Attestation Digest** over the canonical `(schema_version: 2, control_statuses, finding_fingerprints, cbom_summary)` payload.
  2. **SOC 2 Type II Control Mapping**: Maps findings to **`CC6.1`** (Logical Access & Credential Protection, including `AP-MCP-004/006/007` and `AP-AGENT-EXPLOIT-001/004`), **`CC6.6`** (System & Network Boundary Protection, including `AP-MCP-005` and `AP-AGENT-EXPLOIT-003`), **`CC7.1`** (Vulnerability & Injection Detection, including `AP-MCP-001..003/006` and `AP-AGENT-EXPLOIT-002/003`), and **`CC8.1`** (Change Management & Guard Integrity via `GUARD-REGRESSION`, `AP-MCP-007`, and `AP-AGENT-EXPLOIT-001/002`), grading each control `PASS`, `REVIEW`, or `FAIL`.
  3. **CISA / NIST CNSA 2.0 PQC Migration Matrix**: Summarizes `broken_crypto`, `quantum_vulnerable`, `grover_safe`, and `pqc_ready` counts and maps every detected algorithm to its NIST FIPS 203 (`ML-KEM-768`), FIPS 204 (`ML-DSA-65`), FIPS 205 (`SLH-DSA`), `AES-256-GCM`, or `SHA-256`/`SHA-384` migration target.
  4. **OWASP MCP / Agentic Server Guardrails (`AP-MCP-001..007`)**: Explicit 7-row verification checklist across shell execution, dynamic SQL, filesystem containment, environment/secret isolation, public/CORS network bindings, MIOU startup exfil & tool-description poisoning, and Pluto branch-protection/CI-gate & wildcard auto-approval bypasses.
  5. **Autonomous Agent Exploit & Vertical-Escape Guardrails (`AP-AGENT-EXPLOIT-001..004`)**: Explicit 4-row checklist across sandbox/hook bypasses, linker/host tampering, host lockout & covert persistence, and local credential harvesting exfiltration.

---

## Offline EU Cyber Resilience Act (EU CRA) Evidence Pack (`--cra-pack <OUT_DIR>`)

Pass `--cra-pack <DIR>` (with optional `--org` and `--repo-label`) to generate a deterministic, 100% offline, zero-source-retention EU CRA (Regulation (EU) 2024/2847) compliance directory bundle (auto-creating `<DIR>` and implicitly enabling rules + PQC):

1. **`bom-cyclonedx-1.6.json`**: Unified **CycloneDX 1.6 SBOM + CBOM** aligned with German **BSI TR-03183-2** core fields (`bomFormat`, `specVersion`, `serialNumber`, `version`, `metadata.{timestamp,lifecycles,tools,supplier,component,properties}`, `components`, `dependencies`) — statically parses `Cargo.toml`/`Cargo.lock`, `package.json`/`package-lock.json`, `go.mod`, `requirements.txt`/`pyproject.toml` (PURLs, licenses, lockfile SHA-256/SHA-512 hashes, dependency edges) and merges 10-language AST PQC `cryptoProperties`.
2. **`enisa-article14-24h-early-warning.{md,json}`**: EU CRA Article 14(2)(a) **24-hour early warning** template pre-filled with scan timestamp, computed `+24h` statutory deadline, component PURLs, zero-source critical/high findings, risk counters (`Agent Exploit`, `OWASP MCP`, `PQC`, `CWE`), and EU CSIRT / ENISA Single Reporting Platform (SRP) checklist placeholders.
3. **`enisa-article14-72h-notification.{md,json}`**: EU CRA Article 14(2)(b) **72-hour vulnerability notification** template pre-filled with `+72h` deadline, severity assessment, preliminary impact analysis, interim mitigations, CVD/patch-plan placeholders (plus Art. 14(2)(c) 14-day anchor), and EU CRA / SOC 2 / CISA CNSA 2.0 cross-mapping.
4. **`audit.chain.jsonl`**: Pure-Rust **BLAKE3 tamper-evident hash-chained audit log** linking every evidence entry sequentially (`ap guard chain-verify`, `ap guard pack`, and `ap ui` chain status).
5. **`MANIFEST.sha256`**: Deterministic `sha256sum -c`-compatible SHA-256 verification manifest (`<sha256>  <filename>`) covering the generated evidence files across the **7-file** `--cra-pack` bundle (explicitly self-excluding `MANIFEST.sha256` itself and written atomically last).

### Tamper-Evident Audit Chain, OAuth/`id_token` Guardrails & ACP Readiness (`v2.116.0`)

- **BLAKE3 Hash-Chained Audit (`audit.chain.jsonl`)**: `ap guard chain-verify` validates sequential BLAKE3 links across `ap guard pack`, `ap scan --cra-pack`, and the `127.0.0.1` `ap ui` dashboard.
- **OAuth / `id_token` Bypass Guardrails & Per-Client MCP Audit**: Enforces `id_token`/OAuth validation guardrails and records per-client MCP callback audit entries without leaking credentials or local paths.
- **Antigravity ACP Readiness (`agy acp --stdio`)**: Ready for stdio Agent Client Protocol integration alongside the **39-tool** `ap mcp` catalog (including 0-`anyOf` `ap_run_batch` DAG execution).

---

## Official GitHub Action (`action.yml`)

Add deterministic PR security gating + GitHub Code Scanning annotations in 15 lines of YAML (downloads the official `ap-x86_64-unknown-linux-musl.tar.gz` release asset and enforces strict `SHA256SUMS` verification before execution):

```yaml
name: Security Scan
on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write

jobs:
  ap-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - name: Run ap deterministic security scan
        id: ap
        uses: xgbtxy/ap@main
        with:
          path: "."
          diff-ref: ${{ github.event_name == 'pull_request' && format('{0}...HEAD', github.event.pull_request.base.sha) || '' }}
          sarif-file: "ap-scan.sarif"
          pqc: "true"
          cbom-file: "cbom.cdx.json"
          compliance-report: "compliance-evidence.html"
          cra-pack: "eu-cra-pack"
          org: "Acme Corp"
          fail-on: "high"
          upload-sarif: "true"
```

---

## Custom & Commercial Pro Rulepacks (`--rulepack`)

### Rulepack JSON Schema (`schema_version: 1`)

See [`examples/custom-rulepack.example.json`](../examples/custom-rulepack.example.json) for a working template:

```json
{
  "schema_version": 1,
  "pack_name": "custom-org-baseline",
  "rules": [
    {
      "id": "ORG-PY-UNSAFE-YAML",
      "languages": ["python"],
      "severity": "high",
      "cwe": "CWE-502",
      "title": "Unsafe PyYAML deserialization without SafeLoader",
      "remediation": "Replace `yaml.load(...)` with `yaml.safe_load(...)` or pass `Loader=yaml.SafeLoader`.",
      "pattern": "\\byaml\\.load\\s*\\(",
      "require_absent": "\\bSafeLoader\\b",
      "exclude_paths": ["tests/*", "scripts/dev/*"]
    }
  ]
}
```

### Security Hardening on `--rulepack`

- **Anti-ReDoS Gate**: Every `pattern` and `require_absent` expression is compiled via `RegexBuilder::size_limit(1 << 20)` (`1 MiB` DFA cap) — linear-time finite automata only, zero catastrophic backtracking.
- **Bounded File & Symlink Shield**: Rejects files `> 2 MB` and refuses symlink traversal on both `--rulepack` inputs and scanned workspace paths.

### Pro Rulepack (Commercial License — Creem.io Checkout)

Teams needing extended high-signal rulepacks (DeFi/Web3 protocol invariants, cloud/IAM boundary leaks, unsafe FFI/memory patterns, and framework auth bypasses) can license the offline **Pro Rulepack**:

- **Checkout (Creem.io — International Cards & Alipay Supported)**: `https://creem.io/checkout/ap-pro-rulepack` *(commercial checkout slot)*
- **Zero-Upload Local Usage**: Download your licensed `pro-rules.json` and run locally or in private CI:
  ```bash
  ap scan . --rulepack ./pro-rules.json --sarif ap-pro.sarif --fail-on high
  ```
  Your source code never leaves your machine or CI runner.
