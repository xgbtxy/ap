# `ap scan` — Zero-Token Deterministic Static Security Scanner

`ap scan` (also accessible via `ap atlas surface --rules`) is a pure-Rust, zero-dependency, deterministic static security scanner built directly into the single `ap` binary. It runs in milliseconds at **0 LLM tokens** and **100% offline** (zero source-code upload), combining Tree-sitter AST scope analysis, comment/string/test masking, Git-diff line scoping, Guard-Regression detection, OASIS SARIF 2.1.0 export, and extensible JSON rulepacks.

---

## Open-Core Tiers: Free MIT Core vs. Pro Rulepack

| Capability | Open-Source Core (`MIT`, Free) | Pro Rulepack (`--rulepack`, Commercial) |
| :--- | :--- | :--- |
| **Execution Privacy** | **100% Local & Offline** (0 cloud upload) | **100% Local & Offline** (`ap scan . --rulepack ./pro-rules.json`) |
| **Built-in High-Precision Rules** | **14 deterministic zero-FP CWE rules** across C/C++, Rust, Go, TS/JS & Python | **Extended deep-audit rulepacks** (Web3/DeFi, Cloud/IAM, FFI/Systems & API Auth) |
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

# 5. Structured JSON output (combines 10-language attack surface + guard_regressions + security_findings)
ap scan . --json
ap atlas surface . --rules --diff-days 14 --json
```

### Exit Codes

- `0`: Scan completed and no findings reached `--fail-on` threshold (default `--fail-on none`).
- `1`: One or more `security_findings` or `guard_regressions` met or exceeded `--fail-on` (`critical`, `high`, `medium`, or `low`), or target path was not found. Note: `--sarif` is always written before exiting `1`.
- `2`: Invalid CLI flag, malformed `--rulepack` JSON, oversized regex (`> 1 MiB` compiled DFA), oversized target file (`> 2 MB`), or rejected symlink traversal.

---

## Built-in 14 Deterministic Zero-FP Security Rules

Every built-in rule automatically skips test/fixture/benchmark paths, generated protobuf/bundle artifacts, comments, and Rust `#[cfg(test)]` / `#[test]` blocks, and verifies surrounding AST/scope guards before reporting:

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

When `--diff-days` or `--diff-ref` is supplied, `ap scan` also emits **`GUARD-REGRESSION`** (`CWE-284/CWE-693`, `high`) in both CLI output and SARIF 2.1.0 whenever a commit deletes an existing security/bounds/reentrancy guard without restoring it in the same hunk.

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
