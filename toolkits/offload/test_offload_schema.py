#!/usr/bin/env python3
"""Unit tests for ap-offload schema validation, air-gap guard, secret scrubber, and planner.

Pure stdlib unittest suite (Python 3.10+). Uses only synthetic test vectors.
Run with: python -X utf8 -B -m unittest discover -s . -v
"""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from offload_schema import (  # noqa: E402
    AirGapPolicy,
    MAX_SCHEMA_DEPTH,
    MAX_SCHEMA_ERRORS,
    VERSION,
    build_backend_plan,
    extract_json_payload,
    scrub_secrets,
    validate_offload_inputs,
    validate_schema,
    validate_schema_definition,
)


SAMPLE_POLICY = AirGapPolicy(
    denied_path_prefixes=("Z:/vault", "/restricted/airgap"),
    denied_tokens=("secret_client_alpha", "internal_ledger"),
    denied_filenames=("config.json", "secrets.json", "vault.db"),
)

SAMPLE_SCHEMA = {
    "type": "object",
    "required": ["summary", "score", "ok", "tags"],
    "additionalProperties": False,
    "properties": {
        "summary": {"type": "string", "minLength": 3},
        "score": {"type": "number", "minimum": 0, "maximum": 100},
        "ok": {"type": "boolean"},
        "tags": {
            "type": "array",
            "minItems": 1,
            "items": {"type": "string"},
        },
        "severity": {"type": "string", "enum": ["low", "medium", "high"]},
        "meta": {
            "type": "object",
            "required": ["retries"],
            "properties": {"retries": {"type": "integer", "minimum": 0}},
        },
    },
}


class TestOffloadSchemaValidation(unittest.TestCase):
    def test_valid_nested_payload_passes(self) -> None:
        payload = {
            "summary": "All health checks passed",
            "score": 98.5,
            "ok": True,
            "tags": ["smoke", "sandbox"],
            "severity": "low",
            "meta": {"retries": 0},
        }
        self.assertEqual(validate_schema_definition(SAMPLE_SCHEMA), [])
        self.assertEqual(validate_schema(payload, SAMPLE_SCHEMA), [])

    def test_missing_required_fields_reported_with_jsonpath(self) -> None:
        payload = {"summary": "Partial"}
        errs = validate_schema(payload, SAMPLE_SCHEMA)
        self.assertEqual(len(errs), 3)
        self.assertTrue(any("$.score" in e for e in errs))
        self.assertTrue(any("$.ok" in e for e in errs))
        self.assertTrue(any("$.tags" in e for e in errs))

    def test_basic_type_mismatches_and_bool_is_not_number(self) -> None:
        # Python treats bool as a subclass of int; validator MUST reject bool for number/integer!
        payload = {
            "summary": "Check bool trap",
            "score": True,
            "ok": "yes",
            "tags": [123],
            "meta": {"retries": False},
        }
        errs = validate_schema(payload, SAMPLE_SCHEMA)
        self.assertTrue(any("$.score" in e and "boolean" in e for e in errs))
        self.assertTrue(any("$.ok" in e and "string" in e for e in errs))
        self.assertTrue(any("$.tags[0]" in e and "integer" in e for e in errs))
        self.assertTrue(any("$.meta.retries" in e and "boolean" in e for e in errs))

    def test_additional_properties_and_enum_and_bounds(self) -> None:
        payload = {
            "summary": "Hi",
            "score": 150,
            "ok": True,
            "tags": [],
            "severity": "critical",
            "unexpected": 42,
        }
        errs = validate_schema(payload, SAMPLE_SCHEMA)
        self.assertTrue(any("minLength" in e for e in errs))
        self.assertTrue(any("maximum" in e for e in errs))
        self.assertTrue(any("minItems" in e for e in errs))
        self.assertTrue(any("enum" in e for e in errs))
        self.assertTrue(any("$.unexpected" in e for e in errs))

    def test_extract_json_from_fenced_markdown_and_reject_garbage(self) -> None:
        fenced = (
            "Here is your answer:\n"
            "```text\nnot json\n```\n"
            "```json\n{\"summary\":\"Done\",\"score\":90,\"ok\":true,\"tags\":[\"a\"]}\n```"
        )
        ok, parsed, err = extract_json_payload(fenced)
        self.assertTrue(ok)
        self.assertEqual(err, "")
        self.assertEqual(validate_schema(parsed, SAMPLE_SCHEMA), [])

        ok_bad, parsed_bad, err_bad = extract_json_payload("plain text without json")
        self.assertFalse(ok_bad)
        self.assertIsNone(parsed_bad)
        self.assertIn("not valid JSON", err_bad)

    def test_dos_hardening_depth_cap_error_cap_and_payload_limit(self) -> None:
        # Deeply nested instance and schema must fail cleanly without RecursionError
        deep_obj: dict = {}
        deep_schema: dict = {"type": "object", "properties": {}}
        cur_obj = deep_obj
        cur_schema = deep_schema
        for _ in range(MAX_SCHEMA_DEPTH + 10):
            nxt_obj: dict = {}
            nxt_schema: dict = {"type": "object", "properties": {}}
            cur_obj["a"] = nxt_obj
            cur_schema["properties"]["a"] = nxt_schema
            cur_obj = nxt_obj
            cur_schema = nxt_schema

        def_errs = validate_schema_definition(deep_schema)
        self.assertTrue(any("maximum schema nesting depth" in e for e in def_errs))

        val_errs = validate_schema(deep_obj, deep_schema)
        self.assertTrue(any("maximum nesting depth" in e for e in val_errs))

        # Huge invalid array must cap reported errors at MAX_SCHEMA_ERRORS
        big_arr = [123] * (MAX_SCHEMA_ERRORS + 250)
        arr_errs = validate_schema(big_arr, {"type": "array", "items": {"type": "string"}})
        self.assertEqual(len(arr_errs), MAX_SCHEMA_ERRORS)

        # Oversized payload rejected before JSON parsing
        ok_big, _, err_big = extract_json_payload('{"a": 1}', max_bytes=4)
        self.assertFalse(ok_big)
        self.assertIn("max payload limit", err_big)

        # Adversarial fence input must complete in linear time (zero ReDoS)
        adversarial = "```json\n" + ("} " * 8000)
        t0 = time.perf_counter()
        ok_adv, _, _ = extract_json_payload(adversarial)
        elapsed = time.perf_counter() - t0
        self.assertFalse(ok_adv)
        self.assertLess(elapsed, 0.5)


class TestAirGapDenylistGuard(unittest.TestCase):
    def test_blocks_restricted_prefix_in_cwd_fail_closed(self) -> None:
        hit = validate_offload_inputs(cwd="Z:\\vault\\subdir", prompt="Hello", policy=SAMPLE_POLICY)
        self.assertIsNotNone(hit)
        assert hit is not None
        self.assertEqual(hit.exit_code, 2)
        self.assertFalse(hit.zone0_touched)
        self.assertEqual(hit.field, "cwd")
        self.assertEqual(hit.rule, "airgap_denied_prefix")

    def test_blocks_denied_token_in_prompt_and_prompt_file(self) -> None:
        hit_prompt = validate_offload_inputs(
            cwd="/workspace/clean",
            prompt="Inspect secret_client_alpha records",
            policy=SAMPLE_POLICY,
        )
        self.assertIsNotNone(hit_prompt)
        assert hit_prompt is not None
        self.assertEqual(hit_prompt.exit_code, 2)
        self.assertEqual(hit_prompt.field, "prompt")

        hit_pf = validate_offload_inputs(
            cwd="/workspace/clean",
            prompt_file="/workspace/internal_ledger/prompt.txt",
            policy=SAMPLE_POLICY,
        )
        self.assertIsNotNone(hit_pf)
        assert hit_pf is not None
        self.assertEqual(hit_pf.exit_code, 2)
        self.assertEqual(hit_pf.field, "prompt_file")

    def test_blocks_managed_config_json_in_schema_path(self) -> None:
        hit = validate_offload_inputs(
            cwd="/workspace/clean",
            prompt="Summarize",
            schema_path="/home/dev/.agent/config.json",
            policy=SAMPLE_POLICY,
        )
        self.assertIsNotNone(hit)
        assert hit is not None
        self.assertEqual(hit.exit_code, 2)
        self.assertFalse(hit.zone0_touched)
        self.assertEqual(hit.rule, "managed_config_json_protected")

    def test_allows_clean_workspace_inputs(self) -> None:
        hit = validate_offload_inputs(
            cwd="/workspace/project",
            prompt="Generate a structured build report",
            prompt_file="/workspace/project/prompts/triage.txt",
            schema_path="/workspace/project/schemas/report..v2.schema.json",
            receipt_path="offload_receipt.json",
            policy=SAMPLE_POLICY,
        )
        self.assertIsNone(hit)

    def test_blocks_path_traversal_device_prefixes_and_control_chars(self) -> None:
        drive_policy = AirGapPolicy(
            denied_path_prefixes=("X:/", "Z:/vault", "/restricted/airgap"),
            denied_filenames=("config.json", "secrets.json"),
        )
        cases = [
            # Disguised traversal collapsing into a denied prefix
            ({"cwd": "/restricted/safe/../airgap/job"}, "cwd", "airgap_denied_prefix"),
            ({"cwd": "Z:/public/../vault/item"}, "cwd", "airgap_denied_prefix"),
            # Win32 extended/device path prefix bypass attempts
            ({"cwd": "\\\\?\\X:\\secret"}, "cwd", "airgap_denied_prefix"),
            ({"cwd": "\\\\.\\X:\\secret"}, "cwd", "airgap_denied_prefix"),
            ({"prompt": "Inspect \\\\?\\X:\\secret\\file.txt"}, "prompt", "airgap_denied_prefix"),
            # Generic parent traversal & percent-encoded traversal on path fields
            ({"cwd": "/workspace/../../etc/passwd"}, "cwd", "path_traversal_blocked"),
            ({"schema_path": "../outside/schema.json"}, "schema", "path_traversal_blocked"),
            ({"receipt_path": "../../evil_receipt.json"}, "receipt_path", "path_traversal_blocked"),
            ({"prompt_file": "/workspace/%2e%2e/secret.txt"}, "prompt_file", "path_traversal_blocked"),
            # Receipt path targeting protected config.json
            ({"receipt_path": "/home/dev/.gemini/config/config.json"}, "receipt_path", "managed_config_json_protected"),
            # Control chars / null byte injection on path fields
            ({"cwd": "/workspace/clean\x00/evil"}, "cwd", "path_control_char"),
            ({"schema_path": "/workspace/a.json\n--extra"}, "schema", "path_control_char"),
        ]
        for kwargs, expected_field, expected_rule in cases:
            with self.subTest(kwargs=kwargs):
                hit = validate_offload_inputs(policy=drive_policy, **kwargs)
                self.assertIsNotNone(hit)
                assert hit is not None
                self.assertEqual(hit.exit_code, 2)
                self.assertFalse(hit.zone0_touched)
                self.assertEqual(hit.field, expected_field)
                self.assertEqual(hit.rule, expected_rule)

    def test_drive_prefix_allows_rust_std_and_typed_params_while_blocking_real_drive_paths(self) -> None:
        drive_policy = AirGapPolicy(
            denied_path_prefixes=("X:/", "Z:/vault"),
            denied_tokens=("restricted_tenant_alpha", "project_codename_99"),
            denied_filenames=("config.json", "secrets.json"),
        )
        # Positive cases: Rust std::fs::read, typed parameter `x: u32`, and code comments citing bare config.json MUST pass
        rust_and_comment_prompt = (
            "use std::fs;\n"
            "use std::io::Read;\n"
            "fn days_from_civil(y: i64, m: u32, x: u32) -> i64 {\n"
            "    // Never mutate live config.json directly.\n"
            "    let _ = std::fs::read(\"README.md\");\n"
            "    y + (m as i64) + (x as i64)\n"
            "}\n"
        )
        self.assertIsNone(
            validate_offload_inputs(
                cwd="/workspace/rust-crate",
                prompt=rust_and_comment_prompt,
                prompt_file="/workspace/rust-crate/audit.txt",
                schema_path="/workspace/rust-crate/audit.schema.json",
                policy=drive_policy,
            )
        )

        # Negative cases: actual X: drive paths, managed .gemini/config/config.json, and denied tokens MUST fail-closed
        blocked_prompts = [
            ("X:\\secret", "airgap_denied_prefix"),
            ("Inspect \"X:/foo\" now", "airgap_denied_prefix"),
            ("Cwd=X:\\", "airgap_denied_prefix"),
            ("Open `X:/archive/item.txt`", "airgap_denied_prefix"),
            ("file:///X:/vault/note.md", "airgap_denied_prefix"),
            ("/mnt/x/restricted/file.txt", "airgap_denied_prefix"),
            ("Edit ~/.gemini/config/config.json", "managed_config_json_protected"),
            ("Read /home/dev/.gemini/config/config.json", "managed_config_json_protected"),
            ("Check restricted_tenant_alpha data", "denied_sensitive_token"),
            ("Inspect project_codename_99 report", "denied_sensitive_token"),
        ]
        for bad_prompt, expected_rule in blocked_prompts:
            with self.subTest(prompt=bad_prompt):
                hit = validate_offload_inputs(
                    cwd="/workspace/clean",
                    prompt=bad_prompt,
                    policy=drive_policy,
                )
                self.assertIsNotNone(hit)
                assert hit is not None
                self.assertEqual(hit.exit_code, 2)
                self.assertFalse(hit.zone0_touched)
                self.assertEqual(hit.field, "prompt")
                self.assertEqual(hit.rule, expected_rule)

        # Standalone drive root on cwd and bare config.json on path fields MUST fail-closed
        for kwargs, expected_field, expected_rule in [
            ({"cwd": "X:", "prompt": "Audit"}, "cwd", "airgap_denied_prefix"),
            ({"cwd": "X:\\", "prompt": "Audit"}, "cwd", "airgap_denied_prefix"),
            ({"cwd": "/workspace/clean", "prompt_file": "/workspace/clean/config.json"}, "prompt_file", "managed_config_json_protected"),
            ({"cwd": "/workspace/clean", "schema_path": "config.json"}, "schema", "managed_config_json_protected"),
        ]:
            with self.subTest(kwargs=kwargs):
                hit = validate_offload_inputs(policy=drive_policy, **kwargs)
                self.assertIsNotNone(hit)
                assert hit is not None
                self.assertEqual(hit.exit_code, 2)
                self.assertFalse(hit.zone0_touched)
                self.assertEqual(hit.field, expected_field)
                self.assertEqual(hit.rule, expected_rule)

    def test_policy_from_dict_rejects_bare_string_fields(self) -> None:
        with self.assertRaises(ValueError):
            AirGapPolicy.from_dict({"denied_path_prefixes": "Z:/vault"})


class TestSecretScrubber(unittest.TestCase):
    def test_scrubs_all_supported_secret_families_and_is_idempotent(self) -> None:
        # Build synthetic test tokens dynamically to keep source obviously synthetic
        sk_key = "sk-" + "a1B2c3D4e5F6g7H8i9J0k1L2"
        gh_tok = "ghp_" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
        aws_key = "AKIA" + "0123456789ABCDEF"
        bearer_val = "eyJhbGciOiJIUzI1NiJ9.synthetic_payload.sig123456"
        hex64_key = "0x" + ("ab12cd34" * 8)
        pem_hdr = "-----" + "BEGIN RSA " + "PRIVATE KEY" + "-----"
        pem_ftr = "-----" + "END RSA " + "PRIVATE KEY" + "-----"
        pem_block = (
            f"{pem_hdr}\n"
            "MIIBOgIBAAJBALsyntheticKeyBodyLine00000000000001\n"
            f"{pem_ftr}"
        )
        raw = (
            f"api={sk_key}\n"
            f"gh={gh_tok}\n"
            f"aws={aws_key}\n"
            f"Authorization: Bearer {bearer_val}\n"
            f"priv={hex64_key}\n"
            f"{pem_block}\n"
        )
        cleaned = scrub_secrets(raw)
        for secret in (sk_key, gh_tok, aws_key, bearer_val, hex64_key, "syntheticKeyBodyLine"):
            self.assertNotIn(secret, cleaned)
        self.assertIn("[REDACTED:API_KEY]", cleaned)
        self.assertIn("[REDACTED:GITHUB_TOKEN]", cleaned)
        self.assertIn("[REDACTED:AWS_ACCESS_KEY]", cleaned)
        self.assertIn("Bearer [REDACTED:BEARER_TOKEN]", cleaned)
        self.assertIn("[REDACTED:HEX_PRIVATE_KEY]", cleaned)
        self.assertIn("[REDACTED:PEM_PRIVATE_KEY]", cleaned)
        # Idempotent on repeated calls
        self.assertEqual(scrub_secrets(cleaned), cleaned)

    def test_scrub_preserves_benign_text_and_40_hex_addresses(self) -> None:
        evm_addr = "0x" + ("1234abcd" * 5)  # 40 hex chars (address, not 64-hex private key)
        benign = (
            f"Contract address {evm_addr} uses task-description-abcdef1234567890 "
            "and Authorization: Bearer <redacted> with short ghp_demo."
        )
        self.assertEqual(scrub_secrets(benign), benign)
        self.assertEqual(scrub_secrets(""), "")

    def test_scrub_is_linear_time_under_adversarial_unclosed_pem_and_tokens(self) -> None:
        unclosed_pem = "-----" + "BEGIN " + "PRIVATE KEY" + "-----\n"
        t0 = time.perf_counter()
        out_pem = scrub_secrets((unclosed_pem * 2000) + "SUPER_SECRET_TRUNCATED_KEY_BODY")
        out_tok = scrub_secrets(("Bearer " + ("A" * 50000) + " ") + ("sk-" + ("x" * 20000) + " "))
        elapsed = time.perf_counter() - t0
        self.assertLess(elapsed, 0.5)
        self.assertNotIn("SUPER_SECRET_TRUNCATED_KEY_BODY", out_pem)
        self.assertIn("[REDACTED:PEM_PRIVATE_KEY]", out_pem)
        self.assertIn("[REDACTED:BEARER_TOKEN]", out_tok)
        self.assertIn("[REDACTED:API_KEY]", out_tok)


class TestBackendCommandBuilder(unittest.TestCase):
    def test_pi_clean_plan_enforces_pi_zone_lean_and_winjob_cage(self) -> None:
        code, env = build_backend_plan(
            backend="pi-clean",
            prompt="Audit logs",
            cwd="/workspace/project",
            timeout_sec=120,
            memory_limit_mb=768,
            schema_path="/workspace/project/out.schema.json",
            policy=SAMPLE_POLICY,
            dry_run=True,
        )
        self.assertEqual(code, 0)
        self.assertTrue(env["ok"])
        self.assertEqual(env["version"], VERSION)
        self.assertFalse(env["zone0_touched"])
        self.assertTrue(env["sandbox_receipt"]["caged"])
        self.assertEqual(env["output"]["env_enforced"], {"PI_ZONE": "clean"})
        argv = env["output"]["argv"]
        self.assertIn("--memory-limit-mb", argv)
        self.assertIn("768", argv)
        self.assertIn("--timeout-sec", argv)
        self.assertIn("120", argv)
        self.assertIn("--no-reparse-cwd", argv)
        self.assertIn("--json-receipt", argv)
        self.assertIn("-Lean", argv)

    def test_plan_scrub_option_redacts_prompt_and_passes_winjob_flag(self) -> None:
        leak = "sk-" + "SecretTestValue1234567890"
        code, env = build_backend_plan(
            backend="pi-clean",
            prompt=f"Analyze error with key {leak}",
            cwd="/workspace/project",
            policy=SAMPLE_POLICY,
            scrub=True,
            dry_run=True,
        )
        self.assertEqual(code, 0)
        self.assertTrue(env["ok"])
        self.assertTrue(env["sandbox_receipt"]["scrub_secrets"])
        argv = env["output"]["argv"]
        self.assertIn("--scrub-secrets", argv)
        self.assertNotIn(leak, " ".join(argv))
        self.assertIn("[REDACTED:API_KEY]", argv[-1])

    def test_agy_cli_plan_wraps_headless_print_and_json_schema(self) -> None:
        code, env = build_backend_plan(
            backend="agy-cli",
            prompt="Classify diff",
            cwd="/workspace/project",
            schema_path="/workspace/project/diff.schema.json",
            policy=SAMPLE_POLICY,
            dry_run=True,
        )
        self.assertEqual(code, 0)
        self.assertTrue(env["ok"])
        self.assertFalse(env["zone0_touched"])
        argv = env["output"]["argv"]
        self.assertIn("--no-reparse-cwd", argv)
        self.assertIn("--print", argv)
        self.assertIn("--disable-slash-commands", argv)
        self.assertIn("--json-schema", argv)
        self.assertIn("/workspace/project/diff.schema.json", argv)

    def test_grant_api_missing_env_returns_actionable_error_and_zero_hardcoded_keys(self) -> None:
        code_live, env_live = build_backend_plan(
            backend="grant-api",
            prompt="Summarize",
            cwd="/workspace/project",
            env={},
            policy=SAMPLE_POLICY,
            dry_run=False,
        )
        self.assertEqual(code_live, 2)
        self.assertFalse(env_live["ok"])
        self.assertEqual(env_live["error_code"], "GRANT_API_ENV_UNSET")
        self.assertEqual(env_live["output"]["hardcoded_keys"], 0)
        self.assertEqual(len(env_live["output"]["missing_env"]), 3)
        self.assertFalse(env_live["zone0_touched"])

        # Configured env builds clean redacted plan
        code_ok, env_ok = build_backend_plan(
            backend="grant-api",
            prompt="Summarize",
            cwd="/workspace/project",
            env={
                "AGENT_OS_GRANT_API_URL": "https://api.example.invalid/v1",
                "AGENT_OS_GRANT_API_KEY": "demo-bearer-token-placeholder",
                "AGENT_OS_GRANT_API_MODEL": "gpt-mini-test",
            },
            policy=SAMPLE_POLICY,
            dry_run=True,
        )
        self.assertEqual(code_ok, 0)
        self.assertTrue(env_ok["ok"])
        self.assertEqual(env_ok["output"]["endpoint"], "https://api.example.invalid/v1/chat/completions")
        self.assertNotIn("demo-bearer-token-placeholder", str(env_ok))

    def test_invalid_backend_and_blocked_cwd_or_receipt_fail_closed(self) -> None:
        code_bad, env_bad = build_backend_plan(
            backend="unknown-backend",
            prompt="Hello",
            cwd="/workspace/project",
            policy=SAMPLE_POLICY,
        )
        self.assertEqual(code_bad, 2)
        self.assertFalse(env_bad["ok"])
        self.assertEqual(env_bad["error_code"], "INVALID_BACKEND")

        code_z0, env_z0 = build_backend_plan(
            backend="pi-clean",
            prompt="Hello",
            cwd="/restricted/airgap/job",
            policy=SAMPLE_POLICY,
        )
        self.assertEqual(code_z0, 2)
        self.assertFalse(env_z0["ok"])
        self.assertFalse(env_z0["zone0_touched"])
        self.assertEqual(env_z0["error_code"], "AIRGAP_SECURITY_BLOCK")

        code_rcpt, env_rcpt = build_backend_plan(
            backend="pi-clean",
            prompt="Hello",
            cwd="/workspace/project",
            receipt_path="../../escaped.json",
            policy=SAMPLE_POLICY,
        )
        self.assertEqual(code_rcpt, 2)
        self.assertFalse(env_rcpt["ok"])
        self.assertEqual(env_rcpt["blocked_field"], "receipt_path")
        self.assertEqual(env_rcpt["blocked_rule"], "path_traversal_blocked")

    def test_cli_scrub_and_validate_subcommands(self) -> None:
        script = str(Path(__file__).resolve().parent / "offload_schema.py")
        tok = "AKIA" + "9876543210FEDCBA"
        res = subprocess.run(
            [sys.executable, "-X", "utf8", "-B", script, "scrub", "--text", f"key={tok}"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0)
        body = json.loads(res.stdout)
        self.assertTrue(body["ok"])
        self.assertTrue(body["redacted"])
        self.assertEqual(body["text"], "key=[REDACTED:AWS_ACCESS_KEY]")

        with tempfile.TemporaryDirectory(prefix="ap_offload_cli_") as tmp:
            root = Path(tmp)
            schema_f = root / "s.json"
            input_f = root / "in.json"
            schema_f.write_text(json.dumps({"type": "object", "required": ["ok"]}), encoding="utf-8")
            input_f.write_text('{"ok": true}', encoding="utf-8")
            res_v = subprocess.run(
                [
                    sys.executable,
                    "-X",
                    "utf8",
                    "-B",
                    script,
                    "validate",
                    "--schema",
                    str(schema_f),
                    "--input",
                    str(input_f),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_v.returncode, 0)
            self.assertTrue(json.loads(res_v.stdout)["schema_valid"])

    def test_hardened_device_paths_nul_nan_flag_injection_and_url_scrub(self) -> None:
        # 1. Fail-closed Windows device / UNC paths & NUL in prompt
        for kwargs, expected_rule in [
            ({"cwd": r"\\?\UNC\server\share\dir"}, "windows_device_or_unc_path_blocked"),
            ({"cwd": r"\\.\GLOBALROOT\Device\Harddisk0"}, "windows_device_or_unc_path_blocked"),
            ({"cwd": "/workspace/ok", "prompt": "hi\x00there"}, "nul_byte_blocked"),
        ]:
            hit = validate_offload_inputs(policy=SAMPLE_POLICY, **kwargs)
            self.assertIsNotNone(hit)
            assert hit is not None
            self.assertEqual(hit.rule, expected_rule)

        # 2. Non-finite JSON constants (NaN / Infinity) rejected at parse & validation
        ok_nan, _, _ = extract_json_payload('{"score": NaN}')
        self.assertFalse(ok_nan)
        errs_inf = validate_schema({"score": float("inf")}, {"type": "object", "properties": {"score": {"type": "number"}}})
        self.assertTrue(errs_inf)

        # 3. agy-cli inserts '--' before leading-dash prompts and blocks leading-dash bins
        code_agy, env_agy = build_backend_plan(
            backend="agy-cli",
            prompt="--json-schema=/etc/passwd",
            cwd="/workspace/project",
            policy=SAMPLE_POLICY,
        )
        self.assertEqual(code_agy, 0)
        argv_agy = env_agy["output"]["argv"]
        idx_p = argv_agy.index("--json-schema=/etc/passwd")
        self.assertEqual(argv_agy[idx_p - 1], "--")

        code_bad_bin, env_bad_bin = build_backend_plan(
            backend="pi-clean",
            prompt="ok",
            cwd="/workspace/project",
            sandbox_bin="--evil",
            policy=SAMPLE_POLICY,
        )
        self.assertEqual(code_bad_bin, 2)
        self.assertEqual(env_bad_bin["blocked_rule"], "argument_injection_blocked")

        # 4. grant-api plan strips userinfo & query API keys from endpoint
        code_g, env_g = build_backend_plan(
            backend="grant-api",
            prompt="ok",
            cwd="/workspace/project",
            env={
                "AGENT_OS_GRANT_API_URL": "https://user:secretpass@api.example.com/v1?api_key=sk-Secret12345678901234",
                "AGENT_OS_GRANT_API_KEY": "sk-Secret12345678901234",
                "AGENT_OS_GRANT_API_MODEL": "demo-model",
            },
            policy=SAMPLE_POLICY,
        )
        self.assertEqual(code_g, 0)
        ep = env_g["output"]["endpoint"]
        self.assertEqual(ep, "https://api.example.com/v1/chat/completions")
        self.assertNotIn("secretpass", ep)
        self.assertNotIn("api_key", ep)


if __name__ == "__main__":
    unittest.main()
