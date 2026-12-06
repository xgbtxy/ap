#!/usr/bin/env python3
"""Unit tests for the zero-dependency `ap-codemode` reference adapter."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from codemode_index import (
    CodeModeCatalog,
    ExecSecurityPolicy,
    ToolSpec,
    build_fused_envelope,
    estimate_tokens,
    tokenize,
    validate_pipeline,
)


def _make_sample_catalog(n_extra: int = 96) -> CodeModeCatalog:
    tools = [
        ToolSpec(
            id="cli:coord",
            kind="cli-cmd",
            name="coord",
            source="bin/coord-ctl.ps1",
            usage="coord [pulse|leases|plan-lint] [--json]",
            summary="Coordinator telemetry deck with active file leases and HTTP 404/429 radar.",
            description=(
                "Sub-second coordinator telemetry deck inspecting active intra-swarm file leases, "
                "rollover meters, and language-server 404/429 error detection."
            ),
            params=("action", "group", "json"),
            tags=("coord", "lease", "leases", "404", "429", "pulse"),
            input_schema={
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["pulse", "leases", "plan-lint"],
                        "description": "Read-only coordinator inspection subcommand.",
                    },
                    "group": {"type": "string", "description": "Workspace group identifier."},
                    "json": {"type": "boolean", "default": True, "description": "Emit JSON."},
                },
                "additionalProperties": False,
            },
        ),
        ToolSpec(
            id="mcp:cockpit_coord_leases",
            kind="mcp-tool",
            name="cockpit_coord_leases",
            source="plugins/core/server/cockpit-mcp.mjs",
            usage="mcp:core/cockpit_coord_leases",
            summary="Read active intra-swarm file leases and coordinator rollover meters.",
            description="Zero-spawn reader of intra-swarm file lease files and rollover counters.",
            params=(),
            tags=("mcp", "cockpit", "coord", "leases", "rollover"),
        ),
        ToolSpec(
            id="bin:swarm-healer",
            kind="script",
            name="swarm-healer.ps1",
            source="bin/swarm-healer.ps1",
            usage="swarm-healer.ps1 -DryRun -Json",
            summary="Detects stalled swarm workers, HTTP 404/429 bursts, and turn budget limits.",
            description="Scans swarm state for 404/429 retries and worker turn cap alerts.",
            params=("DryRun", "Json"),
            tags=("swarm", "healer", "404", "429", "budget"),
        ),
        ToolSpec(
            id="cli:dag",
            kind="cli-cmd",
            name="dag",
            source="bin/task-dag.ps1",
            usage="dag [status|ready] [--json]",
            summary="Executable Task-DAG status and disjoint ready wave planner.",
            description="Computes task dependency graph health, cycles, and ready wave batches.",
            params=("action", "group", "json"),
            tags=("dag", "tasks", "wave", "ready"),
        ),
    ]
    for i in range(n_extra):
        tools.append(
            ToolSpec(
                id=f"tool:diag_{i:03d}",
                kind="cli-cmd",
                name=f"diag_tool_{i:03d}",
                source=f"bin/diag_{i:03d}.ps1",
                usage=f"diag_tool_{i:03d} --mode check --format json",
                summary=f"Diagnostic probe #{i} checking subsystem health metrics, caches, and schemas.",
                description=(
                    f"Subsystem diagnostic #{i} inspecting runtime telemetry counters, cache sizes, "
                    f"process memory budgets, and schema compliance across workspace module {i}."
                ),
                params=("mode", "format", "timeout", "verbose"),
                tags=("diag", "health", f"module{i}"),
            )
        )
    return CodeModeCatalog.build(tools)


class TestTokenizerAndCatalog(unittest.TestCase):
    def test_tokenize_splits_camel_and_plurals(self) -> None:
        toks = tokenize("cockpitCoordLeases heal-404")
        self.assertIn("cockpit", toks)
        self.assertIn("coord", toks)
        self.assertIn("leases", toks)
        self.assertIn("lease", toks)
        self.assertIn("404", toks)

    def test_catalog_search_compression_and_latency(self) -> None:
        cat = _make_sample_catalog(96)
        self.assertEqual(cat.data["total_tools"], 100)
        self.assertGreater(cat.data["full_schema_est_tokens"], 10000)

        res = cat.search("lease 404", top=3)
        self.assertTrue(res["ok"])
        self.assertEqual(res["returned_count"], 3)
        # Tool matching BOTH 'lease' and '404' must rank #1
        self.assertEqual(res["results"][0]["id"], "cli:coord")
        self.assertEqual(res["results"][0]["matched_terms"], ["404", "lease"])
        # Empirical schema compression must exceed 90%
        self.assertGreater(res["compression_pct"], 90.0)
        # Sub-25ms local BM25 search
        self.assertLess(res["elapsed_ms"], 25.0)

    def test_catalog_save_and_reload_roundtrip(self) -> None:
        cat = _make_sample_catalog(20)
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "codemode_catalog.json"
            cat.save(p)
            reloaded = CodeModeCatalog.load(p)
            res = reloaded.search("dag wave", top=2)
            self.assertEqual(res["results"][0]["id"], "cli:dag")
            self.assertGreater(res["compression_pct"], 80.0)


class TestExecSecurityValidator(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = ExecSecurityPolicy(
            denied_path_patterns=(
                r"(?i)(?:^|[\s\"'=;/\\(\[{,])x:(?:[\\/]|$)",
                r"(?i)/restricted/",
            )
        )

    def test_valid_two_step_pipeline(self) -> None:
        steps = json.dumps(
            [
                {"id": "dag_check", "cmd": "dag", "args": ["status"]},
                {"id": "guard_check", "cmd": "guard", "args": ["-DryRun"]},
            ]
        )
        res = validate_pipeline(steps, self.policy)
        self.assertTrue(res["ok"])
        self.assertEqual(res["exit_code"], 0)
        self.assertEqual(res["steps_total"], 2)
        self.assertFalse(res["restricted_touched"])

    def test_blocks_policy_restricted_path(self) -> None:
        steps = json.dumps([{"cmd": "status", "args": ["X:\\vault\\secret.txt"]}])
        res = validate_pipeline(steps, self.policy)
        self.assertFalse(res["ok"])
        self.assertEqual(res["exit_code"], 2)
        self.assertEqual(res["violation_code"], "POLICY_PATH_BLOCKED")
        self.assertFalse(res["restricted_touched"])

    def test_blocks_managed_config_json(self) -> None:
        steps = json.dumps([{"cmd": "status", "args": ["/home/demo/.app/config.json"]}])
        res = validate_pipeline(steps, self.policy)
        self.assertFalse(res["ok"])
        self.assertEqual(res["exit_code"], 2)
        self.assertEqual(res["violation_code"], "CONFIG_JSON_BLOCKED")

    def test_blocks_shell_metacharacters(self) -> None:
        payloads = [
            [{"cmd": "dag", "args": ["status; whoami"]}],
            [{"cmd": "status", "args": ["| cat /etc/passwd"]}],
            [{"cmd": "status", "args": ["& dir"]}],
            [{"cmd": "status", "args": ["$(id)"]}],
            [{"cmd": "status", "args": ["`id`"]}],
            [{"cmd": "status", "args": ["out > file.txt"]}],
        ]
        for payload in payloads:
            res = validate_pipeline(json.dumps(payload), self.policy)
            self.assertFalse(res["ok"], f"Expected block for {payload}")
            self.assertEqual(res["exit_code"], 2)
            self.assertEqual(res["violation_code"], "SHELL_METACHAR_BLOCKED")

    def test_blocks_non_allowlisted_cmd_and_mutating_flags(self) -> None:
        r1 = validate_pipeline(json.dumps([{"cmd": "bash", "args": ["-c", "id"]}]), self.policy)
        self.assertEqual(r1["exit_code"], 2)
        self.assertEqual(r1["violation_code"], "CMD_NOT_ALLOWLISTED")

        r2 = validate_pipeline(json.dumps([{"cmd": "guard", "args": ["--apply"]}]), self.policy)
        self.assertEqual(r2["exit_code"], 2)
        self.assertEqual(r2["violation_code"], "MUTATING_FLAG_BLOCKED")

        r3 = validate_pipeline(json.dumps([{"cmd": "dag", "args": ["transition"]}]), self.policy)
        self.assertEqual(r3["exit_code"], 2)
        self.assertEqual(r3["violation_code"], "MUTATING_FLAG_BLOCKED")

    def test_blocks_step_bounds(self) -> None:
        r0 = validate_pipeline("[]", self.policy)
        self.assertEqual(r0["exit_code"], 2)
        self.assertEqual(r0["violation_code"], "STEP_LIMIT_EXCEEDED")

        six_steps = [{"cmd": "status"} for _ in range(6)]
        r6 = validate_pipeline(json.dumps(six_steps), self.policy)
        self.assertEqual(r6["exit_code"], 2)
        self.assertEqual(r6["violation_code"], "STEP_LIMIT_EXCEEDED")


class TestFusedEnvelope(unittest.TestCase):
    def test_three_step_fusion_savings(self) -> None:
        big_dag = json.dumps({"ok": True, "tasks": [{"id": f"T{i}", "goal": "x" * 200} for i in range(25)]})
        big_guard = json.dumps({"ok": True, "checks": [{"id": f"C{i}", "detail": "y" * 200} for i in range(20)]})
        big_search = json.dumps({"ok": True, "results": [{"id": f"R{i}", "summary": "z" * 150} for i in range(5)]})

        env = build_fused_envelope(
            [
                {"id": "s1", "cmd": "dag", "ok": True, "exit_code": 0, "raw_stdout": big_dag, "summary": {"total": 25}},
                {"id": "s2", "cmd": "guard", "ok": True, "exit_code": 0, "raw_stdout": big_guard, "summary": {"pass": 20}},
                {"id": "s3", "cmd": "search", "ok": True, "exit_code": 0, "raw_stdout": big_search, "summary": {"hits": 5}},
            ]
        )
        self.assertTrue(env["ok"])
        self.assertEqual(env["steps_passed"], 3)
        self.assertGreater(env["raw_stdout_est_tokens"], 2500)
        self.assertLess(env["fused_output_est_tokens"], 250)
        self.assertGreater(env["fusion_savings_pct"], 90.0)
        self.assertEqual(estimate_tokens("abcd"), 1)


if __name__ == "__main__":
    unittest.main()
