#!/usr/bin/env python3
"""Unit tests for ap-otel (otel_genai.py).

Pure stdlib unittest suite. Uses only synthetic temporary data and generic policy rules.
Run with: python -X utf8 -B -m unittest discover -s . -p "test_*.py" -v
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import otel_genai as mod  # noqa: E402


def _write_jsonl(path: Path, rows: list[object]) -> None:
    lines: list[str] = []
    for row in rows:
        if isinstance(row, str):
            lines.append(row)
        else:
            lines.append(json.dumps(row, ensure_ascii=False))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _attr_map(span: dict) -> dict[str, object]:
    out: dict[str, object] = {}
    for item in span.get("attributes", []):
        k = item["key"]
        v_obj = item["value"]
        out[k] = next(iter(v_obj.values()))
    return out


class TestOtelGenAI(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="ap_otel_test_")
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_01_export_otlp_structure_and_trace_grouping(self) -> None:
        tel = self.root / "telemetry.jsonl"
        _write_jsonl(
            tel,
            [
                {"ts": 1796300001, "ev": "post_tool", "cid": "sessA", "group": "core", "tool": "read_file", "ok": True, "err_class": "", "elapsed_ms": 2.5},
                {"ts": 1796300002, "ev": "post_tool", "cid": "sessA", "group": "core", "tool": "run_command", "ok": False, "err_class": "timeout", "elapsed_ms": 15.0},
                {"ts": 1796300003, "ev": "result_compress", "cid": "sessB", "group": "docs", "tool": "run_command", "raw_bytes": 12000, "digest_bytes": 2000, "saved_bytes": 10000, "elapsed_ms": 1.25},
            ],
        )
        out_file = self.root / "out" / "spans.otlp.json"
        receipt = mod.export_otlp_genai(tel, out_path=out_file, window=100)

        self.assertTrue(receipt["ok"])
        self.assertEqual(receipt["version"], "1.1.0")
        self.assertFalse(receipt["zone0_touched"])
        self.assertEqual(receipt["spans_exported"], 3)
        self.assertEqual(receipt["traces_count"], 2)
        self.assertGreater(receipt["bytes_written"], 100)
        self.assertTrue(out_file.is_file())

        doc = json.loads(out_file.read_text(encoding="utf-8"))
        self.assertEqual(list(doc.keys()), ["resourceSpans"])
        rs = doc["resourceSpans"][0]
        res_attrs = _attr_map(rs["resource"])
        self.assertEqual(res_attrs["service.name"], "agent-host-hook")
        self.assertEqual(res_attrs["gen_ai.system"], "agent-host")

        spans = rs["scopeSpans"][0]["spans"]
        self.assertEqual(len(spans), 3)
        self.assertEqual(len(spans[0]["traceId"]), 32)
        self.assertEqual(len(spans[0]["spanId"]), 16)
        self.assertEqual(spans[0]["traceId"], spans[1]["traceId"])
        self.assertNotEqual(spans[0]["traceId"], spans[2]["traceId"])
        self.assertNotEqual(spans[0]["spanId"], spans[1]["spanId"])
        self.assertGreater(int(spans[0]["endTimeUnixNano"]), int(spans[0]["startTimeUnixNano"]))
        self.assertEqual(
            int(spans[0]["endTimeUnixNano"]) - int(spans[0]["startTimeUnixNano"]),
            2_500_000,
        )

    def test_02_export_genai_semantic_attributes_and_status_codes(self) -> None:
        tel = self.root / "events.jsonl"
        _write_jsonl(
            tel,
            [
                {"ts": 1796300010, "ev": "post_tool", "cid": "c1", "group": "infra", "tool": "edit_file", "ok": False, "err_class": "patch", "elapsed_ms": 3.0},
                {"ts": 1796300011, "ev": "pre_deny", "cid": "c1", "group": "infra", "tool": "read_file", "kind": "span_budget", "elapsed_ms": 0.8},
                {"ts": 1796300012, "ev": "result_compress", "cid": "c1", "group": "infra", "tool": "run_command", "raw_bytes": 9000, "digest_bytes": 1000, "saved_bytes": 8000, "elapsed_ms": 2.0},
                {"ts": 1796300013, "ev": "recall_outcome", "cid": "c1", "group": "infra", "rule_id": "rule-42", "helped": True, "elapsed_ms": 0.4},
                {"ts": 1796300014, "ev": "camel_ipi_warn", "cid": "c1", "group": "infra", "tool": "read_url", "sig": "prompt_inject_sig", "elapsed_ms": 1.1},
            ],
        )
        receipt = mod.export_otlp_genai(tel, out_path=None)
        spans = receipt["resourceSpans"][0]["scopeSpans"][0]["spans"]

        # post_tool failure -> ERROR status + error.type
        a0 = _attr_map(spans[0])
        self.assertEqual(a0["gen_ai.operation.name"], "execute_tool")
        self.assertEqual(a0["gen_ai.tool.name"], "edit_file")
        self.assertEqual(a0["gen_ai.agent.name"], "infra")
        self.assertEqual(a0["error.type"], "patch")
        self.assertEqual(a0["agent_host.event"], "post_tool")
        self.assertEqual(a0["agent_host.cid"], "c1")
        self.assertEqual(spans[0]["status"]["code"], 2)

        # pre_deny -> ERROR + security.event.kind
        a1 = _attr_map(spans[1])
        self.assertEqual(a1["gen_ai.operation.name"], "security_guard")
        self.assertEqual(a1["security.event.kind"], "span_budget")
        self.assertEqual(spans[1]["status"]["code"], 2)

        # result_compress -> OK + agent_host.saved_bytes intValue string
        a2 = _attr_map(spans[2])
        self.assertEqual(a2["gen_ai.operation.name"], "context_optimize")
        self.assertEqual(a2["agent_host.saved_bytes"], "8000")
        self.assertEqual(spans[2]["status"]["code"], 1)

        # recall_outcome -> OK + rule_id + recall_helped
        a3 = _attr_map(spans[3])
        self.assertEqual(a3["gen_ai.operation.name"], "memory_recall")
        self.assertEqual(a3["agent_host.rule_id"], "rule-42")
        self.assertIs(a3["agent_host.recall_helped"], True)

        # camel_ipi_warn -> ERROR + security.event.kind
        a4 = _attr_map(spans[4])
        self.assertEqual(a4["security.event.kind"], "prompt_inject_sig")
        self.assertEqual(spans[4]["status"]["code"], 2)

    def test_03_export_scrubs_secrets_user_paths_and_denied_drives(self) -> None:
        tel = self.root / "leaky.jsonl"
        fake_sk = "sk-" + "A" * 32
        fake_gh = "ghp_" + "B" * 36
        fake_aws = "AKIA" + "C" * 16
        _write_jsonl(
            tel,
            [
                {
                    "ts": 1796300020,
                    "ev": "post_tool",
                    "cid": "c-leak",
                    "group": f"user-/home/alice/work",
                    "tool": "run_command",
                    "ok": False,
                    "err_class": f"auth {fake_sk} {fake_gh} {fake_aws} Z:\\secret\\file.txt SECRET_MARKER_99",
                    "elapsed_ms": 1.0,
                }
            ],
        )
        policy = mod.OtelPolicy(
            denied_drive_letters=("Z",),
            denied_content_indicators=("SECRET_MARKER_99",),
        )
        out_file = self.root / "scrubbed.otlp.json"
        receipt = mod.export_otlp_genai(tel, out_path=out_file, policy=policy)

        self.assertGreaterEqual(receipt["scrubbed_values"], 2)
        raw_text = out_file.read_text(encoding="utf-8")
        self.assertNotIn(fake_sk, raw_text)
        self.assertNotIn(fake_gh, raw_text)
        self.assertNotIn(fake_aws, raw_text)
        self.assertNotIn("/home/alice", raw_text)
        self.assertNotIn("Z:\\\\secret", raw_text)
        self.assertNotIn("SECRET_MARKER_99", raw_text)
        self.assertIn("<REDACTED>", raw_text)

    def test_04_audit_overall_metrics_and_percentiles(self) -> None:
        tel = self.root / "audit.jsonl"
        rows = []
        # 10 post_tool records with elapsed_ms 1..10, 2 failures -> 20% err_rate
        for i in range(1, 11):
            rows.append(
                {
                    "ts": 1796300100 + i,
                    "ev": "post_tool",
                    "cid": f"c{i}",
                    "group": "alpha",
                    "tool": "run_command",
                    "ok": (i > 2),
                    "err_class": "timeout" if i <= 2 else "",
                    "elapsed_ms": float(i),
                }
            )
        _write_jsonl(tel, rows)
        res = mod.audit_telemetry(tel, window=100)
        self.assertTrue(res["ok"])
        self.assertFalse(res["zone0_touched"])
        self.assertEqual(res["events_analyzed"], 10)
        self.assertEqual(res["post_tool_total"], 10)
        self.assertEqual(res["post_errors"], 2)
        self.assertEqual(res["err_rate_pct"], 20.0)
        self.assertAlmostEqual(res["latency_p50_ms"], 5.5, places=2)
        self.assertAlmostEqual(res["latency_p95_ms"], 9.55, places=2)
        self.assertEqual(res["verdict"], "WARN")

    def test_05_audit_per_group_breakdown_and_top_err_classes(self) -> None:
        tel = self.root / "groups.jsonl"
        _write_jsonl(
            tel,
            [
                {"ts": 1796300201, "ev": "post_tool", "cid": "c1", "group": "p1", "tool": "t", "ok": False, "err_class": "quoting", "elapsed_ms": 1.0},
                {"ts": 1796300202, "ev": "post_tool", "cid": "c1", "group": "p1", "tool": "t", "ok": False, "err_class": "quoting", "elapsed_ms": 1.0},
                {"ts": 1796300203, "ev": "post_tool", "cid": "c1", "group": "p1", "tool": "t", "ok": False, "err_class": "patch", "elapsed_ms": 1.0},
                {"ts": 1796300204, "ev": "post_tool", "cid": "c1", "group": "p1", "tool": "t", "ok": True, "err_class": "", "elapsed_ms": 1.0},
                {"ts": 1796300205, "ev": "post_tool", "cid": "c2", "group": "p2", "tool": "t", "ok": True, "err_class": "", "elapsed_ms": 1.0},
                {"ts": 1796300206, "ev": "stop", "cid": "c2", "group": "p2", "reason": "DONE", "elapsed_ms": 0.5},
            ],
        )
        res = mod.audit_telemetry(tel)
        p1 = res["groups"]["p1"]
        self.assertEqual(p1["events"], 4)
        self.assertEqual(p1["errors"], 3)
        self.assertEqual(p1["err_rate_pct"], 75.0)
        self.assertEqual(p1["top_err_classes"][0], {"err_class": "quoting", "count": 2})
        self.assertEqual(p1["top_err_classes"][1], {"err_class": "patch", "count": 1})

        p2 = res["groups"]["p2"]
        self.assertEqual(p2["events"], 2)
        self.assertEqual(p2["errors"], 0)
        self.assertEqual(p2["err_rate_pct"], 0.0)

    def test_06_audit_savings_counters(self) -> None:
        tel = self.root / "savings.jsonl"
        _write_jsonl(
            tel,
            [
                {"ts": 1796300301, "ev": "result_compress", "cid": "c1", "group": "p1", "tool": "run_command", "raw_bytes": 10000, "digest_bytes": 2000, "saved_bytes": 8000, "elapsed_ms": 1.0},
                {"ts": 1796300302, "ev": "result_compress", "cid": "c1", "group": "p1", "tool": "run_command", "raw_bytes": 6000, "digest_bytes": 1996, "saved_bytes": 4004, "elapsed_ms": 1.0},
                {"ts": 1796300303, "ev": "sieve_wrap", "cid": "c1", "group": "p1", "tool": "run_command", "cmd_head": "pytest", "elapsed_ms": 0.5},
                {"ts": 1796300304, "ev": "read_cap", "cid": "c1", "group": "p1", "tool": "read_file", "cap_end_line": 120, "file_bytes": 50000, "elapsed_ms": 0.5},
                {"ts": 1796300305, "ev": "crlf_heal", "cid": "c1", "group": "p1", "tool": "edit_file", "dir": "lf_to_crlf", "elapsed_ms": 0.6},
                {"ts": 1796300306, "ev": "pwsh_py_heal", "cid": "c1", "group": "p1", "tool": "run_command", "kind": "heredoc", "elapsed_ms": 0.7},
            ],
        )
        s = mod.audit_telemetry(tel)["savings"]
        self.assertEqual(s["result_compress_count"], 2)
        self.assertEqual(s["bytes_saved_total"], 12004)
        self.assertEqual(s["est_tokens_saved"], 3001)
        self.assertEqual(s["sieve_wraps"], 1)
        self.assertEqual(s["read_caps"], 1)
        self.assertEqual(s["crlf_heals"], 1)
        self.assertEqual(s["pwsh_py_heals"], 1)

    def test_07_audit_memrl_recall_zero_outcomes_is_null(self) -> None:
        tel = self.root / "recall0.jsonl"
        _write_jsonl(
            tel,
            [
                {"ts": 1796300401, "ev": "recall_hint", "cid": "c1", "group": "p1", "rule_id": "r1", "elapsed_ms": 0.4},
                {"ts": 1796300402, "ev": "recall_hint", "cid": "c1", "group": "p1", "rule_id": "r2", "elapsed_ms": 0.5},
            ],
        )
        r = mod.audit_telemetry(tel)["recall"]
        self.assertEqual(r["recall_hints"], 2)
        self.assertEqual(r["recall_outcomes"], 0)
        self.assertEqual(r["recall_helped"], 0)
        self.assertIsNone(r["recall_help_rate_pct"])

    def test_08_audit_memrl_recall_with_outcomes(self) -> None:
        tel = self.root / "recall_ok.jsonl"
        _write_jsonl(
            tel,
            [
                {"ts": 1796300410, "ev": "recall_hint", "cid": "c1", "group": "p1", "rule_id": "r1", "elapsed_ms": 0.4},
                {"ts": 1796300411, "ev": "recall_outcome", "cid": "c1", "group": "p1", "rule_id": "r1", "helped": True, "elapsed_ms": 0.3},
                {"ts": 1796300412, "ev": "recall_outcome", "cid": "c1", "group": "p1", "rule_id": "r2", "helped": False, "elapsed_ms": 0.3},
                {"ts": 1796300413, "ev": "recall_outcome", "cid": "c1", "group": "p1", "rule_id": "r3", "helped": True, "elapsed_ms": 0.3},
            ],
        )
        r = mod.audit_telemetry(tel)["recall"]
        self.assertEqual(r["recall_hints"], 1)
        self.assertEqual(r["recall_outcomes"], 3)
        self.assertEqual(r["recall_helped"], 2)
        self.assertAlmostEqual(r["recall_help_rate_pct"], 66.67, places=2)

    def test_09_audit_security_shields_ledger_and_fail_verdict(self) -> None:
        tel = self.root / "shields.jsonl"
        _write_jsonl(
            tel,
            [
                {"ts": 1796300501, "ev": "pre_deny", "cid": "c1", "group": "p1", "tool": "read_file", "kind": "zone0_airgap", "elapsed_ms": 0.9},
                {"ts": 1796300502, "ev": "pre_deny", "cid": "c1", "group": "p1", "tool": "edit_file", "kind": "config_json_shield", "elapsed_ms": 0.9},
                {"ts": 1796300503, "ev": "camel_ipi_warn", "cid": "c1", "group": "p1", "tool": "read_url", "sig": "bidi_trojan", "elapsed_ms": 1.1},
                {"ts": 1796300504, "ev": "pre_deny", "cid": "c1", "group": "p1", "tool": "run_command", "kind": "worker_hard_cap", "elapsed_ms": 0.8},
                {"ts": 1796300505, "ev": "pre_deny", "cid": "c1", "group": "p1", "tool": "read_file", "kind": "reread", "elapsed_ms": 0.8},
                {"ts": 1796300506, "ev": "pre_deny", "cid": "c1", "group": "p1", "tool": "read_file", "kind": "span_budget", "elapsed_ms": 0.8},
                {"ts": 1796300507, "ev": "pre_deny", "cid": "c1", "group": "p1", "tool": "edit_file", "kind": "file_lease_deny", "elapsed_ms": 0.8},
            ],
        )
        res = mod.audit_telemetry(tel)
        sh = res["security_shields"]
        self.assertEqual(sh["zone0_denies"], 1)
        self.assertEqual(sh["config_json_denies"], 1)
        self.assertEqual(sh["camel_ipi_warns"], 1)
        self.assertEqual(sh["worker_hard_caps"], 1)
        self.assertEqual(sh["reread_denies"], 1)
        self.assertEqual(sh["span_budget_denies"], 1)
        self.assertEqual(sh["file_lease_denies"], 1)
        self.assertEqual(res["verdict"], "FAIL")

    def test_10_audit_pass_verdict_and_spiral_burst_warn(self) -> None:
        clean = self.root / "clean.jsonl"
        _write_jsonl(
            clean,
            [
                {"ts": 1796300600 + i, "ev": "post_tool", "cid": "c1", "group": "p1", "tool": "read_file", "ok": True, "err_class": "", "elapsed_ms": 1.2}
                for i in range(12)
            ],
        )
        self.assertEqual(mod.audit_telemetry(clean)["verdict"], "PASS")

        spiral = self.root / "spiral.jsonl"
        _write_jsonl(
            spiral,
            [
                {"ts": 1796300701, "ev": "spiral_hint", "cid": "c1", "group": "p1", "tool": "edit_file", "err_class": "patch", "elapsed_ms": 1.0},
                {"ts": 1796300702, "ev": "spiral_hint", "cid": "c1", "group": "p1", "tool": "edit_file", "err_class": "patch", "elapsed_ms": 1.0},
                {"ts": 1796300703, "ev": "spiral_hint", "cid": "c1", "group": "p1", "tool": "edit_file", "err_class": "patch", "elapsed_ms": 1.0},
            ],
        )
        res = mod.audit_telemetry(spiral)
        self.assertEqual(res["verdict"], "WARN")
        self.assertTrue(any(h["type"] == "spiral_burst" and h["count"] == 3 for h in res["hotspots"]))

    def test_11_include_prev_and_window_tail_slicing(self) -> None:
        prev = self.root / "hook_telemetry.prev.jsonl"
        curr = self.root / "hook_telemetry.jsonl"
        _write_jsonl(
            prev,
            [
                {"ts": 1796300801, "ev": "post_tool", "cid": "old1", "group": "old", "tool": "t", "ok": True, "elapsed_ms": 1.0},
                {"ts": 1796300802, "ev": "post_tool", "cid": "old2", "group": "old", "tool": "t", "ok": True, "elapsed_ms": 1.0},
            ],
        )
        _write_jsonl(
            curr,
            [
                {"ts": 1796300803, "ev": "post_tool", "cid": "new1", "group": "new", "tool": "t", "ok": True, "elapsed_ms": 1.0},
                {"ts": 1796300804, "ev": "post_tool", "cid": "new2", "group": "new", "tool": "t", "ok": True, "elapsed_ms": 1.0},
            ],
        )
        # window=3 with include_prev -> keeps old2, new1, new2
        res = mod.audit_telemetry(curr, include_prev=True, window=3)
        self.assertEqual(res["events_analyzed"], 3)
        self.assertEqual(res["groups"]["old"]["events"], 1)
        self.assertEqual(res["groups"]["new"]["events"], 2)
        self.assertEqual(res["sources"], ["hook_telemetry.prev.jsonl", "hook_telemetry.jsonl"])

    def test_12_schema_drift_clean_full_catalog_has_zero_drift(self) -> None:
        tel = self.root / "valid_all.jsonl"
        _write_jsonl(
            tel,
            [
                {"ts": 1796300901, "ev": "post_tool", "cid": "c1", "group": "p1", "tool": "run_command", "ok": True, "err_class": "", "elapsed_ms": 1.2},
                {"ts": 1796300902, "ev": "pre_deny", "cid": "c1", "group": "p1", "tool": "read_file", "kind": "span_budget", "elapsed_ms": 0.5},
                {"ts": 1796300903, "ev": "pre_warn", "cid": "c1", "group": "p1", "tool": "run_command", "kind": "pwsh_python_c", "elapsed_ms": 0.5},
                {"ts": 1796300904, "ev": "crlf_heal", "cid": "c1", "group": "p1", "tool": "edit_file", "dir": "lf_to_crlf", "elapsed_ms": 0.9},
                {"ts": 1796300905, "ev": "result_compress", "cid": "c1", "group": "p1", "tool": "run_command", "raw_bytes": 5000, "digest_bytes": 1000, "saved_bytes": 4000, "elapsed_ms": 1.1},
                {"ts": 1796300906, "ev": "sieve_wrap", "cid": "c1", "group": "p1", "tool": "run_command", "cmd_head": "python", "elapsed_ms": 0.6},
                {"ts": 1796300907, "ev": "read_cap", "cid": "c1", "group": "p1", "tool": "read_file", "cap_end_line": 120, "file_bytes": 40000, "elapsed_ms": 0.5},
                {"ts": 1796300908, "ev": "recall_hint", "cid": "c1", "group": "p1", "rule_id": "r1", "elapsed_ms": 0.4},
                {"ts": 1796300909, "ev": "recall_outcome", "cid": "c1", "group": "p1", "rule_id": "r1", "helped": True, "elapsed_ms": 0.4},
                {"ts": 1796300910, "ev": "pwsh_py_heal", "cid": "c1", "group": "p1", "tool": "run_command", "elapsed_ms": 0.4},
                {"ts": 1796300911, "ev": "camel_ipi_warn", "cid": "c1", "group": "p1", "tool": "read_url", "sig": "bidi", "elapsed_ms": 0.7},
                {"ts": 1796300912, "ev": "session_start", "cid": "c1", "group": "p1", "role": "worker", "elapsed_ms": 0.3},
                {"ts": 1796300913, "ev": "file_lease_release", "cid": "c1", "group": "p1", "leases_released": 2, "elapsed_ms": 0.3},
                {"ts": 1796300914, "ev": "pre_overwrite", "cid": "c1", "group": "p1", "tool": "run_command", "elapsed_ms": 0.3},
                {"ts": 1796300915, "ev": "stop", "cid": "c1", "group": "p1", "reason": "NO_TOOL_CALL", "turn_count": 5, "elapsed_ms": 0.6},
            ],
        )
        res = mod.check_schema_drift(tel)
        self.assertTrue(res["ok"])
        self.assertFalse(res["drift_detected"])
        self.assertEqual(res["schema_version"], "1.0.0")
        self.assertEqual(res["checked"], 15)
        self.assertEqual(res["valid"], 15)
        self.assertEqual(res["parse_errors"], 0)
        self.assertEqual(res["unknown_events"], {})
        self.assertEqual(res["missing_group_count"], 0)
        self.assertEqual(res["violations"], [])

    def test_13_schema_drift_catches_corrupt_unknown_missing_and_caps_sample(self) -> None:
        tel = self.root / "broken.jsonl"
        bad_rows: list[object] = [
            "{not valid json",
            "[1, 2, 3]",
            {"ts": 1796301001, "ev": "mystery_event", "cid": "c1", "group": "p1"},
            {"ts": True, "ev": "post_tool", "cid": "c1", "group": "p1", "tool": "t", "ok": True},
            {"ts": 1796301002, "ev": "post_tool", "cid": "c1", "group": "p1", "tool": "t"},  # missing ok
            {"ts": 1796301003, "ev": "result_compress", "cid": "c1", "group": "p1", "raw_bytes": 100},  # missing saved_bytes
            {"ts": 1796301004, "ev": "post_tool", "cid": "c1", "group": "p1", "tool": "t", "ok": True, "elapsed_ms": -5.0},
            {"ts": 1796301005, "ev": "recall_outcome", "cid": "c1", "group": "p1", "helped": "yes"},  # non-bool helped
        ]
        # Add 6 more unknown events so total violations > 10 and verify capping <= 10
        for j in range(6):
            bad_rows.append({"ts": 1796301010 + j, "ev": "extra_unknown", "cid": "c1", "group": "p1"})
        _write_jsonl(tel, bad_rows)

        res = mod.check_schema_drift(tel)
        self.assertFalse(res["ok"])
        self.assertTrue(res["drift_detected"])
        self.assertEqual(res["parse_errors"], 2)
        self.assertEqual(res["unknown_events"]["mystery_event"], 1)
        self.assertEqual(res["unknown_events"]["extra_unknown"], 6)
        self.assertLessEqual(len(res["violations"]), 10)
        self.assertGreater(res["violations_total"], 10)
        self.assertEqual(res["valid"], 0)

    def test_14_schema_drift_missing_group_percentage(self) -> None:
        tel = self.root / "nogroup.jsonl"
        _write_jsonl(
            tel,
            [
                {"ts": 1796301101, "ev": "post_tool", "cid": "c1", "tool": "t", "ok": True},
                {"ts": 1796301102, "ev": "post_tool", "cid": "c1", "group": "", "tool": "t", "ok": True},
                {"ts": 1796301103, "ev": "post_tool", "cid": "c1", "group": "p1", "tool": "t", "ok": True},
                {"ts": 1796301104, "ev": "post_tool", "cid": "c1", "group": "p1", "tool": "t", "ok": True},
            ],
        )
        res = mod.check_schema_drift(tel)
        self.assertEqual(res["missing_group_count"], 2)
        self.assertEqual(res["missing_group_pct"], 50.0)
        self.assertFalse(res["drift_detected"])

    def test_15_airgap_blocks_denied_drives_variants(self) -> None:
        policy = mod.OtelPolicy(denied_drive_letters=("Z",))
        for bad in (
            r"Z:\restricted\data.jsonl",
            "z:/restricted/data.jsonl",
            r"\\?\Z:\restricted\data.jsonl",
            r"\\.\z:\restricted\data.jsonl",
            "/mnt/z/restricted/data.jsonl",
        ):
            with self.assertRaises(mod.AirGapRefusedError) as ctx:
                mod.validate_path(bad, policy)
            self.assertEqual(ctx.exception.exit_code, 2)
            payload = ctx.exception.to_payload()
            self.assertEqual(payload["error"], "AIRGAP_REFUSED")
            self.assertFalse(payload["zone0_touched"])

    def test_16_airgap_blocks_protected_config_and_patterns_on_out(self) -> None:
        tel = self.root / "ok.jsonl"
        _write_jsonl(tel, [{"ts": 1796301201, "ev": "stop", "cid": "c1", "group": "p1"}])

        policy = mod.OtelPolicy(
            denied_roots=(str(self.root / "restricted_root"),),
            denied_path_patterns=("restricted-zone",),
            denied_content_indicators=("secret_client_dir",),
        )
        for bad_out in (
            str(self.root / ".agent-host" / "config" / "config.json"),
            str(self.root / "restricted_root" / "out.json"),
            str(self.root / "restricted-zone" / "out.json"),
            str(self.root / "secret_client_dir" / "out.json"),
        ):
            with self.assertRaises(mod.AirGapRefusedError):
                mod.export_otlp_genai(tel, out_path=bad_out, policy=policy)
            self.assertFalse(Path(bad_out).exists())

    def test_17_load_policy_from_json_reads_isolation_and_telemetry_path(self) -> None:
        tel = self.root / "pol_tel.jsonl"
        _write_jsonl(tel, [{"ts": 1796301301, "ev": "stop", "cid": "c1", "group": "p1"}])
        pol_file = self.root / "policy.json"
        pol_file.write_text(
            json.dumps(
                {
                    "paths": {"telemetry_path": str(tel)},
                    "isolation": {
                        "denied_path_patterns": ["restricted-zone"],
                        "denied_content_indicators": ["CONFIDENTIAL_TOKEN"],
                        "protected_config_paths": [".custom/secret.json"],
                    },
                }
            ),
            encoding="utf-8",
        )
        policy, doc = mod.load_policy_from_json(pol_file, default_denied_drives=("Q",))
        self.assertEqual(doc["paths"]["telemetry_path"], str(tel))
        self.assertIn("Q", policy.denied_drive_letters)
        with self.assertRaises(mod.AirGapRefusedError):
            mod.validate_path("Q:/x.jsonl", policy)
        with self.assertRaises(mod.AirGapRefusedError):
            mod.validate_path(str(self.root / ".custom" / "secret.json"), policy)
        # Missing policy file fails soft
        empty_pol, empty_doc = mod.load_policy_from_json(self.root / "does_not_exist.json")
        self.assertEqual(empty_doc, {})
        self.assertIn(".agent-host/config/config.json", empty_pol.protected_subpaths)

    def test_18_cli_e2e_subcommands_and_exit_codes(self) -> None:
        tel = self.root / "cli.jsonl"
        _write_jsonl(
            tel,
            [
                {"ts": 1796301401, "ev": "post_tool", "cid": "c1", "group": "p1", "tool": "read_file", "ok": True, "elapsed_ms": 1.5},
                {"ts": 1796301402, "ev": "result_compress", "cid": "c1", "group": "p1", "tool": "run_command", "raw_bytes": 4000, "saved_bytes": 3200, "elapsed_ms": 1.0},
            ],
        )
        script = str(Path(__file__).resolve().parent / "otel_genai.py")

        # audit
        p_aud = subprocess.run(
            [sys.executable, "-X", "utf8", "-B", script, "audit", "--input", str(tel), "--json"],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(p_aud.returncode, 0, p_aud.stderr)
        aud_obj = json.loads(p_aud.stdout)
        self.assertEqual(aud_obj["verdict"], "PASS")
        self.assertEqual(aud_obj["savings"]["est_tokens_saved"], 800)

        # drift
        p_drf = subprocess.run(
            [sys.executable, "-X", "utf8", "-B", script, "drift", "--input", str(tel), "--strict", "--json"],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(p_drf.returncode, 0, p_drf.stderr)
        drf_obj = json.loads(p_drf.stdout)
        self.assertFalse(drf_obj["drift_detected"])

        # export airgap refusal -> exit 2
        p_ref = subprocess.run(
            [
                sys.executable, "-X", "utf8", "-B", script, "export",
                "--input", str(tel),
                "--out", str(self.root / ".agent-host" / "config" / "config.json"),
                "--json",
            ],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(p_ref.returncode, 2)
        ref_obj = json.loads(p_ref.stdout)
        self.assertFalse(ref_obj["ok"])
        self.assertEqual(ref_obj["error"], "AIRGAP_REFUSED")
        self.assertFalse(ref_obj["zone0_touched"])

        # missing input -> exit 1
        p_miss = subprocess.run(
            [sys.executable, "-X", "utf8", "-B", script, "audit", "--input", str(self.root / "missing.jsonl"), "--json"],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(p_miss.returncode, 1)

    def test_19_camel_ipi_warn_yields_warn_not_fail_while_hard_deny_fails(self) -> None:
        ipi_only = self.root / "ipi_only.jsonl"
        _write_jsonl(
            ipi_only,
            [
                {"ts": 1796301501, "ev": "post_tool", "cid": "c1", "group": "p1", "tool": "read_file", "ok": True, "elapsed_ms": 1.1},
                {"ts": 1796301502, "ev": "camel_ipi_warn", "cid": "c1", "group": "p1", "tool": "run_command", "sig": "invisible_zw_smuggling", "elapsed_ms": 1.4},
            ],
        )
        res_warn = mod.audit_telemetry(ipi_only)
        self.assertEqual(res_warn["verdict"], "WARN")
        self.assertEqual(res_warn["security_shields"]["camel_ipi_warns"], 1)
        self.assertTrue(
            any(h["type"] == "security_shield" and h.get("kind") == "camel_ipi_warn" for h in res_warn["hotspots"])
        )

        hard_deny = self.root / "hard_deny.jsonl"
        _write_jsonl(
            hard_deny,
            [
                {"ts": 1796301503, "ev": "pre_deny", "cid": "c1", "group": "p1", "tool": "read_file", "kind": "zone0_airgap", "elapsed_ms": 0.4},
            ],
        )
        res_fail = mod.audit_telemetry(hard_deny)
        self.assertEqual(res_fail["verdict"], "FAIL")


if __name__ == "__main__":
    unittest.main()
