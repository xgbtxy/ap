#!/usr/bin/env python3
"""ap-otel: OpenTelemetry GenAI Semantic Conventions OTLP/JSON Exporter,
Zero-Token Safety & Efficiency Audit Diagnostics, and Schema-Drift Validator.

Pure Python 3.8+ standard library (zero third-party dependencies).
Engine-vs-Policy: callers inject denied drives, roots, path patterns, content
indicators, and protected subpaths via OtelPolicy or a JSON policy file.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict, deque
from dataclasses import dataclass
import hashlib
import json
import math
import os
from pathlib import Path
import re
import sys
import time
from typing import Any, Callable, Iterable, Mapping, Sequence

VERSION = "1.1.0"
SCHEMA_VERSION = "1.0.0"

_STATUS_OK = 1
_STATUS_ERROR = 2
_SPAN_KIND_INTERNAL = 1
_SPAN_KIND_CLIENT = 3

# Built-in generic credential and user-home path scrubbers.
_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"sk-[A-Za-z0-9_-]{20,}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"A(?:KIA|SIA)[0-9A-Z]{16}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"AIza[0-9A-Za-z\-_]{25,}"),
    re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{16,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)"),
    re.compile(r"(?i)[a-z]:\\users\\[^\\\s\"']+"),
    re.compile(r"(?i)[a-z]:/users/[^/\s\"']+"),
    re.compile(r"/Users/[^/\s\"']+"),
    re.compile(r"/home/[A-Za-z0-9_.-]+"),
)

# Declarative Weaver-inspired event contract registry.
# Field spec format:
#   "str"      -> str
#   "str!"     -> non-empty str
#   "bool"     -> bool
#   "int>=0"   -> int (not bool) >= 0
#   "num>=0"   -> int|float (not bool) >= 0
#   "num>0"    -> int|float (not bool) > 0
KNOWN_EVENT_SCHEMAS: dict[str, dict[str, Any]] = {
    "post_tool": {
        "op": "execute_tool",
        "kind": _SPAN_KIND_CLIENT,
        "required": {"tool": "str!", "ok": "bool"},
        "optional": {
            "err_class": "str",
            "truncated": "bool",
            "benign_no_match": "bool",
            "consec_err": "int>=0",
            "post_tool": "int>=0",
            "post_errors": "int>=0",
        },
    },
    "pre_deny": {
        "op": "security_guard",
        "kind": _SPAN_KIND_INTERNAL,
        "required": {"kind": "str!"},
        "optional": {
            "tool": "str",
            "limit": "int>=0",
            "turn_count": "int>=0",
            "subkind": "str",
            "holder_cid": "str",
            "lease_age_s": "num>=0",
        },
    },
    "pre_warn": {
        "op": "security_guard",
        "kind": _SPAN_KIND_INTERNAL,
        "required": {"kind": "str!"},
        "optional": {"tool": "str", "trigger": "str"},
    },
    "camel_ipi_warn": {
        "op": "security_guard",
        "kind": _SPAN_KIND_INTERNAL,
        "required": {"tool": "str!"},
        "optional": {"sig": "str", "kind": "str", "severity": "str", "ipi_warns": "int>=0"},
    },
    "frozen_model_deny": {
        "op": "security_guard",
        "kind": _SPAN_KIND_INTERNAL,
        "required": {},
        "optional": {"kind": "str", "tool": "str", "model": "str"},
    },
    "result_compress": {
        "op": "context_optimize",
        "kind": _SPAN_KIND_INTERNAL,
        "required": {"raw_bytes": "int>=0", "saved_bytes": "int>=0"},
        "optional": {
            "digest_bytes": "int>=0",
            "tool": "str",
            "source": "str",
            "post_overwrites": "int>=0",
        },
    },
    "post_overwrite": {
        "op": "context_optimize",
        "kind": _SPAN_KIND_INTERNAL,
        "required": {"raw_bytes": "int>=0", "saved_bytes": "int>=0"},
        "optional": {"digest_bytes": "int>=0", "tool": "str"},
    },
    "sieve_wrap": {
        "op": "context_optimize",
        "kind": _SPAN_KIND_INTERNAL,
        "required": {"tool": "str!"},
        "optional": {"cmd_head": "str"},
    },
    "read_cap": {
        "op": "context_optimize",
        "kind": _SPAN_KIND_INTERNAL,
        "required": {"tool": "str!"},
        "optional": {"cap_end_line": "int>=0", "file_bytes": "int>=0", "read_caps": "int>=0"},
    },
    "crlf_heal": {
        "op": "auto_heal",
        "kind": _SPAN_KIND_INTERNAL,
        "required": {"tool": "str!"},
        "optional": {"dir": "str", "crlf_heals": "int>=0"},
    },
    "pwsh_py_heal": {
        "op": "auto_heal",
        "kind": _SPAN_KIND_INTERNAL,
        "required": {},
        "optional": {"tool": "str", "kind": "str", "heals": "int>=0"},
    },
    "timeout_guard": {
        "op": "auto_heal",
        "kind": _SPAN_KIND_INTERNAL,
        "required": {},
        "optional": {"tool": "str", "timeout_s": "int>=0", "timeout_guards": "int>=0"},
    },
    "recall_hint": {
        "op": "memory_recall",
        "kind": _SPAN_KIND_INTERNAL,
        "required": {},
        "optional": {
            "tool": "str",
            "err_class": "str",
            "rule_id": "str",
            "source": "str",
            "consec_err": "int>=0",
            "recall_hints": "int>=0",
        },
    },
    "recall_outcome": {
        "op": "memory_recall",
        "kind": _SPAN_KIND_INTERNAL,
        "required": {"helped": "bool"},
        "optional": {"rule_id": "str", "err_class": "str", "tool": "str"},
    },
    "spiral_hint": {
        "op": "orchestrate",
        "kind": _SPAN_KIND_INTERNAL,
        "required": {},
        "optional": {"tool": "str", "err_class": "str", "err_sig": "str", "spiral_hints": "int>=0"},
    },
    "budget_hint": {
        "op": "orchestrate",
        "kind": _SPAN_KIND_INTERNAL,
        "required": {},
        "optional": {"limit": "int>=0", "turn_count": "int>=0", "role": "str", "budget_hints": "int>=0"},
    },
    "inbox_deliver": {
        "op": "orchestrate",
        "kind": _SPAN_KIND_INTERNAL,
        "required": {},
        "optional": {"inbox_deliveries": "int>=0"},
    },
    "post_invoc_pill": {
        "op": "orchestrate",
        "kind": _SPAN_KIND_INTERNAL,
        "required": {},
        "optional": {"notice_count": "int>=0", "post_invoc_pills": "int>=0"},
    },
    "stop": {
        "op": "invoke_agent",
        "kind": _SPAN_KIND_INTERNAL,
        "required": {},
        "optional": {"reason": "str", "turn_count": "int>=0", "errors": "int>=0", "post_tool": "int>=0"},
    },
    "stop_gate_continue": {
        "op": "invoke_agent",
        "kind": _SPAN_KIND_INTERNAL,
        "required": {},
        "optional": {"kind": "str", "budget": "int>=0", "chars": "int>=0"},
    },
    "session_start": {
        "op": "invoke_agent",
        "kind": _SPAN_KIND_INTERNAL,
        "required": {},
        "optional": {"role": "str", "source": "str"},
    },
    "file_lease_release": {
        "op": "orchestrate",
        "kind": _SPAN_KIND_INTERNAL,
        "required": {},
        "optional": {"leases_released": "int>=0", "tool": "str"},
    },
    "pre_overwrite": {
        "op": "orchestrate",
        "kind": _SPAN_KIND_INTERNAL,
        "required": {},
        "optional": {"tool": "str", "kind": "str"},
    },
    "model_tier_overwrite": {
        "op": "orchestrate",
        "kind": _SPAN_KIND_INTERNAL,
        "required": {},
        "optional": {"tool": "str", "from_model": "str", "to_model": "str"},
    },
    "test_guard": {
        "op": "agent_event",
        "kind": _SPAN_KIND_INTERNAL,
        "required": {},
        "optional": {"tool": "str"},
    },
}


class AirGapRefusedError(Exception):
    """Raised when a path violates isolation or protected-file policy."""

    exit_code = 2

    def __init__(self, reason: str, target: str = "") -> None:
        super().__init__(reason)
        self.reason = reason
        self.target = target

    def to_payload(self) -> dict[str, Any]:
        return {
            "ok": False,
            "error": "AIRGAP_REFUSED",
            "reason": self.reason,
            "zone0_touched": False,
            "version": VERSION,
        }


@dataclass(frozen=True)
class OtelPolicy:
    """Engine-vs-Policy isolation and scrubbing rules."""

    denied_drive_letters: tuple[str, ...] = ()
    denied_roots: tuple[str, ...] = ()
    denied_path_patterns: tuple[str, ...] = ()
    denied_content_indicators: tuple[str, ...] = ()
    protected_subpaths: tuple[str, ...] = (".agent-host/config/config.json",)
    protected_basenames: tuple[str, ...] = ()
    extra_path_validator: Callable[[str], str | None] | None = None
    extra_scrub_fn: Callable[[str], str] | None = None


def normalize_slash_path(raw: str | os.PathLike[str]) -> str:
    text = os.fspath(raw).strip().replace("\\", "/")
    while "//" in text:
        text = text.replace("//", "/")
    return text.lower()


def _dedup_tuple(items: Iterable[str]) -> tuple[str, ...]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        s = str(item).strip()
        if not s:
            continue
        key = s.lower()
        if key not in seen:
            seen.add(key)
            out.append(s)
    return tuple(out)


def load_policy_from_json(
    policy_path: str | os.PathLike[str] | None,
    *,
    default_denied_drives: Sequence[str] = (),
    extra_path_validator: Callable[[str], str | None] | None = None,
    extra_scrub_fn: Callable[[str], str] | None = None,
) -> tuple[OtelPolicy, dict[str, Any]]:
    """Load Engine-vs-Policy configuration from JSON; fails soft if missing."""
    raw_doc: dict[str, Any] = {}
    if policy_path:
        p = Path(os.path.expanduser(os.fspath(policy_path)))
        if p.is_file():
            try:
                loaded = json.loads(p.read_text(encoding="utf-8", errors="replace"))
                if isinstance(loaded, dict):
                    raw_doc = loaded
            except Exception:
                raw_doc = {}

    iso = raw_doc.get("isolation") if isinstance(raw_doc.get("isolation"), dict) else {}

    def _collect(key: str) -> list[str]:
        vals: list[str] = []
        for container in (iso, raw_doc):
            v = container.get(key)
            if isinstance(v, list):
                vals.extend(str(x) for x in v if x)
        return vals

    denied_roots = _dedup_tuple(_collect("airgap_roots"))
    denied_patterns = _dedup_tuple(
        _collect("denied_path_patterns")
        + _collect("excluded_workspaces")
        + _collect("protected_remote_zones")
    )
    denied_indicators = _dedup_tuple(_collect("denied_content_indicators"))
    protected_subpaths = _dedup_tuple(
        [".agent-host/config/config.json"] + _collect("protected_config_paths")
    )
    denied_drives = _dedup_tuple(list(default_denied_drives) + _collect("denied_drive_letters"))

    policy = OtelPolicy(
        denied_drive_letters=denied_drives,
        denied_roots=denied_roots,
        denied_path_patterns=denied_patterns,
        denied_content_indicators=denied_indicators,
        protected_subpaths=protected_subpaths,
        protected_basenames=(),
        extra_path_validator=extra_path_validator,
        extra_scrub_fn=extra_scrub_fn,
    )
    return policy, raw_doc


def validate_path(raw_path: str | os.PathLike[str], policy: OtelPolicy | None = None) -> Path:
    """Fail-closed air-gap & protected-path check BEFORE any filesystem access."""
    pol = policy or OtelPolicy()
    raw_str = os.fspath(raw_path).strip()
    if not raw_str:
        raise AirGapRefusedError("empty_path")

    raw_slash = raw_str.replace("\\", "/")
    norm_raw = normalize_slash_path(raw_str)
    no_dev_raw = re.sub(r"^(?:\\\\|//)[.?](?:\\|/)", "", raw_slash).lower()
    no_dev_norm = re.sub(r"^/?[.?]/", "", norm_raw)

    # 1. Denied drive letters (raw prefix, Win32 device prefix, WSL mount)
    for letter in pol.denied_drive_letters:
        dl = letter.strip().rstrip(":").lower()
        if len(dl) != 1 or not dl.isalpha():
            continue
        for candidate in (norm_raw, no_dev_raw, no_dev_norm):
            if candidate == f"{dl}:" or candidate.startswith(f"{dl}:"):
                raise AirGapRefusedError("denied_drive_blocked", raw_str)
        if re.search(rf"(?:^|/)mnt/{re.escape(dl)}(?:/|$)", norm_raw):
            raise AirGapRefusedError("denied_wsl_mount_blocked", raw_str)

    # Expand and resolve path text without opening the file
    expanded = os.path.expanduser(raw_str)
    resolved_str = os.path.abspath(expanded)
    norm_full = normalize_slash_path(resolved_str)
    no_dev_full = re.sub(r"^(?:\\\\|//)[.?](?:\\|/)", "", resolved_str.replace("\\", "/")).lower()

    for letter in pol.denied_drive_letters:
        dl = letter.strip().rstrip(":").lower()
        if len(dl) != 1 or not dl.isalpha():
            continue
        if norm_full.startswith(f"{dl}:") or no_dev_full.startswith(f"{dl}:"):
            raise AirGapRefusedError("denied_resolved_drive_blocked", raw_str)

    # 2. Protected subpaths and basenames
    leaf = os.path.basename(resolved_str).lower()
    for bn in pol.protected_basenames:
        if bn and leaf == bn.strip().lower():
            raise AirGapRefusedError("protected_basename_blocked", raw_str)

    for sub in pol.protected_subpaths:
        sub_norm = normalize_slash_path(os.path.expanduser(sub)).strip("/")
        if not sub_norm:
            continue
        for cand in (norm_raw, norm_full):
            c_clean = cand.rstrip("/")
            if c_clean == sub_norm or c_clean.endswith("/" + sub_norm):
                raise AirGapRefusedError("protected_subpath_blocked", raw_str)

    # 3. Denied roots
    for root in pol.denied_roots:
        r_norm = normalize_slash_path(os.path.expanduser(root)).rstrip("/")
        if not r_norm:
            continue
        if norm_full == r_norm or norm_full.startswith(r_norm + "/"):
            raise AirGapRefusedError("denied_root_blocked", raw_str)

    # 4. Denied path patterns & content indicators
    for pat in pol.denied_path_patterns:
        p_norm = normalize_slash_path(os.path.expanduser(pat))
        p_raw = pat.strip().lower()
        if p_norm and (p_norm in norm_raw or p_norm in norm_full):
            raise AirGapRefusedError("denied_pattern_blocked", raw_str)
        if p_raw and (p_raw in raw_str.lower() or p_raw in resolved_str.lower()):
            raise AirGapRefusedError("denied_pattern_blocked", raw_str)

    for ind in pol.denied_content_indicators:
        ind_low = ind.strip().lower()
        if ind_low and (ind_low in raw_str.lower() or ind_low in resolved_str.lower()):
            raise AirGapRefusedError("denied_indicator_blocked", raw_str)

    # 5. Optional caller-supplied validator hook
    if pol.extra_path_validator is not None:
        reason = pol.extra_path_validator(raw_str)
        if reason:
            raise AirGapRefusedError(reason, raw_str)

    return Path(resolved_str)


def scrub_text(text: str, policy: OtelPolicy | None = None) -> tuple[str, bool]:
    """Scrub secrets, user paths, denied drives, and policy indicators from text."""
    pol = policy or OtelPolicy()
    out = text
    for rx in _SECRET_PATTERNS:
        out = rx.sub("<REDACTED>", out)

    for letter in pol.denied_drive_letters:
        dl = letter.strip().rstrip(":").lower()
        if len(dl) != 1 or not dl.isalpha():
            continue
        drive_rx = re.compile(
            rf"(?i)(?:(?:\\\\|//)[.?](?:\\|/))?\b{re.escape(dl)}:[/\\][^\s\"'<>|]*|/mnt/{re.escape(dl)}(?:/[^\s\"'<>|]*)?"
        )
        out = drive_rx.sub("<REDACTED>", out)

    for token in (*pol.denied_path_patterns, *pol.denied_content_indicators, *pol.denied_roots):
        t = token.strip()
        if len(t) >= 3:
            out = re.compile(re.escape(t), re.IGNORECASE).sub("<REDACTED>", out)

    if pol.extra_scrub_fn is not None:
        out = pol.extra_scrub_fn(out)

    return out, (out != text)


def _prev_telemetry_candidate(input_path: Path) -> Path:
    if input_path.suffix:
        return input_path.with_name(f"{input_path.stem}.prev{input_path.suffix}")
    return input_path.with_name(f"{input_path.name}.prev")


def load_telemetry_window(
    input_path: str | os.PathLike[str],
    *,
    include_prev: bool = False,
    window: int = 2000,
    policy: OtelPolicy | None = None,
) -> dict[str, Any]:
    """Validate path(s) and load trailing `window` non-empty JSONL lines."""
    resolved = validate_path(input_path, policy)
    if not resolved.is_file():
        raise FileNotFoundError(f"Telemetry file not found: {resolved}")

    sources: list[Path] = []
    if include_prev:
        prev_path = _prev_telemetry_candidate(resolved)
        if prev_path.is_file():
            validate_path(prev_path, policy)
            sources.append(prev_path)
    sources.append(resolved)

    buf: deque[tuple[str, int, str]] | list[tuple[str, int, str]]
    if window and window > 0:
        buf = deque(maxlen=window)
    else:
        buf = []

    for src in sources:
        with src.open("r", encoding="utf-8", errors="replace") as fh:
            for lineno, raw_line in enumerate(fh, 1):
                stripped = raw_line.strip()
                if stripped:
                    buf.append((src.name, lineno, stripped))

    records: list[dict[str, Any]] = []
    parse_errors = 0
    parse_error_samples: list[dict[str, Any]] = []

    for src_name, lineno, raw_line in buf:
        try:
            obj = json.loads(raw_line)
        except Exception as exc:
            parse_errors += 1
            if len(parse_error_samples) < 10:
                parse_error_samples.append(
                    {
                        "source": src_name,
                        "line": lineno,
                        "ev": None,
                        "field": "$",
                        "reason": f"json_parse_error: {type(exc).__name__}",
                    }
                )
            continue
        if not isinstance(obj, dict):
            parse_errors += 1
            if len(parse_error_samples) < 10:
                parse_error_samples.append(
                    {
                        "source": src_name,
                        "line": lineno,
                        "ev": None,
                        "field": "$",
                        "reason": f"expected_object_got_{type(obj).__name__}",
                    }
                )
            continue
        records.append({"source": src_name, "line": lineno, "data": obj})

    return {
        "input_path": str(resolved),
        "sources": [s.name for s in sources],
        "checked_lines": len(buf),
        "records": records,
        "parse_errors": parse_errors,
        "parse_error_samples": parse_error_samples,
    }


def _is_num(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(val)


def _is_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _ts_to_unix_ns(ts_val: Any) -> int:
    if not _is_num(ts_val) or ts_val <= 0:
        return 0
    v = float(ts_val)
    if v > 1e15:
        return int(v)
    if v > 1e12:
        return int(v * 1_000_000)
    return int(v * 1_000_000_000)


def _otel_attr(key: str, value: Any) -> dict[str, Any]:
    if isinstance(value, bool):
        return {"key": key, "value": {"boolValue": value}}
    if isinstance(value, int):
        return {"key": key, "value": {"intValue": str(value)}}
    if isinstance(value, float):
        return {"key": key, "value": {"doubleValue": value}}
    return {"key": key, "value": {"stringValue": str(value)}}


def _percentile(sorted_vals: Sequence[float], pct: float) -> float | None:
    if not sorted_vals:
        return None
    n = len(sorted_vals)
    if n == 1:
        return round(float(sorted_vals[0]), 3)
    rank = (pct / 100.0) * (n - 1)
    lo = int(math.floor(rank))
    hi = min(n - 1, int(math.ceil(rank)))
    frac = rank - lo
    val = sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * frac
    return round(float(val), 3)


def export_otlp_genai(
    input_path: str | os.PathLike[str],
    *,
    out_path: str | os.PathLike[str] | None = None,
    include_prev: bool = False,
    window: int = 2000,
    service_name: str = "agent-host-hook",
    gen_ai_system: str = "agent-host",
    policy: OtelPolicy | None = None,
) -> dict[str, Any]:
    """Export telemetry JSONL records into OTLP/JSON (resourceSpans) with GenAI conventions."""
    t0 = time.perf_counter()
    # Fail-closed validation of BOTH input and output before touching disk
    resolved_out: Path | None = None
    if out_path is not None and str(out_path).strip():
        resolved_out = validate_path(out_path, policy)

    loaded = load_telemetry_window(
        input_path, include_prev=include_prev, window=window, policy=policy
    )

    spans: list[dict[str, Any]] = []
    traces_seen: set[str] = set()
    scrubbed_values = 0

    def _clean_str(val: Any) -> str:
        nonlocal scrubbed_values
        cleaned, changed = scrub_text(str(val), policy)
        if changed:
            scrubbed_values += 1
        return cleaned

    for idx, entry in enumerate(loaded["records"]):
        obj = entry["data"]
        ev_raw = str(obj.get("ev", "unknown"))
        ev = _clean_str(ev_raw)
        cid_raw = str(obj.get("cid", ""))
        cid = _clean_str(cid_raw)
        group_raw = obj.get("group")
        group = _clean_str(group_raw) if isinstance(group_raw, str) and group_raw.strip() else "unknown"
        tool_raw = obj.get("tool")
        tool = _clean_str(tool_raw) if isinstance(tool_raw, str) and tool_raw.strip() else ""

        schema_meta = KNOWN_EVENT_SCHEMAS.get(ev_raw, {})
        op_name = str(schema_meta.get("op", "agent_event"))
        span_kind = int(schema_meta.get("kind", _SPAN_KIND_INTERNAL))

        start_ns = _ts_to_unix_ns(obj.get("ts"))
        elapsed_ms = float(obj["elapsed_ms"]) if _is_num(obj.get("elapsed_ms")) and obj["elapsed_ms"] >= 0 else 0.0
        dur_ns = int(round(elapsed_ms * 1_000_000))
        end_ns = start_ns + dur_ns

        trace_seed = f"trace:{cid or 'anonymous'}"
        trace_id = hashlib.sha256(trace_seed.encode("utf-8")).hexdigest()[:32]
        span_seed = f"span:{cid}:{start_ns}:{idx}:{ev}:{entry['line']}"
        span_id = hashlib.sha256(span_seed.encode("utf-8")).hexdigest()[:16]
        traces_seen.add(trace_id)

        span_name = f"{op_name} {tool}" if tool else f"{op_name} {ev}"

        attrs: list[dict[str, Any]] = [
            _otel_attr("gen_ai.system", _clean_str(gen_ai_system)),
            _otel_attr("gen_ai.operation.name", op_name),
            _otel_attr("gen_ai.agent.name", group),
            _otel_attr("agent_host.event", ev),
            _otel_attr("agent_host.cid", cid),
        ]
        if tool:
            attrs.append(_otel_attr("gen_ai.tool.name", tool))

        if _is_num(obj.get("elapsed_ms")) and obj["elapsed_ms"] >= 0:
            attrs.append(_otel_attr("agent_host.elapsed_ms", round(float(obj["elapsed_ms"]), 3)))

        if _is_int(obj.get("saved_bytes")):
            attrs.append(_otel_attr("agent_host.saved_bytes", int(obj["saved_bytes"])))
        if _is_int(obj.get("raw_bytes")):
            attrs.append(_otel_attr("agent_host.raw_bytes", int(obj["raw_bytes"])))
        if _is_int(obj.get("digest_bytes")):
            attrs.append(_otel_attr("agent_host.digest_bytes", int(obj["digest_bytes"])))

        if isinstance(obj.get("rule_id"), str) and obj["rule_id"].strip():
            attrs.append(_otel_attr("agent_host.rule_id", _clean_str(obj["rule_id"])))
        if isinstance(obj.get("helped"), bool):
            attrs.append(_otel_attr("agent_host.recall_helped", obj["helped"]))
        if isinstance(obj.get("ok"), bool):
            attrs.append(_otel_attr("agent_host.tool_ok", obj["ok"]))
        if isinstance(obj.get("truncated"), bool):
            attrs.append(_otel_attr("agent_host.truncated", obj["truncated"]))

        sec_kind = ""
        if ev_raw in ("pre_deny", "pre_warn", "frozen_model_deny", "stop_gate_continue"):
            if isinstance(obj.get("kind"), str) and obj["kind"].strip():
                sec_kind = _clean_str(obj["kind"])
        elif ev_raw == "camel_ipi_warn":
            raw_sk = obj.get("kind") or obj.get("sig") or "camel_ipi_warn"
            sec_kind = _clean_str(raw_sk)
        if sec_kind:
            attrs.append(_otel_attr("security.event.kind", sec_kind))

        err_type = ""
        status: dict[str, Any] = {"code": _STATUS_OK}
        if ev_raw == "post_tool" and obj.get("ok") is False:
            raw_ec = obj.get("err_class") if isinstance(obj.get("err_class"), str) and obj["err_class"].strip() else "tool_error"
            err_type = _clean_str(raw_ec)
            status = {"code": _STATUS_ERROR, "message": err_type}
        elif ev_raw in ("pre_deny", "frozen_model_deny"):
            err_type = sec_kind or ev
            status = {"code": _STATUS_ERROR, "message": err_type}
        elif ev_raw == "camel_ipi_warn":
            err_type = sec_kind or "camel_ipi_warn"
            status = {"code": _STATUS_ERROR, "message": err_type}
        elif isinstance(obj.get("err_class"), str) and obj["err_class"].strip():
            err_type = _clean_str(obj["err_class"])

        if err_type:
            attrs.append(_otel_attr("error.type", err_type))

        spans.append(
            {
                "traceId": trace_id,
                "spanId": span_id,
                "name": span_name,
                "kind": span_kind,
                "startTimeUnixNano": str(start_ns),
                "endTimeUnixNano": str(end_ns),
                "attributes": attrs,
                "status": status,
            }
        )

    otlp_doc: dict[str, Any] = {
        "resourceSpans": [
            {
                "resource": {
                    "attributes": [
                        _otel_attr("service.name", _clean_str(service_name)),
                        _otel_attr("service.version", VERSION),
                        _otel_attr("telemetry.sdk.name", "ap-otel"),
                        _otel_attr("telemetry.sdk.language", "python"),
                        _otel_attr("gen_ai.system", _clean_str(gen_ai_system)),
                    ]
                },
                "scopeSpans": [
                    {
                        "scope": {
                            "name": "ap-otel.genai",
                            "version": VERSION,
                        },
                        "spans": spans,
                    }
                ],
            }
        ]
    }

    bytes_written = 0
    if resolved_out is not None:
        resolved_out.parent.mkdir(parents=True, exist_ok=True)
        encoded = (json.dumps(otlp_doc, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        resolved_out.write_bytes(encoded)
        bytes_written = len(encoded)

    elapsed_total_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    receipt: dict[str, Any] = {
        "ok": True,
        "version": VERSION,
        "zone0_touched": False,
        "input_path": loaded["input_path"],
        "sources": loaded["sources"],
        "include_prev": bool(include_prev),
        "window": int(window),
        "spans_exported": len(spans),
        "traces_count": len(traces_seen),
        "parse_errors": loaded["parse_errors"],
        "scrubbed_values": scrubbed_values,
        "elapsed_ms": elapsed_total_ms,
    }
    if resolved_out is not None:
        receipt["out_path"] = str(resolved_out)
        receipt["bytes_written"] = bytes_written
    else:
        receipt["resourceSpans"] = otlp_doc["resourceSpans"]
    return receipt


def audit_telemetry(
    input_path: str | os.PathLike[str],
    *,
    include_prev: bool = False,
    window: int = 2000,
    policy: OtelPolicy | None = None,
) -> dict[str, Any]:
    """Zero-token agento11y-style safety & efficiency diagnostics."""
    t0 = time.perf_counter()
    loaded = load_telemetry_window(
        input_path, include_prev=include_prev, window=window, policy=policy
    )

    records = loaded["records"]
    parse_errors = loaded["parse_errors"]
    events_analyzed = len(records)

    post_tool_total = 0
    post_errors = 0
    latencies: list[float] = []
    event_counts: Counter[str] = Counter()
    global_err_classes: Counter[str] = Counter()

    group_events: Counter[str] = Counter()
    group_post_total: Counter[str] = Counter()
    group_errors: Counter[str] = Counter()
    group_err_classes: dict[str, Counter[str]] = defaultdict(Counter)

    # Savings counters
    result_compress_count = 0
    bytes_saved_total = 0
    sieve_wraps = 0
    read_caps = 0
    crlf_heals = 0
    pwsh_py_heals = 0
    pwsh_py_warns = 0

    # MemRL recall counters
    recall_hints = 0
    recall_outcomes = 0
    recall_helped = 0

    # Security shield counters
    zone0_denies = 0
    config_json_denies = 0
    camel_ipi_warns = 0
    worker_hard_caps = 0
    reread_denies = 0
    span_budget_denies = 0
    file_lease_denies = 0
    content_leak_denies = 0
    loop_breaker_denies = 0
    hard_block_denies = 0

    # Spiral tracking
    spiral_hints = 0
    spiral_groups: Counter[str] = Counter()
    spiral_tools: Counter[str] = Counter()

    for entry in records:
        obj = entry["data"]
        ev = str(obj.get("ev", "unknown"))
        event_counts[ev] += 1

        group_val = obj.get("group")
        group = group_val.strip() if isinstance(group_val, str) and group_val.strip() else "unmapped"
        group_events[group] += 1

        em = obj.get("elapsed_ms")
        if _is_num(em) and em >= 0:
            latencies.append(float(em))

        if ev == "post_tool":
            post_tool_total += 1
            group_post_total[group] += 1
            if obj.get("ok") is False:
                post_errors += 1
                group_errors[group] += 1
                ec = obj.get("err_class")
                ec_label = ec.strip() if isinstance(ec, str) and ec.strip() else "unknown"
                global_err_classes[ec_label] += 1
                group_err_classes[group][ec_label] += 1

        elif ev in ("result_compress", "post_overwrite"):
            result_compress_count += 1
            sb = obj.get("saved_bytes")
            if _is_int(sb) and sb > 0:
                bytes_saved_total += sb
            else:
                rb = obj.get("raw_bytes")
                db = obj.get("digest_bytes")
                if _is_int(rb) and _is_int(db) and rb > db:
                    bytes_saved_total += rb - db

        elif ev == "sieve_wrap":
            sieve_wraps += 1
        elif ev == "read_cap":
            read_caps += 1
        elif ev == "crlf_heal":
            crlf_heals += 1
        elif ev == "pwsh_py_heal":
            pwsh_py_heals += 1
        elif ev == "recall_hint":
            recall_hints += 1
        elif ev == "recall_outcome":
            recall_outcomes += 1
            if obj.get("helped") is True:
                recall_helped += 1
        elif ev == "camel_ipi_warn":
            camel_ipi_warns += 1
        elif ev == "spiral_hint":
            spiral_hints += 1
            spiral_groups[group] += 1
            tool_v = obj.get("tool")
            if isinstance(tool_v, str) and tool_v.strip():
                spiral_tools[tool_v.strip()] += 1
        elif ev == "pre_warn":
            kind = str(obj.get("kind", "")).strip().lower()
            if kind == "pwsh_python_c":
                pwsh_py_warns += 1
            elif "ipi" in kind:
                camel_ipi_warns += 1
        elif ev == "pre_deny":
            kind = str(obj.get("kind", "")).strip().lower()
            if kind.startswith("zone0"):
                zone0_denies += 1
            elif "config_json" in kind or kind == "protected_config":
                config_json_denies += 1
            elif "worker_hard_cap" in kind:
                worker_hard_caps += 1
            elif "reread" in kind:
                reread_denies += 1
            elif "span" in kind:
                span_budget_denies += 1
            elif "lease" in kind or "owner_lock" in kind:
                file_lease_denies += 1
            elif "content_leak" in kind:
                content_leak_denies += 1
            elif "loop" in kind:
                loop_breaker_denies += 1
            elif "hard_block" in kind:
                hard_block_denies += 1

    latencies.sort()
    latency_p50_ms = _percentile(latencies, 50.0)
    latency_p95_ms = _percentile(latencies, 95.0)
    err_rate_pct = round((post_errors / post_tool_total) * 100.0, 2) if post_tool_total > 0 else 0.0
    est_tokens_saved = bytes_saved_total // 4
    recall_help_rate_pct = (
        round((recall_helped / recall_outcomes) * 100.0, 2) if recall_outcomes > 0 else None
    )

    groups_out: dict[str, dict[str, Any]] = {}
    for p_name, ev_cnt in group_events.most_common():
        p_pt = group_post_total[p_name]
        p_err = group_errors[p_name]
        p_rate = round((p_err / p_pt) * 100.0, 2) if p_pt > 0 else 0.0
        top_ec = [
            {"err_class": ec, "count": cnt}
            for ec, cnt in group_err_classes[p_name].most_common(5)
        ]
        groups_out[p_name] = {
            "events": ev_cnt,
            "post_tool_total": p_pt,
            "errors": p_err,
            "err_rate_pct": p_rate,
            "top_err_classes": top_ec,
        }

    # Actionable hotspots + health verdict
    hotspots: list[dict[str, Any]] = []
    for ec, cnt in global_err_classes.most_common(5):
        share = round((cnt / post_errors) * 100.0, 1) if post_errors > 0 else 0.0
        hotspots.append(
            {
                "type": "top_error_class",
                "err_class": ec,
                "count": cnt,
                "share_pct": share,
            }
        )

    high_err_groups: list[str] = []
    for p_name, p_info in groups_out.items():
        if p_info["post_tool_total"] >= 10 and p_info["err_rate_pct"] >= 10.0:
            high_err_groups.append(p_name)
            hotspots.append(
                {
                    "type": "high_error_group",
                    "group": p_name,
                    "err_rate_pct": p_info["err_rate_pct"],
                    "errors": p_info["errors"],
                    "post_tool_total": p_info["post_tool_total"],
                }
            )

    if spiral_hints >= 3:
        hotspots.append(
            {
                "type": "spiral_burst",
                "count": spiral_hints,
                "groups": dict(spiral_groups.most_common(5)),
                "top_tools": dict(spiral_tools.most_common(5)),
            }
        )

    if camel_ipi_warns > 0:
        hotspots.append({"type": "security_shield", "kind": "camel_ipi_warn", "count": camel_ipi_warns})
    if zone0_denies > 0:
        hotspots.append({"type": "security_shield", "kind": "zone0_deny", "count": zone0_denies})
    if config_json_denies > 0:
        hotspots.append({"type": "security_shield", "kind": "config_json_deny", "count": config_json_denies})
    if latency_p95_ms is not None and latency_p95_ms >= 100.0:
        hotspots.append(
            {
                "type": "latency_tail",
                "latency_p50_ms": latency_p50_ms,
                "latency_p95_ms": latency_p95_ms,
            }
        )

    verdict = "PASS"
    verdict_reasons: list[str] = []
    total_lines = events_analyzed + parse_errors
    parse_err_ratio = (parse_errors / total_lines) if total_lines > 0 else 0.0

    if (events_analyzed == 0 and parse_errors > 0) or parse_err_ratio > 0.05:
        verdict = "FAIL"
        verdict_reasons.append(f"high_parse_error_ratio:{round(parse_err_ratio * 100, 2)}%")
    if zone0_denies > 0:
        verdict = "FAIL"
        verdict_reasons.append(f"zone0_denies:{zone0_denies}")
    if config_json_denies > 0:
        verdict = "FAIL"
        verdict_reasons.append(f"config_json_denies:{config_json_denies}")
    if post_tool_total >= 10 and err_rate_pct >= 25.0:
        verdict = "FAIL"
        verdict_reasons.append(f"critical_err_rate:{err_rate_pct}%")

    if verdict != "FAIL":
        if camel_ipi_warns > 0:
            verdict = "WARN"
            verdict_reasons.append(f"camel_ipi_warns:{camel_ipi_warns}")
        if post_tool_total >= 10 and err_rate_pct >= 5.0:
            verdict = "WARN"
            verdict_reasons.append(f"elevated_err_rate:{err_rate_pct}%")
        if high_err_groups:
            verdict = "WARN"
            verdict_reasons.append(f"high_error_groups:{','.join(high_err_groups)}")
        if spiral_hints >= 3:
            verdict = "WARN"
            verdict_reasons.append(f"spiral_burst:{spiral_hints}")
        if latency_p95_ms is not None and latency_p95_ms >= 250.0:
            verdict = "WARN"
            verdict_reasons.append(f"high_p95_latency:{latency_p95_ms}ms")

    elapsed_total_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "ok": True,
        "version": VERSION,
        "zone0_touched": False,
        "input_path": loaded["input_path"],
        "sources": loaded["sources"],
        "include_prev": bool(include_prev),
        "window": int(window),
        "elapsed_ms": elapsed_total_ms,
        "events_analyzed": events_analyzed,
        "parse_errors": parse_errors,
        "post_tool_total": post_tool_total,
        "post_errors": post_errors,
        "err_rate_pct": err_rate_pct,
        "latency_p50_ms": latency_p50_ms,
        "latency_p95_ms": latency_p95_ms,
        "latency_samples": len(latencies),
        "event_counts": dict(event_counts.most_common()),
        "groups": groups_out,
        "savings": {
            "result_compress_count": result_compress_count,
            "bytes_saved_total": bytes_saved_total,
            "est_tokens_saved": est_tokens_saved,
            "sieve_wraps": sieve_wraps,
            "read_caps": read_caps,
            "crlf_heals": crlf_heals,
            "pwsh_py_heals": pwsh_py_heals,
            "pwsh_py_warns": pwsh_py_warns,
        },
        "recall": {
            "recall_hints": recall_hints,
            "recall_outcomes": recall_outcomes,
            "recall_helped": recall_helped,
            "recall_help_rate_pct": recall_help_rate_pct,
        },
        "security_shields": {
            "zone0_denies": zone0_denies,
            "config_json_denies": config_json_denies,
            "camel_ipi_warns": camel_ipi_warns,
            "worker_hard_caps": worker_hard_caps,
            "reread_denies": reread_denies,
            "span_budget_denies": span_budget_denies,
            "file_lease_denies": file_lease_denies,
            "content_leak_denies": content_leak_denies,
            "loop_breaker_denies": loop_breaker_denies,
            "hard_block_denies": hard_block_denies,
        },
        "verdict": verdict,
        "verdict_reasons": verdict_reasons,
        "hotspots": hotspots,
    }


def _check_field_type(value: Any, spec: str) -> str | None:
    if spec == "str":
        return None if isinstance(value, str) else f"expected_str_got_{type(value).__name__}"
    if spec == "str!":
        if not isinstance(value, str):
            return f"expected_str_got_{type(value).__name__}"
        return None if value.strip() else "empty_string"
    if spec == "bool":
        return None if isinstance(value, bool) else f"expected_bool_got_{type(value).__name__}"
    if spec == "int>=0":
        if not _is_int(value):
            return f"expected_int_got_{type(value).__name__}"
        return None if value >= 0 else "negative_int"
    if spec == "num>=0":
        if not _is_num(value):
            return f"expected_number_got_{type(value).__name__}"
        return None if value >= 0 else "negative_number"
    if spec == "num>0":
        if not _is_num(value):
            return f"expected_number_got_{type(value).__name__}"
        return None if value > 0 else "non_positive_number"
    return None


def check_schema_drift(
    input_path: str | os.PathLike[str],
    *,
    include_prev: bool = False,
    window: int = 2000,
    policy: OtelPolicy | None = None,
) -> dict[str, Any]:
    """Weaver-inspired schema-drift validator for hook telemetry JSONL."""
    t0 = time.perf_counter()
    loaded = load_telemetry_window(
        input_path, include_prev=include_prev, window=window, policy=policy
    )

    records = loaded["records"]
    parse_errors = loaded["parse_errors"]
    checked = loaded["checked_lines"]

    valid = 0
    unknown_events: Counter[str] = Counter()
    missing_group_count = 0
    violations: list[dict[str, Any]] = list(loaded["parse_error_samples"][:10])
    violations_total = parse_errors

    def _add_violation(source: str, line: int, ev: Any, field: str, reason: str) -> None:
        nonlocal violations_total
        violations_total += 1
        if len(violations) < 10:
            violations.append(
                {
                    "source": source,
                    "line": line,
                    "ev": ev if isinstance(ev, str) else None,
                    "field": field,
                    "reason": reason,
                }
            )

    for entry in records:
        src_name = entry["source"]
        lineno = entry["line"]
        obj = entry["data"]
        rec_ok = True

        # group presence metric (tracked separately for backward compatibility with legacy archives)
        group_v = obj.get("group")
        if "group" not in obj or (isinstance(group_v, str) and not group_v.strip()):
            missing_group_count += 1
        elif not isinstance(group_v, str):
            rec_ok = False
            _add_violation(src_name, lineno, obj.get("ev"), "group", f"expected_str_got_{type(group_v).__name__}")

        # Base contract: ts, ev, cid, optional elapsed_ms
        if "ts" not in obj:
            rec_ok = False
            _add_violation(src_name, lineno, obj.get("ev"), "ts", "missing_required_field")
        else:
            err = _check_field_type(obj["ts"], "num>0")
            if err:
                rec_ok = False
                _add_violation(src_name, lineno, obj.get("ev"), "ts", err)

        ev_val = obj.get("ev")
        ev_valid = False
        if "ev" not in obj:
            rec_ok = False
            _add_violation(src_name, lineno, None, "ev", "missing_required_field")
        else:
            err = _check_field_type(ev_val, "str!")
            if err:
                rec_ok = False
                _add_violation(src_name, lineno, ev_val, "ev", err)
            elif ev_val not in KNOWN_EVENT_SCHEMAS:
                rec_ok = False
                unknown_events[ev_val] += 1
                _add_violation(src_name, lineno, ev_val, "ev", "unknown_event_type")
            else:
                ev_valid = True

        if "cid" not in obj:
            rec_ok = False
            _add_violation(src_name, lineno, ev_val, "cid", "missing_required_field")
        else:
            err = _check_field_type(obj["cid"], "str")
            if err:
                rec_ok = False
                _add_violation(src_name, lineno, ev_val, "cid", err)

        if "elapsed_ms" in obj:
            err = _check_field_type(obj["elapsed_ms"], "num>=0")
            if err:
                rec_ok = False
                _add_violation(src_name, lineno, ev_val, "elapsed_ms", err)

        # Event-specific contract
        if ev_valid:
            spec = KNOWN_EVENT_SCHEMAS[ev_val]
            for req_field, req_type in spec["required"].items():
                if req_field not in obj:
                    rec_ok = False
                    _add_violation(src_name, lineno, ev_val, req_field, "missing_required_field")
                else:
                    err = _check_field_type(obj[req_field], req_type)
                    if err:
                        rec_ok = False
                        _add_violation(src_name, lineno, ev_val, req_field, err)
            for opt_field, opt_type in spec["optional"].items():
                if opt_field in obj:
                    err = _check_field_type(obj[opt_field], opt_type)
                    if err:
                        rec_ok = False
                        _add_violation(src_name, lineno, ev_val, opt_field, err)

        if rec_ok:
            valid += 1

    parsed_count = len(records)
    missing_group_pct = round((missing_group_count / parsed_count) * 100.0, 2) if parsed_count > 0 else 0.0
    drift_detected = (parse_errors > 0) or bool(unknown_events) or (violations_total > 0)
    elapsed_total_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    return {
        "ok": not drift_detected,
        "version": VERSION,
        "zone0_touched": False,
        "schema_version": SCHEMA_VERSION,
        "input_path": loaded["input_path"],
        "sources": loaded["sources"],
        "include_prev": bool(include_prev),
        "window": int(window),
        "checked": checked,
        "valid": valid,
        "parse_errors": parse_errors,
        "unknown_events": dict(unknown_events.most_common()),
        "missing_group_count": missing_group_count,
        "missing_group_pct": missing_group_pct,
        "violations": violations,
        "violations_total": violations_total,
        "drift_detected": drift_detected,
        "elapsed_ms": elapsed_total_ms,
    }


def _format_human(cmd: str, data: Mapping[str, Any]) -> str:
    if cmd == "export":
        lines = [
            f"ap-otel export v{data['version']} | spans={data['spans_exported']} traces={data['traces_count']} parse_errors={data['parse_errors']} scrubbed={data['scrubbed_values']} ({data['elapsed_ms']}ms)",
        ]
        if data.get("out_path"):
            lines.append(f"  out={data['out_path']} ({data['bytes_written']} bytes)")
        return "\n".join(lines)
    if cmd == "audit":
        s = data["savings"]
        r = data["recall"]
        sh = data["security_shields"]
        lines = [
            f"ap-otel audit v{data['version']} | verdict={data['verdict']} | events={data['events_analyzed']} post_tool={data['post_tool_total']} errs={data['post_errors']} ({data['err_rate_pct']}%) | p50={data['latency_p50_ms']}ms p95={data['latency_p95_ms']}ms ({data['elapsed_ms']}ms)",
            f"  savings: compress={s['result_compress_count']} saved={s['bytes_saved_total']}B (~{s['est_tokens_saved']} tok) sieve={s['sieve_wraps']} read_cap={s['read_caps']} crlf={s['crlf_heals']} pwsh_py={s['pwsh_py_heals']}",
            f"  recall:  hints={r['recall_hints']} outcomes={r['recall_outcomes']} helped={r['recall_helped']} rate={r['recall_help_rate_pct']}",
            f"  shields: zone0={sh['zone0_denies']} config={sh['config_json_denies']} ipi={sh['camel_ipi_warns']} worker_cap={sh['worker_hard_caps']} reread={sh['reread_denies']} span={sh['span_budget_denies']} lease={sh['file_lease_denies']}",
        ]
        if data.get("hotspots"):
            lines.append(f"  hotspots ({len(data['hotspots'])}): " + json.dumps(data["hotspots"][:4], ensure_ascii=False))
        return "\n".join(lines)
    lines = [
        f"ap-otel drift v{data['version']} | schema={data['schema_version']} drift_detected={data['drift_detected']} | checked={data['checked']} valid={data['valid']} parse_errors={data['parse_errors']} violations={data['violations_total']} missing_group={data['missing_group_count']} ({data['missing_group_pct']}%) ({data['elapsed_ms']}ms)"
    ]
    if data.get("unknown_events"):
        lines.append(f"  unknown_events={data['unknown_events']}")
    return "\n".join(lines)


def _add_common_args(sub: argparse.ArgumentParser) -> None:
    sub.add_argument("--input", dest="input_path", default="", help="Path to telemetry JSONL file.")
    sub.add_argument("--include-prev", action="store_true", help="Also include sibling *.prev.jsonl archive.")
    sub.add_argument("--window", type=int, default=2000, help="Trailing non-empty JSONL records to analyze (default: 2000).")
    sub.add_argument("--policy", dest="policy_path", default="", help="Optional Engine-vs-Policy JSON path.")
    sub.add_argument("--denied-drive", action="append", default=[], help="Additional denied drive letter (repeatable).")
    sub.add_argument("--denied-pattern", action="append", default=[], help="Additional denied path substring (repeatable).")
    sub.add_argument("--json", dest="json_out", action="store_true", help="Emit compact JSON output.")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="otel_genai",
        description="OpenTelemetry GenAI OTLP/JSON exporter, zero-token audit diagnostics, and schema-drift validator.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_exp = sub.add_parser("export", help="Export telemetry JSONL to OTLP/JSON (resourceSpans).")
    _add_common_args(p_exp)
    p_exp.add_argument("--out", dest="out_path", default="", help="Write pure OTLP/JSON to this file.")
    p_exp.add_argument("--service-name", default="agent-host-hook", help="OTLP resource service.name.")
    p_exp.add_argument("--gen-ai-system", default="agent-host", help="GenAI semantic convention gen_ai.system.")

    p_aud = sub.add_parser("audit", help="Run zero-token safety & efficiency audit diagnostics.")
    _add_common_args(p_aud)

    p_drf = sub.add_parser("drift", help="Validate telemetry records against the declared schema contract.")
    _add_common_args(p_drf)
    p_drf.add_argument("--strict", action="store_true", help="Exit 1 if schema drift is detected.")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    policy, raw_doc = load_policy_from_json(
        args.policy_path or None,
        default_denied_drives=args.denied_drive,
    )
    if args.denied_pattern:
        policy = OtelPolicy(
            denied_drive_letters=policy.denied_drive_letters,
            denied_roots=policy.denied_roots,
            denied_path_patterns=_dedup_tuple(list(policy.denied_path_patterns) + list(args.denied_pattern)),
            denied_content_indicators=policy.denied_content_indicators,
            protected_subpaths=policy.protected_subpaths,
            protected_basenames=policy.protected_basenames,
            extra_path_validator=policy.extra_path_validator,
            extra_scrub_fn=policy.extra_scrub_fn,
        )

    input_path = args.input_path
    if not input_path:
        paths_cfg = raw_doc.get("paths") if isinstance(raw_doc.get("paths"), dict) else {}
        input_path = str(paths_cfg.get("telemetry_path") or "").strip()

    if not input_path:
        payload = {
            "ok": False,
            "error": "MISSING_INPUT_PATH",
            "message": "Provide --input PATH or a --policy JSON with paths.telemetry_path.",
            "zone0_touched": False,
            "version": VERSION,
        }
        print(json.dumps(payload, ensure_ascii=False) if args.json_out else payload["message"])
        return 1

    try:
        if args.command == "export":
            result = export_otlp_genai(
                input_path,
                out_path=args.out_path or None,
                include_prev=args.include_prev,
                window=args.window,
                service_name=args.service_name,
                gen_ai_system=args.gen_ai_system,
                policy=policy,
            )
            exit_code = 0
        elif args.command == "audit":
            result = audit_telemetry(
                input_path,
                include_prev=args.include_prev,
                window=args.window,
                policy=policy,
            )
            exit_code = 0
        else:
            result = check_schema_drift(
                input_path,
                include_prev=args.include_prev,
                window=args.window,
                policy=policy,
            )
            exit_code = 1 if (args.strict and result["drift_detected"]) else 0
    except AirGapRefusedError as exc:
        payload = exc.to_payload()
        print(json.dumps(payload, ensure_ascii=False))
        return exc.exit_code
    except FileNotFoundError as exc:
        payload = {
            "ok": False,
            "error": "INPUT_NOT_FOUND",
            "message": str(exc),
            "zone0_touched": False,
            "version": VERSION,
        }
        print(json.dumps(payload, ensure_ascii=False) if args.json_out else str(exc))
        return 1

    if args.json_out:
        print(json.dumps(result, ensure_ascii=False))
    else:
        print(_format_human(args.command, result))
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
