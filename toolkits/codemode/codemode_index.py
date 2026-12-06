#!/usr/bin/env python3
"""Portable, zero-dependency Code Mode index, BM25 search, and fail-closed pipeline validator.

Engine-vs-Policy reference adapter staged for `xgbtxy/ap` (`ap codemode`).
Contains zero hardcoded machine paths, user identifiers, or site-specific secrets.
"""

from __future__ import annotations

import argparse
import json
import math
import re
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

VERSION = "1.0.0"

_CAMEL_RE = re.compile(r"([a-z])([A-Z])")
_TOKEN_RE = re.compile(r"[a-z0-9]+")
_SHELL_META_RE = re.compile(r"[;|&`<>]|\$\(|\$\{|[\r\n\x00]")
_CONFIG_JSON_RE = re.compile(r"(?i)(?:^|[\\/\.:\s\"'=])config\.json\b")
_MUTATING_TOKEN_RE = re.compile(
    r"(?i)^(?:--?apply|--?force|--?delete|--?reap|--?write|--?save|transition|rollover|heal-404|sync-plan|verify|reap-orphans|gc)(?:=.*)?$"
)

DEFAULT_ALLOWLIST: tuple[str, ...] = (
    "status",
    "ports",
    "procs",
    "doctor",
    "scorecard",
    "guard",
    "dag",
    "coord",
    "track",
    "search",
)

DEFAULT_ALLOWED_SUBCOMMANDS: dict[str, tuple[str, ...]] = {
    "dag": ("status", "ready"),
    "coord": ("pulse", "leases", "plan-lint"),
}


def estimate_tokens(text: str) -> int:
    """Deterministic 4-chars/token estimator used for transparent compression metrics."""
    if not text:
        return 0
    return math.ceil(len(text) / 4.0)


def tokenize(text: str) -> list[str]:
    """Split camelCase, snake_case, kebab-case, and normalize simple English plurals."""
    if not text:
        return []
    expanded = _CAMEL_RE.sub(r"\1 \2", text).lower()
    out: list[str] = []
    for tok in _TOKEN_RE.findall(expanded):
        if len(tok) < 2:
            continue
        out.append(tok)
        if len(tok) > 3 and tok.endswith("s") and not tok.endswith(("ss", "us", "is")):
            if tok.endswith("ies") and len(tok) > 4:
                out.append(tok[:-3] + "y")
            else:
                out.append(tok[:-1])
    return out


@dataclass(frozen=True)
class ToolSpec:
    id: str
    kind: str
    name: str
    source: str
    usage: str
    summary: str
    description: str = ""
    params: tuple[str, ...] = ()
    tags: tuple[str, ...] = ()
    input_schema: dict[str, Any] = field(default_factory=dict)

    def to_catalog_dict(self) -> dict[str, Any]:
        desc = self.description or self.summary
        schema = self.input_schema or {
            "type": "object",
            "properties": {
                p: {"type": "string", "description": f"Parameter {p} for {self.name}"}
                for p in self.params
            },
            "additionalProperties": False,
        }
        full_descriptor = {
            "name": self.name,
            "description": desc,
            "usage": self.usage,
            "inputSchema": schema,
        }
        full_json = json.dumps(full_descriptor, separators=(",", ":"), ensure_ascii=False)
        full_chars = len(full_json)
        return {
            "id": self.id,
            "kind": self.kind,
            "name": self.name,
            "source": self.source,
            "usage": self.usage,
            "summary": self.summary[:240],
            "description": desc[:720],
            "params": list(self.params),
            "tags": [t.lower() for t in self.tags],
            "input_schema": schema,
            "full_schema_chars": full_chars,
            "full_schema_est_tokens": estimate_tokens(full_json),
        }


class CodeModeCatalog:
    """In-memory and JSON-serializable BM25 catalog for progressive MCP/CLI disclosure."""

    def __init__(self, data: dict[str, Any]) -> None:
        self.data = data

    @classmethod
    def build(cls, tools: list[ToolSpec], *, k1: float = 1.5, b: float = 0.75) -> "CodeModeCatalog":
        t0 = time.perf_counter()
        seen: set[str] = set()
        entries: list[dict[str, Any]] = []
        for tool in tools:
            key = tool.id.lower()
            if key in seen:
                continue
            seen.add(key)
            entries.append(tool.to_catalog_dict())

        postings: dict[str, list[list[int]]] = {}
        doc_lens: list[int] = []
        total_dl = 0
        full_chars_total = 0
        full_tokens_total = 0
        by_kind: dict[str, int] = {}

        for idx, entry in enumerate(entries):
            kind = entry["kind"]
            by_kind[kind] = by_kind.get(kind, 0) + 1
            full_chars_total += int(entry["full_schema_chars"])
            full_tokens_total += int(entry["full_schema_est_tokens"])

            tf_map: dict[str, int] = {}
            for tok in tokenize(f"{entry['id']} {entry['name']} {' '.join(entry['tags'])}"):
                tf_map[tok] = tf_map.get(tok, 0) + 3
            for tok in tokenize(f"{entry['usage']} {' '.join(entry['params'])}"):
                tf_map[tok] = tf_map.get(tok, 0) + 2
            for tok in tokenize(f"{entry['summary']} {entry['description']}"):
                tf_map[tok] = tf_map.get(tok, 0) + 1

            dl = 0
            for term, freq in tf_map.items():
                dl += freq
                postings.setdefault(term, []).append([idx, freq])
            doc_lens.append(dl)
            total_dl += dl

        doc_count = len(entries)
        avgdl = round(total_dl / doc_count, 2) if doc_count > 0 else 1.0
        sorted_postings = {k: postings[k] for k in sorted(postings)}
        build_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        payload: dict[str, Any] = {
            "schema_version": 1,
            "version": VERSION,
            "token_estimator": "ceil(utf8_chars / 4)",
            "total_tools": doc_count,
            "by_kind": by_kind,
            "full_schema_chars": full_chars_total,
            "full_schema_est_tokens": full_tokens_total,
            "build_ms": build_ms,
            "bm25_index": {
                "k1": k1,
                "b": b,
                "doc_count": doc_count,
                "avgdl": avgdl,
                "doc_lens": doc_lens,
                "postings": sorted_postings,
            },
            "tools": entries,
        }
        return cls(payload)

    def save(self, path: str | Path) -> None:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(self.data, separators=(",", ":"), ensure_ascii=False), encoding="utf-8")

    @classmethod
    def load(cls, path: str | Path) -> "CodeModeCatalog":
        raw = Path(path).read_text(encoding="utf-8")
        return cls(json.loads(raw))

    def search(self, query: str, *, top: int = 5) -> dict[str, Any]:
        t0 = time.perf_counter()
        top_k = max(1, min(25, int(top)))
        bm25 = self.data["bm25_index"]
        k1 = float(bm25["k1"])
        b = float(bm25["b"])
        doc_count = int(bm25["doc_count"])
        avgdl = float(bm25["avgdl"]) or 1.0
        doc_lens: list[int] = bm25.get("doc_lens", [])
        postings: dict[str, Any] = bm25["postings"]
        tools: list[dict[str, Any]] = self.data["tools"]
        full_tokens = int(self.data["full_schema_est_tokens"])

        q_tokens: list[str] = []
        seen_q: set[str] = set()
        for tok in tokenize(query):
            if tok not in seen_q:
                seen_q.add(tok)
                q_tokens.append(tok)

        scores: dict[int, float] = {}
        matched: dict[int, set[str]] = {}

        def _score_posting(term_key: str, raw_posting: Any, mult: float) -> None:
            if isinstance(raw_posting, str):
                for pair in raw_posting.split(";"):
                    if ":" not in pair:
                        continue
                    d_str, w_str = pair.split(":", 1)
                    doc_idx = int(d_str)
                    scores[doc_idx] = scores.get(doc_idx, 0.0) + (float(w_str) * mult)
                    matched.setdefault(doc_idx, set()).add(term_key)
                return
            df = len(raw_posting)
            idf = mult * math.log(((doc_count - df + 0.5) / (df + 0.5)) + 1.0)
            for doc_idx, tf in raw_posting:
                dl = float(doc_lens[doc_idx]) if doc_idx < len(doc_lens) else avgdl
                denom = max(tf + k1 * (1.0 - b + b * (dl / avgdl)), 1e-9)
                scores[doc_idx] = scores.get(doc_idx, 0.0) + idf * ((tf * (k1 + 1.0)) / denom)
                matched.setdefault(doc_idx, set()).add(term_key)

        for term in q_tokens:
            if term in postings:
                _score_posting(term, postings[term], 1.0)
            else:
                for p_term, plist in postings.items():
                    if p_term.startswith(term):
                        _score_posting(term, plist, 0.75)

        q_count = max(1, len(q_tokens))
        ranked: list[tuple[float, int, int]] = []
        for doc_idx, raw_score in scores.items():
            hits = len(matched[doc_idx])
            boost = 1.0 + (0.65 * (hits / q_count))
            if hits == q_count and q_count > 1:
                boost += 0.5
            ranked.append((round(raw_score * boost, 4), hits, -doc_idx))

        ranked.sort(reverse=True)
        results: list[dict[str, Any]] = []
        for score, _hits, neg_idx in ranked[:top_k]:
            idx = -neg_idx
            t = tools[idx]
            results.append(
                {
                    "id": t["id"],
                    "kind": t["kind"],
                    "name": t["name"],
                    "usage": t["usage"],
                    "summary": t["summary"],
                    "params": t["params"],
                    "score": score,
                    "matched_terms": sorted(matched[idx]),
                }
            )

        returned_json = json.dumps(results, separators=(",", ":"), ensure_ascii=False)
        returned_tokens = estimate_tokens(returned_json) if results else 1
        compression_pct = (
            round((1.0 - (returned_tokens / float(full_tokens))) * 100.0, 2)
            if full_tokens > 0
            else 0.0
        )
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        return {
            "ok": True,
            "cmd": "search",
            "version": VERSION,
            "query": query,
            "top": top_k,
            "total_tools": int(self.data["total_tools"]),
            "returned_count": len(results),
            "full_schema_est_tokens": full_tokens,
            "returned_tokens": returned_tokens,
            "compression_pct": compression_pct,
            "elapsed_ms": elapsed_ms,
            "results": results,
        }


@dataclass(frozen=True)
class ExecSecurityPolicy:
    """Externalizable Engine-vs-Policy security configuration for bounded `exec`."""

    allowlisted_cmds: tuple[str, ...] = DEFAULT_ALLOWLIST
    allowed_subcommands: dict[str, tuple[str, ...]] = field(
        default_factory=lambda: dict(DEFAULT_ALLOWED_SUBCOMMANDS)
    )
    max_steps: int = 5
    memory_limit_mb: int = 512
    denied_path_patterns: tuple[str, ...] = ()
    block_config_json: bool = True

    def compiled_denied_patterns(self) -> list[re.Pattern[str]]:
        return [re.compile(p) for p in self.denied_path_patterns]


def _blocked(code: str, reason: str) -> dict[str, Any]:
    return {
        "ok": False,
        "cmd": "exec",
        "version": VERSION,
        "blocked": True,
        "exit_code": 2,
        "violation_code": code,
        "reason": reason,
        "restricted_touched": False,
        "steps_executed": 0,
    }


def _check_text(
    text: str,
    label: str,
    denied_res: list[re.Pattern[str]],
    *,
    block_config_json: bool,
    check_shell_meta: bool,
) -> dict[str, Any] | None:
    if not text:
        return None
    for pat in denied_res:
        if pat.search(text):
            return _blocked("POLICY_PATH_BLOCKED", f"Restricted path/pattern blocked in {label}.")
    if block_config_json and _CONFIG_JSON_RE.search(text):
        return _blocked("CONFIG_JSON_BLOCKED", f"Managed config.json reference blocked in {label}.")
    if check_shell_meta and _SHELL_META_RE.search(text):
        return _blocked("SHELL_METACHAR_BLOCKED", f"Shell metacharacter blocked in {label}.")
    return None


def validate_pipeline(
    steps_json: str,
    policy: ExecSecurityPolicy | None = None,
) -> dict[str, Any]:
    """Fail-closed validation of a bounded read-only multi-step Code Mode pipeline."""
    pol = policy or ExecSecurityPolicy()
    denied_res = pol.compiled_denied_patterns()

    if not steps_json or not steps_json.strip():
        return _blocked("INVALID_STEPS_JSON", "Missing steps_json payload.")

    raw = steps_json.strip()
    err = _check_text(
        raw,
        "steps_json",
        denied_res,
        block_config_json=pol.block_config_json,
        check_shell_meta=False,
    )
    if err:
        return err

    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        return _blocked("INVALID_STEPS_JSON", f"Malformed JSON: {exc.msg}")

    if isinstance(parsed, list):
        raw_steps = parsed
    elif isinstance(parsed, dict) and isinstance(parsed.get("steps"), list):
        raw_steps = parsed["steps"]
    elif isinstance(parsed, dict):
        raw_steps = [parsed]
    else:
        return _blocked("INVALID_STEPS_JSON", "Expected JSON array or object with 'steps'.")

    if len(raw_steps) < 1 or len(raw_steps) > pol.max_steps:
        return _blocked(
            "STEP_LIMIT_EXCEEDED",
            f"Pipeline must contain 1..{pol.max_steps} steps (got {len(raw_steps)}).",
        )

    allowed_set = {c.lower() for c in pol.allowlisted_cmds}
    normalized: list[dict[str, Any]] = []

    for i, item in enumerate(raw_steps):
        step_id = f"step-{i + 1}"
        cmd_raw = ""
        args_list: list[str] = []

        if isinstance(item, str):
            err = _check_text(
                item, f"step[{i}]", denied_res, block_config_json=pol.block_config_json, check_shell_meta=True
            )
            if err:
                return err
            parts = item.strip().split()
            if not parts:
                return _blocked("INVALID_STEPS_JSON", f"Empty command string at step[{i}].")
            cmd_raw = parts[0]
            args_list.extend(parts[1:])
        elif isinstance(item, dict):
            if item.get("id"):
                step_id = str(item["id"])
                err = _check_text(
                    step_id,
                    f"step[{i}].id",
                    denied_res,
                    block_config_json=pol.block_config_json,
                    check_shell_meta=True,
                )
                if err:
                    return err
            raw_cmd_field = item.get("cmd") or item.get("tool") or ""
            if not isinstance(raw_cmd_field, str) or not raw_cmd_field.strip():
                return _blocked("INVALID_STEPS_JSON", f"Missing cmd/tool at step[{i}].")
            err = _check_text(
                raw_cmd_field,
                f"step[{i}].cmd",
                denied_res,
                block_config_json=pol.block_config_json,
                check_shell_meta=True,
            )
            if err:
                return err
            cmd_parts = raw_cmd_field.strip().split()
            cmd_raw = cmd_parts[0]
            args_list.extend(cmd_parts[1:])

            raw_args = item.get("args", [])
            if raw_args is not None:
                if not isinstance(raw_args, list):
                    return _blocked("INVALID_STEPS_JSON", f"args must be a list at step[{i}].")
                for a in raw_args:
                    astr = str(a)
                    err = _check_text(
                        astr,
                        f"step[{i}].args",
                        denied_res,
                        block_config_json=pol.block_config_json,
                        check_shell_meta=True,
                    )
                    if err:
                        return err
                    args_list.append(astr)
        else:
            return _blocked("INVALID_STEPS_JSON", f"Unsupported step type at step[{i}].")

        cmd_norm = cmd_raw.lower()
        if cmd_norm not in allowed_set:
            return _blocked(
                "CMD_NOT_ALLOWLISTED",
                f"Command '{cmd_norm}' at step[{i}] is not allowlisted.",
            )

        for a in args_list:
            if _MUTATING_TOKEN_RE.match(a):
                return _blocked(
                    "MUTATING_FLAG_BLOCKED",
                    f"Mutating flag/subcommand '{a}' rejected at step[{i}].",
                )

        positional = [x for x in args_list if not x.startswith("-")]
        if cmd_norm in pol.allowed_subcommands and positional:
            sub = positional[0].lower()
            if sub not in pol.allowed_subcommands[cmd_norm]:
                return _blocked(
                    "MUTATING_FLAG_BLOCKED",
                    f"Subcommand '{sub}' for '{cmd_norm}' is not in read-only allowlist.",
                )

        normalized.append({"id": step_id, "cmd": cmd_norm, "args": args_list})

    return {
        "ok": True,
        "cmd": "exec",
        "version": VERSION,
        "blocked": False,
        "exit_code": 0,
        "restricted_touched": False,
        "memory_limit_mb": pol.memory_limit_mb,
        "steps_total": len(normalized),
        "steps": normalized,
    }


def build_fused_envelope(step_records: list[dict[str, Any]]) -> dict[str, Any]:
    """Combine multiple step raw payloads and compact summaries into one fused JSON envelope."""
    raw_chars = 0
    compact_steps: list[dict[str, Any]] = []
    passed = 0
    failed = 0

    for rec in step_records:
        raw_out = str(rec.get("raw_stdout", ""))
        raw_chars += len(raw_out)
        ok = bool(rec.get("ok", False))
        if ok:
            passed += 1
        else:
            failed += 1
        compact_steps.append(
            {
                "id": rec["id"],
                "cmd": rec["cmd"],
                "status": "ok" if ok else "failed",
                "exit_code": int(rec.get("exit_code", 0 if ok else 1)),
                "raw_stdout_tokens": estimate_tokens(raw_out),
                "summary": rec.get("summary", {}),
            }
        )

    fused_json = json.dumps(compact_steps, separators=(",", ":"), ensure_ascii=False)
    raw_tokens = estimate_tokens("x" * 0) if raw_chars <= 0 else max(1, -(-raw_chars // 4))
    fused_tokens = estimate_tokens(fused_json)
    savings_pct = (
        round((1.0 - (fused_tokens / float(raw_tokens))) * 100.0, 2) if raw_tokens > 0 else 0.0
    )

    return {
        "ok": failed == 0,
        "cmd": "exec",
        "version": VERSION,
        "steps_total": len(compact_steps),
        "steps_passed": passed,
        "steps_failed": failed,
        "raw_stdout_est_tokens": raw_tokens,
        "fused_output_est_tokens": fused_tokens,
        "fusion_savings_pct": savings_pct,
        "steps": compact_steps,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="ap-codemode", description="Code Mode BM25 index & validator")
    sub = parser.add_subparsers(dest="subcmd", required=True)

    p_search = sub.add_parser("search", help="Search a codemode_catalog.json file")
    p_search.add_argument("--catalog", required=True, help="Path to catalog JSON")
    p_search.add_argument("--query", required=True, help="BM25 query text")
    p_search.add_argument("--top", type=int, default=5, help="Max results (1..25)")

    p_val = sub.add_parser("validate", help="Validate a bounded multi-step exec JSON pipeline")
    p_val.add_argument("--steps-json", required=True, help="Inline JSON steps payload")

    ns = parser.parse_args(argv)
    if ns.subcmd == "search":
        cat = CodeModeCatalog.load(ns.catalog)
        res = cat.search(ns.query, top=ns.top)
        print(json.dumps(res, ensure_ascii=False))
        return 0
    if ns.subcmd == "validate":
        res = validate_pipeline(ns.steps_json)
        print(json.dumps(res, ensure_ascii=False))
        return int(res["exit_code"])
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
