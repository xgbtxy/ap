#!/usr/bin/env python3
"""Portable, zero-dependency Elastic Compute Spillover validator, secret scrubber & planner.

Engine-vs-Policy reference module for `xgbtxy/ap` (`toolkits/offload`).
Contains zero hardcoded machine paths, user identifiers, credentials, or site-specific secrets.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import posixpath
import re
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence
from urllib.parse import urlsplit, urlunsplit

VERSION = "1.1.1"

SUPPORTED_BACKENDS: tuple[str, ...] = ("pi-clean", "grant-api", "agy-cli")
VALID_SCHEMA_TYPES: frozenset[str] = frozenset(
    {"object", "array", "string", "number", "integer", "boolean", "null"}
)
GRANT_API_ENV_KEYS: tuple[str, str, str] = (
    "AGENT_OS_GRANT_API_URL",
    "AGENT_OS_GRANT_API_KEY",
    "AGENT_OS_GRANT_API_MODEL",
)

MAX_SCHEMA_DEPTH = 64
MAX_SCHEMA_NODES = 10_000
MAX_SCHEMA_ERRORS = 100
MAX_PAYLOAD_BYTES = 4 * 1024 * 1024
MAX_POLICY_BYTES = 1 * 1024 * 1024
MAX_FENCE_BLOCKS = 64

_DRIVE_ROOT_PREFIX_RE = re.compile(r"^[a-z]:$", re.IGNORECASE)
_MANAGED_CONFIG_JSON_RE = re.compile(r"\.gemini/config/config\.json(?:\b|$)", re.IGNORECASE)
_ENCODED_TRAVERSAL_RE = re.compile(r"%2e%2e|%00", re.IGNORECASE)
_WIN_DEVICE_PREFIX_RE = re.compile(r"^//[\?\.]/", re.IGNORECASE)
_WIN_UNC_PREFIX_RE = re.compile(r"^//[^/]+/[^/]+", re.IGNORECASE)
_PATH_FIELD_NAMES: frozenset[str] = frozenset(
    {"cwd", "prompt_file", "schema", "schema_path", "receipt_path", "target", "path"}
)
_DEFAULT_DENIED_FILENAMES: tuple[str, ...] = (
    "config.json",
    "secrets.json",
)

# Strictly linear-time secret-scrubbing patterns (no nested quantifiers / ReDoS-safe)
_PEM_BEGIN_RE = re.compile(r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----")
_PEM_END_RE = re.compile(r"-----END [A-Z0-9 ]{0,40}PRIVATE KEY-----")
_BEARER_TOKEN_RE = re.compile(r"\b(Bearer[ \t]+)[A-Za-z0-9._~+/=-]{8,}", re.IGNORECASE)
_SK_API_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9_-])sk(?:-[A-Za-z0-9_-]{16,}|_(?:live|test)_[A-Za-z0-9]{16,})(?![A-Za-z0-9_-])"
)
_GITHUB_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})(?![A-Za-z0-9_])"
)
_AWS_ACCESS_KEY_RE = re.compile(r"(?<![A-Za-z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Za-z0-9])")
_HEX64_PRIVKEY_RE = re.compile(r"(?<![A-Fa-f0-9])0x[A-Fa-f0-9]{64}(?![A-Fa-f0-9])")


def _scrub_pem_blocks(text: str) -> str:
    """Linear-time single-pass PEM private-key block scrubber (immune to unclosed-BEGIN ReDoS)."""
    if "PRIVATE KEY-----" not in text:
        return text
    parts: list[str] = []
    pos = 0
    while True:
        m_start = _PEM_BEGIN_RE.search(text, pos)
        if m_start is None:
            parts.append(text[pos:])
            break
        m_end = _PEM_END_RE.search(text, m_start.end())
        parts.append(text[pos : m_start.start()])
        parts.append("[REDACTED:PEM_PRIVATE_KEY]")
        if m_end is None:
            # Fail-closed: redact truncated / unclosed PEM blocks through EOF
            break
        pos = m_end.end()
    return "".join(parts)


def scrub_secrets(text: str) -> str:
    """Redact common credentials and private keys in strictly linear time (ReDoS-safe, idempotent).

    Redacts:
    - PEM private key blocks (`-----BEGIN ... PRIVATE KEY----- ... -----END ... PRIVATE KEY-----`)
    - HTTP `Bearer <token>` credentials
    - Generic `sk-...`, `sk_live_...`, `sk_test_...` API keys
    - GitHub tokens (`ghp_...`, `gho_...`, `ghu_...`, `ghs_...`, `ghr_...`, `github_pat_...`)
    - AWS access key IDs (`AKIA...`, `ASIA...`)
    - `0x`-prefixed 64-hex private keys (32-byte keys; leaves 40-hex addresses intact)
    """
    if not text:
        return ""
    out = _scrub_pem_blocks(text)
    out = _BEARER_TOKEN_RE.sub(r"\1[REDACTED:BEARER_TOKEN]", out)
    out = _SK_API_KEY_RE.sub("[REDACTED:API_KEY]", out)
    out = _GITHUB_TOKEN_RE.sub("[REDACTED:GITHUB_TOKEN]", out)
    out = _AWS_ACCESS_KEY_RE.sub("[REDACTED:AWS_ACCESS_KEY]", out)
    out = _HEX64_PRIVKEY_RE.sub("[REDACTED:HEX_PRIVATE_KEY]", out)
    return out


def _coerce_str_tuple(raw: Any, field_name: str) -> tuple[str, ...]:
    if raw is None:
        return ()
    if isinstance(raw, (str, bytes)) or not isinstance(raw, Sequence):
        raise ValueError(f"Policy field '{field_name}' must be a list of strings.")
    return tuple(str(x).strip() for x in raw if str(x).strip())


def _read_bounded_text(path: Path, max_bytes: int, label: str) -> str:
    # Single open + bounded read(max_bytes + 1) eliminates stat-then-read TOCTOU race.
    with path.open("rb") as fh:
        raw = fh.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ValueError(f"{label} exceeds maximum allowed size ({max_bytes} bytes).")
    return raw.decode("utf-8")


def _reject_json_constant(token: str) -> Any:
    raise json.JSONDecodeError(f"Non-finite JSON constant '{token}' is not allowed.", token, 0)


def _strict_json_loads(raw: str) -> Any:
    return json.loads(raw, parse_constant=_reject_json_constant)


def _scrub_url(url: str) -> str:
    """Strip userinfo and query/fragment credentials from URLs before emitting plans."""
    if not url:
        return ""
    try:
        parts = urlsplit(url)
        if parts.scheme and parts.hostname:
            host = parts.hostname
            if ":" in host and not host.startswith("["):
                host = f"[{host}]"
            netloc = f"{host}:{parts.port}" if parts.port is not None else host
            redacted = urlunsplit((parts.scheme, netloc, parts.path, "", ""))
            return scrub_secrets(redacted)
    except ValueError:
        pass
    return scrub_secrets(url)


def _find_symlink_component(raw_path: str) -> str | None:
    """Return the first existing symlink/reparse component along raw_path, if any."""
    try:
        p = Path(raw_path)
    except (ValueError, OSError):
        return None
    cur = p
    checked: set[str] = set()
    while True:
        key = str(cur)
        if not key or key in checked:
            break
        checked.add(key)
        try:
            if cur.is_symlink():
                return key
        except OSError:
            pass
        parent = cur.parent
        if parent == cur:
            break
        cur = parent
    return None


@dataclass(frozen=True)
class AirGapPolicy:
    """Externalized Engine-vs-Policy air-gap & denylist configuration."""

    denied_path_prefixes: tuple[str, ...] = ()
    denied_tokens: tuple[str, ...] = ()
    denied_filenames: tuple[str, ...] = _DEFAULT_DENIED_FILENAMES

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "AirGapPolicy":
        if not isinstance(data, Mapping):
            raise ValueError("Policy root must be a JSON object.")
        prefixes = _coerce_str_tuple(data.get("denied_path_prefixes", ()), "denied_path_prefixes")
        tokens = _coerce_str_tuple(data.get("denied_tokens", ()), "denied_tokens")
        raw_files = data.get("denied_filenames", _DEFAULT_DENIED_FILENAMES)
        filenames = _coerce_str_tuple(raw_files, "denied_filenames")
        # Always retain protected managed config filename fail-closed
        if not any(f.lower() == "config.json" for f in filenames):
            filenames = filenames + ("config.json",)
        return cls(
            denied_path_prefixes=prefixes,
            denied_tokens=tokens,
            denied_filenames=filenames,
        )

    @classmethod
    def from_json_file(cls, path: str | Path) -> "AirGapPolicy":
        raw = _read_bounded_text(Path(path), MAX_POLICY_BYTES, "Policy file")
        return cls.from_dict(_strict_json_loads(raw))


@dataclass(frozen=True)
class GuardViolation:
    field: str
    rule: str
    message: str
    exit_code: int = 2
    zone0_touched: bool = False


def _normalize_slashes(text: str) -> str:
    return text.replace("\\", "/")


def _is_path_field_name(field_name: str) -> bool:
    low = (field_name or "").strip().lower()
    if not low or low.endswith(("_content", ".content")) or low == "prompt":
        return False
    if low in _PATH_FIELD_NAMES:
        return True
    return low.endswith(("_path", "_file", ".resolved")) or low.startswith("targets[")


def _collapse_path_variants(norm: str) -> tuple[str, ...]:
    """Return raw, device-prefix-stripped, and dot-segment-collapsed path views."""
    variants: list[str] = [norm]
    stripped = _WIN_DEVICE_PREFIX_RE.sub("", norm)
    if stripped != norm:
        variants.append(stripped)

    for base in list(variants):
        # Preserve Windows drive prefix (`X:/...`) while collapsing `..` and `.`
        if len(base) >= 2 and base[0].isalpha() and base[1] == ":":
            drive = base[:2]
            rest = base[2:]
            if rest.startswith("/"):
                collapsed = drive + posixpath.normpath(rest)
            elif rest:
                collapsed = drive + "/" + posixpath.normpath(rest)
            else:
                collapsed = drive
        else:
            collapsed = posixpath.normpath(base)
        if collapsed not in variants:
            variants.append(collapsed)
    return tuple(variants)


def check_text_against_policy(
    text: str,
    field_name: str,
    policy: AirGapPolicy | None = None,
    *,
    is_path: bool | None = None,
) -> GuardViolation | None:
    """Fail-closed inspection of any text or path value BEFORE filesystem I/O."""
    if not text:
        return None
    pol = policy or AirGapPolicy()
    path_mode = _is_path_field_name(field_name) if is_path is None else bool(is_path)

    # 0. Reject NUL bytes in ALL fields and CR/LF control chars on path fields immediately
    if "\x00" in text or (path_mode and ("\r" in text or "\n" in text)):
        return GuardViolation(
            field=field_name,
            rule="path_control_char" if path_mode else "nul_byte_blocked",
            message=f"Fail-closed security block: '{field_name}' contains forbidden control character or NUL byte.",
        )

    norm = _normalize_slashes(text)

    # 0b. Fail-closed on symlinks/reparse points and include resolved realpath in policy checks
    extra_candidates: list[str] = []
    if path_mode:
        sym = _find_symlink_component(text)
        if sym is not None:
            return GuardViolation(
                field=field_name,
                rule="symlink_path_blocked",
                message=f"Fail-closed security block: '{field_name}' traverses a symlink/reparse point.",
            )
        try:
            if os.path.exists(text):
                real = _normalize_slashes(os.path.realpath(text))
                if real != norm:
                    extra_candidates.append(real)
        except OSError:
            pass

    if path_mode:
        cand_list = list(_collapse_path_variants(norm))
        for ec in extra_candidates:
            for v in _collapse_path_variants(ec):
                if v not in cand_list:
                    cand_list.append(v)
        candidates: tuple[str, ...] = tuple(cand_list)
    else:
        candidates = (norm,)

    # 1. Denied path prefixes (drive-letter roots require boundary+slash in text to avoid Rust `std::` / `d: u32`)
    for raw_prefix in pol.denied_path_prefixes:
        pref = _normalize_slashes(raw_prefix).rstrip("/").lower()
        if not pref:
            continue
        if _DRIVE_ROOT_PREFIX_RE.fullmatch(pref):
            drive = re.escape(pref[0])
            drive_pat = re.compile(
                rf"(?:^|[\s\"'=(,;\[{{`]|//\?/|//\./){drive}:/|/mnt/{drive}(?:/|$)|file:///{drive}:(?:/|$)",
                re.IGNORECASE,
            )
            standalone_pat = re.compile(rf"^\s*(?://[\?\.]/ )?{drive}:?\s*$", re.IGNORECASE)
            for cand in candidates:
                cand_low = cand.lower()
                standalone_hit = path_mode and (
                    bool(re.fullmatch(rf"\s*{drive}:\s*", cand_low))
                    or bool(standalone_pat.fullmatch(cand_low) and cand_low.strip().endswith(":"))
                )
                if standalone_hit or drive_pat.search(cand):
                    return GuardViolation(
                        field=field_name,
                        rule="airgap_denied_prefix",
                        message=f"Fail-closed air-gap block: '{field_name}' references restricted prefix '{raw_prefix}'.",
                    )
            continue

        pat = re.compile(
            r"(?:^|[\s\"'=(,;\[{`/])" + re.escape(pref) + r"(?:/|$|[\s\"';,)\]}])",
            re.IGNORECASE,
        )
        for cand in candidates:
            cand_low = cand.lower()
            if cand_low == pref or cand_low.startswith(pref + "/") or pat.search(cand):
                return GuardViolation(
                    field=field_name,
                    rule="airgap_denied_prefix",
                    message=f"Fail-closed air-gap block: '{field_name}' references restricted prefix '{raw_prefix}'.",
                )

    # 2. Live-managed .gemini/config/config.json is ALWAYS blocked across paths and prompt/content text
    for cand in candidates:
        if _MANAGED_CONFIG_JSON_RE.search(cand):
            return GuardViolation(
                field=field_name,
                rule="managed_config_json_protected",
                message=f"Fail-closed security block: '{field_name}' references live-managed .gemini/config/config.json.",
            )

    # 3. Denied filenames (bare config.json blocked on path fields; code comments citing config.json allowed in text)
    for fname in pol.denied_filenames:
        is_cfg = fname.lower() == "config.json"
        if is_cfg and not path_mode:
            continue
        f_esc = re.escape(fname)
        f_pat = re.compile(rf"(?:^|[/\.:\s\"'=]){f_esc}(?:\b|$)", re.IGNORECASE)
        for cand in candidates:
            if f_pat.search(cand):
                rule = "managed_config_json_protected" if is_cfg else "denied_filename"
                return GuardViolation(
                    field=field_name,
                    rule=rule,
                    message=f"Fail-closed security block: '{field_name}' references protected file '{fname}'.",
                )

    # 4. Path traversal (`..`), percent-encoded traversal, and Windows device/UNC paths on path fields
    if path_mode:
        if _WIN_DEVICE_PREFIX_RE.match(norm) or _WIN_UNC_PREFIX_RE.match(norm):
            return GuardViolation(
                field=field_name,
                rule="windows_device_or_unc_path_blocked",
                message=f"Fail-closed security block: '{field_name}' uses a forbidden Windows device or UNC path.",
            )
        segments = norm.split("/")
        if any(seg == ".." for seg in segments) or _ENCODED_TRAVERSAL_RE.search(norm):
            return GuardViolation(
                field=field_name,
                rule="path_traversal_blocked",
                message=f"Fail-closed security block: '{field_name}' contains parent path traversal ('..').",
            )

    # 5. Denied sensitive markers / tokens
    for tok in pol.denied_tokens:
        if not tok:
            continue
        if re.search(re.escape(tok), text, re.IGNORECASE):
            return GuardViolation(
                field=field_name,
                rule="denied_sensitive_token",
                message=f"Fail-closed security block: '{field_name}' contains restricted marker.",
            )

    return None


def validate_offload_inputs(
    *,
    cwd: str = "",
    prompt: str = "",
    prompt_file: str = "",
    schema_path: str = "",
    receipt_path: str = "",
    policy: AirGapPolicy | None = None,
) -> GuardViolation | None:
    """Validate all offload request fields fail-closed before touching disk or launching processes."""
    for field_name, val, path_flag in (
        ("cwd", cwd, True),
        ("prompt_file", prompt_file, True),
        ("schema", schema_path, True),
        ("receipt_path", receipt_path, True),
        ("prompt", prompt, False),
    ):
        hit = check_text_against_policy(val, field_name, policy=policy, is_path=path_flag)
        if hit is not None:
            return hit
    return None


def _json_type_name(value: Any) -> str:
    if value is None:
        return "null"
    # IMPORTANT: bool is a subclass of int in Python; check bool BEFORE int/float!
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, dict):
        return "object"
    if isinstance(value, list):
        return "array"
    return type(value).__name__


def _matches_type(value: Any, expected: str) -> bool:
    actual = _json_type_name(value)
    if expected == "number":
        return actual == "integer" or (actual == "number" and math.isfinite(value))
    if expected == "integer":
        if actual == "integer":
            return True
        if actual == "number" and math.isfinite(value) and float(value).is_integer():
            return True
        return False
    return actual == expected


def _is_non_bool_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _is_finite_number(val: Any) -> bool:
    return not isinstance(val, bool) and isinstance(val, (int, float)) and math.isfinite(val)


def validate_schema_definition(
    schema: Any,
    path: str = "$",
    *,
    _depth: int = 0,
    max_depth: int = MAX_SCHEMA_DEPTH,
    max_nodes: int = MAX_SCHEMA_NODES,
    _visited: list[int] | None = None,
) -> list[str]:
    """Validate that a JSON Schema document itself is structurally well-formed (depth & node bounded)."""
    visited = _visited if _visited is not None else [0]
    visited[0] += 1
    if visited[0] > max_nodes:
        return [f"{path}: maximum schema node budget ({max_nodes}) exceeded"]
    if _depth > max_depth:
        return [f"{path}: maximum schema nesting depth ({max_depth}) exceeded"]
    errors: list[str] = []
    if not isinstance(schema, dict):
        return [f"{path}: schema must be a JSON object"]

    if "type" in schema:
        t = schema["type"]
        if isinstance(t, str):
            if t not in VALID_SCHEMA_TYPES:
                errors.append(f"{path}.type: unsupported type '{t}'")
        elif isinstance(t, list) and t:
            for item in t:
                if not isinstance(item, str) or item not in VALID_SCHEMA_TYPES:
                    errors.append(f"{path}.type: unsupported union type '{item}'")
        else:
            errors.append(f"{path}.type: must be string or non-empty list of strings")

    if "required" in schema:
        req = schema["required"]
        if not isinstance(req, list) or any(not isinstance(x, str) or not x for x in req):
            errors.append(f"{path}.required: must be a list of non-empty strings")

    if "enum" in schema:
        ev = schema["enum"]
        if not isinstance(ev, list) or not ev:
            errors.append(f"{path}.enum: must be a non-empty list")

    for int_key in ("minItems", "maxItems", "minLength", "maxLength"):
        if int_key in schema:
            v = schema[int_key]
            if not _is_non_bool_int(v) or v < 0:
                errors.append(f"{path}.{int_key}: must be a non-negative integer")

    for num_key in ("minimum", "maximum"):
        if num_key in schema and not _is_finite_number(schema[num_key]):
            errors.append(f"{path}.{num_key}: must be a finite number")

    if "properties" in schema:
        props = schema["properties"]
        if not isinstance(props, dict):
            errors.append(f"{path}.properties: must be a JSON object")
        else:
            for key, sub in props.items():
                if visited[0] > max_nodes:
                    break
                errors.extend(
                    validate_schema_definition(
                        sub,
                        f"{path}.properties.{key}",
                        _depth=_depth + 1,
                        max_depth=max_depth,
                        max_nodes=max_nodes,
                        _visited=visited,
                    )
                )

    if "items" in schema and visited[0] <= max_nodes:
        errors.extend(
            validate_schema_definition(
                schema["items"],
                f"{path}.items",
                _depth=_depth + 1,
                max_depth=max_depth,
                max_nodes=max_nodes,
                _visited=visited,
            )
        )

    if "additionalProperties" in schema and visited[0] <= max_nodes:
        ap = schema["additionalProperties"]
        if isinstance(ap, dict):
            errors.extend(
                validate_schema_definition(
                    ap,
                    f"{path}.additionalProperties",
                    _depth=_depth + 1,
                    max_depth=max_depth,
                    max_nodes=max_nodes,
                    _visited=visited,
                )
            )
        elif not isinstance(ap, bool):
            errors.append(f"{path}.additionalProperties: must be boolean or schema object")

    return errors


def extract_json_payload(
    raw_text: str,
    *,
    max_bytes: int = MAX_PAYLOAD_BYTES,
) -> tuple[bool, Any, str]:
    """Parse raw JSON or extract JSON from a Markdown fenced block in O(L) linear time."""
    if not raw_text or not raw_text.strip():
        return False, None, "Backend returned empty output."
    if len(raw_text.encode("utf-8")) > max_bytes:
        return False, None, f"Backend output exceeds max payload limit ({max_bytes} bytes)."

    trimmed = raw_text.strip()
    try:
        return True, _strict_json_loads(trimmed), ""
    except json.JSONDecodeError:
        pass

    # Linear-time fence scanner (zero regex backtracking / ReDoS-immune)
    pos = 0
    blocks_checked = 0
    while blocks_checked < MAX_FENCE_BLOCKS:
        open_idx = trimmed.find("```", pos)
        if open_idx == -1:
            break
        nl_idx = trimmed.find("\n", open_idx + 3)
        if nl_idx == -1:
            break
        lang = trimmed[open_idx + 3 : nl_idx].strip().lower()
        close_idx = trimmed.find("```", nl_idx + 1)
        if close_idx == -1:
            break
        blocks_checked += 1
        if lang in ("", "json"):
            candidate = trimmed[nl_idx + 1 : close_idx].strip()
            if candidate and candidate[0] in "{[":
                try:
                    return True, _strict_json_loads(candidate), ""
                except json.JSONDecodeError:
                    pass
        pos = close_idx + 3

    return False, None, "Backend output is not valid JSON."


def validate_schema(
    instance: Any,
    schema: Mapping[str, Any],
    path: str = "$",
    *,
    _depth: int = 0,
    max_depth: int = MAX_SCHEMA_DEPTH,
    max_errors: int = MAX_SCHEMA_ERRORS,
    max_nodes: int = MAX_SCHEMA_NODES,
) -> list[str]:
    """Strict depth- & node-bounded recursive validator for core JSON Schema types and constraints."""
    errors: list[str] = []
    visited = 0

    def _visit(node: Any, node_schema: Any, node_path: str, depth: int) -> None:
        nonlocal visited
        if len(errors) >= max_errors:
            return
        visited += 1
        if visited > max_nodes:
            errors.append(f"{node_path}: maximum validation node budget ({max_nodes}) exceeded")
            return
        if depth > max_depth:
            errors.append(f"{node_path}: maximum nesting depth ({max_depth}) exceeded")
            return
        if not isinstance(node_schema, Mapping):
            errors.append(f"{node_path}: invalid schema node (expected object)")
            return
        if isinstance(node, float) and not math.isfinite(node):
            errors.append(f"{node_path}: non-finite float ({node}) is not valid JSON")
            return

        # 1. Type check
        if "type" in node_schema:
            expected = node_schema["type"]
            allowed = [expected] if isinstance(expected, str) else list(expected)
            if not any(_matches_type(node, str(t)) for t in allowed):
                exp_str = "|".join(str(t) for t in allowed)
                errors.append(
                    f"{node_path}: expected type '{exp_str}', got '{_json_type_name(node)}'"
                )
                return

        # 2. Enum check
        if "enum" in node_schema:
            enum_values = node_schema["enum"]
            if isinstance(enum_values, list):
                # Compare type-strictly so True != 1 and False != 0
                if not any(type(node) is type(ev) and node == ev for ev in enum_values):
                    errors.append(f"{node_path}: value {node!r} is not in allowed enum set")

        # 3. Object checks
        if isinstance(node, dict):
            req = node_schema.get("required", ())
            if isinstance(req, (list, tuple)):
                for req_key in req:
                    if len(errors) >= max_errors:
                        return
                    if req_key not in node:
                        errors.append(f"{node_path}.{req_key}: missing required field")
            props = node_schema.get("properties", {})
            if isinstance(props, Mapping):
                for prop_key, prop_schema in props.items():
                    if len(errors) >= max_errors:
                        return
                    if prop_key in node:
                        _visit(node[prop_key], prop_schema, f"{node_path}.{prop_key}", depth + 1)
            add_props = node_schema.get("additionalProperties", True)
            allowed_keys = set(props.keys()) if isinstance(props, Mapping) else set()
            if add_props is False:
                for key in node:
                    if len(errors) >= max_errors:
                        return
                    if key not in allowed_keys:
                        errors.append(f"{node_path}.{key}: additional property not allowed")
            elif isinstance(add_props, Mapping):
                for key, val in node.items():
                    if len(errors) >= max_errors:
                        return
                    if key not in allowed_keys:
                        _visit(val, add_props, f"{node_path}.{key}", depth + 1)

        # 4. Array checks
        if isinstance(node, list):
            min_items = node_schema.get("minItems")
            if _is_non_bool_int(min_items) and len(node) < min_items:
                errors.append(f"{node_path}: array length {len(node)} < minItems {min_items}")
            max_items = node_schema.get("maxItems")
            if _is_non_bool_int(max_items) and len(node) > max_items:
                errors.append(f"{node_path}: array length {len(node)} > maxItems {max_items}")
            if "items" in node_schema and isinstance(node_schema["items"], Mapping):
                item_schema = node_schema["items"]
                for idx, item in enumerate(node):
                    if len(errors) >= max_errors:
                        return
                    _visit(item, item_schema, f"{node_path}[{idx}]", depth + 1)

        # 5. String checks
        if isinstance(node, str):
            min_len = node_schema.get("minLength")
            if _is_non_bool_int(min_len) and len(node) < min_len:
                errors.append(f"{node_path}: string length {len(node)} < minLength {min_len}")
            max_len = node_schema.get("maxLength")
            if _is_non_bool_int(max_len) and len(node) > max_len:
                errors.append(f"{node_path}: string length {len(node)} > maxLength {max_len}")

        # 6. Numeric checks
        if not isinstance(node, bool) and isinstance(node, (int, float)):
            minimum = node_schema.get("minimum")
            if _is_finite_number(minimum) and node < minimum:
                errors.append(f"{node_path}: value {node} < minimum {minimum}")
            maximum = node_schema.get("maximum")
            if _is_finite_number(maximum) and node > maximum:
                errors.append(f"{node_path}: value {node} > maximum {maximum}")

    _visit(instance, schema, path, _depth)
    return errors


def build_envelope(
    *,
    ok: bool,
    backend: str,
    dry_run: bool,
    elapsed_ms: int = 0,
    schema_valid: bool | None = None,
    schema_errors: Sequence[str] = (),
    sandbox_receipt: Mapping[str, Any] | None = None,
    output: Any = None,
    error_code: str = "",
    error: str = "",
    blocked_field: str = "",
    blocked_rule: str = "",
) -> dict[str, Any]:
    """Build the canonical compact deterministic offload envelope."""
    env: dict[str, Any] = {
        "ok": ok,
        "version": VERSION,
        "backend": backend,
        "dry_run": dry_run,
        "elapsed_ms": int(elapsed_ms),
        "schema_valid": schema_valid,
        "schema_errors": list(schema_errors),
        "sandbox_receipt": dict(sandbox_receipt) if sandbox_receipt is not None else None,
        "zone0_touched": False,
        "output": output,
    }
    if error_code:
        env["error_code"] = error_code
    if error:
        env["error"] = error
    if blocked_field:
        env["blocked_field"] = blocked_field
    if blocked_rule:
        env["blocked_rule"] = blocked_rule
    return env


def build_backend_plan(
    *,
    backend: str,
    prompt: str,
    cwd: str,
    timeout_sec: int = 180,
    memory_limit_mb: int = 1024,
    schema_path: str = "",
    prompt_file: str = "",
    receipt_path: str = "offload_receipt.json",
    sandbox_bin: str = "win-job-run",
    pi_clean_launcher: str = "pi-clean.ps1",
    agy_bin: str = "agy",
    pwsh_bin: str = "pwsh",
    env: Mapping[str, str] | None = None,
    policy: AirGapPolicy | None = None,
    scrub: bool = False,
    dry_run: bool = True,
) -> tuple[int, dict[str, Any]]:
    """Build a fail-closed, caged backend execution plan for any supported spillover backend."""
    t0 = time.perf_counter()
    backend_norm = backend.strip().lower()

    # 1. Fail-closed air-gap, path-traversal & denylist checks before any command construction
    violation = validate_offload_inputs(
        cwd=cwd,
        prompt=prompt,
        prompt_file=prompt_file,
        schema_path=schema_path,
        receipt_path=receipt_path,
        policy=policy,
    )
    if violation is not None:
        elapsed = int((time.perf_counter() - t0) * 1000)
        return violation.exit_code, build_envelope(
            ok=False,
            backend=backend_norm,
            dry_run=dry_run,
            elapsed_ms=elapsed,
            error_code="AIRGAP_SECURITY_BLOCK",
            error=violation.message,
            blocked_field=violation.field,
            blocked_rule=violation.rule,
        )

    # 2. Backend & resource bounds validation
    if backend_norm not in SUPPORTED_BACKENDS:
        elapsed = int((time.perf_counter() - t0) * 1000)
        return 2, build_envelope(
            ok=False,
            backend=backend_norm,
            dry_run=dry_run,
            elapsed_ms=elapsed,
            error_code="INVALID_BACKEND",
            error=f"Unsupported backend '{backend}'. Allowed: {', '.join(SUPPORTED_BACKENDS)}.",
        )
    if timeout_sec < 1 or timeout_sec > 3600:
        elapsed = int((time.perf_counter() - t0) * 1000)
        return 2, build_envelope(
            ok=False,
            backend=backend_norm,
            dry_run=dry_run,
            elapsed_ms=elapsed,
            error_code="INVALID_TIMEOUT",
            error=f"timeout_sec must be between 1 and 3600 (got {timeout_sec}).",
        )
    if memory_limit_mb < 64 or memory_limit_mb > 16384:
        elapsed = int((time.perf_counter() - t0) * 1000)
        return 2, build_envelope(
            ok=False,
            backend=backend_norm,
            dry_run=dry_run,
            elapsed_ms=elapsed,
            error_code="INVALID_MEMORY_LIMIT",
            error=f"memory_limit_mb must be between 64 and 16384 (got {memory_limit_mb}).",
        )

    # 2b. Argument-injection guard for argv binary/path tokens (must execute via execve, never shell)
    for arg_name, arg_val in (
        ("sandbox_bin", sandbox_bin),
        ("pi_clean_launcher", pi_clean_launcher),
        ("agy_bin", agy_bin),
        ("pwsh_bin", pwsh_bin),
        ("cwd", cwd),
        ("schema_path", schema_path),
        ("receipt_path", receipt_path),
    ):
        if arg_val and (
            arg_val.lstrip().startswith("-")
            or any(ch in arg_val for ch in ("\x00", "\r", "\n"))
        ):
            elapsed = int((time.perf_counter() - t0) * 1000)
            return 2, build_envelope(
                ok=False,
                backend=backend_norm,
                dry_run=dry_run,
                elapsed_ms=elapsed,
                error_code="INVALID_ARG",
                error=f"Fail-closed security block: '{arg_name}' must not start with '-' or contain control chars.",
                blocked_field=arg_name,
                blocked_rule="argument_injection_blocked",
            )

    effective_prompt = scrub_secrets(prompt) if scrub else prompt

    def _wrap_winjob(child_argv: list[str]) -> list[str]:
        cmd = [
            sandbox_bin,
            "--memory-limit-mb",
            str(memory_limit_mb),
            "--timeout-sec",
            str(timeout_sec),
            "--cwd",
            cwd,
            "--no-reparse-cwd",
            "--sanitize-env",
        ]
        if scrub:
            cmd.append("--scrub-secrets")
        cmd.extend(["--json-receipt", receipt_path, "--", *child_argv])
        return cmd

    receipt = {
        "sandbox_bin": sandbox_bin,
        "caged": backend_norm != "grant-api",
        "memory_limit_mb": memory_limit_mb,
        "timeout_sec": timeout_sec,
        "no_reparse_cwd": True,
        "scrub_secrets": bool(scrub),
        "json_receipt": True,
        "cwd": cwd,
        "executed": False,
    }

    if backend_norm == "pi-clean":
        child = [
            pwsh_bin,
            "-NoLogo",
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            pi_clean_launcher,
            "-Lean",
            "-p",
            "--no-session",
            "--",
            effective_prompt,
        ]
        plan = {
            "backend": "pi-clean",
            "quota_impact": "0% primary host quota",
            "env_enforced": {"PI_ZONE": "clean"},
            "argv": _wrap_winjob(child),
            "schema_path": schema_path,
        }
        elapsed = int((time.perf_counter() - t0) * 1000)
        return 0, build_envelope(
            ok=True,
            backend=backend_norm,
            dry_run=dry_run,
            elapsed_ms=elapsed,
            schema_valid=True if schema_path else None,
            sandbox_receipt=receipt,
            output=plan,
        )

    if backend_norm == "agy-cli":
        child = [
            agy_bin,
            "--print",
            "--disable-slash-commands",
            "--print-timeout",
            f"{timeout_sec}s",
        ]
        if schema_path:
            child.extend(["--output-format", "json", "--json-schema", schema_path])
        else:
            child.extend(["--output-format", "text"])
        child.extend(["--", effective_prompt])
        plan = {
            "backend": "agy-cli",
            "argv": _wrap_winjob(child),
            "schema_path": schema_path,
        }
        elapsed = int((time.perf_counter() - t0) * 1000)
        return 0, build_envelope(
            ok=True,
            backend=backend_norm,
            dry_run=dry_run,
            elapsed_ms=elapsed,
            schema_valid=True if schema_path else None,
            sandbox_receipt=receipt,
            output=plan,
        )

    # grant-api backend (OpenAI-compatible HTTP JSON POST, zero hardcoded keys)
    env_src = os.environ if env is None else env
    missing = [k for k in GRANT_API_ENV_KEYS if not str(env_src.get(k, "")).strip()]
    raw_url = str(env_src.get("AGENT_OS_GRANT_API_URL", "")).strip()
    model = str(env_src.get("AGENT_OS_GRANT_API_MODEL", "")).strip()
    safe_url = _scrub_url(raw_url)
    endpoint = (
        safe_url.rstrip("/") + "/chat/completions"
        if safe_url.rstrip("/").endswith("/v1")
        else safe_url
    )

    if missing and not dry_run:
        elapsed = int((time.perf_counter() - t0) * 1000)
        return 2, build_envelope(
            ok=False,
            backend=backend_norm,
            dry_run=False,
            elapsed_ms=elapsed,
            sandbox_receipt=receipt,
            output={"missing_env": missing, "hardcoded_keys": 0},
            error_code="GRANT_API_ENV_UNSET",
            error=f"Missing required grant-api environment variable(s): {', '.join(missing)}.",
        )

    plan = {
        "backend": "grant-api",
        "method": "POST",
        "endpoint": endpoint or "<unset: set AGENT_OS_GRANT_API_URL>",
        "model": scrub_secrets(model) if model else "<unset: set AGENT_OS_GRANT_API_MODEL>",
        "auth_header": "Authorization: Bearer <redacted>" if not missing else "<unset>",
        "env_ready": len(missing) == 0,
        "missing_env": missing,
        "hardcoded_keys": 0,
        "schema_path": schema_path,
        "prompt_scrubbed": bool(scrub),
    }
    elapsed = int((time.perf_counter() - t0) * 1000)
    return 0, build_envelope(
        ok=True,
        backend=backend_norm,
        dry_run=dry_run,
        elapsed_ms=elapsed,
        schema_valid=True if schema_path else None,
        sandbox_receipt=receipt,
        output=plan,
    )


def _cli(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="offload_schema.py")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_val = sub.add_parser("validate", help="Validate JSON output against a JSON Schema file")
    p_val.add_argument("--schema", required=True)
    p_val.add_argument("--input", required=True)

    p_guard = sub.add_parser("guard", help="Check inputs against fail-closed air-gap policy")
    p_guard.add_argument("--cwd", default="")
    p_guard.add_argument("--prompt", default="")
    p_guard.add_argument("--prompt-file", default="")
    p_guard.add_argument("--schema", default="")
    p_guard.add_argument("--receipt", default="")
    p_guard.add_argument("--policy", default="")

    p_scrub = sub.add_parser("scrub", help="Redact API keys, tokens, PEM and 0x hex private keys")
    p_scrub.add_argument("--text", default="")
    p_scrub.add_argument("--input", default="")

    p_plan = sub.add_parser("plan", help="Build dry-run execution plan for a backend")
    p_plan.add_argument("--backend", required=True)
    p_plan.add_argument("--cwd", required=True)
    p_plan.add_argument("--prompt", default="Return status JSON.")
    p_plan.add_argument("--schema", default="")
    p_plan.add_argument("--receipt", default="offload_receipt.json")
    p_plan.add_argument("--timeout-sec", type=int, default=180)
    p_plan.add_argument("--memory-limit-mb", type=int, default=1024)
    p_plan.add_argument("--policy", default="")
    p_plan.add_argument("--scrub-secrets", action="store_true")

    args = parser.parse_args(argv)
    if args.cmd == "validate":
        try:
            schema = _strict_json_loads(
                _read_bounded_text(Path(args.schema), MAX_PAYLOAD_BYTES, "Schema file")
            )
            raw = _read_bounded_text(Path(args.input), MAX_PAYLOAD_BYTES, "Input file")
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            print(json.dumps({"ok": False, "schema_valid": False, "schema_errors": [str(exc)]}))
            return 2
        schema_def_errs = validate_schema_definition(schema)
        if schema_def_errs:
            print(
                json.dumps(
                    {
                        "ok": False,
                        "schema_valid": False,
                        "schema_errors": schema_def_errs,
                    }
                )
            )
            return 2
        ok_parse, payload, err = extract_json_payload(raw)
        if not ok_parse:
            print(json.dumps({"ok": False, "schema_valid": False, "schema_errors": [err]}))
            return 1
        errs = validate_schema(payload, schema)
        print(json.dumps({"ok": len(errs) == 0, "schema_valid": len(errs) == 0, "schema_errors": errs}))
        return 0 if not errs else 1

    if args.cmd == "scrub":
        try:
            raw_text = (
                _read_bounded_text(Path(args.input), MAX_PAYLOAD_BYTES, "Input file")
                if args.input
                else args.text
            )
        except (OSError, ValueError) as exc:
            print(json.dumps({"ok": False, "error": str(exc)}))
            return 2
        cleaned = scrub_secrets(raw_text)
        print(json.dumps({"ok": True, "redacted": cleaned != raw_text, "text": cleaned}))
        return 0

    try:
        policy = AirGapPolicy.from_json_file(args.policy) if getattr(args, "policy", "") else AirGapPolicy()
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(json.dumps({"ok": False, "zone0_touched": False, "error": str(exc)}))
        return 2

    if args.cmd == "guard":
        hit = validate_offload_inputs(
            cwd=args.cwd,
            prompt=args.prompt,
            prompt_file=args.prompt_file,
            schema_path=args.schema,
            receipt_path=args.receipt,
            policy=policy,
        )
        if hit:
            print(
                json.dumps(
                    {
                        "ok": False,
                        "zone0_touched": False,
                        "field": hit.field,
                        "rule": hit.rule,
                        "error": hit.message,
                    }
                )
            )
            return hit.exit_code
        print(json.dumps({"ok": True, "zone0_touched": False}))
        return 0

    code, env_out = build_backend_plan(
        backend=args.backend,
        prompt=args.prompt,
        cwd=args.cwd,
        timeout_sec=args.timeout_sec,
        memory_limit_mb=args.memory_limit_mb,
        schema_path=args.schema,
        receipt_path=args.receipt,
        policy=policy,
        scrub=bool(args.scrub_secrets),
        dry_run=True,
    )
    print(json.dumps(env_out))
    return code


if __name__ == "__main__":
    sys.exit(_cli())
