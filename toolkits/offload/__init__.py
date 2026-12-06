"""Portable, zero-dependency Elastic Compute Spillover toolkit (`ap-offload`).

Exports the fail-closed Air-Gap Policy guard, linear-time secret scrubber,
strict depth-bounded JSON Schema validator, and caged backend command planner.
"""

from __future__ import annotations

from pathlib import Path
import unittest

from .offload_schema import (
    GRANT_API_ENV_KEYS,
    MAX_FENCE_BLOCKS,
    MAX_PAYLOAD_BYTES,
    MAX_POLICY_BYTES,
    MAX_SCHEMA_DEPTH,
    MAX_SCHEMA_ERRORS,
    SUPPORTED_BACKENDS,
    VALID_SCHEMA_TYPES,
    VERSION,
    AirGapPolicy,
    GuardViolation,
    build_backend_plan,
    build_envelope,
    check_text_against_policy,
    extract_json_payload,
    scrub_secrets,
    validate_offload_inputs,
    validate_schema,
    validate_schema_definition,
)

__all__ = [
    "VERSION",
    "SUPPORTED_BACKENDS",
    "VALID_SCHEMA_TYPES",
    "GRANT_API_ENV_KEYS",
    "MAX_SCHEMA_DEPTH",
    "MAX_SCHEMA_ERRORS",
    "MAX_PAYLOAD_BYTES",
    "MAX_POLICY_BYTES",
    "MAX_FENCE_BLOCKS",
    "AirGapPolicy",
    "GuardViolation",
    "scrub_secrets",
    "check_text_against_policy",
    "validate_offload_inputs",
    "validate_schema_definition",
    "extract_json_payload",
    "validate_schema",
    "build_envelope",
    "build_backend_plan",
]


def load_tests(
    loader: unittest.TestLoader,
    tests: unittest.TestSuite,
    pattern: str | None,
) -> unittest.TestSuite:
    """Prevent duplicate test execution when discovered via `toolkits/test_toolkits.py`."""
    top = getattr(loader, "_top_level_dir", None)
    if top is not None:
        pkg_dir = Path(__file__).resolve().parent
        if (
            Path(top).resolve() == pkg_dir.parent
            and (pkg_dir.parent / "test_toolkits.py").is_file()
        ):
            return unittest.TestSuite()
    return tests
