"""Canonical structural normalization of AWS policy documents.

Used for the per-principal fingerprint hash (so equivalent policies dedup) and
internally by the engine. Pure structure — no action catalog needed. Defines our
own canonical form; only intra-run determinism is required.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

_LIST_FIELDS = ("Action", "NotAction", "Resource", "NotResource")


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def normalize_condition(condition: Any) -> Any:
    """Canonicalize a Condition block to the 3-level ``{operator: {key: [values]}}``
    form AWS uses internally — single values become single-element lists."""
    if not isinstance(condition, dict):
        return condition
    out: dict[str, Any] = {}
    for operator, kv in condition.items():
        if isinstance(kv, dict):
            out[operator] = {
                key: (value if isinstance(value, list) else [value]) for key, value in kv.items()
            }
        else:
            out[operator] = kv
    return out


def _normalize_statement(statement: Mapping[str, Any]) -> dict[str, Any]:
    out = dict(statement)
    for field in _LIST_FIELDS:
        if field in out:
            values = _as_list(out[field])
            # Sort string lists for order-independent hashing; leave other
            # shapes untouched.
            out[field] = sorted(values) if all(isinstance(v, str) for v in values) else values
    if "Condition" in out:
        out["Condition"] = normalize_condition(out["Condition"])
    return out


def normalize_policy(doc: Mapping[str, Any]) -> dict[str, Any]:
    """Return a canonical copy of *doc*: ``Statement`` is a list and the
    action/resource fields are sorted lists."""
    out = dict(doc)
    out["Statement"] = [_normalize_statement(s) for s in _as_list(doc.get("Statement"))]
    return out
