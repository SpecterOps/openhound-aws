"""Row-shaping helpers used by :mod:`awshound.core.storage.store`.

These functions translate the collector-shaped Python dicts (see
:mod:`awshound.core.models.types`) into the tuples that the ingest path
hands to DuckDB. They have no knowledge of the database connection,
so they're cheap to test in isolation and trivial to reason about.

Kept package-private (leading underscore on the module and the names)
because callers outside :mod:`awshound.core.storage` should never need to
build row tuples directly — they go through the ``Store.ingest_*``
methods instead.
"""

from __future__ import annotations

import re
from typing import Any, cast

import orjson

from awshound.core.models.types import AuthDetailsData

# Match stdlib ``json.dumps(value, default=str, sort_keys=True)`` semantics:
# sorted keys (deterministic blobs), datetimes/other non-JSON via ``default=str``
# (PASSTHROUGH_DATETIME routes datetimes to default instead of orjson's native
# RFC-3339), and non-string dict keys coerced to strings.
_DUMP_OPTS = orjson.OPT_SORT_KEYS | orjson.OPT_PASSTHROUGH_DATETIME | orjson.OPT_NON_STR_KEYS

_AWS_MANAGED_POLICY_PREFIXES = (
    "arn:aws:iam::aws:",
    "arn:aws-cn:iam::aws:",
    "arn:aws-us-gov:iam::aws:",
)
_ARN_ACCOUNT_RE = re.compile(r"arn:aws[^:]*:[^:]*:[^:]*:(\d{12}):")
_LIST_KEYS = ("UserDetailList", "GroupDetailList", "RoleDetailList", "Policies")


def _dump(value: Any) -> str | None:
    """Serialise *value* to a compact JSON string for a DuckDB JSON column (orjson)."""
    if value is None:
        return None
    return orjson.dumps(value, default=str, option=_DUMP_OPTS).decode()


def _extract_account_id(auth_details: AuthDetailsData) -> str:
    """Return the 12-digit account ID found in the first GAAD ARN.

    Raises ``ValueError`` when no entry carries a parseable ARN.
    """
    for key in _LIST_KEYS:
        for entry in cast(list[dict[str, Any]], auth_details.get(key, [])):
            arn = entry.get("Arn", "")
            match = _ARN_ACCOUNT_RE.search(arn)
            if match:
                return match.group(1)
    raise ValueError("No ARN with an account ID found in auth details.")


def _is_aws_managed(policy_arn: str) -> bool:
    """Return True if *policy_arn* belongs to AWS's shared managed-policy account."""
    return policy_arn.startswith(_AWS_MANAGED_POLICY_PREFIXES)


def _collect_boundary(entity: dict[str, Any], arn: str, out: list[list[Any]]) -> None:
    """Append a ``permissions_boundary`` row when *entity* has one."""
    boundary = entity.get("PermissionsBoundary") or {}
    if not isinstance(boundary, dict):
        return
    boundary_arn = boundary.get("PermissionsBoundaryArn")
    if boundary_arn:
        out.append([arn, boundary_arn])


def _collect_inline(arn: str, inline_policies: list[dict[str, Any]], out: list[list[Any]]) -> None:
    """Append one ``inline_policy`` row per non-empty entry."""
    for inline in inline_policies:
        name = inline.get("PolicyName") or ""
        if name:
            out.append([arn, name, _dump(inline)])


def _collect_attached(arn: str, attached: list[dict[str, Any]], out: list[list[Any]]) -> None:
    """Append one ``principal_managed_policy`` row per attachment."""
    for entry in attached:
        policy_arn = entry.get("PolicyArn") or ""
        if policy_arn:
            out.append([arn, policy_arn])
