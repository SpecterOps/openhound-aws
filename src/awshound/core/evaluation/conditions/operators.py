"""IAM condition operator atoms.

Each atom is a pure function ``(policy_values, context_value) ->
Resolution``. ``context_value`` is:

- a string (or native bool/int for ``Bool`` / ``Numeric*``) when the key
  resolved to a single value in the request context, or
- ``None`` when the key is known to be absent.

UNKNOWN never reaches an atom — the key resolver short-circuits on
unknowable keys before dispatching. The ``Null`` atom is special-cased:
it asks *whether* the key is absent, so it accepts ``None`` as a valid
input and inspects it directly.

Multi-valued context handling is the responsibility of the
``ForAnyValue`` / ``ForAllValues`` quantifier wrappers, not the atoms.
"""

from __future__ import annotations

import fnmatch
import ipaddress
from typing import Any

from awshound.core.evaluation.conditions.resolution import Resolution


def _string_of(value: Any) -> str:
    """Coerce a context value to its string representation for comparison."""
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def string_equals(policy_values: list[str], context_value: Any) -> Resolution:
    """Case-sensitive literal equality. ``*`` is not a wildcard."""
    if context_value is None:
        return Resolution.FALSE
    ctx = _string_of(context_value)
    return Resolution.TRUE if ctx in policy_values else Resolution.FALSE


def string_not_equals(policy_values: list[str], context_value: Any) -> Resolution:
    """Logical inverse of :func:`string_equals`.

    A missing key means the policy value is not equal to it, so this is
    TRUE rather than UNKNOWN — matches AWS semantics for the Not
    variants.
    """
    if context_value is None:
        return Resolution.TRUE
    ctx = _string_of(context_value)
    return Resolution.FALSE if ctx in policy_values else Resolution.TRUE


def string_equals_ignore_case(
    policy_values: list[str], context_value: Any
) -> Resolution:
    if context_value is None:
        return Resolution.FALSE
    ctx = _string_of(context_value).lower()
    lowered = {v.lower() for v in policy_values}
    return Resolution.TRUE if ctx in lowered else Resolution.FALSE


def string_like(policy_values: list[str], context_value: Any) -> Resolution:
    """Glob-style match using ``*`` and ``?``."""
    if context_value is None:
        return Resolution.FALSE
    ctx = _string_of(context_value)
    for pattern in policy_values:
        if fnmatch.fnmatchcase(ctx, pattern):
            return Resolution.TRUE
    return Resolution.FALSE


def arn_equals(policy_values: list[str], context_value: Any) -> Resolution:
    """ARN equality. AWS treats ArnEquals as identical to StringEquals."""
    return string_equals(policy_values, context_value)


def arn_like(policy_values: list[str], context_value: Any) -> Resolution:
    """ARN glob match. AWS treats ArnLike as StringLike scoped to ARNs."""
    return string_like(policy_values, context_value)


def bool_op(policy_values: list[Any], context_value: Any) -> Resolution:
    """Boolean equality. Handles both string ``"true"``/``"false"`` and native bools."""
    if context_value is None:
        return Resolution.FALSE
    ctx = _string_of(context_value).lower()
    expected = {_string_of(v).lower() for v in policy_values}
    return Resolution.TRUE if ctx in expected else Resolution.FALSE


def null_op(policy_values: list[Any], context_value: Any) -> Resolution:
    """Null operator: tests whether the key is absent from context.

    ``Null:true`` matches when the key is absent; ``Null:false`` matches
    when the key is present. Unlike other operators, ``None`` is a valid
    input here and is the whole point of the operator.
    """
    truthy_values = {_string_of(v).lower() for v in policy_values}
    expecting_absent = "true" in truthy_values
    is_absent = context_value is None
    return Resolution.TRUE if expecting_absent == is_absent else Resolution.FALSE


def numeric_equals(policy_values: list[Any], context_value: Any) -> Resolution:
    if context_value is None:
        return Resolution.FALSE
    try:
        ctx = float(context_value)
        policy_nums = [float(v) for v in policy_values]
    except (TypeError, ValueError):
        return Resolution.FALSE
    return Resolution.TRUE if ctx in policy_nums else Resolution.FALSE


def date_equals(policy_values: list[str], context_value: Any) -> Resolution:
    """Date equality.

    For v1 we treat this as literal string equality on ISO-8601 form,
    matching how policy authors typically write these. Numeric/Date
    range operators short-circuit to UNKNOWN at the resolver level
    against unknowable keys (``aws:CurrentTime``), so this atom is
    rarely exercised against a known context value.
    """
    return string_equals(policy_values, context_value)


def ip_address(policy_values: list[str], context_value: Any) -> Resolution:
    """CIDR membership check."""
    if context_value is None:
        return Resolution.FALSE
    try:
        addr = ipaddress.ip_address(str(context_value))
    except (TypeError, ValueError):
        return Resolution.FALSE
    for cidr in policy_values:
        try:
            net = ipaddress.ip_network(cidr, strict=False)
        except (TypeError, ValueError):
            continue
        if addr in net:
            return Resolution.TRUE
    return Resolution.FALSE
