"""IAM policy variable resolution for Resource and NotResource patterns."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field

_VARIABLE_RE = re.compile(r"\$\{([^}]+)\}")
_VARIABLE_LITERALS = {"*": "*", "?": "?", "$": "$"}

# Global context keys documented as multivalued cannot be used as policy
# variables. This list intentionally covers the common global keys; unknown
# keys are left unresolved unless a caller supplies a concrete value.
_MULTIVALUED_CONTEXT_KEYS = frozenset(
    {
        "aws:calledvia",
        "aws:principalorgpaths",
        "aws:principalservicenameslist",
        "aws:tagkeys",
        "aws:transitivetagkeys",
    }
)


@dataclass(frozen=True)
class PolicyVariableContext:
    """Known request context values used for policy variable substitution.

    The ``*_known`` flags distinguish "we ingested the data and it's
    genuinely absent" from "we didn't ingest the data so we don't know."
    Absent + ``*_known=True`` resolves a condition to FALSE; absent +
    ``*_known=False`` resolves to UNKNOWN, where attacker-favorable bias
    takes over.
    """

    values: Mapping[str, str] = field(default_factory=dict)
    principal_tags: Mapping[str, str] = field(default_factory=dict)
    resource_tags: Mapping[str, str] = field(default_factory=dict)
    principal_known: bool = False
    resource_known: bool = False
    org_data_known: bool = False

    def get(self, key: str) -> str | None:
        """Return a known context value, if available."""
        key_lower = key.lower()

        if key_lower in _MULTIVALUED_CONTEXT_KEYS:
            return None

        principal_tag_prefix = "aws:principaltag/"
        if key_lower.startswith(principal_tag_prefix):
            tag_key = key[len(principal_tag_prefix) :]
            return self.principal_tags.get(tag_key)

        resource_tag_prefix = "aws:resourcetag/"
        if key_lower.startswith(resource_tag_prefix):
            tag_key = key[len(resource_tag_prefix) :]
            return self.resource_tags.get(tag_key)

        return self.values.get(key_lower)


def has_policy_variables(pattern: str | None) -> bool:
    """Return True when a pattern contains IAM policy variable syntax."""
    return bool(pattern and "${" in pattern)


def substitute_in_string(
    text: str | None,
    context: PolicyVariableContext,
    *,
    variables_enabled: bool,
) -> str | None:
    """Substitute ``${...}`` policy variables anywhere in *text*.

    Generic substitution machinery used by both Resource/NotResource
    pattern matching (via :func:`resolve_policy_variables`) and the
    condition evaluator (on each policy value before atom dispatch).

    Returns ``None`` when at least one ``${...}`` reference cannot be
    resolved and has no default — the caller should treat the value as
    UNKNOWN. Returns the original *text* unchanged when no variables
    are present or ``variables_enabled`` is False (policy language
    version doesn't support variables).
    """
    if text is None:
        return None
    if not variables_enabled or "${" not in text:
        return text

    unresolved = False

    def replace(match: re.Match[str]) -> str:
        nonlocal unresolved
        expression = match.group(1).strip()
        literal = _VARIABLE_LITERALS.get(expression)
        if literal is not None:
            return literal

        key, default = _parse_variable_expression(expression)
        value = context.get(key)
        if value is not None:
            return value
        if default is not None and key.lower() not in _MULTIVALUED_CONTEXT_KEYS:
            return default

        unresolved = True
        return ""

    result = _VARIABLE_RE.sub(replace, text)
    return None if unresolved else result


def resolve_policy_variables(
    pattern: str | None,
    context: PolicyVariableContext,
    *,
    variables_enabled: bool,
) -> str | None:
    """Resolve IAM policy variables in an ARN resource pattern.

    AWS only substitutes variables in the ARN resource portion (after
    the 5th colon) for Resource/NotResource matching. This is the
    ARN-scoped wrapper around :func:`substitute_in_string`; non-ARN
    inputs are returned unchanged. Returning ``None`` means at least
    one variable was unresolved, so the pattern matches no concrete
    resource.
    """
    if pattern is None:
        return None
    if not variables_enabled or "${" not in pattern:
        return pattern

    parts = pattern.split(":", 5)
    if len(parts) != 6 or parts[0] != "arn":
        return pattern

    substituted = substitute_in_string(
        parts[5], context, variables_enabled=True,
    )
    if substituted is None:
        return None
    parts[5] = substituted
    return ":".join(parts)


def normalize_tags(tags: object) -> dict[str, str]:
    """Normalize AWS tag list/dict shapes to ``{key: value}``."""
    if isinstance(tags, dict):
        return {str(k): str(v) for k, v in tags.items()}

    normalized: dict[str, str] = {}
    if not isinstance(tags, list):
        return normalized

    for tag in tags:
        if not isinstance(tag, dict):
            continue
        key = tag.get("Key", tag.get("key"))
        value = tag.get("Value", tag.get("value"))
        if key is not None and value is not None:
            normalized[str(key)] = str(value)
    return normalized


def _parse_variable_expression(expression: str) -> tuple[str, str | None]:
    """Parse ``key`` or ``key, 'default'`` variable expressions."""
    if "," not in expression:
        return expression.strip(), None

    key, default = expression.split(",", 1)
    default = default.strip()
    if len(default) >= 2 and default[0] == default[-1] and default[0] in ("'", '"'):
        default = default[1:-1]
    return key.strip(), default
