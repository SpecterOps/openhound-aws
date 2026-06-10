"""Pure trust-policy and ARN-pattern matching helpers.

These functions deliberately know nothing about :class:`PolicyEvaluator` or
:class:`AccountDataStore`. They turn an IAM-style wildcard string into a
regex, decide whether a candidate ARN matches a pattern, and inspect the
``Principal`` block of a trust-policy statement against a candidate
principal or federated-provider ARN.

Keeping them in a separate module makes them trivially testable in
isolation and signals the seam: trust-matching is a single, well-defined
behaviour, not an internal implementation detail of the evaluator.
"""

from __future__ import annotations

import re


def arn_pattern_to_regex(pattern: str) -> re.Pattern[str]:
    """Compile an AWS IAM wildcard ARN pattern into a regex.

    ``*`` matches zero or more characters, ``?`` matches exactly one.
    Every other character is regex-escaped so dots and colons in ARNs
    match literally.
    """
    parts = re.split(r"(\*|\?)", pattern)
    regex_parts: list[str] = []
    for part in parts:
        if part == "*":
            regex_parts.append(".*")
        elif part == "?":
            regex_parts.append(".")
        else:
            regex_parts.append(re.escape(part))
    return re.compile(f"^{''.join(regex_parts)}$")


def resource_matches(pattern: str | None, resource_arn: str) -> bool:
    """Return True iff *resource_arn* matches the IAM resource *pattern*.

    ``None`` never matches; ``"*"`` always matches; anything else goes
    through :func:`arn_pattern_to_regex`.
    """
    if pattern is None:
        return False
    if pattern == "*":
        return True
    return bool(arn_pattern_to_regex(pattern).match(resource_arn))


def trust_federated_matches(principal_block: object, provider_arn: str) -> bool:
    """Return True iff *principal_block* trusts the federated *provider_arn*.

    Looks only at ``Principal.Federated`` entries (string or list); other
    Principal keys are ignored because federated trust lives under that
    sub-key in AWS trust policies.
    """
    if principal_block == "*":
        return True
    if isinstance(principal_block, str):
        return False
    if not isinstance(principal_block, dict):
        return False

    federated = principal_block.get("Federated", [])
    candidates = [federated] if isinstance(federated, str) else list(federated)

    for entry in candidates:
        if entry == "*":
            return True
        if resource_matches(entry, provider_arn):
            return True

    return False


def trust_principal_matches(principal_block: object, principal_arn: str) -> bool:
    """Return True iff *principal_block* trusts the IAM *principal_arn*.

    Handles every shape AWS accepts in ``Principal.AWS``:

    - ``"*"`` matches everyone.
    - Bare 12-digit account IDs are normalised to ``arn:aws:iam::{id}:root``.
    - An account root ARN (``…:root``) matches every principal in that account.
    - Anything else is treated as an ARN pattern via :func:`resource_matches`.

    ``Principal.Service`` and ``Principal.Federated`` are ignored here —
    those are non-IAM principals and have their own checks.
    """
    if principal_block == "*":
        return True
    if isinstance(principal_block, str):
        candidates = [principal_block]
    elif isinstance(principal_block, dict):
        aws = principal_block.get("AWS", [])
        candidates = [aws] if isinstance(aws, str) else list(aws)
    else:
        return False

    principal_account = (
        principal_arn.split(":")[4] if principal_arn.count(":") >= 4 else None
    )

    for entry in candidates:
        if entry == "*":
            return True
        # Bare 12-digit account IDs → root ARN
        if entry.isdigit() and len(entry) == 12:
            entry = f"arn:aws:iam::{entry}:root"
        # Account root matches every principal in that account
        if entry.endswith(":root"):
            parts = entry.split(":")
            if len(parts) >= 5 and principal_account is not None:
                if parts[4] == principal_account:
                    return True
                continue
        if resource_matches(entry, principal_arn):
            return True

    return False
