"""Shared helper functions for policy evaluation.

Consolidates resource/action/principal matching and ARN extraction logic
used by policy_evaluator, lambda_resource_policy_evaluator, and
s3_policy_evaluator.
"""

from __future__ import annotations

import re


def _arn_pattern_to_regex(pattern: str) -> re.Pattern[str]:
    """Convert AWS IAM wildcard pattern to a compiled regex.

    Splits on ``*`` and ``?`` wildcards, escapes all literal segments
    with ``re.escape()`` to safely handle regex metacharacters (dots,
    plus signs, etc.) that may appear in ARNs and resource names.

    Args:
        pattern: ARN pattern with wildcards (``*`` and ``?``).

    Returns:
        Compiled regex pattern for matching ARNs.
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
    """Check if a resource ARN matches an IAM resource pattern.

    Uses ``_arn_pattern_to_regex`` which properly escapes regex
    metacharacters in literal segments.

    Args:
        pattern: Resource pattern from IAM policy (may contain wildcards).
        resource_arn: Actual resource ARN to check.

    Returns:
        True if the resource matches the pattern.
    """
    if pattern is None:
        return False
    if pattern == "*":
        return True
    regex = _arn_pattern_to_regex(pattern)
    return bool(regex.match(resource_arn))


def action_matches(action_pattern: str, action: str) -> bool:
    """Check if an action matches a pattern with wildcards.

    Handles ``*`` (match all), service-scoped wildcards (e.g. ``s3:*``,
    ``lambda:*``), exact matches, and partial wildcards (e.g. ``s3:Get*``).

    Uses ``_arn_pattern_to_regex`` for safe escaping of literal segments,
    and applies case-insensitive comparison since IAM action names are
    case-insensitive.

    Args:
        action_pattern: Action pattern (e.g., ``"s3:*"``, ``"lambda:Get*"``, ``"*"``)
        action: Specific action to check (e.g., ``"s3:GetObject"``)

    Returns:
        True if the action matches the pattern.
    """
    if action_pattern == "*":
        return True

    # Service-scoped wildcard, e.g. "s3:*" or "lambda:*"
    if action_pattern.endswith(":*") and ":" in action:
        pattern_service = action_pattern.split(":")[0].lower()
        action_service = action.split(":")[0].lower()
        if pattern_service == action_service:
            return True

    if "*" not in action_pattern and "?" not in action_pattern:
        return action_pattern.lower() == action.lower()

    # Build a case-insensitive regex from the pattern, using _arn_pattern_to_regex
    # for safe escaping of literal segments (dots, plus signs, etc.)
    parts = re.split(r"(\*|\?)", action_pattern)
    regex_parts: list[str] = []
    for part in parts:
        if part == "*":
            regex_parts.append(".*")
        elif part == "?":
            regex_parts.append(".")
        else:
            regex_parts.append(re.escape(part))
    return bool(re.match(f"^{''.join(regex_parts)}$", action, re.IGNORECASE))


def principal_matches(
    principal_block: object,
    principal_arn: str,
    account_id: str | None = None,
) -> bool:
    """Check if a principal ARN matches a resource policy Principal block.

    Handles resource policy principal formats:
    - ``"*"`` (public access / any principal)
    - Specific ARNs
    - Account IDs (bare 12-digit or in AWS block)
    - Account root ARNs (match all principals in that account)
    - Service principals (e.g. ``sns.amazonaws.com``)

    Args:
        principal_block: Principal field from a resource policy statement.
        principal_arn: ARN of the principal to check.
        account_id: Unused; kept for backward compatibility but ignored.
            Account matching is derived from the principal_arn itself.

    Returns:
        True if the principal matches.
    """
    if principal_block == "*":
        return True

    # Extract principal account ID from ARN
    principal_account = None
    if ":" in principal_arn:
        parts = principal_arn.split(":")
        if len(parts) >= 5:
            principal_account = parts[4]

    # For service principals, check Service block
    if _is_service_principal(principal_arn):
        if isinstance(principal_block, dict):
            service = principal_block.get("Service", [])
            candidates = [service] if isinstance(service, str) else list(service)
            return principal_arn in candidates
        if isinstance(principal_block, str):
            return principal_block == principal_arn
        return False

    # For IAM principals, check AWS block
    if isinstance(principal_block, str):
        candidates = [principal_block]
    elif isinstance(principal_block, dict):
        aws = principal_block.get("AWS", [])
        candidates = [aws] if isinstance(aws, str) else list(aws) if aws else []
    else:
        return False

    for entry in candidates:
        if entry == "*":
            return True

        # Bare 12-digit account ID
        if entry.isdigit() and len(entry) == 12:
            if principal_account == entry:
                return True
            continue

        # Account root ARN matches all principals in that account
        if entry.endswith(":root"):
            parts = entry.split(":")
            if len(parts) >= 5 and principal_account:
                if parts[4] == principal_account:
                    return True
            continue

        # Exact or wildcard ARN match
        if resource_matches(entry, principal_arn):
            return True

    return False


def extract_account_id(arn: str) -> str | None:
    """Extract AWS account ID from an ARN.

    Validates that the extracted segment is exactly 12 digits, which
    guards against non-account partitions (e.g. ``aws`` in
    ``arn:aws:iam::aws:policy/...``).

    Args:
        arn: AWS ARN string.

    Returns:
        12-digit account ID, or None if the ARN is malformed or the
        account segment is not a valid 12-digit number.
    """
    if not arn or ":" not in arn:
        return None
    parts = arn.split(":")
    if len(parts) >= 5:
        account = parts[4]
        if account.isdigit() and len(account) == 12:
            return account
    return None


def _is_service_principal(principal: str) -> bool:
    """Check if a principal string is an AWS service principal.

    Args:
        principal: Principal string (e.g. ``"sns.amazonaws.com"``).

    Returns:
        True if the string looks like a service principal.
    """
    return principal.endswith(".amazonaws.com")
