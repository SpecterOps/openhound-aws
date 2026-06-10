"""S3 bucket-policy evaluation, extracted from :mod:`s3_policy_evaluator`.

Module-level function taking the evaluator instance so the
``S3PolicyEvaluator`` class stays under the project's 500-line limit
without splitting per-call state across types.
"""

from __future__ import annotations

import json
import logging
from typing import TYPE_CHECKING, Any

from awshound.core.evaluation._helpers import (
    action_matches as _action_matches,
)
from awshound.core.evaluation._helpers import (
    principal_matches as _principal_matches,
)
from awshound.core.evaluation._helpers import (
    resource_matches as _resource_matches,
)
from awshound.core.evaluation.conditions.statement_resolution import (
    MatchedStatement,
    resolve_matched_statements,
)
from awshound.core.evaluation.policy_variables import (
    has_policy_variables,
    resolve_policy_variables,
)

if TYPE_CHECKING:
    from awshound.core.evaluation.s3_policy_evaluator import S3PolicyEvaluator

logger = logging.getLogger(__name__)


def check_bucket_policy(
    evaluator: S3PolicyEvaluator,
    principal_arn: str,
    action: str,
    resource_arn: str,
    bucket_arn: str,
    bucket_account: str | None,
) -> dict[str, Any]:
    """Evaluate a bucket policy for allow/deny on (principal, action, resource).

    Returns ``{"allowed": bool, "denied": bool, "conditions": list}``.
    Bucket-policy evaluation follows the same per-statement matching +
    bias rules as identity policies; only the principal-match logic
    differs (bucket policies have first-class ``Principal`` /
    ``NotPrincipal`` blocks).
    """
    config = evaluator._bucket_configs.get(bucket_arn)
    if not config or not config.bucket_policy:
        return {"allowed": False, "denied": False, "conditions": []}

    policy_doc = config.bucket_policy

    if isinstance(policy_doc, str):
        try:
            policy_doc = json.loads(policy_doc)
        except json.JSONDecodeError:
            logger.warning("Failed to parse bucket policy for %s", bucket_arn)
            return {"allowed": False, "denied": False, "conditions": []}

    variable_context = None
    variables_enabled = policy_doc.get("Version") == "2012-10-17"

    def resource_matches(pattern: str | None) -> bool:
        nonlocal variable_context
        if has_policy_variables(pattern) and variables_enabled:
            if variable_context is None:
                variable_context = evaluator._iam_evaluator.store.get_policy_variable_context(
                    principal_arn, action, resource_arn,
                )
            pattern = resolve_policy_variables(
                pattern, variable_context, variables_enabled=True,
            )
        return _resource_matches(pattern, resource_arn)

    matched_allows: list[MatchedStatement] = []
    matched_denies: list[MatchedStatement] = []
    for idx, statement in enumerate(policy_doc.get("Statement", [])):
        effect = statement.get("Effect")
        if effect not in ("Allow", "Deny"):
            continue

        stmt_actions = statement.get("Action", [])
        if isinstance(stmt_actions, str):
            stmt_actions = [stmt_actions]
        if not any(_action_matches(a, action) for a in stmt_actions):
            continue

        stmt_resources = statement.get("Resource", [])
        if isinstance(stmt_resources, str):
            stmt_resources = [stmt_resources]
        resource_match = any(resource_matches(r) for r in stmt_resources)
        if not resource_match:
            not_resources = statement.get("NotResource", [])
            if isinstance(not_resources, str):
                not_resources = [not_resources]
            if not_resources:
                resource_match = not any(resource_matches(r) for r in not_resources)
        if not resource_match:
            continue

        principal_block = statement.get("Principal")
        not_principal_block = statement.get("NotPrincipal")
        if principal_block is None and not_principal_block is None:
            continue

        principal_match = False
        if principal_block is not None:
            principal_match = _principal_matches(
                principal_block, principal_arn, bucket_account,
            )
        if not principal_match and not_principal_block is not None:
            principal_match = not _principal_matches(
                not_principal_block, principal_arn, bucket_account,
            )
        if not principal_match:
            continue

        stmt = MatchedStatement(
            condition=statement.get("Condition"),
            source=f"bucket-policy/{idx}",
        )
        if effect == "Allow":
            matched_allows.append(stmt)
        else:
            matched_denies.append(stmt)

    if not matched_allows and not matched_denies:
        return {"allowed": False, "denied": False, "conditions": []}

    def _ctx_factory():
        nonlocal variable_context
        if variable_context is None:
            variable_context = evaluator._iam_evaluator.store.get_policy_variable_context(
                principal_arn, action, resource_arn,
            )
        return variable_context

    resolution = resolve_matched_statements(
        matched_allows, matched_denies, _ctx_factory,
    )
    return {
        "allowed": resolution.allowed,
        "denied": resolution.denied,
        "conditions": resolution.conditions,
    }
