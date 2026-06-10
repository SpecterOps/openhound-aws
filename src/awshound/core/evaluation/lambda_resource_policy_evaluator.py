"""Lambda resource-based policy evaluation.

Lambda uses a simpler access control model than S3:
1. Service principals: Resource policy ONLY (IAM not consulted)
2. Same-account IAM principals: IAM policy OR resource policy can grant access
3. Cross-account IAM principals: IAM policy AND resource policy must BOTH allow
4. Explicit denies always win across all layers

References:
- https://docs.aws.amazon.com/lambda/latest/dg/access-control-resource-based.html
- https://docs.aws.amazon.com/lambda/latest/dg/lambda-permissions.html
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from awshound.core.evaluation._helpers import (
    _is_service_principal,
)
from awshound.core.evaluation._helpers import (
    action_matches as _action_matches,
)
from awshound.core.evaluation._helpers import (
    extract_account_id as _extract_account_id_fn,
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
    from awshound.core.evaluation.policy_evaluator import PolicyEvaluator

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class LambdaAccessCheckResult:
    """Result of Lambda access evaluation across IAM and resource policies.

    Attributes:
        allowed: Whether access is ultimately allowed
        iam_allowed: Whether IAM policies allow the action
        resource_policy_allowed: Whether the resource policy allows the action
        denied: Whether there's an explicit deny
        deny_source: Source of the deny (iam, resource_policy)
        allow_sources: List of sources that granted allow
        conditions: Any conditions attached to the allows
        has_conditions: Whether conditions are present
    """

    allowed: bool
    iam_allowed: bool = False
    resource_policy_allowed: bool = False
    denied: bool = False
    deny_source: str = ""
    allow_sources: list[str] = field(default_factory=list)
    conditions: list[dict[str, Any]] = field(default_factory=list)
    has_conditions: bool = False


class LambdaResourcePolicyEvaluator:
    """Evaluate Lambda access control across IAM policies and resource policies.

    Implements the Lambda access evaluation model:
    1. Service principals: resource policy only
    2. Same-account: IAM policy OR resource policy
    3. Cross-account: IAM policy AND resource policy
    4. Explicit denies always win
    """

    def __init__(
        self,
        iam_evaluator: PolicyEvaluator,
        function_resource_policies: dict[str, dict[str, Any]] | None = None,
    ) -> None:
        """Initialize Lambda resource policy evaluator.

        Args:
            iam_evaluator: Standard IAM PolicyEvaluator for IAM policy checks
            function_resource_policies: Dict mapping function ARNs to their resource policy documents
        """
        self._iam_evaluator = iam_evaluator
        self._function_resource_policies: dict[str, dict[str, Any]] = function_resource_policies or {}

    def can_invoke_function(
        self,
        principal_arn: str,
        function_arn: str,
    ) -> LambdaAccessCheckResult:
        """Check if a principal can invoke a Lambda function.

        Args:
            principal_arn: ARN of the principal (user/role/service)
            function_arn: ARN of the Lambda function

        Returns:
            LambdaAccessCheckResult with detailed evaluation results
        """
        action = "lambda:InvokeFunction"

        # Determine accounts
        function_account = _extract_account_id_fn(function_arn)
        principal_account = _extract_account_id_fn(principal_arn)

        # Service principals: resource policy only
        if _is_service_principal(principal_arn):
            rp_result = self._check_resource_policy(principal_arn, action, function_arn)
            if rp_result["denied"]:
                return LambdaAccessCheckResult(
                    allowed=False,
                    denied=True,
                    deny_source="resource_policy",
                )
            allowed = rp_result["allowed"]
            return LambdaAccessCheckResult(
                allowed=allowed,
                resource_policy_allowed=allowed,
                allow_sources=["resource_policy"] if allowed else [],
                conditions=rp_result.get("conditions", []),
                has_conditions=len(rp_result.get("conditions", [])) > 0,
            )

        is_cross_account = (
            principal_account is not None
            and function_account is not None
            and principal_account != function_account
        )

        # Step 1: Check IAM policies
        iam_result = self._check_iam_policies(principal_arn, action, function_arn)
        if iam_result["denied"]:
            return LambdaAccessCheckResult(
                allowed=False,
                denied=True,
                deny_source="iam",
            )

        # Step 2: Check resource policy
        rp_result = self._check_resource_policy(principal_arn, action, function_arn)
        if rp_result["denied"]:
            return LambdaAccessCheckResult(
                allowed=False,
                denied=True,
                deny_source="resource_policy",
            )

        iam_allowed = iam_result["allowed"]
        rp_allowed = rp_result["allowed"]

        # Step 3: Apply authorization rules
        allow_sources: list[str] = []
        conditions: list[dict[str, Any]] = []

        if is_cross_account:
            # Cross-account: BOTH IAM AND resource policy must allow
            if iam_allowed and rp_allowed:
                allowed = True
                allow_sources.append("iam_policy")
                allow_sources.append("resource_policy")
                conditions.extend(iam_result.get("conditions", []))
                conditions.extend(rp_result.get("conditions", []))
            else:
                allowed = False
        else:
            # Same-account: IAM OR resource policy can grant access
            allowed = iam_allowed or rp_allowed
            if iam_allowed:
                allow_sources.append("iam_policy")
                conditions.extend(iam_result.get("conditions", []))
            if rp_allowed:
                allow_sources.append("resource_policy")
                conditions.extend(rp_result.get("conditions", []))

        return LambdaAccessCheckResult(
            allowed=allowed,
            iam_allowed=iam_allowed,
            resource_policy_allowed=rp_allowed,
            allow_sources=allow_sources,
            conditions=conditions,
            has_conditions=len(conditions) > 0,
        )

    def _check_iam_policies(
        self,
        principal_arn: str,
        action: str,
        resource_arn: str,
    ) -> dict[str, Any]:
        """Check IAM policies using the standard IAM evaluator."""
        result = self._iam_evaluator.can_perform_action(principal_arn, action, resource_arn)
        return {
            "allowed": result.allowed,
            "denied": result.denied,
            "conditions": result.conditions,
            "allow_sources": result.allow_sources,
        }

    def _check_resource_policy(
        self,
        principal_arn: str,
        action: str,
        function_arn: str,
    ) -> dict[str, Any]:
        """Check Lambda resource policy for allows and denies.

        Returns:
            Dict with 'allowed', 'denied', 'conditions'
        """
        policy_doc = self._function_resource_policies.get(function_arn)
        if not policy_doc:
            return {"allowed": False, "denied": False, "conditions": []}

        # Handle string-encoded policies
        if isinstance(policy_doc, str):
            try:
                policy_doc = json.loads(policy_doc)
            except json.JSONDecodeError:
                logger.warning("Failed to parse resource policy for %s", function_arn)
                return {"allowed": False, "denied": False, "conditions": []}

        function_account = _extract_account_id_fn(function_arn) or ""

        variable_context = None
        variables_enabled = policy_doc.get("Version") == "2012-10-17"

        def resource_matches(pattern: str | None) -> bool:
            nonlocal variable_context
            if has_policy_variables(pattern) and variables_enabled:
                if variable_context is None:
                    variable_context = self._iam_evaluator.store.get_policy_variable_context(
                        principal_arn,
                        action,
                        function_arn,
                    )
                pattern = resolve_policy_variables(
                    pattern,
                    variable_context,
                    variables_enabled=True,
                )
            return _resource_matches(pattern, function_arn)

        matched_allows: list[MatchedStatement] = []
        matched_denies: list[MatchedStatement] = []
        for idx, statement in enumerate(policy_doc.get("Statement", [])):
            effect = statement.get("Effect")
            if effect not in ("Allow", "Deny"):
                continue

            stmt_actions = statement.get("Action", [])
            if isinstance(stmt_actions, str):
                stmt_actions = [stmt_actions]

            action_match = any(_action_matches(a, action) for a in stmt_actions)
            if not action_match:
                continue

            stmt_resources = statement.get("Resource", [])
            if isinstance(stmt_resources, str):
                stmt_resources = [stmt_resources]

            if stmt_resources:
                resource_match = any(resource_matches(r) for r in stmt_resources)
                if not resource_match:
                    continue

            principal_block = statement.get("Principal")
            if principal_block is None:
                continue

            if not _principal_matches(principal_block, principal_arn, function_account):
                continue

            stmt = MatchedStatement(
                condition=statement.get("Condition"),
                source=f"lambda-resource-policy/{idx}",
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
                variable_context = self._iam_evaluator.store.get_policy_variable_context(
                    principal_arn, action, function_arn,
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
