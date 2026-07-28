from collections.abc import Iterator

from openhound_aws.permissions.base import ResourcePolicyPermissions
from openhound_aws.permissions.catalog import (
    ACTION_TO_EDGE_KIND,
    actions_for_resource_type,
)
from openhound_aws.permissions.types import (
    BoundaryMode,
    EvaluatedPermission,
    PermissionEdgeCandidate,
    ProvisionalPermission,
)

LAMBDA_INVOKE_PERMISSION_ACTION = "lambda:InvokeFunction"
LAMBDA_PERMISSION_ACTIONS = actions_for_resource_type("lambda:function") - {
    "lambda:CreateFunction"
}
LAMBDA_MANAGEMENT_PERMISSION_ACTIONS = LAMBDA_PERMISSION_ACTIONS - {
    LAMBDA_INVOKE_PERMISSION_ACTION
}
LAMBDA_MANAGEMENT_EDGE_KINDS = frozenset(
    ACTION_TO_EDGE_KIND[action] for action in LAMBDA_MANAGEMENT_PERMISSION_ACTIONS
)


class LambdaPermissions(ResourcePolicyPermissions):
    def _lookup_permissions(self) -> list[tuple] | tuple[ProvisionalPermission, ...]:
        """Keep management rows available as Lambda meta-edge prerequisites."""
        return self.lookup.permissions_for_resource(self.resource_arn)

    def invoke_permission(
        self,
        permission: ProvisionalPermission,
    ) -> EvaluatedPermission | None:
        """Apply the function policy to an IAM-approved invocation request."""
        request = self._request(
            permission.principal_arn,
            permission.principal_account_id,
            LAMBDA_INVOKE_PERMISSION_ACTION,
        )
        decision = self.evaluate_resource_policy(
            request,
            require_allow=(permission.principal_account_id != self.resource_account_id),
        )
        if not decision.allowed:
            return None
        return self._evaluated_provisional(permission, decision.condition_evidence)

    def _management_permissions(self) -> Iterator[EvaluatedPermission]:
        """Accept same-account management actions not governed by function policy."""
        yield from self.identity_permissions(LAMBDA_MANAGEMENT_PERMISSION_ACTIONS)

    def _identity_invoke_permissions(self) -> Iterator[EvaluatedPermission]:
        """Evaluate IAM-derived invocation against same/cross-account policy rules."""
        for permission in self.permissions:
            if permission.action != LAMBDA_INVOKE_PERMISSION_ACTION:
                continue
            evaluated = self.invoke_permission(permission)
            if evaluated is not None:
                yield evaluated

    def _direct_invoke_permissions(self) -> Iterator[EvaluatedPermission]:
        """Evaluate exact same-account principals granted by function policy."""
        for principal_arn in self.exact_principals(LAMBDA_INVOKE_PERMISSION_ACTION):
            
            principal_account_id = self.principal_account_id(principal_arn)
            if principal_account_id != self.resource_account_id:
                continue
            request = self._request(
                principal_arn,
                principal_account_id,
                LAMBDA_INVOKE_PERMISSION_ACTION,
            )
            decision = self.evaluate_direct_grant(
                request,
                (
                    BoundaryMode.REQUIRE_ALLOW
                    if ":role/" in principal_arn
                    else BoundaryMode.DENY_ONLY
                ),
            )
            if decision.allowed:
                yield self._evaluated_permission(request, decision.condition_evidence)

    def _wildcard_invoke_permissions(self) -> Iterator[EvaluatedPermission]:
        """Evaluate broad function-policy grants against collected principals."""
        statements = self.wildcard_statements(LAMBDA_INVOKE_PERMISSION_ACTION)
        if not statements:
            return

        for principal_arn, principal_account_id, _ in self.lookup.iam_principals():
            if principal_account_id != self.resource_account_id:
                continue
            request = self._request(
                principal_arn,
                principal_account_id,
                LAMBDA_INVOKE_PERMISSION_ACTION,
            )
            decision = self.evaluate_direct_grant(
                request,
                BoundaryMode.DENY_ONLY,
                statements=statements,
            )
            if decision.allowed:
                yield self._evaluated_permission(request, decision.condition_evidence)

    def _evaluate_permissions(self) -> Iterator[EvaluatedPermission]:
        """Combine Lambda management and all supported invocation grant paths."""
        yield from self._management_permissions()
        yield from self._identity_invoke_permissions()
        if self.account_direct_grants_available:
            yield from self.direct_grant_permissions(
                actions={LAMBDA_INVOKE_PERMISSION_ACTION},
                python_evaluation_only=True,
            )
            return
        if self.sql_direct_grants_available:
            yield from self.direct_grant_permissions(
                actions={LAMBDA_INVOKE_PERMISSION_ACTION}
            )
            return
        yield from self._direct_invoke_permissions()
        yield from self._wildcard_invoke_permissions()

    @property
    def permission_candidates(self) -> Iterator[PermissionEdgeCandidate]:
        """Emit resource-owned invocation and meta edges, not management primitives."""
        for candidate in super().permission_candidates:
            if candidate.kind not in LAMBDA_MANAGEMENT_EDGE_KINDS:
                yield candidate
