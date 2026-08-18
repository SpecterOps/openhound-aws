from collections.abc import Iterator

from openhound_aws.permissions.base import ResourcePolicyPermissions
from openhound_aws.permissions.catalog import (
    ACTION_TO_EDGE_KIND,
    actions_for_resource_type,
)
from openhound_aws.permissions.types import (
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

    def _evaluate_permissions(self) -> Iterator[EvaluatedPermission]:
        """Combine Lambda management and all supported invocation grant paths."""
        yield from self._management_permissions()
        yield from self._identity_invoke_permissions()
        yield from self.direct_grant_permissions(
            actions={LAMBDA_INVOKE_PERMISSION_ACTION},
            python_evaluation_only=True,
        )

    @property
    def permission_candidates(self) -> Iterator[PermissionEdgeCandidate]:
        """Emit resource-owned invocation and meta edges, not management primitives."""
        for candidate in super().permission_candidates:
            if candidate.kind not in LAMBDA_MANAGEMENT_EDGE_KINDS:
                yield candidate
