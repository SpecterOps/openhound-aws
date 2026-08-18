from collections.abc import Iterator

from openhound_aws.permissions.base import Permissions
from openhound_aws.permissions.catalog import (
    ACTION_TO_EDGE_KIND,
    actions_for_resource_type,
)
from openhound_aws.permissions.types import (
    EvaluatedPermission,
    PermissionEdgeCandidate,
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


class LambdaPermissions(Permissions):
    def _management_permissions(self) -> Iterator[EvaluatedPermission]:
        """Accept same-account management actions not governed by function policy."""
        yield from self.identity_permissions(LAMBDA_MANAGEMENT_PERMISSION_ACTIONS)

    def _identity_invoke_permissions(self) -> Iterator[EvaluatedPermission]:
        """Project native-finalized same- and cross-account invocations."""
        for permission in self.permissions:
            if permission.action != LAMBDA_INVOKE_PERMISSION_ACTION:
                continue
            yield EvaluatedPermission.from_provisional(permission)

    def _evaluate_permissions(self) -> Iterator[EvaluatedPermission]:
        """Project native-evaluated Lambda management and invocation paths."""
        yield from self._management_permissions()
        yield from self._identity_invoke_permissions()

    @property
    def permission_candidates(self) -> Iterator[PermissionEdgeCandidate]:
        """Emit resource-owned invocation and meta edges, not management primitives."""
        for candidate in super().permission_candidates:
            if candidate.kind not in LAMBDA_MANAGEMENT_EDGE_KINDS:
                yield candidate
