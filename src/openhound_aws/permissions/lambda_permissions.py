from collections.abc import Iterable, Iterator

from openhound_aws.permissions.base import PermissionProjector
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


class LambdaPermissionProjector(PermissionProjector):
    def __init__(
        self,
        permission_rows: Iterable[tuple | EvaluatedPermission],
    ) -> None:
        """Materialize native-finalized Lambda decisions once."""
        self.permissions = tuple(
            EvaluatedPermission.from_finalized_lookup_row(row)
            for row in permission_rows
        )

    def _management_permissions(self) -> Iterator[EvaluatedPermission]:
        """Accept same-account management actions not governed by function policy."""
        yield from (
            permission
            for permission in self.permissions
            if permission.action in LAMBDA_MANAGEMENT_PERMISSION_ACTIONS
            and permission.principal_account_id == permission.resource_account_id
        )

    def _invoke_permissions(self) -> Iterator[EvaluatedPermission]:
        """Project native-finalized same- and cross-account invocations."""
        for permission in self.permissions:
            if permission.action != LAMBDA_INVOKE_PERMISSION_ACTION:
                continue
            yield permission

    def _evaluate_permissions(self) -> Iterator[EvaluatedPermission]:
        """Project native-evaluated Lambda management and invocation paths."""
        yield from self._management_permissions()
        yield from self._invoke_permissions()

    @property
    def permission_candidates(self) -> Iterator[PermissionEdgeCandidate]:
        """Emit resource-owned invocation and meta edges, not management primitives."""
        for candidate in self.project(self._evaluate_permissions()):
            if candidate.kind not in LAMBDA_MANAGEMENT_EDGE_KINDS:
                yield candidate
