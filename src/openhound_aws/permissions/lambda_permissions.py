from collections.abc import Iterable, Iterator

from openhound_aws.permissions.base import PermissionProjector
from openhound_aws.permissions.catalog import (
    ACTION_TO_PROJECTION,
    actions_for_resource_type,
)
from openhound_aws.permissions.definitions import PermissionProjection
from openhound_aws.permissions.types import (
    EvaluatedPermission,
    PermissionEdgeCandidate,
)

# The catalog projection is the source of truth for actions owned by this projector.
LAMBDA_INVOKE_PERMISSION_ACTION = "lambda:InvokeFunction"
LAMBDA_PERMISSION_ACTIONS = frozenset(
    action
    for action in actions_for_resource_type("lambda:function")
    if ACTION_TO_PROJECTION[action] is PermissionProjection.LAMBDA
)

# Invocation is separated because the native evaluator may authorize it through a
# function resource policy, including cross-account access. Lambda management actions
# remain identity-based, same-account operations on an existing function.
LAMBDA_MANAGEMENT_PERMISSION_ACTIONS = LAMBDA_PERMISSION_ACTIONS - {
    LAMBDA_INVOKE_PERMISSION_ACTION
}


class LambdaPermissionProjector(PermissionProjector):
    """Apply Lambda graph semantics to native-finalized permission decisions."""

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
        # Resource policies do not grant these management operations. Keep the
        # account check here as graph-projection context after native authorization.
        yield from (
            permission
            for permission in self.permissions
            if permission.action in LAMBDA_MANAGEMENT_PERMISSION_ACTIONS
            and permission.principal_account_id == permission.resource_account_id
        )

    def _invoke_permissions(self) -> Iterator[EvaluatedPermission]:
        """Project native-finalized same- and cross-account invocations."""
        # Rust has already combined the applicable identity and function policies;
        # retaining both account paths here avoids reevaluating authorization.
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
        """Consolidate all function permissions into primitives or meta edges."""
        # This projector owns the function-scoped primitives as well as their meta
        # edges. The shared finalizer suppresses complete bundles and preserves
        # incomplete primitives, so filtering management edges here would lose them.
        yield from self.project(self._evaluate_permissions())
