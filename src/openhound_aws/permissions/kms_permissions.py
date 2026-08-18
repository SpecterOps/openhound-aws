from collections.abc import Iterable, Iterator
from functools import cached_property
from typing import TYPE_CHECKING

from openhound_aws.kinds import edges as ek
from openhound_aws.permissions.base import Permissions
from openhound_aws.permissions.catalog import actions_for_resource_type
from openhound_aws.permissions.types import (
    EvaluatedPermission,
    PermissionEdgeCandidate,
    ProvisionalPermission,
)
from openhound_aws.statements import EvaluationContext

if TYPE_CHECKING:
    from openhound_aws.lookup import AWSLookup


KMS_PERMISSION_ACTIONS = actions_for_resource_type("kms:key")
KMS_CUSTOMER_MANAGED_ACTIONS = frozenset(
    {
        "kms:DisableKey",
        "kms:PutKeyPolicy",
        "kms:ScheduleKeyDeletion",
    }
)
KMS_UNUSABLE_KEY_STATES = frozenset(
    {"PendingDeletion", "PendingReplicaDeletion"}
)


class KMSPermissions(Permissions):
    def __init__(
        self,
        resource_arn: str,
        key_manager: str | None,
        lookup: "AWSLookup",
        permission_rows: Iterable[tuple | ProvisionalPermission] | None = None,
        key_state: str | None = None,
    ) -> None:
        """Bind native-finalized KMS permissions to one key's runtime state."""
        super().__init__(
            resource_arn,
            lookup,
            permission_rows=permission_rows or (),
        )
        self.key_manager = key_manager
        self.key_state = key_state

    def supports_action(self, action: str) -> bool:
        """Return whether this key type supports the mapped KMS action."""
        if action not in KMS_PERMISSION_ACTIONS:
            return False
        if self.key_manager == "AWS":
            return False
        return self.key_state not in KMS_UNUSABLE_KEY_STATES

    def _evaluate_identity_permission(
        self,
        permission: ProvisionalPermission,
        context: EvaluationContext | None = None,
    ) -> EvaluatedPermission | None:
        """Apply runtime context to one native-finalized key permission."""
        if not self.supports_action(permission.action):
            return None
        if context is not None and not permission.condition_evidence.allows(
            context,
            permission.resource_arn,
        ):
            return None
        return EvaluatedPermission.from_provisional(permission)

    def _evaluate_identity_row(
        self,
        row: tuple | ProvisionalPermission,
    ) -> EvaluatedPermission | None:
        """Materialize and project one native-finalized identity row."""
        permission = (
            row
            if isinstance(row, ProvisionalPermission)
            else ProvisionalPermission.from_lookup_row(row)
        )
        return self._evaluate_identity_permission(permission)

    @cached_property
    def _identity_permissions_by_principal_action(
        self,
    ) -> dict[tuple[str, str], tuple[ProvisionalPermission, ...]]:
        """Index IAM-approved key actions for service prerequisite checks."""
        grouped: dict[tuple[str, str], list[ProvisionalPermission]] = {}
        for permission in self.permissions:
            grouped.setdefault(
                (permission.principal_arn, permission.action),
                [],
            ).append(permission)
        return {key: tuple(values) for key, values in grouped.items()}

    def identity_permission(
        self,
        principal_arn: str,
        action: str,
        context: EvaluationContext | None = None,
    ) -> EvaluatedPermission | None:
        """Return the best effective key permission for a principal and action."""
        accepted = tuple(
            evaluated
            for permission in self._identity_permissions_by_principal_action.get(
                (principal_arn, action),
                (),
            )
            if (evaluated := self._evaluate_identity_permission(permission, context))
            is not None
        )
        if not accepted:
            return None
        return min(
            accepted,
            key=lambda permission: bool(permission.condition_evidence),
        )

    def _identity_permissions(self) -> Iterator[EvaluatedPermission]:
        """Apply key state and type support to native-finalized permissions."""
        for row in self._permission_rows:
            evaluated = self._evaluate_identity_row(row)
            if evaluated is not None:
                yield evaluated

    def _evaluate_permissions(self) -> Iterator[EvaluatedPermission]:
        """Project native-evaluated KMS identity, key-policy, and grant paths."""
        yield from self._identity_permissions()

    def _edge_candidates(
        self,
        permissions: Iterable[EvaluatedPermission],
    ) -> Iterator[PermissionEdgeCandidate]:
        """Project KMS actions and the CreateGrant self-escalation implication."""
        for permission in permissions:
            candidate = self._primitive_candidate(permission)
            if candidate is None:
                continue

            yield candidate

            # CreateGrant lets the principal name itself as the grant recipient.
            if permission.action == "kms:CreateGrant":
                yield PermissionEdgeCandidate(
                    principal_arn=permission.principal_arn,
                    resource_arn=permission.resource_arn,
                    resource_type=permission.resource_type,
                    kind=ek.CAN_SELF_GRANT_KMS_OPS,
                    condition_evidence=permission.condition_evidence,
                )
