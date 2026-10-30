from collections.abc import Iterable, Iterator
from functools import cached_property

from dlt.common import json

from openhound_aws.kinds import edges as ek
from openhound_aws.permissions.base import PermissionProjector
from openhound_aws.permissions.catalog import actions_for_resource_type
from openhound_aws.permissions.types import EvaluatedPermission, PermissionEdgeCandidate
from openhound_aws.statements import EvaluationContext

KMS_PERMISSION_ACTIONS = actions_for_resource_type("kms:key")
KMS_CUSTOMER_MANAGED_ACTIONS = frozenset(
    {
        "kms:DisableKey",
        "kms:PutKeyPolicy",
        "kms:ScheduleKeyDeletion",
    }
)
KMS_UNUSABLE_KEY_STATES = frozenset({"PendingDeletion", "PendingReplicaDeletion"})
KMS_GRANTABLE_OPERATIONS = (
    "Decrypt",
    "Encrypt",
    "GenerateDataKey",
    "GenerateDataKeyPair",
    "GenerateDataKeyPairWithoutPlaintext",
    "GenerateDataKeyWithoutPlaintext",
    "GenerateMac",
    "ReEncryptFrom",
    "ReEncryptTo",
    "Sign",
    "Verify",
    "VerifyMac",
    "DeriveSharedSecret",
    "CreateGrant",
)


class KMSPermissionProjector(PermissionProjector):
    def __init__(
        self,
        key_manager: str | None,
        permission_rows: Iterable[tuple | EvaluatedPermission] = (),
        key_state: str | None = None,
        ssm_forwarded: bool = False,
    ) -> None:
        """Bind native-finalized KMS permissions to one key's runtime state."""
        self.permissions = tuple(
            EvaluatedPermission.from_finalized_lookup_row(row)
            for row in permission_rows
        )
        self.key_manager = key_manager
        self.key_state = key_state
        self.ssm_forwarded = ssm_forwarded

    def supports_action(self, action: str) -> bool:
        """Return whether this key type supports the mapped KMS action."""
        if action not in KMS_PERMISSION_ACTIONS:
            return False
        if self.key_manager == "AWS":
            return (
                self.ssm_forwarded
                and action == "kms:Decrypt"
                and self.key_state in {"Enabled", "Updating"}
            )
        return self.key_state not in KMS_UNUSABLE_KEY_STATES

    def _permission_for_context(
        self,
        permission: EvaluatedPermission,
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
        return permission

    @cached_property
    def _permissions_by_principal_action(
        self,
    ) -> dict[tuple[str, str], tuple[EvaluatedPermission, ...]]:
        """Index finalized key actions for service prerequisite checks."""
        grouped: dict[tuple[str, str], list[EvaluatedPermission]] = {}
        for permission in self.permissions:
            grouped.setdefault(
                (permission.principal_arn, permission.action),
                [],
            ).append(permission)
        return {key: tuple(values) for key, values in grouped.items()}

    def effective_permission(
        self,
        principal_arn: str,
        action: str,
        context: EvaluationContext | None = None,
    ) -> EvaluatedPermission | None:
        """Return the best effective key permission for a principal and action."""
        accepted = tuple(
            evaluated
            for permission in self._permissions_by_principal_action.get(
                (principal_arn, action),
                (),
            )
            if (evaluated := self._permission_for_context(permission, context))
            is not None
        )
        if not accepted:
            return None
        return min(
            accepted,
            key=lambda permission: bool(permission.condition_evidence),
        )

    def _supported_permissions(self) -> Iterator[EvaluatedPermission]:
        """Apply key state and type support to native-finalized permissions."""
        for permission in self.permissions:
            evaluated = self._permission_for_context(permission)
            if evaluated is not None:
                yield evaluated

    @property
    def permission_candidates(self) -> Iterator[PermissionEdgeCandidate]:
        """Project key-state-filtered native decisions into graph candidates."""
        yield from self.project(self._supported_permissions())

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
                    grantable_operations=json.dumps(KMS_GRANTABLE_OPERATIONS),
                )
