from collections.abc import Iterable, Iterator
from functools import cached_property
from typing import TYPE_CHECKING

from openhound_aws.kinds import edges as ek
from openhound_aws.permissions.base import ResourcePolicyPermissions
from openhound_aws.permissions.catalog import actions_for_resource_type
from openhound_aws.permissions.evidence import ConditionEvidence
from openhound_aws.permissions.types import (
    BoundaryMode,
    EvaluatedPermission,
    PermissionEdgeCandidate,
    PermissionRequest,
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
KMS_GRANT_OPERATION_ACTIONS = {
    "CreateGrant": "kms:CreateGrant",
    "Decrypt": "kms:Decrypt",
    "Encrypt": "kms:Encrypt",
    "GenerateDataKey": "kms:GenerateDataKey",
}


class KMSPermissions(ResourcePolicyPermissions):
    def __init__(
        self,
        resource_arn: str,
        resource_account_id: str,
        resource_type: str,
        key_manager: str | None,
        grants: list[dict],
        lookup: "AWSLookup",
    ) -> None:
        """Bind key-policy and grant evaluation to one KMS key."""
        super().__init__(resource_arn, resource_account_id, resource_type, lookup)
        self.key_manager = key_manager
        self.grants = grants

    def supports_action(self, action: str) -> bool:
        """Return whether this key type supports the mapped KMS action."""
        if action not in KMS_PERMISSION_ACTIONS:
            return False
        return not (
            self.key_manager == "AWS" and action in KMS_CUSTOMER_MANAGED_ACTIONS
        )

    def _evaluate_identity_permission(
        self,
        permission: ProvisionalPermission,
        context: EvaluationContext | None = None,
    ) -> EvaluatedPermission | None:
        """Intersect one IAM-approved action with this key's policy."""
        if not self.supports_action(permission.action):
            return None
        if context is not None and not permission.condition_evidence.allows(context):
            return None
        decision = self.evaluate_resource_policy(
            self._request(
                permission.principal_arn,
                permission.principal_account_id,
                permission.action,
            ),
            require_allow=True,
            context=context,
        )
        if not decision.allowed:
            return None
        return self._evaluated_provisional(permission, decision.condition_evidence)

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
        """Evaluate every IAM-approved key action against the key policy."""
        for permission in self.permissions:
            evaluated = self._evaluate_identity_permission(permission)
            if evaluated is not None:
                yield evaluated

    def _direct_source_permission(
        self,
        request: PermissionRequest,
        *,
        boundary_mode: BoundaryMode,
        require_key_policy_allow: bool,
        source_condition_evidence: ConditionEvidence | None = None,
    ) -> EvaluatedPermission | None:
        """Apply key policy and generic ceilings to a direct KMS grant source."""
        decision = self.evaluate_direct_grant(
            request,
            boundary_mode,
            require_policy_allow=require_key_policy_allow,
        )
        if not decision.allowed:
            return None
        return self._evaluated_permission(
            request,
            (source_condition_evidence or ConditionEvidence()).require(
                decision.condition_evidence
            ),
        )

    def _direct_key_policy_permissions(self) -> Iterator[EvaluatedPermission]:
        """Evaluate exact same-account IAM principals named by key policy."""
        for action in KMS_PERMISSION_ACTIONS:
            if not self.supports_action(action):
                continue
            for principal_arn in self.exact_principals(action):
                principal_account_id = self.principal_account_id(principal_arn)
                if principal_account_id != self.resource_account_id:
                    continue
                permission = self._direct_source_permission(
                    self._request(
                        principal_arn,
                        principal_account_id,
                        action,
                    ),
                    boundary_mode=(
                        BoundaryMode.REQUIRE_ALLOW
                        if ":role/" in principal_arn
                        else BoundaryMode.DENY_ONLY
                    ),
                    require_key_policy_allow=True,
                )
                if permission is not None:
                    yield permission

    def _grant_condition_evidence(self, grant: dict) -> ConditionEvidence:
        """Preserve request-time KMS grant constraints as unresolved evidence."""
        constraints = grant.get("Constraints")
        if not constraints:
            return ConditionEvidence()
        return ConditionEvidence.from_scope(
            evaluation_type="kms_grant",
            evaluation_scope=self.resource_arn,
            statement_id=grant.get("GrantId"),
            condition=constraints,
        )

    def _grant_permissions(self) -> Iterator[EvaluatedPermission]:
        """Evaluate collected KMS grants as an independent authorization source."""
        for grant in self.grants:
            principal_arn = grant.get("GranteePrincipal")
            if not isinstance(principal_arn, str):
                continue
            principal_account_id = self.principal_account_id(principal_arn)
            if principal_account_id is None:
                continue
            for operation in grant.get("Operations", []):
                action = KMS_GRANT_OPERATION_ACTIONS.get(operation)
                if action is None or not self.supports_action(action):
                    continue
                permission = self._direct_source_permission(
                    self._request(
                        principal_arn,
                        principal_account_id,
                        action,
                    ),
                    boundary_mode=BoundaryMode.DENY_ONLY,
                    require_key_policy_allow=False,
                    source_condition_evidence=self._grant_condition_evidence(grant),
                )
                if permission is not None:
                    yield permission

    def _sql_direct_permissions(self) -> Iterator[EvaluatedPermission]:
        """Consume SQL-final key-policy and KMS grant requests."""
        for permission in self.direct_grant_permissions(actions=KMS_PERMISSION_ACTIONS):
            if self.supports_action(permission.action):
                yield permission

    def _evaluate_permissions(self) -> Iterator[EvaluatedPermission]:
        """Combine IAM/key-policy intersections, direct policy grants, and grants."""
        yield from self._identity_permissions()
        if self.sql_direct_grants_available:
            yield from self._sql_direct_permissions()
            return
        yield from self._direct_key_policy_permissions()
        yield from self._grant_permissions()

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
