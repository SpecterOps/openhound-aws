from collections.abc import Iterator
from typing import TYPE_CHECKING

from openhound_aws.kinds import edges as ek
from openhound_aws.permissions.base import ResourcePolicyPermissions
from openhound_aws.permissions.candidates import primitive_edge_candidate
from openhound_aws.permissions.evaluation import merge_condition_evidence
from openhound_aws.permissions.types import (
    BoundaryMode,
    PermissionEdgeCandidate,
    PermissionRequest,
    ProvisionalPermission,
)
from openhound_aws.statements import EvaluationContext

if TYPE_CHECKING:
    from openhound_aws.lookup import AWSLookup


ROLE_MANAGEMENT_PERMISSION_ACTIONS = frozenset(
    {
        "iam:AttachRolePolicy",
        "iam:DeleteRole",
        "iam:DeleteRolePermissionsBoundary",
        "iam:DeleteRolePolicy",
        "iam:DetachRolePolicy",
        "iam:PutRolePermissionsBoundary",
        "iam:PutRolePolicy",
        "iam:UpdateAssumeRolePolicy",
    }
)
ROLE_ASSUME_PERMISSION_ACTION = "sts:AssumeRole"
ROLE_PERMISSION_ACTIONS = ROLE_MANAGEMENT_PERMISSION_ACTIONS | {
    ROLE_ASSUME_PERMISSION_ACTION
}


def _principal_account_id(principal_arn: str) -> str | None:
    parts = principal_arn.split(":")
    if len(parts) > 4 and parts[0] == "arn" and parts[2] == "iam":
        return parts[4]
    return None


class RolePermissions(ResourcePolicyPermissions):
    def __init__(
        self,
        resource_arn: str,
        resource_account_id: str | None,
        resource_type: str,
        lookup: "AWSLookup",
    ) -> None:
        super().__init__(resource_arn, lookup)
        self.resource_account_id = resource_account_id
        self.resource_type = resource_type

    def _evaluation_context(
        self,
        request: PermissionRequest,
    ) -> EvaluationContext:
        context = super()._evaluation_context(request)
        resource_values = self.lookup.principal_condition_values(self.resource_arn)
        resource_tags = (
            EvaluationContext._parse_tags(resource_values[4])
            if resource_values and len(resource_values) > 4
            else None
        )
        return context.model_copy(update={"resource_tags": resource_tags})

    def request(
        self,
        principal_arn: str,
        principal_account_id: str,
    ) -> PermissionRequest:
        return PermissionRequest(
            principal_arn=principal_arn,
            principal_account_id=principal_account_id,
            action=ROLE_ASSUME_PERMISSION_ACTION,
            resource_arn=self.resource_arn,
            resource_account_id=self.resource_account_id,
        )

    def assume_role_candidate(
        self,
        permission: ProvisionalPermission,
    ) -> PermissionEdgeCandidate | None:
        decision = self.evaluate_resource_policy(
            self.request(
                permission.principal_arn,
                permission.principal_account_id,
            ),
            require_allow=True,
        )
        if not decision.allowed:
            return None
        return PermissionEdgeCandidate(
            principal_arn=permission.principal_arn,
            resource_arn=self.resource_arn,
            resource_type=self.resource_type,
            kind=ek.CAN_ASSUME_ROLE,
            conditions=merge_condition_evidence(
                permission.conditions,
                decision.conditions,
            ),
        )

    def _management_candidates(self) -> Iterator[PermissionEdgeCandidate]:
        for permission in self.permissions:
            if permission.action not in ROLE_MANAGEMENT_PERMISSION_ACTIONS:
                continue
            candidate = primitive_edge_candidate(permission)
            if candidate is not None:
                yield candidate

    def _identity_assume_role_candidates(
        self,
    ) -> Iterator[PermissionEdgeCandidate]:
        for permission in self.permissions:
            if permission.action != ROLE_ASSUME_PERMISSION_ACTION:
                continue
            candidate = self.assume_role_candidate(permission)
            if candidate is not None:
                yield candidate

    @property
    def _identity_assume_role_principals(self) -> frozenset[str]:
        return frozenset(
            permission.principal_arn
            for permission in self.permissions
            if permission.action == ROLE_ASSUME_PERMISSION_ACTION
        )

    def _direct_assume_role_candidates(
        self,
    ) -> Iterator[PermissionEdgeCandidate]:
        for principal_arn in self.exact_principals(
            ROLE_ASSUME_PERMISSION_ACTION,
            self.resource_arn,
        ):
            if (
                principal_arn in self._identity_assume_role_principals
                or _principal_account_id(principal_arn) != self.resource_account_id
            ):
                continue
            principal_account_id = self.principal_account_id(principal_arn)
            if (
                principal_account_id is None
                or principal_account_id != self.resource_account_id
            ):
                continue
            decision = self.evaluate_direct_grant(
                self.request(principal_arn, principal_account_id),
                BoundaryMode.REQUIRE_ALLOW,
            )
            if decision.allowed:
                yield PermissionEdgeCandidate(
                    principal_arn=principal_arn,
                    resource_arn=self.resource_arn,
                    resource_type=self.resource_type,
                    kind=ek.CAN_ASSUME_ROLE,
                    conditions=decision.conditions,
                )

    @property
    def permission_candidates(self) -> Iterator[PermissionEdgeCandidate]:
        yield from self._management_candidates()
        yield from self._identity_assume_role_candidates()
        yield from self._direct_assume_role_candidates()
