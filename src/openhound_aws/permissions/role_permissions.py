from collections.abc import Iterator
from typing import TYPE_CHECKING

from openhound_aws.permissions.base import ResourcePolicyPermissions
from openhound_aws.permissions.catalog import actions_for_resource_type
from openhound_aws.permissions.evaluation import merge_condition_evidence
from openhound_aws.permissions.types import (
    BoundaryMode,
    EvaluatedPermission,
    PermissionRequest,
    ProvisionalPermission,
)
from openhound_aws.statements import EvaluationContext

if TYPE_CHECKING:
    from openhound_aws.lookup import AWSLookup


ROLE_ASSUME_PERMISSION_ACTION = "sts:AssumeRole"
ROLE_PERMISSION_ACTIONS = actions_for_resource_type("iam:role") - {
    "iam:CreateRole",
    "iam:PassRole",
}
ROLE_MANAGEMENT_PERMISSION_ACTIONS = ROLE_PERMISSION_ACTIONS - {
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

    def assume_role_permission(
        self,
        permission: ProvisionalPermission,
    ) -> EvaluatedPermission | None:
        decision = self.evaluate_resource_policy(
            self.request(
                permission.principal_arn,
                permission.principal_account_id,
            ),
            require_allow=True,
        )
        if not decision.allowed:
            return None
        return EvaluatedPermission(
            principal_arn=permission.principal_arn,
            principal_account_id=permission.principal_account_id,
            action=permission.action,
            resource_arn=self.resource_arn,
            resource_account_id=self.resource_account_id,
            resource_type=self.resource_type,
            conditions=merge_condition_evidence(
                permission.conditions,
                decision.conditions,
            ),
        )

    def _management_permissions(self) -> Iterator[EvaluatedPermission]:
        for permission in self.permissions:
            if permission.action not in ROLE_MANAGEMENT_PERMISSION_ACTIONS:
                continue
            yield EvaluatedPermission.from_provisional(permission)

    def _identity_assume_role_permissions(
        self,
    ) -> Iterator[EvaluatedPermission]:
        for permission in self.permissions:
            if permission.action != ROLE_ASSUME_PERMISSION_ACTION:
                continue
            evaluated = self.assume_role_permission(permission)
            if evaluated is not None:
                yield evaluated

    @property
    def _identity_assume_role_principals(self) -> frozenset[str]:
        return frozenset(
            permission.principal_arn
            for permission in self.permissions
            if permission.action == ROLE_ASSUME_PERMISSION_ACTION
        )

    def _direct_assume_role_permissions(
        self,
    ) -> Iterator[EvaluatedPermission]:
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
                yield EvaluatedPermission(
                    principal_arn=principal_arn,
                    principal_account_id=principal_account_id,
                    action=ROLE_ASSUME_PERMISSION_ACTION,
                    resource_arn=self.resource_arn,
                    resource_account_id=self.resource_account_id,
                    resource_type=self.resource_type,
                    conditions=decision.conditions,
                )

    def _evaluate_permissions(self) -> Iterator[EvaluatedPermission]:
        yield from self._management_permissions()
        yield from self._identity_assume_role_permissions()
        yield from self._direct_assume_role_permissions()
