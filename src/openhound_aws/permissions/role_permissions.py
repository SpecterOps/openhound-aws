from collections.abc import Iterator
from functools import lru_cache
from typing import TYPE_CHECKING

from openhound_aws.permissions.base import ResourcePolicyPermissions
from openhound_aws.permissions.catalog import actions_for_resource_type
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


class RolePermissions(ResourcePolicyPermissions):
    @staticmethod
    @lru_cache(maxsize=2)
    def _permissions_by_role(
        lookup: "AWSLookup",
        account_id: str,
    ) -> dict[str, list[tuple]]:
        """Group one account's raw permission rows without deserializing them."""
        grouped: dict[str, list[tuple]] = {}
        for row in lookup.role_resource_model_permissions(account_id):
            grouped.setdefault(row[3], []).append(row)
        return grouped

    def _lookup_permissions(
        self,
    ) -> list[tuple] | tuple[ProvisionalPermission, ...]:
        """Read this role's rows from the account-batched raw permission set."""
        batched_lookup = getattr(
            self.lookup,
            "role_resource_model_permissions",
            None,
        )
        if not callable(batched_lookup):
            return super()._lookup_permissions()
        return self._permissions_by_role(
            self.lookup,
            self.resource_account_id,
        ).get(self.resource_arn, ())

    def _evaluation_context(
        self,
        request: PermissionRequest,
    ) -> EvaluationContext:
        """Add target-role context used by IAM trust-policy conditions."""
        return (
            super()
            ._evaluation_context(request)
            .with_resource_principal(
                self.lookup,
                self.resource_arn,
            )
        )

    def assume_role_permission(
        self,
        permission: ProvisionalPermission,
    ) -> EvaluatedPermission | None:
        """Require the target role trust policy to allow an IAM-approved caller."""
        request = self._request(
            permission.principal_arn,
            permission.principal_account_id,
            ROLE_ASSUME_PERMISSION_ACTION,
        )
        decision = self.evaluate_resource_policy(
            request,
            require_allow=True,
        )
        if not decision.allowed:
            return None
        return self._evaluated_provisional(permission, decision.condition_evidence)

    def _identity_assume_role_permissions(
        self,
    ) -> Iterator[EvaluatedPermission]:
        """Intersect identity-derived AssumeRole with the role trust policy."""
        for permission in self.permissions:
            if permission.action != ROLE_ASSUME_PERMISSION_ACTION:
                continue
            evaluated = self.assume_role_permission(permission)
            if evaluated is not None:
                yield evaluated

    def _direct_assume_role_permissions(
        self,
    ) -> Iterator[EvaluatedPermission]:
        """Evaluate exact same-account principals granted directly by trust."""
        for principal_arn in self.exact_principals(ROLE_ASSUME_PERMISSION_ACTION):
            principal_account_id = self.principal_account_id(principal_arn)
            if (
                principal_account_id is None
                or principal_account_id != self.resource_account_id
            ):
                continue
            request = self._request(
                principal_arn,
                principal_account_id,
                ROLE_ASSUME_PERMISSION_ACTION,
            )
            decision = self.evaluate_direct_grant(
                request,
                BoundaryMode.REQUIRE_ALLOW,
            )
            if decision.allowed:
                yield self._evaluated_permission(request, decision.condition_evidence)

    def _evaluate_permissions(self) -> Iterator[EvaluatedPermission]:
        """Combine identity-derived and direct role-assumption trust paths."""
        yield from self._identity_assume_role_permissions()
        if self.principal_direct_grants_available:
            return
        if self.sql_direct_grants_available:
            yield from self.direct_grant_permissions(
                actions={ROLE_ASSUME_PERMISSION_ACTION}
            )
            return
        yield from self._direct_assume_role_permissions()
