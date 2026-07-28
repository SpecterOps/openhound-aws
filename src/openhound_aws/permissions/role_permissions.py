from collections.abc import Iterable, Iterator
from functools import cached_property
from typing import TYPE_CHECKING

from openhound_aws.permissions.base import (
    ResourcePolicyEvaluationMetrics,
    ResourcePolicyPermissions,
)
from openhound_aws.permissions.catalog import actions_for_resource_type
from openhound_aws.permissions.types import (
    BoundaryMode,
    EvaluatedPermission,
    PermissionRequest,
    ProvisionalPermission,
    ResourcePolicyStatementRow,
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
    def __init__(
        self,
        resource_arn: str,
        resource_account_id: str,
        resource_type: str,
        lookup: "AWSLookup",
        permission_rows: Iterable[tuple | ProvisionalPermission] | None = None,
        metrics: ResourcePolicyEvaluationMetrics | None = None,
    ) -> None:
        """Initialize role evaluation with optional account-streamed rows."""
        super().__init__(
            resource_arn,
            resource_account_id,
            resource_type,
            lookup,
        )
        self._provided_permission_rows = (
            tuple(
                ProvisionalPermission.from_lookup_row(row)
                for row in permission_rows
            )
            if permission_rows is not None
            else None
        )
        self._metrics = metrics

    def _lookup_permissions(
        self,
    ) -> list[tuple] | tuple[ProvisionalPermission, ...]:
        """Use account-streamed rows when supplied by the Account asset."""
        if self._provided_permission_rows is not None:
            return self._provided_permission_rows
        return super()._lookup_permissions()

    def _evaluation_context(
        self,
        request: PermissionRequest,
    ) -> EvaluationContext:
        """Add target-role context used by IAM trust-policy conditions."""
        context = (
            super()
            ._evaluation_context(request)
            .with_resource_principal(
                self.lookup,
                self.resource_arn,
            )
        )
        if self._metrics is not None:
            if context.resource_tags is None:
                self._metrics.resource_tag_contexts_unavailable += 1
            else:
                self._metrics.resource_tag_contexts_known += 1
        return context

    @cached_property
    def _assume_role_statements(self) -> tuple[ResourcePolicyStatementRow, ...]:
        """Select statements applicable to this target role and action once."""
        selected: list[ResourcePolicyStatementRow] = []
        for row in self.statements:
            statement = self._parsed_statement(row)
            if statement is None:
                continue
            if not statement.matches_action(ROLE_ASSUME_PERMISSION_ACTION):
                continue
            if (
                not statement.has_resource_policy_variables
                and not statement.matches_resource(self.resource_arn)
            ):
                continue
            selected.append(row)
        return tuple(selected)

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
            statements=self._assume_role_statements,
            statements_match_action_resource=not any(
                (
                    statement is not None
                    and statement.has_resource_policy_variables
                )
                for statement in (
                    self._parsed_statement(row)
                    for row in self._assume_role_statements
                )
            ),
            metrics=self._metrics,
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
        if self.account_direct_grants_available:
            return
        if self.sql_direct_grants_available:
            yield from self.direct_grant_permissions(
                actions={ROLE_ASSUME_PERMISSION_ACTION}
            )
            return
        yield from self._direct_assume_role_permissions()
