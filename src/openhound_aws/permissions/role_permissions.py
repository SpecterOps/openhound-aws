from collections.abc import Iterable, Iterator
from functools import cached_property
from typing import TYPE_CHECKING

from openhound_aws.permissions.base import ResourcePolicyPermissions
from openhound_aws.permissions.catalog import actions_for_resource_type
from openhound_aws.permissions.types import (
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
        permission_rows: Iterable[tuple | ProvisionalPermission] = (),
        statement_rows: Iterable[tuple | ResourcePolicyStatementRow] = (),
        resource_policy_evaluated: bool = False,
    ) -> None:
        """Initialize role evaluation with optional account-streamed rows."""
        super().__init__(
            resource_arn,
            resource_account_id,
            resource_type,
            lookup,
            permission_rows=permission_rows,
            statement_rows=statement_rows,
            resource_policy_evaluated=resource_policy_evaluated,
        )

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
        if self.resource_policy_evaluated:
            return EvaluatedPermission.from_provisional(permission)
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
                (statement is not None and statement.has_resource_policy_variables)
                for statement in (
                    self._parsed_statement(row) for row in self._assume_role_statements
                )
            ),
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

    def _evaluate_permissions(self) -> Iterator[EvaluatedPermission]:
        """Combine identity-derived and direct role-assumption trust paths."""
        yield from self._identity_assume_role_permissions()
