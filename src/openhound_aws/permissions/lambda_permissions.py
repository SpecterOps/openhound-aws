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

if TYPE_CHECKING:
    from openhound_aws.lookup import AWSLookup


LAMBDA_MANAGEMENT_PERMISSION_ACTIONS = frozenset(
    {
        "lambda:AddPermission",
        "lambda:CreateEventSourceMapping",
        "lambda:DeleteFunction",
        "lambda:RemovePermission",
        "lambda:UpdateFunctionCode",
        "lambda:UpdateFunctionConfiguration",
        "lambda:UpdateFunctionUrlConfig",
    }
)
LAMBDA_INVOKE_PERMISSION_ACTION = "lambda:InvokeFunction"
LAMBDA_PERMISSION_ACTIONS = LAMBDA_MANAGEMENT_PERMISSION_ACTIONS | {
    LAMBDA_INVOKE_PERMISSION_ACTION
}


class LambdaPermissions(ResourcePolicyPermissions):
    def __init__(
        self,
        resource_arn: str,
        resource_account_id: str,
        resource_type: str,
        lookup: "AWSLookup",
    ) -> None:
        super().__init__(resource_arn, lookup)
        self.resource_account_id = resource_account_id
        self.resource_type = resource_type

    def request(
        self,
        principal_arn: str,
        principal_account_id: str,
    ) -> PermissionRequest:
        return PermissionRequest(
            principal_arn=principal_arn,
            principal_account_id=principal_account_id,
            action=LAMBDA_INVOKE_PERMISSION_ACTION,
            resource_arn=self.resource_arn,
            resource_account_id=self.resource_account_id,
        )

    def invoke_candidate(
        self,
        permission: ProvisionalPermission,
    ) -> PermissionEdgeCandidate | None:
        decision = self.evaluate_resource_policy(
            self.request(
                permission.principal_arn,
                permission.principal_account_id,
            ),
            require_allow=(permission.principal_account_id != self.resource_account_id),
        )
        if not decision.allowed:
            return None
        return PermissionEdgeCandidate(
            principal_arn=permission.principal_arn,
            resource_arn=self.resource_arn,
            resource_type=self.resource_type,
            kind=ek.CAN_INVOKE_LAMBDA_FUNCTION,
            conditions=merge_condition_evidence(
                permission.conditions,
                decision.conditions,
            ),
        )

    def _management_candidates(self) -> Iterator[PermissionEdgeCandidate]:
        for permission in self.permissions:
            if (
                permission.action not in LAMBDA_MANAGEMENT_PERMISSION_ACTIONS
                or permission.principal_account_id != self.resource_account_id
            ):
                continue
            candidate = primitive_edge_candidate(permission)
            if candidate is not None:
                yield candidate

    def _identity_invoke_candidates(self) -> Iterator[PermissionEdgeCandidate]:
        for permission in self.permissions:
            if permission.action != LAMBDA_INVOKE_PERMISSION_ACTION:
                continue
            candidate = self.invoke_candidate(permission)
            if candidate is not None:
                yield candidate

    @property
    def _identity_invoke_principals(self) -> frozenset[str]:
        return frozenset(
            permission.principal_arn
            for permission in self.permissions
            if permission.action == LAMBDA_INVOKE_PERMISSION_ACTION
        )

    def _direct_invoke_candidates(self) -> Iterator[PermissionEdgeCandidate]:
        for principal_arn in self.exact_principals(
            LAMBDA_INVOKE_PERMISSION_ACTION,
            self.resource_arn,
        ):
            if principal_arn in self._identity_invoke_principals:
                continue
            principal_account_id = self.principal_account_id(principal_arn)
            if principal_account_id != self.resource_account_id:
                continue
            decision = self.evaluate_direct_grant(
                self.request(principal_arn, principal_account_id),
                (
                    BoundaryMode.REQUIRE_ALLOW
                    if ":role/" in principal_arn
                    else BoundaryMode.DENY_ONLY
                ),
            )
            if decision.allowed:
                yield PermissionEdgeCandidate(
                    principal_arn=principal_arn,
                    resource_arn=self.resource_arn,
                    resource_type=self.resource_type,
                    kind=ek.CAN_INVOKE_LAMBDA_FUNCTION,
                    conditions=decision.conditions,
                )

    def _wildcard_invoke_candidates(self) -> Iterator[PermissionEdgeCandidate]:
        statements = self.wildcard_statements(
            LAMBDA_INVOKE_PERMISSION_ACTION,
            self.resource_arn,
        )
        if not statements:
            return

        for principal_arn, principal_account_id, _ in self.lookup.iam_principals():
            if (
                principal_account_id != self.resource_account_id
                or principal_arn in self._identity_invoke_principals
            ):
                continue
            decision = self.evaluate_direct_grant(
                self.request(principal_arn, principal_account_id),
                BoundaryMode.DENY_ONLY,
                statements=statements,
            )
            if decision.allowed:
                yield PermissionEdgeCandidate(
                    principal_arn=principal_arn,
                    resource_arn=self.resource_arn,
                    resource_type=self.resource_type,
                    kind=ek.CAN_INVOKE_LAMBDA_FUNCTION,
                    conditions=decision.conditions,
                )

    @property
    def permission_candidates(self) -> Iterator[PermissionEdgeCandidate]:
        yield from self._management_candidates()
        yield from self._identity_invoke_candidates()
        yield from self._direct_invoke_candidates()
        yield from self._wildcard_invoke_candidates()
