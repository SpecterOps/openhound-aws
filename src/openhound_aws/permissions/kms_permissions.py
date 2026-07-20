import json
from collections.abc import Iterator
from typing import TYPE_CHECKING

from openhound_aws.permissions.base import ResourcePolicyPermissions
from openhound_aws.permissions.catalog import actions_for_resource_type
from openhound_aws.permissions.evaluation import (
    condition_evidence_allows,
    merge_condition_evidence,
)
from openhound_aws.permissions.types import (
    BoundaryMode,
    EvaluatedPermission,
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
        super().__init__(resource_arn, lookup)
        self.resource_account_id = resource_account_id
        self.resource_type = resource_type
        self.key_manager = key_manager
        self.grants = grants

    def supports_action(self, action: str) -> bool:
        if action not in KMS_PERMISSION_ACTIONS:
            return False
        return not (
            self.key_manager == "AWS" and action in KMS_CUSTOMER_MANAGED_ACTIONS
        )

    def request(
        self,
        principal_arn: str,
        principal_account_id: str,
        action: str,
    ) -> PermissionRequest:
        return PermissionRequest(
            principal_arn=principal_arn,
            principal_account_id=principal_account_id,
            action=action,
            resource_arn=self.resource_arn,
            resource_account_id=self.resource_account_id,
        )

    def identity_permission(
        self,
        permission: ProvisionalPermission,
        context: EvaluationContext | None = None,
    ) -> EvaluatedPermission | None:
        if not self.supports_action(permission.action):
            return None
        if context is not None and not condition_evidence_allows(
            permission.conditions,
            context,
        ):
            return None
        decision = self.evaluate_resource_policy(
            self.request(
                permission.principal_arn,
                permission.principal_account_id,
                permission.action,
            ),
            require_allow=True,
            context=context,
        )
        if not decision.allowed:
            return None
        return EvaluatedPermission(
            principal_arn=permission.principal_arn,
            principal_account_id=permission.principal_account_id,
            action=permission.action,
            resource_arn=permission.resource_arn,
            resource_account_id=permission.resource_account_id,
            resource_type=permission.resource_type,
            conditions=merge_condition_evidence(
                permission.conditions,
                decision.conditions,
            ),
        )

    def _identity_permissions(self) -> Iterator[EvaluatedPermission]:
        for permission in self.permissions:
            evaluated = self.identity_permission(permission)
            if evaluated is not None:
                yield evaluated

    def _request_permission(
        self,
        request: PermissionRequest,
        conditions: str,
    ) -> EvaluatedPermission:
        return EvaluatedPermission(
            principal_arn=request.principal_arn,
            principal_account_id=request.principal_account_id,
            action=request.action,
            resource_arn=request.resource_arn,
            resource_account_id=request.resource_account_id,
            resource_type=self.resource_type,
            conditions=conditions,
        )

    def _direct_source_permission(
        self,
        request: PermissionRequest,
        *,
        boundary_mode: BoundaryMode,
        require_key_policy_allow: bool,
        source_conditions: str = "",
    ) -> EvaluatedPermission | None:
        decision = self.evaluate_direct_grant(
            request,
            boundary_mode,
            require_policy_allow=require_key_policy_allow,
        )
        if not decision.allowed:
            return None
        return self._request_permission(
            request,
            merge_condition_evidence(
                source_conditions,
                decision.conditions,
            ),
        )

    def _direct_key_policy_permissions(self) -> Iterator[EvaluatedPermission]:
        for action in sorted(KMS_PERMISSION_ACTIONS):
            if not self.supports_action(action):
                continue
            for principal_arn in self.exact_principals(
                action,
                self.resource_arn,
            ):
                principal_account_id = self.principal_account_id(principal_arn)
                if principal_account_id != self.resource_account_id:
                    continue
                permission = self._direct_source_permission(
                    self.request(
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

    def _grant_condition_evidence(self, grant: dict) -> str:
        constraints = grant.get("Constraints")
        if not constraints:
            return ""
        return json.dumps(
            [
                {
                    "evaluation_type": "kms_grant",
                    "evaluation_scope": self.resource_arn,
                    "statement_id": grant.get("GrantId"),
                    "condition": constraints,
                    "resolution": "unknown",
                    "defaulted": True,
                }
            ],
            default=str,
        )

    def _grant_permissions(self) -> Iterator[EvaluatedPermission]:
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
                    self.request(
                        principal_arn,
                        principal_account_id,
                        action,
                    ),
                    boundary_mode=BoundaryMode.DENY_ONLY,
                    require_key_policy_allow=False,
                    source_conditions=self._grant_condition_evidence(grant),
                )
                if permission is not None:
                    yield permission

    def _evaluate_permissions(self) -> Iterator[EvaluatedPermission]:
        yield from self._identity_permissions()
        yield from self._direct_key_policy_permissions()
        yield from self._grant_permissions()
