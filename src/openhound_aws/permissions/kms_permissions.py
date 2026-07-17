import json
from collections.abc import Iterator
from typing import TYPE_CHECKING

from openhound_aws.kinds.mapping import ACTION_TO_EDGE_KIND
from openhound_aws.permissions.base import ResourcePolicyPermissions
from openhound_aws.permissions.core import (
    BoundaryMode,
    PermissionEdgeCandidate,
    PermissionRequest,
    ProvisionalPermission,
    condition_evidence_allows,
    evaluate_direct_resource_policy_grant,
    evaluate_resource_policy_statements,
    exact_resource_policy_principals,
    merge_condition_evidence,
    primitive_edge_candidate,
)
from openhound_aws.statements import EvaluationContext

if TYPE_CHECKING:
    from openhound_aws.lookup import AWSLookup


KMS_PERMISSION_ACTIONS = frozenset(
    {
        "kms:CreateGrant",
        "kms:Decrypt",
        "kms:DisableKey",
        "kms:Encrypt",
        "kms:GenerateDataKey",
        "kms:PutKeyPolicy",
        "kms:ScheduleKeyDeletion",
    }
)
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

    def identity_candidate(
        self,
        permission: ProvisionalPermission,
        context: EvaluationContext | None = None,
    ) -> PermissionEdgeCandidate | None:
        if not self.supports_action(permission.action):
            return None
        if context is not None and not condition_evidence_allows(
            permission.conditions,
            context,
        ):
            return None
        decision = evaluate_resource_policy_statements(
            self.lookup,
            self.statements,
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
        candidate = primitive_edge_candidate(permission)
        if candidate is None:
            return None
        return PermissionEdgeCandidate(
            principal_arn=candidate.principal_arn,
            resource_arn=candidate.resource_arn,
            resource_type=candidate.resource_type,
            kind=candidate.kind,
            conditions=merge_condition_evidence(
                candidate.conditions,
                decision.conditions,
            ),
        )

    def _identity_candidates(self) -> Iterator[PermissionEdgeCandidate]:
        for permission in self.permissions:
            candidate = self.identity_candidate(permission)
            if candidate is not None:
                yield candidate

    def _request_candidate(
        self,
        request: PermissionRequest,
        conditions: str,
    ) -> PermissionEdgeCandidate | None:
        kind = ACTION_TO_EDGE_KIND.get(request.action)
        if kind is None:
            return None
        return PermissionEdgeCandidate(
            principal_arn=request.principal_arn,
            resource_arn=request.resource_arn,
            resource_type=self.resource_type,
            kind=kind,
            conditions=conditions,
        )

    def _direct_source_candidate(
        self,
        request: PermissionRequest,
        *,
        boundary_mode: BoundaryMode,
        require_key_policy_allow: bool,
        source_conditions: str = "",
    ) -> PermissionEdgeCandidate | None:
        decision = evaluate_direct_resource_policy_grant(
            self.lookup,
            self.statements,
            request,
            boundary_mode,
            require_policy_allow=require_key_policy_allow,
        )
        if not decision.allowed:
            return None
        return self._request_candidate(
            request,
            merge_condition_evidence(
                source_conditions,
                decision.conditions,
            ),
        )

    def _direct_key_policy_candidates(self) -> Iterator[PermissionEdgeCandidate]:
        for action in sorted(KMS_PERMISSION_ACTIONS):
            if not self.supports_action(action):
                continue
            for principal_arn in exact_resource_policy_principals(
                self.statements,
                action,
                self.resource_arn,
            ):
                principal_values = self.lookup.principal_condition_values(principal_arn)
                principal_account_id = principal_values[0] if principal_values else None
                if principal_account_id != self.resource_account_id:
                    continue
                candidate = self._direct_source_candidate(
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
                if candidate is not None:
                    yield candidate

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

    def _grant_candidates(self) -> Iterator[PermissionEdgeCandidate]:
        for grant in self.grants:
            principal_arn = grant.get("GranteePrincipal")
            if not isinstance(principal_arn, str):
                continue
            principal_values = self.lookup.principal_condition_values(principal_arn)
            principal_account_id = principal_values[0] if principal_values else None
            if principal_account_id is None:
                continue
            for operation in grant.get("Operations", []):
                action = KMS_GRANT_OPERATION_ACTIONS.get(operation)
                if action is None or not self.supports_action(action):
                    continue
                candidate = self._direct_source_candidate(
                    self.request(
                        principal_arn,
                        principal_account_id,
                        action,
                    ),
                    boundary_mode=BoundaryMode.DENY_ONLY,
                    require_key_policy_allow=False,
                    source_conditions=self._grant_condition_evidence(grant),
                )
                if candidate is not None:
                    yield candidate

    @property
    def permission_candidates(self) -> Iterator[PermissionEdgeCandidate]:
        yield from self._identity_candidates()
        yield from self._direct_key_policy_candidates()
        yield from self._grant_candidates()
