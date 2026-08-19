from collections.abc import Iterable, Iterator, Mapping
from dataclasses import replace
from typing import TYPE_CHECKING

from openhound_aws.permissions.base import PermissionProjector
from openhound_aws.permissions.catalog import actions_for_resource_type
from openhound_aws.permissions.kms_permissions import KMSPermissionProjector
from openhound_aws.permissions.types import EvaluatedPermission, PermissionEdgeCandidate
from openhound_aws.statements import EvaluationContext

if TYPE_CHECKING:
    from openhound_aws.lookup import AWSLookup


SSM_PARAMETER_DELETE_ACTIONS = frozenset({"ssm:DeleteParameter"})
SSM_PARAMETER_DATA_ACTIONS = frozenset({"ssm:GetParameter", "ssm:PutParameter"})
SSM_PARAMETER_PERMISSION_ACTIONS = actions_for_resource_type("ssm:parameter")
SSM_KMS_ACTIONS = {
    "ssm:GetParameter": "kms:Decrypt",
    "ssm:PutParameter": "kms:Encrypt",
}


class SSMParameterPermissionProjector(PermissionProjector):
    def __init__(
        self,
        resource_account_id: str,
        region: str,
        parameter_type: str | None,
        key_id: str | None,
        lookup: "AWSLookup",
        permission_rows: Iterable[tuple | EvaluatedPermission] = (),
        kms_permissions: Mapping[str, KMSPermissionProjector] | None = None,
    ) -> None:
        """Bind SSM parameter and optional KMS prerequisite evaluation."""
        self.permissions = tuple(
            EvaluatedPermission.from_finalized_lookup_row(row)
            for row in permission_rows
        )
        self.resource_account_id = resource_account_id
        self.region = region
        self.parameter_type = parameter_type
        self.key_id = key_id
        self.lookup = lookup
        self._kms_permissions = kms_permissions or {}

    @property
    def requires_kms_permission(self) -> bool:
        """Return whether SecureString data access needs a customer-key action."""
        if self.parameter_type != "SecureString" or not self.key_id:
            return False
        return self.key_id != "alias/aws/ssm" and not self.key_id.endswith(
            ":alias/aws/ssm"
        )

    def _plain_data_permissions(self) -> Iterator[EvaluatedPermission]:
        """Return data actions that need no separate customer-key permission."""
        yield from (
            permission
            for permission in self.permissions
            if permission.action in SSM_PARAMETER_DATA_ACTIONS
            and permission.principal_account_id == permission.resource_account_id
        )

    def _customer_key_data_permissions(
        self,
    ) -> Iterator[EvaluatedPermission]:
        """Require the matching KMS action for customer-key SecureString access."""
        if self.key_id is None:
            return
        kms_permissions = self._kms_permissions.get(self.key_id)
        if kms_permissions is None:
            return
        if kms_permissions.key_manager == "AWS":
            yield from self._plain_data_permissions()
            return

        for permission in self.permissions:
            required_kms_action = SSM_KMS_ACTIONS.get(permission.action)
            if required_kms_action is None:
                continue
            if permission.principal_account_id != permission.resource_account_id:
                continue
            context = (
                EvaluationContext.from_principal(
                    self.lookup,
                    permission.principal_arn,
                )
                .with_resource_account(
                    self.lookup,
                    self.resource_account_id,
                )
                .model_copy(
                    update={
                        "kms_caller_account": permission.principal_account_id,
                        "kms_via_service": f"ssm.{self.region}.amazonaws.com",
                    }
                )
            )
            kms_permission = kms_permissions.effective_permission(
                permission.principal_arn,
                required_kms_action,
                context,
            )
            if kms_permission is None:
                continue
            yield replace(
                permission,
                condition_evidence=permission.condition_evidence.require(
                    kms_permission.condition_evidence,
                ),
                composed=True,
            )

    def _evaluate_permissions(self) -> Iterator[EvaluatedPermission]:
        """Return plain or KMS-constrained SSM parameter data actions."""
        if self.requires_kms_permission:
            yield from self._customer_key_data_permissions()
        else:
            yield from self._plain_data_permissions()

    @property
    def permission_candidates(self) -> Iterator[PermissionEdgeCandidate]:
        """Project parameter and KMS-composed decisions into graph candidates."""
        yield from self.project(self._evaluate_permissions())
