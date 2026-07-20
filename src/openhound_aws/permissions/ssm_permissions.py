from collections.abc import Iterator
from dataclasses import replace
from typing import TYPE_CHECKING

from openhound_aws.permissions.base import Permissions
from openhound_aws.permissions.catalog import actions_for_resource_type
from openhound_aws.permissions.evaluation import merge_condition_evidence
from openhound_aws.permissions.kms_permissions import KMSPermissions
from openhound_aws.permissions.types import (
    EvaluatedPermission,
    ProvisionalPermission,
)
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


class SSMParameterPermissions(Permissions):
    def __init__(
        self,
        resource_arn: str,
        resource_account_id: str,
        resource_type: str,
        region: str,
        parameter_type: str | None,
        key_id: str | None,
        lookup: "AWSLookup",
    ) -> None:
        super().__init__(resource_arn, lookup)
        self.resource_account_id = resource_account_id
        self.resource_type = resource_type
        self.region = region
        self.parameter_type = parameter_type
        self.key_id = key_id

    @property
    def requires_kms_permission(self) -> bool:
        if self.parameter_type != "SecureString" or not self.key_id:
            return False
        return self.key_id != "alias/aws/ssm" and not self.key_id.endswith(
            ":alias/aws/ssm"
        )

    def _delete_permissions(self) -> Iterator[EvaluatedPermission]:
        yield from self.identity_only_permissions(
            SSM_PARAMETER_DELETE_ACTIONS,
        )

    def _plain_data_permissions(self) -> Iterator[EvaluatedPermission]:
        yield from self.identity_only_permissions(
            SSM_PARAMETER_DATA_ACTIONS,
        )

    def _customer_key_data_permissions(
        self,
    ) -> Iterator[EvaluatedPermission]:
        if self.key_id is None:
            return
        key = self.lookup.kms_key(
            self.key_id,
            self.resource_account_id,
            self.region,
        )
        if key is None:
            return
        key_arn, key_manager = key
        if key_manager == "AWS":
            yield from self._plain_data_permissions()
            return

        kms_permissions = KMSPermissions(
            key_arn,
            self.resource_account_id,
            "kms:key",
            key_manager,
            [],
            self.lookup,
        )
        key_permissions_by_principal_action: dict[
            tuple[str, str], list[ProvisionalPermission]
        ] = {}
        for permission in kms_permissions.permissions:
            key_permissions_by_principal_action.setdefault(
                (permission.principal_arn, permission.action),
                [],
            ).append(permission)

        for permission in self.permissions:
            required_kms_action = SSM_KMS_ACTIONS.get(permission.action)
            if required_kms_action is None:
                continue
            ssm_permissions = tuple(
                self.identity_only_permissions(
                    SSM_PARAMETER_DATA_ACTIONS,
                    permissions=(permission,),
                )
            )
            if not ssm_permissions:
                continue
            context = EvaluationContext.from_principal(
                self.lookup,
                permission.principal_arn,
            ).with_resource_account(
                self.lookup,
                self.resource_account_id,
            ).model_copy(
                update={
                    "kms_caller_account": permission.principal_account_id,
                    "kms_via_service": f"ssm.{self.region}.amazonaws.com",
                }
            )
            accepted_kms = tuple(
                evaluated
                for key_permission in key_permissions_by_principal_action.get(
                    (permission.principal_arn, required_kms_action),
                    (),
                )
                if (
                    evaluated := kms_permissions.identity_permission(
                        key_permission,
                        context,
                    )
                )
                is not None
            )
            if not accepted_kms:
                continue
            kms_permission = min(
                accepted_kms,
                key=lambda evaluated: bool(evaluated.conditions),
            )
            ssm_permission = ssm_permissions[0]
            yield replace(
                ssm_permission,
                conditions=merge_condition_evidence(
                    ssm_permission.conditions,
                    kms_permission.conditions,
                ),
                composed=True,
            )

    def _evaluate_permissions(self) -> Iterator[EvaluatedPermission]:
        yield from self._delete_permissions()
        if self.requires_kms_permission:
            yield from self._customer_key_data_permissions()
        else:
            yield from self._plain_data_permissions()
