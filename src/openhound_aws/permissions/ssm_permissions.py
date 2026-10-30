from collections.abc import Iterable, Iterator, Mapping
from dataclasses import replace
from typing import TYPE_CHECKING

from dlt.common import json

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
        """Bind SSM parameter metadata and native-finalized KMS prerequisites."""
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

    @property
    def _read_metadata_known(self) -> bool:
        """Do not claim usable-value access when decryption requirements are unknown."""
        return self.parameter_type in {"String", "StringList"} or (
            self.parameter_type == "SecureString" and bool(self.key_id)
        )

    def _data_permissions(self) -> Iterator[EvaluatedPermission]:
        for permission in self.permissions:
            if permission.action not in SSM_PARAMETER_DATA_ACTIONS:
                continue
            if permission.principal_account_id != permission.resource_account_id:
                continue
            if permission.resource_type != "ssm:parameter":
                continue
            if not permission.principal_arn.split(":", 5)[-1].startswith(
                ("user/", "role/")
            ):
                continue
            is_read = permission.action == "ssm:GetParameter"
            if is_read and not self._read_metadata_known:
                continue
            yield replace(permission, traversable=is_read)

    def _secure_key_candidates(
        self,
        permissions: Iterable[EvaluatedPermission],
    ) -> Iterator[PermissionEdgeCandidate]:
        """Require same-principal key authorization and retain both permission inputs."""
        for permission in permissions:
            partition = permission.resource_arn.split(":", 2)[1]
            key_prefix = (
                f"arn:{partition}:kms:{self.region}:{self.resource_account_id}:"
            )
            key_identifier = self.key_id or ""
            if not key_identifier.startswith("arn:"):
                key_identifier = key_prefix + (
                    key_identifier
                    if key_identifier.startswith("alias/")
                    else f"key/{key_identifier}"
                )
            if not key_identifier.startswith(key_prefix):
                continue
            kms_permissions = self._kms_permissions.get(key_identifier)
            if kms_permissions is None:
                continue
            if (
                permission.action == "ssm:PutParameter"
                and kms_permissions.key_manager == "AWS"
            ):
                yield from self._edge_candidates((permission,))
                continue
            # Decrypt remains available while a multi-Region key is Updating.
            # Keep the existing PutParameter prerequisite behavior separate.
            if (
                permission.action == "ssm:GetParameter"
                and kms_permissions.key_state not in {"Enabled", "Updating"}
            ):
                continue
            context = (
                EvaluationContext.from_principal(self.lookup, permission.principal_arn)
                .with_resource_account(self.lookup, self.resource_account_id)
                .model_copy(
                    update={
                        "kms_caller_account": permission.principal_account_id,
                        "kms_via_service": f"ssm.{self.region}.amazonaws.com",
                    }
                )
            )
            kms_permission = kms_permissions.effective_permission(
                permission.principal_arn,
                SSM_KMS_ACTIONS[permission.action],
                context,
            )
            if kms_permission is None:
                continue
            if (
                kms_permission.resource_type != "kms:key"
                or not kms_permission.resource_arn.startswith(key_prefix + "key/")
                or (
                    key_identifier.startswith(key_prefix + "key/")
                    and kms_permission.resource_arn != key_identifier
                )
            ):
                continue
            kms_evidence = kms_permission.condition_evidence.resolve(
                context, kms_permission.resource_arn
            )
            if kms_evidence is None:
                continue
            kms_permission = replace(kms_permission, condition_evidence=kms_evidence)
            candidate = self._primitive_candidate(
                replace(
                    permission,
                    condition_evidence=permission.condition_evidence.require(
                        kms_evidence
                    ),
                    composed=True,
                )
            )
            if candidate is not None:
                yield replace(
                    candidate,
                    composite_components=json.dumps(
                        [
                            {
                                "action": component.action,
                                "source_arn": component.principal_arn,
                                "target_arn": component.resource_arn,
                                "granting_policy_sources": list(
                                    component.allow_sources
                                ),
                                "conditions": json.loads(
                                    component.condition_evidence.to_json() or "[]"
                                ),
                            }
                            for component in (permission, kms_permission)
                        ]
                    ),
                )

    @property
    def permission_candidates(self) -> Iterator[PermissionEdgeCandidate]:
        """Project canonical reads with optional KMS components and retained conditions."""
        for permission in self._data_permissions():
            needs_key = self.requires_kms_permission or (
                permission.action == "ssm:GetParameter"
                and self.parameter_type == "SecureString"
            )
            candidates = (
                self._secure_key_candidates((permission,))
                if needs_key
                else self._edge_candidates((permission,))
            )
            yield from self._finalize_candidates(candidates)
