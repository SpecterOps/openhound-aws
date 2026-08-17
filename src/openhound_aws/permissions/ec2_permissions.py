from collections.abc import Iterator
from dataclasses import replace
from typing import TYPE_CHECKING

from openhound_aws.kinds import edges as ek
from openhound_aws.permissions.base import Permissions
from openhound_aws.permissions.types import (
    EvaluatedPermission,
    PermissionEdgeCandidate,
    ProvisionalPermission,
)

if TYPE_CHECKING:
    from openhound_aws.lookup import AWSLookup


EC2_INSTANCE_PERMISSION_ACTIONS = frozenset(
    {
        "ec2:AssociateIamInstanceProfile",
        "ec2:CreateImage",
        "ec2:CreateSnapshot",
        "ec2:DisassociateIamInstanceProfile",
        "ec2:GetPasswordData",
        "ec2:ModifyInstanceAttribute",
        "ec2:ReplaceIamInstanceProfileAssociation",
        "ec2:TerminateInstances",
    }
)
EC2_VOLUME_SWAP_ACTIONS = frozenset(
    {
        "ec2:AttachVolume",
        "ec2:DetachVolume",
        "ec2:StartInstances",
        "ec2:StopInstances",
    }
)
SSM_MANAGED_INSTANCE_ACTIONS = frozenset({"ssm:SendCommand", "ssm:StartSession"})
EC2_PERMISSION_ACTIONS = (
    EC2_INSTANCE_PERMISSION_ACTIONS
    | EC2_VOLUME_SWAP_ACTIONS
    | SSM_MANAGED_INSTANCE_ACTIONS
)


class EC2InstancePermissions(Permissions):
    def __init__(
        self,
        resource_arn: str,
        resource_account_id: str,
        region: str,
        instance_id: str,
        has_ebs_root_volume: bool,
        lookup: "AWSLookup",
        permission_rows: tuple[tuple | ProvisionalPermission, ...] | None = None,
        is_ssm_managed: bool | None = None,
    ) -> None:
        super().__init__(resource_arn, lookup)
        self.resource_account_id = resource_account_id
        self.region = region
        self.instance_id = instance_id
        self.has_ebs_root_volume = has_ebs_root_volume
        self._provided_permission_rows = permission_rows
        self._provided_is_ssm_managed = is_ssm_managed

    def _lookup_permissions(self) -> list[tuple] | tuple[ProvisionalPermission, ...]:
        """Fetch state-dependent actions finalized by the EC2 instance model."""
        if self._provided_permission_rows is not None:
            return self._provided_permission_rows
        return self.lookup.resource_model_permissions_for_resource(
            self.resource_arn,
            EC2_VOLUME_SWAP_ACTIONS,
        )

    @property
    def is_ssm_managed(self) -> bool:
        if self._provided_is_ssm_managed is not None:
            return self._provided_is_ssm_managed
        row = self.lookup.is_ssm_managed_instance(
            self.resource_account_id, self.region, self.instance_id
        )
        return bool(row[0] if isinstance(row, tuple) else row)

    @property
    def ssm_permissions(self) -> Iterator[EvaluatedPermission]:
        permissions = tuple(
            permission
            for permission in self.permissions
            if permission.action in SSM_MANAGED_INSTANCE_ACTIONS
        )
        if not permissions or not self.is_ssm_managed:
            return

        for permission in self.identity_permissions(
            SSM_MANAGED_INSTANCE_ACTIONS,
            permissions=permissions,
        ):
            yield replace(permission, traversable=True)

    @property
    def volume_swap_permissions(self) -> Iterator[EvaluatedPermission]:
        yield from self.identity_permissions(EC2_VOLUME_SWAP_ACTIONS)

    def _evaluate_permissions(self) -> Iterator[EvaluatedPermission]:
        yield from self.ssm_permissions
        yield from self.volume_swap_permissions

    def _meta_candidates(
        self,
        candidates: dict[str, PermissionEdgeCandidate],
    ) -> Iterator[PermissionEdgeCandidate]:
        for candidate in super()._meta_candidates(candidates):
            if candidate.kind != ek.EC2_CAN_VOLUME_SWAP or self.has_ebs_root_volume:
                yield candidate
