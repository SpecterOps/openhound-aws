from collections.abc import Iterable, Iterator
from dataclasses import replace
from typing import TYPE_CHECKING

from openhound_aws.kinds import edges as ek
from openhound_aws.permissions.base import Permissions
from openhound_aws.permissions.types import EvaluatedPermission, PermissionEdgeCandidate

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


class EC2InstancePermissions(Permissions):
    def __init__(
        self,
        resource_arn: str,
        resource_account_id: str,
        region: str,
        instance_id: str,
        has_ebs_root_volume: bool,
        lookup: "AWSLookup",
    ) -> None:
        super().__init__(resource_arn, lookup)
        self.resource_account_id = resource_account_id
        self.region = region
        self.instance_id = instance_id
        self.has_ebs_root_volume = has_ebs_root_volume

    @property
    def is_ssm_managed(self) -> bool:
        return self.lookup.is_ssm_managed_instance(
            self.resource_account_id, self.region, self.instance_id
        )

    @property
    def instance_permissions(self) -> Iterator[EvaluatedPermission]:
        yield from self.identity_only_permissions(
            EC2_INSTANCE_PERMISSION_ACTIONS,
        )

    @property
    def ssm_permissions(self) -> Iterator[EvaluatedPermission]:
        if self.is_ssm_managed:
            for permission in self.identity_only_permissions(
                SSM_MANAGED_INSTANCE_ACTIONS,
            ):
                yield replace(permission, traversable=True)

    @property
    def volume_swap_permissions(self) -> Iterator[EvaluatedPermission]:
        yield from self.identity_only_permissions(EC2_VOLUME_SWAP_ACTIONS)

    def _evaluate_permissions(self) -> Iterator[EvaluatedPermission]:
        yield from self.instance_permissions
        yield from self.ssm_permissions
        yield from self.volume_swap_permissions

    def _meta_candidates(
        self,
        candidates: Iterable[PermissionEdgeCandidate],
    ) -> Iterator[PermissionEdgeCandidate]:
        for candidate in super()._meta_candidates(candidates):
            if candidate.kind != ek.EC2_CAN_VOLUME_SWAP or self.has_ebs_root_volume:
                yield candidate
