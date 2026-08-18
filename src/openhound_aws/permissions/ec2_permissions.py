from collections.abc import Iterable, Iterator
from dataclasses import replace

from openhound_aws.kinds import edges as ek
from openhound_aws.permissions.base import PermissionProjector
from openhound_aws.permissions.types import EvaluatedPermission, PermissionEdgeCandidate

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


class EC2InstancePermissionProjector(PermissionProjector):
    def __init__(
        self,
        has_ebs_root_volume: bool,
        permission_rows: Iterable[tuple | EvaluatedPermission] = (),
        is_ssm_managed: bool = False,
    ) -> None:
        """Bind finalized EC2 decisions to collected instance state."""
        self.permissions = tuple(
            EvaluatedPermission.from_finalized_lookup_row(row)
            for row in permission_rows
        )
        self.has_ebs_root_volume = has_ebs_root_volume
        self._is_ssm_managed = is_ssm_managed

    def _same_account_permissions(
        self,
        actions: frozenset[str],
    ) -> Iterator[EvaluatedPermission]:
        """Return finalized actions valid for the owning account."""
        yield from (
            permission
            for permission in self.permissions
            if permission.action in actions
            and permission.principal_account_id == permission.resource_account_id
        )

    @property
    def is_ssm_managed(self) -> bool:
        return self._is_ssm_managed

    @property
    def ssm_permissions(self) -> Iterator[EvaluatedPermission]:
        if not self.is_ssm_managed:
            return

        for permission in self._same_account_permissions(
            SSM_MANAGED_INSTANCE_ACTIONS
        ):
            yield replace(permission, traversable=True)

    @property
    def volume_swap_permissions(self) -> Iterator[EvaluatedPermission]:
        yield from self._same_account_permissions(EC2_VOLUME_SWAP_ACTIONS)

    def _evaluate_permissions(self) -> Iterator[EvaluatedPermission]:
        yield from self.ssm_permissions
        yield from self.volume_swap_permissions

    @property
    def permission_candidates(self) -> Iterator[PermissionEdgeCandidate]:
        """Project state-filtered EC2 permissions into graph candidates."""
        yield from self.project(self._evaluate_permissions())

    def _meta_candidates(
        self,
        candidates: dict[str, PermissionEdgeCandidate],
    ) -> Iterator[PermissionEdgeCandidate]:
        for candidate in super()._meta_candidates(candidates):
            if candidate.kind != ek.EC2_CAN_VOLUME_SWAP or self.has_ebs_root_volume:
                yield candidate
