import json
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from datetime import datetime
from typing import Any, ClassVar

from dlt.common.libs.pydantic import DltConfig
from openhound.core.asset import BaseAsset, EdgeDef, NodeDef
from pydantic import BaseModel, ConfigDict, Field

from openhound_aws.graph import (
    AWSNode,
    Edge,
    EdgePath,
    NodeProperties,
    account_contains,
    account_node_id,
)
from openhound_aws.kinds import edges as ek
from openhound_aws.kinds import nodes as nk
from openhound_aws.main import app
from openhound_aws.permissions.ec2_permissions import (
    EC2_INSTANCE_PERMISSION_ACTIONS,
    EC2_PERMISSION_ACTIONS,
    EC2_VOLUME_SWAP_ACTIONS,
    EC2InstancePermissions,
)
from openhound_aws.permissions.edges import (
    finalized_permission_edges,
    permission_edge,
    permission_edge_definitions,
)


class EC2InstanceTags(BaseModel):
    key: str | None = Field(alias="Key")
    value: str | None = Field(alias="Value")


class EC2InstanceProfile(BaseModel):
    arn: str | None = Field(alias="Arn", default=None)
    id: str | None = Field(alias="Id", default=None)


class EC2InstanceData(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    instance_id: str = Field(alias="InstanceId")
    instance_type: str | None = Field(alias="InstanceType", default=None)
    launch_time: datetime | None = Field(alias="LaunchTime", default=None)
    private_ip_address: str | None = Field(alias="PrivateIpAddress", default=None)
    public_ip_address: str | None = Field(alias="PublicIpAddress", default=None)
    vpc_id: str | None = Field(alias="VpcId", default=None)
    subnet_id: str | None = Field(alias="SubnetId", default=None)
    image_id: str | None = Field(alias="ImageId", default=None)
    root_device_name: str | None = Field(alias="RootDeviceName", default=None)
    state: dict[str, Any] | None = Field(alias="State", default=None)
    iam_instance_profile: EC2InstanceProfile | None = Field(
        alias="IamInstanceProfile", default=None
    )
    tags: list[EC2InstanceTags] | None = Field(alias="Tags", default=None)
    security_groups: list[dict[str, Any]] | None = Field(
        alias="SecurityGroups", default=None
    )
    block_device_mappings: list[dict[str, Any]] | None = Field(
        alias="BlockDeviceMappings", default=None
    )


@dataclass
class EC2InstanceProperties(NodeProperties):
    """Properties for the EC2 instance node.

    Attributes:
        instance_id: Native EC2 instance identifier.
        launch_time: Timestamp when the instance was launched.
        instance_type: EC2 instance type.
        state: Current EC2 instance state name.
        vpc_id: VPC identifier containing the instance.
        subnet_id: Subnet identifier containing the instance.
        image_id: AMI identifier used to launch the instance.
        private_ip: Primary private IPv4 address.
        public_ip: Public IPv4 address, when assigned.
        iam_instance_profile_arn: Attached IAM instance profile ARN, when present.
        tags: EC2 tags attached to the instance.
        security_groups: Security groups attached to the instance.
        block_device_mappings: Block device mappings for the instance.
    """

    instance_id: str
    launch_time: str | None = None
    instance_type: str | None = None
    state: str | None = None
    vpc_id: str | None = None
    subnet_id: str | None = None
    image_id: str | None = None
    private_ip: str | None = None
    public_ip: str | None = None
    iam_instance_profile_arn: str | None = None
    tags: list[str] | None = None
    security_groups: str | None = None
    block_device_mappings: str | None = None


@app.asset(
    description="AWS EC2 instance asset, returns a node representing an EC2 instance.",
    node=NodeDef(
        kind=nk.EC2_INSTANCE,
        properties=EC2InstanceProperties,
        description="AWS EC2 instance node",
        icon="server",
        color="#F97316",
    ),
    edges=[
        EdgeDef(
            start=nk.ACCOUNT,
            end=nk.EC2_INSTANCE,
            kind=ek.CONTAINS,
            description="AWS account contains EC2 instance",
        ),
        EdgeDef(
            start=nk.EC2_INSTANCE,
            end=nk.ROLE,
            kind=ek.RUNS_AS,
            description="EC2 instance executes as IAM instance profile role",
        ),
        *permission_edge_definitions(
            "ec2:instance",
            EC2_PERMISSION_ACTIONS,
        ),
    ],
)
class EC2Instance(BaseAsset):
    model_config = ConfigDict(populate_by_name=True)
    dlt_config: ClassVar[DltConfig] = {"return_validated_models": True}
    service: ClassVar[str] = "ec2"
    resource_type: ClassVar[str] = "ec2:instance"

    account_id: str = Field(alias="AccountId")
    region: str = Field(alias="Region")
    arn: str = Field(alias="Arn")
    instance: EC2InstanceData = Field(alias="Instance")

    @property
    def tags_flat(self) -> list[str] | None:
        if not self.instance.tags:
            return None

        return [f"{tag.key}={tag.value}" for tag in self.instance.tags]

    @property
    def display_name(self) -> str:
        for tag in self.instance.tags or []:
            if tag.key == "Name" and tag.value:
                return tag.value
        return self.instance.instance_id

    @property
    def state_name(self) -> str | None:
        if self.instance.state:
            return self.instance.state.get("Name")
        return None

    @property
    def iam_instance_profile_arn(self) -> str | None:
        if self.instance.iam_instance_profile:
            return self.instance.iam_instance_profile.arn
        return None

    @property
    def has_ebs_root_volume(self) -> bool:
        root_device_name = self.instance.root_device_name
        if root_device_name is None:
            return False
        for mapping in self.instance.block_device_mappings or []:
            if mapping.get("DeviceName") != root_device_name:
                continue
            ebs = mapping.get("Ebs")
            return isinstance(ebs, dict) and bool(ebs.get("VolumeId"))
        return False

    @property
    def as_node(self) -> AWSNode:
        properties = EC2InstanceProperties(
            name=f"{self.account_id}:{self.display_name}",
            displayname=self.display_name,
            account_id=self.account_id,
            region=self.region,
            arn=self.arn,
            environmentid=account_node_id(self.account_id),
            launch_time=(
                self.instance.launch_time.isoformat()
                if self.instance.launch_time
                else None
            ),
            instance_id=self.instance.instance_id,
            instance_type=self.instance.instance_type,
            state=self.state_name,
            vpc_id=self.instance.vpc_id,
            subnet_id=self.instance.subnet_id,
            image_id=self.instance.image_id,
            private_ip=self.instance.private_ip_address,
            public_ip=self.instance.public_ip_address,
            iam_instance_profile_arn=self.iam_instance_profile_arn,
            tags=self.tags_flat,
            security_groups=(
                json.dumps(self.instance.security_groups)
                if self.instance.security_groups
                else None
            ),
        )
        return AWSNode(kinds=[nk.EC2_INSTANCE], properties=properties)

    @property
    def _containment_edges(self) -> Iterator[Edge]:
        yield account_contains(self.as_node)

    @property
    def _runs_as_edges(self) -> Iterator[Edge]:
        if self.iam_instance_profile_arn:
            role_arn = self._lookup.instance_profile_role(
                self.account_id, self.iam_instance_profile_arn
            )
            if role_arn:
                yield Edge(
                    kind=ek.RUNS_AS,
                    start=EdgePath(value=self.as_node.id, match_by="id"),
                    end=EdgePath(value=role_arn, match_by="id"),
                )

    @classmethod
    def identity_final_permission_edges(
        cls,
        rows: Iterable[tuple],
    ) -> Iterator[Edge]:
        """Project ordinary EC2 permissions while deferring stateful actions."""

        def ordinary_rows() -> Iterator[tuple]:
            for row in rows:
                action = row[2]
                if action in EC2_VOLUME_SWAP_ACTIONS:
                    continue
                if action not in EC2_INSTANCE_PERMISSION_ACTIONS:
                    raise ValueError(
                        f"Unsupported identity-final EC2 action '{action}'"
                    )
                yield row

        yield from finalized_permission_edges(ordinary_rows(), cls.resource_type)

    @property
    def _permission_edges(self) -> Iterator[Edge]:
        permissions = EC2InstancePermissions(
            self.arn,
            self.account_id,
            self.region,
            self.instance.instance_id,
            self.has_ebs_root_volume,
            self._lookup,
        )
        for candidate in permissions.permission_candidates:
            yield permission_edge(candidate)

    @property
    def edges(self) -> Iterator[Edge]:
        yield from self._containment_edges
        yield from self._runs_as_edges
        account_dispatch = getattr(
            self._lookup,
            "account_permission_dispatch_available",
            None,
        )
        if not callable(account_dispatch) or not account_dispatch():
            yield from self._permission_edges
