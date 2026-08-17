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
    NodeProperties,
    account_contains,
    account_node_id,
)
from openhound_aws.kinds import edges as ek
from openhound_aws.kinds import nodes as nk
from openhound_aws.main import app
from openhound_aws.models.iam import ResourcePolicy
from openhound_aws.permissions.edges import (
    finalized_permission_edges,
    permission_edge,
    permission_edge_definitions,
)
from openhound_aws.permissions.s3_permissions import (
    S3_BUCKET_PERMISSION_ACTIONS,
    S3_OBJECT_PERMISSION_ACTIONS,
    S3_OBJECT_PERMISSION_EDGE_KINDS,
    S3Permissions,
)

S3_COLLECTED_OBJECT_REPLAY_EDGE_KINDS = S3_OBJECT_PERMISSION_EDGE_KINDS


class S3BucketData(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    name: str = Field(alias="Name")
    creation_date: datetime | None = Field(alias="CreationDate", default=None)


@dataclass
class S3BucketProperties(NodeProperties):
    """Properties for the S3 bucket node.

    Attributes:
        bucket_name: Native S3 bucket name.
        creation_date: Timestamp when the bucket was created.
        bucket_policy: JSON-encoded S3 bucket policy.
        acl: JSON-encoded S3 bucket access control list.
        public_access_block: JSON-encoded bucket public access block configuration.
        ownership_controls: JSON-encoded S3 bucket ownership controls.
        tags: S3 bucket tags formatted as `key=value` strings.
    """

    bucket_name: str
    creation_date: str | None = None
    bucket_policy: str | None = None
    acl: str | None = None
    public_access_block: str | None = None
    ownership_controls: str | None = None
    tags: list[str] | None = None


class BucketTags(BaseModel):
    key: str | None = Field(alias="Key")
    value: str | None = Field(alias="Value")


@app.asset(
    description="AWS S3 bucket asset, returns a node representing an S3 bucket.",
    node=NodeDef(
        kind=nk.S3_BUCKET,
        properties=S3BucketProperties,
        description="AWS S3 bucket node",
        icon="bucket",
        color="#22C55E",
    ),
    edges=[
        EdgeDef(
            start=nk.ACCOUNT,
            end=nk.S3_BUCKET,
            kind=ek.CONTAINS,
            description="AWS account contains S3 bucket",
        ),
        *permission_edge_definitions(
            "s3:bucket",
            S3_BUCKET_PERMISSION_ACTIONS,
        ),
        *permission_edge_definitions(
            "s3:object",
            S3_OBJECT_PERMISSION_ACTIONS,
        ),
    ],
)
class S3Bucket(BaseAsset):
    """Represent a bucket and permissions owned by its graph node.

    An object-action edge ending at this node represents authorization against
    the modeled object namespace for the bucket. It does not assert access to
    every concrete object key.
    """

    model_config = ConfigDict(populate_by_name=True)
    dlt_config: ClassVar[DltConfig] = {"return_validated_models": True}
    service: ClassVar[str] = "s3"
    resource_type: ClassVar[str] = "s3:bucket"

    account_id: str = Field(alias="AccountId")
    arn: str = Field(alias="Arn")
    region: str = Field(alias="Region")
    bucket: S3BucketData = Field(alias="Bucket")
    policy: ResourcePolicy | None = Field(alias="Policy", default=None)
    has_bucket_policy: bool | None = Field(alias="HasBucketPolicy", default=None)
    policy_is_public: bool | None = Field(alias="PolicyIsPublic", default=None)
    acl: dict | None = Field(alias="Acl", default=None)
    public_access_block: dict | None = Field(
        alias="PublicAccessBlockConfiguration", default=None
    )
    ownership_controls: dict | None = Field(alias="OwnershipControls", default=None)
    tags: list[BucketTags] = Field(alias="Tags", default_factory=list)
    tags_known: bool = Field(alias="TagsKnown", default=False)

    @property
    def tags_flat(self) -> list[str] | None:
        if not self.tags:
            return None

        return [f"{tag.key}={tag.value}" for tag in self.tags]

    @property
    def as_node(self) -> AWSNode:
        properties = S3BucketProperties(
            name=f"{self.account_id}:{self.bucket.name}",
            displayname=self.bucket.name,
            account_id=self.account_id,
            region=self.region,
            arn=self.arn,
            environmentid=account_node_id(self.account_id),
            creation_date=(
                self.bucket.creation_date.isoformat()
                if self.bucket.creation_date
                else None
            ),
            bucket_name=self.bucket.name,
            bucket_policy=self.policy.model_dump_json(by_alias=True, exclude_none=True)
            if self.policy
            else None,
            acl=json.dumps(self.acl) if self.acl else None,
            public_access_block=json.dumps(self.public_access_block)
            if self.public_access_block
            else None,
            ownership_controls=json.dumps(self.ownership_controls)
            if self.ownership_controls
            else None,
            tags=self.tags_flat,
        )
        return AWSNode(kinds=[nk.S3_BUCKET], properties=properties)

    @property
    def _containment_edges(self) -> Iterator[Edge]:
        yield account_contains(self.as_node)

    @classmethod
    def identity_final_permission_edges(
        cls,
        rows: Iterable[tuple],
    ) -> Iterator[Edge]:
        """Project SQL-final permissions targeting an S3 bucket."""
        yield from finalized_permission_edges(rows, cls.resource_type)

    @property
    def _permission_edges(self) -> Iterator[Edge]:
        permissions = S3Permissions(
            self.arn,
            self.account_id,
            self.resource_type,
            self._lookup,
            policy_is_public=self.policy_is_public,
        )
        covered_namespace_capabilities: set[tuple[str, str]] = set()
        for candidate in permissions.permission_candidates:
            if (
                candidate.resource_type == self.resource_type
                and candidate.kind in S3_OBJECT_PERMISSION_EDGE_KINDS
                and not candidate.condition_evidence
                and candidate.kind not in S3_COLLECTED_OBJECT_REPLAY_EDGE_KINDS
            ):
                covered_namespace_capabilities.add(
                    (candidate.principal_arn, candidate.kind)
                )
            yield permission_edge(candidate)

        object_arns = self._lookup.s3_object_arns(self.arn)
        for candidate in permissions.object_permission_candidates(
            object_arns,
            covered_namespace_capabilities=covered_namespace_capabilities,
        ):
            yield permission_edge(candidate)

    @property
    def edges(self) -> Iterator[Edge]:
        yield from self._containment_edges
        account_dispatch = getattr(
            self._lookup,
            "account_permission_dispatch_available",
            None,
        )
        if not callable(account_dispatch) or not account_dispatch():
            yield from self._permission_edges


@app.asset(description="AWS S3 account public access block support asset.")
class S3AccountPublicAccessBlock(BaseAsset):
    model_config = ConfigDict(populate_by_name=True)

    account_id: str = Field(alias="AccountId")
    region: str = Field(alias="Region")
    public_access_block: dict[str, Any] | None = Field(
        alias="PublicAccessBlockConfiguration", default=None
    )

    @property
    def as_node(self) -> None:
        return None

    @property
    def edges(self) -> Iterator[Edge]:
        yield from ()
