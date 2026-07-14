import json
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime
from typing import Any, ClassVar

from dlt.common.libs.pydantic import DltConfig
from openhound.core.asset import BaseAsset, EdgeDef, NodeDef
from pydantic import BaseModel, ConfigDict, Field

from openhound_aws.graph import (
    AWSNode,
    ConditionalEdgePath,
    Edge,
    EdgePath,
    NodeProperties,
    PropertyMatch,
    account_contains,
    account_node_id,
)
from openhound_aws.kinds import edges as ek
from openhound_aws.kinds import nodes as nk
from openhound_aws.main import app
from openhound_aws.models.iam import ResourcePolicy


class S3BucketData(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    name: str = Field(alias="Name")
    creation_date: datetime | None = Field(alias="CreationDate", default=None)


class S3ObjectData(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    key: str = Field(alias="Key")
    size: int | None = Field(alias="Size", default=None)
    last_modified: datetime | None = Field(alias="LastModified", default=None)
    storage_class: str | None = Field(alias="StorageClass", default=None)
    etag: str | None = Field(alias="ETag", default=None)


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
        )
    ],
)
class S3Bucket(BaseAsset):
    model_config = ConfigDict(populate_by_name=True)
    dlt_config: ClassVar[DltConfig] = {"return_validated_models": True}
    service: ClassVar[str] = "s3"
    resource_type: ClassVar[str] = "s3:bucket"

    account_id: str = Field(alias="AccountId")
    arn: str = Field(alias="Arn")
    region: str = Field(alias="Region")
    bucket: S3BucketData = Field(alias="Bucket")
    policy: ResourcePolicy | None = Field(alias="Policy", default=None)
    acl: dict | None = Field(alias="Acl", default=None)
    public_access_block: dict | None = Field(
        alias="PublicAccessBlockConfiguration", default=None
    )
    ownership_controls: dict | None = Field(alias="OwnershipControls", default=None)
    tags: list[BucketTags] = Field(alias="Tags", default_factory=list)

    @property
    def tags_flat(self) -> list[str] | None:
        if not self.tags:
            return None

        return [f"{tag.key}={tag.value}" for tag in self.tags]

    @property
    def as_node(self) -> AWSNode:
        properties = S3BucketProperties(
            name=self.bucket.name,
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
    def edges(self) -> Iterator[Edge]:
        yield account_contains(self.as_node)


@dataclass
class S3ObjectProperties(NodeProperties):
    """Properties for the S3 object node.

    Attributes:
        bucket_name: S3 bucket containing the object.
        bucket_arn: ARN of the S3 bucket containing the object.
        object_key: S3 object key.
        last_modified: Timestamp when the object was last modified.
        size: Object size in bytes.
        storage_class: Object storage class.
        etag: Object ETag.
    """

    bucket_name: str
    bucket_arn: str
    object_key: str
    last_modified: str | None = None
    size: int | None = None
    storage_class: str | None = None
    etag: str | None = None


@app.asset(
    description="AWS S3 object asset, returns a node representing a bounded S3 object inventory item.",
    node=NodeDef(
        kind=nk.S3_OBJECT,
        properties=S3ObjectProperties,
        description="AWS S3 object node",
        icon="file",
        color="#86EFAC",
    ),
    edges=[
        EdgeDef(
            start=nk.S3_BUCKET,
            end=nk.S3_OBJECT,
            kind=ek.CONTAINS,
            description="S3 bucket contains object",
        )
    ],
)
class S3Object(BaseAsset):
    model_config = ConfigDict(populate_by_name=True)
    dlt_config: ClassVar[DltConfig] = {"return_validated_models": True}
    service: ClassVar[str] = "s3"
    resource_type: ClassVar[str] = "s3:object"

    account_id: str = Field(alias="AccountId")
    region: str = Field(alias="Region")
    bucket_name: str = Field(alias="BucketName")
    bucket_arn: str = Field(alias="BucketArn")
    object: S3ObjectData = Field(alias="Object")

    @property
    def arn(self) -> str:
        return f"{self.bucket_arn}/{self.object.key}"

    @property
    def as_node(self) -> AWSNode:
        properties = S3ObjectProperties(
            name=self.object.key,
            displayname=self.object.key,
            account_id=self.account_id,
            region=self.region,
            arn=self.arn,
            environmentid=account_node_id(self.account_id),
            last_modified=(
                self.object.last_modified.isoformat()
                if self.object.last_modified
                else None
            ),
            bucket_name=self.bucket_name,
            bucket_arn=self.bucket_arn,
            object_key=self.object.key,
            size=self.object.size,
            storage_class=self.object.storage_class,
            etag=self.object.etag,
        )
        return AWSNode(kinds=[nk.S3_OBJECT], properties=properties)

    @property
    def _contains_edge(self):
        yield Edge(
            kind=ek.CONTAINS,
            start=ConditionalEdgePath(
                kind=nk.S3_BUCKET,
                property_matchers=[PropertyMatch(key="arn", value=self.bucket_arn)],
            ),
            end=EdgePath(value=self.as_node.id, match_by="id"),
        )

    @property
    def edges(self) -> Iterator[Edge]:
        yield from self._contains_edge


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
