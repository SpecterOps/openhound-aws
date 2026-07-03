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
    model_config = ConfigDict(extra="allow", populate_by_name=True)

    name: str = Field(alias="Name")
    creation_date: datetime | None = Field(alias="CreationDate", default=None)


class S3ObjectData(BaseModel):
    model_config = ConfigDict(extra="allow", populate_by_name=True)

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
    """

    bucket_name: str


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
    model_config = ConfigDict(extra="allow", populate_by_name=True)
    dlt_config: ClassVar[DltConfig] = {"return_validated_models": True}

    account_id: str = Field(alias="AccountId")
    arn: str = Field(alias="Arn")
    region: str = Field(alias="Region")
    bucket: S3BucketData = Field(alias="Bucket")

    @property
    def as_node(self) -> AWSNode:
        properties = S3BucketProperties(
            name=self.bucket.name,
            displayname=self.bucket.name,
            aws_account_id=self.account_id,
            aws_region=self.region,
            arn=self.arn,
            environmentid=account_node_id(self.account_id),
            created_at=(
                self.bucket.creation_date.isoformat()
                if self.bucket.creation_date
                else None
            ),
            bucket_name=self.bucket.name,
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
        object_key: S3 object key.
        size: Object size in bytes.
        storage_class: Object storage class.
        etag: Object ETag.
    """

    bucket_name: str
    object_key: str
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
    model_config = ConfigDict(extra="allow", populate_by_name=True)
    dlt_config: ClassVar[DltConfig] = {"return_validated_models": True}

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
            aws_account_id=self.account_id,
            aws_region=self.region,
            arn=self.arn,
            environmentid=account_node_id(self.account_id),
            created_at=(
                self.object.last_modified.isoformat()
                if self.object.last_modified
                else None
            ),
            bucket_name=self.bucket_name,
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


class S3BucketSupportAsset(BaseAsset):
    model_config = ConfigDict(extra="allow", populate_by_name=True)

    account_id: str = Field(alias="AccountId")
    region: str = Field(alias="Region")
    bucket_name: str = Field(alias="BucketName")
    bucket_arn: str = Field(alias="BucketArn")

    @property
    def as_node(self) -> None:
        return None

    @property
    def edges(self) -> Iterator[Edge]:
        yield from ()


@app.asset(description="AWS S3 bucket policy support asset.")
class S3BucketPolicy(S3BucketSupportAsset):
    policy: ResourcePolicy | None = Field(alias="Policy", default=None)


@app.asset(description="AWS S3 bucket ACL support asset.")
class S3BucketAcl(S3BucketSupportAsset):
    acl: dict[str, Any] | None = Field(alias="Acl", default=None)


@app.asset(description="AWS S3 bucket public access block support asset.")
class S3BucketPublicAccessBlock(S3BucketSupportAsset):
    public_access_block: dict[str, Any] | None = Field(
        alias="PublicAccessBlockConfiguration", default=None
    )


@app.asset(description="AWS S3 bucket ownership controls support asset.")
class S3BucketOwnershipControls(S3BucketSupportAsset):
    ownership_controls: dict[str, Any] | None = Field(
        alias="OwnershipControls", default=None
    )


@app.asset(description="AWS S3 bucket tag support asset.")
class S3BucketTag(S3BucketSupportAsset):
    tag: dict[str, Any] = Field(alias="Tag")


@app.asset(description="AWS S3 account public access block support asset.")
class S3AccountPublicAccessBlock(BaseAsset):
    model_config = ConfigDict(extra="allow", populate_by_name=True)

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
