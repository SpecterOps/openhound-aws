from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from datetime import datetime
from typing import ClassVar

from dlt.common.libs.pydantic import DltConfig
from openhound.core.asset import BaseAsset, EdgeDef, NodeDef
from pydantic import BaseModel, ConfigDict, Field

from openhound_aws.graph import AWSNode, Edge, EdgePath, NodeProperties, account_node_id
from openhound_aws.kinds import edges as ek
from openhound_aws.kinds import nodes as nk
from openhound_aws.main import app
from openhound_aws.permissions.edges import (
    finalized_permission_edges,
    permission_edge,
    permission_edge_definitions,
)
from openhound_aws.permissions.s3_permissions import (
    S3_OBJECT_PERMISSION_ACTIONS,
    S3Permissions,
)


class S3ObjectData(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    key: str = Field(alias="Key")
    size: int | None = Field(alias="Size", default=None)
    last_modified: datetime | None = Field(alias="LastModified", default=None)
    storage_class: str | None = Field(alias="StorageClass", default=None)
    etag: str | None = Field(alias="ETag", default=None)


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
        ),
        *permission_edge_definitions(
            "s3:object",
            S3_OBJECT_PERMISSION_ACTIONS,
        ),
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
    has_bucket_policy: bool | None = Field(alias="HasBucketPolicy", default=None)
    policy_is_public: bool | None = Field(alias="PolicyIsPublic", default=None)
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
    def _contains_edge(self) -> Iterator[Edge]:
        yield Edge(
            kind=ek.CONTAINS,
            start=EdgePath(value=self.bucket_arn, match_by="id"),
            end=EdgePath(value=self.as_node.id, match_by="id"),
        )

    @classmethod
    def identity_final_permission_edges(
            cls,
            rows: Iterable[tuple],
    ) -> Iterator[Edge]:
        """Project SQL-final permissions targeting an S3 object."""
        yield from finalized_permission_edges(rows, cls.resource_type)

    @property
    def _permission_edges(self) -> Iterator[Edge]:
        if self.has_bucket_policy is False:
            return

        permissions = S3Permissions(
            self.arn,
            self.account_id,
            self.resource_type,
            self._lookup,
            policy_is_public=self.policy_is_public,
        )
        for candidate in permissions.permission_candidates:
            yield permission_edge(candidate)

    @property
    def edges(self) -> Iterator[Edge]:
        yield from self._contains_edge
        # yield from self._permission_edges
