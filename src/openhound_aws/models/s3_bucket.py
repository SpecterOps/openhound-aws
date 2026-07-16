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
    Edge,
    NodeProperties,
    account_contains,
    account_node_id,
)
from openhound_aws.kinds import edges as ek
from openhound_aws.kinds import nodes as nk
from openhound_aws.main import app
from openhound_aws.models._s3_permissions import (
    S3_BUCKET_PERMISSION_ACTIONS,
    S3AuthorizationContext,
    S3PermissionTarget,
    s3_direct_policy_candidates,
    s3_identity_permission_candidates,
    s3_independent_source_candidate,
    s3_policy_is_public,
    s3_policy_statement_rows,
    s3_wildcard_policy_candidates,
)
from openhound_aws.models.iam import ResourcePolicy
from openhound_aws.permissions import (
    BoundaryMode,
    PermissionEdgeCandidate,
    ResourcePolicyStatementRow,
    finalize_permission_candidates,
    permission_edge,
    permission_edge_definitions,
)

S3_ACL_PERMISSION_ACTIONS = {
    "READ": frozenset({"s3:ListBucket"}),
    "WRITE": frozenset({"s3:PutObject"}),
    "READ_ACP": frozenset({"s3:GetBucketAcl"}),
    "WRITE_ACP": frozenset({"s3:PutBucketAcl"}),
    "FULL_CONTROL": frozenset(
        {
            "s3:ListBucket",
            "s3:PutObject",
            "s3:GetBucketAcl",
            "s3:PutBucketAcl",
        }
    ),
}
PUBLIC_ACL_GROUPS = frozenset({"AllUsers", "AuthenticatedUsers"})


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
            "s3:bucket", S3_BUCKET_PERMISSION_ACTIONS
        ),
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

    def _permission_target(self, action: str) -> S3PermissionTarget | None:
        if action not in S3_BUCKET_PERMISSION_ACTIONS:
            return None
        return S3PermissionTarget(
            action=action,
            evaluation_arn=(
                f"{self.arn}/*" if action == "s3:PutObject" else self.arn
            ),
            edge_arn=self.arn,
            account_id=self.account_id,
            resource_type=self.resource_type,
        )

    def _permission_targets(self) -> Iterator[S3PermissionTarget]:
        for action in sorted(S3_BUCKET_PERMISSION_ACTIONS):
            target = self._permission_target(action)
            if target is not None:
                yield target

    def _acl_actions(self, context: S3AuthorizationContext) -> frozenset[str]:
        if (
            context.object_ownership == "BucketOwnerEnforced"
            or context.ignore_public_acls
            or not isinstance(self.acl, dict)
        ):
            return frozenset()

        actions: set[str] = set()
        for grant in self.acl.get("Grants", []):
            if not isinstance(grant, dict):
                continue
            grantee = grant.get("Grantee")
            if not isinstance(grantee, dict) or grantee.get("Type") != "Group":
                continue
            uri = grantee.get("URI")
            if not isinstance(uri, str):
                continue
            if uri.rsplit("/", 1)[-1] not in PUBLIC_ACL_GROUPS:
                continue
            permission = grant.get("Permission")
            if isinstance(permission, str):
                actions.update(S3_ACL_PERMISSION_ACTIONS.get(permission, ()))
        return frozenset(actions)

    def _acl_permission_candidates(
        self,
        statements: tuple[ResourcePolicyStatementRow, ...],
        context: S3AuthorizationContext,
        policy_is_public: bool,
    ) -> Iterator[PermissionEdgeCandidate]:
        for action in sorted(self._acl_actions(context)):
            target = self._permission_target(action)
            if target is None:
                continue
            for principal_arn, principal_account_id, _ in self._lookup.iam_principals():
                if (
                    principal_account_id != self.account_id
                    and context.restrict_public_buckets
                    and policy_is_public
                ):
                    continue
                candidate = s3_independent_source_candidate(
                    self._lookup,
                    statements,
                    target,
                    principal_arn,
                    principal_account_id,
                    boundary_mode=BoundaryMode.DENY_ONLY,
                    require_policy_allow=False,
                )
                if candidate is not None:
                    yield candidate

    def _permission_candidates(self) -> Iterator[PermissionEdgeCandidate]:
        statements = s3_policy_statement_rows(self._lookup, self.arn)
        context = S3AuthorizationContext.from_bucket(
            self._lookup,
            self.arn,
            self.account_id,
        )
        policy_is_public = s3_policy_is_public(statements)
        for source_candidates in (
            s3_identity_permission_candidates(
                self._lookup,
                statements,
                self._lookup.permissions_for_resource(self.arn),
                self._permission_target,
                restrict_cross_account=(
                    context.restrict_public_buckets and policy_is_public
                ),
            ),
            s3_direct_policy_candidates(
                self._lookup,
                statements,
                self._permission_targets(),
            ),
            s3_wildcard_policy_candidates(
                self._lookup,
                statements,
                self._permission_targets(),
            ),
            self._acl_permission_candidates(
                statements,
                context,
                policy_is_public,
            ),
        ):
            yield from source_candidates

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
    def _containment_edges(self) -> Iterator[Edge]:
        yield account_contains(self.as_node)

    @property
    def _permission_edges(self) -> Iterator[Edge]:
        for candidate in finalize_permission_candidates(
            self._permission_candidates()
        ):
            yield permission_edge(candidate)

    @property
    def edges(self) -> Iterator[Edge]:
        yield from self._containment_edges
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
