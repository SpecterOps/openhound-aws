from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import TYPE_CHECKING

from pydantic import ValidationError

from openhound_aws.kinds.mapping import ACTION_TO_EDGE_KIND
from openhound_aws.permissions.base import ResourcePolicyPermissions
from openhound_aws.permissions.evaluation import merge_condition_evidence
from openhound_aws.permissions.types import (
    BoundaryMode,
    PermissionEdgeCandidate,
    PermissionRequest,
    ProvisionalPermission,
    ResourcePolicyStatementRow,
)
from openhound_aws.statements import Statement

if TYPE_CHECKING:
    from openhound_aws.lookup import AWSLookup

S3_BUCKET_PERMISSION_ACTIONS = frozenset(
    {
        "s3:DeleteBucket",
        "s3:DeleteBucketPolicy",
        "s3:GetBucketAcl",
        "s3:GetBucketPolicy",
        "s3:ListBucket",
        "s3:PutBucketAcl",
        "s3:PutBucketOwnershipControls",
        "s3:PutBucketPolicy",
        "s3:PutBucketPublicAccessBlock",
        "s3:PutObject",
    }
)
S3_OBJECT_PERMISSION_ACTIONS = frozenset(
    {
        "s3:DeleteObject",
        "s3:GetObject",
        "s3:GetObjectAcl",
        "s3:PutObject",
        "s3:PutObjectAcl",
    }
)


@dataclass(frozen=True, slots=True)
class S3AuthorizationContext:
    object_ownership: str | None = None
    block_public_acls: bool = False
    ignore_public_acls: bool = False
    block_public_policy: bool = False
    restrict_public_buckets: bool = False


@dataclass(frozen=True, slots=True)
class S3PermissionTarget:
    action: str
    evaluation_arn: str
    edge_arn: str
    account_id: str
    resource_type: str

    def request(
        self,
        principal_arn: str,
        principal_account_id: str,
    ) -> PermissionRequest:
        return PermissionRequest(
            principal_arn=principal_arn,
            principal_account_id=principal_account_id,
            action=self.action,
            resource_arn=self.evaluation_arn,
            resource_account_id=self.account_id,
        )

    def candidate(
        self,
        principal_arn: str,
        conditions: str = "",
    ) -> PermissionEdgeCandidate | None:
        kind = ACTION_TO_EDGE_KIND.get(self.action)
        if kind is None:
            return None
        return PermissionEdgeCandidate(
            principal_arn=principal_arn,
            resource_arn=self.edge_arn,
            resource_type=self.resource_type,
            kind=kind,
            conditions=conditions,
        )


class S3Permissions(ResourcePolicyPermissions):
    def __init__(
        self,
        resource_arn: str,
        resource_account_id: str,
        resource_type: str,
        lookup: "AWSLookup",
    ) -> None:
        super().__init__(resource_arn, lookup)
        self.resource_account_id = resource_account_id
        self.resource_type = resource_type

        self._is_public: bool | None = None
        self._auth_context: S3AuthorizationContext | None = None

    @property
    def _bucket_arn(self) -> str:
        return self.resource_arn.split("/", 1)[0]

    @property
    def statement_resource_arn(self) -> str:
        return self._bucket_arn

    @property
    def auth_context(self) -> S3AuthorizationContext:
        if self._auth_context is None:
            values = self.lookup.s3_bucket_authorization_context(
                self._bucket_arn,
                self.resource_account_id,
            )
            self._auth_context = (
                S3AuthorizationContext(*values)
                if values is not None
                else S3AuthorizationContext()
            )
        return self._auth_context

    @property
    def is_public(self) -> bool:
        # TODO: Re-evaluate this implementation, if the statement allows "*", this is still not "public public"
        if self._is_public is None:
            self._is_public = False
            for row in self.statements:
                try:
                    statement = Statement.model_validate_json(row.statement_json)
                except ValidationError:
                    continue
                if statement.is_allow and "*" in statement.aws_principals:
                    self._is_public = True
                    break
        return self._is_public

    def target(
        self,
        action: str,
    ) -> S3PermissionTarget | None:
        """Return the target for this permission if the specific action is included in our list of permissions"""

        # If the resource type is a bucket:
        if self.resource_type == "s3:bucket":
            if action not in S3_BUCKET_PERMISSION_ACTIONS:
                return None

            # The PutObject action applies to a different ARN format, which matches the bucket arn prepended with + "/*"
            evaluation_arn = (
                f"{self.resource_arn}/*"
                if action == "s3:PutObject"
                else self.resource_arn
            )

        # If the resource type is a bucket object
        elif self.resource_type == "s3:object":
            if action not in S3_OBJECT_PERMISSION_ACTIONS:
                return None
            evaluation_arn = self.resource_arn

        else:
            return None

        return S3PermissionTarget(
            action=action,
            evaluation_arn=evaluation_arn,
            edge_arn=self.resource_arn,
            account_id=self.resource_account_id,
            resource_type=self.resource_type,
        )

    def _targets(self) -> Iterator[S3PermissionTarget]:
        actions = (
            S3_BUCKET_PERMISSION_ACTIONS
            if self.resource_type == "s3:bucket"
            else S3_OBJECT_PERMISSION_ACTIONS
        )
        for action in sorted(actions):
            target = self.target(action)
            if target is not None:
                yield target

    def identity_candidate(
        self,
        permission: ProvisionalPermission,
        target: S3PermissionTarget,
    ) -> PermissionEdgeCandidate | None:
        restrict_cross_account = (
            self.auth_context.restrict_public_buckets and self.is_public
        )

        # If the bucket restricts cross account access and the source principal is in another account, return None
        if (
            restrict_cross_account
            and permission.principal_account_id != target.account_id
        ):
            return None

        decision = self.evaluate_resource_policy(
            target.request(
                permission.principal_arn,
                permission.principal_account_id,
            ),
            require_allow=(permission.principal_account_id != target.account_id),
        )
        if not decision.allowed:
            return None

        return target.candidate(
            permission.principal_arn,
            merge_condition_evidence(
                permission.conditions,
                decision.conditions,
            ),
        )

    def independent_source_candidate(
        self,
        target: S3PermissionTarget,
        principal_arn: str,
        principal_account_id: str,
        *,
        boundary_mode: BoundaryMode,
        require_policy_allow: bool,
        statements: Iterable[ResourcePolicyStatementRow] | None = None,
    ) -> PermissionEdgeCandidate | None:
        decision = self.evaluate_direct_grant(
            target.request(principal_arn, principal_account_id),
            boundary_mode,
            require_policy_allow=require_policy_allow,
            statements=statements,
        )
        if not decision.allowed:
            return None
        return target.candidate(principal_arn, decision.conditions)

    def _identity_candidates(self) -> Iterator[PermissionEdgeCandidate]:
        """Yields permission "candidates", ie. a principal ith access to the resource before any resource-specific conditions are applied"""

        for permission in self.permissions:
            # Create a valid target to evaluate against, depends if the source is a
            # S3 Bucket, or S3 Object, and the action is supported in our edge mapping.
            target = self.target(permission.action)
            if target is None:
                continue

            candidate = self.identity_candidate(permission, target)
            if candidate is not None:
                yield candidate

    def _direct_policy_candidates(self) -> Iterator[PermissionEdgeCandidate]:
        for target in self._targets():
            for principal_arn in self.exact_principals(
                target.action,
                target.evaluation_arn,
            ):
                principal_account_id = self.principal_account_id(principal_arn)
                if principal_account_id != target.account_id:
                    continue
                candidate = self.independent_source_candidate(
                    target,
                    principal_arn,
                    principal_account_id,
                    boundary_mode=(
                        BoundaryMode.REQUIRE_ALLOW
                        if ":role/" in principal_arn
                        else BoundaryMode.DENY_ONLY
                    ),
                    require_policy_allow=True,
                )
                if candidate is not None:
                    yield candidate

    def _wildcard_policy_candidates(self) -> Iterator[PermissionEdgeCandidate]:
        for target in self._targets():
            wildcard_statements = self.wildcard_statements(
                target.action,
                target.evaluation_arn,
            )
            if not wildcard_statements:
                continue
            for (
                principal_arn,
                principal_account_id,
                _,
            ) in self.lookup.iam_principals():
                if principal_account_id != target.account_id:
                    continue
                candidate = self.independent_source_candidate(
                    target,
                    principal_arn,
                    principal_account_id,
                    boundary_mode=BoundaryMode.DENY_ONLY,
                    require_policy_allow=True,
                    statements=wildcard_statements,
                )
                if candidate is not None:
                    yield candidate

    @property
    def permission_candidates(self) -> Iterator[PermissionEdgeCandidate]:
        yield from self._identity_candidates()
        yield from self._direct_policy_candidates()
        yield from self._wildcard_policy_candidates()
