from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from functools import cached_property
from typing import TYPE_CHECKING, Any

from openhound_aws.permissions.base import ResourcePolicyPermissions
from openhound_aws.permissions.catalog import actions_for_resource_type
from openhound_aws.permissions.evidence import ConditionEvidence
from openhound_aws.permissions.types import (
    BoundaryMode,
    EvaluatedPermission,
    PermissionRequest,
    ProvisionalPermission,
    ResourcePolicyStatementRow,
)
from openhound_aws.statements import parse_statement

if TYPE_CHECKING:
    from openhound_aws.lookup import AWSLookup

S3_BUCKET_PERMISSION_ACTIONS = actions_for_resource_type("s3:bucket") | {"s3:PutObject"}
S3_OBJECT_PERMISSION_ACTIONS = actions_for_resource_type("s3:object")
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


@dataclass(frozen=True, slots=True)
class S3AuthorizationContext:
    object_ownership: str | None = None
    ignore_public_acls: bool = False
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
        """Build the S3 authorization request against the policy-matching ARN."""
        return PermissionRequest(
            principal_arn=principal_arn,
            principal_account_id=principal_account_id,
            action=self.action,
            resource_arn=self.evaluation_arn,
            resource_account_id=self.account_id,
        )

    def permission(
        self,
        principal_arn: str,
        principal_account_id: str,
        condition_evidence: ConditionEvidence | None = None,
    ) -> EvaluatedPermission:
        """Project an accepted S3 request to its collected bucket or object ARN."""
        return EvaluatedPermission(
            principal_arn=principal_arn,
            principal_account_id=principal_account_id,
            action=self.action,
            resource_arn=self.edge_arn,
            resource_account_id=self.account_id,
            resource_type=self.resource_type,
            condition_evidence=condition_evidence or ConditionEvidence(),
        )


class S3Permissions(ResourcePolicyPermissions):
    def __init__(
        self,
        resource_arn: str,
        resource_account_id: str,
        resource_type: str,
        lookup: "AWSLookup",
        *,
        acl: dict[str, Any] | None = None,
        policy_is_public: bool | None = None,
    ) -> None:
        """Bind S3 policy and ACL evaluation to one bucket or object."""
        super().__init__(resource_arn, resource_account_id, resource_type, lookup)
        self.acl = acl
        self.policy_is_public = policy_is_public

    @property
    def _bucket_arn(self) -> str:
        """Return the bucket ARN that owns policy for this S3 target."""
        return self.resource_arn.split("/", 1)[0]

    @property
    def statement_resource_arn(self) -> str:
        """Read object authorization statements from the parent bucket policy."""
        return self._bucket_arn

    @cached_property
    def auth_context(self) -> S3AuthorizationContext:
        """Return effective ownership and public-access controls for the bucket."""
        values = self.lookup.s3_bucket_authorization_context(
            self._bucket_arn,
            self.resource_account_id,
        )
        return (
            S3AuthorizationContext(*values)
            if values is not None
            else S3AuthorizationContext()
        )

    @cached_property
    def is_public(self) -> bool:
        """Return AWS policy-public status, with a conservative statement fallback."""
        if self.policy_is_public is not None:
            return self.policy_is_public

        # Preserve the previous conservative behavior when policy status could not
        # be collected. AWS's policy status remains authoritative when available.
        for row in self.statements:
            statement = parse_statement(row.statement_json)
            if (
                statement is not None
                and statement.is_allow
                and "*" in statement.aws_principals
            ):
                return True
        return False

    def target(self, action: str) -> S3PermissionTarget | None:
        """Resolve the S3 policy ARN and graph ARN governed by an action."""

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
        """Enumerate S3 action targets used to discover direct policy grants."""
        actions = (
            S3_BUCKET_PERMISSION_ACTIONS
            if self.resource_type == "s3:bucket"
            else S3_OBJECT_PERMISSION_ACTIONS
        )
        for action in sorted(actions):
            target = self.target(action)
            if target is not None:
                yield target

    def identity_permission(
        self, permission: ProvisionalPermission, target: S3PermissionTarget
    ) -> EvaluatedPermission | None:
        """Evaluate an IAM-approved S3 request against applicable bucket policy.

        A same-account request with no bucket policy needs no additional Allow or
        Deny evaluation. Cross-account requests always require a bucket-policy
        Allow, while same-account requests with a policy still evaluate its
        explicit Denies.
        """
        same_account = permission.principal_account_id == target.account_id
        if not permission.resource_has_policy:
            if not same_account:
                return None
            return target.permission(
                permission.principal_arn,
                permission.principal_account_id,
                permission.condition_evidence,
            )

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
            require_allow=not same_account,
        )
        if not decision.allowed:
            return None

        return target.permission(
            permission.principal_arn,
            permission.principal_account_id,
            permission.condition_evidence.require(
                decision.condition_evidence,
            ),
        )

    def independent_source_permission(
        self,
        target: S3PermissionTarget,
        principal_arn: str,
        principal_account_id: str,
        *,
        boundary_mode: BoundaryMode,
        require_policy_allow: bool,
        statements: Iterable[ResourcePolicyStatementRow] | None = None,
    ) -> EvaluatedPermission | None:
        """Apply generic AWS ceilings to an S3 policy or ACL grant."""
        decision = self.evaluate_direct_grant(
            target.request(principal_arn, principal_account_id),
            boundary_mode,
            require_policy_allow=require_policy_allow,
            statements=statements,
        )
        if not decision.allowed:
            return None
        return target.permission(
            principal_arn,
            principal_account_id,
            decision.condition_evidence,
        )

    def _identity_permissions(self) -> Iterator[EvaluatedPermission]:
        """Evaluate provisional IAM permissions for supported S3 actions."""

        for permission in self.permissions:
            # Create a valid target to evaluate against, depends if the source is a
            # S3 Bucket, or S3 Object, and the action is supported in our edge mapping.
            target = self.target(permission.action)
            if target is None:
                continue

            evaluated = self.identity_permission(permission, target)
            if evaluated is not None:
                yield evaluated

    def _direct_policy_permissions(self) -> Iterator[EvaluatedPermission]:
        """Evaluate exact same-account IAM principals named by bucket policy."""
        for target in self._targets():
            for principal_arn in self.exact_principals(
                target.action,
                target.evaluation_arn,
            ):
                principal_account_id = self.principal_account_id(principal_arn)
                if principal_account_id != target.account_id:
                    continue
                permission = self.independent_source_permission(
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
                if permission is not None:
                    yield permission

    def _wildcard_policy_permissions(self) -> Iterator[EvaluatedPermission]:
        """Evaluate broad bucket-policy principals against collected IAM nodes."""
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
                permission = self.independent_source_permission(
                    target,
                    principal_arn,
                    principal_account_id,
                    boundary_mode=BoundaryMode.DENY_ONLY,
                    require_policy_allow=True,
                    statements=wildcard_statements,
                )
                if permission is not None:
                    yield permission

    def _acl_actions(self) -> frozenset[str]:
        """Translate effective public bucket ACL grants to supported S3 actions."""
        context = self.auth_context
        if (
            self.resource_type != "s3:bucket"
            or context.object_ownership == "BucketOwnerEnforced"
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

    def _acl_permissions(self) -> Iterator[EvaluatedPermission]:
        """Evaluate public bucket ACLs as an independent authorization source."""
        context = self.auth_context
        for action in sorted(self._acl_actions()):
            target = self.target(action)
            if target is None:
                continue
            for principal_arn, principal_account_id, _ in self.lookup.iam_principals():
                if (
                    principal_account_id != self.resource_account_id
                    and context.restrict_public_buckets
                    and self.is_public
                ):
                    continue
                permission = self.independent_source_permission(
                    target,
                    principal_arn,
                    principal_account_id,
                    boundary_mode=BoundaryMode.DENY_ONLY,
                    require_policy_allow=False,
                )
                if permission is not None:
                    yield permission

    def _evaluate_permissions(self) -> Iterator[EvaluatedPermission]:
        """Combine IAM, bucket-policy, wildcard-policy, and ACL authorization."""
        yield from self._identity_permissions()
        yield from self._direct_policy_permissions()
        yield from self._wildcard_policy_permissions()
        yield from self._acl_permissions()
