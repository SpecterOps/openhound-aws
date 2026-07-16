from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import TYPE_CHECKING

from pydantic import ValidationError

from openhound_aws.kinds.mapping import ACTION_TO_EDGE_KIND
from openhound_aws.permissions import (
    BoundaryMode,
    PermissionEdgeCandidate,
    PermissionRequest,
    ProvisionalPermission,
    ResourcePolicyStatementRow,
    evaluate_direct_grant_constraints,
    evaluate_resource_policy_statements,
    exact_resource_policy_principals,
    merge_condition_evidence,
    primitive_edge_candidate,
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

    @classmethod
    def from_bucket(
        cls,
        lookup: "AWSLookup",
        bucket_arn: str,
        account_id: str,
    ) -> "S3AuthorizationContext":
        values = lookup.s3_bucket_authorization_context(bucket_arn, account_id)
        return cls(*values) if values is not None else cls()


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


def s3_policy_statement_rows(
    lookup: "AWSLookup",
    resource_arn: str,
) -> tuple[ResourcePolicyStatementRow, ...]:
    return tuple(
        row
        for row in lookup.resource_policy_statements(resource_arn)
        if row.policy_eval_type == "resource"
        and row.resource_type == "s3:bucket"
    )


def s3_policy_is_public(
    statements: tuple[ResourcePolicyStatementRow, ...],
) -> bool:
    for row in statements:
        try:
            statement = Statement.model_validate_json(row.statement_json)
        except ValidationError:
            continue
        if statement.is_allow and "*" in statement.aws_principals:
            return True
    return False


def s3_identity_permission_candidates(
    lookup: "AWSLookup",
    statements: tuple[ResourcePolicyStatementRow, ...],
    permissions: tuple[ProvisionalPermission, ...],
    target_for: Callable[[str], S3PermissionTarget | None],
    *,
    restrict_cross_account: bool,
) -> Iterator[PermissionEdgeCandidate]:
    for permission in permissions:
        target = target_for(permission.action)
        if target is None:
            continue
        if (
            restrict_cross_account
            and permission.principal_account_id != target.account_id
        ):
            continue
        decision = evaluate_resource_policy_statements(
            lookup,
            statements,
            target.request(
                permission.principal_arn,
                permission.principal_account_id,
            ),
            require_allow=(permission.principal_account_id != target.account_id),
        )
        if not decision.allowed:
            continue
        provisional_candidate = primitive_edge_candidate(permission)
        if provisional_candidate is None:
            continue
        yield PermissionEdgeCandidate(
            principal_arn=provisional_candidate.principal_arn,
            resource_arn=target.edge_arn,
            resource_type=target.resource_type,
            kind=provisional_candidate.kind,
            conditions=merge_condition_evidence(
                provisional_candidate.conditions,
                decision.conditions,
            ),
        )


def s3_direct_policy_candidates(
    lookup: "AWSLookup",
    statements: tuple[ResourcePolicyStatementRow, ...],
    targets: Iterator[S3PermissionTarget],
) -> Iterator[PermissionEdgeCandidate]:
    for target in targets:
        for principal_arn in exact_resource_policy_principals(
            statements,
            target.action,
            target.evaluation_arn,
        ):
            principal_values = lookup.principal_condition_values(principal_arn)
            principal_account_id = (
                principal_values[0] if principal_values else None
            )
            if principal_account_id != target.account_id:
                continue
            candidate = s3_independent_source_candidate(
                lookup,
                statements,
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


def s3_independent_source_candidate(
    lookup: "AWSLookup",
    statements: tuple[ResourcePolicyStatementRow, ...],
    target: S3PermissionTarget,
    principal_arn: str,
    principal_account_id: str,
    *,
    boundary_mode: BoundaryMode,
    require_policy_allow: bool,
) -> PermissionEdgeCandidate | None:
    request = target.request(principal_arn, principal_account_id)
    policy_decision = evaluate_resource_policy_statements(
        lookup,
        statements,
        request,
        require_allow=require_policy_allow,
    )
    if not policy_decision.allowed:
        return None
    constraint_decision = evaluate_direct_grant_constraints(
        lookup,
        request,
        boundary_mode,
    )
    if not constraint_decision.allowed:
        return None
    return target.candidate(
        principal_arn,
        merge_condition_evidence(
            policy_decision.conditions,
            constraint_decision.conditions,
        ),
    )
