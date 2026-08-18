import json
import subprocess
import sys
from pathlib import Path
from time import perf_counter

import pytest

import openhound_aws.permissions.constraints as constraint_evaluation
from openhound_aws.kinds import edges as ek
from openhound_aws.models.s3_bucket import S3Bucket
from openhound_aws.models.s3_objects import S3Object
from openhound_aws.permissions.edges import permission_edge
from openhound_aws.permissions.evidence import (
    ConditionAlternative,
    ConditionEvidence,
    ConditionPath,
    ConditionScope,
)
from openhound_aws.permissions.s3_permissions import (
    S3_ACL_PERMISSION_ACTIONS,
    S3_BUCKET_PERMISSION_ACTIONS,
    S3_OBJECT_PERMISSION_ACTIONS,
    S3_OBJECT_PERMISSION_EDGE_KINDS,
    S3AuthorizationContext,
)
from openhound_aws.permissions.s3_permissions import (
    S3Permissions as ProductionS3Permissions,
)
from openhound_aws.permissions.types import (
    BoundaryMode,
    ConstraintPolicyStatementRow,
    PermissionRequest,
    PrincipalConstraintInput,
    ProvisionalPermission,
    ResourcePolicyStatementRow,
    S3PermissionCandidateRow,
)
from openhound_aws.statements import EvaluationContext, parse_statement

ACCOUNT_ID = "123456789012"
OTHER_ACCOUNT_ID = "210987654321"
BUCKET_ARN = "arn:aws:s3:::example"
OBJECT_ARN = f"{BUCKET_ARN}/secret.txt"
USER_ARN = f"arn:aws:iam::{ACCOUNT_ID}:user/alice"
ROLE_ARN = f"arn:aws:iam::{ACCOUNT_ID}:role/app"
OTHER_USER_ARN = f"arn:aws:iam::{OTHER_ACCOUNT_ID}:user/bob"


class S3PermissionLookup:
    def __init__(
        self,
        permissions: tuple[ProvisionalPermission, ...] = (),
        statements: tuple[ResourcePolicyStatementRow, ...] = (),
        constraints: tuple[ConstraintPolicyStatementRow, ...] = (),
        boundary_principals: frozenset[str] = frozenset(),
        principals: tuple[tuple[str, str, str], ...] | None = None,
        authorization_context: (
            tuple[str | None, bool, bool] | tuple[str | None, bool, bool, str, bool]
        ) = (
            "BucketOwnerPreferred",
            False,
            False,
            "[]",
            True,
        ),
        acl: dict | None = None,
        object_arns: tuple[str, ...] = (),
    ) -> None:
        self.permissions = permissions
        self.statements = statements
        self.constraints = constraints
        self.boundary_principals = boundary_principals
        self.principals = principals or ((USER_ARN, ACCOUNT_ID, "IAMUser"),)
        self.authorization_context = authorization_context
        self.acl = acl
        self.object_arns = object_arns
        self.resource_policy_requests: list[str] = []
        self.principal_constraint_batches: list[tuple[str, ...]] = []

    def bind_s3_acl(self, acl: dict | None) -> None:
        self.acl = acl

    def s3_permission_candidates(
        self,
        resource_arn: str,
    ) -> tuple[S3PermissionCandidateRow, ...]:
        resource_type = "s3:object" if "/" in resource_arn[13:] else "s3:bucket"
        actions = (
            S3_BUCKET_PERMISSION_ACTIONS
            if resource_type == "s3:bucket"
            else S3_OBJECT_PERMISSION_ACTIONS
        )
        candidates: list[S3PermissionCandidateRow] = []

        for permission in self.permissions:
            if permission.resource_arn != resource_arn:
                continue
            evaluation_arn = (
                f"{resource_arn}/*"
                if (
                    resource_type == "s3:bucket"
                    and permission.action in S3_OBJECT_PERMISSION_ACTIONS
                )
                else resource_arn
            )
            candidates.append(
                _candidate_row(
                    permission.principal_arn,
                    permission.principal_account_id,
                    permission.action,
                    resource_arn,
                    resource_type,
                    "identity",
                    conditions=permission.condition_evidence.to_json(),
                    evaluation_arn=evaluation_arn,
                    resource_has_policy=permission.resource_has_policy,
                )
            )

        for action in actions:
            evaluation_arn = (
                f"{resource_arn}/*"
                if (
                    resource_type == "s3:bucket"
                    and action in S3_OBJECT_PERMISSION_ACTIONS
                )
                else resource_arn
            )
            for row in self.statements:
                statement = parse_statement(row.statement_json)
                if (
                    statement is None
                    or not statement.is_allow
                    or not statement.matches_action(action)
                    or (
                        not statement.has_resource_policy_variables
                        and not statement.matches_resource(evaluation_arn)
                    )
                ):
                    continue

                for principal_arn in statement.aws_principals:
                    if "*" in principal_arn:
                        continue
                    principal = self.principal_condition_values(principal_arn)
                    if principal is None or principal[0] != ACCOUNT_ID:
                        continue
                    candidates.append(
                        _candidate_row(
                            principal_arn,
                            principal[0],
                            action,
                            resource_arn,
                            resource_type,
                            "resource_policy_exact",
                            statement_id=row.statement_id,
                            boundary_mode=(
                                "require_allow"
                                if ":role/" in principal_arn
                                else "deny_only"
                            ),
                            evaluation_arn=evaluation_arn,
                        )
                    )

                if (
                    "*" not in statement.aws_principals
                    and statement.not_principal is None
                ):
                    continue
                for principal_arn, account_id, _ in self.principals:
                    if account_id != ACCOUNT_ID or not statement.matches_principal(
                        principal_arn
                    ):
                        continue
                    candidates.append(
                        _candidate_row(
                            principal_arn,
                            account_id,
                            action,
                            resource_arn,
                            resource_type,
                            "resource_policy_wildcard",
                            statement_id=row.statement_id,
                            boundary_mode="deny_only",
                            evaluation_arn=evaluation_arn,
                        )
                    )

        object_ownership, ignore_public_acls, _ = self.authorization_context[:3]
        if (
            resource_type == "s3:bucket"
            and isinstance(self.acl, dict)
            and object_ownership != "BucketOwnerEnforced"
            and not ignore_public_acls
        ):
            acl_actions: set[str] = set()
            for grant in self.acl.get("Grants", []):
                grantee = grant.get("Grantee", {})
                uri = grantee.get("URI", "")
                if grantee.get("Type") != "Group" or uri.rsplit("/", 1)[-1] not in {
                    "AllUsers",
                    "AuthenticatedUsers",
                }:
                    continue
                acl_actions.update(
                    S3_ACL_PERMISSION_ACTIONS.get(grant.get("Permission"), ())
                )
            for action in acl_actions:
                for principal_arn, account_id, _ in self.principals:
                    candidates.append(
                        _candidate_row(
                            principal_arn,
                            account_id,
                            action,
                            resource_arn,
                            resource_type,
                            "s3_acl",
                            boundary_mode="deny_only",
                            evaluation_arn=(
                                f"{resource_arn}/*"
                                if action == "s3:PutObject"
                                else resource_arn
                            ),
                        )
                    )

        return tuple(
            sorted(
                candidates,
                key=lambda row: (
                    row.principal_arn,
                    row.action,
                    row.authorization_source,
                    row.statement_id or "",
                ),
            )
        )

    def permissions_for_resource(
        self, resource_arn: str
    ) -> tuple[ProvisionalPermission, ...]:
        return tuple(
            permission
            for permission in self.permissions
            if permission.resource_arn == resource_arn
        )

    def resource_policy_statements(
        self, resource_arn: str
    ) -> tuple[ResourcePolicyStatementRow, ...]:
        self.resource_policy_requests.append(resource_arn)
        return self.statements

    def principal_condition_values(
        self, principal_arn: str
    ) -> tuple[str, str, str, str] | None:
        values = {
            USER_ARN: (ACCOUNT_ID, "IAMUser", "alice", "AIDAALICE"),
            ROLE_ARN: (ACCOUNT_ID, "AssumedRole", "app", "AROAAPP"),
            OTHER_USER_ARN: (
                OTHER_ACCOUNT_ID,
                "IAMUser",
                "bob",
                "AIDABOB",
            ),
        }
        return values.get(principal_arn)

    def account_organization(self, account_id: str) -> tuple[str, str, str] | None:
        return None

    def permission_boundary(self, principal_arn: str) -> str | None:
        if principal_arn in self.boundary_principals:
            return f"arn:aws:iam::{ACCOUNT_ID}:policy/Boundary"
        return None

    def principal_constraint_statements(
        self, principal_arn: str
    ) -> tuple[ConstraintPolicyStatementRow, ...]:
        identity_rows = tuple(
            _constraint_row(
                {
                    "Effect": "Allow",
                    "Action": permission.action,
                    "Resource": permission.resource_arn,
                }
            )
            for permission in self.permissions
            if permission.principal_arn == principal_arn
            and permission.resource_type == "s3:object"
        )
        return (*identity_rows, *self.constraints)

    def principal_constraint_inputs(
        self,
        principal_arns: tuple[str, ...],
    ) -> tuple[PrincipalConstraintInput, ...]:
        self.principal_constraint_batches.append(principal_arns)
        return tuple(
            PrincipalConstraintInput(
                principal_arn=principal_arn,
                condition_values=self.principal_condition_values(principal_arn),
                has_boundary=principal_arn in self.boundary_principals,
                statements=self.principal_constraint_statements(principal_arn),
            )
            for principal_arn in principal_arns
        )

    def organization_constraint_statements(
        self, policy_eval_type: str, account_id: str
    ) -> tuple[ConstraintPolicyStatementRow, ...]:
        return ()

    def organization_policy_scopes(
        self, policy_eval_type: str, account_id: str
    ) -> tuple[str, ...]:
        return ()

    def iam_principals(self) -> tuple[tuple[str, str, str], ...]:
        return self.principals

    def s3_object_permission_requests(
        self,
        bucket_arn: str,
    ) -> tuple[tuple[str, str, str], ...]:
        return tuple(
            sorted(
                {
                    (
                        permission.principal_arn,
                        permission.principal_account_id,
                        permission.action,
                    )
                    for permission in self.permissions
                    if permission.resource_type == "s3:object"
                    and permission.resource_arn.startswith(f"{bucket_arn}/")
                }
            )
        )

    def s3_object_arns(self, bucket_arn: str) -> tuple[str, ...]:
        return tuple(
            object_arn
            for object_arn in self.object_arns
            if object_arn.startswith(f"{bucket_arn}/")
        )

    def s3_bucket_authorization_context(
        self, bucket_arn: str, account_id: str
    ) -> tuple[str | None, bool, bool] | tuple[str | None, bool, bool, str, bool]:
        return self.authorization_context


class CountingS3PermissionLookup(S3PermissionLookup):
    def __init__(self, **kwargs) -> None:
        super().__init__(**kwargs)
        self.resource_permission_requests = 0
        self.candidate_requests = 0
        self.object_request_lookups = 0
        self.object_inventory_lookups = 0
        self.authorization_context_requests = 0

    def permissions_for_resource(
        self, resource_arn: str
    ) -> tuple[ProvisionalPermission, ...]:
        self.resource_permission_requests += 1
        return super().permissions_for_resource(resource_arn)

    def s3_permission_candidates(
        self,
        resource_arn: str,
    ) -> tuple[S3PermissionCandidateRow, ...]:
        self.candidate_requests += 1
        return super().s3_permission_candidates(resource_arn)

    def s3_object_permission_requests(
        self,
        bucket_arn: str,
    ) -> tuple[tuple[str, str, str], ...]:
        self.object_request_lookups += 1
        return super().s3_object_permission_requests(bucket_arn)

    def s3_object_arns(self, bucket_arn: str) -> tuple[str, ...]:
        self.object_inventory_lookups += 1
        return super().s3_object_arns(bucket_arn)

    def s3_bucket_authorization_context(
        self, bucket_arn: str, account_id: str
    ) -> tuple[str | None, bool, bool] | tuple[str | None, bool, bool, str, bool]:
        self.authorization_context_requests += 1
        return super().s3_bucket_authorization_context(bucket_arn, account_id)


class S3Permissions(ProductionS3Permissions):
    """Adapt unit fixtures to the production evaluator's preloaded-row contract."""

    def __init__(
        self,
        resource_arn: str,
        resource_account_id: str,
        resource_type: str,
        lookup: S3PermissionLookup,
        **kwargs,
    ) -> None:
        bucket_arn = resource_arn.split("/", 1)[0]
        context = lookup.s3_bucket_authorization_context(
            bucket_arn,
            resource_account_id,
        )
        if len(context) == 3:
            context = (*context, "[]", True)
        kwargs.setdefault(
            "candidate_rows",
            lookup.s3_permission_candidates(resource_arn),
        )
        kwargs.setdefault(
            "statement_rows",
            lookup.resource_policy_statements(bucket_arn),
        )
        kwargs.setdefault(
            "authorization_context",
            S3AuthorizationContext(*context),
        )
        kwargs.setdefault(
            "object_request_rows",
            lookup.s3_object_permission_requests(bucket_arn),
        )
        kwargs.setdefault("iam_principals", lookup.iam_principals())
        super().__init__(
            resource_arn,
            resource_account_id,
            resource_type,
            lookup,
            **kwargs,
        )


def _bucket(
    *,
    acl: dict | None = None,
    has_bucket_policy: bool | None = None,
    policy_is_public: bool | None = None,
) -> S3Bucket:
    return S3Bucket.model_validate(
        {
            "AccountId": ACCOUNT_ID,
            "Arn": BUCKET_ARN,
            "Region": "us-east-1",
            "Bucket": {"Name": "example"},
            "Acl": acl,
            "HasBucketPolicy": has_bucket_policy,
            "PolicyIsPublic": policy_is_public,
        }
    )


def _object(
    *,
    has_bucket_policy: bool | None = None,
    policy_is_public: bool | None = None,
) -> S3Object:
    return S3Object.model_validate(
        {
            "AccountId": ACCOUNT_ID,
            "Region": "us-east-1",
            "BucketName": "example",
            "BucketArn": BUCKET_ARN,
            "HasBucketPolicy": has_bucket_policy,
            "PolicyIsPublic": policy_is_public,
            "Object": {"Key": "secret.txt"},
        }
    )


def _permission(
    action: str,
    resource_arn: str,
    resource_type: str,
    *,
    principal_arn: str = USER_ARN,
    principal_account_id: str = ACCOUNT_ID,
    resource_has_policy: bool = True,
) -> ProvisionalPermission:
    return ProvisionalPermission(
        principal_arn=principal_arn,
        principal_account_id=principal_account_id,
        action=action,
        resource_arn=resource_arn,
        resource_account_id=ACCOUNT_ID,
        resource_type=resource_type,
        resource_has_policy=resource_has_policy,
    )


def _candidate_row(
    principal_arn: str,
    principal_account_id: str,
    action: str,
    resource_arn: str,
    resource_type: str,
    authorization_source: str,
    *,
    statement_id: str | None = None,
    boundary_mode: str | None = None,
    conditions: str = "",
    evaluation_arn: str | None = None,
    resource_has_policy: bool = True,
    contains_policy_variables: bool = False,
    requires_resource_context: bool = False,
    requires_condition_evaluation: bool = False,
) -> S3PermissionCandidateRow:
    return S3PermissionCandidateRow(
        principal_arn=principal_arn,
        principal_account_id=principal_account_id,
        action=action,
        resource_arn=resource_arn,
        resource_account_id=ACCOUNT_ID,
        resource_type=resource_type,
        authorization_source=authorization_source,
        statement_id=statement_id,
        condition=None,
        boundary_mode=boundary_mode,
        conditions=conditions,
        evaluation_arn=evaluation_arn or resource_arn,
        policy_resource_arn=BUCKET_ARN,
        resource_has_policy=resource_has_policy,
        contains_policy_variables=contains_policy_variables,
        requires_resource_context=requires_resource_context,
        requires_condition_evaluation=requires_condition_evaluation,
    )


def _policy_row(
    statement: dict,
    index: int = 0,
) -> ResourcePolicyStatementRow:
    condition = statement.get("Condition")
    return ResourcePolicyStatementRow(
        statement_id=f"s3:{index}",
        policy_eval_type="resource",
        policy_resource_arn=BUCKET_ARN,
        resource_type="s3:bucket",
        resource_account_id=ACCOUNT_ID,
        statement_json=json.dumps(statement),
        effect=statement["Effect"],
        principal_json=json.dumps(statement.get("Principal")),
        condition=json.dumps(condition) if condition is not None else None,
        has_action="Action" in statement,
        has_not_action="NotAction" in statement,
        has_resource="Resource" in statement,
        has_not_resource="NotResource" in statement,
        policy_version="2012-10-17",
    )


def _constraint_row(
    statement: dict,
    evaluation_type: str = "identity",
    *,
    policy_version: str | None = None,
) -> ConstraintPolicyStatementRow:
    condition = statement.get("Condition")
    return ConstraintPolicyStatementRow(
        statement_id=f"{evaluation_type}:0",
        evaluation_type=evaluation_type,
        evaluation_scope=evaluation_type,
        policy_identifier=evaluation_type,
        statement_json=json.dumps(statement),
        condition=json.dumps(condition) if condition is not None else None,
        policy_version=policy_version,
    )


def _namespace_identity_permissions(
    evidence: ConditionEvidence,
    action: str = "s3:GetObject",
) -> list:
    class NamespaceIdentityLookup(S3PermissionLookup):
        def s3_permission_candidates(
            self,
            resource_arn: str,
        ) -> tuple[S3PermissionCandidateRow, ...]:
            return (
                _candidate_row(
                    USER_ARN,
                    ACCOUNT_ID,
                    action,
                    resource_arn,
                    "s3:bucket",
                    "identity",
                    conditions=evidence.to_json(),
                    evaluation_arn=f"{resource_arn}/*",
                    resource_has_policy=False,
                    contains_policy_variables=evidence.has_resource_selectors,
                    requires_condition_evaluation=True,
                ),
            )

    lookup = NamespaceIdentityLookup()
    return list(
        S3Permissions(
            BUCKET_ARN,
            ACCOUNT_ID,
            "s3:bucket",
            lookup,
            candidate_rows=lookup.s3_permission_candidates(BUCKET_ARN),
        )._evaluate_permissions()
    )


def _permission_edges(resource: S3Bucket | S3Object) -> list:
    if isinstance(resource._lookup, S3PermissionLookup):
        resource._lookup.bind_s3_acl(getattr(resource, "acl", None))
    lookup = resource._lookup
    bucket_arn = resource.bucket_arn if isinstance(resource, S3Object) else resource.arn
    evaluator = S3Permissions(
        resource.arn,
        resource.account_id,
        resource.resource_type,
        lookup,
        policy_is_public=resource.policy_is_public,
    )
    candidates = list(evaluator.permission_candidates)
    if isinstance(resource, S3Bucket):
        candidates.extend(
            evaluator.object_permission_candidates(lookup.s3_object_arns(bucket_arn))
        )
    return [permission_edge(candidate) for candidate in candidates]


def test_s3_object_asset_emits_only_inventory_containment() -> None:
    obj = _object()
    lookup = CountingS3PermissionLookup(
        permissions=(
            _permission(
                "s3:GetObject",
                OBJECT_ARN,
                "s3:object",
                resource_has_policy=False,
            ),
        ),
    )
    obj._lookup = lookup

    edges = list(obj.edges)

    assert [edge.kind for edge in edges] == [ek.CONTAINS]
    assert lookup.object_request_lookups == 0
    assert lookup.object_inventory_lookups == 0
    assert lookup.candidate_requests == 0


def test_bucket_batches_exact_object_permissions_for_its_inventory() -> None:
    second_object_arn = f"{BUCKET_ARN}/nested/second.txt"
    bucket = _bucket(has_bucket_policy=False)
    lookup = CountingS3PermissionLookup(
        permissions=(
            _permission(
                "s3:GetObject",
                f"{BUCKET_ARN}/*",
                "s3:object",
                resource_has_policy=False,
            ),
        ),
        object_arns=(OBJECT_ARN, second_object_arn),
    )
    bucket._lookup = lookup

    edges = _permission_edges(bucket)

    assert [edge.kind for edge in edges] == [
        ek.CAN_GET_OBJECT,
        ek.CAN_GET_OBJECT,
    ]
    assert {edge.end.value for edge in edges} == {
        OBJECT_ARN,
        second_object_arn,
    }
    assert lookup.object_inventory_lookups == 1
    assert lookup.object_request_lookups == 1
    assert lookup.candidate_requests == 1
    assert lookup.resource_policy_requests == [BUCKET_ARN]


def test_exact_object_edge_includes_granting_identity_policy_source() -> None:
    policy_name = "goawshound-integration-read-fixture"

    class AllowSourceLookup(S3PermissionLookup):
        def principal_constraint_statements(
            self,
            principal_arn: str,
        ) -> tuple[ConstraintPolicyStatementRow, ...]:
            return (
                ConstraintPolicyStatementRow(
                    statement_id=f"managed:{principal_arn}:{policy_name}:0",
                    evaluation_type="identity",
                    evaluation_scope="identity",
                    policy_identifier=(
                        f"arn:aws:iam::{ACCOUNT_ID}:policy/{policy_name}"
                    ),
                    statement_json=json.dumps(
                        {
                            "Effect": "Allow",
                            "Action": "s3:GetObject",
                            "Resource": f"{BUCKET_ARN}/*",
                        }
                    ),
                    condition=None,
                    policy_version="2012-10-17",
                ),
                ConstraintPolicyStatementRow(
                    statement_id=f"managed:{principal_arn}:conditional-policy:1",
                    evaluation_type="identity",
                    evaluation_scope="identity",
                    policy_identifier=(
                        f"arn:aws:iam::{ACCOUNT_ID}:policy/conditional-policy"
                    ),
                    statement_json=json.dumps(
                        {
                            "Effect": "Allow",
                            "Action": "s3:GetObject",
                            "Resource": f"{BUCKET_ARN}/*",
                            "Condition": {
                                "StringEquals": {"aws:username": "alice"}
                            },
                        }
                    ),
                    condition=json.dumps(
                        {"StringEquals": {"aws:username": "alice"}}
                    ),
                    policy_version="2012-10-17",
                ),
            )

    bucket = _bucket(has_bucket_policy=False)
    bucket._lookup = AllowSourceLookup(
        permissions=(
            _permission(
                "s3:GetObject",
                f"{BUCKET_ARN}/*",
                "s3:object",
                resource_has_policy=False,
            ),
        ),
        object_arns=(OBJECT_ARN,),
    )

    edges = _permission_edges(bucket)

    assert len(edges) == 1
    assert edges[0].kind == ek.CAN_GET_OBJECT
    assert edges[0].end.value == OBJECT_ARN
    assert edges[0].properties.allow_sources == f"{policy_name}/0"


def test_bucket_projects_exact_object_permissions_one_principal_at_a_time() -> None:
    second_object_arn = f"{BUCKET_ARN}/nested/second.txt"

    class RecordingS3Permissions(S3Permissions):
        def __init__(self, *args, **kwargs) -> None:
            super().__init__(*args, **kwargs)
            self.projection_principals: list[tuple[str, ...]] = []

        def project(self, permissions):
            principal_permissions = tuple(permissions)
            self.projection_principals.append(
                tuple(
                    sorted(
                        {
                            permission.principal_arn
                            for permission in principal_permissions
                        }
                    )
                )
            )
            yield from super().project(principal_permissions)

    permissions = RecordingS3Permissions(
        BUCKET_ARN,
        ACCOUNT_ID,
        "s3:bucket",
        S3PermissionLookup(
            permissions=(
                _permission(
                    "s3:GetObject",
                    OBJECT_ARN,
                    "s3:object",
                    resource_has_policy=False,
                ),
                _permission(
                    "s3:GetObject",
                    OBJECT_ARN,
                    "s3:object",
                    principal_arn=ROLE_ARN,
                    resource_has_policy=False,
                ),
            ),
            constraints=(
                _constraint_row(
                    {
                        "Effect": "Allow",
                        "Action": "s3:GetObject",
                        "Resource": "*",
                    }
                ),
            ),
        ),
    )

    candidates = list(
        permissions.object_permission_candidates((OBJECT_ARN, second_object_arn))
    )

    assert permissions.projection_principals == [
        (ROLE_ARN,),
        (USER_ARN,),
    ]
    assert {
        (candidate.principal_arn, candidate.resource_arn)
        for candidate in candidates
    } == {
        (USER_ARN, OBJECT_ARN),
        (USER_ARN, second_object_arn),
        (ROLE_ARN, OBJECT_ARN),
        (ROLE_ARN, second_object_arn),
    }


def test_bucket_projection_consolidates_identity_and_direct_object_grants() -> None:
    permissions = S3Permissions(
        BUCKET_ARN,
        ACCOUNT_ID,
        "s3:bucket",
        S3PermissionLookup(
            permissions=(
                _permission(
                    "s3:GetObject",
                    OBJECT_ARN,
                    "s3:object",
                ),
            ),
            statements=(
                _policy_row(
                    {
                        "Effect": "Allow",
                        "Principal": {"AWS": USER_ARN},
                        "Action": "s3:GetObject",
                        "Resource": OBJECT_ARN,
                    }
                ),
            ),
            constraints=(
                _constraint_row(
                    {
                        "Effect": "Allow",
                        "Action": "s3:GetObject",
                        "Resource": OBJECT_ARN,
                    }
                ),
            ),
        ),
    )

    candidates = list(permissions.object_permission_candidates((OBJECT_ARN,)))

    assert len(candidates) == 1
    assert candidates[0].principal_arn == USER_ARN
    assert candidates[0].resource_arn == OBJECT_ARN
    assert candidates[0].kind == ek.CAN_GET_OBJECT


def test_bucket_batch_preserves_exact_object_policy_scope() -> None:
    second_object_arn = f"{BUCKET_ARN}/public.txt"
    bucket = _bucket()
    bucket._lookup = S3PermissionLookup(
        statements=(
            _policy_row(
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": USER_ARN},
                    "Action": "s3:GetObject",
                    "Resource": OBJECT_ARN,
                }
            ),
        ),
        object_arns=(OBJECT_ARN, second_object_arn),
    )

    edges = _permission_edges(bucket)

    assert [edge.kind for edge in edges] == [ek.CAN_GET_OBJECT]
    assert edges[0].end.value == OBJECT_ARN


def test_bucket_namespace_permissions_replay_every_action_to_collected_objects() -> None:
    permissions = tuple(
        permission
        for action in sorted(S3_OBJECT_PERMISSION_ACTIONS)
        for permission in (
            _permission(
                action,
                BUCKET_ARN,
                "s3:bucket",
                resource_has_policy=False,
            ),
            _permission(
                action,
                OBJECT_ARN,
                "s3:object",
                resource_has_policy=False,
            ),
        )
    )
    bucket = _bucket()
    bucket._lookup = S3PermissionLookup(
        permissions=permissions,
        object_arns=(OBJECT_ARN,),
    )

    object_edges = [
        edge for edge in _permission_edges(bucket) if edge.end.value == OBJECT_ARN
    ]

    assert S3_OBJECT_PERMISSION_EDGE_KINDS <= {
        edge.kind for edge in object_edges
    }
    assert {
        ek.S3_OBJECT_ALL,
        ek.S3_OBJECT_READ,
        ek.S3_OBJECT_WRITE,
    } <= {edge.kind for edge in object_edges}


def test_bucket_batch_prepares_exact_policy_route_for_matching_object() -> None:
    second_object_arn = f"{BUCKET_ARN}/public.txt"
    lookup = S3PermissionLookup(
        statements=(
            _policy_row(
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": USER_ARN},
                    "Action": "s3:GetObject",
                    "Resource": OBJECT_ARN,
                }
            ),
        ),
    )
    permissions = S3Permissions(
        BUCKET_ARN,
        ACCOUNT_ID,
        "s3:bucket",
        lookup,
    )

    candidates = list(
        permissions.object_permission_candidates((OBJECT_ARN, second_object_arn))
    )

    assert [candidate.resource_arn for candidate in candidates] == [OBJECT_ARN]
    assert lookup.principal_constraint_batches == [(USER_ARN,)]


def test_bucket_batch_prepares_wildcard_policy_principals_once() -> None:
    second_object_arn = f"{BUCKET_ARN}/public.txt"
    lookup = S3PermissionLookup(
        statements=(
            _policy_row(
                {
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "s3:GetObject",
                    "Resource": f"{BUCKET_ARN}/*",
                }
            ),
        ),
        principals=(
            (USER_ARN, ACCOUNT_ID, "IAMUser"),
            (ROLE_ARN, ACCOUNT_ID, "AssumedRole"),
            (OTHER_USER_ARN, OTHER_ACCOUNT_ID, "IAMUser"),
        ),
    )
    permissions = S3Permissions(
        BUCKET_ARN,
        ACCOUNT_ID,
        "s3:bucket",
        lookup,
    )

    candidates = list(
        permissions.object_permission_candidates((OBJECT_ARN, second_object_arn))
    )

    assert {
        (candidate.principal_arn, candidate.resource_arn) for candidate in candidates
    } == {
        (USER_ARN, OBJECT_ARN),
        (USER_ARN, second_object_arn),
        (ROLE_ARN, OBJECT_ARN),
        (ROLE_ARN, second_object_arn),
    }
    assert lookup.principal_constraint_batches == [(ROLE_ARN, USER_ARN)]


def test_bucket_policy_batch_matches_scalar_object_evaluation() -> None:
    second_object_arn = f"{BUCKET_ARN}/alice/report.txt"
    object_arns = (OBJECT_ARN, second_object_arn)
    lookup = S3PermissionLookup(
        statements=(
            _policy_row(
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": USER_ARN},
                    "Action": "s3:GetObject",
                    "Resource": OBJECT_ARN,
                },
                0,
            ),
            _policy_row(
                {
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "s3:GetObject",
                    "Resource": f"{BUCKET_ARN}/*",
                    "Condition": {
                        "StringNotEquals": {"aws:username": "alice"}
                    },
                },
                1,
            ),
            _policy_row(
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": USER_ARN},
                    "Action": "s3:GetObject",
                    "Resource": f"{BUCKET_ARN}/${{aws:username}}/*",
                },
                2,
            ),
            _policy_row(
                {
                    "Effect": "Deny",
                    "Principal": "*",
                    "Action": "s3:GetObject",
                    "Resource": OBJECT_ARN,
                    "Condition": {"StringEquals": {"aws:username": "app"}},
                },
                3,
            ),
            _policy_row(
                {
                    "Effect": "Allow",
                    "NotPrincipal": {"AWS": OTHER_USER_ARN},
                    "Action": "s3:DeleteObject",
                    "NotResource": OBJECT_ARN,
                },
                4,
            ),
            _policy_row(
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": USER_ARN},
                    "Action": "s3:PutObjectAcl",
                    "Resource": second_object_arn,
                    "Condition": {
                        "StringEquals": {"aws:SourceVpce": "vpce-1234"}
                    },
                },
                5,
            ),
        ),
        constraints=(
            _constraint_row(
                {
                    "Effect": "Allow",
                    "Action": ["s3:GetObject", "s3:DeleteObject"],
                    "Resource": f"{BUCKET_ARN}/*",
                },
                evaluation_type="permissions_boundary",
            ),
        ),
        boundary_principals=frozenset({ROLE_ARN}),
        principals=(
            (USER_ARN, ACCOUNT_ID, "IAMUser"),
            (ROLE_ARN, ACCOUNT_ID, "AssumedRole"),
            (OTHER_USER_ARN, OTHER_ACCOUNT_ID, "IAMUser"),
        ),
    )
    batched = S3Permissions(BUCKET_ARN, ACCOUNT_ID, "s3:bucket", lookup)

    batched_permissions = list(
        batched._object_direct_policy_permissions(object_arns, ())
    )
    scalar_permissions = []
    for object_arn in object_arns:
        scalar = S3Permissions(object_arn, ACCOUNT_ID, "s3:object", lookup)
        for action in S3_OBJECT_PERMISSION_ACTIONS:
            target = scalar.target(action)
            assert target is not None

            statements = scalar._statements_for_target(target)
            for principal_arn in scalar.exact_principals(action):
                principal_account_id = scalar.principal_account_id(principal_arn)
                if principal_account_id != ACCOUNT_ID:
                    continue
                permission = scalar.independent_source_permission(
                    target,
                    principal_arn,
                    principal_account_id,
                    boundary_mode=(
                        BoundaryMode.REQUIRE_ALLOW
                        if ":role/" in principal_arn
                        else BoundaryMode.DENY_ONLY
                    ),
                    require_policy_allow=True,
                    statements=statements,
                )
                if permission is not None:
                    scalar_permissions.append(permission)

            wildcard_statements = scalar.wildcard_statements(action)
            if not wildcard_statements:
                continue
            for principal_arn, principal_account_id, _ in lookup.iam_principals():
                if principal_account_id != ACCOUNT_ID:
                    continue
                permission = scalar.independent_source_permission(
                    target,
                    principal_arn,
                    principal_account_id,
                    boundary_mode=BoundaryMode.DENY_ONLY,
                    require_policy_allow=True,
                    statements=wildcard_statements,
                )
                if permission is not None:
                    scalar_permissions.append(permission)

    def signature(permission) -> tuple[str, str, str, str]:
        return (
            permission.principal_arn,
            permission.action,
            permission.resource_arn,
            permission.condition_evidence.to_json(),
        )

    assert sorted(map(signature, batched_permissions)) == sorted(
        map(signature, scalar_permissions)
    )
    assert any(
        permission.condition_evidence for permission in batched_permissions
    )


@pytest.mark.parametrize(
    ("action", "edge_kind"),
    [
        ("s3:GetObject", ek.CAN_GET_OBJECT),
        ("s3:DeleteObject", ek.CAN_DELETE_OBJECT),
    ],
)
def test_bucket_batch_fans_unconditional_namespace_capability_to_objects(
    action: str,
    edge_kind: str,
) -> None:
    second_object_arn = f"{BUCKET_ARN}/public.txt"
    bucket = _bucket()
    bucket._lookup = S3PermissionLookup(
        statements=(
            _policy_row(
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": USER_ARN},
                    "Action": action,
                    "Resource": f"{BUCKET_ARN}/*",
                }
            ),
        ),
        object_arns=(OBJECT_ARN, second_object_arn),
    )

    edges = _permission_edges(bucket)

    assert [edge.kind for edge in edges] == [edge_kind, edge_kind, edge_kind]
    assert {edge.end.value for edge in edges} == {
        BUCKET_ARN,
        OBJECT_ARN,
        second_object_arn,
    }
    assert all(edge.properties.has_conditions is False for edge in edges)


@pytest.mark.parametrize(
    ("action", "edge_kind"),
    [
        ("s3:GetObject", ek.CAN_GET_OBJECT),
        ("s3:DeleteObject", ek.CAN_DELETE_OBJECT),
    ],
)
def test_bucket_batch_applies_object_specific_deny_during_namespace_replay(
    action: str,
    edge_kind: str,
) -> None:
    second_object_arn = f"{BUCKET_ARN}/public.txt"
    bucket = _bucket()
    bucket._lookup = S3PermissionLookup(
        statements=(
            _policy_row(
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": USER_ARN},
                    "Action": action,
                    "Resource": f"{BUCKET_ARN}/*",
                },
                0,
            ),
            _policy_row(
                {
                    "Effect": "Deny",
                    "Principal": {"AWS": USER_ARN},
                    "Action": action,
                    "Resource": OBJECT_ARN,
                },
                1,
            ),
        ),
        object_arns=(OBJECT_ARN, second_object_arn),
    )

    edges = _permission_edges(bucket)

    assert [edge.kind for edge in edges] == [edge_kind, edge_kind]
    assert {edge.end.value for edge in edges} == {
        BUCKET_ARN,
        second_object_arn,
    }


def test_bucket_batch_retains_conditioned_namespace_object_replay() -> None:
    second_object_arn = f"{BUCKET_ARN}/public.txt"
    bucket = _bucket()
    bucket._lookup = S3PermissionLookup(
        statements=(
            _policy_row(
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": USER_ARN},
                    "Action": "s3:GetObject",
                    "Resource": f"{BUCKET_ARN}/*",
                    "Condition": {
                        "StringEquals": {"aws:SourceVpce": "vpce-1234"}
                    },
                }
            ),
        ),
        object_arns=(OBJECT_ARN, second_object_arn),
    )

    edges = _permission_edges(bucket)

    assert {edge.end.value for edge in edges} == {
        BUCKET_ARN,
        OBJECT_ARN,
        second_object_arn,
    }
    assert all(edge.properties.has_conditions for edge in edges)


def test_policy_free_private_object_checks_bounded_identity_requests() -> None:
    lookup = CountingS3PermissionLookup()
    obj = _object(has_bucket_policy=False)
    obj._lookup = lookup

    assert _permission_edges(obj) == []
    assert lookup.object_request_lookups == 1
    assert lookup.candidate_requests == 1


def test_policy_free_bucket_checks_for_deferred_identity_conditions() -> None:
    class ConditionalIdentityLookup(S3PermissionLookup):
        def s3_permission_candidates(
            self,
            resource_arn: str,
        ) -> tuple[S3PermissionCandidateRow, ...]:
            return (
                _candidate_row(
                    USER_ARN,
                    ACCOUNT_ID,
                    "s3:GetObject",
                    resource_arn,
                    "s3:bucket",
                    "identity",
                    conditions=evidence.to_json(),
                    evaluation_arn=f"{resource_arn}/*",
                    resource_has_policy=False,
                    requires_resource_context=True,
                    requires_condition_evaluation=True,
                ),
            )

    evidence = ConditionEvidence.from_scope(
        evaluation_type="identity",
        evaluation_scope="identity",
        statement_id="identity:0",
        condition={"StringEquals": {"aws:ResourceTag/Owner": "alice"}},
    )
    bucket = _bucket(has_bucket_policy=False)
    bucket._lookup = ConditionalIdentityLookup(
        authorization_context=(
            "BucketOwnerEnforced",
            True,
            True,
            json.dumps([{"Key": "Owner", "Value": "alice"}]),
            True,
        ),
    )

    edges = _permission_edges(bucket)

    assert [edge.kind for edge in edges] == [ek.CAN_GET_OBJECT]
    assert edges[0].end.value == BUCKET_ARN


@pytest.mark.parametrize(
    ("evidence", "expected", "has_conditions"),
    [
        pytest.param(
            ConditionEvidence.from_scope(
                evaluation_type="identity",
                evaluation_scope="identity",
                statement_id="unresolved-resource",
                condition=None,
                resource=f"{BUCKET_ARN}/${{aws:UnmodeledPrefix}}/*",
                policy_version="2012-10-17",
            ),
            False,
            False,
            id="unresolved-positive-resource",
        ),
        pytest.param(
            ConditionEvidence.from_scope(
                evaluation_type="identity",
                evaluation_scope="identity",
                statement_id="universal-default",
                condition=None,
                resource=f"{BUCKET_ARN}/${{aws:UnmodeledPrefix, '*'}}",
                policy_version="2012-10-17",
            ),
            True,
            False,
            id="resolved-universal-resource",
        ),
        pytest.param(
            ConditionEvidence.from_scope(
                evaluation_type="identity",
                evaluation_scope="identity",
                statement_id="source-ip",
                condition={"IpAddress": {"aws:SourceIp": "192.0.2.0/24"}},
            ),
            True,
            True,
            id="unresolved-ordinary-condition",
        ),
        pytest.param(
            ConditionEvidence.from_scope(
                evaluation_type="identity",
                evaluation_scope="identity",
                statement_id="unresolved-not-resource",
                condition=None,
                not_resource=f"{BUCKET_ARN}/${{aws:UnmodeledPrefix}}/*",
                policy_version="2012-10-17",
            ),
            True,
            True,
            id="unresolved-not-resource",
        ),
        pytest.param(
            ConditionEvidence.from_scope(
                evaluation_type="scp",
                evaluation_scope="scp:root",
                statement_id="unresolved-deny",
                condition=None,
                resource=f"{BUCKET_ARN}/${{aws:UnmodeledPrefix}}/*",
                policy_version="2012-10-17",
                effect="Deny",
            ),
            True,
            True,
            id="unresolved-deny",
        ),
    ],
)
def test_bucket_namespace_requires_supported_positive_resource_selector(
    evidence: ConditionEvidence,
    expected: bool,
    has_conditions: bool,
) -> None:
    evaluated = _namespace_identity_permissions(evidence)

    assert bool(evaluated) is expected
    if evaluated:
        assert bool(evaluated[0].condition_evidence) is has_conditions


@pytest.mark.parametrize("action", sorted(S3_OBJECT_PERMISSION_ACTIONS))
def test_bucket_object_namespace_rejects_unresolved_positive_selector(
    action: str,
) -> None:
    evidence = ConditionEvidence.from_scope(
        evaluation_type="identity",
        evaluation_scope="identity",
        statement_id="unresolved-resource",
        condition=None,
        resource=f"{BUCKET_ARN}/${{aws:UnmodeledPrefix}}/*",
        policy_version="2012-10-17",
    )

    assert _namespace_identity_permissions(evidence, action) == []


def test_bucket_namespace_variable_projection_separates_outcomes() -> None:
    known_non_match = ConditionEvidence.from_scope(
        evaluation_type="identity",
        evaluation_scope="identity",
        statement_id="known-narrower",
        condition=None,
        resource=f"{BUCKET_ARN}/${{aws:username}}/*",
        policy_version="2012-10-17",
    )
    unresolved = ConditionEvidence.from_scope(
        evaluation_type="identity",
        evaluation_scope="identity",
        statement_id="unresolved",
        condition=None,
        resource=f"{BUCKET_ARN}/${{aws:UnmodeledPrefix}}/*",
        policy_version="2012-10-17",
    )
    universal = ConditionEvidence.from_scope(
        evaluation_type="identity",
        evaluation_scope="identity",
        statement_id="universal",
        condition=None,
        resource=f"{BUCKET_ARN}/${{aws:UnmodeledPrefix, '*'}}",
        policy_version="2012-10-17",
    )

    assert _namespace_identity_permissions(known_non_match) == []
    assert _namespace_identity_permissions(unresolved) == []
    assert len(_namespace_identity_permissions(universal)) == 1


def test_bounded_object_variable_projection_records_exact_match() -> None:
    object_arn = f"{BUCKET_ARN}/alice"
    selector = f"{BUCKET_ARN}/${{aws:username}}"

    class SelectorLookup(S3PermissionLookup):
        def s3_object_permission_requests(
            self,
            bucket_arn: str,
        ) -> tuple[tuple[str, str, str], ...]:
            return ((USER_ARN, ACCOUNT_ID, "s3:GetObject"),)

        def principal_constraint_statements(
            self,
            principal_arn: str,
        ) -> tuple[ConstraintPolicyStatementRow, ...]:
            return (
                _constraint_row(
                    {
                        "Effect": "Allow",
                        "Action": "s3:GetObject",
                        "Resource": selector,
                    },
                    policy_version="2012-10-17",
                ),
            )

    permissions = list(
        S3Permissions(
            object_arn,
            ACCOUNT_ID,
            "s3:object",
            SelectorLookup(),
        )._evaluate_permissions()
    )

    assert len(permissions) == 1


def test_bucket_namespace_prunes_unsupported_alternatives_path_aware() -> None:
    unsupported = ConditionAlternative(
        statement_id="unresolved-resource",
        resource=f"{BUCKET_ARN}/${{aws:UnmodeledPrefix}}/*",
        policy_version="2012-10-17",
    )
    ordinary_condition = ConditionAlternative(
        statement_id="source-ip",
        condition={"IpAddress": {"aws:SourceIp": "192.0.2.0/24"}},
    )
    scope = {
        "evaluation_type": "identity",
        "evaluation_scope": "identity",
    }
    evidence = ConditionEvidence(
        any_of=(
            ConditionPath(
                all_of=(
                    ConditionScope(
                        **scope,
                        alternatives=(unsupported,),
                    ),
                )
            ),
            ConditionPath(
                all_of=(
                    ConditionScope(
                        **scope,
                        alternatives=(unsupported, ordinary_condition),
                    ),
                )
            ),
        )
    )

    permission = _namespace_identity_permissions(evidence)[0]
    remaining_paths = permission.condition_evidence.any_of

    assert len(remaining_paths) == 1
    assert remaining_paths[0].all_of[0].alternatives == (ordinary_condition,)


def _profile_s3_permissions(
    resource_count: int,
    principal_count: int,
    *stages: str,
) -> dict[str, dict[str, int | float]]:
    script = Path(__file__).parents[1] / "scripts" / "profile_s3_permissions.py"
    completed = subprocess.run(
        [
            sys.executable,
            str(script),
            "--resources",
            str(resource_count),
            "--principals",
            str(principal_count),
            "--stages",
            *stages,
            "--json",
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    return json.loads(completed.stdout)


def test_same_account_identity_permission_needs_no_bucket_policy_allow() -> None:
    obj = _object()
    obj._lookup = CountingS3PermissionLookup(
        permissions=(_permission("s3:GetObject", OBJECT_ARN, "s3:object"),)
    )

    assert [edge.kind for edge in _permission_edges(obj)] == [ek.CAN_GET_OBJECT]
    assert obj._lookup.resource_policy_requests == [BUCKET_ARN]
    assert obj._lookup.authorization_context_requests == 1


def test_same_account_identity_without_policy_skips_statement_evaluation() -> None:
    permission = _permission(
        "s3:GetObject",
        OBJECT_ARN,
        "s3:object",
        resource_has_policy=False,
    )
    lookup = CountingS3PermissionLookup(permissions=(permission,))
    permissions = S3Permissions(
        OBJECT_ARN,
        ACCOUNT_ID,
        "s3:object",
        lookup,
    )
    target = permissions.target(permission.action)

    assert target is not None
    assert permissions.identity_permission(permission, target) is not None
    assert lookup.resource_policy_requests == [BUCKET_ARN]
    assert lookup.authorization_context_requests == 1


def test_object_permission_generation_skips_generic_candidate_lookup() -> None:
    obj = _object()
    obj._lookup = CountingS3PermissionLookup(
        permissions=(
            _permission(
                "s3:GetObject",
                OBJECT_ARN,
                "s3:object",
                resource_has_policy=False,
            ),
        )
    )

    assert [edge.kind for edge in _permission_edges(obj)] == [ek.CAN_GET_OBJECT]
    assert obj._lookup.candidate_requests == 1
    assert obj._lookup.object_request_lookups == 1
    assert obj._lookup.authorization_context_requests == 1


def test_bucket_policy_deny_blocks_same_account_object_permission() -> None:
    obj = _object()
    obj._lookup = S3PermissionLookup(
        permissions=(_permission("s3:GetObject", OBJECT_ARN, "s3:object"),),
        statements=(
            _policy_row(
                {
                    "Effect": "Deny",
                    "Principal": {"AWS": USER_ARN},
                    "Action": "s3:GetObject",
                    "Resource": f"{BUCKET_ARN}/*",
                }
            ),
        ),
    )

    assert _permission_edges(obj) == []


@pytest.mark.parametrize(
    ("resource_tags", "resource_tags_known", "expected", "has_conditions"),
    [
        ([{"Key": "ObjectKey", "Value": "secret.txt"}], True, True, False),
        ([{"Key": "ObjectKey", "Value": "other.txt"}], True, False, False),
        ([], True, False, False),
        ([], False, True, True),
    ],
)
def test_bucket_policy_resource_variables_use_collected_bucket_tags(
    resource_tags: list[dict[str, str]],
    resource_tags_known: bool,
    expected: bool,
    has_conditions: bool,
) -> None:
    obj = _object()
    obj._lookup = S3PermissionLookup(
        statements=(
            _policy_row(
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": USER_ARN},
                    "Action": "s3:GetObject",
                    "Resource": (f"{BUCKET_ARN}/${{aws:ResourceTag/ObjectKey}}"),
                }
            ),
        ),
        authorization_context=(
            "BucketOwnerPreferred",
            False,
            False,
            json.dumps(resource_tags),
            resource_tags_known,
        ),
    )

    edges = _permission_edges(obj)

    assert bool(edges) is expected
    if edges:
        assert edges[0].properties.has_conditions is has_conditions


@pytest.mark.parametrize(
    ("resource_tags", "resource_tags_known", "expected", "has_conditions"),
    [
        ([{"Key": "Owner", "Value": "alice"}], True, True, False),
        ([], True, False, False),
        ([], False, True, True),
    ],
)
def test_identity_condition_evidence_uses_collected_bucket_tags(
    resource_tags: list[dict[str, str]],
    resource_tags_known: bool,
    expected: bool,
    has_conditions: bool,
) -> None:
    class IdentityConditionLookup(S3PermissionLookup):
        def s3_object_permission_requests(
            self,
            bucket_arn: str,
        ) -> tuple[tuple[str, str, str], ...]:
            return ((USER_ARN, ACCOUNT_ID, "s3:GetObject"),)

        def principal_constraint_statements(
            self,
            principal_arn: str,
        ) -> tuple[ConstraintPolicyStatementRow, ...]:
            return (
                _constraint_row(
                    {
                        "Effect": "Allow",
                        "Action": "s3:GetObject",
                        "Resource": OBJECT_ARN,
                        "Condition": {
                            "StringEquals": {"aws:ResourceTag/Owner": "alice"}
                        },
                    }
                ),
            )

    lookup = IdentityConditionLookup(
        authorization_context=(
            "BucketOwnerEnforced",
            True,
            True,
            json.dumps(resource_tags),
            resource_tags_known,
        ),
    )
    permissions = S3Permissions(
        OBJECT_ARN,
        ACCOUNT_ID,
        "s3:object",
        lookup,
    )

    evaluated = list(permissions._evaluate_permissions())

    assert bool(evaluated) is expected
    if evaluated:
        assert bool(evaluated[0].condition_evidence) is has_conditions


@pytest.mark.parametrize(
    ("selector_key", "selector", "object_arn", "expected"),
    [
        ("Resource", "*", OBJECT_ARN, True),
        ("Resource", OBJECT_ARN, OBJECT_ARN, True),
        ("Resource", OBJECT_ARN, f"{BUCKET_ARN}/other.txt", False),
        ("Resource", f"{BUCKET_ARN}/private/*", OBJECT_ARN, False),
        (
            "Resource",
            f"{BUCKET_ARN}/private/*",
            f"{BUCKET_ARN}/private/secret.txt",
            True,
        ),
        ("NotResource", f"{BUCKET_ARN}/private/*", OBJECT_ARN, True),
        (
            "NotResource",
            f"{BUCKET_ARN}/private/*",
            f"{BUCKET_ARN}/private/secret.txt",
            False,
        ),
    ],
)
def test_bounded_object_identity_selector_parity(
    selector_key: str,
    selector: str,
    object_arn: str,
    expected: bool,
) -> None:
    class SelectorLookup(S3PermissionLookup):
        def s3_object_permission_requests(
            self,
            bucket_arn: str,
        ) -> tuple[tuple[str, str, str], ...]:
            return ((USER_ARN, ACCOUNT_ID, "s3:GetObject"),)

        def principal_constraint_statements(
            self,
            principal_arn: str,
        ) -> tuple[ConstraintPolicyStatementRow, ...]:
            return (
                _constraint_row(
                    {
                        "Effect": "Allow",
                        "Action": "s3:GetObject",
                        selector_key: selector,
                    }
                ),
            )

    permissions = S3Permissions(
        object_arn,
        ACCOUNT_ID,
        "s3:object",
        SelectorLookup(),
    )

    assert bool(list(permissions._evaluate_permissions())) is expected


@pytest.mark.parametrize(
    ("selector_key", "selector", "object_arn", "expected"),
    [
        ("Resource", "*", OBJECT_ARN, True),
        ("Resource", OBJECT_ARN, OBJECT_ARN, True),
        ("Resource", OBJECT_ARN, f"{BUCKET_ARN}/other.txt", False),
        ("Resource", f"{BUCKET_ARN}/private/*", OBJECT_ARN, False),
        (
            "Resource",
            f"{BUCKET_ARN}/private/*",
            f"{BUCKET_ARN}/private/secret.txt",
            True,
        ),
        ("NotResource", f"{BUCKET_ARN}/private/*", OBJECT_ARN, True),
        (
            "NotResource",
            f"{BUCKET_ARN}/private/*",
            f"{BUCKET_ARN}/private/secret.txt",
            False,
        ),
    ],
)
def test_bounded_object_resource_policy_selector_parity(
    selector_key: str,
    selector: str,
    object_arn: str,
    expected: bool,
) -> None:
    permissions = S3Permissions(
        object_arn,
        ACCOUNT_ID,
        "s3:object",
        S3PermissionLookup(
            statements=(
                _policy_row(
                    {
                        "Effect": "Allow",
                        "Principal": {"AWS": USER_ARN},
                        "Action": "s3:GetObject",
                        selector_key: selector,
                    }
                ),
            )
        ),
    )

    assert bool(list(permissions._evaluate_permissions())) is expected


def test_bounded_object_preserves_unresolved_identity_selector_evidence() -> None:
    selector = f"{BUCKET_ARN}/${{aws:PrincipalTag/Prefix}}/*"

    class SelectorLookup(S3PermissionLookup):
        def s3_object_permission_requests(
            self,
            bucket_arn: str,
        ) -> tuple[tuple[str, str, str], ...]:
            return ((USER_ARN, ACCOUNT_ID, "s3:GetObject"),)

        def principal_constraint_statements(
            self,
            principal_arn: str,
        ) -> tuple[ConstraintPolicyStatementRow, ...]:
            return (
                _constraint_row(
                    {
                        "Effect": "Allow",
                        "Action": "s3:GetObject",
                        "Resource": selector,
                    },
                    policy_version="2012-10-17",
                ),
            )

    permission = next(
        S3Permissions(
            OBJECT_ARN,
            ACCOUNT_ID,
            "s3:object",
            SelectorLookup(),
        )._evaluate_permissions()
    )
    alternative = permission.condition_evidence.any_of[0].all_of[0].alternatives[0]

    assert alternative.resource == selector
    assert alternative.evaluation_resource_arn == OBJECT_ARN
    assert alternative.policy_version == "2012-10-17"


def test_bounded_object_preserves_unresolved_policy_selector_evidence() -> None:
    selector = f"{BUCKET_ARN}/${{aws:PrincipalTag/Prefix}}/*"
    permission = next(
        S3Permissions(
            OBJECT_ARN,
            ACCOUNT_ID,
            "s3:object",
            S3PermissionLookup(
                statements=(
                    _policy_row(
                        {
                            "Effect": "Allow",
                            "Principal": {"AWS": USER_ARN},
                            "Action": "s3:GetObject",
                            "Resource": selector,
                        }
                    ),
                )
            ),
        )._evaluate_permissions()
    )
    alternatives = (
        alternative
        for path in permission.condition_evidence.any_of
        for scope in path.all_of
        for alternative in scope.alternatives
    )
    selector_evidence = next(
        alternative for alternative in alternatives if alternative.resource is not None
    )

    assert selector_evidence.resource == selector
    assert selector_evidence.evaluation_resource_arn == OBJECT_ARN
    assert selector_evidence.policy_version == "2012-10-17"


def test_bounded_object_deduplicates_compact_requests_before_evaluation() -> None:
    class DuplicateRequestLookup(S3PermissionLookup):
        constraint_requests = 0

        def s3_object_permission_requests(
            self,
            bucket_arn: str,
        ) -> tuple[tuple[str, str, str], ...]:
            request = (USER_ARN, ACCOUNT_ID, "s3:GetObject")
            return request, request

        def principal_constraint_statements(
            self,
            principal_arn: str,
        ) -> tuple[ConstraintPolicyStatementRow, ...]:
            self.constraint_requests += 1
            return (
                _constraint_row(
                    {
                        "Effect": "Allow",
                        "Action": "s3:GetObject",
                        "Resource": OBJECT_ARN,
                    }
                ),
            )

    lookup = DuplicateRequestLookup()
    permissions = list(
        S3Permissions(
            OBJECT_ARN,
            ACCOUNT_ID,
            "s3:object",
            lookup,
        )._evaluate_permissions()
    )

    assert [permission.action for permission in permissions] == ["s3:GetObject"]
    assert lookup.constraint_requests == 1


def test_bucket_identity_batch_reuses_universal_constraint_decision(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    object_arns = tuple(f"{BUCKET_ARN}/object-{index}" for index in range(100))

    class UniversalLookup(S3PermissionLookup):
        def s3_object_permission_requests(
            self,
            bucket_arn: str,
        ) -> tuple[tuple[str, str, str], ...]:
            return ((USER_ARN, ACCOUNT_ID, "s3:GetObject"),)

        def principal_constraint_statements(
            self,
            principal_arn: str,
        ) -> tuple[ConstraintPolicyStatementRow, ...]:
            return (
                _constraint_row(
                    {
                        "Effect": "Allow",
                        "Action": "s3:GetObject",
                        "Resource": "*",
                    }
                ),
            )

    scalar_evaluations = 0
    original = constraint_evaluation.evaluate_identity_request_constraints

    def counted(*args, **kwargs):
        nonlocal scalar_evaluations
        scalar_evaluations += 1
        return original(*args, **kwargs)

    monkeypatch.setattr(
        constraint_evaluation,
        "evaluate_identity_request_constraints",
        counted,
    )
    permissions = S3Permissions(
        BUCKET_ARN,
        ACCOUNT_ID,
        "s3:bucket",
        UniversalLookup(),
    )

    evaluated = list(permissions._object_identity_permissions(object_arns, ()))

    assert {permission.resource_arn for permission in evaluated} == set(object_arns)
    assert scalar_evaluations == 1


def test_identity_constraint_batch_matches_scalar_decisions_and_evidence() -> None:
    lookup = S3PermissionLookup(boundary_principals=frozenset({USER_ARN}))
    rows = (
        _constraint_row(
            {
                "Effect": "Allow",
                "Action": "s3:GetObject",
                "Resource": f"{BUCKET_ARN}/*",
            }
        ),
        _constraint_row(
            {
                "Effect": "Deny",
                "Action": "s3:GetObject",
                "Resource": f"{BUCKET_ARN}/secret.txt",
                "Condition": {"IpAddress": {"aws:SourceIp": "192.0.2.0/24"}},
            }
        ),
        _constraint_row(
            {
                "Effect": "Allow",
                "Action": "s3:GetObject",
                "NotResource": f"{BUCKET_ARN}/blocked.txt",
            },
            evaluation_type="permissions_boundary",
        ),
    )
    prepared = constraint_evaluation.prepare_principal_constraints(
        "s3:GetObject",
        constraint_evaluation.prepare_constraint_statements(rows),
        has_boundary=True,
    )
    context = EvaluationContext.from_principal_values(
        USER_ARN,
        lookup.principal_condition_values(USER_ARN),
    ).with_resource_account(lookup, ACCOUNT_ID)
    object_arns = (
        f"{BUCKET_ARN}/public.txt",
        f"{BUCKET_ARN}/secret.txt",
        f"{BUCKET_ARN}/blocked.txt",
    )
    request = PermissionRequest(
        principal_arn=USER_ARN,
        principal_account_id=ACCOUNT_ID,
        action="s3:GetObject",
        resource_arn=object_arns[0],
        resource_account_id=ACCOUNT_ID,
    )

    batched = constraint_evaluation.evaluate_identity_request_constraints_batch(
        lookup,
        request,
        object_arns,
        context=context,
        prepared=prepared,
    )
    scalar = tuple(
        constraint_evaluation.evaluate_identity_request_constraints(
            lookup,
            PermissionRequest(
                principal_arn=USER_ARN,
                principal_account_id=ACCOUNT_ID,
                action="s3:GetObject",
                resource_arn=object_arn,
                resource_account_id=ACCOUNT_ID,
            ),
            context=context,
            prepared=prepared,
        )
        for object_arn in object_arns
    )

    assert [
        (decision.allowed, decision.condition_evidence.to_json())
        for decision in batched
    ] == [
        (decision.allowed, decision.condition_evidence.to_json())
        for decision in scalar
    ]


def test_cross_account_object_permission_requires_bucket_policy_allow() -> None:
    permission = _permission(
        "s3:GetObject",
        OBJECT_ARN,
        "s3:object",
        principal_arn=OTHER_USER_ARN,
        principal_account_id=OTHER_ACCOUNT_ID,
    )
    obj = _object()
    obj._lookup = S3PermissionLookup(permissions=(permission,))
    assert _permission_edges(obj) == []

    obj._lookup = S3PermissionLookup(
        permissions=(permission,),
        statements=(
            _policy_row(
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": OTHER_USER_ARN},
                    "Action": "s3:GetObject",
                    "Resource": f"{BUCKET_ARN}/*",
                }
            ),
        ),
    )

    assert [edge.kind for edge in _permission_edges(obj)] == [ek.CAN_GET_OBJECT]


def test_cross_account_object_permission_accepts_account_delegation() -> None:
    permission = _permission(
        "s3:GetObject",
        OBJECT_ARN,
        "s3:object",
        principal_arn=OTHER_USER_ARN,
        principal_account_id=OTHER_ACCOUNT_ID,
    )
    obj = _object()
    obj._lookup = S3PermissionLookup(
        permissions=(permission,),
        statements=(
            _policy_row(
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": f"arn:aws:iam::{OTHER_ACCOUNT_ID}:root"},
                    "Action": "s3:GetObject",
                    "Resource": f"{BUCKET_ARN}/*",
                }
            ),
        ),
    )

    assert [edge.kind for edge in _permission_edges(obj)] == [ek.CAN_GET_OBJECT]


@pytest.mark.parametrize("principal_arn", [USER_ARN, ROLE_ARN])
def test_exact_same_account_policy_grants_bucket_and_object_actions(
    principal_arn: str,
) -> None:
    statements = (
        _policy_row(
            {
                "Effect": "Allow",
                "Principal": {"AWS": principal_arn},
                "Action": ["s3:ListBucket", "s3:GetObject"],
                "Resource": [BUCKET_ARN, f"{BUCKET_ARN}/*"],
            }
        ),
    )
    bucket = _bucket()
    bucket._lookup = S3PermissionLookup(statements=statements)
    obj = _object()
    obj._lookup = S3PermissionLookup(statements=statements)

    assert {edge.kind for edge in _permission_edges(bucket)} == {
        ek.CAN_GET_OBJECT,
        ek.CAN_LIST_BUCKET,
    }
    assert [edge.kind for edge in _permission_edges(obj)] == [ek.CAN_GET_OBJECT]


@pytest.mark.parametrize(
    ("excluded_principal", "expected_principals"),
    [
        (OTHER_USER_ARN, {USER_ARN, ROLE_ARN}),
        (USER_ARN, {ROLE_ARN}),
    ],
)
def test_not_principal_object_policy_excludes_only_matching_principal(
    excluded_principal: str,
    expected_principals: set[str],
) -> None:
    obj = _object()
    obj._lookup = S3PermissionLookup(
        statements=(
            _policy_row(
                {
                    "Effect": "Allow",
                    "NotPrincipal": {"AWS": excluded_principal},
                    "Action": "s3:GetObject",
                    "Resource": f"{BUCKET_ARN}/*",
                }
            ),
        ),
        principals=(
            (USER_ARN, ACCOUNT_ID, "IAMUser"),
            (ROLE_ARN, ACCOUNT_ID, "AssumedRole"),
            (OTHER_USER_ARN, OTHER_ACCOUNT_ID, "IAMUser"),
        ),
    )

    assert {edge.start.value for edge in _permission_edges(obj)} == expected_principals


def test_s3_account_principal_is_not_expanded_as_direct_grant() -> None:
    bucket = _bucket()
    bucket._lookup = S3PermissionLookup(
        statements=(
            _policy_row(
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT_ID}:root"},
                    "Action": "s3:ListBucket",
                    "Resource": BUCKET_ARN,
                }
            ),
        ),
    )

    assert _permission_edges(bucket) == []


def test_wildcard_bucket_policy_expands_only_same_account_principals() -> None:
    bucket = _bucket()
    bucket._lookup = CountingS3PermissionLookup(
        statements=(
            _policy_row(
                {
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "s3:ListBucket",
                    "Resource": BUCKET_ARN,
                }
            ),
        ),
        principals=(
            (USER_ARN, ACCOUNT_ID, "IAMUser"),
            (ROLE_ARN, ACCOUNT_ID, "AssumedRole"),
            (OTHER_USER_ARN, OTHER_ACCOUNT_ID, "IAMUser"),
        ),
        constraints=(
            _constraint_row(
                {
                    "Effect": "Allow",
                    "Action": "lambda:InvokeFunction",
                    "Resource": "*",
                },
                evaluation_type="permissions_boundary",
            ),
        ),
        boundary_principals=frozenset({ROLE_ARN}),
    )

    edges = _permission_edges(bucket)

    assert {edge.start.value for edge in edges} == {USER_ARN, ROLE_ARN}
    assert {edge.kind for edge in edges} == {ek.CAN_LIST_BUCKET}


def test_wildcard_object_policy_evaluates_principal_condition() -> None:
    obj = _object()
    obj._lookup = S3PermissionLookup(
        statements=(
            _policy_row(
                {
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "s3:GetObject",
                    "Resource": f"{BUCKET_ARN}/*",
                    "Condition": {"StringNotEquals": {"aws:username": "alice"}},
                }
            ),
        ),
        principals=(
            (USER_ARN, ACCOUNT_ID, "IAMUser"),
            (ROLE_ARN, ACCOUNT_ID, "AssumedRole"),
        ),
    )

    edges = _permission_edges(obj)

    assert [edge.start.value for edge in edges] == [ROLE_ARN]
    assert [edge.kind for edge in edges] == [ek.CAN_GET_OBJECT]


@pytest.mark.parametrize(
    ("action", "edge_kind"),
    [
        ("s3:DeleteObject", ek.CAN_DELETE_OBJECT),
        ("s3:GetObject", ek.CAN_GET_OBJECT),
        ("s3:GetObjectAcl", ek.CAN_GET_OBJECT_ACL),
        ("s3:PutObject", ek.CAN_PUT_OBJECT),
        ("s3:PutObjectAcl", ek.CAN_PUT_OBJECT_ACL),
    ],
)
def test_bucket_object_actions_evaluate_namespace_but_target_bucket(
    action: str,
    edge_kind: str,
) -> None:
    bucket = _bucket()
    bucket._lookup = S3PermissionLookup(
        statements=(
            _policy_row(
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": USER_ARN},
                    "Action": action,
                    "Resource": f"{BUCKET_ARN}/*",
                }
            ),
        ),
    )

    edges = _permission_edges(bucket)

    assert [edge.kind for edge in edges] == [edge_kind]
    assert edges[0].end.value == BUCKET_ARN


@pytest.mark.parametrize("action", sorted(S3_OBJECT_PERMISSION_ACTIONS))
def test_bucket_policy_deny_blocks_same_account_namespace_permission(
    action: str,
) -> None:
    bucket = _bucket()
    bucket._lookup = S3PermissionLookup(
        permissions=(_permission(action, BUCKET_ARN, "s3:bucket"),),
        statements=(
            _policy_row(
                {
                    "Effect": "Deny",
                    "Principal": {"AWS": USER_ARN},
                    "Action": action,
                    "Resource": f"{BUCKET_ARN}/*",
                }
            ),
        ),
    )

    assert _permission_edges(bucket) == []


def test_cross_account_bucket_namespace_requires_bucket_policy_allow() -> None:
    permission = _permission(
        "s3:GetObject",
        BUCKET_ARN,
        "s3:bucket",
        principal_arn=OTHER_USER_ARN,
        principal_account_id=OTHER_ACCOUNT_ID,
    )
    bucket = _bucket()
    bucket._lookup = S3PermissionLookup(permissions=(permission,))

    assert _permission_edges(bucket) == []

    bucket._lookup = S3PermissionLookup(
        permissions=(permission,),
        statements=(
            _policy_row(
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": OTHER_USER_ARN},
                    "Action": "s3:GetObject",
                    "Resource": f"{BUCKET_ARN}/*",
                }
            ),
        ),
    )

    edges = _permission_edges(bucket)

    assert [edge.kind for edge in edges] == [ek.CAN_GET_OBJECT]
    assert edges[0].end.value == BUCKET_ARN


def test_restrict_public_buckets_blocks_only_cross_account_public_access() -> None:
    permission = _permission(
        "s3:GetObject",
        OBJECT_ARN,
        "s3:object",
        principal_arn=OTHER_USER_ARN,
        principal_account_id=OTHER_ACCOUNT_ID,
    )
    obj = _object()
    obj._lookup = S3PermissionLookup(
        permissions=(permission,),
        statements=(
            _policy_row(
                {
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "s3:GetObject",
                    "Resource": f"{BUCKET_ARN}/*",
                }
            ),
        ),
        authorization_context=(
            "BucketOwnerPreferred",
            False,
            True,
        ),
    )

    edges = _permission_edges(obj)

    assert [edge.start.value for edge in edges] == [USER_ARN]
    assert OTHER_USER_ARN not in {edge.start.value for edge in edges}


def test_aws_policy_status_overrides_wildcard_principal_fallback() -> None:
    permission = _permission(
        "s3:GetObject",
        OBJECT_ARN,
        "s3:object",
        principal_arn=OTHER_USER_ARN,
        principal_account_id=OTHER_ACCOUNT_ID,
    )
    obj = _object(policy_is_public=False)
    obj._lookup = S3PermissionLookup(
        permissions=(permission,),
        statements=(
            _policy_row(
                {
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "s3:GetObject",
                    "Resource": f"{BUCKET_ARN}/*",
                    "Condition": {
                        "StringEquals": {
                            "aws:PrincipalAccount": OTHER_ACCOUNT_ID,
                        }
                    },
                }
            ),
        ),
        authorization_context=(
            "BucketOwnerPreferred",
            False,
            True,
        ),
    )

    edges = _permission_edges(obj)

    assert OTHER_USER_ARN in {edge.start.value for edge in edges}


def test_public_bucket_acl_maps_supported_permissions() -> None:
    bucket = _bucket(
        acl={
            "Grants": [
                {
                    "Grantee": {
                        "Type": "Group",
                        "URI": "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
                    },
                    "Permission": "READ",
                },
                {
                    "Grantee": {
                        "Type": "Group",
                        "URI": "http://acs.amazonaws.com/groups/global/AllUsers",
                    },
                    "Permission": "READ_ACP",
                },
            ]
        }
    )
    bucket._lookup = S3PermissionLookup()

    assert [edge.kind for edge in _permission_edges(bucket)] == [
        ek.CAN_GET_BUCKET_ACL,
        ek.CAN_LIST_BUCKET,
    ]


@pytest.mark.parametrize(
    "authorization_context",
    [
        ("BucketOwnerEnforced", False, False),
        ("BucketOwnerPreferred", True, False),
    ],
)
def test_public_bucket_acl_respects_effective_acl_controls(
    authorization_context: tuple[str | None, bool, bool],
) -> None:
    bucket = _bucket(
        acl={
            "Grants": [
                {
                    "Grantee": {
                        "Type": "Group",
                        "URI": "http://acs.amazonaws.com/groups/global/AllUsers",
                    },
                    "Permission": "FULL_CONTROL",
                }
            ]
        }
    )
    bucket._lookup = S3PermissionLookup(authorization_context=authorization_context)

    assert _permission_edges(bucket) == []


def test_explicit_identity_deny_blocks_acl_permission() -> None:
    bucket = _bucket(
        acl={
            "Grants": [
                {
                    "Grantee": {
                        "Type": "Group",
                        "URI": "http://acs.amazonaws.com/groups/global/AllUsers",
                    },
                    "Permission": "READ",
                }
            ]
        }
    )
    bucket._lookup = S3PermissionLookup(
        constraints=(
            _constraint_row(
                {
                    "Effect": "Deny",
                    "Action": "s3:ListBucket",
                    "Resource": BUCKET_ARN,
                }
            ),
        )
    )

    assert _permission_edges(bucket) == []


def test_overlapping_s3_sources_emit_one_edge() -> None:
    bucket = _bucket(
        acl={
            "Grants": [
                {
                    "Grantee": {
                        "Type": "Group",
                        "URI": "http://acs.amazonaws.com/groups/global/AllUsers",
                    },
                    "Permission": "READ",
                }
            ]
        }
    )
    bucket._lookup = S3PermissionLookup(
        permissions=(_permission("s3:ListBucket", BUCKET_ARN, "s3:bucket"),),
        statements=(
            _policy_row(
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": USER_ARN},
                    "Action": "s3:ListBucket",
                    "Resource": BUCKET_ARN,
                }
            ),
        ),
    )

    assert [edge.kind for edge in _permission_edges(bucket)] == [ek.CAN_LIST_BUCKET]


def test_bucket_permission_generation_remains_bounded() -> None:
    permission_count = 5_000
    bucket = _bucket()
    lookup = CountingS3PermissionLookup(
        permissions=tuple(
            _permission(
                "s3:ListBucket",
                BUCKET_ARN,
                "s3:bucket",
                principal_arn=(f"arn:aws:iam::{ACCOUNT_ID}:user/performance-{index}"),
            )
            for index in range(permission_count)
        )
    )
    bucket._lookup = lookup

    started = perf_counter()
    edges = _permission_edges(bucket)
    elapsed = perf_counter() - started

    assert len(edges) == permission_count
    assert lookup.resource_permission_requests == 0
    assert lookup.candidate_requests == 1
    assert lookup.resource_policy_requests == [BUCKET_ARN]
    assert lookup.authorization_context_requests == 1
    assert elapsed < 5.0, (
        f"generated {permission_count} S3 permission edges in {elapsed:.2f}s"
    )


def test_s3_permission_stage_counts_identify_candidate_expansion() -> None:
    resource_count = 2
    principal_count = 3
    action_count = len(S3_BUCKET_PERMISSION_ACTIONS)
    results = _profile_s3_permissions(
        resource_count,
        principal_count,
        "identity",
        "direct_policy",
        "wildcard_policy",
        "acl",
        "evaluation",
        "final_candidates",
    )

    assert results["identity"]["emitted"] == (
        resource_count * principal_count * action_count
    )
    assert results["direct_policy"]["emitted"] == resource_count * action_count
    assert (
        results["wildcard_policy"]["emitted"]
        == resource_count * principal_count * action_count
    )
    assert results["acl"]["emitted"] == resource_count * principal_count * 4
    assert results["evaluation"]["emitted"] == (
        results["identity"]["emitted"]
        + results["direct_policy"]["emitted"]
        + results["wildcard_policy"]["emitted"]
        + results["acl"]["emitted"]
    )
    assert results["final_candidates"]["emitted"] == (
        resource_count * principal_count * (action_count + 3)
    )


def test_streamed_s3_projection_does_not_retain_completed_resources() -> None:
    principal_count = 50
    one_resource = _profile_s3_permissions(
        1,
        principal_count,
        "streamed_projection",
    )["streamed_projection"]
    many_resources = _profile_s3_permissions(
        10,
        principal_count,
        "streamed_projection",
    )["streamed_projection"]

    assert many_resources["emitted"] == one_resource["emitted"] * 10
    assert many_resources["traced_peak_bytes"] <= (
        one_resource["traced_peak_bytes"] * 2 + 1_000_000
    )
