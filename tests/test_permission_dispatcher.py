import json

import pytest

from openhound_aws.kinds import edges as ek
from openhound_aws.kinds import nodes as nk
from openhound_aws.models.account import Account
from openhound_aws.models.group import Group
from openhound_aws.permissions.catalog import (
    ACTION_TO_EDGE_KIND,
    PERMISSION_DEFINITIONS,
)
from openhound_aws.permissions.dispatcher import (
    ACCOUNT_DIRECT_GRANT_RESOURCE_TYPES,
    account_final_permission_edge_definitions,
    account_final_permission_edges,
    account_final_target_models,
    account_kms_permission_edges,
    account_principal_permission_edges,
    account_role_permission_edges,
    identity_final_target_models,
)
from openhound_aws.permissions.definitions import PermissionEvaluationOwner
from openhound_aws.permissions.role_permissions import RolePermissions
from openhound_aws.permissions.s3_permissions import S3_OBJECT_PERMISSION_ACTIONS
from openhound_aws.permissions.types import (
    DirectGrantPermissionRow,
    EvaluatedPermission,
)

ACCOUNT_ID = "123456789012"
GROUP_ARN = f"arn:aws:iam::{ACCOUNT_ID}:group/admins"
INSTANCE_ARN = f"arn:aws:ec2:us-east-1:{ACCOUNT_ID}:instance/i-example"
FUNCTION_ARN = f"arn:aws:lambda:us-east-1:{ACCOUNT_ID}:function:application"
PARAMETER_ARN = f"arn:aws:ssm:us-east-1:{ACCOUNT_ID}:parameter/application/config"
KEY_ARN = f"arn:aws:kms:us-east-1:{ACCOUNT_ID}:key/example"


def permission_row(
    principal_arn: str,
    action: str,
    resource_arn: str,
    resource_type: str,
) -> tuple:
    return (
        principal_arn,
        ACCOUNT_ID,
        action,
        resource_arn,
        ACCOUNT_ID,
        resource_type,
        False,
        "",
    )


def direct_grant_row(
    principal_arn: str,
    action: str,
    resource_arn: str,
    resource_type: str,
) -> DirectGrantPermissionRow:
    return DirectGrantPermissionRow(
        principal_arn=principal_arn,
        principal_account_id=ACCOUNT_ID,
        action=action,
        resource_arn=resource_arn,
        resource_account_id=ACCOUNT_ID,
        resource_type=resource_type,
        authorization_source="resource_policy_exact",
        boundary_mode="deny_only",
        conditions="",
        evaluation_arn=resource_arn,
        policy_resource_arn=resource_arn,
        resource_has_policy=True,
    )


def test_account_model_owns_final_permission_dispatch() -> None:
    principal_arn = f"arn:aws:iam::{ACCOUNT_ID}:user/alice"
    requested: list[tuple[str, tuple[str, ...]]] = []

    class Lookup:
        def iter_final_permissions_for_account(
            self,
            requested_account_id: str,
            *,
            direct_resource_types: tuple[str, ...],
        ):
            requested.append((requested_account_id, direct_resource_types))
            yield permission_row(
                principal_arn,
                "s3:ListAllMyBuckets",
                f"arn:aws:iam::{ACCOUNT_ID}:root",
                "aws:account",
            )

    account = Account.model_construct(account_id=ACCOUNT_ID)
    account._lookup = Lookup()

    edges = list(account._final_permission_edges)

    assert requested == [(ACCOUNT_ID, ACCOUNT_DIRECT_GRANT_RESOURCE_TYPES)]
    assert [edge.kind for edge in edges] == [ek.CAN_LIST_ALL_MY_BUCKETS]
    assert edges[0].start.value == principal_arn


def test_identity_final_target_mapping_uses_model_classmethods() -> None:
    models = identity_final_target_models()
    identity_final_resource_types = {
        resource_type
        for definition in PERMISSION_DEFINITIONS
        if definition.evaluation_owner == PermissionEvaluationOwner.IDENTITY_FINAL
        for resource_type in definition.resource_types
    }

    assert len(models) == len(set(models))
    assert set(models) == identity_final_resource_types
    assert all(
        callable(model.identity_final_permission_edges) for model in models.values()
    )


def test_account_final_target_mapping_adds_s3_fast_path_models() -> None:
    models = account_final_target_models()

    assert set(models) == {
        *identity_final_target_models(),
        "s3:bucket",
    }
    assert all(
        callable(model.identity_final_permission_edges) for model in models.values()
    )


def test_account_declares_only_bucket_endpoints_for_s3_object_actions() -> None:
    definitions = {
        (definition.start, definition.end, definition.kind)
        for definition in account_final_permission_edge_definitions()
    }

    for action in S3_OBJECT_PERMISSION_ACTIONS:
        edge_kind = ACTION_TO_EDGE_KIND[action]
        for principal_kind in (nk.USER, nk.ROLE):
            assert (principal_kind, nk.S3_BUCKET, edge_kind) in definitions
            assert (principal_kind, nk.S3_OBJECT, edge_kind) not in definitions


def test_target_model_rejects_permission_for_another_resource_type() -> None:
    row = permission_row(
        f"arn:aws:iam::{ACCOUNT_ID}:user/alice",
        "iam:SetDefaultPolicyVersion",
        f"arn:aws:iam::{ACCOUNT_ID}:policy/Operators",
        "iam:policy",
    )

    with pytest.raises(ValueError, match="was dispatched"):
        list(Group.identity_final_permission_edges((row,)))


def test_dispatcher_rejects_an_unregistered_identity_final_target() -> None:
    principal_arn = f"arn:aws:iam::{ACCOUNT_ID}:user/alice"

    class Lookup:
        def iter_final_permissions_for_account(
            self,
            principal_account_id: str,
            *,
            direct_resource_types: tuple[str, ...],
        ):
            assert principal_account_id == ACCOUNT_ID
            assert direct_resource_types == ACCOUNT_DIRECT_GRANT_RESOURCE_TYPES
            yield permission_row(
                principal_arn,
                "iam:DeleteGroup",
                "arn:aws:service::123456789012:unknown/example",
                "service:unknown",
            )

    with pytest.raises(ValueError, match="No account-final target model"):
        list(account_final_permission_edges(ACCOUNT_ID, Lookup()))


def test_dispatcher_keeps_a_complete_target_group_for_meta_edges() -> None:
    principal_arn = f"arn:aws:iam::{ACCOUNT_ID}:user/alice"
    stack_arn = (
        f"arn:aws:cloudformation:us-east-1:{ACCOUNT_ID}:stack/application/stack-id"
    )

    class Lookup:
        def iter_final_permissions_for_account(
            self,
            principal_account_id: str,
            *,
            direct_resource_types: tuple[str, ...],
        ):
            assert principal_account_id == ACCOUNT_ID
            assert direct_resource_types == ACCOUNT_DIRECT_GRANT_RESOURCE_TYPES
            for action in (
                "cloudformation:CreateChangeSet",
                "cloudformation:ExecuteChangeSet",
            ):
                yield permission_row(
                    principal_arn,
                    action,
                    stack_arn,
                    "cloudformation:stack",
                )

    edges = list(account_final_permission_edges(ACCOUNT_ID, Lookup()))

    assert {edge.kind for edge in edges} == {
        ek.CAN_CREATE_CLOUD_FORMATION_CHANGE_SET,
        ek.CAN_EXECUTE_EXISTING_CLOUD_FORMATION_CHANGE_SET,
        ek.CAN_EXECUTE_CLOUD_FORMATION_CHANGE_SET,
    }


def test_account_final_dispatch_does_not_emit_lookup_only_principal_targets() -> None:
    principal_arn = f"arn:aws:iam::{ACCOUNT_ID}:user/alice"

    class Lookup:
        def iter_final_permissions_for_account(
            self,
            principal_account_id: str,
            *,
            direct_resource_types: tuple[str, ...],
        ):
            assert principal_account_id == ACCOUNT_ID
            assert direct_resource_types == ACCOUNT_DIRECT_GRANT_RESOURCE_TYPES
            yield permission_row(
                principal_arn,
                "iam:AttachRolePolicy",
                f"arn:aws:iam::{ACCOUNT_ID}:role/*",
                "iam:role",
            )
            yield permission_row(
                principal_arn,
                "iam:CreateAccessKey",
                f"arn:aws:iam::{ACCOUNT_ID}:user/*",
                "iam:user",
            )

    assert list(account_final_permission_edges(ACCOUNT_ID, Lookup())) == []


def test_account_dispatch_combines_identity_and_direct_rows_for_meta_edges() -> None:
    principal_arn = f"arn:aws:iam::{ACCOUNT_ID}:user/alice"
    role_arn = f"arn:aws:iam::{ACCOUNT_ID}:role/reader"
    requested: list[tuple[str, tuple[str, ...]]] = []

    class Lookup:
        def iter_final_permissions_for_account(
            self,
            principal_account_id: str,
            *,
            direct_resource_types: tuple[str, ...],
        ):
            requested.append((principal_account_id, direct_resource_types))
            yield permission_row(
                role_arn,
                "lambda:InvokeFunction",
                FUNCTION_ARN,
                "lambda:function",
            )
            for action in (
                "lambda:InvokeFunction",
                "lambda:UpdateFunctionCode",
                "lambda:UpdateFunctionConfiguration",
            ):
                yield permission_row(
                    principal_arn,
                    action,
                    FUNCTION_ARN,
                    "lambda:function",
                )

    edges = list(account_final_permission_edges(ACCOUNT_ID, Lookup()))

    assert requested == [(ACCOUNT_ID, ACCOUNT_DIRECT_GRANT_RESOURCE_TYPES)]
    assert {edge.kind for edge in edges} == {
        ek.CAN_INVOKE_LAMBDA_FUNCTION,
        ek.CAN_UPDATE_LAMBDA_CODE,
        ek.CAN_UPDATE_LAMBDA_CONFIGURATION,
        ek.LAMBDA_FUNCTION_WRITE,
    }
    assert {
        edge.start.value for edge in edges if edge.kind == ek.CAN_INVOKE_LAMBDA_FUNCTION
    } == {principal_arn, role_arn}
    assert [
        edge.start.value for edge in edges if edge.kind == ek.LAMBDA_FUNCTION_WRITE
    ] == [principal_arn]


def test_account_principal_dispatch_groups_rows_for_self_and_composite_edges() -> None:
    principal_arn = f"arn:aws:iam::{ACCOUNT_ID}:user/alice"
    role_wildcard = f"arn:aws:iam::{ACCOUNT_ID}:role/*"

    class Lookup:
        def iter_principal_evaluation_permissions_for_account(
            self,
            principal_account_id: str,
        ):
            assert principal_account_id == ACCOUNT_ID
            yield permission_row(
                principal_arn,
                "iam:AttachRolePolicy",
                role_wildcard,
                "iam:role",
            )
            yield permission_row(
                principal_arn,
                "iam:CreateRole",
                role_wildcard,
                "iam:role",
            )
            yield permission_row(
                principal_arn,
                "sts:AssumeRole",
                role_wildcard,
                "iam:role",
            )
            yield permission_row(
                principal_arn,
                "sts:GetSessionToken",
                f"arn:aws:sts::{ACCOUNT_ID}:session-token/*",
                "sts:session-token",
            )

        def principal_policy_relationships(
            self,
            account_id: str,
        ) -> tuple:
            assert account_id == ACCOUNT_ID
            return ()

        def role_trusted_services(self, account_id: str) -> tuple:
            assert account_id == ACCOUNT_ID
            return ()

    edges = list(account_principal_permission_edges(ACCOUNT_ID, Lookup()))

    assert {edge.kind for edge in edges} == {
        ek.CAN_ATTACH_ROLE_POLICY_WILDCARD,
        ek.CAN_CREATE_AND_ASSUME_ADMIN_ROLE,
        ek.CAN_GET_SESSION_TOKEN,
    }
    assert all(edge.start.value == principal_arn for edge in edges)


def test_account_role_dispatch_consolidates_identity_and_direct_paths(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    principal_arn = f"arn:aws:iam::{ACCOUNT_ID}:user/alice"
    role_arn = f"arn:aws:iam::{ACCOUNT_ID}:role/target"
    row = permission_row(
        principal_arn,
        "sts:AssumeRole",
        role_arn,
        "iam:role",
    )

    class Lookup:
        def iter_role_resource_model_permissions_for_account(
            self,
            account_id: str,
        ):
            assert account_id == ACCOUNT_ID
            yield row

        def iter_role_direct_grant_permissions_for_account(
            self,
            account_id: str,
        ):
            assert account_id == ACCOUNT_ID
            yield direct_grant_row(
                principal_arn,
                "sts:AssumeRole",
                role_arn,
                "iam:role",
            )

    def evaluate_permissions(self: RolePermissions):
        for permission in self.permissions:
            yield EvaluatedPermission.from_provisional(permission)

    monkeypatch.setattr(
        RolePermissions,
        "_evaluate_permissions",
        evaluate_permissions,
    )

    edges = list(account_role_permission_edges(ACCOUNT_ID, Lookup()))

    assert [edge.kind for edge in edges] == [ek.CAN_ASSUME_ROLE]
    assert edges[0].start.value == principal_arn
    assert edges[0].end.value == role_arn


def test_account_kms_dispatch_consolidates_identity_and_direct_paths() -> None:
    principal_arn = f"arn:aws:iam::{ACCOUNT_ID}:user/alice"
    row = permission_row(
        principal_arn,
        "kms:Decrypt",
        KEY_ARN,
        "kms:key",
    )
    statement = {
        "Effect": "Allow",
        "Principal": {"AWS": principal_arn},
        "Action": "kms:Decrypt",
        "Resource": "*",
    }

    class Lookup:
        def iter_kms_key_managers_for_account(self, account_id: str):
            assert account_id == ACCOUNT_ID
            yield KEY_ARN, "CUSTOMER"

        def iter_kms_resource_policy_statements_for_account(
            self,
            account_id: str,
        ):
            assert account_id == ACCOUNT_ID
            yield (
                "kms:0",
                "resource",
                KEY_ARN,
                "kms:key",
                ACCOUNT_ID,
                json.dumps(statement),
                "Allow",
                json.dumps(statement["Principal"]),
                None,
                True,
                False,
                True,
                False,
            )

        def iter_kms_resource_model_permissions_for_account(
            self,
            account_id: str,
        ):
            assert account_id == ACCOUNT_ID
            yield row

        def iter_kms_direct_grant_permissions_for_account(
            self,
            account_id: str,
        ):
            assert account_id == ACCOUNT_ID
            yield direct_grant_row(
                principal_arn,
                "kms:Decrypt",
                KEY_ARN,
                "kms:key",
            )

    edges = list(account_kms_permission_edges(ACCOUNT_ID, Lookup()))

    assert [edge.kind for edge in edges] == [ek.CAN_DECRYPT_KMS_KEY]
    assert edges[0].start.value == principal_arn
    assert edges[0].end.value == KEY_ARN
