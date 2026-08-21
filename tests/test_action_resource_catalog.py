from pathlib import Path

import duckdb

from openhound_aws.kinds import nodes as nk
from openhound_aws.kinds.mapping import SERVICE_TO_NODE_KIND
from openhound_aws.permissions.catalog import (
    ACTION_TO_EDGE_KIND,
    ACTION_TO_PROJECTION,
    PERMISSION_DEFINITIONS,
    PermissionProjection,
    actions_for_resource_type,
)
from openhound_aws.permissions.ec2_permissions import (
    EC2_INSTANCE_PERMISSION_ACTIONS,
    EC2_PERMISSION_ACTIONS,
    EC2_VOLUME_SWAP_ACTIONS,
    SSM_MANAGED_INSTANCE_ACTIONS,
)
from openhound_aws.permissions.kms_permissions import (
    KMS_CUSTOMER_MANAGED_ACTIONS,
    KMS_PERMISSION_ACTIONS,
)
from openhound_aws.permissions.lambda_permissions import (
    LAMBDA_MANAGEMENT_PERMISSION_ACTIONS,
    LAMBDA_PERMISSION_ACTIONS,
)
from openhound_aws.permissions.principal_evaluation import (
    PRINCIPAL_EVALUATION_ACTIONS,
)
from openhound_aws.permissions.s3_permissions import (
    S3_ACL_PERMISSION_ACTIONS,
    S3_BUCKET_PERMISSION_ACTIONS,
    S3_OBJECT_PERMISSION_ACTIONS,
)
from openhound_aws.permissions.ssm_permissions import (
    SSM_PARAMETER_DATA_ACTIONS,
    SSM_PARAMETER_DELETE_ACTIONS,
    SSM_PARAMETER_PERMISSION_ACTIONS,
)
from openhound_aws.transforms import create_permission_catalogs

DEFERRED_STS_ACTIONS = {
    "sts:AssumeRoleWithSAML",
    "sts:AssumeRoleWithWebIdentity",
}

EXPECTED_PROJECTION_ACTIONS = {
    PermissionProjection.PRINCIPAL: {
        "cloudformation:CreateStackInstances",
        "eks:AssociateAccessPolicy",
        "eks:CreateAccessEntry",
        "eks:CreateNodegroup",
        "eks:CreatePodIdentityAssociation",
        "iam:PassRole",
        "sts:GetFederationToken",
        "sts:GetSessionToken",
    },
    PermissionProjection.ROLE: {
        "sts:AssumeRole",
        "sts:AssumeRoleWithSAML",
        "sts:AssumeRoleWithWebIdentity",
    },
    PermissionProjection.KMS: {
        "kms:CreateGrant",
        "kms:Decrypt",
        "kms:DisableKey",
        "kms:Encrypt",
        "kms:GenerateDataKey",
        "kms:PutKeyPolicy",
        "kms:ScheduleKeyDeletion",
    },
    PermissionProjection.LAMBDA: set(LAMBDA_PERMISSION_ACTIONS),
    PermissionProjection.EC2: {
        "ec2:AttachVolume",
        "ec2:DetachVolume",
        "ec2:StartInstances",
        "ec2:StopInstances",
        "ssm:SendCommand",
        "ssm:StartSession",
    },
    PermissionProjection.SSM: {"ssm:GetParameter", "ssm:PutParameter"},
    PermissionProjection.S3: {
        "s3:DeleteBucket",
        "s3:DeleteBucketPolicy",
        "s3:DeleteObject",
        "s3:GetBucketAcl",
        "s3:GetBucketPolicy",
        "s3:GetObject",
        "s3:GetObjectAcl",
        "s3:ListBucket",
        "s3:PutBucketAcl",
        "s3:PutBucketOwnershipControls",
        "s3:PutBucketPolicy",
        "s3:PutBucketPublicAccessBlock",
        "s3:PutObject",
        "s3:PutObjectAcl",
    },
}

PRINCIPAL_MODEL_ACTIONS = EXPECTED_PROJECTION_ACTIONS[
    PermissionProjection.PRINCIPAL
]


def test_generic_edge_actions_have_resource_types() -> None:
    resource_types = {
        definition.action
        for definition in PERMISSION_DEFINITIONS
        if definition.resource_types
    }

    assert set(ACTION_TO_EDGE_KIND) - resource_types == DEFERRED_STS_ACTIONS


def test_principal_evaluation_actions_have_resource_types() -> None:
    resource_type_actions = {
        definition.action
        for definition in PERMISSION_DEFINITIONS
        if definition.resource_types
    }

    assert PRINCIPAL_EVALUATION_ACTIONS <= resource_type_actions


def test_permission_definitions_are_unique() -> None:
    actions = [definition.action for definition in PERMISSION_DEFINITIONS]

    assert len(actions) == len(set(actions))


def test_permission_projections_are_explicit() -> None:
    assert set(ACTION_TO_PROJECTION) == {
        definition.action for definition in PERMISSION_DEFINITIONS
    }
    for projection, expected_actions in EXPECTED_PROJECTION_ACTIONS.items():
        assert {
            action
            for action, actual_projection in ACTION_TO_PROJECTION.items()
            if actual_projection == projection
        } == expected_actions


def test_permission_definition_exceptions_are_explicit() -> None:
    without_resource_types = {
        definition.action
        for definition in PERMISSION_DEFINITIONS
        if not definition.resource_types
    }
    without_edge_kinds = {
        definition.action
        for definition in PERMISSION_DEFINITIONS
        if definition.edge_kind is None
    }

    assert without_resource_types == DEFERRED_STS_ACTIONS
    assert without_edge_kinds == PRINCIPAL_MODEL_ACTIONS - {
        "iam:PassRole",
        "sts:GetFederationToken",
        "sts:GetSessionToken",
    }


def test_semantic_action_subsets_are_catalogued() -> None:
    role_permission_actions = actions_for_resource_type("iam:role") - {
        "iam:CreateRole",
        "iam:PassRole",
    }
    role_management_actions = role_permission_actions - {"sts:AssumeRole"}
    assert KMS_CUSTOMER_MANAGED_ACTIONS <= KMS_PERMISSION_ACTIONS
    assert LAMBDA_MANAGEMENT_PERMISSION_ACTIONS <= LAMBDA_PERMISSION_ACTIONS
    assert role_management_actions <= role_permission_actions
    assert SSM_PARAMETER_DELETE_ACTIONS | SSM_PARAMETER_DATA_ACTIONS == (
        SSM_PARAMETER_PERMISSION_ACTIONS
    )
    assert (
        EC2_INSTANCE_PERMISSION_ACTIONS
        | EC2_VOLUME_SWAP_ACTIONS
        | SSM_MANAGED_INSTANCE_ACTIONS
        == EC2_PERMISSION_ACTIONS
        == actions_for_resource_type("ec2:instance")
    )
    acl_actions = frozenset().union(*S3_ACL_PERMISSION_ACTIONS.values())
    assert acl_actions <= S3_BUCKET_PERMISSION_ACTIONS | S3_OBJECT_PERMISSION_ACTIONS


def test_python_action_resource_types_seed_duckdb() -> None:
    con = duckdb.connect()
    con.execute("CREATE SCHEMA aws")

    create_permission_catalogs(con, "aws")

    rows = con.execute(
        "SELECT action, resource_type FROM aws.action_resource_types"
    ).fetchall()
    expected_rows = {
        (definition.action, resource_type)
        for definition in PERMISSION_DEFINITIONS
        for resource_type in definition.resource_types
    }
    assert set(rows) == expected_rows


def test_python_action_routes_seed_duckdb() -> None:
    con = duckdb.connect()
    con.execute("CREATE SCHEMA aws")

    create_permission_catalogs(con, "aws")

    rows = con.execute(
        """SELECT
            action,
            projection,
            dispatch_to_resource_account,
            accepts_resource_policy,
            resource_policy_mode
        FROM aws.action_routes"""
    ).fetchall()
    assert set(rows) == {
        (
            definition.action,
            definition.projection.value,
            definition.projection.dispatch_to_resource_account,
            definition.accepts_resource_policy,
            definition.resource_policy_mode.value,
        )
        for definition in PERMISSION_DEFINITIONS
    }


def test_action_target_catalog_is_unique_and_well_formed() -> None:
    definitions = [
        definition
        for definition in PERMISSION_DEFINITIONS
        if definition.target is not None
    ]

    assert {definition.action for definition in definitions} == {
        "iam:CreateGroup",
        "iam:CreateOpenIDConnectProvider",
        "iam:CreateRole",
        "iam:CreateSAMLProvider",
        "iam:CreateUser",
        "lambda:CreateFunction",
        "s3:DeleteObject",
        "s3:GetObject",
        "s3:GetObjectAcl",
        "s3:PutObject",
        "s3:PutObjectAcl",
        "sts:GetFederationToken",
        "sts:GetSessionToken",
    }
    assert all(len(definition.resource_types) == 1 for definition in definitions)
    assert all(
        definition.target.region_scope != "regional"
        or definition.target.resource_path is not None
        for definition in definitions
        if definition.target is not None
    )
    s3_object_definitions = [
        definition
        for definition in definitions
        if definition.action in S3_OBJECT_PERMISSION_ACTIONS
    ]
    assert {definition.action for definition in s3_object_definitions} == (
        S3_OBJECT_PERMISSION_ACTIONS
    )
    assert S3_OBJECT_PERMISSION_ACTIONS <= S3_BUCKET_PERMISSION_ACTIONS
    assert all(
        definition.target is not None
        and definition.target.mode == "parent"
        and definition.target.parent_resource_type == "s3:bucket"
        and definition.target.resource_suffix == "/*"
        for definition in s3_object_definitions
    )
    assert all(
        definition.target.mode != "parent"
        or (
            definition.target.parent_resource_type is not None
            and definition.target.resource_suffix is not None
        )
        for definition in definitions
        if definition.target is not None
    )


def test_python_action_target_rules_seed_duckdb() -> None:
    con = duckdb.connect()
    con.execute("CREATE SCHEMA aws")

    create_permission_catalogs(con, "aws")

    rows = con.execute(
        """SELECT action, evaluation_service, evaluation_resource_type
        FROM aws.action_target_rules"""
    ).fetchall()
    definitions = {
        definition.action: definition
        for definition in PERMISSION_DEFINITIONS
        if definition.target is not None
    }
    assert {row[0] for row in rows} == set(definitions)
    assert all(
        service == action.partition(":")[0]
        and resource_type in definitions[action].resource_types
        for action, service, resource_type in rows
    )


def test_preprocessing_does_not_reference_the_legacy_full_action_catalog() -> None:
    sql_path = (
        Path(__file__).parents[1]
        / "src"
        / "openhound_aws"
        / "sql"
        / "00_catalogs_and_resources.sql"
    )
    sql = sql_path.read_text(encoding="utf-8")

    assert "action_catalog" not in sql
    assert "read_json_auto" not in sql


def test_new_resource_types_map_to_graph_nodes() -> None:
    assert SERVICE_TO_NODE_KIND["aws:account"] == nk.ACCOUNT
    assert SERVICE_TO_NODE_KIND["cloudformation:stackset"] == (
        nk.CLOUDFORMATION_STACK_SET
    )
    assert SERVICE_TO_NODE_KIND["iam:oidc-provider"] == nk.OIDC_PROVIDER
    assert SERVICE_TO_NODE_KIND["iam:saml-provider"] == nk.SAML_PROVIDER
