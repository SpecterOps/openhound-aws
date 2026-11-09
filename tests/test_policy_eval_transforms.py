import json
from pathlib import Path

import duckdb
import pytest

from openhound_aws.kinds import edges as ek
from openhound_aws.lookup import AWSLookup
from openhound_aws.models.lambda_function import LambdaFunction
from openhound_aws.permissions.dispatcher import (
    AccountProjectionContext,
    account_final_permission_edges,
    account_permission_edges,
    account_principal_permission_edges,
)
from openhound_aws.permissions.evidence import ConditionEvidence
from openhound_aws.permissions.s3_permissions import (
    S3_OBJECT_PERMISSION_ACTIONS,
    S3AuthorizationContext,
    S3Permissions,
)
from openhound_aws.permissions.types import S3PermissionCandidateRow
from openhound_aws.transforms import transforms

resource_model_evaluation = pytest.mark.skip(
    reason=(
        "legacy generic-finalization assertion; active direct-grant coverage "
        "uses direct_grant_permissions and transform-to-conversion tests"
    )
)


ACCOUNT_ID = "123456789012"
OTHER_ACCOUNT_ID = "210987654321"
USER_ARN = f"arn:aws:iam::{ACCOUNT_ID}:user/alice"
OTHER_USER_ARN = f"arn:aws:iam::{OTHER_ACCOUNT_ID}:user/bob"
SERVICE_LINKED_ROLE_ARN = (
    f"arn:aws:iam::{ACCOUNT_ID}:role/aws-service-role/"
    "support.amazonaws.com/AWSServiceRoleForSupport"
)
GROUP_ARN = f"arn:aws:iam::{ACCOUNT_ID}:group/admins"
BUCKET_ARN = "arn:aws:s3:::example-bucket"
OBJECT_ARN = "arn:aws:s3:::example-bucket/secret.txt"
OTHER_OBJECT_ARN = "arn:aws:s3:::other-bucket/secret.txt"
OTHER_BUCKET_ARN = "arn:aws:s3:::other-bucket"
PARAMETER_ARN = f"arn:aws:ssm:us-east-1:{ACCOUNT_ID}:parameter/foo"
LAMBDA_ARN = f"arn:aws:lambda:us-east-1:{ACCOUNT_ID}:function:example"
EC2_ARN = f"arn:aws:ec2:us-east-1:{ACCOUNT_ID}:instance/i-example"
TRUSTED_ROLE_ARN = f"arn:aws:iam::{ACCOUNT_ID}:role/trusted"
UNTRUSTED_ROLE_ARN = f"arn:aws:iam::{ACCOUNT_ID}:role/untrusted"
CROSS_ACCOUNT_ROLE_ARN = f"arn:aws:iam::{OTHER_ACCOUNT_ID}:role/cross-account"
DELEGATED_KEY_ARN = f"arn:aws:kms:us-east-1:{ACCOUNT_ID}:key/delegated"
DIRECT_KEY_ARN = f"arn:aws:kms:us-east-1:{ACCOUNT_ID}:key/direct"
BLOCKED_KEY_ARN = f"arn:aws:kms:us-east-1:{ACCOUNT_ID}:key/blocked"
GRANTED_KEY_ARN = f"arn:aws:kms:us-east-1:{ACCOUNT_ID}:key/granted"
MANAGEMENT_ACCOUNT_ID = "999999999999"


def _json(value: object) -> str:
    return json.dumps(value)


def _table_exists(con: duckdb.DuckDBPyConnection, table_name: str) -> bool:
    return bool(
        con.execute(
            """SELECT EXISTS (
                SELECT 1
                FROM information_schema.tables
                WHERE table_schema = 'aws'
                  AND table_name = ?
            )""",
            [table_name],
        ).fetchone()[0]
    )


def _permissions_for(
    con: duckdb.DuckDBPyConnection, principal_arn: str, resource_arn: str
) -> list[str]:
    account_id = principal_arn.split(":", 5)[4]
    native_rows = AWSLookup(con).account_permission_rows(account_id)
    return sorted(
        row[2]
        for row in native_rows.all
        if row[0] == principal_arn and row[3] == resource_arn
    )


def _native_rows(
    con: duckdb.DuckDBPyConnection,
    *,
    account_id: str = ACCOUNT_ID,
    principal_arn: str | None = None,
    resource_arn: str | None = None,
    resource_type: str | None = None,
) -> list[tuple]:
    rows = AWSLookup(con).account_permission_rows(account_id).all
    return [
        row
        for row in rows
        if principal_arn is None or row[0] == principal_arn
        if resource_arn is None or row[3] == resource_arn
        if resource_type is None or row[5] == resource_type
    ]


def _s3_object_permissions(
    con: duckdb.DuckDBPyConnection,
    object_arn: str,
    resource_account_id: str = ACCOUNT_ID,
) -> tuple:
    lookup = AWSLookup(con)
    bucket_arn = object_arn.split("/", 1)[0]
    partition = next(
        partition
        for partition in lookup.iter_s3_conversion_partitions_for_account(
            resource_account_id
        )
        if partition.bucket_arn == bucket_arn and partition.partition_id == 0
    )
    lookup.preload_s3_principal_constraint_inputs(resource_account_id)
    evaluator = S3Permissions(
        bucket_arn,
        resource_account_id,
        "s3:bucket",
        lookup,
        policy_is_public=partition.policy_is_public,
        candidate_rows=partition.candidates,
        statement_rows=partition.statements,
        authorization_context=S3AuthorizationContext(
            object_ownership=partition.object_ownership,
            ignore_public_acls=partition.ignore_public_acls,
            restrict_public_buckets=partition.restrict_public_buckets,
            resource_tags=partition.resource_tags,
            resource_tags_known=partition.resource_tags_known,
        ),
        object_request_rows=partition.object_requests,
        iam_principals=lookup.iam_principals_for_account(resource_account_id),
    )
    return tuple(evaluator._evaluate_object_permissions((object_arn,)))


def _s3_candidate_rows(
    con: duckdb.DuckDBPyConnection,
    resource_arn: str,
) -> tuple[S3PermissionCandidateRow, ...]:
    rows = con.execute(
        """SELECT
            principal_arn,
            principal_account_id,
            action,
            resource_arn,
            resource_account_id,
            resource_type,
            authorization_source,
            statement_id,
            condition::VARCHAR,
            boundary_mode,
            conditions,
            evaluation_arn,
            policy_resource_arn,
            resource_has_policy,
            evaluation_complete,
            contains_policy_variables,
            requires_resource_context,
            requires_condition_evaluation
        FROM aws.s3_permission_candidates
        WHERE resource_arn = ?""",
        [resource_arn],
    ).fetchall()
    return tuple(S3PermissionCandidateRow.from_lookup_row(row) for row in rows)


def _eks_access_entry_arn(cluster_arn: str) -> str:
    return (
        cluster_arn.replace(":cluster/", ":access-entry/")
        + "/type/principal-id/entry-id"
    )


def _setup_connection(database: str = ":memory:") -> duckdb.DuckDBPyConnection:
    con = duckdb.connect(database)
    con.execute("CREATE SCHEMA aws")
    con.execute(
        """
        CREATE TABLE aws.accounts (
            account_id VARCHAR,
            arn VARCHAR
        );
        INSERT INTO aws.accounts VALUES (?, ?);
        """,
        [
            ACCOUNT_ID,
            f"arn:aws:organizations::{ACCOUNT_ID}:account/example/{ACCOUNT_ID}",
        ],
    )
    con.execute(
        """
        CREATE TABLE aws.resources_with_identities (
            arn VARCHAR,
            owning_account_id VARCHAR,
            region VARCHAR,
            resource_type VARCHAR,
            service VARCHAR
        )
        """
    )
    con.execute(
        """
        CREATE TABLE aws.users (
            arn VARCHAR,
            account_id VARCHAR,
            create_date TIMESTAMP,
            user_name VARCHAR,
            user_id VARCHAR,
            group_list JSON,
            _dlt_id VARCHAR,
            _dlt_load_id VARCHAR
        )
        """
    )
    con.execute(
        """
        CREATE TABLE aws.groups (
            arn VARCHAR,
            account_id VARCHAR,
            create_date TIMESTAMP,
            group_name VARCHAR,
            group_id VARCHAR,
            _dlt_id VARCHAR,
            _dlt_load_id VARCHAR
        )
        """
    )
    con.execute(
        """
        CREATE TABLE aws.roles (
            arn VARCHAR,
            account_id VARCHAR,
            create_date TIMESTAMP,
            role_name VARCHAR,
            role_id VARCHAR,
            assume_role_policy_document JSON,
            _dlt_id VARCHAR,
            _dlt_load_id VARCHAR,
            instance_profile_list JSON
        )
        """
    )
    con.execute(
        """
        CREATE TABLE aws.policies (
            arn VARCHAR,
            account_id VARCHAR,
            create_date TIMESTAMP,
            policy_name VARCHAR,
            policy_document JSON,
            _dlt_id VARCHAR,
            _dlt_load_id VARCHAR
        )
        """
    )
    con.execute(
        """
        CREATE TABLE aws.policy_attachments (
            policy_arn VARCHAR,
            entity_type VARCHAR,
            entity_name VARCHAR,
            entity_id VARCHAR,
            entity_arn VARCHAR,
            account_id VARCHAR,
            policy_document JSON
        )
        """
    )
    con.execute(
        """
        CREATE TABLE aws.inline_policies (
            entity_type VARCHAR,
            entity_name VARCHAR,
            entity_id VARCHAR,
            entity_arn VARCHAR,
            policy_name VARCHAR,
            policy_document JSON,
            account_id VARCHAR
        )
        """
    )
    con.execute(
        """
        CREATE TABLE aws.permission_boundaries (
            principal_arn VARCHAR,
            boundary_policy_arn VARCHAR
        )
        """
    )
    con.execute(
        """
        CREATE TABLE aws.s3_buckets (
            account_id VARCHAR,
            arn VARCHAR,
            region VARCHAR,
            bucket JSON,
            acl JSON,
            public_access_block_configuration JSON,
            ownership_controls JSON,
            tags JSON,
            policy JSON
        );
        CREATE TABLE aws.s3_account_public_access_blocks (
            account_id VARCHAR,
            region VARCHAR,
            public_access_block_configuration JSON
        );
        CREATE TABLE aws.eks_clusters (
            arn VARCHAR,
            identity JSON
        );
        CREATE TABLE aws.resource_policies (
            resource_arn VARCHAR,
            resource_type VARCHAR,
            policy JSON
        )
        """
    )
    con.execute(
        """
        CREATE TABLE aws.lambda_functions (
            account_id VARCHAR,
            region VARCHAR,
            function_arn VARCHAR,
            policy JSON
        )
        """
    )
    con.execute(
        """
        CREATE TABLE aws.ec2_instances (
            arn VARCHAR,
            account_id VARCHAR,
            region VARCHAR,
            instance JSON
        )
        """
    )
    con.execute(
        """
        CREATE TABLE aws.kms_keys (
            account_id VARCHAR,
            region VARCHAR,
            arn VARCHAR,
            key_metadata JSON,
            grants JSON,
            aliases JSON
        )
        """
    )
    con.execute(
        """
        CREATE TABLE aws.ssm_parameters (
            account_id VARCHAR,
            region VARCHAR,
            parameter JSON,
            tags JSON
        )
        """
    )
    con.execute(
        """
        CREATE TABLE aws.organization_relationships (
            organization_id VARCHAR,
            parent_id VARCHAR,
            parent_type VARCHAR,
            child_id VARCHAR,
            child_type VARCHAR
        );
        CREATE TABLE aws.organizations (
            account_id VARCHAR,
            organization JSON
        );
        CREATE TABLE aws.service_control_policies (
            account_id VARCHAR,
            id VARCHAR,
            name VARCHAR,
            content JSON,
            targets JSON
        );
        CREATE TABLE aws.resource_control_policies (
            account_id VARCHAR,
            id VARCHAR,
            name VARCHAR,
            content JSON,
            targets JSON
        );
        """
    )
    con.execute(
        """
        INSERT INTO aws.resources_with_identities VALUES
            (?, ?, 'global', 's3:bucket', 's3'),
            (?, ?, 'global', 's3:object', 's3'),
            (?, ?, 'us-east-1', 'ssm:parameter', 'ssm'),
            (?, ?, 'us-east-1', 'lambda:function', 'lambda')
        """,
        [
            BUCKET_ARN,
            ACCOUNT_ID,
            OBJECT_ARN,
            ACCOUNT_ID,
            PARAMETER_ARN,
            ACCOUNT_ID,
            LAMBDA_ARN,
            ACCOUNT_ID,
        ],
    )
    con.execute(
        """
        INSERT INTO aws.users VALUES
            (?, ?, now(), 'alice', 'AIDAALICE', json(?), 'u1', 'l1')
        """,
        [USER_ARN, ACCOUNT_ID, _json(["admins"])],
    )
    con.execute(
        """
        INSERT INTO aws.groups VALUES
            (?, ?, now(), 'admins', 'AGPAADMINS', 'g1', 'l1')
        """,
        [GROUP_ARN, ACCOUNT_ID],
    )
    return con


def test_instance_profile_role_lookup_uses_preprocessed_role_relationship() -> None:
    con = _setup_connection()
    role_arn = f"arn:aws:iam::{ACCOUNT_ID}:role/application-server"
    instance_profile_arn = (
        f"arn:aws:iam::{ACCOUNT_ID}:instance-profile/application-server"
    )
    con.execute(
        """
        INSERT INTO aws.roles VALUES
            (?, ?, now(), 'application-server', 'AROAAPPLICATION',
             json('{"Statement": []}'), 'r1', 'l1', json(?))
        """,
        [role_arn, ACCOUNT_ID, _json([{"Arn": instance_profile_arn}])],
    )

    transforms(con)

    lookup = AWSLookup(con)
    assert lookup.instance_profile_role(ACCOUNT_ID, instance_profile_arn) == role_arn


def test_principal_condition_context_is_available_to_conversion_lookup() -> None:
    con = _setup_connection()
    con.execute(
        """
        INSERT INTO aws.organizations VALUES
            (?, json(?));
        """,
        [
            ACCOUNT_ID,
            _json(
                {
                    "Id": "o-example",
                    "ManagementAccountId": ACCOUNT_ID,
                }
            ),
        ],
    )
    con.execute(
        """
        INSERT INTO aws.organization_relationships VALUES
            ('o-example', 'r-example', 'ROOT', ?, 'ACCOUNT');
        """,
        [ACCOUNT_ID],
    )

    transforms(con)

    lookup = AWSLookup(con)
    assert lookup.principal_condition_values(USER_ARN) == (
        ACCOUNT_ID,
        "IAMUser",
        "alice",
        "AIDAALICE",
        "[]",
        True,
        "o-example",
        "o-example/r-example/",
    )


def test_role_persistent_tags_are_known_principal_context() -> None:
    con = _setup_connection()
    tagged_role = f"arn:aws:iam::{ACCOUNT_ID}:role/tagged"
    untagged_role = f"arn:aws:iam::{ACCOUNT_ID}:role/untagged"
    con.execute("ALTER TABLE aws.roles ADD COLUMN tags JSON")
    con.execute(
        """
        INSERT INTO aws.roles VALUES
            (?, ?, now(), 'tagged', 'AROATAGGED', json('{"Statement":[]}'),
             'r-tagged', 'l1', json('[]'), json(?)),
            (?, ?, now(), 'untagged', 'AROAUNTAGGED', json('{"Statement":[]}'),
             'r-untagged', 'l1', json('[]'), json('[]'))
        """,
        [
            tagged_role,
            ACCOUNT_ID,
            _json([{"Key": "Student", "Value": "student01"}]),
            untagged_role,
            ACCOUNT_ID,
        ],
    )

    transforms(con)
    lookup = AWSLookup(con)

    assert lookup.principal_condition_values(tagged_role)[4:6] == (
        '[{"Key":"Student","Value":"student01"}]',
        True,
    )
    assert lookup.principal_condition_values(untagged_role)[4:6] == ("[]", True)


@pytest.mark.parametrize(
    ("condition_key", "condition_value"),
    [
        ("ec2:ResourceTag/eks:eks-cluster-name", "fixture-cluster"),
        ("ec2:ManagedResourceOperator", "eks.amazonaws.com"),
    ],
)
def test_ec2_collected_context_rejects_absent_eks_conditions(
    condition_key: str,
    condition_value: str,
) -> None:
    con = _setup_connection()
    con.execute(
        """
        INSERT INTO aws.resources_with_identities VALUES
            (?, ?, 'us-east-1', 'ec2:instance', 'ec2')
        """,
        [EC2_ARN, ACCOUNT_ID],
    )
    con.execute(
        """
        INSERT INTO aws.ec2_instances VALUES
            (?, ?, 'us-east-1', json(?))
        """,
        [
            EC2_ARN,
            ACCOUNT_ID,
            _json({"InstanceId": "i-example", "Tags": []}),
        ],
    )
    con.execute(
        """
        INSERT INTO aws.inline_policies VALUES
            ('User', 'alice', 'AIDAALICE', ?, 'EKSServiceRole', json(?), ?)
        """,
        [
            USER_ARN,
            _json(
                {
                    "Version": "2012-10-17",
                    "Statement": {
                        "Effect": "Allow",
                        "Action": "ec2:TerminateInstances",
                        "Resource": EC2_ARN,
                        "Condition": {
                            "StringEquals": {condition_key: condition_value}
                        },
                    },
                }
            ),
            ACCOUNT_ID,
        ],
    )

    transforms(con)

    assert _permissions_for(con, USER_ARN, EC2_ARN) == []


def test_principal_composites_receive_shared_primitive_prerequisites() -> None:
    con = _setup_connection()
    target_role = f"arn:aws:iam::{ACCOUNT_ID}:role/composite-target"
    target_user = f"arn:aws:iam::{ACCOUNT_ID}:user/composite-target"
    trust_policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Principal": {
                "Service": [
                    "cloudformation.amazonaws.com",
                    "lambda.amazonaws.com",
                ]
            },
            "Action": "sts:AssumeRole",
        },
    }
    operator_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "iam:*", "Resource": "*"},
            {"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": "*"},
            {
                "Effect": "Allow",
                "Action": [
                    "cloudformation:CreateStack",
                    "lambda:CreateFunction",
                ],
                "Resource": "*",
            },
        ],
    }
    con.execute(
        """
        INSERT INTO aws.roles VALUES
            (?, ?, now(), 'composite-target', 'AROACOMPOSITE', json(?),
             'r-composite', 'l1', json('[]'))
        """,
        [target_role, ACCOUNT_ID, _json(trust_policy)],
    )
    con.execute(
        """
        INSERT INTO aws.users VALUES
            (?, ?, now(), 'composite-target', 'AIDACOMPOSITE', json('[]'),
             'u-composite', 'l1')
        """,
        [target_user, ACCOUNT_ID],
    )
    con.execute(
        """
        INSERT INTO aws.resources_with_identities VALUES
            (?, ?, 'global', 'iam:role', 'iam'),
            (?, ?, 'global', 'iam:user', 'iam'),
            (?, ?, 'global', 'iam:user', 'iam')
        """,
        [target_role, ACCOUNT_ID, target_user, ACCOUNT_ID, USER_ARN, ACCOUNT_ID],
    )
    con.execute(
        """
        INSERT INTO aws.inline_policies VALUES
            ('User', 'alice', 'AIDAALICE', ?, 'CompositeActions', json(?), ?)
        """,
        [
            USER_ARN,
            _json(operator_policy),
            ACCOUNT_ID,
        ],
    )

    transforms(con)
    lookup = AWSLookup(con)
    rows = lookup.account_permission_rows(ACCOUNT_ID)
    edges = list(
        account_principal_permission_edges(
            AccountProjectionContext(ACCOUNT_ID, lookup),
            rows.principal,
        )
    )
    kinds = {edge.kind for edge in edges if edge.start.value == USER_ARN}

    assert {
        ek.CAN_ATTACH_ROLE_POLICY_WILDCARD,
        ek.CAN_PUT_ROLE_POLICY_WILDCARD,
        ek.CAN_UPDATE_SELF_POLICY,
        ek.CAN_UPDATE_OTHER_POLICY,
        ek.CAN_CREATE_AND_ACCESS_ADMIN_USER,
        ek.CAN_CREATE_AND_ASSUME_ADMIN_ROLE,
        ek.CAN_CREATE_AND_PASS_ADMIN_ROLE,
        ek.CAN_UPDATE_ASSUME_ROLE_POLICY_AND_ASSUME,
        ek.CAN_CREATE_OIDC_PROVIDER_AND_ASSUME_ROLE,
        ek.CAN_CREATE_SAML_PROVIDER_AND_ASSUME_ROLE,
        ek.CAN_PASS_ROLE_TO_SERVICE,
    } <= kinds
    pass_role_edge = next(
        edge
        for edge in edges
        if edge.start.value == USER_ARN
        and edge.end.value == target_role
        and edge.kind == ek.CAN_PASS_ROLE_TO_SERVICE
    )
    assert pass_role_edge.properties.is_traversable is True
    assert pass_role_edge.properties.services == "cloudformation, lambda"


def test_principal_constraint_inputs_are_materialized_for_plain_lookup() -> None:
    con = _setup_connection()
    identity_policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Action": "s3:GetObject",
            "Resource": f"{BUCKET_ARN}/*",
        },
    }
    boundary_policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Action": "s3:GetObject",
            "Resource": "*",
        },
    }
    con.execute(
        """
        INSERT INTO aws.inline_policies VALUES
            ('User', 'alice', 'AIDAALICE', ?, 'GetObjects', json(?), ?)
        """,
        [USER_ARN, _json(identity_policy), ACCOUNT_ID],
    )
    _insert_permission_boundary(con, USER_ARN, boundary_policy)

    transforms(con)

    inputs = AWSLookup(con).principal_constraint_inputs((USER_ARN,))
    assert len(inputs) == 1
    assert inputs[0].condition_values is not None
    assert inputs[0].condition_values[2] == "alice"
    assert inputs[0].has_boundary
    assert tuple(row.evaluation_type for row in inputs[0].statements) == (
        "identity",
        "permissions_boundary",
    )
    assert all(
        row.policy_version == "2012-10-17"
        for row in inputs[0].statements
    )


def test_standalone_account_supports_empty_optional_constraint_tables() -> None:
    con = _setup_connection()
    con.execute(
        """
        INSERT INTO aws.inline_policies VALUES
            ('User', 'alice', 'AIDAALICE', ?, 'ListBucket', json(?), ?)
        """,
        [
            USER_ARN,
            _json(
                {
                    "Version": "2012-10-17",
                    "Statement": {
                        "Effect": "Allow",
                        "Action": "s3:ListBucket",
                        "Resource": BUCKET_ARN,
                    },
                }
            ),
            ACCOUNT_ID,
        ],
    )

    transforms(con)

    assert _permissions_for(con, USER_ARN, BUCKET_ARN) == ["s3:ListBucket"]
    assert con.execute(
        "SELECT count(*) FROM aws.permission_boundaries"
    ).fetchone() == (0,)
    for table in (
        "organization_entity_accounts",
        "organization_policy_attachments",
        "effective_organization_policy_accounts",
        "organization_policy_statements",
    ):
        assert con.execute(f"SELECT count(*) FROM aws.{table}").fetchone() == (0,)


def test_eks_compositions_use_collected_cluster_authorization_targets() -> None:
    con = _setup_connection()
    cluster_a = f"arn:aws:eks:us-east-1:{ACCOUNT_ID}:cluster/a"
    cluster_b = f"arn:aws:eks:us-east-1:{ACCOUNT_ID}:cluster/b"
    cluster_c = f"arn:aws:eks:us-east-1:{ACCOUNT_ID}:cluster/c"
    pod_role = f"arn:aws:iam::{ACCOUNT_ID}:role/pod-identity"
    con.execute(
        """
        INSERT INTO aws.resources_with_identities VALUES
            (?, ?, 'us-east-1', 'eks:cluster', 'eks'),
            (?, ?, 'us-east-1', 'eks:cluster', 'eks'),
            (?, ?, 'us-east-1', 'eks:cluster', 'eks'),
            (?, ?, 'global', 'iam:role', 'iam')
        """,
        [
            cluster_a,
            ACCOUNT_ID,
            cluster_b,
            ACCOUNT_ID,
            cluster_c,
            ACCOUNT_ID,
            pod_role,
            ACCOUNT_ID,
        ],
    )
    con.execute(
        """
        INSERT INTO aws.eks_clusters VALUES
            (?, json('{"oidc": null}')),
            (?, json('{"oidc": null}')),
            (?, json('{"oidc": null}'))
        """,
        [cluster_a, cluster_b, cluster_c],
    )
    con.execute(
        """
        INSERT INTO aws.roles VALUES
            (?, ?, now(), 'pod-identity', 'AROAPODIDENTITY',
             json(?), 'r-pod', 'l1', json('[]'))
        """,
        [
            pod_role,
            ACCOUNT_ID,
            _json(
                {
                    "Version": "2012-10-17",
                    "Statement": {
                        "Effect": "Allow",
                        "Principal": {"Service": "pods.eks.amazonaws.com"},
                        "Action": "sts:AssumeRole",
                    },
                }
            ),
        ],
    )
    con.execute(
        """
        INSERT INTO aws.inline_policies VALUES
            ('User', 'alice', 'AIDAALICE', ?, 'EKSComposition', json(?), ?)
        """,
        [
            USER_ARN,
            _json(
                {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Action": [
                                "eks:CreateAccessEntry",
                                "eks:CreateNodegroup",
                                "eks:CreatePodIdentityAssociation",
                            ],
                            "Resource": [cluster_a, cluster_b, cluster_c],
                        },
                        {
                            "Effect": "Allow",
                            "Action": "eks:AssociateAccessPolicy",
                            "Resource": [
                                _eks_access_entry_arn(cluster_a),
                                _eks_access_entry_arn(cluster_b),
                            ],
                        },
                        {
                            "Effect": "Deny",
                            "Action": "eks:AssociateAccessPolicy",
                            "Resource": _eks_access_entry_arn(cluster_b),
                        },
                        {
                            "Effect": "Allow",
                            "Action": "eks:AssociateAccessPolicy",
                            "Resource": cluster_c,
                        },
                        {
                            "Effect": "Allow",
                            "Action": "iam:PassRole",
                            "Resource": pod_role,
                            "Condition": {
                                "StringEquals": {
                                    "iam:PassedToService": "pods.eks.amazonaws.com"
                                }
                            },
                        },
                    ],
                }
            ),
            ACCOUNT_ID,
        ],
    )

    transforms(con)

    lookup = AWSLookup(con)
    shared = lookup.account_permission_rows(ACCOUNT_ID)
    permission_rows = sorted(
        (row[2], row[3], row[5])
        for row in shared.eks
        if row[0] == USER_ARN
        if row[2].startswith("eks:")
    )
    assert permission_rows == [
        ("eks:AssociateAccessPolicy", cluster_a, "eks:cluster"),
        ("eks:CreateAccessEntry", cluster_a, "eks:cluster"),
        ("eks:CreateAccessEntry", cluster_b, "eks:cluster"),
        ("eks:CreateAccessEntry", cluster_c, "eks:cluster"),
        ("eks:CreateNodegroup", cluster_a, "eks:cluster"),
        ("eks:CreateNodegroup", cluster_b, "eks:cluster"),
        ("eks:CreateNodegroup", cluster_c, "eks:cluster"),
        ("eks:CreatePodIdentityAssociation", cluster_a, "eks:cluster"),
        ("eks:CreatePodIdentityAssociation", cluster_b, "eks:cluster"),
        ("eks:CreatePodIdentityAssociation", cluster_c, "eks:cluster"),
    ]

    pass_role_rows = [row for row in shared.principal if row[2] == "iam:PassRole"]
    assert [(row[2], row[3], row[5]) for row in pass_role_rows] == [
        ("iam:PassRole", pod_role, "iam:role")
    ]

    edges = [
        edge
        for edge in account_permission_edges(ACCOUNT_ID, lookup)
        if edge.kind
        in {
            ek.CAN_CREATE_AND_ASSOCIATE_EKS_ACCESS_ENTRY,
            ek.CAN_CREATE_EKS_POD_IDENTITY_ASSOCIATION,
            ek.CAN_CREATE_EKS_NODEGROUP,
        }
    ]
    assert {(edge.kind, edge.start.value, edge.end.value) for edge in edges} == {
        (
            ek.CAN_CREATE_AND_ASSOCIATE_EKS_ACCESS_ENTRY,
            USER_ARN,
            cluster_a,
        ),
        (
            ek.CAN_CREATE_EKS_POD_IDENTITY_ASSOCIATION,
            USER_ARN,
            pod_role,
        ),
        (
            ek.CAN_CREATE_EKS_NODEGROUP,
            USER_ARN,
            f"arn:aws:iam::{ACCOUNT_ID}:root",
        ),
    }


def _lambda_permission_edge_kinds(
    con: duckdb.DuckDBPyConnection,
) -> list[str]:
    function = LambdaFunction.model_validate(
        {
            "AccountId": ACCOUNT_ID,
            "Region": "us-east-1",
            "Function": {
                "FunctionName": "example",
                "FunctionArn": LAMBDA_ARN,
            },
        }
    )
    lookup = AWSLookup(con)
    function._lookup = lookup
    resource_edges = [edge.kind for edge in function.edges if edge.kind != ek.CONTAINS]
    account_edges = [
        edge.kind
        for edge in account_permission_edges(ACCOUNT_ID, lookup)
        if edge.start.value == USER_ARN
        if edge.end.value == LAMBDA_ARN
    ]
    return resource_edges + account_edges


def test_conversion_emits_exact_resource_policy_grant_as_native_finalized_row() -> None:
    con = _setup_connection()
    con.execute(
        """
        INSERT INTO aws.resource_policies VALUES
            (?, 'lambda:function', json(?))
        """,
        [
            LAMBDA_ARN,
            _json(
                {
                    "Version": "2012-10-17",
                    "Statement": {
                        "Effect": "Allow",
                        "Principal": {"AWS": USER_ARN},
                        "Action": "lambda:InvokeFunction",
                        "Resource": LAMBDA_ARN,
                    },
                }
            ),
        ],
    )

    transforms(con)

    native_rows = _native_rows(
        con,
        principal_arn=USER_ARN,
        resource_arn=LAMBDA_ARN,
    )
    assert len(native_rows) == 1
    assert native_rows[0][0:6] == (
        USER_ARN,
        ACCOUNT_ID,
        "lambda:InvokeFunction",
        LAMBDA_ARN,
        ACCOUNT_ID,
        "lambda:function",
    )
    assert not ConditionEvidence.from_json(native_rows[0][7])
    assert _lambda_permission_edge_kinds(con) == [ek.CAN_INVOKE_LAMBDA_FUNCTION]


def test_native_resource_policy_evidence_survives_conversion_handoff() -> None:
    con = _setup_connection()
    con.execute(
        """
        INSERT INTO aws.resource_policies VALUES
            (?, 'lambda:function', json(?))
        """,
        [
            LAMBDA_ARN,
            _json(
                {
                    "Version": "2012-10-17",
                    "Statement": {
                        "Effect": "Allow",
                        "Principal": {"AWS": USER_ARN},
                        "Action": "lambda:InvokeFunction",
                        "Resource": LAMBDA_ARN,
                        "Condition": {
                            "StringEquals": {"aws:SourceIp": "192.0.2.1"}
                        },
                    },
                }
            ),
        ],
    )

    transforms(con)

    native_rows = _native_rows(
        con,
        principal_arn=USER_ARN,
        resource_arn=LAMBDA_ARN,
    )
    assert len(native_rows) == 1
    evidence = ConditionEvidence.from_json(native_rows[0][7])
    assert evidence
    assert evidence.any_of[0].all_of[0].alternatives[0].condition == {
        "StringEquals": {"aws:SourceIp": "192.0.2.1"}
    }


def test_conversion_resource_policy_deny_suppresses_native_finalized_row() -> None:
    con = _setup_connection()
    con.execute(
        """
        INSERT INTO aws.inline_policies VALUES
            ('User', 'alice', 'AIDAALICE', ?, 'InvokeFunction', json(?), ?)
        """,
        [
            USER_ARN,
            _json(
                {
                    "Version": "2012-10-17",
                    "Statement": {
                        "Effect": "Allow",
                        "Action": "lambda:InvokeFunction",
                        "Resource": LAMBDA_ARN,
                    },
                }
            ),
            ACCOUNT_ID,
        ],
    )
    con.execute(
        """
        INSERT INTO aws.resource_policies VALUES
            (?, 'lambda:function', json(?))
        """,
        [
            LAMBDA_ARN,
            _json(
                {
                    "Version": "2012-10-17",
                    "Statement": {
                        "Effect": "Deny",
                        "Principal": {"AWS": USER_ARN},
                        "Action": "lambda:InvokeFunction",
                        "Resource": LAMBDA_ARN,
                    },
                }
            ),
        ],
    )

    transforms(con)

    shared = AWSLookup(con).account_permission_rows(ACCOUNT_ID)
    assert shared is not None
    assert shared.lambda_ == ()
    assert _lambda_permission_edge_kinds(con) == []


def test_conversion_identity_routes_are_pre_resolved_and_join_free() -> None:
    con = _setup_connection()
    con.execute(
        """
        INSERT INTO aws.inline_policies VALUES
            ('User', 'alice', 'AIDAALICE', ?, 'InvokeFunction', json(?), ?)
        """,
        [
            USER_ARN,
            _json(
                {
                    "Version": "2012-10-17",
                    "Statement": {
                        "Effect": "Allow",
                        "Action": "lambda:InvokeFunction",
                        "Resource": LAMBDA_ARN,
                    },
                }
            ),
            ACCOUNT_ID,
        ],
    )

    transforms(con)

    header = con.execute(
        """SELECT principal_programs
        FROM aws.native_conversion_account_headers
        WHERE account_id = ?""",
        [ACCOUNT_ID],
    ).fetchone()
    request = con.execute(
        """SELECT partition_id, action, output_arn, output_resource_type
        FROM aws.native_conversion_requests
        WHERE account_id = ?""",
        [ACCOUNT_ID],
    ).fetchone()
    resource_batch = con.execute(
        """SELECT resource_programs
        FROM aws.native_conversion_resource_batches
        WHERE partition_id = ?""",
        [request[0]],
    ).fetchone()
    assert len(header[0]) == 1
    assert resource_batch[0]
    assert request[1] == "lambda:InvokeFunction"
    assert request[2] == LAMBDA_ARN
    assert request[3] == "lambda:function"
    assert not _table_exists(con, "native_permission_requests")
    assert not _table_exists(con, "native_partition_request_rows")
    assert not _table_exists(con, "identity_candidate_routes")

    rows = AWSLookup(con).account_permission_rows(ACCOUNT_ID)
    assert rows is not None
    assert rows.lambda_[0][:6] == (
        USER_ARN,
        ACCOUNT_ID,
        "lambda:InvokeFunction",
        LAMBDA_ARN,
        ACCOUNT_ID,
        "lambda:function",
    )


def test_native_conversion_requests_span_bounded_resource_partitions() -> None:
    con = _setup_connection()
    parameter_arns = tuple(
        f"arn:aws:ssm:us-east-1:{ACCOUNT_ID}:parameter/batch/{index:04d}"
        for index in range(520)
    )
    con.executemany(
        """INSERT INTO aws.resources_with_identities
        VALUES (?, ?, 'us-east-1', 'ssm:parameter', 'ssm')""",
        tuple((arn, ACCOUNT_ID) for arn in parameter_arns),
    )
    con.execute(
        """
        INSERT INTO aws.inline_policies VALUES
            ('User', 'alice', 'AIDAALICE', ?, 'BatchParameters', json(?), ?)
        """,
        [
            USER_ARN,
            _json(
                {
                    "Statement": {
                        "Effect": "Allow",
                        "Action": "ssm:GetParameter",
                        "Resource": (
                            f"arn:aws:ssm:us-east-1:{ACCOUNT_ID}:parameter/batch/*"
                        ),
                    }
                }
            ),
            ACCOUNT_ID,
        ],
    )

    transforms(con)

    batches = con.execute(
        """SELECT
            partition_id,
            count(*)
        FROM aws.native_conversion_requests
        WHERE account_id = ?
        GROUP BY partition_id
        ORDER BY partition_id""",
        [ACCOUNT_ID],
    ).fetchall()
    assert len(batches) >= 2
    assert sum(request_count for _, request_count in batches) == 520
    assert con.execute(
        """SELECT count(*)
        FROM aws.native_conversion_account_headers
        WHERE account_id = ?""",
        [ACCOUNT_ID],
    ).fetchone() == (1,)

    rows = AWSLookup(con).account_permission_rows(ACCOUNT_ID)
    assert len(rows.ssm) == 520


def test_native_conversion_treats_null_condition_as_absent() -> None:
    con = _setup_connection()
    con.execute(
        """
        INSERT INTO aws.inline_policies VALUES
            ('User', 'alice', 'AIDAALICE', ?, 'InvokeFunction', json(?), ?)
        """,
        [
            USER_ARN,
            _json(
                {
                    "Version": "2012-10-17",
                    "Statement": {
                        "Effect": "Allow",
                        "Action": "lambda:InvokeFunction",
                        "Resource": LAMBDA_ARN,
                        "Condition": None,
                    },
                }
            ),
            ACCOUNT_ID,
        ],
    )

    transforms(con)

    rows = AWSLookup(con).account_permission_rows(ACCOUNT_ID)
    assert rows is not None
    assert [row[2] for row in rows.lambda_] == ["lambda:InvokeFunction"]


def _insert_kms_key(
    con: duckdb.DuckDBPyConnection,
    key_arn: str,
    *,
    grants: list[dict] | None = None,
    policy: dict | None = None,
    key_manager: str = "CUSTOMER",
) -> None:
    con.execute(
        """
        INSERT INTO aws.resources_with_identities VALUES
            (?, ?, 'us-east-1', 'kms:key', 'kms')
        """,
        [key_arn, ACCOUNT_ID],
    )
    con.execute(
        """
        INSERT INTO aws.kms_keys (
            account_id,
            region,
            arn,
            key_metadata,
            grants
        ) VALUES (?, 'us-east-1', ?, json(?), json(?))
        """,
        [
            ACCOUNT_ID,
            key_arn,
            _json({"KeyManager": key_manager}),
            _json(grants or []),
        ],
    )
    if policy is not None:
        con.execute(
            """
            INSERT INTO aws.resource_policies VALUES
                (?, 'kms:key', json(?))
            """,
            [key_arn, _json(policy)],
        )


def _insert_permission_boundary(
    con: duckdb.DuckDBPyConnection,
    principal_arn: str,
    policy: dict,
    *,
    name: str = "Boundary",
) -> None:
    policy_arn = f"arn:aws:iam::{ACCOUNT_ID}:policy/{name}"
    con.execute(
        """
        INSERT INTO aws.policies VALUES
            (?, ?, now(), ?, json(?), ?, 'l1')
        """,
        [policy_arn, ACCOUNT_ID, name, _json(policy), f"p-{name}"],
    )
    con.execute(
        "INSERT INTO aws.permission_boundaries VALUES (?, ?)",
        [principal_arn, policy_arn],
    )


def _insert_s3_bucket(
    con: duckdb.DuckDBPyConnection,
    *,
    acl: dict,
    bucket_bpa: dict | None = None,
    object_ownership: str = "BucketOwnerPreferred",
    account_id: str = ACCOUNT_ID,
    bucket_arn: str = BUCKET_ARN,
) -> None:
    con.execute(
        """
        INSERT INTO aws.s3_buckets VALUES
            (?, ?, 'us-east-1', json(?), json(?), json(?), json(?),
             json('[]'), NULL)
        """,
        [
            account_id,
            bucket_arn,
            _json({"Name": bucket_arn.removeprefix("arn:aws:s3:::")}),
            _json(acl),
            _json(bucket_bpa or {}),
            _json({"Rules": [{"ObjectOwnership": object_ownership}]}),
        ],
    )


def _insert_other_account_user(con: duckdb.DuckDBPyConnection) -> None:
    con.execute(
        "INSERT INTO aws.accounts VALUES (?, ?)",
        [
            OTHER_ACCOUNT_ID,
            f"arn:aws:organizations::{OTHER_ACCOUNT_ID}:account/example/{OTHER_ACCOUNT_ID}",
        ],
    )
    con.execute(
        """
        INSERT INTO aws.users VALUES
            (?, ?, now(), 'bob', 'AIDABOB', json('[]'), 'u2', 'l1')
        """,
        [OTHER_USER_ARN, OTHER_ACCOUNT_ID],
    )


def test_native_resource_grants_are_materialized_once_at_request_grain() -> None:
    con = _setup_connection()
    con.execute(
        """
        INSERT INTO aws.resource_policies VALUES
            (?, 'lambda:function', json(?))
        """,
        [
            LAMBDA_ARN,
            _json(
                {
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {"AWS": USER_ARN},
                            "Action": "lambda:InvokeFunction",
                            "Resource": LAMBDA_ARN,
                            "Condition": {
                                "IpAddress": {"aws:SourceIp": "192.0.2.0/24"}
                            },
                        },
                        {
                            "Effect": "Allow",
                            "Principal": {"AWS": USER_ARN},
                            "Action": "lambda:InvokeFunction",
                            "Resource": LAMBDA_ARN,
                        },
                    ]
                }
            ),
        ],
    )

    transforms(con)

    assert len(
        _native_rows(
            con,
            principal_arn=USER_ARN,
            resource_arn=LAMBDA_ARN,
        )
    ) == 1
    assert _lambda_permission_edge_kinds(con) == [ek.CAN_INVOKE_LAMBDA_FUNCTION]


def test_native_resource_grants_apply_identity_deny() -> None:
    con = _setup_connection()
    con.execute(
        """
        INSERT INTO aws.inline_policies VALUES
            ('User', 'alice', 'AIDAALICE', ?, 'DenyInvoke', json(?), ?)
        """,
        [
            USER_ARN,
            _json(
                {
                    "Statement": {
                        "Effect": "Deny",
                        "Action": "lambda:InvokeFunction",
                        "Resource": LAMBDA_ARN,
                    }
                }
            ),
            ACCOUNT_ID,
        ],
    )
    con.execute(
        """
        INSERT INTO aws.resource_policies VALUES
            (?, 'lambda:function', json(?))
        """,
        [
            LAMBDA_ARN,
            _json(
                {
                    "Statement": {
                        "Effect": "Allow",
                        "Principal": {"AWS": USER_ARN},
                        "Action": "lambda:InvokeFunction",
                        "Resource": LAMBDA_ARN,
                    }
                }
            ),
        ],
    )

    transforms(con)

    assert _lambda_permission_edge_kinds(con) == []


def test_native_resource_grants_apply_resource_policy_deny() -> None:
    con = _setup_connection()
    con.execute(
        """
        INSERT INTO aws.resource_policies VALUES
            (?, 'lambda:function', json(?))
        """,
        [
            LAMBDA_ARN,
            _json(
                {
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {"AWS": USER_ARN},
                            "Action": "lambda:InvokeFunction",
                            "Resource": LAMBDA_ARN,
                        },
                        {
                            "Effect": "Deny",
                            "Principal": {"AWS": USER_ARN},
                            "Action": "lambda:InvokeFunction",
                            "Resource": LAMBDA_ARN,
                        },
                    ]
                }
            ),
        ],
    )

    transforms(con)

    assert _native_rows(
        con,
        principal_arn=USER_ARN,
        resource_arn=LAMBDA_ARN,
    ) == []


def test_account_principal_deny_applies_without_becoming_a_direct_allow() -> None:
    con = _setup_connection()
    con.execute(
        """
        INSERT INTO aws.resource_policies VALUES
            (?, 'lambda:function', json(?))
        """,
        [
            LAMBDA_ARN,
            _json(
                {
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": "*",
                            "Action": "lambda:InvokeFunction",
                            "Resource": LAMBDA_ARN,
                        },
                        {
                            "Effect": "Deny",
                            "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT_ID}:root"},
                            "Action": "lambda:InvokeFunction",
                            "Resource": LAMBDA_ARN,
                        },
                    ]
                }
            ),
        ],
    )

    transforms(con)

    assert _native_rows(
        con,
        principal_arn=USER_ARN,
        resource_arn=LAMBDA_ARN,
    ) == []


def test_native_resource_policy_ignores_unmodeled_source_allows() -> None:
    con = _setup_connection()
    con.executemany(
        """
        INSERT INTO aws.users VALUES
            (?, ?, now(), ?, ?, json('[]'), ?, 'l1')
        """,
        tuple(
            (
                f"arn:aws:iam::{ACCOUNT_ID}:user/direct-{index}",
                ACCOUNT_ID,
                f"direct-{index}",
                f"AIDADIRECT{index}",
                f"u-direct-{index}",
            )
            for index in range(64)
        ),
    )
    statements = [
        {
            "Effect": "Allow",
            "Principal": "*",
            "Action": "lambda:InvokeFunction",
            "Resource": LAMBDA_ARN,
        },
        *(
            {
                "Effect": "Allow",
                "Principal": {"AWS": USER_ARN},
                "Action": f"lambda:UnmodeledAction{index}",
                "Resource": LAMBDA_ARN,
            }
            for index in range(64)
        ),
        *(
            {
                "Effect": "Deny",
                "Principal": {"Service": f"service-{index}.amazonaws.com"},
                "Action": "lambda:InvokeFunction",
                "Resource": LAMBDA_ARN,
            }
            for index in range(64)
        ),
        {
            "Effect": "Deny",
            "Principal": {"AWS": USER_ARN},
            "Action": "lambda:InvokeFunction",
            "Resource": LAMBDA_ARN,
            "Condition": {"StringEquals": {"aws:PrincipalArn": OTHER_USER_ARN}},
        },
    ]
    con.execute(
        """
        INSERT INTO aws.resource_policies VALUES
            (?, 'lambda:function', json(?))
        """,
        [LAMBDA_ARN, _json({"Statement": statements})],
    )

    transforms(con)

    assert con.execute(
        """
        SELECT count(*)
        FROM aws.resource_policy_statements
        WHERE policy_resource_arn = ?
          AND effect = 'Allow'
        """,
        [LAMBDA_ARN],
    ).fetchone() == (65,)
    assert con.execute(
        """
        SELECT count(*)
        FROM aws.resource_policy_statements
        WHERE policy_resource_arn = ?
          AND effect = 'Deny'
        """,
        [LAMBDA_ARN],
    ).fetchone() == (65,)
    assert len(
        _native_rows(
            con,
            principal_arn=USER_ARN,
            resource_arn=LAMBDA_ARN,
        )
    ) == 1


def test_native_resource_policy_conditions_are_reused_across_actions() -> None:
    con = _setup_connection()
    _insert_kms_key(
        con,
        DIRECT_KEY_ARN,
        policy={
            "Statement": {
                "Effect": "Allow",
                "Principal": {"AWS": USER_ARN},
                "Action": ["kms:Decrypt", "kms:Encrypt"],
                "Resource": "*",
                "Condition": {"IpAddress": {"aws:SourceIp": "192.0.2.0/24"}},
            }
        },
    )

    transforms(con)

    native_rows = _native_rows(
        con,
        principal_arn=USER_ARN,
        resource_arn=DIRECT_KEY_ARN,
    )
    assert {row[2] for row in native_rows} == {"kms:Decrypt", "kms:Encrypt"}
    assert all(ConditionEvidence.from_json(row[7]) for row in native_rows)


def test_direct_resource_policy_conditions_do_not_fan_out_to_object_inventory() -> None:
    con = _setup_connection()
    second_object_arn = f"{BUCKET_ARN}/second.txt"
    con.execute(
        """
        INSERT INTO aws.resources_with_identities VALUES
            (?, ?, 'global', 's3:object', 's3')
        """,
        [second_object_arn, ACCOUNT_ID],
    )
    con.execute(
        """
        INSERT INTO aws.resource_policies VALUES
            (?, 's3:bucket', json(?))
        """,
        [
            BUCKET_ARN,
            _json(
                {
                    "Statement": {
                        "Effect": "Allow",
                        "Principal": {"AWS": USER_ARN},
                        "Action": "s3:GetObject",
                        "Resource": f"{BUCKET_ARN}/*",
                        "Condition": {"IpAddress": {"aws:SourceIp": "192.0.2.0/24"}},
                    }
                }
            ),
        ],
    )

    transforms(con)

    assert con.execute(
        """
        SELECT resource_arn, resource_type, evaluation_complete
        FROM aws.s3_permission_candidates
        WHERE principal_arn = ?
          AND action = 's3:GetObject'
        ORDER BY resource_arn, resource_type
        """,
        [USER_ARN],
    ).fetchall() == [(BUCKET_ARN, "s3:bucket", False)]
    assert con.execute(
        """
        SELECT count(*)
        FROM policy_resources
        WHERE resource_type = 's3:object'
          AND evaluation_action IS NULL
        """
    ).fetchone() == (0,)


def test_native_direct_identity_deny_evidence_is_consolidated() -> None:
    con = _setup_connection()
    con.execute(
        """
        INSERT INTO aws.inline_policies VALUES
            ('User', 'alice', 'AIDAALICE', ?, 'ConditionalDenyInvoke',
             json(?), ?)
        """,
        [
            USER_ARN,
            _json(
                {
                    "Statement": {
                        "Effect": "Deny",
                        "Action": "lambda:InvokeFunction",
                        "Resource": LAMBDA_ARN,
                        "Condition": {"IpAddress": {"aws:SourceIp": "192.0.2.0/24"}},
                    }
                }
            ),
            ACCOUNT_ID,
        ],
    )
    con.execute(
        """
        INSERT INTO aws.resource_policies VALUES
            (?, 'lambda:function', json(?))
        """,
        [
            LAMBDA_ARN,
            _json(
                {
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {"AWS": USER_ARN},
                            "Action": "lambda:InvokeFunction",
                            "Resource": LAMBDA_ARN,
                        },
                        {
                            "Effect": "Allow",
                            "Principal": "*",
                            "Action": "lambda:InvokeFunction",
                            "Resource": LAMBDA_ARN,
                        },
                    ]
                }
            ),
        ],
    )

    transforms(con)

    native_rows = _native_rows(
        con,
        principal_arn=USER_ARN,
        resource_arn=LAMBDA_ARN,
    )
    assert len(native_rows) == 1
    evidence = ConditionEvidence.from_json(native_rows[0][7])
    assert len(evidence.any_of) == 1
    deny_scopes = [
        scope
        for scope in evidence.any_of[0].all_of
        if scope.evaluation_type == "identity"
    ]
    assert len(deny_scopes) == 1
    assert len(deny_scopes[0].alternatives) == 1


def test_native_accumulator_merges_identity_and_direct_authorization_paths() -> None:
    con = _setup_connection()
    con.execute(
        """
        INSERT INTO aws.inline_policies VALUES
            ('User', 'alice', 'AIDAALICE', ?, 'AllowInvoke', json(?), ?)
        """,
        [
            USER_ARN,
            _json(
                {
                    "Statement": {
                        "Effect": "Allow",
                        "Action": "lambda:InvokeFunction",
                        "Resource": LAMBDA_ARN,
                    }
                }
            ),
            ACCOUNT_ID,
        ],
    )
    con.execute(
        """
        INSERT INTO aws.resource_policies VALUES
            (?, 'lambda:function', json(?))
        """,
        [
            LAMBDA_ARN,
            _json(
                {
                    "Statement": {
                        "Effect": "Allow",
                        "Principal": {"AWS": USER_ARN},
                        "Action": "lambda:InvokeFunction",
                        "Resource": LAMBDA_ARN,
                    }
                }
            ),
        ],
    )

    transforms(con)

    assert _permissions_for(con, USER_ARN, LAMBDA_ARN) == [
        "lambda:InvokeFunction"
    ]


def test_native_boundary_prunes_identity_and_direct_paths_independently() -> None:
    con = _setup_connection()
    con.execute(
        """
        INSERT INTO aws.inline_policies VALUES
            ('User', 'alice', 'AIDAALICE', ?, 'AllowInvoke', json(?), ?)
        """,
        [
            USER_ARN,
            _json(
                {
                    "Statement": {
                        "Effect": "Allow",
                        "Action": "lambda:InvokeFunction",
                        "Resource": LAMBDA_ARN,
                    }
                }
            ),
            ACCOUNT_ID,
        ],
    )
    con.execute(
        """
        INSERT INTO aws.resource_policies VALUES
            (?, 'lambda:function', json(?))
        """,
        [
            LAMBDA_ARN,
            _json(
                {
                    "Statement": {
                        "Effect": "Allow",
                        "Principal": {"AWS": USER_ARN},
                        "Action": "lambda:InvokeFunction",
                        "Resource": LAMBDA_ARN,
                    }
                }
            ),
        ],
    )
    _insert_permission_boundary(
        con,
        USER_ARN,
        {
            "Statement": {
                "Effect": "Allow",
                "Action": "s3:ListBucket",
                "Resource": "*",
            }
        },
        name="MixedPathBoundary",
    )

    transforms(con)

    assert not _table_exists(con, "principal_permission_edges")
    assert _permissions_for(con, USER_ARN, LAMBDA_ARN) == [
        "lambda:InvokeFunction"
    ]


def test_native_role_trust_and_kms_grants_use_their_owned_paths() -> None:
    con = _setup_connection()
    trusted_role_arn = f"arn:aws:iam::{ACCOUNT_ID}:role/direct-trust"
    con.execute(
        """
        INSERT INTO aws.roles VALUES
            (?, ?, now(), 'direct-trust', 'AROADIRECTTRUST', json(?),
             'r-direct', 'l1', json('[]'))
        """,
        [
            trusted_role_arn,
            ACCOUNT_ID,
            _json(
                {
                    "Statement": {
                        "Effect": "Allow",
                        "Principal": {"AWS": USER_ARN},
                        "Action": "sts:AssumeRole",
                    }
                }
            ),
        ],
    )
    con.execute(
        """
        INSERT INTO aws.resources_with_identities VALUES
            (?, ?, 'global', 'iam:role', 'iam')
        """,
        [trusted_role_arn, ACCOUNT_ID],
    )
    _insert_kms_key(
        con,
        GRANTED_KEY_ARN,
        grants=[
            {
                "GrantId": "grant-1",
                "GranteePrincipal": USER_ARN,
                "Operations": ["Decrypt"],
                "Constraints": {
                    "EncryptionContextEquals": {"environment": "production"}
                },
            }
        ],
    )

    transforms(con)

    native_rows = _native_rows(con, principal_arn=USER_ARN)
    assert {(row[2], row[3]) for row in native_rows} == {
        ("kms:Decrypt", GRANTED_KEY_ARN),
        ("sts:AssumeRole", trusted_role_arn),
    }
    kms_row = next(row for row in native_rows if row[3] == GRANTED_KEY_ARN)
    evidence = ConditionEvidence.from_json(kms_row[7])
    assert evidence.any_of[0].all_of[0].evaluation_type == "kms_grant"
    assert [
        edge.kind
        for edge in account_permission_edges(ACCOUNT_ID, AWSLookup(con))
        if edge.start.value == USER_ARN
        and edge.end.value == GRANTED_KEY_ARN
    ] == [ek.CAN_DECRYPT_KMS_KEY]


def test_direct_role_self_trust_does_not_become_a_graph_route() -> None:
    con = _setup_connection()
    role_arn = f"arn:aws:iam::{ACCOUNT_ID}:role/self-trust"
    con.execute(
        """
        INSERT INTO aws.roles VALUES
            (?, ?, now(), 'self-trust', 'AROASELFTRUST', json(?),
             'r-self', 'l1', json('[]'))
        """,
        [
            role_arn,
            ACCOUNT_ID,
            _json(
                {
                    "Statement": {
                        "Effect": "Allow",
                        "Principal": {"AWS": role_arn},
                        "Action": "sts:AssumeRole",
                    }
                }
            ),
        ],
    )
    con.execute(
        """
        INSERT INTO aws.resources_with_identities VALUES
            (?, ?, 'global', 'iam:role', 'iam')
        """,
        [role_arn, ACCOUNT_ID],
    )

    transforms(con)

    assert {
        (row[0], row[2], row[3]) for row in _native_rows(con, principal_arn=role_arn)
    } == set()


def test_native_direct_role_grant_requires_a_boundary_allow() -> None:
    con = _setup_connection()
    role_arn = f"arn:aws:iam::{ACCOUNT_ID}:role/caller"
    con.execute(
        """
        INSERT INTO aws.roles VALUES
            (?, ?, now(), 'caller', 'AROACALLER', json('{"Statement": []}'),
             'r-caller', 'l1', json('[]'))
        """,
        [role_arn, ACCOUNT_ID],
    )
    _insert_permission_boundary(
        con,
        role_arn,
        {
            "Statement": {
                "Effect": "Allow",
                "Action": "s3:ListBucket",
                "Resource": "*",
            }
        },
    )
    con.execute(
        """
        INSERT INTO aws.resource_policies VALUES
            (?, 'lambda:function', json(?))
        """,
        [
            LAMBDA_ARN,
            _json(
                {
                    "Statement": {
                        "Effect": "Allow",
                        "Principal": {"AWS": role_arn},
                        "Action": "lambda:InvokeFunction",
                        "Resource": LAMBDA_ARN,
                    }
                }
            ),
        ],
    )

    transforms(con)

    assert _native_rows(
        con,
        principal_arn=role_arn,
        resource_arn=LAMBDA_ARN,
    ) == []


def test_identity_grant_resolves_boundary_resource_variable() -> None:
    con = _setup_connection()
    username_bucket_arn = "arn:aws:s3:::alice"
    con.execute(
        """
        INSERT INTO aws.resources_with_identities VALUES
            (?, ?, 'global', 's3:bucket', 's3')
        """,
        [username_bucket_arn, ACCOUNT_ID],
    )
    _insert_permission_boundary(
        con,
        USER_ARN,
        {
            "Version": "2012-10-17",
            "Statement": {
                "Effect": "Allow",
                "Action": "s3:ListBucket",
                "Resource": "arn:aws:s3:::${aws:username}",
            },
        },
        name="VariableBoundary",
    )
    con.execute(
        """
        INSERT INTO aws.inline_policies VALUES
            ('User', 'alice', 'AIDAALICE', ?, 'DeleteSelf', json(?), ?)
        """,
        [
            USER_ARN,
            _json(
                {
                    "Version": "2012-10-17",
                    "Statement": {
                        "Effect": "Allow",
                        "Action": "s3:ListBucket",
                        "Resource": username_bucket_arn,
                    },
                }
            ),
            ACCOUNT_ID,
        ],
    )

    transforms(con)

    assert _permissions_for(con, USER_ARN, username_bucket_arn) == [
        "s3:ListBucket"
    ]


def test_native_role_grant_preserves_unknown_boundary_evidence() -> None:
    con = _setup_connection()
    role_arn = f"arn:aws:iam::{ACCOUNT_ID}:role/conditional-caller"
    con.execute(
        """
        INSERT INTO aws.roles VALUES
            (?, ?, now(), 'conditional-caller', 'AROACONDITIONAL',
             json('{"Statement": []}'), 'r-conditional', 'l1', json('[]'))
        """,
        [role_arn, ACCOUNT_ID],
    )
    _insert_permission_boundary(
        con,
        role_arn,
        {
            "Statement": {
                "Effect": "Allow",
                "Action": "lambda:InvokeFunction",
                "Resource": LAMBDA_ARN,
                "Condition": {"IpAddress": {"aws:SourceIp": "192.0.2.0/24"}},
            }
        },
        name="ConditionalDirectBoundary",
    )
    con.execute(
        """
        INSERT INTO aws.resource_policies VALUES
            (?, 'lambda:function', json(?))
        """,
        [
            LAMBDA_ARN,
            _json(
                {
                    "Statement": {
                        "Effect": "Allow",
                        "Principal": {"AWS": role_arn},
                        "Action": "lambda:InvokeFunction",
                        "Resource": LAMBDA_ARN,
                    }
                }
            ),
        ],
    )

    transforms(con)

    native_rows = _native_rows(
        con,
        principal_arn=role_arn,
        resource_arn=LAMBDA_ARN,
    )
    assert len(native_rows) == 1
    evidence = ConditionEvidence.from_json(native_rows[0][7])
    assert any(
        scope.evaluation_type == "permissions_boundary"
        for path in evidence.any_of
        for scope in path.all_of
    )


def test_native_direct_user_grant_uses_deny_only_boundary_behavior() -> None:
    resource_policy = {
        "Statement": {
            "Effect": "Allow",
            "Principal": {"AWS": USER_ARN},
            "Action": "lambda:InvokeFunction",
            "Resource": LAMBDA_ARN,
        }
    }
    boundary_cases = (
        (
            {
                "Statement": {
                    "Effect": "Allow",
                    "Action": "s3:ListBucket",
                    "Resource": "*",
                }
            },
            1,
        ),
        (
            {
                "Statement": {
                    "Effect": "Deny",
                    "Action": "lambda:InvokeFunction",
                    "Resource": LAMBDA_ARN,
                }
            },
            0,
        ),
    )

    for index, (boundary_policy, expected_count) in enumerate(boundary_cases):
        con = _setup_connection()
        _insert_permission_boundary(
            con,
            USER_ARN,
            boundary_policy,
            name=f"DirectUserBoundary{index}",
        )
        con.execute(
            """
            INSERT INTO aws.resource_policies VALUES
                (?, 'lambda:function', json(?))
            """,
            [LAMBDA_ARN, _json(resource_policy)],
        )

        transforms(con)

        assert len(
            _native_rows(
                con,
                principal_arn=USER_ARN,
                resource_arn=LAMBDA_ARN,
            )
        ) == expected_count


def test_native_direct_grant_expands_wildcard_and_not_principal_selectors() -> None:
    policy_cases = (
        ({"Principal": "*"}, 1),
        ({"NotPrincipal": {"AWS": OTHER_USER_ARN}}, 1),
        ({"NotPrincipal": {"AWS": USER_ARN}}, 0),
    )

    for selector, expected_count in policy_cases:
        con = _setup_connection()
        con.execute(
            """
            INSERT INTO aws.resource_policies VALUES
                (?, 'lambda:function', json(?))
            """,
            [
                LAMBDA_ARN,
                _json(
                    {
                        "Statement": {
                            "Effect": "Allow",
                            **selector,
                            "Action": "lambda:InvokeFunction",
                            "Resource": LAMBDA_ARN,
                        }
                    }
                ),
            ],
        )

        transforms(con)

        assert len(
            _native_rows(
                con,
                principal_arn=USER_ARN,
                resource_arn=LAMBDA_ARN,
            )
        ) == expected_count


def test_native_lambda_function_url_public_allow_preserves_direct_grant() -> None:
    con = _setup_connection()
    role_arn = f"arn:aws:iam::{ACCOUNT_ID}:role/function-url-caller"
    con.execute(
        """
        INSERT INTO aws.roles VALUES
            (?, ?, now(), 'function-url-caller', 'AROAFUNCTIONURL',
             json('{"Statement": []}'), 'r-function-url', 'l1', json('[]'))
        """,
        [role_arn, ACCOUNT_ID],
    )
    con.execute(
        """
        INSERT INTO aws.resource_policies VALUES
            (?, 'lambda:function', json(?))
        """,
        [
            LAMBDA_ARN,
            _json(
                {
                    "Version": "2012-10-17",
                    "Statement": {
                        "Effect": "Allow",
                        "Principal": "*",
                        "Action": "lambda:InvokeFunction",
                        "Resource": LAMBDA_ARN,
                        "Condition": {
                            "Bool": {"lambda:InvokedViaFunctionUrl": "true"}
                        },
                    },
                }
            ),
        ],
    )

    transforms(con)

    native_rows = _native_rows(
        con,
        principal_arn=role_arn,
        resource_arn=LAMBDA_ARN,
    )
    assert len(native_rows) == 1
    evidence = ConditionEvidence.from_json(native_rows[0][7])
    assert evidence
    assert evidence.any_of[0].all_of[0].alternatives[0].condition == {
        "Bool": {"lambda:InvokedViaFunctionUrl": "true"}
    }
    assert [
        edge.kind
        for edge in account_permission_edges(ACCOUNT_ID, AWSLookup(con))
        if edge.start.value == role_arn and edge.end.value == LAMBDA_ARN
    ] == [ek.CAN_INVOKE_LAMBDA_FUNCTION]


def test_native_account_root_grants_expand_across_resource_accounts() -> None:
    """Root grants feed the normal evaluator for only their named account."""
    con = _setup_connection()
    _insert_other_account_user(con)
    other_denied_user_arn = f"arn:aws:iam::{OTHER_ACCOUNT_ID}:user/denied"
    trusted_role_arn = f"arn:aws:iam::{ACCOUNT_ID}:role/root-trusted"
    con.execute(
        """
        INSERT INTO aws.users VALUES
            (?, ?, now(), 'denied', 'AIDADENIED', json('[]'), 'u3', 'l1')
        """,
        [other_denied_user_arn, OTHER_ACCOUNT_ID],
    )
    con.execute(
        """
        INSERT INTO aws.roles VALUES
            (?, ?, now(), 'root-trusted', 'AROAROOTTRUST', json(?),
             'r-root-trust', 'l1', json('[]'))
        """,
        [
            trusted_role_arn,
            ACCOUNT_ID,
            _json(
                {
                    "Statement": {
                        "Effect": "Allow",
                        "Principal": {
                            "AWS": f"arn:aws:iam::{OTHER_ACCOUNT_ID}:root"
                        },
                        "Action": "sts:AssumeRole",
                    }
                }
            ),
        ],
    )
    con.execute(
        """
        INSERT INTO aws.resources_with_identities VALUES
            (?, ?, 'global', 'iam:role', 'iam')
        """,
        [trusted_role_arn, ACCOUNT_ID],
    )
    con.execute(
        """
        INSERT INTO aws.inline_policies VALUES
            ('User', 'bob', 'AIDABOB', ?, 'AssumeRootTrusted', json(?), ?)
        """,
        [
            OTHER_USER_ARN,
            _json(
                {
                    "Statement": {
                        "Effect": "Allow",
                        "Action": "sts:AssumeRole",
                        "Resource": trusted_role_arn,
                    }
                }
            ),
            OTHER_ACCOUNT_ID,
        ],
    )
    con.execute(
        """
        INSERT INTO aws.resource_policies VALUES
            (?, 'lambda:function', json(?))
        """,
        [
            LAMBDA_ARN,
            _json(
                {
                    "Statement": {
                        "Effect": "Allow",
                        "Principal": {
                            "AWS": f"arn:aws:iam::{ACCOUNT_ID}:root"
                        },
                        "Action": "lambda:InvokeFunction",
                        "Resource": LAMBDA_ARN,
                    }
                }
            ),
        ],
    )

    transforms(con)

    assert _permissions_for(con, USER_ARN, LAMBDA_ARN) == [
        "lambda:InvokeFunction"
    ]
    assert _permissions_for(con, OTHER_USER_ARN, trusted_role_arn) == [
        "sts:AssumeRole"
    ]
    assert _permissions_for(con, other_denied_user_arn, trusted_role_arn) == []
    assert _permissions_for(con, USER_ARN, trusted_role_arn) == []


def test_native_same_account_root_role_trust_requires_identity_allow() -> None:
    """An account-root role trust requires each caller's IAM Allow."""
    con = _setup_connection()
    denied_user_arn = f"arn:aws:iam::{ACCOUNT_ID}:user/denied"
    trusted_role_arn = f"arn:aws:iam::{ACCOUNT_ID}:role/root-trusted"
    con.execute(
        """
        INSERT INTO aws.users VALUES
            (?, ?, now(), 'denied', 'AIDADENIED', json('[]'), 'u3', 'l1')
        """,
        [denied_user_arn, ACCOUNT_ID],
    )
    con.execute(
        """
        INSERT INTO aws.roles VALUES
            (?, ?, now(), 'root-trusted', 'AROAROOTTRUST', json(?),
             'r-root-trust', 'l1', json('[]'))
        """,
        [
            trusted_role_arn,
            ACCOUNT_ID,
            _json(
                {
                    "Statement": {
                        "Effect": "Allow",
                        "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT_ID}:root"},
                        "Action": "sts:AssumeRole",
                    }
                }
            ),
        ],
    )
    con.execute(
        """
        INSERT INTO aws.resources_with_identities VALUES
            (?, ?, 'global', 'iam:role', 'iam')
        """,
        [trusted_role_arn, ACCOUNT_ID],
    )
    con.execute(
        """
        INSERT INTO aws.inline_policies VALUES
            ('User', 'alice', 'AIDAALICE', ?, 'AssumeRootTrusted', json(?), ?)
        """,
        [
            USER_ARN,
            _json(
                {
                    "Statement": {
                        "Effect": "Allow",
                        "Action": "sts:AssumeRole",
                        "Resource": trusted_role_arn,
                    }
                }
            ),
            ACCOUNT_ID,
        ],
    )

    transforms(con)

    assert _permissions_for(con, USER_ARN, trusted_role_arn) == [
        "sts:AssumeRole"
    ]
    assert _permissions_for(con, denied_user_arn, trusted_role_arn) == []
    assert _permissions_for(con, trusted_role_arn, trusted_role_arn) == []


@pytest.mark.parametrize(
    "trust,identity,boundary,cross_account,expected",
    [
        pytest.param("root", None, None, False, False, id="reported-role-pair"),
        pytest.param("root", "Allow", None, False, True, id="root-with-identity"),
        pytest.param("root", "Deny", None, False, False, id="root-identity-deny"),
        pytest.param(
            "root-conditioned",
            None,
            None,
            False,
            False,
            id="root-arn-condition-still-needs-identity",
        ),
        pytest.param(
            "root-conditioned",
            "Allow",
            None,
            False,
            True,
            id="root-arn-condition-with-identity",
        ),
        pytest.param(
            "exact", None, None, False, True, id="direct-role-arn-without-identity"
        ),
        pytest.param(
            "exact", "Deny", None, False, False, id="direct-role-arn-identity-deny"
        ),
        pytest.param(
            "exact", None, "Allow", False, True, id="direct-role-arn-boundary-allows"
        ),
        pytest.param(
            "exact",
            None,
            "implicit-deny",
            False,
            False,
            id="direct-role-arn-boundary-implicit-deny",
        ),
        pytest.param(
            "exact",
            None,
            "Deny",
            False,
            False,
            id="direct-role-arn-boundary-explicit-deny",
        ),
        pytest.param(
            "root",
            "Allow",
            "implicit-deny",
            False,
            False,
            id="root-boundary-implicit-deny",
        ),
        pytest.param(
            "root", "Allow", "Deny", False, False, id="root-boundary-explicit-deny"
        ),
        pytest.param(
            "root-and-exact",
            None,
            None,
            False,
            True,
            id="direct-grant-independent-of-root-delegation",
        ),
        pytest.param(
            "root", None, None, True, False, id="cross-account-root-without-identity"
        ),
        pytest.param(
            "root", "Allow", None, True, True, id="cross-account-root-with-identity"
        ),
        pytest.param(
            "exact", None, None, True, False, id="cross-account-exact-without-identity"
        ),
        pytest.param(
            "exact", "Allow", None, True, True, id="cross-account-exact-with-identity"
        ),
    ],
)
def test_role_assumption_distinguishes_account_delegation_from_direct_trust(
    trust: str,
    identity: str | None,
    boundary: str | None,
    cross_account: bool,
    expected: bool,
) -> None:
    """BED-9890: a policy-free role must not inherit account-root trust."""
    con = _setup_connection()
    source = f"arn:aws:iam::{ACCOUNT_ID}:role/inttest-eval-prn-targeted-role"
    target_account = OTHER_ACCOUNT_ID if cross_account else ACCOUNT_ID
    target = f"arn:aws:iam::{target_account}:role/inttest-ds-iam-pivot"
    if cross_account:
        con.execute(
            "INSERT INTO aws.accounts VALUES (?, ?)",
            [target_account, f"arn:aws:iam::{target_account}:root"],
        )
    root = f"arn:aws:iam::{ACCOUNT_ID}:root"
    principal = {
        "root": root,
        "root-conditioned": root,
        "exact": source,
        "root-and-exact": [root, source],
    }[trust]
    trust_statement = {
        "Effect": "Allow",
        "Principal": {"AWS": principal},
        "Action": "sts:AssumeRole",
    }
    if trust == "root-conditioned":
        trust_statement["Condition"] = {"ArnEquals": {"aws:PrincipalArn": source}}
    for arn, account, name, policy in (
        (source, ACCOUNT_ID, "inttest-eval-prn-targeted-role", {"Statement": []}),
        (
            target,
            target_account,
            "inttest-ds-iam-pivot",
            {"Statement": [trust_statement]},
        ),
    ):
        con.execute(
            """INSERT INTO aws.roles VALUES
                (?, ?, now(), ?, ?, json(?), ?, 'l1', json('[]'))""",
            [arn, account, name, f"AROA{name}", _json(policy), name],
        )
        con.execute(
            """INSERT INTO aws.resources_with_identities VALUES
                (?, ?, 'global', 'iam:role', 'iam')""",
            [arn, account],
        )
    if identity is not None:
        statements = [
            {"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": target}
        ]
        if identity == "Deny":
            statements.append(
                {"Effect": "Deny", "Action": "sts:AssumeRole", "Resource": target}
            )
        con.execute(
            """INSERT INTO aws.inline_policies VALUES
                ('Role', 'inttest-eval-prn-targeted-role', 'AROASOURCE', ?,
                 'AssumePivot', json(?), ?)""",
            [source, _json({"Statement": statements}), ACCOUNT_ID],
        )
    if boundary is not None:
        _insert_permission_boundary(
            con,
            source,
            {
                "Statement": {
                    "Effect": "Deny" if boundary == "Deny" else "Allow",
                    "Action": "s3:ListBucket"
                    if boundary == "implicit-deny"
                    else "sts:AssumeRole",
                    "Resource": "*",
                }
            },
        )

    transforms(con)

    edges = [
        edge.kind
        for edge in account_permission_edges(target_account, AWSLookup(con))
        if edge.start.value == source and edge.end.value == target
    ]
    assert edges == ([ek.CAN_ASSUME_ROLE] if expected else [])


@pytest.mark.parametrize(
    "boundary_action,boundary_effect,expected",
    [
        ("s3:ListBucket", "Allow", True),
        ("sts:AssumeRole", "Allow", True),
        ("sts:AssumeRole", "Deny", False),
    ],
)
def test_direct_user_role_trust_ignores_only_implicit_boundary_denies(
    boundary_action: str, boundary_effect: str, expected: bool
) -> None:
    """A directly named user needs no identity or boundary Allow."""
    con = _setup_connection()
    target = f"arn:aws:iam::{ACCOUNT_ID}:role/direct-user-trust"
    con.execute(
        """INSERT INTO aws.roles VALUES
            (?, ?, now(), 'direct-user-trust', 'AROADIRECTUSER', json(?),
             'direct-user-trust', 'l1', json('[]'))""",
        [
            target,
            ACCOUNT_ID,
            _json(
                {
                    "Statement": {
                        "Effect": "Allow",
                        "Principal": {"AWS": USER_ARN},
                        "Action": "sts:AssumeRole",
                    }
                }
            ),
        ],
    )
    con.execute(
        """INSERT INTO aws.resources_with_identities VALUES
            (?, ?, 'global', 'iam:role', 'iam')""",
        [target, ACCOUNT_ID],
    )
    _insert_permission_boundary(
        con,
        USER_ARN,
        {
            "Statement": {
                "Effect": boundary_effect,
                "Action": boundary_action,
                "Resource": "*",
            }
        },
    )

    transforms(con)

    assert [
        edge.kind
        for edge in account_permission_edges(ACCOUNT_ID, AWSLookup(con))
        if edge.start.value == USER_ARN and edge.end.value == target
    ] == ([ek.CAN_ASSUME_ROLE] if expected else [])


def test_native_exact_cross_account_role_trust_remains_identity_derived() -> None:
    """An existing exact-principal trust retains its identity-policy route."""
    con = _setup_connection()
    _insert_other_account_user(con)
    trusted_role_arn = f"arn:aws:iam::{ACCOUNT_ID}:role/exact-trusted"
    con.execute(
        """
        INSERT INTO aws.roles VALUES
            (?, ?, now(), 'exact-trusted', 'AROAEXACTTRUST', json(?),
             'r-exact-trust', 'l1', json('[]'))
        """,
        [
            trusted_role_arn,
            ACCOUNT_ID,
            _json(
                {
                    "Statement": {
                        "Effect": "Allow",
                        "Principal": {"AWS": OTHER_USER_ARN},
                        "Action": "sts:AssumeRole",
                    }
                }
            ),
        ],
    )
    con.execute(
        """
        INSERT INTO aws.resources_with_identities VALUES
            (?, ?, 'global', 'iam:role', 'iam')
        """,
        [trusted_role_arn, ACCOUNT_ID],
    )
    con.execute(
        """
        INSERT INTO aws.inline_policies VALUES
            ('User', 'bob', 'AIDABOB', ?, 'AssumeExactTrusted', json(?), ?)
        """,
        [
            OTHER_USER_ARN,
            _json(
                {
                    "Statement": {
                        "Effect": "Allow",
                        "Action": "sts:AssumeRole",
                        "Resource": trusted_role_arn,
                    }
                }
            ),
            OTHER_ACCOUNT_ID,
        ],
    )

    transforms(con)

    assert _permissions_for(con, OTHER_USER_ARN, trusted_role_arn) == [
        "sts:AssumeRole"
    ]


def test_native_service_linked_role_direct_grant_bypasses_control_policies() -> None:
    con = _setup_connection()
    con.execute(
        """
        INSERT INTO aws.roles VALUES
            (?, ?, now(), 'AWSServiceRoleForSupport', 'AROASERVICE',
             json('{"Statement": []}'), 'r-service', 'l1', json('[]'))
        """,
        [SERVICE_LINKED_ROLE_ARN, ACCOUNT_ID],
    )
    con.execute(
        """
        INSERT INTO aws.resource_policies VALUES
            (?, 'lambda:function', json(?))
        """,
        [
            LAMBDA_ARN,
            _json(
                {
                    "Statement": {
                        "Effect": "Allow",
                        "Principal": {"AWS": SERVICE_LINKED_ROLE_ARN},
                        "Action": "lambda:InvokeFunction",
                        "Resource": LAMBDA_ARN,
                    }
                }
            ),
        ],
    )
    con.execute(
        "INSERT INTO aws.organizations VALUES (?, json(?))",
        [MANAGEMENT_ACCOUNT_ID, _json({"Id": "o-example"})],
    )
    con.execute(
        """
        INSERT INTO aws.organization_relationships VALUES
            ('o-example', 'r-example', 'ROOT', ?, 'ACCOUNT')
        """,
        [ACCOUNT_ID],
    )
    for policy_table in ("service_control_policies", "resource_control_policies"):
        con.execute(
            f"""
            INSERT INTO aws.{policy_table} VALUES
                (?, ?, ?, json(?), json(?))
            """,
            [
                MANAGEMENT_ACCOUNT_ID,
                f"p-{policy_table}",
                policy_table,
                _json(
                    {
                        "Statement": {
                            "Effect": "Deny",
                            "Action": "lambda:InvokeFunction",
                            "Resource": "*",
                        }
                    }
                ),
                _json([{"TargetId": "r-example", "Type": "ROOT"}]),
            ],
        )

    transforms(con)

    assert len(
        _native_rows(
            con,
            principal_arn=SERVICE_LINKED_ROLE_ARN,
            resource_arn=LAMBDA_ARN,
        )
    ) == 1


def test_organization_policies_constrain_materialized_direct_grants() -> None:
    resource_policy = {
        "Statement": {
            "Effect": "Allow",
            "Principal": {"AWS": USER_ARN},
            "Action": "lambda:InvokeFunction",
            "Resource": LAMBDA_ARN,
        }
    }
    organization_policy = {
        "Statement": [
            {"Effect": "Allow", "Action": "*", "Resource": "*"},
            {
                "Effect": "Deny",
                "Action": "lambda:InvokeFunction",
                "Resource": "*",
            },
        ]
    }
    targets = [{"TargetId": "r-example", "Type": "ROOT"}]

    for policy_table in ("service_control_policies", "resource_control_policies"):
        con = _setup_connection()
        con.execute(
            """
            INSERT INTO aws.resource_policies VALUES
                (?, 'lambda:function', json(?))
            """,
            [LAMBDA_ARN, _json(resource_policy)],
        )
        con.execute(
            "INSERT INTO aws.organizations VALUES (?, json(?))",
            [MANAGEMENT_ACCOUNT_ID, _json({"Id": "o-example"})],
        )
        con.execute(
            """
            INSERT INTO aws.organization_relationships VALUES
                ('o-example', 'r-example', 'ROOT', ?, 'ACCOUNT')
            """,
            [ACCOUNT_ID],
        )
        con.execute(
            f"""
            INSERT INTO aws.{policy_table} VALUES
                (?, 'p-lambda-deny', 'Lambda deny', json(?), json(?))
            """,
            [MANAGEMENT_ACCOUNT_ID, _json(organization_policy), _json(targets)],
        )

        transforms(con)

        assert _native_rows(
            con,
            principal_arn=USER_ARN,
            resource_arn=LAMBDA_ARN,
        ) == []


def test_organization_universal_allow_remains_effective() -> None:
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "*", "Resource": "*"},
            {
                "Effect": "Deny",
                "Action": "lambda:InvokeFunction",
                "Resource": "*",
            },
        ],
    }
    targets = [{"TargetId": "r-example", "Type": "ROOT"}]

    for policy_table in (
        "service_control_policies",
        "resource_control_policies",
    ):
        con = _setup_connection()
        con.execute(
            """
            INSERT INTO aws.inline_policies VALUES
                ('User', 'alice', 'AIDAALICE', ?, 'ListBucket', json(?), ?)
            """,
            [
                USER_ARN,
                _json(
                    {
                        "Version": "2012-10-17",
                        "Statement": {
                            "Effect": "Allow",
                            "Action": "s3:ListBucket",
                            "Resource": BUCKET_ARN,
                        },
                    }
                ),
                ACCOUNT_ID,
            ],
        )
        con.execute(
            "INSERT INTO aws.organizations VALUES (?, json(?))",
            [MANAGEMENT_ACCOUNT_ID, _json({"Id": "o-example"})],
        )
        con.execute(
            """
            INSERT INTO aws.organization_relationships VALUES
                ('o-example', 'r-example', 'ROOT', ?, 'ACCOUNT')
            """,
            [ACCOUNT_ID],
        )
        con.execute(
            f"""
            INSERT INTO aws.{policy_table} VALUES
                (?, 'p-baseline', 'Baseline', json(?), json(?))
            """,
            [MANAGEMENT_ACCOUNT_ID, _json(policy), _json(targets)],
        )

        transforms(con)

        assert _permissions_for(con, USER_ARN, BUCKET_ARN) == ["s3:ListBucket"]


def test_organization_conditional_and_variable_allows_are_not_scope_baselines() -> None:
    username_bucket_arn = "arn:aws:s3:::alice"
    targets = [{"TargetId": "r-example", "Type": "ROOT"}]
    con = _setup_connection()
    con.execute(
        """
        INSERT INTO aws.resources_with_identities VALUES
            (?, ?, 'global', 's3:bucket', 's3')
        """,
        [username_bucket_arn, ACCOUNT_ID],
    )
    con.execute(
        """
        INSERT INTO aws.inline_policies VALUES
            ('User', 'alice', 'AIDAALICE', ?, 'ListBucket', json(?), ?)
        """,
        [
            USER_ARN,
            _json(
                {
                    "Version": "2012-10-17",
                    "Statement": {
                        "Effect": "Allow",
                        "Action": "s3:ListBucket",
                        "Resource": username_bucket_arn,
                    },
                }
            ),
            ACCOUNT_ID,
        ],
    )
    con.execute(
        "INSERT INTO aws.organizations VALUES (?, json(?))",
        [MANAGEMENT_ACCOUNT_ID, _json({"Id": "o-example"})],
    )
    con.execute(
        """
        INSERT INTO aws.organization_relationships VALUES
            ('o-example', 'r-example', 'ROOT', ?, 'ACCOUNT')
        """,
        [ACCOUNT_ID],
    )
    con.execute(
        """
        INSERT INTO aws.service_control_policies VALUES
            (?, 'p-conditional', 'Conditional', json(?), json(?))
        """,
        [
            MANAGEMENT_ACCOUNT_ID,
            _json(
                {
                    "Version": "2012-10-17",
                    "Statement": {
                        "Effect": "Allow",
                        "Action": "*",
                        "Resource": "*",
                        "Condition": {
                            "StringEquals": {
                                "aws:PrincipalAccount": ACCOUNT_ID,
                            }
                        },
                    },
                }
            ),
            _json(targets),
        ],
    )
    con.execute(
        """
        INSERT INTO aws.resource_control_policies VALUES
            (?, 'p-variable', 'Variable', json(?), json(?))
        """,
        [
            MANAGEMENT_ACCOUNT_ID,
            _json(
                {
                    "Version": "2012-10-17",
                    "Statement": {
                        "Effect": "Allow",
                        "Action": "*",
                        "Resource": [
                            "*",
                            "arn:aws:s3:::${aws:username}",
                        ],
                    },
                }
            ),
            _json(targets),
        ],
    )

    transforms(con)

    assert _permissions_for(con, USER_ARN, username_bucket_arn) == ["s3:ListBucket"]


def test_organization_neutral_scope_preserves_scope_intersection() -> None:
    targets = [{"TargetId": "r-example", "Type": "ROOT"}]
    account_target = [{"TargetId": ACCOUNT_ID, "Type": "ACCOUNT"}]
    con = _setup_connection()
    con.execute(
        """
        INSERT INTO aws.inline_policies VALUES
            ('User', 'alice', 'AIDAALICE', ?, 'ListBucket', json(?), ?)
        """,
        [
            USER_ARN,
            _json(
                {
                    "Version": "2012-10-17",
                    "Statement": {
                        "Effect": "Allow",
                        "Action": "s3:ListBucket",
                        "Resource": BUCKET_ARN,
                    },
                }
            ),
            ACCOUNT_ID,
        ],
    )
    con.execute(
        "INSERT INTO aws.organizations VALUES (?, json(?))",
        [MANAGEMENT_ACCOUNT_ID, _json({"Id": "o-example"})],
    )
    con.execute(
        """
        INSERT INTO aws.organization_relationships VALUES
            ('o-example', 'r-example', 'ROOT', ?, 'ACCOUNT')
        """,
        [ACCOUNT_ID],
    )
    con.execute(
        """
        INSERT INTO aws.service_control_policies VALUES
            (?, 'p-baseline', 'Baseline', json(?), json(?)),
            (?, 'p-selective', 'Selective', json(?), json(?))
        """,
        [
            MANAGEMENT_ACCOUNT_ID,
            _json(
                {
                    "Version": "2012-10-17",
                    "Statement": {
                        "Effect": "Allow",
                        "Action": "*",
                        "Resource": "*",
                    },
                }
            ),
            _json(targets),
            MANAGEMENT_ACCOUNT_ID,
            _json(
                {
                    "Version": "2012-10-17",
                    "Statement": {
                        "Effect": "Allow",
                        "Action": "lambda:InvokeFunction",
                        "Resource": "*",
                    },
                }
            ),
            _json(account_target),
        ],
    )

    transforms(con)

    assert _permissions_for(con, USER_ARN, BUCKET_ARN) == []


def test_organization_resource_variable_survives_matching() -> None:
    username_bucket_arn = "arn:aws:s3:::alice"
    policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Action": "s3:ListBucket",
            "Resource": "arn:aws:s3:::${aws:username}",
        },
    }
    targets = [{"TargetId": "r-example", "Type": "ROOT"}]

    for policy_table in (
        "service_control_policies",
        "resource_control_policies",
    ):
        con = _setup_connection()
        con.execute(
            """
            INSERT INTO aws.resources_with_identities VALUES
                (?, ?, 'global', 's3:bucket', 's3')
            """,
            [username_bucket_arn, ACCOUNT_ID],
        )
        con.execute(
            """
            INSERT INTO aws.inline_policies VALUES
                ('User', 'alice', 'AIDAALICE', ?, 'ListBucket', json(?), ?)
            """,
            [
                USER_ARN,
                _json(
                    {
                        "Version": "2012-10-17",
                        "Statement": {
                            "Effect": "Allow",
                            "Action": "s3:ListBucket",
                            "Resource": username_bucket_arn,
                        },
                    }
                ),
                ACCOUNT_ID,
            ],
        )
        con.execute(
            "INSERT INTO aws.organizations VALUES (?, json(?))",
            [MANAGEMENT_ACCOUNT_ID, _json({"Id": "o-example"})],
        )
        con.execute(
            """
            INSERT INTO aws.organization_relationships VALUES
                ('o-example', 'r-example', 'ROOT', ?, 'ACCOUNT')
            """,
            [ACCOUNT_ID],
        )
        con.execute(
            f"""
            INSERT INTO aws.{policy_table} VALUES
                (?, 'p-variable', 'Variable', json(?), json(?))
            """,
            [MANAGEMENT_ACCOUNT_ID, _json(policy), _json(targets)],
        )

        transforms(con)

        assert _permissions_for(con, USER_ARN, username_bucket_arn) == ["s3:ListBucket"]


def test_not_action_is_a_single_statement_wide_complement() -> None:
    con = _setup_connection()
    con.execute(
        """
        INSERT INTO aws.inline_policies VALUES
            ('User', 'alice', 'AIDAALICE', ?, 'NotObjectReads', json(?), ?)
        """,
        [
            USER_ARN,
            _json(
                {
                    "Statement": {
                        "Effect": "Allow",
                        "NotAction": ["ssm:GetParameter", "ssm:DeleteParameter"],
                        "Resource": PARAMETER_ARN,
                    }
                }
            ),
            ACCOUNT_ID,
        ],
    )

    transforms(con)

    actions = set(_permissions_for(con, USER_ARN, PARAMETER_ARN))
    assert "ssm:GetParameter" not in actions
    assert "ssm:DeleteParameter" not in actions
    assert "ssm:PutParameter" in actions


def test_not_resource_is_a_single_statement_wide_complement() -> None:
    con = _setup_connection()
    parameter_prefix = f"arn:aws:ssm:us-east-1:{ACCOUNT_ID}:parameter"
    second_parameter = f"{parameter_prefix}/second"
    third_parameter = f"{parameter_prefix}/third"
    con.executemany(
        """
        INSERT INTO aws.resources_with_identities VALUES
            (?, ?, 'us-east-1', 'ssm:parameter', 'ssm')
        """,
        [
            (second_parameter, ACCOUNT_ID),
            (third_parameter, ACCOUNT_ID),
        ],
    )
    con.execute(
        """
        INSERT INTO aws.inline_policies VALUES
            ('User', 'alice', 'AIDAALICE', ?, 'ExceptTwoObjects', json(?), ?)
        """,
        [
            USER_ARN,
            _json(
                {
                    "Statement": {
                        "Effect": "Allow",
                        "Action": "ssm:GetParameter",
                        "NotResource": [PARAMETER_ARN, second_parameter],
                    }
                }
            ),
            ACCOUNT_ID,
        ],
    )

    transforms(con)

    assert sorted(
        row[3]
        for row in _native_rows(con, principal_arn=USER_ARN)
        if row[2] == "ssm:GetParameter"
    ) == [third_parameter]


def test_duplicate_resource_inventory_rows_do_not_multiply_statement_matches() -> None:
    con = _setup_connection()
    con.execute(
        """
        INSERT INTO aws.resources_with_identities VALUES
            (?, ?, 'global', 's3:bucket', 's3')
        """,
        [BUCKET_ARN, ACCOUNT_ID],
    )
    con.execute(
        """
        INSERT INTO aws.inline_policies VALUES
            ('User', 'alice', 'AIDAALICE', ?, 'ListBucket', json(?), ?)
        """,
        [
            USER_ARN,
            _json(
                {
                    "Statement": {
                        "Effect": "Allow",
                        "Action": "s3:ListBucket",
                        "Resource": BUCKET_ARN,
                    }
                }
            ),
            ACCOUNT_ID,
        ],
    )

    transforms(con)

    assert _permissions_for(con, USER_ARN, BUCKET_ARN) == ["s3:ListBucket"]


def test_managed_policy_allow_creates_effective_permission() -> None:
    con = _setup_connection()
    policy_arn = f"arn:aws:iam::{ACCOUNT_ID}:policy/ListBucket"
    policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Action": "s3:ListBucket",
            "Resource": BUCKET_ARN,
        },
    }
    con.execute(
        """
        INSERT INTO aws.policies VALUES
            (?, ?, now(), 'ListBucket', json(?), 'p1', 'l1')
        """,
        [policy_arn, ACCOUNT_ID, _json(policy)],
    )
    con.execute(
        """
        INSERT INTO aws.policy_attachments VALUES
            (?, 'User', 'alice', 'AIDAALICE', ?, ?, NULL)
        """,
        [policy_arn, USER_ARN, ACCOUNT_ID],
    )

    transforms(con)

    assert "s3:ListBucket" in _permissions_for(con, USER_ARN, BUCKET_ARN)
    assert [
        (row[2], row[3])
        for row in _native_rows(con, principal_arn=USER_ARN)
    ] == [("s3:ListBucket", BUCKET_ARN)]


def test_user_inherits_group_inline_policy() -> None:
    con = _setup_connection()
    policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Action": "ssm:Get*",
            "Resource": PARAMETER_ARN,
        },
    }
    con.execute(
        """
        INSERT INTO aws.inline_policies VALUES
            ('Group', 'admins', 'AGPAADMINS', ?, 'ReadParameters', json(?), ?)
        """,
        [GROUP_ARN, _json(policy), ACCOUNT_ID],
    )

    transforms(con)

    permissions = _permissions_for(con, USER_ARN, PARAMETER_ARN)
    assert "ssm:GetParameter" in permissions
    assert _permissions_for(con, GROUP_ARN, PARAMETER_ARN) == []


def test_user_inherits_group_managed_policy() -> None:
    con = _setup_connection()
    policy_arn = f"arn:aws:iam::{ACCOUNT_ID}:policy/ReadParameters"
    policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Action": "ssm:GetParameter",
            "Resource": PARAMETER_ARN,
        },
    }
    con.execute(
        """
        INSERT INTO aws.policies VALUES
            (?, ?, now(), 'ReadParameters', json(?), 'p1', 'l1')
        """,
        [policy_arn, ACCOUNT_ID, _json(policy)],
    )
    con.execute(
        """
        INSERT INTO aws.policy_attachments VALUES
            (?, 'Group', 'admins', 'AGPAADMINS', ?, ?, NULL)
        """,
        [policy_arn, GROUP_ARN, ACCOUNT_ID],
    )

    transforms(con)

    assert "ssm:GetParameter" in _permissions_for(con, USER_ARN, PARAMETER_ARN)
    assert _permissions_for(con, GROUP_ARN, PARAMETER_ARN) == []


def test_explicit_deny_suppresses_matching_allow() -> None:
    con = _setup_connection()
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "s3:GetObject",
                "Resource": f"{BUCKET_ARN}/*",
            },
            {
                "Effect": "Deny",
                "Action": "s3:GetObject",
                "Resource": OBJECT_ARN,
            },
        ],
    }
    con.execute(
        """
        INSERT INTO aws.inline_policies VALUES
            ('User', 'alice', 'AIDAALICE', ?, 'ObjectRead', json(?), ?)
        """,
        [USER_ARN, _json(policy), ACCOUNT_ID],
    )

    transforms(con)

    assert "s3:GetObject" not in _permissions_for(con, USER_ARN, OBJECT_ARN)


def test_identity_not_action_matching_is_case_insensitive() -> None:
    con = _setup_connection()
    policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "NotAction": "SsM:getParameter",
            "Resource": PARAMETER_ARN,
        },
    }
    con.execute(
        """
        INSERT INTO aws.inline_policies VALUES
            ('User', 'alice', 'AIDAALICE', ?, 'ParameterWrite', json(?), ?)
        """,
        [USER_ARN, _json(policy), ACCOUNT_ID],
    )

    transforms(con)

    permissions = _permissions_for(con, USER_ARN, PARAMETER_ARN)
    assert "ssm:GetParameter" not in permissions
    assert "ssm:PutParameter" in permissions


def test_iam_permissions_only_match_resources_in_the_principal_account() -> None:
    con = _setup_connection()
    con.execute(
        """
        INSERT INTO aws.users VALUES
            (?, ?, now(), 'bob', 'AIDABOB', json('[]'), 'u2', 'l1')
        """,
        [OTHER_USER_ARN, OTHER_ACCOUNT_ID],
    )
    con.execute(
        """
        INSERT INTO aws.resources_with_identities VALUES
            (?, ?, 'global', 'iam:user', 'iam'),
            (?, ?, 'global', 'iam:user', 'iam'),
            (?, ?, 'us-east-1', 's3:object', 's3')
        """,
        [
            USER_ARN,
            ACCOUNT_ID,
            OTHER_USER_ARN,
            OTHER_ACCOUNT_ID,
            OTHER_OBJECT_ARN,
            OTHER_ACCOUNT_ID,
        ],
    )
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "iam:CreateAccessKey",
                "Resource": "*",
            },
            {
                "Effect": "Allow",
                "Action": "iam:CreateUser",
                "Resource": "*",
            },
            {
                "Effect": "Allow",
                "Action": "s3:GetObject",
                "Resource": OTHER_OBJECT_ARN,
            },
        ],
    }
    con.execute(
        """
        INSERT INTO aws.inline_policies VALUES
            ('User', 'alice', 'AIDAALICE', ?, 'CrossAccount', json(?), ?)
        """,
        [USER_ARN, _json(policy), ACCOUNT_ID],
    )

    transforms(con)

    permissions = _native_rows(con, principal_arn=USER_ARN)
    assert sorted(row[3] for row in permissions if row[2] == "iam:CreateAccessKey") == [
        f"arn:aws:iam::{ACCOUNT_ID}:user/*",
    ]
    assert all(row[0] != row[3] for row in permissions)
    # Self-management remains a same-account composition input even though it
    # cannot be a primary graph relationship. Foreign IAM inputs stay excluded.
    principal_permissions = list(
        AWSLookup(con).account_permission_rows(ACCOUNT_ID).principal
    )
    assert {
        row[3]
        for row in principal_permissions
        if row[0] == USER_ARN and row[2] == "iam:CreateAccessKey"
    } == {USER_ARN, f"arn:aws:iam::{ACCOUNT_ID}:user/*"}
    assert all(row[4] == ACCOUNT_ID for row in principal_permissions)
    assert {row[6] for row in permissions if row[2] == "iam:CreateAccessKey"} == {
        False
    }
    assert sorted(
        (row[3], row[5]) for row in permissions if row[2] == "iam:CreateUser"
    ) == [
        (f"arn:aws:iam::{ACCOUNT_ID}:root", "aws:account"),
        (f"arn:aws:iam::{ACCOUNT_ID}:user/*", "iam:user"),
    ]
    assert not [
        row
        for row in permissions
        if row[2] == "s3:GetObject" and row[3] == OTHER_OBJECT_ARN
    ]


def test_wildcard_iam_targets_pass_through_effective_policy_phases() -> None:
    con = _setup_connection()
    wildcard_role_arn = f"arn:aws:iam::{ACCOUNT_ID}:role/*"
    policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Action": [
                "iam:CreateRole",
                "iam:AttachRolePolicy",
                "iam:PassRole",
                "sts:AssumeRole",
            ],
            "Resource": wildcard_role_arn,
        },
    }
    con.execute(
        """
        INSERT INTO aws.inline_policies VALUES
            ('User', 'alice', 'AIDAALICE', ?, 'WildcardRole', json(?), ?)
        """,
        [USER_ARN, _json(policy), ACCOUNT_ID],
    )

    transforms(con)

    assert _permissions_for(con, USER_ARN, wildcard_role_arn) == [
        "iam:AttachRolePolicy",
        "iam:CreateRole",
        "iam:PassRole",
    ]
    assert "sts:AssumeRole" in [
        row[2]
        for row in AWSLookup(con).account_permission_rows(ACCOUNT_ID).principal
        if row[0] == USER_ARN and row[3] == wildcard_role_arn
    ]
    assert sorted(
        (row[3], row[5])
        for row in _native_rows(con, principal_arn=USER_ARN)
        if row[2] == "iam:CreateRole"
    ) == [
        (wildcard_role_arn, "iam:role"),
        (f"arn:aws:iam::{ACCOUNT_ID}:root", "aws:account"),
    ]


def test_exact_iam_target_does_not_prove_wildcard_coverage() -> None:
    con = _setup_connection()
    con.execute(
        """
        INSERT INTO aws.resources_with_identities VALUES
            (?, ?, 'global', 'iam:role', 'iam')
        """,
        [TRUSTED_ROLE_ARN, ACCOUNT_ID],
    )
    policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Action": "iam:AttachRolePolicy",
            "Resource": TRUSTED_ROLE_ARN,
        },
    }
    con.execute(
        """
        INSERT INTO aws.inline_policies VALUES
            ('User', 'alice', 'AIDAALICE', ?, 'ExactRole', json(?), ?)
        """,
        [USER_ARN, _json(policy), ACCOUNT_ID],
    )

    transforms(con)

    assert _permissions_for(con, USER_ARN, f"arn:aws:iam::{ACCOUNT_ID}:role/*") == []


def test_resource_policy_authorizes_conditional_cross_account_candidate() -> None:
    con = _setup_connection()
    _insert_s3_bucket(
        con,
        acl={},
        account_id=OTHER_ACCOUNT_ID,
        bucket_arn=OTHER_BUCKET_ARN,
    )
    con.execute(
        """
        INSERT INTO aws.resources_with_identities VALUES
            (?, ?, 'us-east-1', 's3:bucket', 's3'),
            (?, ?, 'us-east-1', 's3:object', 's3')
        """,
        [
            OTHER_BUCKET_ARN,
            OTHER_ACCOUNT_ID,
            OTHER_OBJECT_ARN,
            OTHER_ACCOUNT_ID,
        ],
    )
    identity_policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Action": "s3:GetObject",
            "Resource": OTHER_OBJECT_ARN,
        },
    }
    resource_policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Principal": {"AWS": USER_ARN},
            "Action": "s3:GetObject",
            "Resource": f"{OTHER_BUCKET_ARN}/*",
            "Condition": {"IpAddress": {"aws:SourceIp": "192.0.2.0/24"}},
        },
    }
    con.execute(
        """
        INSERT INTO aws.inline_policies VALUES
            ('User', 'alice', 'AIDAALICE', ?, 'CrossAccount', json(?), ?)
        """,
        [USER_ARN, _json(identity_policy), ACCOUNT_ID],
    )
    con.execute(
        """
        INSERT INTO aws.resource_policies VALUES
            (?, 's3:bucket', json(?))
        """,
        [
            OTHER_BUCKET_ARN,
            _json(resource_policy),
        ],
    )

    transforms(con)
    assert con.execute(
        """
        SELECT principal_arn, action
        FROM aws.s3_object_permission_requests
        WHERE principal_arn = ?
          AND bucket_arn = ?
        ORDER BY action
        """,
        [USER_ARN, OTHER_BUCKET_ARN],
    ).fetchall() == [(USER_ARN, "s3:GetObject")]
    assert not _table_exists(con, "principal_permission_edges")

    permissions = _s3_object_permissions(
        con,
        OTHER_OBJECT_ARN,
        OTHER_ACCOUNT_ID,
    )
    assert len(permissions) == 1
    permission = permissions[0]
    assert (
        permission.resource_type,
        permission.resource_arn,
        permission.action,
    ) == (
        "s3:object",
        OTHER_OBJECT_ARN,
        "s3:GetObject",
    )
    assert permission.condition_evidence


def test_s3_cross_account_candidates_require_a_matching_policy_allow() -> None:
    con = _setup_connection()
    _insert_s3_bucket(
        con,
        acl={},
        account_id=OTHER_ACCOUNT_ID,
        bucket_arn=OTHER_BUCKET_ARN,
    )
    con.execute(
        """
        INSERT INTO aws.resources_with_identities VALUES
            (?, ?, 'us-east-1', 's3:bucket', 's3'),
            (?, ?, 'us-east-1', 's3:object', 's3')
        """,
        [
            OTHER_BUCKET_ARN,
            OTHER_ACCOUNT_ID,
            OTHER_OBJECT_ARN,
            OTHER_ACCOUNT_ID,
        ],
    )
    con.execute(
        """
        INSERT INTO aws.inline_policies VALUES
            ('User', 'alice', 'AIDAALICE', ?, 'CrossAccount', json(?), ?)
        """,
        [
            USER_ARN,
            _json(
                {
                    "Statement": {
                        "Effect": "Allow",
                        "Action": [
                            "s3:GetObject",
                            "s3:GetObjectAcl",
                        ],
                        "Resource": OTHER_OBJECT_ARN,
                    }
                }
            ),
            ACCOUNT_ID,
        ],
    )
    con.execute(
        "INSERT INTO aws.resource_policies VALUES (?, 's3:bucket', json(?))",
        [
            OTHER_BUCKET_ARN,
            _json(
                {
                    "Statement": {
                        "Effect": "Allow",
                        "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT_ID}:root"},
                        "Action": "s3:GetObject",
                        "Resource": f"{OTHER_BUCKET_ARN}/*",
                    }
                }
            ),
        ],
    )

    transforms(con)

    assert con.execute(
        """
        SELECT action
        FROM aws.s3_object_permission_requests
        WHERE principal_arn = ?
          AND bucket_arn = ?
        ORDER BY action
        """,
        [USER_ARN, OTHER_BUCKET_ARN],
    ).fetchall() == [("s3:GetObject",)]

    assert con.execute(
        """
        SELECT count(*)
        FROM aws.s3_permission_candidates
        WHERE principal_arn = ?
          AND resource_arn = ?
        """,
        [USER_ARN, OTHER_OBJECT_ARN],
    ).fetchone() == (0,)
    assert [
        permission.action
        for permission in _s3_object_permissions(
            con,
            OTHER_OBJECT_ARN,
            OTHER_ACCOUNT_ID,
        )
    ] == ["s3:GetObject"]


def test_s3_cross_account_object_actions_keep_parent_evaluation_target() -> None:
    con = _setup_connection()
    actions = sorted(S3_OBJECT_PERMISSION_ACTIONS)
    con.execute(
        """
        INSERT INTO aws.resources_with_identities VALUES
            (?, ?, 'us-east-1', 's3:bucket', 's3')
        """,
        [OTHER_BUCKET_ARN, OTHER_ACCOUNT_ID],
    )
    con.execute(
        """
        INSERT INTO aws.inline_policies VALUES
            ('User', 'alice', 'AIDAALICE', ?, 'CrossAccountPut', json(?), ?)
        """,
        [
            USER_ARN,
            _json(
                {
                    "Statement": {
                        "Effect": "Allow",
                        "Action": actions,
                        "Resource": f"{OTHER_BUCKET_ARN}/*",
                    }
                }
            ),
            ACCOUNT_ID,
        ],
    )
    con.execute(
        "INSERT INTO aws.resource_policies VALUES (?, 's3:bucket', json(?))",
        [
            OTHER_BUCKET_ARN,
            _json(
                {
                    "Statement": {
                        "Effect": "Allow",
                        "Principal": {"AWS": USER_ARN},
                        "Action": actions,
                        "Resource": f"{OTHER_BUCKET_ARN}/*",
                    }
                }
            ),
        ],
    )

    transforms(con)

    shared = AWSLookup(con).account_permission_rows(OTHER_ACCOUNT_ID)
    assert shared is not None
    candidates = [
        row
        for row in shared.s3
        if row.principal_arn == USER_ARN
        and row.authorization_source == "identity"
    ]
    assert [
        (row.action, row.evaluation_arn, row.resource_arn, row.resource_type)
        for row in candidates
    ] == [
        (
            action,
            f"{OTHER_BUCKET_ARN}/*",
            OTHER_BUCKET_ARN,
            "s3:bucket",
        )
        for action in actions
    ]


def test_s3_cross_account_gate_expands_only_matched_identity_actions() -> None:
    con = _setup_connection()
    _insert_s3_bucket(
        con,
        acl={},
        account_id=OTHER_ACCOUNT_ID,
        bucket_arn=OTHER_BUCKET_ARN,
    )
    unrelated_user_arn = f"arn:aws:iam::{ACCOUNT_ID}:user/charlie"
    con.execute(
        """
        INSERT INTO aws.users VALUES
            (?, ?, now(), 'charlie', 'AIDACHARLIE', json('[]'), 'u3', 'l1')
        """,
        [unrelated_user_arn, ACCOUNT_ID],
    )
    con.execute(
        """
        INSERT INTO aws.resources_with_identities VALUES
            (?, ?, 'us-east-1', 's3:bucket', 's3'),
            (?, ?, 'us-east-1', 's3:object', 's3')
        """,
        [
            OTHER_BUCKET_ARN,
            OTHER_ACCOUNT_ID,
            OTHER_OBJECT_ARN,
            OTHER_ACCOUNT_ID,
        ],
    )
    con.execute(
        """
        INSERT INTO aws.inline_policies VALUES
            ('User', 'alice', 'AIDAALICE', ?, 'CrossAccountRead', json(?), ?)
        """,
        [
            USER_ARN,
            _json(
                {
                    "Statement": {
                        "Effect": "Allow",
                        "Action": "s3:GetObject",
                        "Resource": OTHER_OBJECT_ARN,
                    }
                }
            ),
            ACCOUNT_ID,
        ],
    )
    con.execute(
        "INSERT INTO aws.resource_policies VALUES (?, 's3:bucket', json(?))",
        [
            OTHER_BUCKET_ARN,
            _json(
                {
                    "Statement": {
                        "Effect": "Allow",
                        "Principal": "*",
                        "Action": "s3:GetObject",
                        "Resource": f"{OTHER_BUCKET_ARN}/*",
                    }
                }
            ),
        ],
    )

    transforms(con)

    assert con.execute(
        """
        SELECT DISTINCT principal_arn
        FROM aws.s3_object_permission_requests
        WHERE bucket_arn = ?
        ORDER BY principal_arn
        """,
        [OTHER_BUCKET_ARN],
    ).fetchall() == [(USER_ARN,)]
    assert con.execute(
        """
        SELECT count(*)
        FROM aws.s3_object_permission_requests
        WHERE principal_arn = ?
        """,
        [unrelated_user_arn],
    ).fetchone() == (0,)


def test_s3_cross_account_universal_identity_selector_bypasses_generic_fanout() -> None:
    con = _setup_connection()
    _insert_s3_bucket(
        con,
        acl={},
        account_id=OTHER_ACCOUNT_ID,
        bucket_arn=OTHER_BUCKET_ARN,
    )
    con.execute(
        """
        INSERT INTO aws.resources_with_identities VALUES
            (?, ?, 'us-east-1', 's3:bucket', 's3'),
            (?, ?, 'us-east-1', 's3:object', 's3')
        """,
        [
            OTHER_BUCKET_ARN,
            OTHER_ACCOUNT_ID,
            OTHER_OBJECT_ARN,
            OTHER_ACCOUNT_ID,
        ],
    )
    con.execute(
        """
        INSERT INTO aws.inline_policies VALUES
            ('User', 'alice', 'AIDAALICE', ?, 'CrossAccountRead', json(?), ?)
        """,
        [
            USER_ARN,
            _json(
                {
                    "Statement": {
                        "Effect": "Allow",
                        "Action": "s3:GetObject",
                        "Resource": "*",
                    }
                }
            ),
            ACCOUNT_ID,
        ],
    )
    con.execute(
        "INSERT INTO aws.resource_policies VALUES (?, 's3:bucket', json(?))",
        [
            OTHER_BUCKET_ARN,
            _json(
                {
                    "Statement": {
                        "Effect": "Allow",
                        "Principal": "*",
                        "Action": "s3:GetObject",
                        "Resource": f"{OTHER_BUCKET_ARN}/*",
                    }
                }
            ),
        ],
    )

    transforms(con)

    assert not _table_exists(con, "principal_permission_edges")
    assert con.execute(
        """
        SELECT action
        FROM aws.s3_object_permission_requests
        WHERE principal_arn = ?
          AND bucket_arn = ?
        """,
        [USER_ARN, OTHER_BUCKET_ARN],
    ).fetchall() == [("s3:GetObject",)]
    assert [
        permission.action
        for permission in _s3_object_permissions(
            con,
            OTHER_OBJECT_ARN,
            OTHER_ACCOUNT_ID,
        )
    ] == ["s3:GetObject"]


def test_resource_policy_explicit_deny_suppresses_same_account_allow() -> None:
    con = _setup_connection()
    _insert_s3_bucket(con, acl={})
    identity_policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Action": "s3:GetObject",
            "Resource": OBJECT_ARN,
        },
    }
    resource_policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Deny",
            "Principal": {"AWS": USER_ARN},
            "Action": "s3:GetObject",
            "Resource": f"{BUCKET_ARN}/*",
        },
    }
    con.execute(
        """
        INSERT INTO aws.inline_policies VALUES
            ('User', 'alice', 'AIDAALICE', ?, 'ObjectRead', json(?), ?)
        """,
        [USER_ARN, _json(identity_policy), ACCOUNT_ID],
    )
    con.execute(
        """
        INSERT INTO aws.resource_policies VALUES
            (?, 's3:bucket', json(?))
        """,
        [BUCKET_ARN, _json(resource_policy)],
    )

    transforms(con)

    assert not _table_exists(con, "principal_permission_edges")
    assert con.execute(
        """
        SELECT action
        FROM aws.s3_object_permission_requests
        WHERE principal_arn = ?
          AND bucket_arn = ?
        """,
        [USER_ARN, BUCKET_ARN],
    ).fetchall() == [("s3:GetObject",)]
    assert (
        list(
            S3Permissions(
                OBJECT_ARN,
                ACCOUNT_ID,
                "s3:object",
                AWSLookup(con),
            )._evaluate_permissions()
        )
        == []
    )


def test_explicit_null_resource_policy_selectors_are_absent() -> None:
    con = _setup_connection()
    resource_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": "*",
                "Action": "lambda:AddPermission",
                "NotAction": None,
                "Resource": LAMBDA_ARN,
                "NotResource": None,
            },
            {
                "Effect": "Allow",
                "Principal": "*",
                "Action": "lambda:InvokeFunction",
                "NotAction": None,
                "Resource": f"{LAMBDA_ARN}-other",
                "NotResource": None,
            },
        ],
    }
    con.execute(
        """
        INSERT INTO aws.resource_policies VALUES
            (?, 'lambda:function', json(?))
        """,
        [LAMBDA_ARN, _json(resource_policy)],
    )

    transforms(con)

    assert con.execute(
        """
        SELECT bool_or(has_not_action), bool_or(has_not_resource)
        FROM aws.resource_policy_statements
        WHERE policy_resource_arn = ?
        """,
        [LAMBDA_ARN],
    ).fetchone() == (False, False)
    assert _permissions_for(con, USER_ARN, LAMBDA_ARN) == []


def test_organization_policies_do_not_restrict_service_linked_roles() -> None:
    identity_policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Action": "LaMbDa:invokeFunction",
            "Resource": LAMBDA_ARN,
        },
    }
    organization_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "*", "Resource": "*"},
            {
                "Effect": "Deny",
                "Action": "lambda:InvokeFunction",
                "Resource": "*",
            },
        ],
    }
    targets = [{"TargetId": "r-example", "Type": "ROOT"}]

    for policy_table in ("service_control_policies", "resource_control_policies"):
        con = _setup_connection()
        con.execute(
            """
            INSERT INTO aws.roles VALUES
                (?, ?, now(), 'AWSServiceRoleForSupport', 'AROASUPPORT',
                 json('{"Statement": []}'), 'r-support', 'l1', json('[]'))
            """,
            [SERVICE_LINKED_ROLE_ARN, ACCOUNT_ID],
        )
        con.execute(
            """
            INSERT INTO aws.inline_policies VALUES
                ('Role', 'AWSServiceRoleForSupport', 'AROASUPPORT', ?,
                 'InvokeFunction', json(?), ?)
            """,
            [SERVICE_LINKED_ROLE_ARN, _json(identity_policy), ACCOUNT_ID],
        )
        con.execute(
            "INSERT INTO aws.organizations VALUES (?, json(?))",
            [MANAGEMENT_ACCOUNT_ID, _json({"Id": "o-example"})],
        )
        con.execute(
            """
            INSERT INTO aws.organization_relationships VALUES
                ('o-example', 'r-example', 'ROOT', ?, 'ACCOUNT')
            """,
            [ACCOUNT_ID],
        )
        con.execute(
            f"""
            INSERT INTO aws.{policy_table} VALUES
                (?, 'p-lambda-deny', 'Lambda deny', json(?), json(?))
            """,
            [MANAGEMENT_ACCOUNT_ID, _json(organization_policy), _json(targets)],
        )

        transforms(con)

        assert _permissions_for(con, SERVICE_LINKED_ROLE_ARN, LAMBDA_ARN) == [
            "lambda:InvokeFunction"
        ]


def test_organization_policy_account_edges_include_inherited_scope() -> None:
    con = _setup_connection()
    policy_document = {"Version": "2012-10-17", "Statement": []}
    root_and_account_targets = [
        {"TargetId": "r-example", "Type": "ROOT"},
        {"TargetId": ACCOUNT_ID, "Type": "ACCOUNT"},
    ]
    ou_target = [{"TargetId": "ou-example", "Type": "ORGANIZATIONAL_UNIT"}]
    con.execute(
        "INSERT INTO aws.accounts VALUES (?, ?)",
        [
            MANAGEMENT_ACCOUNT_ID,
            f"arn:aws:organizations::{MANAGEMENT_ACCOUNT_ID}:account/example/{MANAGEMENT_ACCOUNT_ID}",
        ],
    )
    con.execute(
        "INSERT INTO aws.organizations VALUES (?, json(?))",
        [MANAGEMENT_ACCOUNT_ID, _json({"Id": "o-example"})],
    )
    con.execute(
        """
        INSERT INTO aws.organization_relationships VALUES
            ('o-example', 'r-example', 'ROOT', ?, 'ACCOUNT'),
            ('o-example', 'r-example', 'ROOT', 'ou-example', 'ORGANIZATIONAL_UNIT'),
            ('o-example', 'ou-example', 'ORGANIZATIONAL_UNIT', ?, 'ACCOUNT')
        """,
        [MANAGEMENT_ACCOUNT_ID, ACCOUNT_ID],
    )
    con.execute(
        """
        INSERT INTO aws.service_control_policies VALUES
            (?, 'p-scp', 'SCP', json(?), json(?))
        """,
        [
            MANAGEMENT_ACCOUNT_ID,
            _json(policy_document),
            _json(root_and_account_targets),
        ],
    )
    con.execute(
        """
        INSERT INTO aws.resource_control_policies VALUES
            (?, 'p-rcp', 'RCP', json(?), json(?))
        """,
        [
            MANAGEMENT_ACCOUNT_ID,
            _json(policy_document),
            _json(ou_target),
        ],
    )

    transforms(con)

    assert con.execute(
        """
        SELECT policy_eval_type, policy_id, target_account_id
        FROM aws.organization_policy_account_edges
        ORDER BY policy_eval_type, policy_id, target_account_id
        """
    ).fetchall() == [
        ("rcp", "p-rcp", ACCOUNT_ID),
        ("scp", "p-scp", ACCOUNT_ID),
        ("scp", "p-scp", MANAGEMENT_ACCOUNT_ID),
    ]
    lookup = AWSLookup(con)
    assert lookup.organization_policy_accounts("scp", "p-scp") == [
        (ACCOUNT_ID,),
        (MANAGEMENT_ACCOUNT_ID,),
    ]
    assert lookup.organization_policy_accounts("rcp", "p-rcp") == [(ACCOUNT_ID,)]


def test_primitive_action_catalog_uses_resource_and_account_targets() -> None:
    con = _setup_connection()
    policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Action": [
                "cloudformation:CreateStack",
                "ssm:CreateDocument",
                "ssm:GetParameter",
            ],
            "Resource": "*",
        },
    }
    con.execute(
        """
        INSERT INTO aws.inline_policies VALUES
            ('User', 'alice', 'AIDAALICE', ?, 'PrimitiveActions', json(?), ?)
        """,
        [USER_ARN, _json(policy), ACCOUNT_ID],
    )

    transforms(con)

    assert sorted(
        (row[2], row[3], row[5])
        for row in _native_rows(con, principal_arn=USER_ARN)
        if row[2]
        in {"cloudformation:CreateStack", "ssm:CreateDocument", "ssm:GetParameter"}
    ) == [
        (
            "cloudformation:CreateStack",
            f"arn:aws:iam::{ACCOUNT_ID}:root",
            "aws:account",
        ),
        (
            "ssm:CreateDocument",
            f"arn:aws:iam::{ACCOUNT_ID}:root",
            "aws:account",
        ),
        ("ssm:GetParameter", PARAMETER_ARN, "ssm:parameter"),
    ]


def test_account_resources_are_limited_to_the_principal_account() -> None:
    con = _setup_connection()
    con.execute(
        """
        INSERT INTO aws.accounts VALUES (?, ?)
        """,
        [
            OTHER_ACCOUNT_ID,
            f"arn:aws:organizations::{OTHER_ACCOUNT_ID}:account/example/{OTHER_ACCOUNT_ID}",
        ],
    )
    policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Action": ["kms:ListKeys", "s3:ListAllMyBuckets"],
            "Resource": "*",
        },
    }
    con.execute(
        """
        INSERT INTO aws.inline_policies VALUES
            ('User', 'alice', 'AIDAALICE', ?, 'ListAccountResources', json(?), ?)
        """,
        [USER_ARN, _json(policy), ACCOUNT_ID],
    )

    transforms(con)

    assert sorted(
        (row[2], row[4])
        for row in _native_rows(con, principal_arn=USER_ARN)
        if row[2] in {"kms:ListKeys", "s3:ListAllMyBuckets"}
    ) == [
        ("kms:ListKeys", ACCOUNT_ID),
        ("s3:ListAllMyBuckets", ACCOUNT_ID),
    ]


def test_sts_token_permissions_use_account_local_evaluation_targets() -> None:
    con = _setup_connection()
    con.execute(
        """
        INSERT INTO aws.accounts VALUES (?, ?)
        """,
        [
            OTHER_ACCOUNT_ID,
            f"arn:aws:organizations::{OTHER_ACCOUNT_ID}:account/example/{OTHER_ACCOUNT_ID}",
        ],
    )
    policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Action": ["sts:GetFederationToken", "sts:GetSessionToken"],
            "Resource": "*",
        },
    }
    con.execute(
        """
        INSERT INTO aws.inline_policies VALUES
            ('User', 'alice', 'AIDAALICE', ?, 'GetTokens', json(?), ?)
        """,
        [USER_ARN, _json(policy), ACCOUNT_ID],
    )

    transforms(con)

    assert sorted(
        (row[2], row[3], row[4], row[5])
        for row in _native_rows(con, principal_arn=USER_ARN)
        if row[2] in {"sts:GetFederationToken", "sts:GetSessionToken"}
    ) == [
        (
            "sts:GetFederationToken",
            f"arn:aws:sts::{ACCOUNT_ID}:federated-user/*",
            ACCOUNT_ID,
            "sts:federated-user",
        ),
        (
            "sts:GetSessionToken",
            f"arn:aws:sts::{ACCOUNT_ID}:session-token/*",
            ACCOUNT_ID,
            "sts:session-token",
        ),
    ]


def test_s3_policy_variables_are_resolved_after_principal_expansion() -> None:
    con = _setup_connection()
    object_arns = {
        "username": f"{BUCKET_ARN}/home/alice/file.txt",
        "other_username": f"{BUCKET_ARN}/home/bob/file.txt",
        "team": f"{BUCKET_ARN}/teams/engineering/dashboard.json",
        "other_team": f"{BUCKET_ARN}/teams/finance/dashboard.json",
        "default": f"{BUCKET_ARN}/guest/welcome.txt",
        "multiple": f"{BUCKET_ARN}/{ACCOUNT_ID}/alice/data.txt",
        "wildcard": f"{BUCKET_ARN}/uploads/alice-001.txt",
        "excluded": f"{BUCKET_ARN}/private/alice/secret.txt",
        "not_excluded": f"{BUCKET_ARN}/private/bob/secret.txt",
    }
    con.execute("ALTER TABLE aws.users ADD COLUMN tags JSON")
    con.execute(
        "ALTER TABLE aws.s3_buckets ADD COLUMN tags_known BOOLEAN DEFAULT FALSE"
    )
    con.execute(
        "UPDATE aws.users SET tags = json(?) WHERE arn = ?",
        [_json([{"Key": "Team", "Value": "engineering"}]), USER_ARN],
    )
    con.executemany(
        """
        INSERT INTO aws.resources_with_identities VALUES
            (?, ?, 'global', 's3:object', 's3')
        """,
        [(arn, ACCOUNT_ID) for arn in object_arns.values()],
    )
    con.execute(
        """
        INSERT INTO aws.s3_buckets (
            account_id,
            arn,
            region,
            bucket,
            acl,
            public_access_block_configuration,
            ownership_controls,
            tags,
            policy,
            tags_known
        ) VALUES
            (?, ?, 'us-east-1', json(?), json('{}'), json('{}'), json('{}'),
             json(?), NULL, TRUE)
        """,
        [
            ACCOUNT_ID,
            BUCKET_ARN,
            _json({"Name": "example-bucket"}),
            _json([{"Key": "Team", "Value": "engineering"}]),
        ],
    )
    con.execute(
        "INSERT INTO aws.resource_policies VALUES (?, 's3:bucket', json(?))",
        [
            BUCKET_ARN,
            _json(
                {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Sid": "Username",
                            "Effect": "Allow",
                            "Principal": {"AWS": USER_ARN},
                            "Action": "s3:GetObject",
                            "Resource": (f"{BUCKET_ARN}/home/${{aws:username}}/*"),
                        },
                        {
                            "Sid": "PrincipalTag",
                            "Effect": "Allow",
                            "Principal": {"AWS": USER_ARN},
                            "Action": "s3:GetObject",
                            "Resource": (
                                f"{BUCKET_ARN}/teams/${{aws:PrincipalTag/Team}}/*"
                            ),
                        },
                        {
                            "Sid": "Default",
                            "Effect": "Allow",
                            "Principal": {"AWS": USER_ARN},
                            "Action": "s3:GetObject",
                            "Resource": (
                                f"{BUCKET_ARN}/${{aws:ResourceTag/Missing, 'guest'}}/*"
                            ),
                        },
                        {
                            "Sid": "Multiple",
                            "Effect": "Allow",
                            "Principal": {"AWS": USER_ARN},
                            "Action": "s3:GetObject",
                            "Resource": (
                                f"{BUCKET_ARN}/"
                                "${aws:PrincipalAccount}/${aws:username}/*"
                            ),
                        },
                        {
                            "Sid": "Wildcard",
                            "Effect": "Allow",
                            "Principal": {"AWS": USER_ARN},
                            "Action": "s3:GetObject",
                            "Resource": (f"{BUCKET_ARN}/uploads/${{aws:username}}-*"),
                        },
                        {
                            "Sid": "NotResource",
                            "Effect": "Allow",
                            "Principal": {"AWS": USER_ARN},
                            "Action": "s3:GetObject",
                            "NotResource": (
                                f"{BUCKET_ARN}/private/${{aws:username}}/*"
                            ),
                        },
                        {
                            "Sid": "KnownAbsent",
                            "Effect": "Allow",
                            "Principal": {"AWS": USER_ARN},
                            "Action": "s3:GetObject",
                            "Resource": (
                                f"{BUCKET_ARN}/${{aws:ResourceTag/Missing}}/*"
                            ),
                        },
                        {
                            "Sid": "UnknownResource",
                            "Effect": "Allow",
                            "Principal": {"AWS": USER_ARN},
                            "Action": "s3:GetObject",
                            "Resource": (
                                f"{BUCKET_ARN}/${{aws:UnmodeledContextKey}}/*"
                            ),
                        },
                        {
                            "Sid": "UnknownNotResource",
                            "Effect": "Allow",
                            "Principal": {"AWS": USER_ARN},
                            "Action": "s3:GetObject",
                            "NotResource": (
                                f"{BUCKET_ARN}/${{aws:UnmodeledContextKey}}/*"
                            ),
                        },
                        {
                            "Sid": "DefaultCondition",
                            "Effect": "Allow",
                            "Principal": {"AWS": USER_ARN},
                            "Action": "s3:GetObject",
                            "Resource": object_arns["default"],
                            "Condition": {
                                "StringEquals": {
                                    "aws:PrincipalTag/Team": (
                                        "${aws:ResourceTag/Missing, 'engineering'}"
                                    )
                                }
                            },
                        },
                    ],
                }
            ),
        ],
    )

    transforms(con)

    variable_statement_ids = {
        "Username",
        "PrincipalTag",
        "Default",
        "Multiple",
        "Wildcard",
        "NotResource",
        "KnownAbsent",
        "UnknownResource",
        "UnknownNotResource",
    }
    assert con.execute(
        """
        SELECT json_extract_string(statement_json, '$.Sid')
        FROM aws.resource_policy_statements
        WHERE has_resource_variables
        ORDER BY 1
        """
    ).fetchall() == [(sid,) for sid in sorted(variable_statement_ids)]
    assert con.execute(
        """
        SELECT count(*)
        FROM aws.s3_permission_candidates
        WHERE resource_type = 's3:object'
        """
    ).fetchone() == (0,)

    permissions = _s3_object_permissions(con, object_arns["username"])
    assert {permission.action for permission in permissions} == {"s3:GetObject"}


def test_identity_selector_expansion_isolates_contextual_patterns() -> None:
    con = _setup_connection()
    parameter_prefix = f"arn:aws:ssm:us-east-1:{ACCOUNT_ID}:parameter"
    public_parameter = f"{parameter_prefix}/public/file.txt"
    home_parameter = f"{parameter_prefix}/home/alice/file.txt"
    private_parameter = f"{parameter_prefix}/private/alice/file.txt"
    con.executemany(
        """
        INSERT INTO aws.resources_with_identities
        VALUES (?, ?, 'us-east-1', 'ssm:parameter', 'ssm')
        """,
        [
            (public_parameter, ACCOUNT_ID),
            (home_parameter, ACCOUNT_ID),
            (private_parameter, ACCOUNT_ID),
        ],
    )
    con.executemany(
        """
        INSERT INTO aws.inline_policies
        VALUES ('User', 'alice', 'AIDAALICE', ?, ?, json(?), ?)
        """,
        [
            (
                USER_ARN,
                "ModernSelectors",
                _json(
                    {
                        "Version": "2012-10-17",
                        "Statement": [
                            {
                                "Sid": "StaticResource",
                                "Effect": "Allow",
                                "Action": "ssm:GetParameter",
                                "Resource": f"{parameter_prefix}/public/*",
                            },
                            {
                                "Sid": "VariableResource",
                                "Effect": "Allow",
                                "Action": "ssm:GetParameter",
                                "Resource": (
                                    f"{parameter_prefix}/home/${{aws:username}}/*"
                                ),
                            },
                            {
                                "Sid": "StaticNotResource",
                                "Effect": "Allow",
                                "Action": "ssm:GetParameter",
                                "NotResource": f"{parameter_prefix}/private/*",
                            },
                            {
                                "Sid": "VariableNotResource",
                                "Effect": "Allow",
                                "Action": "ssm:GetParameter",
                                "NotResource": (
                                    f"{parameter_prefix}/private/${{aws:username}}/*"
                                ),
                            },
                            {
                                "Sid": "MixedResource",
                                "Effect": "Allow",
                                "Action": "ssm:GetParameter",
                                "Resource": [
                                    f"{parameter_prefix}/public/*",
                                    (
                                        f"{parameter_prefix}/"
                                        "${aws:UnmodeledContextKey}/*"
                                    ),
                                ],
                            },
                            {
                                "Sid": "MixedNotResource",
                                "Effect": "Allow",
                                "Action": "ssm:GetParameter",
                                "NotResource": [
                                    f"{parameter_prefix}/public/*",
                                    (
                                        f"{parameter_prefix}/private/"
                                        "${aws:UnmodeledContextKey}/*"
                                    ),
                                ],
                            },
                        ],
                    }
                ),
                ACCOUNT_ID,
            ),
            (
                USER_ARN,
                "LegacySelectors",
                _json(
                    {
                        "Version": "2008-10-17",
                        "Statement": [
                            {
                                "Sid": "LegacyResource",
                                "Effect": "Allow",
                                "Action": "ssm:GetParameter",
                                "Resource": (
                                    f"{parameter_prefix}/home/${{aws:username}}/*"
                                ),
                            },
                            {
                                "Sid": "LegacyNotResource",
                                "Effect": "Allow",
                                "Action": "ssm:GetParameter",
                                "NotResource": (
                                    f"{parameter_prefix}/private/${{aws:username}}/*"
                                ),
                            },
                        ],
                    }
                ),
                ACCOUNT_ID,
            ),
        ],
    )

    transforms(con)

    assert sorted(
        {row[3] for row in _native_rows(con, principal_arn=USER_ARN)}
    ) == sorted(
        {PARAMETER_ARN, home_parameter, private_parameter, public_parameter}
    )


def test_deferred_identity_selector_reaches_python_facing_evidence() -> None:
    con = _setup_connection()
    target_arn = f"arn:aws:ssm:us-east-1:{ACCOUNT_ID}:parameter/{ACCOUNT_ID}"
    con.execute(
        """
        INSERT INTO aws.resources_with_identities
        VALUES (?, ?, 'us-east-1', 'ssm:parameter', 'ssm')
        """,
        [target_arn, ACCOUNT_ID],
    )
    con.execute(
        """
        INSERT INTO aws.inline_policies
        VALUES ('User', 'alice', 'AIDAALICE', ?, 'DeferredSelector', json(?), ?)
        """,
        [
            USER_ARN,
            _json(
                {
                    "Version": "2012-10-17",
                    "Statement": {
                        "Sid": "ResourceAccount",
                        "Effect": "Allow",
                        "Action": "ssm:GetParameter",
                        "Resource": (
                            f"arn:aws:ssm:us-east-1:{ACCOUNT_ID}:"
                            "parameter/${aws:ResourceAccount}"
                        ),
                    },
                }
            ),
            ACCOUNT_ID,
        ],
    )

    transforms(con)

    target_rows = _native_rows(con, resource_arn=target_arn)
    assert len(target_rows) == 1
    assert target_rows[0][2:4] == ("ssm:GetParameter", target_arn)
    assert not ConditionEvidence.from_json(target_rows[0][7])
    assert _native_rows(con, resource_arn=PARAMETER_ARN) == []


def test_deferred_identity_deny_selector_is_not_made_unconditional() -> None:
    con = _setup_connection()
    denied_target_arn = f"arn:aws:ssm:us-east-1:{ACCOUNT_ID}:parameter/{ACCOUNT_ID}"
    con.execute(
        """
        INSERT INTO aws.resources_with_identities
        VALUES (?, ?, 'us-east-1', 'ssm:parameter', 'ssm')
        """,
        [denied_target_arn, ACCOUNT_ID],
    )
    con.execute(
        """
        INSERT INTO aws.inline_policies
        VALUES ('User', 'alice', 'AIDAALICE', ?, 'DeferredDeny', json(?), ?)
        """,
        [
            USER_ARN,
            _json(
                {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Sid": "AllowParameters",
                            "Effect": "Allow",
                            "Action": "ssm:GetParameter",
                            "Resource": "*",
                        },
                        {
                            "Sid": "DenyResourceAccount",
                            "Effect": "Deny",
                            "Action": "ssm:GetParameter",
                            "Resource": (
                                f"arn:aws:ssm:us-east-1:{ACCOUNT_ID}:"
                                "parameter/${aws:ResourceAccount}"
                            ),
                        },
                    ],
                }
            ),
            ACCOUNT_ID,
        ],
    )

    transforms(con)

    assert _native_rows(con, resource_arn=denied_target_arn) == []
    allowed_rows = _native_rows(con, resource_arn=PARAMETER_ARN)
    assert [(row[2], row[3]) for row in allowed_rows] == [
        ("ssm:GetParameter", PARAMETER_ARN)
    ]


def test_provider_creation_uses_account_local_evaluation_targets() -> None:
    con = _setup_connection()
    con.execute(
        """
        INSERT INTO aws.accounts VALUES (?, ?)
        """,
        [
            OTHER_ACCOUNT_ID,
            f"arn:aws:organizations::{OTHER_ACCOUNT_ID}:account/example/{OTHER_ACCOUNT_ID}",
        ],
    )
    policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Action": [
                "iam:CreateOpenIDConnectProvider",
                "iam:CreateSAMLProvider",
                "iam:DeleteOpenIDConnectProvider",
                "iam:DeleteSAMLProvider",
            ],
            "Resource": "*",
        },
    }
    con.execute(
        """
        INSERT INTO aws.inline_policies VALUES
            ('User', 'alice', 'AIDAALICE', ?, 'ManageProviders', json(?), ?)
        """,
        [USER_ARN, _json(policy), ACCOUNT_ID],
    )

    transforms(con)

    assert sorted(
        (row[2], row[3], row[4], row[5])
        for row in _native_rows(con, principal_arn=USER_ARN)
        if row[2]
        in {
            "iam:CreateOpenIDConnectProvider",
            "iam:CreateSAMLProvider",
            "iam:DeleteOpenIDConnectProvider",
            "iam:DeleteSAMLProvider",
        }
    ) == [
        (
            "iam:CreateOpenIDConnectProvider",
            f"arn:aws:iam::{ACCOUNT_ID}:root",
            ACCOUNT_ID,
            "aws:account",
        ),
        (
            "iam:CreateSAMLProvider",
            f"arn:aws:iam::{ACCOUNT_ID}:root",
            ACCOUNT_ID,
            "aws:account",
        ),
    ]


def test_create_group_uses_catalog_account_target() -> None:
    con = _setup_connection()
    con.execute(
        """
        INSERT INTO aws.accounts VALUES (?, ?)
        """,
        [
            OTHER_ACCOUNT_ID,
            f"arn:aws:organizations::{OTHER_ACCOUNT_ID}:account/example/{OTHER_ACCOUNT_ID}",
        ],
    )
    policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Action": "iam:CreateGroup",
            "Resource": "*",
        },
    }
    con.execute(
        """
        INSERT INTO aws.inline_policies VALUES
            ('User', 'alice', 'AIDAALICE', ?, 'CreateGroups', json(?), ?)
        """,
        [USER_ARN, _json(policy), ACCOUNT_ID],
    )

    transforms(con)

    assert [
        (row[2], row[3], row[4], row[5])
        for row in _native_rows(con, resource_type="aws:account")
        if row[0] == USER_ARN and row[2] == "iam:CreateGroup"
    ] == [
        (
            "iam:CreateGroup",
            f"arn:aws:iam::{ACCOUNT_ID}:root",
            ACCOUNT_ID,
            "aws:account",
        )
    ]


def test_create_lambda_function_uses_regional_synthetic_account_target() -> None:
    con = _setup_connection()
    con.execute(
        "DELETE FROM aws.resources_with_identities WHERE resource_type = 'lambda:function'"
    )
    synthetic_function_arn = f"arn:aws:lambda:us-east-1:{ACCOUNT_ID}:function:*"
    policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Action": "lambda:CreateFunction",
            "Resource": synthetic_function_arn,
        },
    }
    con.execute(
        """
        INSERT INTO aws.inline_policies VALUES
            ('User', 'alice', 'AIDAALICE', ?, 'CreateFunctions', json(?), ?)
        """,
        [USER_ARN, _json(policy), ACCOUNT_ID],
    )

    transforms(con)

    assert [
        (row[2], row[3], row[4], row[5])
        for row in _native_rows(con, resource_type="aws:account")
        if row[0] == USER_ARN and row[2] == "lambda:CreateFunction"
    ] == [
        (
            "lambda:CreateFunction",
            f"arn:aws:iam::{ACCOUNT_ID}:root",
            ACCOUNT_ID,
            "aws:account",
        )
    ]


@pytest.mark.parametrize("resource_pattern", ["*", f"{BUCKET_ARN}/*"])
def test_s3_object_parent_targets_normalize_namespace_scope_to_bucket(
    resource_pattern: str,
) -> None:
    con = _setup_connection()
    _insert_s3_bucket(con, acl={})
    actions = sorted(S3_OBJECT_PERMISSION_ACTIONS)
    policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Action": actions,
            "Resource": resource_pattern,
            "Condition": {
                "StringEquals": {
                    "s3:x-amz-server-side-encryption": "AES256",
                }
            },
        },
    }
    con.execute(
        """
        INSERT INTO aws.inline_policies VALUES
            ('User', 'alice', 'AIDAALICE', ?, 'PutAnyObject', json(?), ?)
        """,
        [USER_ARN, _json(policy), ACCOUNT_ID],
    )

    transforms(con)

    assert con.execute(
        """
        SELECT evaluation_action, count(*)
        FROM evaluation_policy_resources
        WHERE arn = ?
          AND output_arn = ?
          AND evaluation_action IN (SELECT unnest(?::VARCHAR[]))
        GROUP BY evaluation_action
        ORDER BY evaluation_action
        """,
        [f"{BUCKET_ARN}/*", BUCKET_ARN, actions],
    ).fetchall() == [(action, 1) for action in actions]
    assert _permissions_for(con, USER_ARN, BUCKET_ARN) == actions
    shared = AWSLookup(con).account_permission_rows(ACCOUNT_ID)
    assert shared is not None
    rows = [
        row
        for row in shared.s3
        if row.principal_arn == USER_ARN and row.action in actions
    ]
    assert {
        (row.action, row.resource_arn, row.resource_type)
        for row in rows
    } == {(action, BUCKET_ARN, "s3:bucket") for action in actions}
    assert all(
        any(
            scope.evaluation_type == "identity"
            for path in ConditionEvidence.from_json(row.conditions).any_of
            for scope in path.all_of
        )
        for row in rows
    )
    assert {
        permission.action
        for permission in _s3_object_permissions(con, OBJECT_ARN)
    } == set(actions)


def test_s3_object_parent_targets_do_not_generalize_one_object() -> None:
    con = _setup_connection()
    _insert_s3_bucket(con, acl={})
    actions = sorted(S3_OBJECT_PERMISSION_ACTIONS)
    policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Action": actions,
            "Resource": OBJECT_ARN,
        },
    }
    con.execute(
        """
        INSERT INTO aws.inline_policies VALUES
            ('User', 'alice', 'AIDAALICE', ?, 'PutOneObject', json(?), ?)
        """,
        [USER_ARN, _json(policy), ACCOUNT_ID],
    )

    transforms(con)

    assert _permissions_for(con, USER_ARN, OBJECT_ARN) == []
    assert not _table_exists(con, "principal_permission_edges")
    assert con.execute(
        """
        SELECT action
        FROM aws.s3_object_permission_requests
        WHERE principal_arn = ?
          AND bucket_arn = ?
        ORDER BY action
        """,
        [USER_ARN, BUCKET_ARN],
    ).fetchall() == [(action,) for action in actions]
    assert {
        permission.action
        for permission in _s3_object_permissions(con, OBJECT_ARN)
    } == set(actions)


def test_s3_object_parent_targets_pass_through_boundary_evaluation() -> None:
    con = _setup_connection()
    actions = sorted(S3_OBJECT_PERMISSION_ACTIONS)
    policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Action": actions,
            "Resource": f"{BUCKET_ARN}/*",
        },
    }
    boundary = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "*", "Resource": "*"},
            {
                "Effect": "Deny",
                "Action": actions,
                "Resource": f"{BUCKET_ARN}/*",
            },
        ],
    }
    con.execute(
        """
        INSERT INTO aws.inline_policies VALUES
            ('User', 'alice', 'AIDAALICE', ?, 'PutAnyObject', json(?), ?)
        """,
        [USER_ARN, _json(policy), ACCOUNT_ID],
    )
    _insert_permission_boundary(con, USER_ARN, boundary)

    transforms(con)

    assert _permissions_for(con, USER_ARN, f"{BUCKET_ARN}/*") == []


def test_s3_object_parent_targets_pass_through_organization_denies() -> None:
    actions = sorted(S3_OBJECT_PERMISSION_ACTIONS)
    identity_policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Action": actions,
            "Resource": f"{BUCKET_ARN}/*",
        },
    }
    organization_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "*", "Resource": "*"},
            {
                "Effect": "Deny",
                "Action": actions,
                "Resource": f"{BUCKET_ARN}/*",
            },
        ],
    }
    targets = [{"TargetId": "r-example", "Type": "ROOT"}]

    for policy_table in ("service_control_policies", "resource_control_policies"):
        con = _setup_connection()
        con.execute(
            """
            INSERT INTO aws.inline_policies VALUES
                ('User', 'alice', 'AIDAALICE', ?, 'ObjectActions', json(?), ?)
            """,
            [USER_ARN, _json(identity_policy), ACCOUNT_ID],
        )
        con.execute(
            "INSERT INTO aws.organizations VALUES (?, json(?))",
            [MANAGEMENT_ACCOUNT_ID, _json({"Id": "o-example"})],
        )
        con.execute(
            """
            INSERT INTO aws.organization_relationships VALUES
                ('o-example', 'r-example', 'ROOT', ?, 'ACCOUNT')
            """,
            [ACCOUNT_ID],
        )
        con.execute(
            f"""
            INSERT INTO aws.{policy_table} VALUES
                (?, 'p-s3-deny', 'S3 object deny', json(?), json(?))
            """,
            [
                MANAGEMENT_ACCOUNT_ID,
                _json(organization_policy),
                _json(targets),
            ],
        )

        transforms(con)

        assert _permissions_for(con, USER_ARN, f"{BUCKET_ARN}/*") == []


def test_external_role_trusts_are_aggregated_by_account() -> None:
    con = _setup_connection()
    third_account_id = "345678901234"
    con.executemany(
        "INSERT INTO aws.accounts VALUES (?, ?)",
        [
            (
                OTHER_ACCOUNT_ID,
                f"arn:aws:organizations::{OTHER_ACCOUNT_ID}:account/example/{OTHER_ACCOUNT_ID}",
            ),
            (
                third_account_id,
                f"arn:aws:organizations::{third_account_id}:account/example/{third_account_id}",
            ),
        ],
    )
    roles = [
        (
            "exact-root",
            "AROAEXACTROOT",
            {"AWS": f"arn:aws:iam::{OTHER_ACCOUNT_ID}:root"},
        ),
        (
            "exact-role",
            "AROAEXACTROLE",
            {"AWS": f"arn:aws:iam::{OTHER_ACCOUNT_ID}:role/Deploy"},
        ),
        (
            "wildcard-role",
            "AROAWILDCARDROLE",
            {"AWS": "arn:aws:iam::*:role/Deploy"},
        ),
    ]
    con.executemany(
        """
        INSERT INTO aws.roles VALUES
            (?, ?, now(), ?, ?, json(?), ?, 'l1', json('[]'))
        """,
        [
            (
                f"arn:aws:iam::{ACCOUNT_ID}:role/{name}",
                ACCOUNT_ID,
                name,
                role_id,
                _json(
                    {
                        "Version": "2012-10-17",
                        "Statement": {
                            "Effect": "Allow",
                            "Principal": principal,
                            "Action": "sts:AssumeRole",
                        },
                    }
                ),
                f"r-{name}",
            )
            for name, role_id, principal in roles
        ],
    )

    transforms(con)

    assert AWSLookup(con).external_role_trust_accounts(ACCOUNT_ID) == [
        (OTHER_ACCOUNT_ID,),
        (third_account_id,),
    ]


def test_role_trusted_services_are_materialized_for_pass_role() -> None:
    con = _setup_connection()
    role_arn = f"arn:aws:iam::{ACCOUNT_ID}:role/service-target"
    trust_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {
                    "Service": [
                        "ec2.amazonaws.com",
                        "lambda.amazonaws.com",
                    ]
                },
                "Action": "sts:AssumeRole",
                "Condition": {
                    "StringEquals": {
                        "aws:SourceAccount": ACCOUNT_ID,
                    }
                },
            },
            {
                "Effect": "allow",
                "Principal": {"Service": "ssm.amazonaws.com"},
                "Action": "sts:*",
            },
            {
                "Effect": "Allow",
                "Principal": {"Service": "cloudformation.amazonaws.com"},
                "NotAction": "sts:GetSessionToken",
            },
            {
                "Effect": "Allow",
                "Principal": {"Service": "excluded.amazonaws.com"},
                "NotAction": "sts:AssumeRole",
            },
            {
                "Effect": "Deny",
                "Principal": {"Service": "denied.amazonaws.com"},
                "Action": "sts:AssumeRole",
            },
            {
                "Effect": "Allow",
                "Principal": {"AWS": USER_ARN},
                "Action": "sts:AssumeRole",
            },
            {
                "Effect": "Allow",
                "Principal": {"Service": "wrong-action.amazonaws.com"},
                "Action": "sts:GetCallerIdentity",
            },
        ],
    }
    con.execute(
        """
        INSERT INTO aws.roles VALUES
            (?, ?, now(), 'service-target', 'AROASERVICETARGET',
             json(?), 'r-service-target', 'l1', json('[]'))
        """,
        [role_arn, ACCOUNT_ID, _json(trust_policy)],
    )

    transforms(con)

    assert AWSLookup(con).role_trusted_services(ACCOUNT_ID) == [
        (role_arn, "cloudformation.amazonaws.com"),
        (role_arn, "ec2.amazonaws.com"),
        (role_arn, "lambda.amazonaws.com"),
        (role_arn, "ssm.amazonaws.com"),
    ]


def test_irsa_transform_tolerates_absent_eks_collection_table() -> None:
    con = _setup_connection()
    con.execute("DROP TABLE aws.eks_clusters")

    transforms(con)

    assert con.execute("SELECT count(*) FROM aws.eks_irsa_role_edges").fetchone() == (
        0,
    )


def test_eks_irsa_relationships_match_cluster_issuer_across_accounts() -> None:
    con = _setup_connection()
    cluster_arn = f"arn:aws:eks:us-east-1:{ACCOUNT_ID}:cluster/application"
    issuer = "oidc.eks.us-east-1.amazonaws.com/id/EXAMPLE"
    same_account_role = f"arn:aws:iam::{ACCOUNT_ID}:role/irsa-same"
    cross_account_role = f"arn:aws:iam::{OTHER_ACCOUNT_ID}:role/irsa-cross"
    condition = {
        "StringEquals": {
            f"{issuer}:aud": "sts.amazonaws.com",
            f"{issuer}:sub": "system:serviceaccount:default:workload",
        }
    }
    con.execute(
        "INSERT INTO aws.eks_clusters VALUES (?, json(?))",
        [cluster_arn, _json({"oidc": {"issuer": f"https://{issuer}"}})],
    )
    con.executemany(
        """
        INSERT INTO aws.roles VALUES
            (?, ?, now(), ?, ?, json(?), ?, 'l1', json('[]'))
        """,
        [
            (
                same_account_role,
                ACCOUNT_ID,
                "irsa-same",
                "AROAIRSASAME",
                _json(
                    {
                        "Version": "2012-10-17",
                        "Statement": {
                            "Effect": "Allow",
                            "Principal": {
                                "Federated": (
                                    f"arn:aws:iam::{ACCOUNT_ID}:oidc-provider/{issuer}"
                                )
                            },
                            "Action": "sts:AssumeRoleWithWebIdentity",
                            "Condition": condition,
                        },
                    }
                ),
                "r-irsa-same",
            ),
            (
                cross_account_role,
                OTHER_ACCOUNT_ID,
                "irsa-cross",
                "AROAIRSACROSS",
                _json(
                    {
                        "Version": "2012-10-17",
                        "Statement": {
                            "Effect": "Allow",
                            "Principal": {
                                "Federated": (
                                    f"arn:aws:iam::{OTHER_ACCOUNT_ID}:oidc-provider/{issuer}"
                                )
                            },
                            "Action": "sts:AssumeRoleWithWebIdentity",
                        },
                    }
                ),
                "r-irsa-cross",
            ),
        ],
    )

    transforms(con)

    relationships = AWSLookup(con).eks_irsa_roles(cluster_arn)
    assert [role_arn for role_arn, _, _ in relationships] == [
        same_account_role,
        cross_account_role,
    ]
    assert relationships[0][1] == f"https://{issuer}"
    assert json.loads(relationships[0][2]) == condition
    assert relationships[1][2] == ""


def test_s3_resource_policy_statements_are_materialized() -> None:
    con = _setup_connection()
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "serverlessrepo.amazonaws.com"},
                "Action": "s3:GetObject",
                "Resource": f"{BUCKET_ARN}/*",
                "Condition": {"StringEquals": {"aws:SourceAccount": ACCOUNT_ID}},
            },
            {
                "Effect": "Deny",
                "Principal": "*",
                "Action": "s3:*",
                "Resource": [BUCKET_ARN, f"{BUCKET_ARN}/*"],
                "Condition": {"Bool": {"aws:SecureTransport": "false"}},
            },
        ],
    }
    con.execute(
        """
        INSERT INTO aws.resource_policies VALUES
            (?, 's3:bucket', json(?))
        """,
        [BUCKET_ARN, _json(policy)],
    )

    transforms(con)

    rows = con.execute(
        """
        SELECT policy_resource_arn, statement_json ->> '$.Effect'
        FROM aws.resource_policy_statements
        WHERE resource_type = 's3:bucket'
        ORDER BY statement_id
        """
    ).fetchall()

    assert rows == [
        (BUCKET_ARN, "Allow"),
        (BUCKET_ARN, "Deny"),
    ]

    assert con.execute(
        """
        SELECT statement_id, effect
        FROM aws.resource_policy_statements
        WHERE resource_type = 's3:bucket'
        ORDER BY statement_id
        """
    ).fetchall() == [
        (f"{BUCKET_ARN}:0", "Allow"),
        (f"{BUCKET_ARN}:1", "Deny"),
    ]


def test_s3_permission_candidates_expand_sources_in_duckdb() -> None:
    con = _setup_connection()
    role_arn = f"arn:aws:iam::{ACCOUNT_ID}:role/application"
    con.execute(
        """
        INSERT INTO aws.roles VALUES
            (?, ?, now(), 'application', 'AROAAPPLICATION',
             json('{"Statement": []}'), 'r1', 'l1', json('[]'))
        """,
        [role_arn, ACCOUNT_ID],
    )
    _insert_other_account_user(con)
    _insert_s3_bucket(
        con,
        acl={
            "Grants": [
                {
                    "Grantee": {
                        "Type": "Group",
                        "URI": (
                            "http://acs.amazonaws.com/groups/global/AuthenticatedUsers"
                        ),
                    },
                    "Permission": "READ_ACP",
                }
            ]
        },
    )
    con.execute(
        """
        INSERT INTO aws.resource_policies VALUES
            (?, 's3:bucket', json(?))
        """,
        [
            BUCKET_ARN,
            _json(
                {
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": "*",
                            "Action": "s3:ListBucket",
                            "Resource": BUCKET_ARN,
                        },
                        {
                            "Effect": "Allow",
                            "Principal": {"AWS": USER_ARN},
                            "Action": "s3:GetObject",
                            "Resource": f"{BUCKET_ARN}/*",
                            "Condition": {
                                "IpAddress": {"aws:SourceIp": "203.0.113.0/24"}
                            },
                        },
                        {
                            "Effect": "Allow",
                            "NotPrincipal": {"AWS": USER_ARN},
                            "Action": "s3:PutBucketAcl",
                            "Resource": BUCKET_ARN,
                        },
                    ]
                }
            ),
        ],
    )
    con.execute(
        """
        INSERT INTO aws.inline_policies VALUES
            ('User', 'alice', 'AIDAALICE', ?, 'DeleteBucket', json(?), ?)
        """,
        [
            USER_ARN,
            _json(
                {
                    "Statement": {
                        "Effect": "Allow",
                        "Action": "s3:DeleteBucket",
                        "Resource": BUCKET_ARN,
                    }
                }
            ),
            ACCOUNT_ID,
        ],
    )

    transforms(con)

    lookup = AWSLookup(con)
    partition = next(lookup.iter_s3_conversion_partitions_for_account(ACCOUNT_ID))
    preprocessed_bucket_rows = _s3_candidate_rows(con, BUCKET_ARN)
    shared = lookup.account_permission_rows(ACCOUNT_ID)
    assert shared is not None
    bucket_rows = tuple(
        sorted(
            (*preprocessed_bucket_rows, *shared.s3),
            key=lambda row: (row.action, row.principal_arn, row.authorization_source),
        )
    )
    object_rows = _s3_candidate_rows(con, OBJECT_ARN)

    assert [
        (row.action, row.principal_arn, row.authorization_source) for row in bucket_rows
    ] == sorted(
        (row.action, row.principal_arn, row.authorization_source) for row in bucket_rows
    )
    assert (
        con.execute(
            """
        SELECT table_name
        FROM information_schema.tables
        WHERE table_name IN (
              'direct_grant_permissions',
              'direct_grant_permissions_unordered',
              'principal_permission_edges_unordered',
              's3_identity_permission_base',
              's3_permission_candidates_unordered'
          )
        """
        ).fetchall()
        == []
    )
    assert {
        (row.principal_arn, row.action, row.authorization_source) for row in bucket_rows
    } == {
        (USER_ARN, "s3:DeleteBucket", "identity"),
        (USER_ARN, "s3:ListBucket", "resource_policy_wildcard"),
        (role_arn, "s3:ListBucket", "resource_policy_wildcard"),
        (role_arn, "s3:PutBucketAcl", "resource_policy_wildcard"),
        (USER_ARN, "s3:GetObject", "resource_policy_exact"),
        (USER_ARN, "s3:GetBucketAcl", "s3_acl"),
        (role_arn, "s3:GetBucketAcl", "s3_acl"),
        (OTHER_USER_ARN, "s3:GetBucketAcl", "s3_acl"),
    }
    assert object_rows == ()
    assert con.execute(
        """
        SELECT count(*)
        FROM aws.s3_permission_candidates
        WHERE resource_type = 's3:object'
        """
    ).fetchone() == (0,)

    bucket_permissions = S3Permissions(
        BUCKET_ARN,
        ACCOUNT_ID,
        "s3:bucket",
        lookup,
        candidate_rows=bucket_rows,
        statement_rows=partition.statements,
    )
    assert {
        (permission.principal_arn, permission.action)
        for permission in bucket_permissions._evaluate_permissions()
    } == {
        (USER_ARN, "s3:DeleteBucket"),
        (USER_ARN, "s3:ListBucket"),
        (USER_ARN, "s3:GetObject"),
        (USER_ARN, "s3:GetBucketAcl"),
        (role_arn, "s3:ListBucket"),
        (role_arn, "s3:PutBucketAcl"),
        (role_arn, "s3:GetBucketAcl"),
        (OTHER_USER_ARN, "s3:GetBucketAcl"),
    }

    object_permissions = _s3_object_permissions(con, OBJECT_ARN)
    assert [
        (permission.principal_arn, permission.action)
        for permission in object_permissions
    ] == [(USER_ARN, "s3:GetObject")]


def test_s3_acl_routes_only_its_action_to_resource_evaluation() -> None:
    con = _setup_connection()
    _insert_s3_bucket(
        con,
        acl={
            "Grants": [
                {
                    "Grantee": {
                        "Type": "Group",
                        "URI": (
                            "http://acs.amazonaws.com/groups/global/AuthenticatedUsers"
                        ),
                    },
                    "Permission": "READ",
                },
                {
                    "Grantee": {
                        "Type": "Group",
                        "URI": (
                            "http://acs.amazonaws.com/groups/global/AuthenticatedUsers"
                        ),
                    },
                    "Permission": "READ_ACP",
                },
            ]
        },
    )
    con.execute(
        """
        INSERT INTO aws.inline_policies VALUES
            ('User', 'alice', 'AIDAALICE', ?, 'S3Routing', json(?), ?)
        """,
        [
            USER_ARN,
            _json(
                {
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Action": "s3:DeleteBucket",
                            "Resource": BUCKET_ARN,
                        },
                        {
                            "Effect": "Allow",
                            "Action": "s3:GetBucketAcl",
                            "Resource": BUCKET_ARN,
                        },
                        {
                            "Effect": "Allow",
                            "Action": "s3:GetObjectAcl",
                            "Resource": OBJECT_ARN,
                        },
                    ]
                }
            ),
            ACCOUNT_ID,
        ],
    )

    transforms(con)

    lookup = AWSLookup(con)
    shared = lookup.account_permission_rows(ACCOUNT_ID)
    assert shared is not None
    assert [
        (row.action, row.resource_arn)
        for row in shared.s3
        if row.principal_arn == USER_ARN
    ] == [
        ("s3:DeleteBucket", BUCKET_ARN),
        ("s3:GetBucketAcl", BUCKET_ARN),
    ]
    assert con.execute(
        """
        SELECT DISTINCT action, resource_arn, resource_type
        FROM aws.s3_permission_candidates
        WHERE authorization_source = 's3_acl'
        ORDER BY action
        """
    ).fetchall() == [
        ("s3:GetBucketAcl", BUCKET_ARN, "s3:bucket"),
        ("s3:ListBucket", BUCKET_ARN, "s3:bucket"),
    ]

    edge_kinds = {
        edge.kind
        for edge in account_permission_edges(ACCOUNT_ID, lookup)
        if edge.start.value == USER_ARN
    }
    assert {ek.CAN_DELETE_BUCKET, ek.CAN_GET_BUCKET_ACL, ek.CAN_GET_OBJECT_ACL} <= edge_kinds


def test_s3_bounded_object_overlay_resolves_exact_and_prefix_selectors() -> None:
    con = _setup_connection()
    _insert_s3_bucket(con, acl={})
    con.execute(
        "DELETE FROM aws.resources_with_identities WHERE resource_type = 's3:object'"
    )
    con.execute(
        """
        INSERT INTO aws.inline_policies VALUES
            ('User', 'alice', 'AIDAALICE', ?, 'PrivateObjects', json(?), ?)
        """,
        [
            USER_ARN,
            _json(
                {
                    "Version": "2012-10-17",
                    "Statement": {
                        "Effect": "Allow",
                        "Action": ["s3:GetObject", "s3:DeleteObject"],
                        "Resource": f"{BUCKET_ARN}/private/*",
                    },
                }
            ),
            ACCOUNT_ID,
        ],
    )

    transforms(con)

    assert con.execute(
        """
        SELECT principal_arn, action
        FROM aws.s3_object_permission_requests
        WHERE bucket_arn = ?
        ORDER BY action
        """,
        [BUCKET_ARN],
    ).fetchall() == [
        (USER_ARN, "s3:DeleteObject"),
        (USER_ARN, "s3:GetObject"),
    ]
    assert con.execute(
        """
        SELECT count(*)
        FROM policy_resources
        WHERE resource_type = 's3:object'
          AND evaluation_action IS NULL
        """
    ).fetchone() == (0,)

    matching = _s3_object_permissions(con, f"{BUCKET_ARN}/private/secret.txt")
    assert {permission.action for permission in matching} == {
        "s3:DeleteObject",
        "s3:GetObject",
    }

    nonmatching = _s3_object_permissions(con, f"{BUCKET_ARN}/public/readme.txt")
    assert list(nonmatching) == []


def test_s3_object_requests_route_identity_selectors_to_compatible_buckets() -> None:
    con = _setup_connection()
    sibling_bucket_arn = "arn:aws:s3:::sibling-bucket"
    team_bucket_arn = "arn:aws:s3:::team-data"
    _insert_s3_bucket(con, acl={})
    _insert_s3_bucket(con, acl={}, bucket_arn=sibling_bucket_arn)
    _insert_s3_bucket(con, acl={}, bucket_arn=team_bucket_arn)
    con.execute(
        """
        INSERT INTO aws.inline_policies VALUES
            ('User', 'alice', 'AIDAALICE', ?, 'ObjectRoutes', json(?), ?)
        """,
        [
            USER_ARN,
            _json(
                {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Action": "s3:GetObject",
                            "Resource": OBJECT_ARN,
                        },
                        {
                            "Effect": "Allow",
                            "Action": "s3:DeleteObject",
                            "Resource": "arn:aws:s3:::team-*/*",
                        },
                        {
                            "Effect": "Allow",
                            "Action": "s3:GetObjectAcl",
                            "Resource": (f"{BUCKET_ARN}/home/${{aws:username}}/*"),
                        },
                        {
                            "Effect": "Allow",
                            "Action": "s3:PutObject",
                            "NotResource": OBJECT_ARN,
                        },
                    ],
                }
            ),
            ACCOUNT_ID,
        ],
    )

    transforms(con)

    assert con.execute(
        """
        SELECT bucket_arn, action
        FROM aws.s3_object_permission_requests
        WHERE principal_arn = ?
        ORDER BY bucket_arn, action
        """,
        [USER_ARN],
    ).fetchall() == [
        (BUCKET_ARN, "s3:GetObject"),
        (BUCKET_ARN, "s3:GetObjectAcl"),
        (BUCKET_ARN, "s3:PutObject"),
        (sibling_bucket_arn, "s3:PutObject"),
        (team_bucket_arn, "s3:DeleteObject"),
        (team_bucket_arn, "s3:PutObject"),
    ]


def test_s3_cross_account_object_requests_respect_identity_bucket_selectors() -> None:
    con = _setup_connection()
    unrelated_bucket_arn = "arn:aws:s3:::unrelated-cross-account-bucket"
    _insert_s3_bucket(
        con,
        acl={},
        account_id=OTHER_ACCOUNT_ID,
        bucket_arn=OTHER_BUCKET_ARN,
    )
    _insert_s3_bucket(
        con,
        acl={},
        account_id=OTHER_ACCOUNT_ID,
        bucket_arn=unrelated_bucket_arn,
    )
    con.execute(
        """
        INSERT INTO aws.resources_with_identities VALUES
            (?, ?, 'us-east-1', 's3:bucket', 's3'),
            (?, ?, 'us-east-1', 's3:bucket', 's3')
        """,
        [
            OTHER_BUCKET_ARN,
            OTHER_ACCOUNT_ID,
            unrelated_bucket_arn,
            OTHER_ACCOUNT_ID,
        ],
    )
    con.execute(
        """
        INSERT INTO aws.inline_policies VALUES
            ('User', 'alice', 'AIDAALICE', ?, 'CrossAccountObject', json(?), ?)
        """,
        [
            USER_ARN,
            _json(
                {
                    "Version": "2012-10-17",
                    "Statement": {
                        "Effect": "Allow",
                        "Action": "s3:GetObject",
                        "Resource": OTHER_OBJECT_ARN,
                    },
                }
            ),
            ACCOUNT_ID,
        ],
    )
    for bucket_arn in (OTHER_BUCKET_ARN, unrelated_bucket_arn):
        con.execute(
            "INSERT INTO aws.resource_policies VALUES (?, 's3:bucket', json(?))",
            [
                bucket_arn,
                _json(
                    {
                        "Version": "2012-10-17",
                        "Statement": {
                            "Effect": "Allow",
                            "Principal": {"AWS": USER_ARN},
                            "Action": "s3:GetObject",
                            "Resource": f"{bucket_arn}/*",
                        },
                    }
                ),
            ],
        )

    transforms(con)

    assert con.execute(
        """
        SELECT bucket_arn, action
        FROM aws.s3_object_permission_requests
        WHERE principal_arn = ?
        ORDER BY bucket_arn, action
        """,
        [USER_ARN],
    ).fetchall() == [(OTHER_BUCKET_ARN, "s3:GetObject")]


def test_s3_bounded_object_overlay_applies_identity_and_bucket_policy_denies() -> None:
    con = _setup_connection()
    _insert_s3_bucket(con, acl={})
    con.execute(
        "DELETE FROM aws.resources_with_identities WHERE resource_type = 's3:object'"
    )
    con.execute(
        """
        INSERT INTO aws.inline_policies VALUES
            ('User', 'alice', 'AIDAALICE', ?, 'ObjectDecision', json(?), ?)
        """,
        [
            USER_ARN,
            _json(
                {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Action": "s3:GetObject",
                            "Resource": f"{BUCKET_ARN}/*",
                        },
                        {
                            "Effect": "Deny",
                            "Action": "s3:GetObject",
                            "Resource": OBJECT_ARN,
                        },
                    ],
                }
            ),
            ACCOUNT_ID,
        ],
    )
    con.execute(
        "INSERT INTO aws.resource_policies VALUES (?, 's3:bucket', json(?))",
        [
            BUCKET_ARN,
            _json(
                {
                    "Version": "2012-10-17",
                    "Statement": {
                        "Effect": "Deny",
                        "Principal": {"AWS": USER_ARN},
                        "Action": "s3:GetObject",
                        "Resource": f"{BUCKET_ARN}/blocked/*",
                    },
                }
            ),
        ],
    )

    transforms(con)
    identity_denied = _s3_object_permissions(con, OBJECT_ARN)
    assert list(identity_denied) == []

    bucket_policy_denied = _s3_object_permissions(
        con, f"{BUCKET_ARN}/blocked/secret.txt"
    )
    assert list(bucket_policy_denied) == []

    allowed = _s3_object_permissions(con, f"{BUCKET_ARN}/allowed/secret.txt")
    assert [permission.action for permission in allowed] == [
        "s3:GetObject"
    ]


def test_s3_bounded_object_overlay_resolves_policy_variable_selectors() -> None:
    con = _setup_connection()
    _insert_s3_bucket(con, acl={})
    con.execute(
        "DELETE FROM aws.resources_with_identities WHERE resource_type = 's3:object'"
    )
    con.execute(
        """
        INSERT INTO aws.inline_policies VALUES
            ('User', 'alice', 'AIDAALICE', ?, 'UserHome', json(?), ?)
        """,
        [
            USER_ARN,
            _json(
                {
                    "Version": "2012-10-17",
                    "Statement": {
                        "Effect": "Allow",
                        "Action": "s3:GetObject",
                        "Resource": f"{BUCKET_ARN}/home/${{aws:username}}/*",
                    },
                }
            ),
            ACCOUNT_ID,
        ],
    )

    transforms(con)
    matching = _s3_object_permissions(con, f"{BUCKET_ARN}/home/alice/secret.txt")
    assert [permission.action for permission in matching] == [
        "s3:GetObject"
    ]

    nonmatching = _s3_object_permissions(con, f"{BUCKET_ARN}/home/bob/secret.txt")
    assert list(nonmatching) == []


def test_s3_bounded_object_overlay_requires_cross_account_dual_authorization() -> None:
    con = _setup_connection()
    _insert_other_account_user(con)
    con.execute(
        """
        INSERT INTO aws.resources_with_identities VALUES
            (?, ?, 'us-east-1', 's3:bucket', 's3')
        """,
        [OTHER_BUCKET_ARN, OTHER_ACCOUNT_ID],
    )
    con.execute(
        """
        INSERT INTO aws.s3_buckets VALUES
            (?, ?, 'us-east-1', json(?), json('{}'), json('{}'), json(?),
             json('[]'), NULL)
        """,
        [
            OTHER_ACCOUNT_ID,
            OTHER_BUCKET_ARN,
            _json({"Name": "other-bucket"}),
            _json({"Rules": [{"ObjectOwnership": "BucketOwnerPreferred"}]}),
        ],
    )
    con.execute(
        """
        INSERT INTO aws.inline_policies VALUES
            ('User', 'alice', 'AIDAALICE', ?, 'CrossAccountObject', json(?), ?)
        """,
        [
            USER_ARN,
            _json(
                {
                    "Version": "2012-10-17",
                    "Statement": {
                        "Effect": "Allow",
                        "Action": "s3:GetObject",
                        "Resource": f"{OTHER_BUCKET_ARN}/private/*",
                    },
                }
            ),
            ACCOUNT_ID,
        ],
    )
    con.execute(
        "INSERT INTO aws.resource_policies VALUES (?, 's3:bucket', json(?))",
        [
            OTHER_BUCKET_ARN,
            _json(
                {
                    "Version": "2012-10-17",
                    "Statement": {
                        "Effect": "Allow",
                        "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT_ID}:root"},
                        "Action": "s3:GetObject",
                        "Resource": f"{OTHER_BUCKET_ARN}/private/*",
                    },
                }
            ),
        ],
    )

    transforms(con)

    assert con.execute(
        """
        SELECT principal_arn, action
        FROM aws.s3_object_permission_requests
        WHERE bucket_arn = ?
        """,
        [OTHER_BUCKET_ARN],
    ).fetchall() == [(USER_ARN, "s3:GetObject")]

    permissions = _s3_object_permissions(
        con,
        f"{OTHER_BUCKET_ARN}/private/secret.txt",
        OTHER_ACCOUNT_ID,
    )
    assert [
        permission.action for permission in permissions
    ] == ["s3:GetObject"]


def test_s3_bounded_object_overlay_does_not_reuse_bucket_acl_grants() -> None:
    con = _setup_connection()
    _insert_s3_bucket(
        con,
        acl={
            "Grants": [
                {
                    "Grantee": {
                        "Type": "Group",
                        "URI": (
                            "http://acs.amazonaws.com/groups/global/AuthenticatedUsers"
                        ),
                    },
                    "Permission": "FULL_CONTROL",
                }
            ]
        },
    )

    transforms(con)

    permissions = _s3_object_permissions(con, OBJECT_ARN)
    assert list(permissions) == []


def test_s3_variable_identity_selectors_use_exceptional_namespace_path() -> None:
    con = _setup_connection()
    _insert_s3_bucket(con, acl={})
    actions = sorted(S3_OBJECT_PERMISSION_ACTIONS)
    con.execute(
        """
        INSERT INTO aws.inline_policies VALUES
            ('User', 'alice', 'AIDAALICE', ?, 'S3VariableSelector', json(?), ?)
        """,
        [
            USER_ARN,
            _json(
                {
                    "Version": "2012-10-17",
                    "Statement": {
                        "Effect": "Allow",
                        "Action": actions,
                        "Resource": (
                            f"{BUCKET_ARN}/home/${{aws:username}}/*"
                        ),
                    },
                }
            ),
            ACCOUNT_ID,
        ],
    )

    transforms(con)

    assert not _table_exists(con, "s3_identity_fast_permissions")
    assert con.execute(
        """SELECT count(*)
        FROM aws.s3_permission_candidates
        WHERE resource_arn = ?
          AND principal_arn = ?
          AND authorization_source = 'identity'
          AND action IN ?""",
        [BUCKET_ARN, USER_ARN, actions],
    ).fetchone() == (0,)

    lookup = AWSLookup(con)
    assert [
        edge
        for edge in account_final_permission_edges(
            AccountProjectionContext(ACCOUNT_ID, lookup),
            iter(lookup.account_permission_rows(ACCOUNT_ID).standard),
        )
        if edge.start.value == USER_ARN
        if edge.end.value == BUCKET_ARN
    ] == []
    assert list(
        S3Permissions(
            BUCKET_ARN,
            ACCOUNT_ID,
            "s3:bucket",
            lookup,
        )._evaluate_permissions()
    ) == []
    assert {
        permission.action
        for permission in _s3_object_permissions(
            con, f"{BUCKET_ARN}/home/alice/secret.txt"
        )
    } == set(actions)


def test_policy_free_s3_identity_permissions_use_principal_fast_path() -> None:
    con = _setup_connection()
    _insert_s3_bucket(con, acl={})
    con.execute(
        """
        INSERT INTO aws.inline_policies VALUES
            ('User', 'alice', 'AIDAALICE', ?, 'S3FastPath', json(?), ?)
        """,
        [
            USER_ARN,
            _json(
                {
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Action": "s3:ListBucket",
                            "Resource": BUCKET_ARN,
                        },
                        {
                            "Effect": "Allow",
                            "Action": "s3:GetObject",
                            "Resource": OBJECT_ARN,
                        },
                    ]
                }
            ),
            ACCOUNT_ID,
        ],
    )

    transforms(con)

    lookup = AWSLookup(con)
    shared = lookup.account_permission_rows(ACCOUNT_ID)
    assert shared is not None
    assert [
        row.action for row in shared.s3 if row.principal_arn == USER_ARN
    ] == ["s3:ListBucket"]
    assert con.execute(
        """
        SELECT count(*)
        FROM aws.s3_permission_candidates
        WHERE principal_arn = ?
          AND resource_arn IN (?, ?)
        """,
        [USER_ARN, BUCKET_ARN, OBJECT_ARN],
    ).fetchone() == (0,)

    assert {
        edge.kind
        for edge in account_permission_edges(ACCOUNT_ID, lookup)
        if edge.start.value == USER_ARN
    } >= {ek.CAN_LIST_BUCKET, ek.CAN_GET_OBJECT}
    assert con.execute(
        """SELECT action
        FROM aws.s3_object_permission_requests
        WHERE principal_arn = ?
          AND bucket_arn = ?""",
        [USER_ARN, BUCKET_ARN],
    ).fetchall() == [("s3:GetObject",)]


def test_s3_resource_tag_identity_conditions_use_exceptional_path() -> None:
    con = _setup_connection()
    _insert_s3_bucket(con, acl={})
    con.execute(
        "ALTER TABLE aws.s3_buckets ADD COLUMN tags_known BOOLEAN DEFAULT FALSE"
    )
    con.execute(
        "UPDATE aws.s3_buckets SET tags = json(?), tags_known = TRUE WHERE arn = ?",
        [_json([{"Key": "Owner", "Value": "alice"}]), BUCKET_ARN],
    )
    con.execute(
        """
        INSERT INTO aws.inline_policies VALUES
            ('User', 'alice', 'AIDAALICE', ?, 'S3ResourceTag', json(?), ?)
        """,
        [
            USER_ARN,
            _json(
                {
                    "Version": "2012-10-17",
                    "Statement": {
                        "Effect": "Allow",
                        "Action": "s3:GetObject",
                        "Resource": OBJECT_ARN,
                        "Condition": {
                            "StringEquals": {
                                "aws:ResourceTag/Owner": "alice",
                            }
                        },
                    },
                }
            ),
            ACCOUNT_ID,
        ],
    )

    transforms(con)

    assert not _table_exists(con, "s3_identity_fast_permissions")
    assert con.execute(
        """
        SELECT count(*)
        FROM aws.s3_permission_candidates
        WHERE principal_arn = ?
          AND action = 's3:GetObject'
          AND resource_arn = ?
        """,
        [USER_ARN, OBJECT_ARN],
    ).fetchone() == (0,)
    assert con.execute(
        """
        SELECT action
        FROM aws.s3_object_permission_requests
        WHERE principal_arn = ?
          AND bucket_arn = ?
        """,
        [USER_ARN, BUCKET_ARN],
    ).fetchall() == [("s3:GetObject",)]
    assert [
        permission.action
        for permission in _s3_object_permissions(con, OBJECT_ARN)
    ] == ["s3:GetObject"]


def test_lambda_resource_policy_string_is_materialized() -> None:
    con = _setup_connection()
    policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Principal": {"Service": "events.amazonaws.com"},
            "Action": "lambda:InvokeFunction",
            "Resource": LAMBDA_ARN,
        },
    }
    con.execute(
        """
        INSERT INTO aws.resource_policies VALUES
            (?, 'lambda:function', json(?))
        """,
        [LAMBDA_ARN, _json(policy)],
    )

    transforms(con)

    assert con.execute(
        """
        SELECT statement_json ->> '$.Action'
        FROM aws.resource_policy_statements
        WHERE resource_type = 'lambda:function'
        """
    ).fetchone() == ("lambda:InvokeFunction",)


def test_conversion_tables_survive_reopening_without_preprocessing_staging(
    tmp_path: Path,
) -> None:
    database = tmp_path / "lookup.duckdb"
    con = _setup_connection(str(database))
    con.execute(
        """
        CREATE TABLE action_patterns (legacy BOOLEAN);
        CREATE TABLE boundary_action_patterns (legacy BOOLEAN);
        """
    )
    con.execute(
        """
        INSERT INTO aws.inline_policies VALUES
            ('User', 'alice', 'AIDAALICE', ?, 'ListBucket', json(?), ?)
        """,
        [
            USER_ARN,
            _json(
                {
                    "Statement": {
                        "Effect": "Allow",
                        "Action": "s3:ListBucket",
                        "Resource": BUCKET_ARN,
                    }
                }
            ),
            ACCOUNT_ID,
        ],
    )
    transforms(con)
    con.close()

    reopened = duckdb.connect(str(database), read_only=True)
    shared = AWSLookup(reopened).account_permission_rows(ACCOUNT_ID)
    assert shared is not None
    assert [row.action for row in shared.s3] == ["s3:ListBucket"]
    assert reopened.execute(
        """
        SELECT table_name
        FROM information_schema.tables
        WHERE table_name IN (
            'constraint_candidate_keys',
            'boundary_statement_resolutions',
            'scp_statement_resolutions',
            'rcp_statement_resolutions',
            'final_permission_triples',
            'principal_permission_edges_unordered',
            'action_patterns',
            'not_action_patterns',
            'resource_patterns',
            'not_resource_patterns',
            'boundary_action_patterns',
            'boundary_not_action_patterns',
            'boundary_resource_patterns',
            'boundary_not_resource_patterns',
            'organization_action_patterns',
            'organization_not_action_patterns',
            'organization_resource_patterns',
            'organization_not_resource_patterns'
        )
        """
    ).fetchall() == []
    reopened.close()


@pytest.mark.parametrize("entity_type", ["User", "Group", "Role"])
@pytest.mark.parametrize(
    "case",
    ["allow", "deny", "wrong_resource", "true", "false", "unknown", "boundary", "scp"],
)
def test_inline_ssm_read_authorization_to_traversable_edge(entity_type, case):
    """Exercise support tables, native evaluation and emitted edge properties together."""
    with _setup_connection() as con:
        principal = USER_ARN
        entity_arn = GROUP_ARN if entity_type == "Group" else USER_ARN
        if entity_type == "Role":
            principal = entity_arn = TRUSTED_ROLE_ARN
            con.execute(
                "INSERT INTO aws.roles VALUES (?, ?, now(), 'trusted', 'AROATRUSTED', json(?), 'r1', 'l1', json('[]'))",
                [principal, ACCOUNT_ID, _json({"Statement": []})],
            )
        statement = {
            "Effect": "Allow",
            "Action": "ssm:Get*",
            "Resource": f"arn:aws:ssm:us-east-1:{ACCOUNT_ID}:parameter/*",
        }
        if case == "wrong_resource":
            statement["Resource"] += "/missing"
        if case in {"true", "false", "unknown"}:
            statement["Condition"] = {
                "StringEquals": {
                    "aws:PrincipalAccount"
                    if case != "unknown"
                    else "aws:SourceVpce": ACCOUNT_ID
                    if case == "true"
                    else "unresolved-or-wrong",
                }
            }
        statements = [statement]
        if case == "deny":
            statements.append(
                {
                    "Effect": "Deny",
                    "Action": "ssm:GetParameter",
                    "Resource": PARAMETER_ARN,
                }
            )
        con.execute(
            "INSERT INTO aws.inline_policies VALUES (?, 'reader', 'reader-id', ?, 'Read', json(?), ?)",
            [entity_type, entity_arn, _json({"Statement": statements}), ACCOUNT_ID],
        )
        con.execute(
            "INSERT INTO aws.ssm_parameters VALUES (?, 'us-east-1', json(?), json('[]'))",
            [
                ACCOUNT_ID,
                _json({"Name": "/foo", "ARN": PARAMETER_ARN, "Type": "String"}),
            ],
        )
        if case == "boundary":
            boundary = f"arn:aws:iam::{ACCOUNT_ID}:policy/NoReads"
            con.execute(
                "INSERT INTO aws.permission_boundaries VALUES (?, ?)",
                [principal, boundary],
            )
            con.execute(
                "INSERT INTO aws.policies VALUES (?, ?, now(), 'NoReads', json(?), 'p1', 'l1')",
                [
                    boundary,
                    ACCOUNT_ID,
                    _json(
                        {
                            "Statement": {
                                "Effect": "Allow",
                                "Action": "ssm:PutParameter",
                                "Resource": "*",
                            }
                        }
                    ),
                ],
            )
        if case == "scp":
            con.execute(
                "INSERT INTO aws.organizations VALUES (?, json(?))",
                [
                    MANAGEMENT_ACCOUNT_ID,
                    _json(
                        {"Id": "o-test", "ManagementAccountId": MANAGEMENT_ACCOUNT_ID}
                    ),
                ],
            )
            con.execute(
                "INSERT INTO aws.organization_relationships VALUES ('o-test', 'r-test', 'ROOT', ?, 'ACCOUNT')",
                [ACCOUNT_ID],
            )
            con.execute(
                "INSERT INTO aws.service_control_policies VALUES (?, 'p-deny', 'NoReads', json(?), json(?))",
                [
                    MANAGEMENT_ACCOUNT_ID,
                    _json(
                        {
                            "Statement": {
                                "Effect": "Deny",
                                "Action": "ssm:GetParameter",
                                "Resource": "*",
                            }
                        }
                    ),
                    _json([{"TargetId": ACCOUNT_ID, "Type": "ACCOUNT"}]),
                ],
            )
        transforms(con)
        edges = [
            edge
            for edge in account_permission_edges(ACCOUNT_ID, AWSLookup(con))
            if edge.start.value == principal
            and edge.end.value == PARAMETER_ARN
            and edge.kind in {"AWS_CanGetParameter", "AWS_CanGetSSMParameter"}
        ]
        if case in {"deny", "wrong_resource", "false", "boundary", "scp"}:
            assert edges == []
        else:
            (edge,) = edges
            assert edge.kind == "AWS_CanGetSSMParameter"
            assert edge.properties.is_traversable
            assert edge.properties.has_conditions == (case == "unknown")
            assert bool(edge.properties.conditions) == (case == "unknown")


@pytest.mark.parametrize("identifier", ["arn", "id", "alias", "alias_arn"])
@pytest.mark.parametrize(
    "authorization",
    [
        "allowed",
        "updating",
        "no_decrypt",
        "key_deny",
        "disabled",
        "via_service_false",
        "combined_unknown",
    ],
)
def test_secure_parameter_native_authorization_and_key_resolution(
    identifier, authorization
):
    with _setup_connection() as con:
        key_id = DIRECT_KEY_ARN.rsplit("/", 1)[-1]
        alias = "alias/parameters"
        alias_arn = f"arn:aws:kms:us-east-1:{ACCOUNT_ID}:{alias}"
        identifiers = {
            "arn": DIRECT_KEY_ARN,
            "id": key_id,
            "alias": alias,
            "alias_arn": alias_arn,
        }
        key_statement = {
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT_ID}:root"},
            "Action": "kms:*",
            "Resource": "*",
        }
        key_statements = [key_statement]
        if authorization == "key_deny":
            key_statements.append(
                {
                    "Effect": "Deny",
                    "Principal": {"AWS": USER_ARN},
                    "Action": "kms:Decrypt",
                    "Resource": "*",
                }
            )
        _insert_kms_key(con, DIRECT_KEY_ARN, policy={"Statement": key_statements})
        con.execute(
            "UPDATE aws.kms_keys SET key_metadata=json(?), aliases=json(?)",
            [
                _json(
                    {
                        "Arn": DIRECT_KEY_ARN,
                        "KeyManager": "CUSTOMER",
                        "KeyId": key_id,
                        "KeyState": "Disabled"
                        if authorization == "disabled"
                        else "Updating"
                        if authorization == "updating"
                        else "Enabled",
                    }
                ),
                _json([{"AliasName": alias, "AliasArn": alias_arn}]),
            ],
        )
        con.execute(
            "INSERT INTO aws.ssm_parameters VALUES (?, 'us-east-1', json(?), json('[]'))",
            [
                ACCOUNT_ID,
                _json(
                    {
                        "Name": "/foo",
                        "ARN": PARAMETER_ARN,
                        "Type": "SecureString",
                        "KeyId": identifiers[identifier],
                    }
                ),
            ],
        )
        read = {
            "Effect": "Allow",
            "Action": "ssm:GetParameter",
            "Resource": PARAMETER_ARN,
        }
        decrypt = {
            "Effect": "Allow",
            "Action": "kms:Decrypt",
            "Resource": DIRECT_KEY_ARN,
            "Condition": {
                "StringEquals": {
                    "kms:ViaService": "ec2.us-east-1.amazonaws.com"
                    if authorization == "via_service_false"
                    else "ssm.us-east-1.amazonaws.com",
                    "kms:CallerAccount": ACCOUNT_ID,
                }
            },
        }
        if authorization == "combined_unknown":
            read["Condition"] = {"StringEquals": {"aws:SourceVpce": "vpce-read"}}
            decrypt["Condition"]["StringEquals"]["aws:SourceVpce"] = "vpce-decrypt"
        statements = [read] if authorization == "no_decrypt" else [read, decrypt]
        con.execute(
            "INSERT INTO aws.inline_policies VALUES ('User', 'alice', 'AIDAALICE', ?, 'ReadSecret', json(?), ?)",
            [USER_ARN, _json({"Statement": statements}), ACCOUNT_ID],
        )
        transforms(con)
        all_edges = list(account_permission_edges(ACCOUNT_ID, AWSLookup(con)))
        # A grant restricted to SSM forwarding must not become direct KMS access.
        assert not any(
            edge.kind == "AWS_CanDecryptKMSKey" and edge.start.value == USER_ARN
            for edge in all_edges
        )
        edges = [
            edge
            for edge in all_edges
            if edge.kind == "AWS_CanGetSSMParameter" and edge.start.value == USER_ARN
        ]
        if authorization not in {"allowed", "updating", "combined_unknown"}:
            assert edges == []
        else:
            (edge,) = edges
            assert edge.properties.is_traversable and edge.properties.composed
            components = json.loads(edge.properties.composite_components)
            assert {
                (c["action"], c["source_arn"], c["target_arn"]) for c in components
            } == {
                ("ssm:GetParameter", USER_ARN, PARAMETER_ARN),
                ("kms:Decrypt", USER_ARN, DIRECT_KEY_ARN),
            }
            assert edge.properties.has_conditions == (
                authorization == "combined_unknown"
            )
            if authorization == "combined_unknown":
                assert (
                    "vpce-read" in edge.properties.conditions
                    and "vpce-decrypt" in edge.properties.conditions
                )


@pytest.mark.parametrize("identifier", ["alias", "alias_arn", "arn", "id"])
@pytest.mark.parametrize(
    "restriction",
    [
        "none",
        "plain_string",
        "plain_list",
        "deny",
        "key_resource_deny",
        "false_condition",
        "true_condition",
        "unknown_condition",
        "other_resource",
        "other_action",
        "not_action",
        "disabled",
        "updating",
        "boundary_deny",
        "scp_deny",
        "PendingDeletion",
        "PendingReplicaDeletion",
        "PendingImport",
        "Unavailable",
        "Creating",
    ],
)
@pytest.mark.parametrize("entity_type", ["User", "Role"])
def test_default_ssm_key_native_decrypt_restrictions(
    identifier: str, restriction: str, entity_type: str
) -> None:
    """The default key grants access without an IAM Allow, subject to effective denies."""
    principal = USER_ARN if entity_type == "User" else TRUSTED_ROLE_ARN
    key_id = "11111111-2222-3333-4444-555555555555"
    key_arn = f"arn:aws:kms:us-east-1:{ACCOUNT_ID}:key/{key_id}"
    alias = "alias/aws/ssm"
    alias_arn = f"arn:aws:kms:us-east-1:{ACCOUNT_ID}:{alias}"
    key_policy = {
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": "*"},
                "Action": "kms:Decrypt",
                "Resource": "*",
                "Condition": {
                    "StringEquals": {
                        "kms:ViaService": "ssm.us-east-1.amazonaws.com",
                        "kms:CallerAccount": ACCOUNT_ID,
                    }
                },
            }
        ]
    }
    read = {"Effect": "Allow", "Action": "ssm:GetParameter", "Resource": PARAMETER_ARN}
    deny = {"Effect": "Deny", "Action": "kms:Decrypt", "Resource": "*"}
    if restriction == "key_resource_deny":
        deny["Resource"] = key_arn
    elif restriction in {"false_condition", "true_condition"}:
        deny["Condition"] = {
            "StringEquals": {
                "kms:ViaService": "ec2.us-east-1.amazonaws.com"
                if restriction == "false_condition"
                else "ssm.us-east-1.amazonaws.com"
            }
        }
    elif restriction == "unknown_condition":
        deny["Condition"] = {"StringEquals": {"aws:SourceVpce": "vpce-blocked"}}
    elif restriction == "other_resource":
        deny["Resource"] = DIRECT_KEY_ARN
    elif restriction == "other_action":
        deny["Action"] = "kms:Encrypt"
    elif restriction == "not_action":
        deny.pop("Action")
        deny["NotAction"] = ["ssm:GetParameter", "kms:Decrypt"]
    statements = [read]
    if restriction not in {
        "none",
        "disabled",
        "updating",
        "boundary_deny",
        "scp_deny",
        "PendingDeletion",
        "PendingReplicaDeletion",
        "PendingImport",
        "Unavailable",
        "Creating",
    }:
        statements.append(deny)
    with _setup_connection() as con:
        if entity_type == "Role":
            con.execute(
                "INSERT INTO aws.roles VALUES (?, ?, now(), 'trusted', 'AROATRUSTED', json(?), 'r1', 'l1', json('[]'))",
                [principal, ACCOUNT_ID, _json({"Statement": []})],
            )
        if restriction == "boundary_deny":
            _insert_permission_boundary(
                con,
                principal,
                {
                    "Statement": [
                        {"Effect": "Allow", "Action": "*", "Resource": "*"},
                        deny,
                    ]
                },
            )
        if restriction == "scp_deny":
            con.execute(
                "INSERT INTO aws.organizations VALUES (?, json(?))",
                [
                    MANAGEMENT_ACCOUNT_ID,
                    _json(
                        {"Id": "o-test", "ManagementAccountId": MANAGEMENT_ACCOUNT_ID}
                    ),
                ],
            )
            con.execute(
                "INSERT INTO aws.organization_relationships VALUES ('o-test', 'r-test', 'ROOT', ?, 'ACCOUNT')",
                [ACCOUNT_ID],
            )
            con.execute(
                "INSERT INTO aws.service_control_policies VALUES (?, 'p-deny', 'NoDecrypt', json(?), json(?))",
                [
                    MANAGEMENT_ACCOUNT_ID,
                    _json(
                        {
                            "Statement": [
                                {"Effect": "Allow", "Action": "*", "Resource": "*"},
                                deny,
                            ]
                        }
                    ),
                    _json([{"TargetId": ACCOUNT_ID, "Type": "ACCOUNT"}]),
                ],
            )
        _insert_kms_key(con, key_arn, policy=key_policy, key_manager="AWS")
        con.execute(
            "UPDATE aws.kms_keys SET key_metadata=json(?), aliases=json(?) WHERE arn=?",
            [
                _json(
                    {
                        "Arn": key_arn,
                        "KeyId": key_id,
                        "KeyManager": "AWS",
                        "KeyState": "Disabled"
                        if restriction == "disabled"
                        else "Updating"
                        if restriction == "updating"
                        else restriction
                        if restriction
                        in {
                            "PendingDeletion",
                            "PendingReplicaDeletion",
                            "PendingImport",
                            "Unavailable",
                            "Creating",
                        }
                        else "Enabled",
                    }
                ),
                _json(
                    [{"AliasName": alias, "AliasArn": alias_arn, "TargetKeyId": key_id}]
                ),
                key_arn,
            ],
        )
        con.execute(
            "INSERT INTO aws.inline_policies VALUES (?, 'reader', 'reader-id', ?, 'Read', json(?), ?)",
            [entity_type, principal, _json({"Statement": statements}), ACCOUNT_ID],
        )
        con.execute(
            "INSERT INTO aws.ssm_parameters VALUES (?, 'us-east-1', json(?), json('[]'))",
            [
                ACCOUNT_ID,
                _json(
                    {
                        "Name": "/foo",
                        "ARN": PARAMETER_ARN,
                        "Type": "String"
                        if restriction == "plain_string"
                        else "StringList"
                        if restriction == "plain_list"
                        else "SecureString",
                        "KeyId": {
                            "alias": alias,
                            "alias_arn": alias_arn,
                            "arn": key_arn,
                            "id": key_id,
                        }[identifier],
                    }
                ),
            ],
        )
        transforms(con)
        edges = list(account_permission_edges(ACCOUNT_ID, AWSLookup(con)))
        assert not any(
            e.start.value == principal and e.kind == "AWS_CanDecryptKMSKey"
            for e in edges
        )
        reads = [
            e
            for e in edges
            if e.start.value == principal and e.kind == "AWS_CanGetSSMParameter"
        ]
        if restriction in {
            "deny",
            "key_resource_deny",
            "true_condition",
            "disabled",
            "boundary_deny",
            "scp_deny",
            "PendingDeletion",
            "PendingReplicaDeletion",
            "PendingImport",
            "Unavailable",
            "Creating",
        }:
            assert not reads, (
                "effective decryption restriction must suppress usable plaintext access"
            )
        else:
            (edge,) = reads
            assert edge.end.value == PARAMETER_ARN and edge.properties.is_traversable
            assert edge.properties.composed == (
                restriction not in {"plain_string", "plain_list"}
            )
            components = json.loads(edge.properties.composite_components or "[]")
            if restriction in {"plain_string", "plain_list"}:
                assert components == []
            else:
                assert {(c["action"], c["target_arn"]) for c in components} == {
                    ("ssm:GetParameter", PARAMETER_ARN),
                    ("kms:Decrypt", key_arn),
                }
            assert edge.properties.has_conditions == (
                restriction == "unknown_condition"
            )
            if restriction == "unknown_condition":
                assert "vpce-blocked" in edge.properties.conditions
                assert "Deny" in edge.properties.conditions


@pytest.mark.parametrize("manager", ["AWS", "CUSTOMER"])
@pytest.mark.parametrize(
    "identifier",
    ["alias", "alias_arn", "id", "arn", "foreign_alias_arn", "foreign_arn"],
)
@pytest.mark.parametrize(
    "authorization",
    ["allow", "deny_local", "deny_remote", "missing_local", "mismatched_alias"],
)
def test_secure_parameter_regional_key_identity(manager, identifier, authorization):
    """Native authorization must use the parameter's regional key, never an alias twin."""
    alias = "alias/aws/ssm" if manager == "AWS" else "alias/parameters"
    east = f"arn:aws:kms:us-east-1:{ACCOUNT_ID}:key/east"
    west = f"arn:aws:kms:us-west-2:{ACCOUNT_ID}:key/east"
    identifiers = {
        "alias": alias,
        "alias_arn": f"arn:aws:kms:us-east-1:{ACCOUNT_ID}:{alias}",
        "id": "east",
        "arn": east,
        "foreign_alias_arn": f"arn:aws:kms:us-west-2:{ACCOUNT_ID}:{alias}",
        "foreign_arn": west,
    }
    with _setup_connection() as con:
        for arn in [west] if authorization == "missing_local" else [east, west]:
            region = arn.split(":")[3]
            statement = {
                "Effect": "Allow",
                "Principal": {
                    "AWS": "*"
                    if manager == "AWS"
                    else f"arn:aws:iam::{ACCOUNT_ID}:root"
                },
                "Action": "kms:Decrypt",
                "Resource": "*",
                "Condition": {
                    "StringEquals": {
                        "kms:ViaService": f"ssm.{region}.amazonaws.com",
                        "kms:CallerAccount": ACCOUNT_ID,
                    }
                },
            }
            _insert_kms_key(
                con, arn, policy={"Statement": [statement]}, key_manager=manager
            )
            con.execute(
                "UPDATE aws.resources_with_identities SET region=? WHERE arn=?",
                [region, arn],
            )
            con.execute(
                "UPDATE aws.kms_keys SET region=?, key_metadata=json(?), aliases=json(?) WHERE arn=?",
                [
                    region,
                    _json(
                        {
                            "Arn": arn,
                            "KeyId": arn.split("/")[-1],
                            "KeyManager": manager,
                            "KeyState": "Enabled",
                        }
                    ),
                    _json(
                        [
                            {
                                "AliasName": alias,
                                "AliasArn": f"arn:aws:kms:{'us-west-2' if authorization == 'mismatched_alias' else region}:{ACCOUNT_ID}:{alias}",
                            }
                        ]
                    ),
                    arn,
                ],
            )
        statements = [
            {"Effect": "Allow", "Action": "ssm:GetParameter", "Resource": PARAMETER_ARN}
        ]
        if manager == "CUSTOMER":
            statements.append(
                {"Effect": "Allow", "Action": "kms:Decrypt", "Resource": [east, west]}
            )
        if authorization in {"deny_local", "deny_remote"}:
            statements.append(
                {
                    "Effect": "Deny",
                    "Action": "kms:Decrypt",
                    "Resource": east if authorization == "deny_local" else west,
                }
            )
        con.execute(
            "INSERT INTO aws.inline_policies VALUES ('User', 'alice', 'AIDAALICE', ?, 'Read', json(?), ?)",
            [USER_ARN, _json({"Statement": statements}), ACCOUNT_ID],
        )
        con.execute(
            "INSERT INTO aws.ssm_parameters VALUES (?, 'us-east-1', json(?), json('[]'))",
            [
                ACCOUNT_ID,
                _json(
                    {
                        "Name": "/foo",
                        "ARN": PARAMETER_ARN,
                        "Type": "SecureString",
                        "KeyId": identifiers[identifier],
                    }
                ),
            ],
        )
        transforms(con)
        reads = [
            edge
            for edge in account_permission_edges(ACCOUNT_ID, AWSLookup(con))
            if edge.kind == "AWS_CanGetSSMParameter" and edge.start.value == USER_ARN
        ]
        if (
            authorization in {"deny_local", "missing_local"}
            or (
                authorization == "mismatched_alias"
                and identifier in {"alias", "alias_arn"}
            )
        ) or identifier.startswith("foreign_"):
            assert not reads, "remote key authorization cannot satisfy local decryption"
        else:
            (edge,) = reads
            assert edge.properties.is_traversable and edge.properties.composed
            components = json.loads(edge.properties.composite_components)
            assert {(c["action"], c["target_arn"]) for c in components} == {
                ("ssm:GetParameter", PARAMETER_ARN),
                ("kms:Decrypt", east),
            }


def test_s3_object_batches_preserve_interleaved_policy_grants() -> None:
    con = _setup_connection()
    _insert_s3_bucket(con, acl={})
    con.execute("""INSERT INTO aws.users (arn, account_id, user_name, user_id, group_list)
        SELECT 'arn:aws:iam::123456789012:user/p' || lpad(i::VARCHAR, 3, '0'),
               '123456789012', 'p' || i::VARCHAR, 'AIDA' || i::VARCHAR, '[]'::JSON
        FROM range(70) t(i)""")
    con.execute("""INSERT INTO aws.inline_policies
        SELECT 'User', user_name, user_id, arn, 'objects',
               '{"Statement":{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::example-bucket/*"}}'::JSON,
               account_id FROM aws.users WHERE user_name LIKE 'p%'""")
    con.execute("""INSERT INTO aws.resource_policies VALUES
        ('arn:aws:s3:::example-bucket', 's3:bucket',
         '{"Statement":{"Effect":"Allow","Principal":"*","Action":["s3:GetObject","s3:DeleteObject"],"Resource":"arn:aws:s3:::example-bucket/*"}}'::JSON)""")
    transforms(con)
    permissions = _s3_object_permissions(con, OBJECT_ARN)
    principals = {p.principal_arn for p in permissions}
    assert all(
        f"arn:aws:iam::{ACCOUNT_ID}:user/p{i:03d}" in principals for i in range(70)
    )
    assert {p.action for p in permissions} == {"s3:GetObject", "s3:DeleteObject"}

def test_kms_source_evidence_survives_request_chunk_remapping() -> None:
    from openhound_aws.permissions.native_evaluation import (
        evaluate_native_account_batches,
    )

    con = _setup_connection()
    _insert_kms_key(
        con,
        GRANTED_KEY_ARN,
        grants=[
            {
                "GrantId": f"g{i}",
                "GranteePrincipal": USER_ARN,
                "Operations": ["Decrypt"],
                "Constraints": {"EncryptionContextEquals": {"tenant": f"tenant-{i}"}},
            }
            for i in range(3)
        ],
    )
    transforms(con)
    batches = AWSLookup(con).iter_native_conversion_batches_for_account(
        ACCOUNT_ID, batch_size=1
    )
    rows = evaluate_native_account_batches(ACCOUNT_ID, batches).kms
    assert len(rows) == 1
    evidence = ConditionEvidence.from_json(rows[0][7])
    assert len(evidence.any_of) == 3
    assert {
        alternative.statement_id
        for path in evidence.any_of
        for scope in path.all_of
        for alternative in scope.alternatives
    } == {"g0", "g1", "g2"}
    for i in range(3):
        assert f"tenant-{i}" in evidence.to_json()
    con.close()


def _inventory_array_probe(tmp_path: Path, inventory: str, size: int) -> None:
    import json
    import resource

    tmp_path.mkdir(parents=True, exist_ok=True)
    con = _setup_connection(str(tmp_path / "inventory.db"))
    con.execute("SET memory_limit = '128MB'; SET threads = 1")
    if inventory == "organization_targets":
        con.execute(
            "INSERT INTO aws.organizations VALUES (?, json(?))",
            [ACCOUNT_ID, _json({"Id": "o-example"})],
        )
        con.execute(
            "INSERT INTO aws.service_control_policies VALUES (?, 'p-example', 'example', json('{}'), json(?))",
            [
                ACCOUNT_ID,
                _json(
                    [{"TargetId": f"{i:012d}", "Type": "ACCOUNT"} for i in range(size)]
                ),
            ],
        )
    else:
        con.execute(
            "INSERT INTO aws.roles VALUES (?, ?, now(), 'application', 'AROAAPPLICATION', json('{\"Statement\": []}'), 'r1', 'l1', json(?))",
            [
                f"arn:aws:iam::{ACCOUNT_ID}:role/application",
                ACCOUNT_ID,
                _json(
                    [
                        {"Arn": f"arn:aws:iam::{ACCOUNT_ID}:instance-profile/p{i}"}
                        for i in range(size)
                    ]
                ),
            ],
        )
    transforms(con)
    table = (
        "organization_policy_attachments"
        if inventory == "organization_targets"
        else "instance_profile_roles"
    )
    assert con.execute(f"SELECT count(*) FROM aws.{table}").fetchone() == (size,)
    con.close()
    print(
        json.dumps({"peak_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss}),
        flush=True,
    )


@pytest.mark.parametrize("inventory", ["organization_targets", "instance_profiles"])
@pytest.mark.memory_pressure
def test_large_inventory_arrays_complete_under_memory_budget(
    tmp_path: Path, inventory: str
) -> None:
    import json
    import os
    import subprocess
    import sys

    peaks = []
    for size in (250, 500):
        run = subprocess.run(
            [
                sys.executable,
                "-c",
                "import sys; from pathlib import Path; from test_policy_eval_transforms import _inventory_array_probe; _inventory_array_probe(Path(sys.argv[1]), sys.argv[2], int(sys.argv[3]))",
                str(tmp_path / str(size)),
                inventory,
                str(size),
            ],
            env=dict(os.environ, PYTHONPATH=str(Path(__file__).parent)),
            capture_output=True,
            text=True,
            check=False,
            timeout=20,
        )
        assert run.returncode == 0, run.stdout[-5000:] + run.stderr[-5000:]
        result = json.loads(run.stdout.splitlines()[-1])
        print(inventory, size, result, flush=True)
        peaks.append(result["peak_kib"])
    assert peaks[1] < peaks[0] * 1.6


@pytest.mark.parametrize("route", ["regular", "broad", "direct"])
def test_self_permission_routes_keep_evidence_but_never_graph_requests(route) -> None:
    con = _setup_connection()
    principal = TRUSTED_ROLE_ARN
    trust = {
        "Statement": {
            "Effect": "Allow",
            "Action": "sts:AssumeRole",
            "Principal": {
                "AWS": [principal, USER_ARN] if route == "direct" else USER_ARN
            },
        }
    }
    con.execute(
        "INSERT INTO aws.roles VALUES (?, ?, now(), 'trusted', 'AROATRUSTED', json(?), 'r1', 'l1', json('[]'))",
        [principal, ACCOUNT_ID, _json(trust)],
    )
    con.execute(
        "INSERT INTO aws.resources_with_identities VALUES (?, ?, 'global', 'iam:role', 'iam')",
        [principal, ACCOUNT_ID],
    )
    con.execute(
        "INSERT INTO aws.resource_policies VALUES (?, 'iam:role', json(?))",
        [principal, _json(trust)],
    )
    if route != "direct":
        policy = {
            "Statement": {
                "Effect": "Allow",
                "Action": "iam:PutRolePolicy",
                "Resource": "*" if route == "broad" else principal,
            }
        }
        con.execute(
            "INSERT INTO aws.inline_policies VALUES ('Role', 'trusted', 'AROATRUSTED', ?, 'SelfPolicy', json(?), ?)",
            [principal, _json(policy), ACCOUNT_ID],
        )
    transforms(con)
    rows = AWSLookup(con).account_permission_rows(ACCOUNT_ID)
    primary = list(rows.all)
    assert any(row[0] == USER_ARN and row[3] == principal for row in primary)
    assert not any(row[0] == row[3] for row in primary)
    if route != "direct":
        assert any(
            row[0] == row[3] == principal and row[2] == "iam:PutRolePolicy"
            for row in rows.principal
        )
        projected = list(
            account_principal_permission_edges(
                AccountProjectionContext(ACCOUNT_ID, AWSLookup(con)), rows.principal
            )
        )
        assert any(
            edge.kind == ek.CAN_UPDATE_SELF_POLICY
            and edge.start.value == principal
            and edge.end.value == f"arn:aws:iam::{ACCOUNT_ID}:root"
            for edge in projected
        )
    # Check the SQL handoff before native evaluation or any output guard runs.
    assert (
        con.execute(
            "SELECT count(*) FROM aws.native_conversion_requests WHERE consumer = 'primary' AND output_arn = ?",
            [principal],
        ).fetchone()[0]
        > 0
    )
    for account, partition, programs in con.execute(
        "SELECT account_id, principal_partition_id, principal_programs FROM aws.native_conversion_account_headers"
    ).fetchall():
        for principal_id, program in enumerate(programs):
            arn = json.loads(program)["principal_arn"]
            assert (
                con.execute(
                    "SELECT count(*) FROM aws.native_conversion_requests WHERE account_id = ? AND principal_partition_id = ? AND principal_id = ? AND consumer = 'primary' AND output_arn = ?",
                    [account, partition, principal_id, arn],
                ).fetchone()[0]
                == 0
            )
