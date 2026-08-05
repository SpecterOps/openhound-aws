import json

import duckdb
import pytest

from openhound_aws.lookup import AWSLookup
from openhound_aws.kinds import edges as ek
from openhound_aws.models.lambda_function import LambdaFunction
from openhound_aws.permissions.base import Permissions
from openhound_aws.permissions.dispatcher import (
    account_eks_permission_edges,
    account_final_permission_edges,
    account_principal_permission_edges,
)
from openhound_aws.permissions.evidence import ConditionEvidence
from openhound_aws.permissions.s3_permissions import (
    S3_OBJECT_PERMISSION_ACTIONS,
    S3Permissions,
)
from openhound_aws.permissions.types import (
    ProvisionalPermission,
    S3PermissionCandidateRow,
)
from openhound_aws.statements import EvaluationContext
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


def _permissions_for(
    con: duckdb.DuckDBPyConnection, principal_arn: str, resource_arn: str
) -> list[str]:
    result = con.execute(
        """
        SELECT list(action ORDER BY action)
        FROM aws.final_permission_triples
        WHERE principal_arn = ? AND resource_arn = ?
        GROUP BY principal_arn, resource_arn
        """,
        [principal_arn, resource_arn],
    ).fetchone()
    if result is None:
        return []
    return result[0]


def _eks_access_entry_arn(cluster_arn: str) -> str:
    return (
        cluster_arn.replace(":cluster/", ":access-entry/")
        + "/type/principal-id/entry-id"
    )


def _setup_connection() -> duckdb.DuckDBPyConnection:
    con = duckdb.connect()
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
    edges = list(account_principal_permission_edges(ACCOUNT_ID, AWSLookup(con)))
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


def test_standalone_account_does_not_require_optional_constraint_tables() -> None:
    con = _setup_connection()
    con.execute(
        """DROP TABLE aws.organization_relationships;
        DROP TABLE aws.organizations;
        DROP TABLE aws.service_control_policies;
        DROP TABLE aws.resource_control_policies;
        DROP TABLE aws.permission_boundaries;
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
            (?, ?, 'us-east-1', 'eks:cluster', 'eks')
        """,
        [
            cluster_a,
            ACCOUNT_ID,
            cluster_b,
            ACCOUNT_ID,
            cluster_c,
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
                        "Principal": "*",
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
                    ],
                }
            ),
            ACCOUNT_ID,
        ],
    )

    transforms(con)

    permission_rows = con.execute(
        """
        SELECT action, resource_arn, resource_type
        FROM aws.principal_evaluation_permissions
        WHERE principal_arn = ?
          AND starts_with(action, 'eks:')
        ORDER BY action, resource_arn
        """,
        [USER_ARN],
    ).fetchall()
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

    edges = list(account_eks_permission_edges(ACCOUNT_ID, AWSLookup(con)))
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
        for edge in account_final_permission_edges(ACCOUNT_ID, lookup)
        if edge.start.value == USER_ARN
        if edge.end.value == LAMBDA_ARN
    ]
    return resource_edges + account_edges


def test_conversion_emits_exact_resource_policy_grant_without_provisional_row() -> None:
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

    assert AWSLookup(con).permissions_for_resource(LAMBDA_ARN) == []
    assert _lambda_permission_edge_kinds(con) == [ek.CAN_INVOKE_LAMBDA_FUNCTION]


def test_conversion_resource_policy_deny_suppresses_provisional_permission() -> None:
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

    permissions = tuple(
        ProvisionalPermission.from_lookup_row(row)
        for row in AWSLookup(con).permissions_for_resource(LAMBDA_ARN)
    )
    assert [permission.action for permission in permissions] == [
        "lambda:InvokeFunction"
    ]
    assert _lambda_permission_edge_kinds(con) == []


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


def test_direct_resource_grants_are_materialized_once_at_request_grain() -> None:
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

    assert con.execute(
        """
        SELECT count(*)
        FROM direct_grant_requests
        WHERE principal_arn = ?
          AND resource_arn = ?
        """,
        [USER_ARN, LAMBDA_ARN],
    ).fetchone() == (1,)
    assert con.execute(
        """
        SELECT count(*)
        FROM direct_resource_policy_request_sources sources
        JOIN direct_grant_requests requests USING (request_id)
        WHERE requests.principal_arn = ?
          AND requests.resource_arn = ?
        """,
        [USER_ARN, LAMBDA_ARN],
    ).fetchone() == (2,)
    assert con.execute(
        """
        SELECT effect, count(*)
        FROM direct_resource_policy_matches
        WHERE principal_arn = ?
          AND resource_arn = ?
        GROUP BY effect
        """,
        [USER_ARN, LAMBDA_ARN],
    ).fetchall() == [("Allow", 2)]
    assert con.execute(
        """
        SELECT action, authorization_source, conditions
        FROM aws.direct_grant_permissions
        WHERE principal_arn = ?
          AND resource_arn = ?
        """,
        [USER_ARN, LAMBDA_ARN],
    ).fetchall() == [("lambda:InvokeFunction", "resource_policy_exact", "")]
    assert _lambda_permission_edge_kinds(con) == [ek.CAN_INVOKE_LAMBDA_FUNCTION]


def test_direct_resource_grants_apply_identity_deny_in_duckdb() -> None:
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

    assert con.execute(
        """
        SELECT count(*)
        FROM aws.direct_grant_permissions
        WHERE principal_arn = ?
          AND resource_arn = ?
        """,
        [USER_ARN, LAMBDA_ARN],
    ).fetchone() == (0,)
    assert _lambda_permission_edge_kinds(con) == []


def test_direct_resource_grants_apply_resource_policy_deny_in_duckdb() -> None:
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

    assert con.execute(
        """
        SELECT count(*)
        FROM aws.direct_grant_permissions
        WHERE principal_arn = ?
          AND resource_arn = ?
        """,
        [USER_ARN, LAMBDA_ARN],
    ).fetchone() == (0,)
    assert con.execute(
        """
        SELECT effect, count(*)
        FROM direct_resource_policy_resolutions
        WHERE principal_arn = ?
          AND resource_arn = ?
        GROUP BY effect
        ORDER BY effect
        """,
        [USER_ARN, LAMBDA_ARN],
    ).fetchall() == [("Allow", 1), ("Deny", 1)]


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

    assert con.execute(
        """
        SELECT count(*)
        FROM direct_resource_policy_request_sources sources
        JOIN direct_grant_requests requests USING (request_id)
        WHERE requests.principal_arn = ?
          AND requests.resource_arn = ?
        """,
        [USER_ARN, LAMBDA_ARN],
    ).fetchone() == (1,)
    assert con.execute(
        """
        SELECT count(*)
        FROM direct_resource_policy_resolutions
        WHERE principal_arn = ?
          AND resource_arn = ?
          AND effect = 'Deny'
        """,
        [USER_ARN, LAMBDA_ARN],
    ).fetchone() == (1,)
    assert con.execute(
        """
        SELECT count(*)
        FROM aws.direct_grant_permissions
        WHERE principal_arn = ?
          AND resource_arn = ?
        """,
        [USER_ARN, LAMBDA_ARN],
    ).fetchone() == (0,)


def test_direct_resource_policy_evaluation_does_not_reexpand_source_allows() -> None:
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
    assert con.execute(
        """
        SELECT count(*)
        FROM direct_grant_requests
        WHERE action = 'lambda:InvokeFunction'
          AND resource_arn = ?
        """,
        [LAMBDA_ARN],
    ).fetchone() == (65,)
    assert con.execute(
        """
        SELECT count(*)
        FROM direct_resource_policy_request_sources sources
        JOIN direct_grant_requests requests USING (request_id)
        WHERE requests.principal_arn = ?
          AND requests.action = 'lambda:InvokeFunction'
          AND requests.resource_arn = ?
        """,
        [USER_ARN, LAMBDA_ARN],
    ).fetchone() == (1,)
    assert con.execute(
        """
        SELECT count(*)
        FROM direct_resource_policy_deny_statements
        WHERE policy_resource_arn = ?
        """,
        [LAMBDA_ARN],
    ).fetchone() == (1,)
    assert con.execute(
        """
        SELECT count(*)
        FROM direct_resource_policy_deny_candidate_pairs
        WHERE action = 'lambda:InvokeFunction'
          AND evaluation_arn = ?
        """,
        [LAMBDA_ARN],
    ).fetchone() == (1,)
    assert con.execute(
        """
        SELECT effect, count(*)
        FROM direct_resource_policy_matches
        WHERE principal_arn = ?
          AND action = 'lambda:InvokeFunction'
          AND resource_arn = ?
        GROUP BY effect
        ORDER BY effect
        """,
        [USER_ARN, LAMBDA_ARN],
    ).fetchall() == [("Allow", 1), ("Deny", 1)]


def test_direct_resource_policy_conditions_are_reused_across_actions() -> None:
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

    assert con.execute(
        """
        SELECT count(*)
        FROM direct_resource_policy_matches
        WHERE principal_arn = ?
          AND resource_arn = ?
          AND condition IS NOT NULL
        """,
        [USER_ARN, DIRECT_KEY_ARN],
    ).fetchone() == (2,)
    assert con.execute(
        """
        SELECT count(*)
        FROM direct_resource_policy_condition_contexts
        WHERE principal_arn = ?
          AND resource_arn = ?
        """,
        [USER_ARN, DIRECT_KEY_ARN],
    ).fetchone() == (1,)
    assert con.execute(
        """
        SELECT count(*)
        FROM direct_resource_policy_condition_resolutions
        WHERE principal_arn = ?
          AND resource_arn = ?
        """,
        [USER_ARN, DIRECT_KEY_ARN],
    ).fetchone() == (1,)
    assert con.execute(
        """
        SELECT action, conditions != ''
        FROM aws.direct_grant_permissions
        WHERE principal_arn = ?
          AND resource_arn = ?
        ORDER BY action
        """,
        [USER_ARN, DIRECT_KEY_ARN],
    ).fetchall() == [
        ("kms:Decrypt", True),
        ("kms:Encrypt", True),
    ]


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
        SELECT count(DISTINCT resource_arn)
        FROM direct_resource_policy_matches
        WHERE principal_arn = ?
          AND statement_id = ?
          AND condition IS NOT NULL
        """,
        [USER_ARN, f"{BUCKET_ARN}:0"],
    ).fetchone() == (1,)
    assert con.execute(
        """
        SELECT count(*)
        FROM direct_resource_policy_condition_contexts
        WHERE principal_arn = ?
          AND statement_id = ?
          AND resource_arn = ?
        """,
        [USER_ARN, f"{BUCKET_ARN}:0", BUCKET_ARN],
    ).fetchone() == (1,)
    assert con.execute(
        """
        SELECT count(*)
        FROM direct_resource_policy_condition_resolutions
        WHERE principal_arn = ?
          AND statement_id = ?
          AND resource_arn = ?
        """,
        [USER_ARN, f"{BUCKET_ARN}:0", BUCKET_ARN],
    ).fetchone() == (1,)
    assert con.execute(
        """
        SELECT resource_arn, resource_type, conditions != ''
        FROM aws.direct_grant_permissions
        WHERE principal_arn = ?
          AND action = 's3:GetObject'
        ORDER BY resource_arn, resource_type
        """,
        [USER_ARN],
    ).fetchall() == [(BUCKET_ARN, "s3:bucket", True)]
    assert con.execute(
        """
        SELECT count(*)
        FROM policy_resources
        WHERE resource_type = 's3:object'
          AND evaluation_action IS NULL
        """
    ).fetchone() == (0,)


def test_direct_identity_denies_are_materialized_once_per_authorization_key() -> None:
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

    assert con.execute(
        """
        SELECT count(*)
        FROM direct_grant_requests
        WHERE principal_arn = ?
          AND resource_arn = ?
        """,
        [USER_ARN, LAMBDA_ARN],
    ).fetchone() == (2,)
    assert con.execute(
        """
        SELECT count(*)
        FROM direct_identity_deny_resolutions
        WHERE principal_arn = ?
          AND resource_arn = ?
        """,
        [USER_ARN, LAMBDA_ARN],
    ).fetchone() == (1,)
    assert con.execute(
        """
        SELECT
            has_identity_path,
            has_direct_require_allow_path,
            has_direct_deny_only_path
        FROM constraint_candidate_keys
        WHERE principal_arn = ?
          AND resource_arn = ?
        """,
        [USER_ARN, LAMBDA_ARN],
    ).fetchone() == (False, False, True)
    conditions = con.execute(
        """
        SELECT conditions
        FROM aws.direct_grant_permissions
        WHERE principal_arn = ?
          AND resource_arn = ?
        """,
        [USER_ARN, LAMBDA_ARN],
    ).fetchall()
    assert len(conditions) == 2
    assert all(json.loads(row[0])[0]["alternatives"] for row in conditions)


def test_constraint_keys_merge_identity_and_direct_authorization_paths() -> None:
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

    assert con.execute(
        """
        SELECT
            count(*),
            bool_and(has_identity_path),
            bool_and(NOT has_direct_require_allow_path),
            bool_and(has_direct_deny_only_path)
        FROM constraint_candidate_keys
        WHERE principal_arn = ?
          AND action = 'lambda:InvokeFunction'
          AND resource_arn = ?
        """,
        [USER_ARN, LAMBDA_ARN],
    ).fetchone() == (1, True, True, True)


def test_boundary_effective_keys_prune_paths_independently() -> None:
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

    key = [USER_ARN, "lambda:InvokeFunction", LAMBDA_ARN]
    assert con.execute(
        """
        SELECT
            has_identity_path,
            has_direct_require_allow_path,
            has_direct_deny_only_path
        FROM constraint_candidate_keys
        WHERE principal_arn = ?
          AND action = ?
          AND resource_arn = ?
        """,
        key,
    ).fetchone() == (True, False, True)
    for relation in ("boundary_effective_candidates", "rcp_effective_candidates"):
        assert con.execute(
            f"""
            SELECT
                has_identity_path,
                has_direct_require_allow_path,
                has_direct_deny_only_path
            FROM {relation}
            WHERE principal_arn = ?
              AND action = ?
              AND resource_arn = ?
            """,
            key,
        ).fetchone() == (False, False, True)
    assert con.execute(
        """
        SELECT count(*)
        FROM aws.final_permission_triples
        WHERE principal_arn = ?
          AND action = ?
          AND resource_arn = ?
        """,
        key,
    ).fetchone() == (0,)
    assert con.execute(
        """
        SELECT count(*)
        FROM aws.direct_grant_permissions
        WHERE principal_arn = ?
          AND action = ?
          AND resource_arn = ?
        """,
        key,
    ).fetchone() == (1,)


def test_direct_role_trust_and_kms_grants_use_materialized_ceilings() -> None:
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

    rows = con.execute(
        """
        SELECT action, resource_arn, authorization_source, conditions
        FROM aws.direct_grant_permissions
        WHERE principal_arn = ?
        ORDER BY action
        """,
        [USER_ARN],
    ).fetchall()
    assert [(row[0], row[1], row[2]) for row in rows] == [
        ("kms:Decrypt", GRANTED_KEY_ARN, "kms_grant"),
        ("sts:AssumeRole", trusted_role_arn, "resource_policy_exact"),
    ]
    assert json.loads(rows[0][3])[0]["evaluation_type"] == "kms_grant"


def test_direct_role_grant_requires_a_boundary_allow_in_duckdb() -> None:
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

    assert con.execute(
        """
        SELECT count(*)
        FROM aws.direct_grant_permissions
        WHERE principal_arn = ?
          AND resource_arn = ?
        """,
        [role_arn, LAMBDA_ARN],
    ).fetchone() == (0,)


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

    assert _permissions_for(con, USER_ARN, username_bucket_arn) == ["s3:ListBucket"]


def test_direct_role_grant_preserves_unknown_boundary_evidence() -> None:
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

    conditions = con.execute(
        """
        SELECT conditions
        FROM aws.direct_grant_permissions
        WHERE principal_arn = ?
          AND resource_arn = ?
        """,
        [role_arn, LAMBDA_ARN],
    ).fetchone()[0]
    assert json.loads(conditions)[0]["evaluation_type"] == "permissions_boundary"


def test_direct_user_grant_uses_deny_only_boundary_behavior() -> None:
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

        assert con.execute(
            """
            SELECT count(*)
            FROM aws.direct_grant_permissions
            WHERE principal_arn = ?
              AND resource_arn = ?
            """,
            [USER_ARN, LAMBDA_ARN],
        ).fetchone() == (expected_count,)


def test_direct_grant_expands_wildcard_and_not_principal_selectors() -> None:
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

        assert con.execute(
            """
            SELECT count(*)
            FROM aws.direct_grant_permissions
            WHERE principal_arn = ?
              AND resource_arn = ?
            """,
            [USER_ARN, LAMBDA_ARN],
        ).fetchone() == (expected_count,)


def test_account_and_cross_account_principals_remain_delegation() -> None:
    principal_cases = (
        f"arn:aws:iam::{ACCOUNT_ID}:root",
        OTHER_USER_ARN,
    )

    for principal_arn in principal_cases:
        con = _setup_connection()
        if principal_arn == OTHER_USER_ARN:
            _insert_other_account_user(con)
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
                            "Principal": {"AWS": principal_arn},
                            "Action": "lambda:InvokeFunction",
                            "Resource": LAMBDA_ARN,
                        }
                    }
                ),
            ],
        )

        transforms(con)

        assert con.execute(
            """
            SELECT count(*)
            FROM aws.direct_grant_permissions
            WHERE resource_arn = ?
            """,
            [LAMBDA_ARN],
        ).fetchone() == (0,)


def test_service_linked_role_direct_grant_bypasses_control_policies() -> None:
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

    assert con.execute(
        """
        SELECT count(*)
        FROM aws.direct_grant_permissions
        WHERE principal_arn = ?
          AND resource_arn = ?
        """,
        [SERVICE_LINKED_ROLE_ARN, LAMBDA_ARN],
    ).fetchone() == (1,)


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

        assert con.execute(
            """
            SELECT count(*)
            FROM aws.direct_grant_permissions
            WHERE principal_arn = ?
              AND resource_arn = ?
            """,
            [USER_ARN, LAMBDA_ARN],
        ).fetchone() == (0,)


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

    for policy_table, matches_table in (
        ("service_control_policies", "scp_statement_matches"),
        ("resource_control_policies", "rcp_statement_matches"),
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
        assert con.execute(f"SELECT count(*) FROM {matches_table}").fetchone() == (0,)
        assert con.execute(
            """
            SELECT
                has_unconditional_universal_allow,
                has_deny_statements,
                requires_statement_evaluation
            FROM organization_policy_scope_metadata
            """
        ).fetchone() == (True, True, True)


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
    assert con.execute(
        """
        SELECT
            policy_eval_type,
            has_unconditional_universal_allow,
            requires_statement_evaluation
        FROM organization_policy_scope_metadata
        ORDER BY policy_eval_type
        """
    ).fetchall() == [
        ("rcp", False, True),
        ("scp", False, True),
    ]
    assert con.execute("SELECT count(*) FROM scp_statement_matches").fetchone() == (1,)
    assert con.execute("SELECT count(*) FROM rcp_statement_matches").fetchone() == (1,)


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
    assert con.execute(
        """
        SELECT
            required_scope_count,
            nonbaseline_scope_count,
            neutral_scope_count
        FROM organization_policy_scope_requirements
        WHERE policy_eval_type = 'scp'
        """
    ).fetchone() == (2, 1, 1)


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

    actions = {
        row[0]
        for row in con.execute(
            """
            SELECT action
            FROM aws.identity_statement_matches
            WHERE principal_arn = ?
              AND resource_arn = ?
            """,
            [USER_ARN, PARAMETER_ARN],
        ).fetchall()
    }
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

    assert con.execute(
        """
        SELECT resource_arn
        FROM aws.identity_statement_matches
        WHERE principal_arn = ?
          AND action = 'ssm:GetParameter'
        ORDER BY resource_arn
        """,
        [USER_ARN],
    ).fetchall() == [(third_parameter,)]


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

    assert con.execute(
        """
        SELECT count(*)
        FROM aws.identity_statement_matches
        WHERE principal_arn = ?
          AND action = 's3:ListBucket'
          AND resource_arn = ?
        """,
        [USER_ARN, BUCKET_ARN],
    ).fetchone() == (1,)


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
    assert con.execute(
        """
        SELECT list(action ORDER BY action), list(resource_arn ORDER BY resource_arn)
        FROM aws.final_permission_triples
        WHERE principal_arn = ?
        GROUP BY principal_arn
        """,
        [USER_ARN],
    ).fetchone() == (["s3:ListBucket"], [BUCKET_ARN])
    assert con.execute(
        """
        SELECT list(action ORDER BY action), list(resource_arn ORDER BY resource_arn)
        FROM aws.principal_permission_edges
        WHERE principal_arn = ?
        GROUP BY principal_arn
        """,
        [USER_ARN],
    ).fetchone() == (["s3:ListBucket"], [BUCKET_ARN])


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

    iam_resources = con.execute(
        """
        SELECT resource_arn
        FROM aws.identity_statement_matches
        WHERE principal_arn = ?
          AND action = 'iam:CreateAccessKey'
        ORDER BY resource_arn
        """,
        [USER_ARN],
    ).fetchall()
    assert iam_resources == [(f"arn:aws:iam::{ACCOUNT_ID}:user/*",), (USER_ARN,)]
    assert con.execute(
        """
        SELECT resource_arn
        FROM aws.final_permission_triples
        WHERE principal_arn = ?
          AND action = 'iam:CreateAccessKey'
        ORDER BY resource_arn
        """,
        [USER_ARN],
    ).fetchall() == [(f"arn:aws:iam::{ACCOUNT_ID}:user/*",), (USER_ARN,)]
    assert con.execute(
        """
        SELECT DISTINCT resource_has_policy
        FROM aws.final_permission_triples
        WHERE principal_arn = ?
          AND action = 'iam:CreateAccessKey'
        """,
        [USER_ARN],
    ).fetchall() == [(False,)]
    assert con.execute(
        """
        SELECT resource_arn, resource_type
        FROM aws.principal_permission_edges
        WHERE principal_arn = ?
          AND action = 'iam:CreateUser'
        ORDER BY resource_type
        """,
        [USER_ARN],
    ).fetchall() == [
        (f"arn:aws:iam::{ACCOUNT_ID}:root", "aws:account"),
        (f"arn:aws:iam::{ACCOUNT_ID}:user/*", "iam:user"),
    ]
    assert con.execute(
        """
        SELECT count(*)
        FROM rcp_effective_candidates
        WHERE principal_arn = ?
          AND action = 's3:GetObject'
          AND resource_arn = ?
        """,
        [USER_ARN, OTHER_OBJECT_ARN],
    ).fetchone() == (0,)
    assert con.execute(
        """
        SELECT count(*)
        FROM aws.final_permission_triples
        WHERE principal_arn = ?
          AND action = 's3:GetObject'
          AND resource_arn = ?
        """,
        [USER_ARN, OTHER_OBJECT_ARN],
    ).fetchone() == (0,)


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
        "sts:AssumeRole",
    ]
    assert con.execute(
        """
        SELECT resource_arn, resource_type
        FROM aws.principal_permission_edges
        WHERE principal_arn = ?
          AND action = 'iam:CreateRole'
        ORDER BY resource_type
        """,
        [USER_ARN],
    ).fetchall() == [
        (f"arn:aws:iam::{ACCOUNT_ID}:root", "aws:account"),
        (wildcard_role_arn, "iam:role"),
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
    assert con.execute(
        """
        SELECT count(*)
        FROM aws.final_permission_triples
        WHERE principal_arn = ?
          AND resource_arn = ?
        """,
        [USER_ARN, OTHER_OBJECT_ARN],
    ).fetchone() == (0,)

    permissions = tuple(
        S3Permissions(
            OTHER_OBJECT_ARN,
            OTHER_ACCOUNT_ID,
            "s3:object",
            AWSLookup(con),
        )._evaluate_permissions()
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
        for permission in S3Permissions(
            OTHER_OBJECT_ARN,
            OTHER_ACCOUNT_ID,
            "s3:object",
            AWSLookup(con),
        )._evaluate_permissions()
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

    assert con.execute(
        """
        SELECT action, resource_arn, resource_type
        FROM s3_cross_account_identity_matches
        WHERE principal_arn = ?
          AND resource_arn = ?
        ORDER BY action
        """,
        [USER_ARN, f"{OTHER_BUCKET_ARN}/*"],
    ).fetchall() == [
        (action, f"{OTHER_BUCKET_ARN}/*", "s3:bucket") for action in actions
    ]
    assert con.execute(
        """
        SELECT DISTINCT action, resource_arn, resource_type
        FROM aws.principal_permission_edges
        WHERE principal_arn = ?
          AND resource_arn = ?
        ORDER BY action
        """,
        [USER_ARN, OTHER_BUCKET_ARN],
    ).fetchall() == [(action, OTHER_BUCKET_ARN, "s3:bucket") for action in actions]
    assert con.execute(
        """
        SELECT action, evaluation_arn, resource_arn, resource_type
        FROM aws.s3_permission_candidates
        WHERE principal_arn = ?
          AND authorization_source = 'identity'
          AND action IN (SELECT unnest(?::VARCHAR[]))
        ORDER BY action
        """,
        [USER_ARN, actions],
    ).fetchall() == [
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

    assert con.execute(
        """
        SELECT count(*)
        FROM universal_resource_selector_matches matches
        JOIN aws.policy_statements statements
          ON statements.statement_id = matches.statement_id
        WHERE statements.principal_arn = ?
          AND matches.action = 's3:GetObject'
          AND matches.resource_arn = ?
        """,
        [USER_ARN, OTHER_OBJECT_ARN],
    ).fetchone() == (0,)
    assert (
        con.execute(
            """
        SELECT action, resource_arn
        FROM s3_cross_account_identity_matches
        WHERE principal_arn = ?
          AND resource_arn = ?
        """,
            [USER_ARN, OTHER_OBJECT_ARN],
        ).fetchall()
        == []
    )
    assert con.execute(
        """
        SELECT count(*)
        FROM aws.final_permission_triples
        WHERE principal_arn = ?
          AND resource_arn = ?
        """,
        [USER_ARN, OTHER_OBJECT_ARN],
    ).fetchone() == (0,)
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
        for permission in S3Permissions(
            OTHER_OBJECT_ARN,
            OTHER_ACCOUNT_ID,
            "s3:object",
            AWSLookup(con),
        )._evaluate_permissions()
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

    assert con.execute(
        """
        SELECT count(*)
        FROM aws.final_permission_triples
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


@resource_model_evaluation
def test_s3_bucket_policy_can_grant_same_account_bucket_action() -> None:
    con = _setup_connection()
    resource_policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Principal": {"AWS": USER_ARN},
            "Action": "s3:ListBucket",
            "Resource": BUCKET_ARN,
        },
    }
    con.execute(
        "INSERT INTO aws.resource_policies VALUES (?, 's3:bucket', json(?))",
        [BUCKET_ARN, _json(resource_policy)],
    )

    transforms(con)

    assert _permissions_for(con, USER_ARN, BUCKET_ARN) == ["s3:ListBucket"]


@resource_model_evaluation
def test_s3_bucket_policy_can_grant_same_account_object_action() -> None:
    con = _setup_connection()
    resource_policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Principal": {"AWS": USER_ARN},
            "Action": "s3:GetObject",
            "Resource": f"{BUCKET_ARN}/*",
        },
    }
    con.execute(
        "INSERT INTO aws.resource_policies VALUES (?, 's3:bucket', json(?))",
        [BUCKET_ARN, _json(resource_policy)],
    )

    transforms(con)

    assert _permissions_for(con, USER_ARN, OBJECT_ARN) == ["s3:GetObject"]


@resource_model_evaluation
def test_s3_bucket_policy_deny_overrides_direct_allow() -> None:
    con = _setup_connection()
    resource_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": "*",
                "Action": "s3:ListBucket",
                "Resource": BUCKET_ARN,
            },
            {
                "Effect": "Deny",
                "Principal": {"AWS": USER_ARN},
                "Action": "s3:ListBucket",
                "Resource": BUCKET_ARN,
            },
        ],
    }
    con.execute(
        "INSERT INTO aws.resource_policies VALUES (?, 's3:bucket', json(?))",
        [BUCKET_ARN, _json(resource_policy)],
    )

    transforms(con)

    assert _permissions_for(con, USER_ARN, BUCKET_ARN) == []


@resource_model_evaluation
def test_s3_direct_grant_requires_matching_object_selector() -> None:
    con = _setup_connection()
    resource_policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Principal": {"AWS": USER_ARN},
            "Action": "s3:GetObject",
            "Resource": f"{BUCKET_ARN}/other.txt",
        },
    }
    con.execute(
        "INSERT INTO aws.resource_policies VALUES (?, 's3:bucket', json(?))",
        [BUCKET_ARN, _json(resource_policy)],
    )

    transforms(con)

    assert _permissions_for(con, USER_ARN, OBJECT_ARN) == []


@resource_model_evaluation
def test_s3_direct_get_object_uses_its_parent_evaluation_target() -> None:
    con = _setup_connection()
    con.execute(
        "DELETE FROM aws.resources_with_identities WHERE arn = ?",
        [OBJECT_ARN],
    )
    resource_policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Principal": {"AWS": USER_ARN},
            "Action": "s3:GetObject",
            "Resource": f"{BUCKET_ARN}/*",
        },
    }
    con.execute(
        "INSERT INTO aws.resource_policies VALUES (?, 's3:bucket', json(?))",
        [BUCKET_ARN, _json(resource_policy)],
    )

    transforms(con)

    assert _permissions_for(con, USER_ARN, f"{BUCKET_ARN}/*") == ["s3:GetObject"]


@resource_model_evaluation
def test_s3_direct_put_object_uses_its_parent_evaluation_target() -> None:
    con = _setup_connection()
    resource_policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Principal": {"AWS": USER_ARN},
            "Action": "s3:PutObject",
            "Resource": f"{BUCKET_ARN}/*",
        },
    }
    con.execute(
        "INSERT INTO aws.resource_policies VALUES (?, 's3:bucket', json(?))",
        [BUCKET_ARN, _json(resource_policy)],
    )

    transforms(con)

    assert _permissions_for(con, USER_ARN, f"{BUCKET_ARN}/*") == ["s3:PutObject"]


@resource_model_evaluation
def test_cross_account_s3_bucket_policy_still_requires_identity_allow() -> None:
    con = _setup_connection()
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
    resource_policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Principal": {"AWS": USER_ARN},
            "Action": "s3:GetObject",
            "Resource": f"{OTHER_BUCKET_ARN}/*",
        },
    }
    con.execute(
        "INSERT INTO aws.resource_policies VALUES (?, 's3:bucket', json(?))",
        [OTHER_BUCKET_ARN, _json(resource_policy)],
    )

    transforms(con)

    assert _permissions_for(con, USER_ARN, OTHER_OBJECT_ARN) == []


@resource_model_evaluation
def test_lambda_resource_policy_can_grant_same_account_invoke() -> None:
    con = _setup_connection()
    resource_policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Principal": {"AWS": USER_ARN},
            "Action": "LaMbDa:invokeFunction",
            "Resource": LAMBDA_ARN,
        },
    }
    con.execute(
        """
        INSERT INTO aws.resource_policies VALUES
            (?, 'lambda:function', json(?))
        """,
        [LAMBDA_ARN, _json(resource_policy)],
    )

    transforms(con)

    assert _permissions_for(con, USER_ARN, LAMBDA_ARN) == ["lambda:InvokeFunction"]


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


@resource_model_evaluation
def test_lambda_account_principal_is_delegation_not_direct_grant() -> None:
    con = _setup_connection()
    resource_policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT_ID}:root"},
            "Action": "lambda:InvokeFunction",
            "Resource": LAMBDA_ARN,
        },
    }
    con.execute(
        "INSERT INTO aws.resource_policies VALUES (?, 'lambda:function', json(?))",
        [LAMBDA_ARN, _json(resource_policy)],
    )

    transforms(con)

    assert _permissions_for(con, USER_ARN, LAMBDA_ARN) == []


@resource_model_evaluation
def test_lambda_wildcard_grant_preserves_unresolved_condition() -> None:
    con = _setup_connection()
    resource_policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Principal": "*",
            "Action": "lambda:InvokeFunction",
            "Resource": LAMBDA_ARN,
            "Condition": {"IpAddress": {"aws:SourceIp": "192.0.2.0/24"}},
        },
    }
    con.execute(
        """
        INSERT INTO aws.resource_policies VALUES
            (?, 'lambda:function', json(?))
        """,
        [LAMBDA_ARN, _json(resource_policy)],
    )

    transforms(con)
    lookup = AWSLookup(con)

    permissions = tuple(
        ProvisionalPermission.from_lookup_row(row)
        for row in lookup.principal_permissions(USER_ARN)
    )
    assert len(permissions) == 1
    permission = permissions[0]
    assert (
        permission.resource_type,
        permission.resource_arn,
        permission.action,
    ) == (
        "lambda:function",
        LAMBDA_ARN,
        "lambda:InvokeFunction",
    )
    condition_evidence = permission.condition_evidence
    scope = condition_evidence.any_of[0].all_of[0]
    assert scope.evaluation_type == "resource"
    assert scope.alternatives[0].resolution == "unknown"


@resource_model_evaluation
def test_lambda_direct_grant_requires_its_source_condition() -> None:
    con = _setup_connection()
    resource_policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Principal": {"AWS": USER_ARN},
            "Action": "lambda:InvokeFunction",
            "Resource": LAMBDA_ARN,
            "Condition": {"StringEquals": {"aws:PrincipalArn": OTHER_USER_ARN}},
        },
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
        SELECT resource_has_conditions, resource_requires_allow
        FROM aws.semi_final_permission_triples
        WHERE principal_arn = ?
          AND action = 'lambda:InvokeFunction'
          AND resource_arn = ?
        """,
        [USER_ARN, LAMBDA_ARN],
    ).fetchone() == (True, True)
    assert con.execute(
        """
        SELECT count(*)
        FROM aws.principal_resource_policy_statements
        WHERE principal_arn = ?
          AND action = 'lambda:InvokeFunction'
          AND resource_arn = ?
        """,
        [USER_ARN, LAMBDA_ARN],
    ).fetchone() == (1,)


@resource_model_evaluation
def test_cross_account_lambda_resource_policy_still_requires_identity_allow() -> None:
    con = _setup_connection()
    other_lambda_arn = (
        f"arn:aws:lambda:us-east-1:{OTHER_ACCOUNT_ID}:function:cross-account"
    )
    resource_policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Principal": {"AWS": USER_ARN},
            "Action": "lambda:InvokeFunction",
            "Resource": other_lambda_arn,
        },
    }
    con.execute(
        """
        INSERT INTO aws.resources_with_identities VALUES
            (?, ?, 'us-east-1', 'lambda:function', 'lambda')
        """,
        [other_lambda_arn, OTHER_ACCOUNT_ID],
    )
    con.execute(
        """
        INSERT INTO aws.resource_policies VALUES
            (?, 'lambda:function', json(?))
        """,
        [other_lambda_arn, _json(resource_policy)],
    )

    transforms(con)

    assert _permissions_for(con, USER_ARN, other_lambda_arn) == []


@resource_model_evaluation
def test_explicit_identity_deny_suppresses_direct_lambda_grant() -> None:
    con = _setup_connection()
    deny_policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Deny",
            "Action": "lambda:InvokeFunction",
            "Resource": LAMBDA_ARN,
        },
    }
    resource_policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Principal": {"AWS": USER_ARN},
            "Action": "lambda:InvokeFunction",
            "Resource": LAMBDA_ARN,
        },
    }
    con.execute(
        """
        INSERT INTO aws.inline_policies VALUES
            ('User', 'alice', 'AIDAALICE', ?, 'DenyInvoke', json(?), ?)
        """,
        [USER_ARN, _json(deny_policy), ACCOUNT_ID],
    )
    con.execute(
        """
        INSERT INTO aws.resource_policies VALUES
            (?, 'lambda:function', json(?))
        """,
        [LAMBDA_ARN, _json(resource_policy)],
    )

    transforms(con)

    assert _permissions_for(con, USER_ARN, LAMBDA_ARN) == []


@resource_model_evaluation
def test_direct_user_grant_bypasses_boundary_implicit_deny() -> None:
    con = _setup_connection()
    _insert_permission_boundary(
        con,
        USER_ARN,
        {
            "Version": "2012-10-17",
            "Statement": {
                "Effect": "Allow",
                "Action": "s3:ListBucket",
                "Resource": "*",
            },
        },
    )
    resource_policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Principal": {"AWS": USER_ARN},
            "Action": "lambda:InvokeFunction",
            "Resource": LAMBDA_ARN,
        },
    }
    con.execute(
        "INSERT INTO aws.resource_policies VALUES (?, 'lambda:function', json(?))",
        [LAMBDA_ARN, _json(resource_policy)],
    )

    transforms(con)

    assert _permissions_for(con, USER_ARN, LAMBDA_ARN) == ["lambda:InvokeFunction"]


@resource_model_evaluation
def test_explicit_boundary_deny_suppresses_direct_user_grant() -> None:
    con = _setup_connection()
    _insert_permission_boundary(
        con,
        USER_ARN,
        {
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "*", "Resource": "*"},
                {
                    "Effect": "Deny",
                    "Action": "lambda:InvokeFunction",
                    "Resource": LAMBDA_ARN,
                },
            ],
        },
    )
    resource_policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Principal": {"AWS": USER_ARN},
            "Action": "lambda:InvokeFunction",
            "Resource": LAMBDA_ARN,
        },
    }
    con.execute(
        "INSERT INTO aws.resource_policies VALUES (?, 'lambda:function', json(?))",
        [LAMBDA_ARN, _json(resource_policy)],
    )

    transforms(con)

    assert _permissions_for(con, USER_ARN, LAMBDA_ARN) == []


@resource_model_evaluation
def test_direct_role_grant_requires_boundary_allow() -> None:
    role_arn = f"arn:aws:iam::{ACCOUNT_ID}:role/lambda-caller"
    resource_policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Principal": {"AWS": role_arn},
            "Action": "lambda:InvokeFunction",
            "Resource": LAMBDA_ARN,
        },
    }
    boundary_cases = (
        (
            {
                "Version": "2012-10-17",
                "Statement": {
                    "Effect": "Allow",
                    "Action": "s3:ListBucket",
                    "Resource": "*",
                },
            },
            [],
        ),
        (
            {
                "Version": "2012-10-17",
                "Statement": {
                    "Effect": "Allow",
                    "Action": "lambda:InvokeFunction",
                    "Resource": LAMBDA_ARN,
                },
            },
            ["lambda:InvokeFunction"],
        ),
    )

    for index, (boundary_policy, expected) in enumerate(boundary_cases):
        con = _setup_connection()
        con.execute(
            """
            INSERT INTO aws.roles VALUES
                (?, ?, now(), 'lambda-caller', 'AROALAMBDACALLER',
                 json(?), 'r1', 'l1', json('[]'))
            """,
            [
                role_arn,
                ACCOUNT_ID,
                _json({"Version": "2012-10-17", "Statement": []}),
            ],
        )
        _insert_permission_boundary(
            con,
            role_arn,
            boundary_policy,
            name=f"RoleBoundary{index}",
        )
        con.execute(
            "INSERT INTO aws.resource_policies VALUES (?, 'lambda:function', json(?))",
            [LAMBDA_ARN, _json(resource_policy)],
        )

        transforms(con)

        assert _permissions_for(con, role_arn, LAMBDA_ARN) == expected


@resource_model_evaluation
def test_direct_role_grant_preserves_unresolved_boundary_condition() -> None:
    con = _setup_connection()
    role_arn = f"arn:aws:iam::{ACCOUNT_ID}:role/conditional-lambda-caller"
    con.execute(
        """
        INSERT INTO aws.roles VALUES
            (?, ?, now(), 'conditional-lambda-caller', 'AROACONDITIONALLAMBDA',
             json(?), 'r1', 'l1', json('[]'))
        """,
        [
            role_arn,
            ACCOUNT_ID,
            _json({"Version": "2012-10-17", "Statement": []}),
        ],
    )
    _insert_permission_boundary(
        con,
        role_arn,
        {
            "Version": "2012-10-17",
            "Statement": {
                "Effect": "Allow",
                "Action": "lambda:InvokeFunction",
                "Resource": LAMBDA_ARN,
                "Condition": {"IpAddress": {"aws:SourceIp": "192.0.2.0/24"}},
            },
        },
        name="ConditionalRoleBoundary",
    )
    resource_policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Principal": {"AWS": role_arn},
            "Action": "lambda:InvokeFunction",
            "Resource": LAMBDA_ARN,
        },
    }
    con.execute(
        "INSERT INTO aws.resource_policies VALUES (?, 'lambda:function', json(?))",
        [LAMBDA_ARN, _json(resource_policy)],
    )

    transforms(con)
    permissions = tuple(
        ProvisionalPermission.from_lookup_row(row)
        for row in AWSLookup(con).principal_permissions(role_arn)
    )

    assert len(permissions) == 1
    scope = permissions[0].condition_evidence.any_of[0].all_of[0]
    assert scope.evaluation_type == "permissions_boundary"
    assert scope.alternatives[0].resolution == "unknown"


@resource_model_evaluation
def test_lambda_resource_policy_does_not_grant_unregistered_actions() -> None:
    con = _setup_connection()
    resource_policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Principal": {"AWS": USER_ARN},
            "Action": "lambda:UpdateFunctionCode",
            "Resource": LAMBDA_ARN,
        },
    }
    con.execute(
        """
        INSERT INTO aws.resource_policies VALUES
            (?, 'lambda:function', json(?))
        """,
        [LAMBDA_ARN, _json(resource_policy)],
    )

    transforms(con)

    assert _permissions_for(con, USER_ARN, LAMBDA_ARN) == []


@resource_model_evaluation
def test_organization_policies_constrain_direct_lambda_grants() -> None:
    resource_policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Principal": {"AWS": USER_ARN},
            "Action": "lambda:InvokeFunction",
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
            "INSERT INTO aws.resource_policies VALUES (?, 'lambda:function', json(?))",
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


@resource_model_evaluation
def test_assume_role_requires_identity_permission_and_role_trust() -> None:
    con = _setup_connection()
    identity_policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Action": "sts:AssumeRole",
            "Resource": f"arn:aws:iam::{ACCOUNT_ID}:role/*",
        },
    }
    trusted_policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Principal": {"AWS": USER_ARN},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"sts:ExternalId": "example"}},
        },
    }
    untrusted_policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Principal": {"AWS": OTHER_USER_ARN},
            "Action": "sts:AssumeRole",
        },
    }
    con.execute(
        """
        INSERT INTO aws.inline_policies VALUES
            ('User', 'alice', 'AIDAALICE', ?, 'AssumeRoles', json(?), ?)
        """,
        [USER_ARN, _json(identity_policy), ACCOUNT_ID],
    )
    con.execute(
        """
        INSERT INTO aws.roles VALUES
            (?, ?, now(), 'trusted', 'AROATRUSTED', json(?), 'r1', 'l1', json('[]')),
            (?, ?, now(), 'untrusted', 'AROAUNTRUSTED', json(?), 'r2', 'l1', json('[]'))
        """,
        [
            TRUSTED_ROLE_ARN,
            ACCOUNT_ID,
            _json(trusted_policy),
            UNTRUSTED_ROLE_ARN,
            ACCOUNT_ID,
            _json(untrusted_policy),
        ],
    )
    con.execute(
        """
        INSERT INTO aws.resources_with_identities VALUES
            (?, ?, 'global', 'iam:role', 'iam'),
            (?, ?, 'global', 'iam:role', 'iam')
        """,
        [
            TRUSTED_ROLE_ARN,
            ACCOUNT_ID,
            UNTRUSTED_ROLE_ARN,
            ACCOUNT_ID,
        ],
    )

    transforms(con)

    assert con.execute(
        """
        SELECT resource_arn
        FROM aws.final_permission_triples
        WHERE principal_arn = ?
          AND action = 'sts:AssumeRole'
        ORDER BY resource_arn
        """,
        [USER_ARN],
    ).fetchall() == [
        (f"arn:aws:iam::{ACCOUNT_ID}:role/*",),
        (TRUSTED_ROLE_ARN,),
    ]
    condition_metadata = con.execute(
        """
        SELECT conditions
        FROM aws.principal_permission_edges
        WHERE principal_arn = ?
          AND action = 'sts:AssumeRole'
          AND resource_arn = ?
        """,
        [USER_ARN, TRUSTED_ROLE_ARN],
    ).fetchone()[0]
    assert json.loads(condition_metadata)[0]["evaluation_type"] == "role_trust"


@resource_model_evaluation
def test_assume_role_resolves_static_iam_tag_conditions() -> None:
    con = _setup_connection()
    matching_principal_role = f"arn:aws:iam::{ACCOUNT_ID}:role/tag-match"
    mismatching_principal_role = f"arn:aws:iam::{ACCOUNT_ID}:role/tag-mismatch"
    matching_resource_role = f"arn:aws:iam::{ACCOUNT_ID}:role/resource-tag-match"
    mismatching_resource_role = f"arn:aws:iam::{ACCOUNT_ID}:role/resource-tag-mismatch"
    untagged_user_arn = f"arn:aws:iam::{ACCOUNT_ID}:user/no-team"
    vacuous_for_all_role = f"arn:aws:iam::{ACCOUNT_ID}:role/vacuous-for-all"
    empty_for_any_role = f"arn:aws:iam::{ACCOUNT_ID}:role/empty-for-any"
    principal_tag_condition = {
        "ForAllValues:StringEquals": {"aws:PrincipalTag/Team": "finance"}
    }
    variable_tag_condition = {
        "StringEquals": {"aws:PrincipalTag/Team": "${aws:ResourceTag/Team}"}
    }

    def trust_policy(condition: dict, principal_arn: str = USER_ARN) -> str:
        return _json(
            {
                "Version": "2012-10-17",
                "Statement": {
                    "Effect": "Allow",
                    "Principal": {"AWS": principal_arn},
                    "Action": "sts:AssumeRole",
                    "Condition": condition,
                },
            }
        )

    con.execute(
        """
        INSERT INTO aws.roles VALUES
            (?, ?, now(), 'tag-match', 'AROATAGMATCH', json(?),
             'r-tag-1', 'l1', json('[]')),
            (?, ?, now(), 'tag-mismatch', 'AROATAGMISMATCH', json(?),
             'r-tag-2', 'l1', json('[]')),
            (?, ?, now(), 'resource-tag-match', 'AROARESMATCH', json(?),
             'r-tag-3', 'l1', json('[]')),
            (?, ?, now(), 'resource-tag-mismatch', 'AROARESMISMATCH', json(?),
             'r-tag-4', 'l1', json('[]')),
            (?, ?, now(), 'vacuous-for-all', 'AROAVACUOUS', json(?),
             'r-tag-5', 'l1', json('[]')),
            (?, ?, now(), 'empty-for-any', 'AROAEMPTYANY', json(?),
             'r-tag-6', 'l1', json('[]'))
        """,
        [
            matching_principal_role,
            ACCOUNT_ID,
            trust_policy(principal_tag_condition),
            mismatching_principal_role,
            ACCOUNT_ID,
            trust_policy(
                {
                    "StringEquals": {
                        "aws:PrincipalTag/Team": "platform",
                    }
                }
            ),
            matching_resource_role,
            ACCOUNT_ID,
            trust_policy(variable_tag_condition),
            mismatching_resource_role,
            ACCOUNT_ID,
            trust_policy(variable_tag_condition),
            vacuous_for_all_role,
            ACCOUNT_ID,
            trust_policy(principal_tag_condition, untagged_user_arn),
            empty_for_any_role,
            ACCOUNT_ID,
            trust_policy(
                {"ForAnyValue:StringNotEquals": {"aws:PrincipalTag/Team": "platform"}},
                untagged_user_arn,
            ),
        ],
    )
    con.execute(
        """
        ALTER TABLE aws.users ADD COLUMN tags JSON;
        ALTER TABLE aws.roles ADD COLUMN tags JSON;
        """
    )
    con.execute(
        """
        UPDATE aws.users
        SET tags = json('[{"Key":"Team","Value":"finance"}]')
        WHERE arn = ?
        """,
        [USER_ARN],
    )
    con.execute(
        """
        INSERT INTO aws.users (
            arn,
            account_id,
            create_date,
            user_name,
            user_id,
            group_list,
            _dlt_id,
            _dlt_load_id,
            tags
        ) VALUES (?, ?, now(), 'no-team', 'AIDANOTEAM', json('[]'),
                  'u-no-team', 'l1', json('[]'))
        """,
        [untagged_user_arn, ACCOUNT_ID],
    )
    con.execute(
        """
        UPDATE aws.roles
        SET tags = CASE
            WHEN arn = ? THEN json('[{"Key":"Team","Value":"finance"}]')
            WHEN arn = ? THEN json('[{"Key":"Team","Value":"engineering"}]')
            ELSE json('[]')
        END
        """,
        [matching_resource_role, mismatching_resource_role],
    )
    con.executemany(
        """
        INSERT INTO aws.resources_with_identities VALUES
            (?, ?, 'global', 'iam:role', 'iam')
        """,
        [
            (matching_principal_role, ACCOUNT_ID),
            (mismatching_principal_role, ACCOUNT_ID),
            (matching_resource_role, ACCOUNT_ID),
            (mismatching_resource_role, ACCOUNT_ID),
            (vacuous_for_all_role, ACCOUNT_ID),
            (empty_for_any_role, ACCOUNT_ID),
        ],
    )

    transforms(con)

    assert con.execute(
        """
        SELECT resource_arn, resource_has_conditions, resource_requires_allow
        FROM aws.semi_final_permission_triples
        WHERE principal_arn = ?
          AND action = 'sts:AssumeRole'
        ORDER BY resource_arn
        """,
        [USER_ARN],
    ).fetchall() == [
        (matching_resource_role, True, True),
        (mismatching_resource_role, True, True),
        (matching_principal_role, True, True),
        (mismatching_principal_role, True, True),
    ]
    assert con.execute(
        """
        SELECT resource_arn, resource_has_conditions, resource_requires_allow
        FROM aws.semi_final_permission_triples
        WHERE principal_arn = ?
          AND action = 'sts:AssumeRole'
        ORDER BY resource_arn
        """,
        [untagged_user_arn],
    ).fetchall() == [
        (empty_for_any_role, True, True),
        (vacuous_for_all_role, True, True),
    ]


@resource_model_evaluation
def test_same_account_exact_trust_can_authorize_without_identity_policy() -> None:
    con = _setup_connection()
    trust_policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Principal": {"AWS": USER_ARN},
            "Action": "sts:AssumeRole",
        },
    }
    con.execute(
        """
        INSERT INTO aws.roles VALUES
            (?, ?, now(), 'trusted', 'AROATRUSTED', json(?), 'r1', 'l1', json('[]'))
        """,
        [TRUSTED_ROLE_ARN, ACCOUNT_ID, _json(trust_policy)],
    )
    con.execute(
        """
        INSERT INTO aws.resources_with_identities VALUES
            (?, ?, 'global', 'iam:role', 'iam')
        """,
        [TRUSTED_ROLE_ARN, ACCOUNT_ID],
    )

    transforms(con)

    assert _permissions_for(con, USER_ARN, TRUSTED_ROLE_ARN) == ["sts:AssumeRole"]


@resource_model_evaluation
def test_account_principal_trust_remains_identity_policy_delegation() -> None:
    con = _setup_connection()
    trust_policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT_ID}:root"},
            "Action": "sts:AssumeRole",
        },
    }
    con.execute(
        """
        INSERT INTO aws.roles VALUES
            (?, ?, now(), 'trusted', 'AROATRUSTED', json(?), 'r1', 'l1', json('[]'))
        """,
        [TRUSTED_ROLE_ARN, ACCOUNT_ID, _json(trust_policy)],
    )
    con.execute(
        """
        INSERT INTO aws.resources_with_identities VALUES
            (?, ?, 'global', 'iam:role', 'iam')
        """,
        [TRUSTED_ROLE_ARN, ACCOUNT_ID],
    )

    transforms(con)

    assert _permissions_for(con, USER_ARN, TRUSTED_ROLE_ARN) == []


@resource_model_evaluation
def test_conditional_wildcard_trust_is_not_expanded_without_request_context() -> None:
    con = _setup_connection()
    trust_policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Principal": {"AWS": "*"},
            "Action": "sts:AssumeRole",
            "Condition": {
                "ArnLike": {"aws:SourceArn": "arn:aws:iam::*:role/automation-*"}
            },
        },
    }
    con.execute(
        """
        INSERT INTO aws.roles VALUES
            (?, ?, now(), 'trusted', 'AROATRUSTED', json(?), 'r1', 'l1', json('[]'))
        """,
        [TRUSTED_ROLE_ARN, ACCOUNT_ID, _json(trust_policy)],
    )
    con.execute(
        """
        INSERT INTO aws.resources_with_identities VALUES
            (?, ?, 'global', 'iam:role', 'iam')
        """,
        [TRUSTED_ROLE_ARN, ACCOUNT_ID],
    )

    transforms(con)

    assert _permissions_for(con, USER_ARN, TRUSTED_ROLE_ARN) == []


@resource_model_evaluation
def test_cross_account_exact_trust_still_requires_identity_permission() -> None:
    con = _setup_connection()
    trust_policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Principal": {"AWS": USER_ARN},
            "Action": "sts:AssumeRole",
        },
    }
    con.execute(
        "INSERT INTO aws.accounts VALUES (?, ?)",
        [
            OTHER_ACCOUNT_ID,
            f"arn:aws:organizations::{OTHER_ACCOUNT_ID}:account/example/{OTHER_ACCOUNT_ID}",
        ],
    )
    con.execute(
        """
        INSERT INTO aws.roles VALUES
            (?, ?, now(), 'cross-account', 'AROACROSS', json(?), 'r1', 'l1', json('[]'))
        """,
        [CROSS_ACCOUNT_ROLE_ARN, OTHER_ACCOUNT_ID, _json(trust_policy)],
    )
    con.execute(
        """
        INSERT INTO aws.resources_with_identities VALUES
            (?, ?, 'global', 'iam:role', 'iam')
        """,
        [CROSS_ACCOUNT_ROLE_ARN, OTHER_ACCOUNT_ID],
    )

    transforms(con)

    assert _permissions_for(con, USER_ARN, CROSS_ACCOUNT_ROLE_ARN) == []


@resource_model_evaluation
def test_direct_role_trust_requires_boundary_allow() -> None:
    trust_policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Principal": {"AWS": USER_ARN},
            "Action": "sts:AssumeRole",
        },
    }
    boundary_cases = (
        (
            {
                "Version": "2012-10-17",
                "Statement": {
                    "Effect": "Allow",
                    "Action": "s3:ListBucket",
                    "Resource": "*",
                },
            },
            [],
        ),
        (
            {
                "Version": "2012-10-17",
                "Statement": {
                    "Effect": "Allow",
                    "Action": "sts:AssumeRole",
                    "Resource": TRUSTED_ROLE_ARN,
                },
            },
            ["sts:AssumeRole"],
        ),
    )

    for index, (boundary_policy, expected) in enumerate(boundary_cases):
        con = _setup_connection()
        _insert_permission_boundary(
            con,
            USER_ARN,
            boundary_policy,
            name=f"TrustBoundary{index}",
        )
        con.execute(
            """
            INSERT INTO aws.roles VALUES
                (?, ?, now(), 'trusted', 'AROATRUSTED', json(?), 'r1', 'l1', json('[]'))
            """,
            [TRUSTED_ROLE_ARN, ACCOUNT_ID, _json(trust_policy)],
        )
        con.execute(
            """
            INSERT INTO aws.resources_with_identities VALUES
                (?, ?, 'global', 'iam:role', 'iam')
            """,
            [TRUSTED_ROLE_ARN, ACCOUNT_ID],
        )

        transforms(con)

        assert _permissions_for(con, USER_ARN, TRUSTED_ROLE_ARN) == expected


@resource_model_evaluation
def test_assume_role_allows_cross_account_identity_and_trust_intersection() -> None:
    con = _setup_connection()
    identity_policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Action": "sts:AssumeRole",
            "Resource": CROSS_ACCOUNT_ROLE_ARN,
        },
    }
    trust_policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Principal": {"AWS": USER_ARN},
            "Action": "sts:AssumeRole",
        },
    }
    con.execute(
        "INSERT INTO aws.accounts VALUES (?, ?)",
        [
            OTHER_ACCOUNT_ID,
            f"arn:aws:organizations::{OTHER_ACCOUNT_ID}:account/example/{OTHER_ACCOUNT_ID}",
        ],
    )
    con.execute(
        """
        INSERT INTO aws.inline_policies VALUES
            ('User', 'alice', 'AIDAALICE', ?, 'CrossAccountRole', json(?), ?)
        """,
        [USER_ARN, _json(identity_policy), ACCOUNT_ID],
    )
    con.execute(
        """
        INSERT INTO aws.roles VALUES
            (?, ?, now(), 'cross-account', 'AROACROSS', json(?), 'r1', 'l1', json('[]'));
        """,
        [CROSS_ACCOUNT_ROLE_ARN, OTHER_ACCOUNT_ID, _json(trust_policy)],
    )
    con.execute(
        """
        INSERT INTO aws.resources_with_identities VALUES
            (?, ?, 'global', 'iam:role', 'iam')
        """,
        [CROSS_ACCOUNT_ROLE_ARN, OTHER_ACCOUNT_ID],
    )

    transforms(con)

    assert con.execute(
        """
        SELECT action, resource_arn
        FROM aws.principal_permission_edges
        WHERE principal_arn = ?
          AND action = 'sts:AssumeRole'
        """,
        [USER_ARN],
    ).fetchall() == [("sts:AssumeRole", CROSS_ACCOUNT_ROLE_ARN)]


@resource_model_evaluation
def test_kms_permissions_require_matching_key_policy_authorization() -> None:
    con = _setup_connection()
    identity_policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Action": "kms:Decrypt",
            "Resource": f"arn:aws:kms:us-east-1:{ACCOUNT_ID}:key/*",
        },
    }
    delegated_key_policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT_ID}:root"},
            "Action": "kms:*",
            "Resource": "*",
        },
    }
    direct_key_policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Principal": {"AWS": USER_ARN},
            "Action": "kms:Decrypt",
            "Resource": "*",
        },
    }
    blocked_key_policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Principal": {"AWS": OTHER_USER_ARN},
            "Action": "kms:Decrypt",
            "Resource": "*",
        },
    }
    con.execute(
        """
        INSERT INTO aws.inline_policies VALUES
            ('User', 'alice', 'AIDAALICE', ?, 'DecryptKeys', json(?), ?)
        """,
        [USER_ARN, _json(identity_policy), ACCOUNT_ID],
    )
    _insert_kms_key(con, DELEGATED_KEY_ARN, policy=delegated_key_policy)
    _insert_kms_key(con, DIRECT_KEY_ARN, policy=direct_key_policy)
    _insert_kms_key(con, BLOCKED_KEY_ARN, policy=blocked_key_policy)

    transforms(con)

    assert con.execute(
        """
        SELECT resource_arn
        FROM aws.final_permission_triples
        WHERE principal_arn = ?
          AND action = 'kms:Decrypt'
        ORDER BY resource_arn
        """,
        [USER_ARN],
    ).fetchall() == [(DELEGATED_KEY_ARN,), (DIRECT_KEY_ARN,)]
    assert con.execute(
        """
        SELECT count(*)
        FROM standard_effective_permissions
        WHERE resource_type = 'kms:key'
        """
    ).fetchone() == (0,)


@resource_model_evaluation
def test_aws_managed_keys_exclude_customer_managed_administrative_actions() -> None:
    con = _setup_connection()
    policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Principal": {"AWS": USER_ARN},
            "Action": "kms:*",
            "Resource": "*",
        },
    }
    _insert_kms_key(
        con,
        DIRECT_KEY_ARN,
        policy=policy,
        key_manager="AWS",
    )

    transforms(con)

    permissions = set(_permissions_for(con, USER_ARN, DIRECT_KEY_ARN))
    assert "kms:Decrypt" in permissions
    assert permissions.isdisjoint(
        {
            "kms:DisableKey",
            "kms:PutKeyPolicy",
            "kms:ScheduleKeyDeletion",
        }
    )


@resource_model_evaluation
def test_same_account_key_policy_can_authorize_without_identity_policy() -> None:
    con = _setup_connection()
    policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Principal": {"AWS": USER_ARN},
            "Action": "kms:Decrypt",
            "Resource": "*",
            "Condition": {"IpAddress": {"aws:SourceIp": "192.0.2.0/24"}},
        },
    }
    _insert_kms_key(con, DIRECT_KEY_ARN, policy=policy)

    transforms(con)

    assert _permissions_for(con, USER_ARN, DIRECT_KEY_ARN) == ["kms:Decrypt"]
    conditions = con.execute(
        """
        SELECT conditions
        FROM aws.principal_permission_edges
        WHERE principal_arn = ?
          AND action = 'kms:Decrypt'
          AND resource_arn = ?
        """,
        [USER_ARN, DIRECT_KEY_ARN],
    ).fetchone()[0]
    assert json.loads(conditions)[0]["evaluation_type"] == "resource"


@resource_model_evaluation
def test_direct_kms_user_grant_bypasses_boundary_implicit_deny() -> None:
    con = _setup_connection()
    policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Principal": {"AWS": USER_ARN},
            "Action": "kms:Decrypt",
            "Resource": "*",
        },
    }
    _insert_kms_key(con, DIRECT_KEY_ARN, policy=policy)
    _insert_permission_boundary(
        con,
        USER_ARN,
        {
            "Version": "2012-10-17",
            "Statement": {
                "Effect": "Allow",
                "Action": "s3:ListBucket",
                "Resource": "*",
            },
        },
        name="ImplicitKmsDeny",
    )

    transforms(con)

    assert _permissions_for(con, USER_ARN, DIRECT_KEY_ARN) == ["kms:Decrypt"]


@resource_model_evaluation
def test_explicit_boundary_deny_suppresses_direct_kms_user_grant() -> None:
    con = _setup_connection()
    policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Principal": {"AWS": USER_ARN},
            "Action": "kms:Decrypt",
            "Resource": "*",
        },
    }
    _insert_kms_key(con, DIRECT_KEY_ARN, policy=policy)
    _insert_permission_boundary(
        con,
        USER_ARN,
        {
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "*", "Resource": "*"},
                {
                    "Effect": "Deny",
                    "Action": "kms:Decrypt",
                    "Resource": DIRECT_KEY_ARN,
                },
            ],
        },
        name="ExplicitKmsDeny",
    )

    transforms(con)

    assert _permissions_for(con, USER_ARN, DIRECT_KEY_ARN) == []


@resource_model_evaluation
def test_direct_kms_role_grant_requires_boundary_allow() -> None:
    role_arn = f"arn:aws:iam::{ACCOUNT_ID}:role/kms-caller"
    policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Principal": {"AWS": role_arn},
            "Action": "kms:Decrypt",
            "Resource": "*",
        },
    }
    boundary_cases = (
        (
            {
                "Version": "2012-10-17",
                "Statement": {
                    "Effect": "Allow",
                    "Action": "s3:ListBucket",
                    "Resource": "*",
                },
            },
            [],
        ),
        (
            {
                "Version": "2012-10-17",
                "Statement": {
                    "Effect": "Allow",
                    "Action": "kms:Decrypt",
                    "Resource": DIRECT_KEY_ARN,
                },
            },
            ["kms:Decrypt"],
        ),
    )

    for index, (boundary_policy, expected) in enumerate(boundary_cases):
        con = _setup_connection()
        con.execute(
            """
            INSERT INTO aws.roles VALUES
                (?, ?, now(), 'kms-caller', 'AROAKMSCALLER',
                 json(?), 'r1', 'l1', json('[]'))
            """,
            [
                role_arn,
                ACCOUNT_ID,
                _json({"Version": "2012-10-17", "Statement": []}),
            ],
        )
        _insert_kms_key(con, DIRECT_KEY_ARN, policy=policy)
        _insert_permission_boundary(
            con,
            role_arn,
            boundary_policy,
            name=f"KmsRoleBoundary{index}",
        )

        transforms(con)

        assert _permissions_for(con, role_arn, DIRECT_KEY_ARN) == expected


@resource_model_evaluation
def test_kms_grant_authorizes_without_identity_or_key_policy_allow() -> None:
    con = _setup_connection()
    grant = {
        "GrantId": "grant-1",
        "GranteePrincipal": USER_ARN,
        "Operations": ["Decrypt"],
        "Constraints": {"EncryptionContextEquals": {"application": "example"}},
    }
    _insert_kms_key(con, GRANTED_KEY_ARN, grants=[grant])

    transforms(con)

    assert _permissions_for(con, USER_ARN, GRANTED_KEY_ARN) == ["kms:Decrypt"]
    assert con.execute(
        """
        SELECT resource_has_conditions, resource_requires_allow
        FROM aws.semi_final_permission_triples
        WHERE principal_arn = ?
          AND action = 'kms:Decrypt'
          AND resource_arn = ?
        """,
        [USER_ARN, GRANTED_KEY_ARN],
    ).fetchone() == (False, False)
    conditions = con.execute(
        """
        SELECT conditions
        FROM aws.principal_permission_edges
        WHERE principal_arn = ?
          AND action = 'kms:Decrypt'
          AND resource_arn = ?
        """,
        [USER_ARN, GRANTED_KEY_ARN],
    ).fetchone()[0]
    metadata = json.loads(conditions)[0]
    assert metadata["evaluation_type"] == "kms_grant"
    assert metadata["alternatives"][0]["statement_id"] == "grant-1"


@resource_model_evaluation
def test_explicit_key_policy_deny_suppresses_kms_grant() -> None:
    con = _setup_connection()
    grant = {
        "GrantId": "grant-1",
        "GranteePrincipal": USER_ARN,
        "Operations": ["Decrypt"],
    }
    policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Deny",
            "Principal": {"AWS": USER_ARN},
            "Action": "kms:Decrypt",
            "Resource": "*",
        },
    }
    _insert_kms_key(con, GRANTED_KEY_ARN, grants=[grant], policy=policy)

    transforms(con)

    assert _permissions_for(con, USER_ARN, GRANTED_KEY_ARN) == []


@resource_model_evaluation
def test_explicit_identity_deny_suppresses_kms_grant() -> None:
    con = _setup_connection()
    grant = {
        "GrantId": "grant-1",
        "GranteePrincipal": USER_ARN,
        "Operations": ["Decrypt"],
    }
    deny_policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Deny",
            "Action": "kms:Decrypt",
            "Resource": GRANTED_KEY_ARN,
        },
    }
    _insert_kms_key(con, GRANTED_KEY_ARN, grants=[grant])
    con.execute(
        """
        INSERT INTO aws.inline_policies VALUES
            ('User', 'alice', 'AIDAALICE', ?, 'DenyDecrypt', json(?), ?)
        """,
        [USER_ARN, _json(deny_policy), ACCOUNT_ID],
    )

    transforms(con)

    assert _permissions_for(con, USER_ARN, GRANTED_KEY_ARN) == []


@resource_model_evaluation
def test_explicit_boundary_deny_suppresses_kms_grant() -> None:
    con = _setup_connection()
    grant = {
        "GrantId": "grant-1",
        "GranteePrincipal": USER_ARN,
        "Operations": ["Decrypt"],
    }
    _insert_kms_key(con, GRANTED_KEY_ARN, grants=[grant])
    _insert_permission_boundary(
        con,
        USER_ARN,
        {
            "Version": "2012-10-17",
            "Statement": {
                "Effect": "Deny",
                "Action": "kms:Decrypt",
                "Resource": GRANTED_KEY_ARN,
            },
        },
        name="DenyGrant",
    )

    transforms(con)

    assert _permissions_for(con, USER_ARN, GRANTED_KEY_ARN) == []


@resource_model_evaluation
def test_organization_policies_constrain_kms_grants() -> None:
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "*", "Resource": "*"},
            {"Effect": "Deny", "Action": "kms:Decrypt", "Resource": "*"},
        ],
    }
    targets = [{"TargetId": "r-example", "Type": "ROOT"}]
    grant = {
        "GrantId": "grant-1",
        "GranteePrincipal": USER_ARN,
        "Operations": ["Decrypt"],
    }

    for policy_table in ("service_control_policies", "resource_control_policies"):
        con = _setup_connection()
        _insert_kms_key(con, GRANTED_KEY_ARN, grants=[grant])
        con.execute(
            """
            INSERT INTO aws.organizations VALUES
                (?, json(?))
            """,
            [
                MANAGEMENT_ACCOUNT_ID,
                _json({"Id": "o-example"}),
            ],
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
                (?, 'p-kms-deny', 'KMS deny', json(?), json(?))
            """,
            [MANAGEMENT_ACCOUNT_ID, _json(policy), _json(targets)],
        )

        transforms(con)

        assert _permissions_for(con, USER_ARN, GRANTED_KEY_ARN) == []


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

    assert con.execute(
        """
        SELECT action, resource_arn, resource_type
        FROM aws.principal_permission_edges
        WHERE principal_arn = ?
          AND action IN (
              'cloudformation:CreateStack',
              'ssm:CreateDocument',
              'ssm:GetParameter'
          )
        ORDER BY action
        """,
        [USER_ARN],
    ).fetchall() == [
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
    assert {
        permission.action
        for row in AWSLookup(con).permissions_for_account(ACCOUNT_ID)
        if (permission := ProvisionalPermission.from_lookup_row(row))
        if permission.action in {"cloudformation:CreateStack", "ssm:CreateDocument"}
    } == {"cloudformation:CreateStack", "ssm:CreateDocument"}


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

    assert con.execute(
        """
        SELECT action, resource_account_id
        FROM aws.principal_permission_edges
        WHERE principal_arn = ?
          AND action IN ('kms:ListKeys', 's3:ListAllMyBuckets')
        ORDER BY action
        """,
        [USER_ARN],
    ).fetchall() == [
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

    assert con.execute(
        """
        SELECT action, resource_arn, resource_account_id, resource_type
        FROM aws.principal_permission_edges
        WHERE principal_arn = ?
          AND action IN ('sts:GetFederationToken', 'sts:GetSessionToken')
        ORDER BY action
        """,
        [USER_ARN],
    ).fetchall() == [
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
        FROM aws.direct_grant_permissions
        WHERE resource_type = 's3:object'
        """
    ).fetchone() == (0,)
    assert con.execute(
        """
        SELECT count(*)
        FROM s3_direct_policy_candidates
        WHERE resource_type = 's3:object'
        """
    ).fetchone() == (0,)

    permissions = S3Permissions(
        object_arns["username"],
        ACCOUNT_ID,
        "s3:object",
        AWSLookup(con),
    )
    assert {
        permission.action for permission in permissions._evaluate_permissions()
    } == {"s3:GetObject"}


def test_static_policy_selectors_do_not_invoke_variable_resolution() -> None:
    con = _setup_connection()
    transforms(con)
    con.execute(
        """
        CREATE TEMP TABLE static_selector_requests AS
        SELECT
            ?::VARCHAR AS principal_arn,
            ?::VARCHAR AS principal_account_id,
            's3:GetObject'::VARCHAR AS action,
            ?::VARCHAR AS resource_arn,
            ?::VARCHAR AS resource_account_id,
            's3:object'::VARCHAR AS resource_type,
            's3:GetObject'::VARCHAR AS candidate_action,
            ?::VARCHAR AS candidate_resource_arn,
            'identity'::VARCHAR AS constraint_type,
            'static-statement'::VARCHAR AS constraint_statement_id,
            'static-policy'::VARCHAR AS constraint_policy_identifier,
            NULL::VARCHAR AS constraint_level_id,
            'Allow'::VARCHAR AS constraint_effect,
            NULL::JSON AS constraint_condition,
            '2012-10-17'::VARCHAR AS policy_version,
            FALSE AS has_resource_variables,
            TRUE AS has_action,
            FALSE AS has_not_action,
            TRUE AS has_resource,
            FALSE AS has_not_resource
        """,
        [
            USER_ARN,
            ACCOUNT_ID,
            f"{BUCKET_ARN}/file.txt",
            ACCOUNT_ID,
            f"{BUCKET_ARN}/file.txt",
        ],
    )
    con.execute(
        """
        CREATE TEMP TABLE static_action_patterns (
            statement_id VARCHAR,
            action_pattern VARCHAR
        );
        INSERT INTO static_action_patterns
        VALUES ('static-statement', 's3:GetObject');
        CREATE TEMP TABLE static_not_action_patterns (
            statement_id VARCHAR,
            not_action_pattern VARCHAR
        );
        CREATE TEMP TABLE static_resource_patterns (
            statement_id VARCHAR,
            resource_pattern VARCHAR
        );
        CREATE TEMP TABLE static_not_resource_patterns (
            statement_id VARCHAR,
            not_resource_pattern VARCHAR
        );
        """
    )
    con.execute(
        """
        INSERT INTO static_resource_patterns
        VALUES ('static-statement', ?)
        """,
        [f"{BUCKET_ARN}/*"],
    )
    con.execute(
        """
        CREATE OR REPLACE TEMP MACRO policy_resource_selector_matches(
            request_arn,
            selector,
            condition_context,
            variables_enabled
        ) AS error('static selector invoked variable resolution')::BOOLEAN
        """
    )

    assert con.execute(
        """
        SELECT resource_selector_result
        FROM match_policy_statements(
            'static_selector_requests',
            'static_action_patterns',
            'static_not_action_patterns',
            'static_resource_patterns',
            'static_not_resource_patterns'
        )
        """
    ).fetchall() == [(True,)]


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

    assert con.execute(
        """
        SELECT
            json_extract_string(statements.statement_json, '$.Sid') AS sid,
            patterns.pattern_type,
            patterns.resource_pattern
        FROM prepared_resource_patterns patterns
        JOIN aws.policy_statements statements
          ON statements.statement_id = patterns.statement_id
        WHERE sid IN ('StaticResource', 'VariableResource', 'LegacyResource')
        ORDER BY sid
        """
    ).fetchall() == [
        (
            "LegacyResource",
            "wildcard",
            f"{parameter_prefix}/home/${{aws:username}}/*",
        ),
        ("StaticResource", "wildcard", f"{parameter_prefix}/public/*"),
    ]
    assert con.execute(
        """
        SELECT
            json_extract_string(statements.statement_json, '$.Sid') AS sid
        FROM not_resource_pattern_statements patterns
        JOIN aws.policy_statements statements
          ON statements.statement_id = patterns.statement_id
        WHERE sid IN (
            'StaticNotResource',
            'VariableNotResource',
            'LegacyNotResource'
        )
        ORDER BY sid
        """
    ).fetchall() == [
        ("LegacyNotResource",),
        ("StaticNotResource",),
    ]
    assert con.execute(
        """
        SELECT DISTINCT
            json_extract_string(statements.statement_json, '$.Sid') AS sid
        FROM variable_resource_selector_matches matches
        JOIN aws.policy_statements statements
          ON statements.statement_id = matches.statement_id
        ORDER BY sid
        """
    ).fetchall() == [
        ("MixedNotResource",),
        ("MixedResource",),
        ("VariableNotResource",),
        ("VariableResource",),
    ]
    assert con.execute(
        """
        SELECT
            json_extract_string(statements.statement_json, '$.Sid') AS sid,
            matches.resource_arn,
            matches.resource_selector_result
        FROM aws.identity_statement_matches matches
        JOIN aws.policy_statements statements
          ON statements.statement_id = matches.statement_id
        WHERE sid IN ('MixedResource', 'MixedNotResource')
        ORDER BY sid, matches.resource_arn
        """
    ).fetchall() == [
        ("MixedNotResource", PARAMETER_ARN, None),
        ("MixedNotResource", home_parameter, None),
        ("MixedNotResource", private_parameter, None),
        ("MixedNotResource", public_parameter, None),
        ("MixedResource", PARAMETER_ARN, None),
        ("MixedResource", home_parameter, None),
        ("MixedResource", private_parameter, None),
        ("MixedResource", public_parameter, None),
    ]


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

    conditions = con.execute(
        """
        SELECT permissions.conditions
        FROM aws.principal_permission_edges permissions
        WHERE permissions.principal_arn = ?
          AND permissions.action = 'ssm:GetParameter'
          AND permissions.resource_arn = ?
        """,
        [USER_ARN, target_arn],
    ).fetchone()[0]
    evidence = ConditionEvidence.from_json(conditions)
    alternative = evidence.any_of[0].all_of[0].alternatives[0]

    assert evidence.has_resource_selectors
    assert alternative.resource == (
        f"arn:aws:ssm:us-east-1:{ACCOUNT_ID}:parameter/${{aws:ResourceAccount}}"
    )
    assert alternative.evaluation_resource_arn == target_arn
    assert not evidence.resolve(
        EvaluationContext(resource_account_id=ACCOUNT_ID),
        target_arn,
    )

    lookup = AWSLookup(con)
    assert [
        permission.resource_arn
        for permission in Permissions(
            target_arn,
            lookup,
            {"ssm:GetParameter"},
        ).identity_permissions({"ssm:GetParameter"})
    ] == [target_arn]
    assert (
        list(
            Permissions(
                PARAMETER_ARN,
                lookup,
                {"ssm:GetParameter"},
            ).identity_permissions({"ssm:GetParameter"})
        )
        == []
    )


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

    lookup = AWSLookup(con)
    denied_rows = lookup.permissions_for_resource(denied_target_arn)

    assert denied_rows
    denied_evidence = ProvisionalPermission.from_lookup_row(
        denied_rows[0]
    ).condition_evidence
    assert any(
        alternative.effect == "Deny"
        for path in denied_evidence.any_of
        for scope in path.all_of
        for alternative in scope.alternatives
    )
    assert (
        list(
            Permissions(
                denied_target_arn,
                lookup,
                {"ssm:GetParameter"},
            ).identity_permissions({"ssm:GetParameter"})
        )
        == []
    )
    assert [
        permission.resource_arn
        for permission in Permissions(
            PARAMETER_ARN,
            lookup,
            {"ssm:GetParameter"},
        ).identity_permissions({"ssm:GetParameter"})
    ] == [PARAMETER_ARN]


def test_static_policy_conditions_do_not_invoke_variable_resolution() -> None:
    con = _setup_connection()
    con.execute(
        """
        INSERT INTO aws.inline_policies VALUES
            ('User', 'alice', 'AIDAALICE', ?, 'StaticCondition', json(?), ?)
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
                        "Condition": {
                            "StringEquals": {
                                "aws:PrincipalArn": USER_ARN,
                            }
                        },
                    },
                }
            ),
            ACCOUNT_ID,
        ],
    )
    transforms(con)
    assert con.execute(
        """
        SELECT bool_or(uses_policy_variables)
        FROM policy_condition_atoms
        WHERE policy_eval_type = 'identity'
        """
    ).fetchone() == (False,)

    con.execute(
        """
        CREATE OR REPLACE TEMP MACRO resolve_policy_template(
            policy_value,
            condition_context,
            variables_enabled
        ) AS error(
            'static condition invoked variable resolution'
        )::STRUCT(state VARCHAR, resolved_values VARCHAR[])
        """
    )

    assert con.execute(
        """
        SELECT condition_result
        FROM evaluate_policy_statement_conditions(
            'identity_policy_statement_matches'
        )
        WHERE action = 's3:ListBucket'
        """
    ).fetchall() == [(True,)]


def test_unconditioned_statements_use_resource_selector_fast_path() -> None:
    con = _setup_connection()
    transforms(con)
    con.execute(
        """
        CREATE TEMP TABLE unconditioned_statement_inputs AS
        SELECT
            ?::VARCHAR AS principal_arn,
            ?::VARCHAR AS principal_account_id,
            's3:ListBucket'::VARCHAR AS action,
            ?::VARCHAR AS resource_arn,
            ?::VARCHAR AS resource_account_id,
            's3:bucket'::VARCHAR AS resource_type,
            'identity'::VARCHAR AS evaluation_type,
            'identity'::VARCHAR AS evaluation_scope,
            statement_id::VARCHAR AS statement_id,
            'fast-path'::VARCHAR AS policy_identifier,
            'Allow'::VARCHAR AS effect,
            NULL::JSON AS condition,
            selector_result AS resource_selector_result
        FROM (
            VALUES
                ('true', TRUE),
                ('false', FALSE),
                ('unknown', NULL::BOOLEAN)
        ) selectors(statement_id, selector_result)
        """,
        [USER_ARN, ACCOUNT_ID, BUCKET_ARN, ACCOUNT_ID],
    )

    assert con.execute(
        """
        SELECT statement_id, condition_result
        FROM evaluate_policy_statement_conditions(
            'unconditioned_statement_inputs'
        )
        ORDER BY statement_id
        """
    ).fetchall() == [
        ("false", False),
        ("true", True),
        ("unknown", None),
    ]


def test_condition_atoms_route_per_atom_and_static_false_dominates_unknown() -> None:
    con = _setup_connection()
    con.execute(
        """
        INSERT INTO aws.inline_policies VALUES
            ('User', 'alice', 'AIDAALICE', ?, 'MixedCondition', json(?), ?)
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
                        "Condition": {
                            "StringEquals": {
                                "aws:PrincipalAccount": OTHER_ACCOUNT_ID,
                                "aws:PrincipalArn": "${aws:PrincipalArn}",
                                "aws:PrincipalOrgID": "o-example",
                                "aws:PrincipalType": "IAMUser",
                                "aws:PrincipalTag/Team": "security",
                                "aws:ResourceAccount": ACCOUNT_ID,
                                "aws:ResourceOrgID": "o-example",
                                "aws:ResourceTag/Owner": "alice",
                                "aws:SourceIp": "192.0.2.1",
                            }
                        },
                    },
                }
            ),
            ACCOUNT_ID,
        ],
    )

    transforms(con)

    assert con.execute(
        """
        SELECT
            lower(context_key),
            uses_policy_variables,
            operator_supported,
            context_family
        FROM policy_condition_atoms
        WHERE policy_eval_type = 'identity'
        ORDER BY lower(context_key)
        """
    ).fetchall() == [
        ("aws:principalaccount", False, True, "request"),
        ("aws:principalarn", True, True, "request"),
        ("aws:principalorgid", False, True, "principal_organization"),
        ("aws:principaltag/team", False, True, "principal"),
        ("aws:principaltype", False, True, "principal"),
        ("aws:resourceaccount", False, True, "request"),
        ("aws:resourceorgid", False, True, "resource_organization"),
        ("aws:resourcetag/owner", False, True, "resource"),
        ("aws:sourceip", False, True, "unsupported"),
    ]
    assert con.execute(
        """
        SELECT condition_result
        FROM identity_statement_resolutions
        WHERE action = 's3:ListBucket'
        """
    ).fetchall() == [(False,)]
    assert _permissions_for(con, USER_ARN, BUCKET_ARN) == []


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

    assert con.execute(
        """
        SELECT action, resource_arn, resource_account_id, resource_type
        FROM aws.principal_permission_edges
        WHERE principal_arn = ?
          AND action IN (
              'iam:CreateOpenIDConnectProvider',
              'iam:CreateSAMLProvider',
              'iam:DeleteOpenIDConnectProvider',
              'iam:DeleteSAMLProvider'
          )
        ORDER BY action
        """,
        [USER_ARN],
    ).fetchall() == [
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

    assert con.execute(
        """
        SELECT action, resource_arn, resource_account_id, resource_type
        FROM aws.principal_permission_edges
        WHERE principal_arn = ?
          AND action = 'iam:CreateGroup'
        """,
        [USER_ARN],
    ).fetchall() == [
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

    assert con.execute(
        """
        SELECT resource_arn
        FROM aws.identity_statement_matches
        WHERE principal_arn = ?
          AND action = 'lambda:CreateFunction'
        """,
        [USER_ARN],
    ).fetchall() == [(synthetic_function_arn,)]
    assert con.execute(
        """
        SELECT action, resource_arn, resource_account_id, resource_type
        FROM aws.principal_permission_edges
        WHERE principal_arn = ?
          AND action = 'lambda:CreateFunction'
        """,
        [USER_ARN],
    ).fetchall() == [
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
    assert _permissions_for(con, USER_ARN, f"{BUCKET_ARN}/*") == actions
    rows = con.execute(
        """
        SELECT action, resource_arn, resource_type, conditions
        FROM aws.principal_permission_edges
        WHERE principal_arn = ?
          AND action IN (SELECT unnest(?::VARCHAR[]))
          AND resource_arn IN (?, ?)
        ORDER BY action, resource_arn
        """,
        [USER_ARN, actions, BUCKET_ARN, OBJECT_ARN],
    ).fetchall()
    assert {
        (action, resource_arn, resource_type)
        for action, resource_arn, resource_type, _ in rows
    } == {(action, BUCKET_ARN, "s3:bucket") for action in actions}
    assert all(
        json.loads(conditions)[0]["evaluation_type"] == "identity"
        for _, _, _, conditions in rows
    )
    assert {
        permission.action
        for permission in S3Permissions(
            OBJECT_ARN,
            ACCOUNT_ID,
            "s3:object",
            AWSLookup(con),
        )._evaluate_permissions()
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
    assert con.execute(
        """
        SELECT count(*)
        FROM aws.principal_permission_edges
        WHERE principal_arn = ?
          AND action IN (SELECT unnest(?::VARCHAR[]))
          AND resource_arn = ?
        """,
        [USER_ARN, actions, OBJECT_ARN],
    ).fetchone() == (0,)
    assert con.execute(
        """
        SELECT count(*)
        FROM aws.principal_permission_edges
        WHERE principal_arn = ?
          AND action IN (SELECT unnest(?::VARCHAR[]))
          AND resource_arn = ?
        """,
        [USER_ARN, actions, BUCKET_ARN],
    ).fetchone() == (0,)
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
        for permission in S3Permissions(
            OBJECT_ARN,
            ACCOUNT_ID,
            "s3:object",
            AWSLookup(con),
        )._evaluate_permissions()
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


@resource_model_evaluation
def test_put_object_parent_target_passes_through_bucket_policy_deny() -> None:
    con = _setup_connection()
    identity_policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Action": "s3:PutObject",
            "Resource": f"{BUCKET_ARN}/*",
        },
    }
    bucket_policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Deny",
            "Principal": {"AWS": USER_ARN},
            "Action": "s3:PutObject",
            "Resource": f"{BUCKET_ARN}/*",
        },
    }
    con.execute(
        """
        INSERT INTO aws.inline_policies VALUES
            ('User', 'alice', 'AIDAALICE', ?, 'PutAnyObject', json(?), ?)
        """,
        [USER_ARN, _json(identity_policy), ACCOUNT_ID],
    )
    con.execute(
        """
        INSERT INTO aws.resource_policies VALUES
            (?, 's3:bucket', json(?))
        """,
        [BUCKET_ARN, _json(bucket_policy)],
    )

    transforms(con)

    assert _permissions_for(con, USER_ARN, f"{BUCKET_ARN}/*") == []


@resource_model_evaluation
def test_public_authenticated_users_acl_is_an_independent_permission_source() -> None:
    con = _setup_connection()
    _insert_other_account_user(con)
    _insert_s3_bucket(
        con,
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
                        "URI": "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
                    },
                    "Permission": "READ_ACP",
                },
            ]
        },
    )

    transforms(con)

    assert _permissions_for(con, OTHER_USER_ARN, BUCKET_ARN) == [
        "s3:GetBucketAcl",
        "s3:ListBucket",
    ]
    assert con.execute(
        """
        SELECT DISTINCT resource_has_conditions, resource_requires_allow
        FROM aws.semi_final_permission_triples
        WHERE principal_arn = ?
          AND resource_arn = ?
        """,
        [OTHER_USER_ARN, BUCKET_ARN],
    ).fetchall() == [(False, False)]


@resource_model_evaluation
def test_s3_public_access_context_tolerates_omitted_optional_columns() -> None:
    con = _setup_connection()
    con.execute(
        """
        ALTER TABLE aws.s3_account_public_access_blocks
            DROP COLUMN public_access_block_configuration;
        ALTER TABLE aws.s3_buckets
            DROP COLUMN public_access_block_configuration;
        ALTER TABLE aws.s3_buckets
            DROP COLUMN ownership_controls;
        """
    )
    con.execute(
        """
        INSERT INTO aws.s3_account_public_access_blocks (account_id, region)
        VALUES (?, 'us-east-1');
        """,
        [ACCOUNT_ID],
    )
    con.execute(
        """
        INSERT INTO aws.s3_buckets (
            account_id,
            arn,
            region,
            bucket,
            acl,
            tags,
            policy
        ) VALUES (?, ?, 'us-east-1', json(?), json('{}'), json('[]'), NULL);
        """,
        [ACCOUNT_ID, BUCKET_ARN, _json({"Name": "example-bucket"})],
    )

    transforms(con)

    assert con.execute(
        """
        SELECT object_ownership,
               ignore_public_acls,
               restrict_public_buckets
        FROM s3_bucket_authorization_context
        WHERE bucket_arn = ?
        """,
        [BUCKET_ARN],
    ).fetchone() == (None, False, False)


@pytest.mark.parametrize(
    ("object_ownership", "bucket_ignore", "account_ignore"),
    [
        ("BucketOwnerEnforced", False, False),
        ("BucketOwnerPreferred", True, False),
        ("BucketOwnerPreferred", False, True),
    ],
)
@resource_model_evaluation
def test_public_acl_respects_ownership_and_effective_ignore_public_acls(
    object_ownership: str,
    bucket_ignore: bool,
    account_ignore: bool,
) -> None:
    con = _setup_connection()
    _insert_s3_bucket(
        con,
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
        },
        bucket_bpa={"IgnorePublicAcls": bucket_ignore},
        object_ownership=object_ownership,
    )
    if account_ignore:
        con.execute(
            """
            INSERT INTO aws.s3_account_public_access_blocks VALUES
                (?, 'us-east-1', json('{"IgnorePublicAcls": true}'))
            """,
            [ACCOUNT_ID],
        )

    transforms(con)

    assert _permissions_for(con, USER_ARN, BUCKET_ARN) == []
    assert _permissions_for(con, USER_ARN, f"{BUCKET_ARN}/*") == []


@resource_model_evaluation
def test_explicit_identity_deny_overrides_public_acl_grant() -> None:
    con = _setup_connection()
    _insert_s3_bucket(
        con,
        acl={
            "Grants": [
                {
                    "Grantee": {
                        "Type": "Group",
                        "URI": "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
                    },
                    "Permission": "FULL_CONTROL",
                }
            ]
        },
    )
    deny_policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Deny",
            "Action": "s3:ListBucket",
            "Resource": BUCKET_ARN,
        },
    }
    con.execute(
        """
        INSERT INTO aws.inline_policies VALUES
            ('User', 'alice', 'AIDAALICE', ?, 'DenyList', json(?), ?)
        """,
        [USER_ARN, _json(deny_policy), ACCOUNT_ID],
    )

    transforms(con)

    assert _permissions_for(con, USER_ARN, BUCKET_ARN) == [
        "s3:GetBucketAcl",
        "s3:PutBucketAcl",
    ]
    assert _permissions_for(con, USER_ARN, f"{BUCKET_ARN}/*") == ["s3:PutObject"]


@resource_model_evaluation
def test_restrict_public_buckets_blocks_cross_account_public_access() -> None:
    con = _setup_connection()
    _insert_other_account_user(con)
    _insert_s3_bucket(
        con,
        acl={
            "Grants": [
                {
                    "Grantee": {
                        "Type": "Group",
                        "URI": "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
                    },
                    "Permission": "READ",
                }
            ]
        },
        bucket_bpa={"RestrictPublicBuckets": True},
    )
    identity_policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Action": "s3:ListBucket",
            "Resource": BUCKET_ARN,
        },
    }
    bucket_policy = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Principal": "*",
            "Action": "s3:ListBucket",
            "Resource": BUCKET_ARN,
        },
    }
    con.execute(
        """
        INSERT INTO aws.inline_policies VALUES
            ('User', 'bob', 'AIDABOB', ?, 'ListBucket', json(?), ?)
        """,
        [OTHER_USER_ARN, _json(identity_policy), OTHER_ACCOUNT_ID],
    )
    con.execute(
        "INSERT INTO aws.resource_policies VALUES (?, 's3:bucket', json(?))",
        [BUCKET_ARN, _json(bucket_policy)],
    )

    transforms(con)

    assert _permissions_for(con, USER_ARN, BUCKET_ARN) == ["s3:ListBucket"]
    assert _permissions_for(con, OTHER_USER_ARN, BUCKET_ARN) == []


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
    assert [role_arn for role_arn, _ in relationships] == [
        same_account_role,
        cross_account_role,
    ]
    assert json.loads(relationships[0][1]) == condition
    assert relationships[1][1] == ""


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
    bucket_rows = tuple(
        S3PermissionCandidateRow.from_lookup_row(row)
        for row in lookup.s3_permission_candidates(BUCKET_ARN)
    )
    object_rows = tuple(
        S3PermissionCandidateRow.from_lookup_row(row)
        for row in lookup.s3_permission_candidates(OBJECT_ARN)
    )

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

    object_permissions = S3Permissions(
        OBJECT_ARN,
        ACCOUNT_ID,
        "s3:object",
        lookup,
    )
    assert [
        (permission.principal_arn, permission.action)
        for permission in object_permissions._evaluate_permissions()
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

    assert con.execute(
        """
        SELECT action, resource_arn, has_effective_public_acl,
               requires_s3_evaluation
        FROM aws.s3_resource_evaluation_requirements
        ORDER BY action
        """
    ).fetchall() == [
        ("s3:DeleteBucket", BUCKET_ARN, False, False),
        ("s3:GetBucketAcl", BUCKET_ARN, True, True),
    ]
    assert con.execute(
        """
        SELECT action, resource_arn
        FROM aws.s3_identity_fast_permissions
        WHERE principal_arn = ?
        ORDER BY action
        """,
        [USER_ARN],
    ).fetchall() == [
        ("s3:DeleteBucket", BUCKET_ARN),
    ]
    assert con.execute(
        """
        SELECT action, resource_arn
        FROM aws.s3_permission_candidates
        WHERE principal_arn = ?
          AND authorization_source = 'identity'
        """,
        [USER_ARN],
    ).fetchall() == [("s3:GetBucketAcl", BUCKET_ARN)]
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

    edges = list(account_final_permission_edges(ACCOUNT_ID, AWSLookup(con)))
    assert {
        (edge.kind, edge.end.value) for edge in edges if edge.start.value == USER_ARN
    } >= {(ek.CAN_DELETE_BUCKET, BUCKET_ARN)}
    assert (ek.CAN_GET_OBJECT_ACL, OBJECT_ARN) not in {
        (edge.kind, edge.end.value) for edge in edges if edge.start.value == USER_ARN
    }
    assert con.execute(
        """
        SELECT action
        FROM aws.s3_object_permission_requests
        WHERE principal_arn = ?
          AND bucket_arn = ?
        """,
        [USER_ARN, BUCKET_ARN],
    ).fetchall() == [("s3:GetObjectAcl",)]
    assert [
        permission.action
        for permission in S3Permissions(
            OBJECT_ARN,
            ACCOUNT_ID,
            "s3:object",
            AWSLookup(con),
        )._evaluate_permissions()
    ] == ["s3:GetObjectAcl"]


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

    matching = S3Permissions(
        f"{BUCKET_ARN}/private/secret.txt",
        ACCOUNT_ID,
        "s3:object",
        AWSLookup(con),
    )
    assert {permission.action for permission in matching._evaluate_permissions()} == {
        "s3:DeleteObject",
        "s3:GetObject",
    }

    nonmatching = S3Permissions(
        f"{BUCKET_ARN}/public/readme.txt",
        ACCOUNT_ID,
        "s3:object",
        AWSLookup(con),
    )
    assert list(nonmatching._evaluate_permissions()) == []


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
    lookup = AWSLookup(con)

    identity_denied = S3Permissions(
        OBJECT_ARN,
        ACCOUNT_ID,
        "s3:object",
        lookup,
    )
    assert list(identity_denied._evaluate_permissions()) == []

    bucket_policy_denied = S3Permissions(
        f"{BUCKET_ARN}/blocked/secret.txt",
        ACCOUNT_ID,
        "s3:object",
        lookup,
    )
    assert list(bucket_policy_denied._evaluate_permissions()) == []

    allowed = S3Permissions(
        f"{BUCKET_ARN}/allowed/secret.txt",
        ACCOUNT_ID,
        "s3:object",
        lookup,
    )
    assert [permission.action for permission in allowed._evaluate_permissions()] == [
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
    lookup = AWSLookup(con)

    matching = S3Permissions(
        f"{BUCKET_ARN}/home/alice/secret.txt",
        ACCOUNT_ID,
        "s3:object",
        lookup,
    )
    assert [permission.action for permission in matching._evaluate_permissions()] == [
        "s3:GetObject"
    ]

    nonmatching = S3Permissions(
        f"{BUCKET_ARN}/home/bob/secret.txt",
        ACCOUNT_ID,
        "s3:object",
        lookup,
    )
    assert list(nonmatching._evaluate_permissions()) == []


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

    permissions = S3Permissions(
        f"{OTHER_BUCKET_ARN}/private/secret.txt",
        OTHER_ACCOUNT_ID,
        "s3:object",
        AWSLookup(con),
    )
    assert [
        permission.action for permission in permissions._evaluate_permissions()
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

    permissions = S3Permissions(
        OBJECT_ARN,
        ACCOUNT_ID,
        "s3:object",
        AWSLookup(con),
    )
    assert list(permissions._evaluate_permissions()) == []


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

    assert con.execute(
        """
        SELECT action
        FROM aws.s3_identity_fast_permissions
        WHERE principal_arn = ?
          AND action IN (SELECT unnest(?::VARCHAR[]))
        ORDER BY action
        """,
        [USER_ARN, actions],
    ).fetchall() == []
    assert con.execute(
        """
        SELECT action, evaluation_arn, contains_policy_variables,
               requires_condition_evaluation
        FROM aws.s3_permission_candidates
        WHERE principal_arn = ?
          AND authorization_source = 'identity'
          AND action IN (SELECT unnest(?::VARCHAR[]))
        ORDER BY action
        """,
        [USER_ARN, actions],
    ).fetchall() == [
        (action, f"{BUCKET_ARN}/*", True, True) for action in actions
    ]

    lookup = AWSLookup(con)
    assert [
        edge
        for edge in account_final_permission_edges(ACCOUNT_ID, lookup)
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
        for permission in S3Permissions(
            f"{BUCKET_ARN}/home/alice/secret.txt",
            ACCOUNT_ID,
            "s3:object",
            lookup,
        )._evaluate_permissions()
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

    assert con.execute(
        """
        SELECT action, resource_arn, resource_type
        FROM aws.s3_identity_fast_permissions
        WHERE principal_arn = ?
        ORDER BY action
        """,
        [USER_ARN],
    ).fetchall() == [
        ("s3:ListBucket", BUCKET_ARN, "s3:bucket"),
    ]
    assert con.execute(
        """
        SELECT count(*)
        FROM aws.s3_permission_candidates
        WHERE principal_arn = ?
          AND resource_arn IN (?, ?)
        """,
        [USER_ARN, BUCKET_ARN, OBJECT_ARN],
    ).fetchone() == (0,)

    edges = list(account_final_permission_edges(ACCOUNT_ID, AWSLookup(con)))
    assert {
        (edge.kind, edge.end.value)
        for edge in edges
        if edge.start.value == USER_ARN
        if edge.end.value in {BUCKET_ARN, OBJECT_ARN}
    } == {
        (ek.CAN_LIST_BUCKET, BUCKET_ARN),
    }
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
        for permission in S3Permissions(
            OBJECT_ARN,
            ACCOUNT_ID,
            "s3:object",
            AWSLookup(con),
        )._evaluate_permissions()
    ] == ["s3:GetObject"]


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

    assert con.execute(
        """
        SELECT count(*)
        FROM aws.s3_identity_fast_permissions
        WHERE principal_arn = ?
          AND action = 's3:GetObject'
          AND resource_arn = ?
        """,
        [USER_ARN, OBJECT_ARN],
    ).fetchone() == (0,)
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
        for permission in S3Permissions(
            OBJECT_ARN,
            ACCOUNT_ID,
            "s3:object",
            AWSLookup(con),
        )._evaluate_permissions()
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
