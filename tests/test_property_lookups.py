import duckdb
import pytest

from openhound_aws.lookup import AWSLookup
from openhound_aws.permissions.definitions import PermissionEvaluationOwner
from openhound_aws.permissions.ec2_permissions import EC2_VOLUME_SWAP_ACTIONS
from openhound_aws.statements import EvaluationContext


def test_lookup_initialization_does_not_query_permission_data() -> None:
    class NoQueryConnection:
        def execute(self, *_args, **_kwargs):
            raise AssertionError("AWSLookup initialization must not execute SQL")

    AWSLookup(NoQueryConnection())  # type: ignore[arg-type]


def test_permission_lookup_cache_policy() -> None:
    assert AWSLookup.principal_condition_values.cache_parameters()["maxsize"] is None
    assert AWSLookup.principal_resource_tags.cache_parameters()["maxsize"] is None
    assert AWSLookup.permission_boundary.cache_parameters()["maxsize"] is None
    assert (
        AWSLookup.principal_constraint_statements.cache_parameters()["maxsize"] == 256
    )
    assert AWSLookup.principal_permissions.cache_parameters()["maxsize"] == 2
    assert AWSLookup.principal_evaluation_permissions.cache_parameters()["maxsize"] == 2
    assert AWSLookup.permissions_for_resource.cache_parameters()["maxsize"] == 2
    assert (
        AWSLookup.resource_model_permissions_for_resource.cache_parameters()["maxsize"]
        == 2
    )
    assert AWSLookup.s3_permission_candidates.cache_parameters()["maxsize"] == 2
    assert not hasattr(AWSLookup.s3_object_permission_requests, "cache_parameters")
    assert AWSLookup.permissions_for_account.cache_parameters()["maxsize"] == 2
    assert (
        AWSLookup.s3_bucket_authorization_context.cache_parameters()["maxsize"] == 256
    )
    assert AWSLookup.role_trusted_services.cache_parameters()["maxsize"] == 2
    assert AWSLookup.principal_policy_relationships.cache_parameters()["maxsize"] == 2
    assert AWSLookup.resource_policy_statements.cache_parameters()["maxsize"] == 256


def test_principal_constraint_inputs_batch_unseen_principals(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    con = duckdb.connect(":memory:")
    con.execute(
        """
        CREATE SCHEMA aws;
        CREATE TABLE aws.principal_constraint_inputs (
            principal_arn VARCHAR,
            has_context BOOLEAN,
            account_id VARCHAR,
            principal_type VARCHAR,
            username VARCHAR,
            userid VARCHAR,
            tags VARCHAR,
            principal_tags_known BOOLEAN,
            org_id VARCHAR,
            org_path VARCHAR,
            has_boundary BOOLEAN,
            statement_id VARCHAR,
            policy_eval_type VARCHAR,
            evaluation_scope VARCHAR,
            policy_identifier VARCHAR,
            statement_json VARCHAR,
            condition VARCHAR,
            policy_version VARCHAR
        );
        INSERT INTO aws.principal_constraint_inputs VALUES
            ('arn:aws:iam::123456789012:user/alice', TRUE, '123456789012',
             'IAMUser', 'alice', 'AIDAALICE', '[]', TRUE, 'o-example',
             'o-example/r-root/', TRUE, 'identity:0', 'identity', 'inline',
             'inline',
             '{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}',
             NULL, '2012-10-17'),
            ('arn:aws:iam::123456789012:user/alice', TRUE, '123456789012',
             'IAMUser', 'alice', 'AIDAALICE', '[]', TRUE, 'o-example',
             'o-example/r-root/', TRUE, 'boundary:0',
             'permissions_boundary',
             'arn:aws:iam::123456789012:policy/boundary',
             'arn:aws:iam::123456789012:policy/boundary',
             '{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}',
             NULL, '2012-10-17'),
            ('arn:aws:iam::123456789012:role/app', TRUE, '123456789012',
             'Role', 'app', 'AROAAPP', '[]', TRUE, 'o-example',
             'o-example/r-root/', FALSE, NULL, NULL, NULL, NULL, NULL, NULL,
             NULL),
            ('arn:aws:iam::123456789012:user/charlie', TRUE, '123456789012',
             'IAMUser', 'charlie', 'AIDACHARLIE', '[]', TRUE, 'o-example',
             'o-example/r-root/', FALSE, 'identity:1', 'identity', 'inline',
             'inline',
             '{"Effect":"Allow","Action":"s3:DeleteObject","Resource":"*"}',
             NULL, '2012-10-17');
        """
    )
    lookup = AWSLookup(con)
    original = lookup._find_all_objects
    batches: list[tuple[str, ...]] = []

    def record_batch(query: str, parameters: list[object]) -> list[tuple]:
        if "FROM aws.principal_constraint_inputs" in query:
            normalized_query = " ".join(query.split()).upper()
            assert " JOIN " not in normalized_query
            assert " UNION " not in normalized_query
            assert " GROUP BY " not in normalized_query
            batches.append(tuple(parameters[0]))
        return original(query, parameters)

    monkeypatch.setattr(lookup, "_find_all_objects", record_batch)
    alice = "arn:aws:iam::123456789012:user/alice"
    app = "arn:aws:iam::123456789012:role/app"
    charlie = "arn:aws:iam::123456789012:user/charlie"

    first = lookup.principal_constraint_inputs((alice, app))
    second = lookup.principal_constraint_inputs((app, alice))
    third = lookup.principal_constraint_inputs((alice, charlie))

    assert batches == [(alice, app), (charlie,)]
    assert tuple(item.principal_arn for item in first) == (alice, app)
    assert tuple(item.principal_arn for item in second) == (app, alice)
    assert first[0].condition_values is not None
    assert first[0].condition_values[2] == "alice"
    assert first[0].has_boundary
    assert tuple(row.evaluation_type for row in first[0].statements) == (
        "identity",
        "permissions_boundary",
    )
    assert not first[1].has_boundary
    assert first[1].statements == ()
    assert third[1].statements[0].statement_id == "identity:1"


def test_s3_object_permission_requests_are_scoped_to_parent_bucket() -> None:
    con = duckdb.connect(":memory:")
    con.execute(
        """
        CREATE SCHEMA aws;
        CREATE TABLE aws.s3_object_permission_requests (
            bucket_arn VARCHAR,
            principal_arn VARCHAR,
            principal_account_id VARCHAR,
            action VARCHAR
        );
        INSERT INTO aws.s3_object_permission_requests VALUES
            ('arn:aws:s3:::example',
             'arn:aws:iam::123456789012:user/alice',
             '123456789012', 's3:GetObject'),
            ('arn:aws:s3:::other',
             'arn:aws:iam::123456789012:user/alice',
             '123456789012', 's3:DeleteObject');
        """
    )

    assert AWSLookup(con).s3_object_permission_requests(
        "arn:aws:s3:::example"
    ) == [
        (
            "arn:aws:iam::123456789012:user/alice",
            "123456789012",
            "s3:GetObject",
        )
    ]


def test_s3_object_inventory_is_grouped_by_parent_bucket() -> None:
    con = duckdb.connect(":memory:")
    con.execute(
        """
        CREATE SCHEMA aws;
        CREATE TABLE aws.s3_object_inventory (
            bucket_arn VARCHAR,
            object_arn VARCHAR
        );
        INSERT INTO aws.s3_object_inventory VALUES
            ('arn:aws:s3:::example', 'arn:aws:s3:::example/two.txt'),
            ('arn:aws:s3:::other', 'arn:aws:s3:::other/ignored.txt'),
            ('arn:aws:s3:::example', 'arn:aws:s3:::example/one.txt');
        """
    )

    lookup = AWSLookup(con)

    assert lookup.s3_object_arns("arn:aws:s3:::example") == (
        "arn:aws:s3:::example/one.txt",
        "arn:aws:s3:::example/two.txt",
    )
    assert lookup.s3_object_arns("arn:aws:s3:::missing") == ()


def test_resource_model_permission_lookup_uses_routes_and_prerequisites(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    lookup = AWSLookup(duckdb.connect(":memory:"))
    captured: list[tuple[str, list[object]]] = []

    def record_find_all_objects(
        query: str,
        parameters: list[object],
    ) -> list[tuple]:
        captured.append((query, parameters))
        return []

    monkeypatch.setattr(lookup, "_find_all_objects", record_find_all_objects)
    actions = frozenset({"kms:Decrypt", "kms:Encrypt"})

    AWSLookup.resource_model_permissions_for_resource.__wrapped__(
        lookup,
        "arn:aws:kms:us-east-1:123456789012:key/example",
        actions,
    )

    assert "JOIN aws.action_evaluation_routes routes" in captured[0][0]
    assert "routes.evaluation_owner = ?" in captured[0][0]
    assert captured[0][0].count("?") == 3
    assert captured[0][1][0] == (
        "arn:aws:kms:us-east-1:123456789012:key/example"
    )
    assert captured[0][1][1] == PermissionEvaluationOwner.RESOURCE_MODEL.value
    assert isinstance(captured[0][1][2], list)
    assert set(captured[0][1][2]) == actions


def test_account_organization_and_permission_boundary_lookups() -> None:
    con = duckdb.connect(":memory:")
    con.execute("CREATE SCHEMA aws")
    con.execute(
        """
        CREATE TABLE aws.permission_boundaries (
            principal_arn VARCHAR,
            boundary_policy_arn VARCHAR
        );
        CREATE TABLE aws.account_organization_context (
            account_id VARCHAR,
            org_id VARCHAR,
            org_path VARCHAR,
            management_account_id VARCHAR
        );
        """
    )
    con.execute(
        """
        INSERT INTO aws.permission_boundaries VALUES
            ('arn:aws:iam::123456789012:role/app',
             'arn:aws:iam::123456789012:policy/Boundary');
        INSERT INTO aws.account_organization_context VALUES
            ('123456789012', 'o-example', 'o-example/r-root/ou-apps/',
             '111111111111');
        """
    )
    lookup = AWSLookup(con)

    assert lookup.account_organization("123456789012") == (
        "o-example",
        "o-example/r-root/ou-apps/",
        "111111111111",
    )
    assert (
        lookup.permission_boundary("arn:aws:iam::123456789012:role/app")
        == "arn:aws:iam::123456789012:policy/Boundary"
    )
    assert lookup.permission_boundary("arn:aws:iam::123456789012:user/alice") is None


def test_role_trusted_services_lookup_is_account_batched() -> None:
    con = duckdb.connect(":memory:")
    con.execute(
        """CREATE SCHEMA aws;
        CREATE TABLE aws.role_trusted_services (
            account_id VARCHAR,
            role_arn VARCHAR,
            trusted_service VARCHAR
        );
        INSERT INTO aws.role_trusted_services VALUES
            ('123456789012', 'arn:aws:iam::123456789012:role/app',
             'lambda.amazonaws.com'),
            ('123456789012', 'arn:aws:iam::123456789012:role/app',
             'ec2.amazonaws.com'),
            ('210987654321', 'arn:aws:iam::210987654321:role/other',
             'ssm.amazonaws.com');
        """
    )

    lookup = AWSLookup(con)

    assert lookup.role_trusted_services("123456789012") == [
        ("arn:aws:iam::123456789012:role/app", "ec2.amazonaws.com"),
        ("arn:aws:iam::123456789012:role/app", "lambda.amazonaws.com"),
    ]


def test_eks_composition_permission_lookup_is_account_batched() -> None:
    con = duckdb.connect(":memory:")
    con.execute(
        """CREATE SCHEMA aws;
        CREATE TABLE aws.principal_evaluation_permissions (
            principal_arn VARCHAR,
            principal_account_id VARCHAR,
            action VARCHAR,
            resource_arn VARCHAR,
            resource_account_id VARCHAR,
            resource_type VARCHAR,
            resource_has_policy BOOLEAN,
            conditions VARCHAR
        );
        INSERT INTO aws.principal_evaluation_permissions VALUES
            ('arn:aws:iam::123456789012:user/alice', '123456789012',
             'eks:CreateNodegroup',
             'arn:aws:eks:us-east-1:123456789012:cluster/app',
             '123456789012', 'eks:cluster', FALSE, ''),
            ('arn:aws:iam::123456789012:user/alice', '123456789012',
             'iam:PassRole',
             'arn:aws:iam::123456789012:role/app',
             '123456789012', 'iam:role', FALSE, ''),
            ('arn:aws:iam::210987654321:user/bob', '210987654321',
             'eks:CreateNodegroup',
             'arn:aws:eks:us-east-1:210987654321:cluster/app',
             '210987654321', 'eks:cluster', FALSE, '');
        """
    )

    rows = list(
        AWSLookup(con).iter_eks_composition_permissions_for_account(
            "123456789012",
            batch_size=1,
        )
    )

    assert len(rows) == 1
    assert rows[0][0] == "arn:aws:iam::123456789012:user/alice"
    assert rows[0][2] == "eks:CreateNodegroup"


def test_role_resource_model_permissions_lookup_streams_one_account() -> None:
    con = duckdb.connect(":memory:")
    con.execute(
        """CREATE SCHEMA aws;
        CREATE TABLE aws.principal_permission_edges (
            principal_arn VARCHAR,
            principal_account_id VARCHAR,
            action VARCHAR,
            resource_arn VARCHAR,
            resource_account_id VARCHAR,
            resource_type VARCHAR,
            resource_has_policy BOOLEAN,
            conditions VARCHAR
        );
        CREATE TABLE aws.action_evaluation_routes (
            action VARCHAR,
            evaluation_owner VARCHAR
        );
        CREATE TABLE aws.direct_grant_permissions (
            principal_arn VARCHAR,
            principal_account_id VARCHAR,
            action VARCHAR,
            resource_arn VARCHAR,
            resource_account_id VARCHAR,
            resource_type VARCHAR,
            authorization_source VARCHAR,
            boundary_mode VARCHAR,
            conditions VARCHAR,
            evaluation_arn VARCHAR,
            policy_resource_arn VARCHAR,
            resource_has_policy BOOLEAN,
            requires_python_evaluation BOOLEAN,
            contains_policy_variables BOOLEAN
        );
        INSERT INTO aws.principal_permission_edges VALUES
            ('arn:aws:iam::123456789012:user/alice', '123456789012',
             'sts:AssumeRole', 'arn:aws:iam::123456789012:role/app',
             '123456789012', 'iam:role', true, ''),
            ('arn:aws:iam::123456789012:user/alice', '123456789012',
             'sts:AssumeRole', 'arn:aws:iam::123456789012:role/worker',
             '123456789012', 'iam:role', true, ''),
            ('arn:aws:iam::123456789012:user/alice', '123456789012',
             'iam:DeleteRole', 'arn:aws:iam::123456789012:role/app',
             '123456789012', 'iam:role', false, ''),
            ('arn:aws:iam::210987654321:user/bob', '210987654321',
             'sts:AssumeRole', 'arn:aws:iam::210987654321:role/other',
             '210987654321', 'iam:role', true, ''),
            ('arn:aws:iam::123456789012:user/alice', '123456789012',
             'kms:Decrypt',
             'arn:aws:kms:us-east-1:123456789012:key/example',
             '123456789012', 'kms:key', true, '');
        INSERT INTO aws.action_evaluation_routes VALUES
            ('sts:AssumeRole', 'resource_model'),
            ('kms:Decrypt', 'resource_model'),
            ('iam:DeleteRole', 'identity_final');
        INSERT INTO aws.direct_grant_permissions VALUES
            ('arn:aws:iam::123456789012:user/bob', '123456789012',
             'sts:AssumeRole', 'arn:aws:iam::123456789012:role/direct',
             '123456789012', 'iam:role', 'resource_policy_exact',
             'require_allow', '', 'arn:aws:iam::123456789012:role/direct',
             'arn:aws:iam::123456789012:role/direct', true, false, false),
            ('arn:aws:iam::123456789012:user/alice', '123456789012',
             'kms:Decrypt',
             'arn:aws:kms:us-east-1:123456789012:key/example',
             '123456789012', 'kms:key', 'resource_policy_exact',
             'deny_only', '',
             'arn:aws:kms:us-east-1:123456789012:key/example',
             'arn:aws:kms:us-east-1:123456789012:key/example',
             true, false, false),
            ('arn:aws:iam::210987654321:user/bob', '210987654321',
             'sts:AssumeRole', 'arn:aws:iam::210987654321:role/other',
             '210987654321', 'iam:role', 'resource_policy_exact',
             'require_allow', '', 'arn:aws:iam::210987654321:role/other',
             'arn:aws:iam::210987654321:role/other', true, false, false);
        """
    )
    lookup = AWSLookup(con)

    rows = list(
        lookup.iter_role_resource_model_permissions_for_account(
            "123456789012"
        )
    )

    assert {(row[2], row[3]) for row in rows} == {
        ("sts:AssumeRole", "arn:aws:iam::123456789012:role/app"),
        ("sts:AssumeRole", "arn:aws:iam::123456789012:role/worker"),
    }
    assert [
        row[3]
        for row in lookup.iter_role_direct_grant_permissions_for_account(
            "123456789012"
        )
    ] == ["arn:aws:iam::123456789012:role/direct"]
    assert [
        (row[2], row[3])
        for row in lookup.iter_kms_resource_model_permissions_for_account(
            "123456789012"
        )
    ] == [
        (
            "kms:Decrypt",
            "arn:aws:kms:us-east-1:123456789012:key/example",
        )
    ]
    assert [
        (row[2], row[3])
        for row in lookup.iter_kms_direct_grant_permissions_for_account(
            "123456789012"
        )
    ] == [
        (
            "kms:Decrypt",
            "arn:aws:kms:us-east-1:123456789012:key/example",
        )
    ]


def test_principal_policy_relationships_lookup_is_account_batched() -> None:
    con = duckdb.connect(":memory:")
    con.execute(
        """CREATE SCHEMA aws;
        CREATE TABLE aws.policy_attachments (
            account_id VARCHAR,
            entity_type VARCHAR,
            entity_arn VARCHAR,
            policy_arn VARCHAR
        );
        CREATE TABLE aws.permission_boundaries (
            principal_arn VARCHAR,
            boundary_policy_arn VARCHAR
        );
        INSERT INTO aws.policy_attachments VALUES
            ('123456789012', 'Role',
             'arn:aws:iam::123456789012:role/app',
             'arn:aws:iam::123456789012:policy/application'),
            ('123456789012', 'Group',
             'arn:aws:iam::123456789012:group/admins',
             'arn:aws:iam::123456789012:policy/application'),
            ('210987654321', 'User',
             'arn:aws:iam::210987654321:user/other',
             'arn:aws:iam::210987654321:policy/other');
        INSERT INTO aws.permission_boundaries VALUES
            ('arn:aws:iam::123456789012:user/alice',
             'arn:aws:iam::123456789012:policy/boundary'),
            ('arn:aws:iam::210987654321:user/other',
             'arn:aws:iam::210987654321:policy/boundary');
        """
    )

    lookup = AWSLookup(con)

    assert set(lookup.principal_policy_relationships("123456789012")) == {
        (
            "attachment",
            "arn:aws:iam::123456789012:policy/application",
            "arn:aws:iam::123456789012:role/app",
        ),
        (
            "boundary",
            "arn:aws:iam::123456789012:policy/boundary",
            "arn:aws:iam::123456789012:user/alice",
        ),
    }


def test_s3_authorization_context_and_principal_inventory_lookups() -> None:
    con = duckdb.connect(":memory:")
    con.execute("CREATE SCHEMA aws")
    con.execute(
        """
        CREATE TABLE aws.principal_condition_context (
            principal_arn VARCHAR,
            account_id VARCHAR,
            principal_type VARCHAR
        );
        CREATE TABLE aws.s3_bucket_authorization_context (
            bucket_arn VARCHAR,
            account_id VARCHAR,
            object_ownership VARCHAR,
            ignore_public_acls BOOLEAN,
            restrict_public_buckets BOOLEAN,
            resource_tags JSON,
            resource_tags_known BOOLEAN
        );
        INSERT INTO aws.principal_condition_context VALUES
            ('arn:aws:iam::123456789012:user/alice', '123456789012', 'IAMUser'),
            ('arn:aws:iam::123456789012:role/app', '123456789012', 'AssumedRole'),
            ('arn:aws:iam::210987654321:user/bob', '210987654321', 'IAMUser');
        INSERT INTO aws.s3_bucket_authorization_context VALUES
            ('arn:aws:s3:::example', '123456789012',
             'BucketOwnerPreferred', true, true,
             json('[{"Key":"Team","Value":"engineering"}]'), true);
        """
    )
    lookup = AWSLookup(con)

    assert lookup.iam_principals() == [
        (
            "arn:aws:iam::123456789012:role/app",
            "123456789012",
            "AssumedRole",
        ),
        (
            "arn:aws:iam::123456789012:user/alice",
            "123456789012",
            "IAMUser",
        ),
        (
            "arn:aws:iam::210987654321:user/bob",
            "210987654321",
            "IAMUser",
        ),
    ]
    assert lookup.s3_bucket_authorization_context(
        "arn:aws:s3:::example",
        "123456789012",
    ) == (
        "BucketOwnerPreferred",
        True,
        True,
        '[{"Key":"Team","Value":"engineering"}]',
        True,
    )


def test_s3_authorization_context_tolerates_omitted_optional_columns() -> None:
    con = duckdb.connect(":memory:")
    con.execute("CREATE SCHEMA aws")
    con.execute(
        """
        CREATE TABLE aws.s3_bucket_authorization_context (
            bucket_arn VARCHAR,
            account_id VARCHAR,
            object_ownership VARCHAR,
            ignore_public_acls BOOLEAN,
            restrict_public_buckets BOOLEAN
        );
        INSERT INTO aws.s3_bucket_authorization_context VALUES
            ('arn:aws:s3:::example', '123456789012',
             NULL, false, false);
        """
    )

    assert AWSLookup(con).s3_bucket_authorization_context(
        "arn:aws:s3:::example",
        "123456789012",
    ) == (None, False, False, "[]", False)


def test_ssm_managed_instance_lookup_matches_account_region_and_id() -> None:
    con = duckdb.connect(":memory:")
    con.execute("CREATE SCHEMA aws")
    con.execute(
        """
        CREATE TABLE aws.ssm_managed_instances (
            account_id VARCHAR,
            region VARCHAR,
            instance_information JSON
        );
        INSERT INTO aws.ssm_managed_instances VALUES
            ('123456789012', 'us-east-1', '{"InstanceId":"i-managed"}');
        """
    )
    lookup = AWSLookup(con)

    assert lookup.is_ssm_managed_instance(
        "123456789012", "us-east-1", "i-managed"
    ) == (True,)
    assert lookup.is_ssm_managed_instance(
        "123456789012", "eu-west-1", "i-managed"
    ) == (False,)


def test_provisional_permission_lookups_by_principal_resource_and_account() -> None:
    con = duckdb.connect(":memory:")
    con.execute("CREATE SCHEMA aws")
    con.execute(
        """
        CREATE TABLE aws.principal_permission_edges (
            principal_arn VARCHAR,
            principal_account_id VARCHAR,
            action VARCHAR,
            resource_arn VARCHAR,
            resource_account_id VARCHAR,
            resource_type VARCHAR,
            resource_has_policy BOOLEAN,
            conditions VARCHAR
        );
        CREATE TABLE aws.action_evaluation_routes (
            action VARCHAR,
            evaluation_owner VARCHAR
        );
        INSERT INTO aws.principal_permission_edges VALUES
            ('arn:aws:iam::123456789012:user/alice', '123456789012',
             's3:GetObject', 'arn:aws:s3:::example/object.txt',
             '123456789012', 's3:object', true, '[{"source":"identity"}]'),
            ('arn:aws:iam::123456789012:role/app', '123456789012',
             'lambda:InvokeFunction',
             'arn:aws:lambda:us-east-1:123456789012:function:example',
             '123456789012', 'lambda:function', false, ''),
            ('arn:aws:iam::123456789012:user/alice', '123456789012',
             's3:ListAllMyBuckets', 'arn:aws:iam::123456789012:root',
             '123456789012', 'aws:account', false, ''),
            ('arn:aws:iam::123456789012:role/app', '123456789012',
             'ec2:TerminateInstances',
             'arn:aws:ec2:us-east-1:123456789012:instance/i-example',
             '123456789012', 'ec2:instance', false, ''),
            ('arn:aws:iam::123456789012:role/app', '123456789012',
             'ec2:AttachVolume',
             'arn:aws:ec2:us-east-1:123456789012:instance/i-example',
             '123456789012', 'ec2:instance', false, ''),
            ('arn:aws:iam::123456789012:role/app', '123456789012',
             'ssm:SendCommand',
             'arn:aws:ec2:us-east-1:123456789012:instance/i-example',
             '123456789012', 'ec2:instance', false, '');
        INSERT INTO aws.action_evaluation_routes VALUES
            ('s3:GetObject', 'resource_model'),
            ('lambda:InvokeFunction', 'resource_model'),
            ('s3:ListAllMyBuckets', 'identity_final'),
            ('ec2:TerminateInstances', 'identity_final'),
            ('ec2:AttachVolume', 'identity_final'),
            ('ssm:SendCommand', 'resource_model');
        CREATE TABLE aws.principal_evaluation_permissions AS
        SELECT *
        FROM aws.principal_permission_edges
        WHERE action = 's3:GetObject';
        """
    )
    lookup = AWSLookup(con)

    principal_rows = lookup.principal_permissions(
        "arn:aws:iam::123456789012:user/alice"
    )
    assert len(principal_rows) == 2
    get_object_row = next(row for row in principal_rows if row[2] == "s3:GetObject")
    assert lookup.principal_evaluation_permissions(
        "arn:aws:iam::123456789012:user/alice",
    ) == [get_object_row]
    assert list(
        lookup.iter_principal_evaluation_permissions_for_account(
            "123456789012",
            batch_size=1,
        )
    ) == [get_object_row]

    object_rows = lookup.permissions_for_resource("arn:aws:s3:::example/object.txt")
    assert object_rows == [get_object_row]
    assert lookup.resource_model_permissions_for_resource(
        "arn:aws:s3:::example/object.txt",
    ) == [get_object_row]
    assert object_rows[0][6] is True
    assert object_rows[0][7] == '[{"source":"identity"}]'

    account_rows = lookup.permissions_for_account("123456789012")
    assert account_rows == [
        next(row for row in principal_rows if row[2] == "s3:ListAllMyBuckets")
    ]
    assert lookup.permissions_for_resource("arn:aws:s3:::missing") == []
    assert lookup.resource_model_permissions_for_resource(
        "arn:aws:s3:::missing",
    ) == []
    assert lookup.resource_model_permissions_for_resource(
        "arn:aws:s3:::example/object.txt",
        frozenset(),
    ) == [get_object_row]
    ec2_rows = lookup.resource_model_permissions_for_resource(
        "arn:aws:ec2:us-east-1:123456789012:instance/i-example",
        EC2_VOLUME_SWAP_ACTIONS,
    )
    assert {row[2] for row in ec2_rows} == {
        "ec2:AttachVolume",
        "ssm:SendCommand",
    }


def test_identity_final_permissions_stream_once_in_dispatch_order() -> None:
    con = duckdb.connect(":memory:")
    con.execute("CREATE SCHEMA aws")
    con.execute(
        """
        CREATE TABLE aws.principal_permission_edges (
            principal_arn VARCHAR,
            principal_account_id VARCHAR,
            action VARCHAR,
            resource_arn VARCHAR,
            resource_account_id VARCHAR,
            resource_type VARCHAR,
            resource_has_policy BOOLEAN,
            conditions VARCHAR
        );
        CREATE TABLE aws.action_evaluation_routes (
            action VARCHAR,
            evaluation_owner VARCHAR
        );
        INSERT INTO aws.action_evaluation_routes VALUES
            ('ec2:CreateImage', 'identity_final'),
            ('iam:UpdateAccessKey', 'identity_final'),
            ('lambda:InvokeFunction', 'resource_model'),
            ('iam:PassRole', 'principal_model'),
            ('s3:ListAllMyBuckets', 'identity_final');
        INSERT INTO aws.principal_permission_edges VALUES
            ('arn:aws:iam::123456789012:user/alice', '123456789012',
             'ec2:CreateImage',
             'arn:aws:ec2:us-east-1:123456789012:instance/i-1',
             '123456789012', 'ec2:instance', false, '[{"scope":"identity"}]'),
            ('arn:aws:iam::123456789012:user/alice', '123456789012',
             's3:ListAllMyBuckets', 'arn:aws:iam::123456789012:root',
             '123456789012', 'aws:account', false, ''),
            ('arn:aws:iam::123456789012:user/alice', '123456789012',
             'iam:UpdateAccessKey',
             'arn:aws:iam::123456789012:user/alice',
             NULL, 'iam:user', false, ''),
            ('arn:aws:iam::123456789012:user/alice', '123456789012',
             'lambda:InvokeFunction',
             'arn:aws:lambda:us-east-1:123456789012:function:example',
             '123456789012', 'lambda:function', true, ''),
            ('arn:aws:iam::123456789012:user/alice', '123456789012',
             'iam:PassRole', 'arn:aws:iam::123456789012:role/app',
             '123456789012', 'iam:role', false, ''),
            ('arn:aws:iam::123456789012:user/alice', '123456789012',
             'ec2:CreateImage',
             'arn:aws:ec2:us-east-1:210987654321:instance/i-cross',
             '210987654321', 'ec2:instance', false, '');
        """
    )
    lookup = AWSLookup(con)

    rows = list(
        lookup.iter_identity_final_permissions(
            "123456789012",
            batch_size=1,
        )
    )

    assert [row[2] for row in rows] == [
        "s3:ListAllMyBuckets",
        "ec2:CreateImage",
        "iam:UpdateAccessKey",
    ]
    assert rows[1][7] == '[{"scope":"identity"}]'
    assert list(
        lookup.iter_identity_final_permissions(
            principal_arn="arn:aws:iam::123456789012:user/alice",
            batch_size=1,
        )
    ) == rows
    assert (
        list(
            lookup.iter_identity_final_permissions(
                principal_arn="arn:aws:iam::123456789012:role/missing",
                batch_size=1,
            )
        )
        == []
    )
    assert con.execute("SELECT 1").fetchone() == (1,)


def test_identity_final_permission_stream_rejects_invalid_batch_size() -> None:
    lookup = AWSLookup(duckdb.connect(":memory:"))

    with pytest.raises(ValueError, match="batch_size must be greater than zero"):
        list(lookup.iter_identity_final_permissions(batch_size=0))


def test_account_evaluation_streams_reject_invalid_batch_size() -> None:
    lookup = AWSLookup(duckdb.connect(":memory:"))

    with pytest.raises(ValueError, match="batch_size must be greater than zero"):
        list(
            lookup.iter_principal_evaluation_permissions_for_account(
                "123456789012",
                batch_size=0,
            )
        )
    with pytest.raises(ValueError, match="batch_size must be greater than zero"):
        list(
            lookup.iter_role_resource_model_permissions_for_account(
                "123456789012",
                batch_size=0,
            )
        )
    with pytest.raises(ValueError, match="batch_size must be greater than zero"):
        list(
            lookup.iter_role_direct_grant_permissions_for_account(
                "123456789012",
                batch_size=0,
            )
        )
    with pytest.raises(ValueError, match="batch_size must be greater than zero"):
        list(
            lookup.iter_eks_composition_permissions_for_account(
                "123456789012",
                batch_size=0,
            )
        )


def test_direct_grant_permission_stream_is_bounded_and_returns_raw_rows() -> None:
    con = duckdb.connect(":memory:")
    con.execute("CREATE SCHEMA aws")
    con.execute(
        """
        CREATE TABLE aws.direct_grant_permissions (
            principal_arn VARCHAR,
            principal_account_id VARCHAR,
            action VARCHAR,
            resource_arn VARCHAR,
            resource_account_id VARCHAR,
            resource_type VARCHAR,
            authorization_source VARCHAR,
            boundary_mode VARCHAR,
            conditions VARCHAR,
            evaluation_arn VARCHAR,
            policy_resource_arn VARCHAR,
            resource_has_policy BOOLEAN,
            requires_python_evaluation BOOLEAN,
            contains_policy_variables BOOLEAN
        );
        INSERT INTO aws.direct_grant_permissions VALUES
            ('arn:aws:iam::123456789012:user/alice', '123456789012',
             'lambda:InvokeFunction',
             'arn:aws:lambda:us-east-1:123456789012:function:example',
             '123456789012', 'lambda:function', 'resource_policy_exact',
             'deny_only',
             '[{"source":"resource"}]',
             'arn:aws:lambda:us-east-1:123456789012:function:example',
             'arn:aws:lambda:us-east-1:123456789012:function:example',
             true, false, false),
            ('arn:aws:iam::123456789012:role/app', '123456789012',
             'lambda:InvokeFunction',
             'arn:aws:lambda:us-east-1:123456789012:function:example',
             '123456789012', 'lambda:function', 'resource_policy_exact',
             'deny_only', '',
             'arn:aws:lambda:us-east-1:123456789012:function:example',
             'arn:aws:lambda:us-east-1:123456789012:function:example',
             true, false, false);
        """
    )
    lookup = AWSLookup(con)

    rows = list(
        lookup.iter_direct_grant_permissions_for_resource(
            "arn:aws:lambda:us-east-1:123456789012:function:example",
            batch_size=1,
        )
    )

    assert len(rows) == 2
    assert rows[0][8] == '[{"source":"resource"}]'
    assert con.execute("SELECT 1").fetchone() == (1,)
    with pytest.raises(ValueError, match="batch_size must be greater than zero"):
        list(
            lookup.iter_direct_grant_permissions_for_resource(
                "arn:aws:lambda:us-east-1:123456789012:function:example",
                batch_size=0,
            )
        )


def test_account_final_permission_stream_combines_identity_and_direct_rows() -> None:
    con = duckdb.connect(":memory:")
    con.execute("CREATE SCHEMA aws")
    con.execute(
        """
        CREATE TABLE aws.action_evaluation_routes (
            action VARCHAR,
            evaluation_owner VARCHAR
        );
        CREATE TABLE aws.principal_permission_edges (
            principal_arn VARCHAR,
            principal_account_id VARCHAR,
            action VARCHAR,
            resource_arn VARCHAR,
            resource_account_id VARCHAR,
            resource_type VARCHAR,
            resource_has_policy BOOLEAN,
            conditions VARCHAR
        );
        CREATE TABLE aws.direct_grant_permissions (
            principal_arn VARCHAR,
            principal_account_id VARCHAR,
            action VARCHAR,
            resource_arn VARCHAR,
            resource_account_id VARCHAR,
            resource_type VARCHAR,
            authorization_source VARCHAR,
            boundary_mode VARCHAR,
            conditions VARCHAR,
            evaluation_arn VARCHAR,
            policy_resource_arn VARCHAR,
            resource_has_policy BOOLEAN,
            requires_python_evaluation BOOLEAN,
            contains_policy_variables BOOLEAN
        );
        CREATE TABLE aws.s3_identity_fast_permissions (
            principal_arn VARCHAR,
            principal_account_id VARCHAR,
            action VARCHAR,
            resource_arn VARCHAR,
            resource_account_id VARCHAR,
            resource_type VARCHAR,
            resource_has_policy BOOLEAN,
            conditions VARCHAR
        );
        INSERT INTO aws.action_evaluation_routes VALUES
            ('lambda:UpdateFunctionCode', 'identity_final');
        INSERT INTO aws.principal_permission_edges VALUES
            ('arn:aws:iam::123456789012:user/alice', '123456789012',
             'lambda:UpdateFunctionCode',
             'arn:aws:lambda:us-east-1:123456789012:function:example',
             '123456789012', 'lambda:function', true,
             '[{"source":"identity"}]');
        INSERT INTO aws.direct_grant_permissions VALUES
            ('arn:aws:iam::123456789012:user/alice', '123456789012',
             'lambda:InvokeFunction',
             'arn:aws:lambda:us-east-1:210987654321:function:example',
             '210987654321', 'lambda:function', 'resource_policy_exact',
             'deny_only',
             '[{"source":"resource"}]',
             'arn:aws:lambda:us-east-1:210987654321:function:example',
             'arn:aws:lambda:us-east-1:210987654321:function:example',
             true, false, false),
            ('arn:aws:iam::123456789012:user/alice', '123456789012',
             'kms:Decrypt',
             'arn:aws:kms:us-east-1:123456789012:key/example',
             '123456789012', 'kms:key', 'kms_grant', 'deny_only', '',
             'arn:aws:kms:us-east-1:123456789012:key/example',
             'arn:aws:kms:us-east-1:123456789012:key/example',
             true, false, false);
        INSERT INTO aws.s3_identity_fast_permissions VALUES
            ('arn:aws:iam::123456789012:user/alice', '123456789012',
             's3:GetObject', 'arn:aws:s3:::example/file.txt',
             '123456789012', 's3:object', false, ''),
            ('arn:aws:iam::210987654321:user/bob', '210987654321',
             's3:GetObject', 'arn:aws:s3:::other/file.txt',
             '210987654321', 's3:object', false, '');
        """
    )
    lookup = AWSLookup(con)

    rows = list(
        lookup.iter_final_permissions_for_account(
            "123456789012",
            direct_resource_types=("iam:role", "lambda:function"),
            batch_size=1,
        )
    )

    assert [row[2] for row in rows] == [
        "lambda:UpdateFunctionCode",
        "lambda:InvokeFunction",
        "s3:GetObject",
    ]
    assert rows[0][7] == '[{"source":"identity"}]'
    assert rows[1][7] == '[{"source":"resource"}]'
    assert rows[1][4] == "210987654321"
    with pytest.raises(ValueError, match="batch_size must be greater than zero"):
        list(
            lookup.iter_final_permissions_for_account(
                "123456789012",
                direct_resource_types=("lambda:function",),
                batch_size=0,
            )
        )


def test_resource_policy_statement_lookup_resolves_parent_policy() -> None:
    con = duckdb.connect(":memory:")
    con.execute("CREATE SCHEMA aws")
    con.execute(
        """
        CREATE TABLE aws.resource_policy_statements (
            statement_id VARCHAR,
            policy_eval_type VARCHAR,
            policy_resource_arn VARCHAR,
            resource_type VARCHAR,
            resource_account_id VARCHAR,
            statement_json JSON,
            effect VARCHAR,
            principal_json JSON,
            condition JSON,
            has_action BOOLEAN,
            has_not_action BOOLEAN,
            has_resource BOOLEAN,
            has_not_resource BOOLEAN
        );
        INSERT INTO aws.resource_policy_statements VALUES
            ('bucket:0', 'resource', 'arn:aws:s3:::example', 's3:bucket',
             '123456789012',
             '{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::example/*"}',
             'Allow', '"*"', NULL, true, false, true, false),
            ('lambda:0', 'resource',
             'arn:aws:lambda:us-east-1:123456789012:function:example',
             'lambda:function', '123456789012',
             '{"Effect":"Deny","Action":"lambda:InvokeFunction","Resource":"*"}',
             'Deny', '"*"', NULL, true, false, true, false),
            ('kms:0', 'resource',
             'arn:aws:kms:us-east-1:123456789012:key/example',
             'kms:key', '123456789012',
             '{"Effect":"Allow","Action":"kms:Decrypt","Resource":"*"}',
             'Allow', '"*"', NULL, true, false, true, false);
        """
    )
    lookup = AWSLookup(con)

    rows = lookup.resource_policy_statements("arn:aws:s3:::example/object.txt")
    assert len(rows) == 1
    assert rows[0][0] == "bucket:0"
    assert rows[0][2] == "arn:aws:s3:::example"
    assert rows[0][8] is None

    exact_rows = lookup.resource_policy_statements(
        "arn:aws:lambda:us-east-1:123456789012:function:example"
    )
    assert [row[0] for row in exact_rows] == ["lambda:0"]
    assert [
        row[0]
        for row in lookup.iter_kms_resource_policy_statements_for_account(
            "123456789012"
        )
    ] == ["kms:0"]


def test_direct_grant_constraint_statement_lookups() -> None:
    con = duckdb.connect(":memory:")
    con.execute("CREATE SCHEMA aws")
    con.execute(
        """
        CREATE TABLE aws.policy_statements (
            statement_id VARCHAR,
            policy_eval_type VARCHAR,
            principal_arn VARCHAR,
            policy_identifier VARCHAR,
            statement_json JSON,
            condition JSON
        );
        CREATE TABLE aws.permission_boundary_statements (
            statement_id VARCHAR,
            policy_eval_type VARCHAR,
            principal_arn VARCHAR,
            policy_identifier VARCHAR,
            statement_json JSON,
            condition JSON
        );
        CREATE TABLE aws.organization_policy_statements (
            statement_id VARCHAR,
            policy_eval_type VARCHAR,
            target_account_id VARCHAR,
            attachment_target_id VARCHAR,
            policy_id VARCHAR,
            statement_json JSON,
            condition JSON
        );
        CREATE TABLE aws.effective_organization_policy_accounts (
            policy_eval_type VARCHAR,
            target_account_id VARCHAR,
            attachment_target_id VARCHAR,
            policy_document JSON
        );
        INSERT INTO aws.policy_statements VALUES
            ('identity:0', 'identity',
             'arn:aws:iam::123456789012:user/alice', 'inline',
             '{"Effect":"Deny","Action":"sts:AssumeRole","Resource":"*"}',
             NULL);
        INSERT INTO aws.permission_boundary_statements VALUES
            ('boundary:0', 'permissions_boundary',
             'arn:aws:iam::123456789012:user/alice', 'boundary',
             '{"Effect":"Allow","Action":"sts:AssumeRole","Resource":"*"}',
             NULL);
        INSERT INTO aws.organization_policy_statements VALUES
            ('scp:0', 'scp', '123456789012', 'r-root', 'p-scp',
             '{"Effect":"Allow","Action":"*","Resource":"*"}', NULL);
        INSERT INTO aws.effective_organization_policy_accounts VALUES
            ('scp', '123456789012', 'r-root', '{"Statement":[]}'),
            ('scp', '123456789012', 'ou-apps', '{"Statement":[]}'),
            ('scp', '123456789012', 'ignored', NULL);
        """
    )
    lookup = AWSLookup(con)

    principal_rows = lookup.principal_constraint_statements(
        "arn:aws:iam::123456789012:user/alice"
    )
    assert len(principal_rows) == 2
    assert tuple(row.evaluation_type for row in principal_rows) == (
        "identity",
        "permissions_boundary",
    )

    organization_rows = lookup.organization_constraint_statements("scp", "123456789012")
    assert tuple(row.evaluation_scope for row in organization_rows) == ("r-root",)
    assert set(lookup.organization_policy_scopes("scp", "123456789012")) == {
        "ou-apps",
        "r-root",
    }


def test_condition_context_uses_principal_and_resource_organization_data() -> None:
    con = duckdb.connect(":memory:")
    con.execute("CREATE SCHEMA aws")
    con.execute(
        """
        CREATE TABLE aws.account_organization_context (
            account_id VARCHAR,
            org_id VARCHAR,
            org_path VARCHAR,
            management_account_id VARCHAR
        );
        CREATE TABLE aws.principal_condition_context (
            principal_arn VARCHAR,
            account_id VARCHAR,
            principal_type VARCHAR,
            username VARCHAR,
            userid VARCHAR,
            tags JSON,
            principal_tags_known BOOLEAN,
            org_id VARCHAR,
            org_path VARCHAR
        );
        INSERT INTO aws.account_organization_context VALUES
            ('123456789012', 'o-principal', 'o-principal/r-root/ou-users/',
             '123456789012'),
            ('210987654321', 'o-resource', 'o-resource/r-root/ou-apps/',
             '210987654321');
        INSERT INTO aws.principal_condition_context VALUES
            ('arn:aws:iam::123456789012:user/alice', '123456789012',
             'IAMUser', 'alice', 'AIDAALICE',
             '[{"Key":"Team","Value":"platform"}]', true,
             'o-principal', 'o-principal/r-root/ou-users/'),
            ('arn:aws:iam::210987654321:role/application', '210987654321',
             'AssumedRole', NULL, 'AROAAPPLICATION',
             '[{"Key":"Team","Value":"engineering"}]', false,
             'o-resource', 'o-resource/r-root/ou-apps/');
        """
    )

    lookup = AWSLookup(con)
    principal_values = lookup.principal_condition_values(
        "arn:aws:iam::123456789012:user/alice"
    )
    assert principal_values == (
        "123456789012",
        "IAMUser",
        "alice",
        "AIDAALICE",
        '[{"Key":"Team","Value":"platform"}]',
        True,
        "o-principal",
        "o-principal/r-root/ou-users/",
    )
    assert (
        lookup.principal_condition_values("arn:aws:iam::123456789012:role/missing")
        is None
    )
    assert lookup.principal_resource_tags(
        "arn:aws:iam::210987654321:role/application"
    ) == '[{"Key":"Team","Value":"engineering"}]'
    assert (
        lookup.principal_resource_tags(
            "arn:aws:iam::210987654321:role/missing"
        )
        is None
    )
    context = EvaluationContext.from_principal(
        lookup=lookup,
        principal_arn="arn:aws:iam::123456789012:user/alice",
    ).with_resource_account(lookup, "210987654321")

    assert context.principal_account_id == "123456789012"
    assert context.principal_org_id == "o-principal"
    assert context.principal_org_paths == ["o-principal/r-root/ou-users/"]
    assert context.principal_type == "IAMUser"
    assert context.username == "alice"
    assert context.user_id == "AIDAALICE"
    assert context.resource_account_id == "210987654321"
    assert context.resource_org_id == "o-resource"
    assert context.resource_org_paths == ["o-resource/r-root/ou-apps/"]
    assert context.principal_tags == {"team": ["platform"]}
    assert context.resource_tags is None
    assert context.with_resource_principal(
        lookup,
        "arn:aws:iam::123456789012:user/alice",
    ).resource_tags == {"team": ["platform"]}
    assert context.with_resource_principal(
        lookup,
        "arn:aws:iam::210987654321:role/application",
    ).resource_tags == {"team": ["engineering"]}


def test_kms_key_lookup_resolves_arn_id_and_alias() -> None:
    con = duckdb.connect(":memory:")
    con.execute("CREATE SCHEMA aws")
    con.execute(
        """
        CREATE TABLE aws.kms_keys (
            account_id VARCHAR,
            region VARCHAR,
            key_metadata JSON,
            aliases JSON
        );
        INSERT INTO aws.kms_keys VALUES (
            '123456789012',
            'us-east-1',
            '{"Arn":"arn:aws:kms:us-east-1:123456789012:key/key-id",'
                '"KeyId":"key-id","KeyManager":"CUSTOMER",'
                '"KeyState":"Enabled"}',
            '[{"AliasName":"alias/application",'
                '"AliasArn":"arn:aws:kms:us-east-1:123456789012:'
                'alias/application"}]'
        );
        """
    )
    lookup = AWSLookup(con)
    expected = (
        "arn:aws:kms:us-east-1:123456789012:key/key-id",
        "CUSTOMER",
    )

    assert lookup.kms_key(expected[0], "123456789012", "us-east-1") == expected
    assert lookup.kms_key("key-id", "123456789012", "us-east-1") == expected
    assert lookup.kms_key("alias/application", "123456789012", "us-east-1") == expected
    assert list(
        lookup.iter_kms_key_managers_for_account("123456789012")
    ) == [expected]
    assert list(
        lookup.iter_kms_key_contexts_for_account("123456789012")
    ) == [(expected[0], expected[1], "Enabled")]


def test_account_exists_is_bounded_to_collected_accounts() -> None:
    con = duckdb.connect(":memory:")
    con.execute("CREATE SCHEMA aws")
    con.execute("CREATE TABLE aws.accounts (account_id VARCHAR)")
    con.execute("INSERT INTO aws.accounts VALUES ('123456789012')")
    lookup = AWSLookup(con)

    assert lookup.account_exists("123456789012") == (True,)
    assert lookup.account_exists("210987654321") == (False,)
