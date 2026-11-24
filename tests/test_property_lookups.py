import duckdb
import pytest

from openhound_aws.lookup import AWSLookup
from openhound_aws.statements import EvaluationContext


def test_lookup_initialization_does_not_query_permission_data() -> None:
    class NoQueryConnection:
        def execute(self, *_args, **_kwargs):
            raise AssertionError("AWSLookup initialization must not execute SQL")

    AWSLookup(NoQueryConnection())  # type: ignore[arg-type]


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


def test_organization_account_name_lookup() -> None:
    con = duckdb.connect(":memory:")
    con.execute(
        """CREATE SCHEMA aws;
        CREATE TABLE aws.organization_relationships (
            child_id VARCHAR,
            child_type VARCHAR,
            child_name VARCHAR
        );
        INSERT INTO aws.organization_relationships VALUES
            ('123456789012', 'ACCOUNT', 'Production'),
            ('123456789012', 'ACCOUNT', NULL);
        """
    )

    assert AWSLookup(con).organization_account_name("123456789012") == "Production"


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


def test_s3_constraint_statement_lookups() -> None:
    con = duckdb.connect(":memory:")
    con.execute("CREATE SCHEMA aws")
    con.execute(
        """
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
        INSERT INTO aws.principal_constraint_inputs VALUES
            ('arn:aws:iam::123456789012:user/alice', TRUE,
             '123456789012', 'IAMUser', 'alice', 'AIDAALICE', '[]', TRUE,
             NULL, NULL, TRUE, 'identity:0', 'identity', 'inline', 'inline',
             '{"Effect":"Deny","Action":"sts:AssumeRole","Resource":"*"}',
             NULL, NULL),
            ('arn:aws:iam::123456789012:user/alice', TRUE,
             '123456789012', 'IAMUser', 'alice', 'AIDAALICE', '[]', TRUE,
             NULL, NULL, TRUE, 'boundary:0', 'permissions_boundary',
             'boundary', 'boundary',
             '{"Effect":"Allow","Action":"sts:AssumeRole","Resource":"*"}',
             NULL, NULL);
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
    assert (
        lookup.principal_resource_tags("arn:aws:iam::210987654321:role/application")
        == '[{"Key":"Team","Value":"engineering"}]'
    )
    assert (
        lookup.principal_resource_tags("arn:aws:iam::210987654321:role/missing") is None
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


def test_account_exists_is_bounded_to_collected_accounts() -> None:
    con = duckdb.connect(":memory:")
    con.execute("CREATE SCHEMA aws")
    con.execute("CREATE TABLE aws.accounts (account_id VARCHAR)")
    con.execute("INSERT INTO aws.accounts VALUES ('123456789012')")
    lookup = AWSLookup(con)

    assert lookup.account_exists("123456789012") == (True,)
    assert lookup.account_exists("210987654321") == (False,)


@pytest.mark.parametrize(
    ("method", "arguments", "limit"),
    [
        ("account_organization", ("account",), 128),
        ("principal_condition_values", ("principal",), 16384),
        ("principal_resource_tags", ("principal",), 16384),
        ("resource_condition_tags", ("resource",), 256),
        ("iam_principal_exists", ("principal",), 16384),
        ("role_trusted_services", ("account",), 2),
        ("instance_profile_role", ("account", "profile"), 128),
        ("account_exists", ("account",), 128),
        ("permission_boundary", ("principal",), 16384),
        ("policy_document", ("policy",), 256),
        ("principal_policy_relationships", ("account",), 2),
        ("group", ("account", "group"), 128),
        ("account_permission_rows", ("account",), 2),
        ("principal_constraint_statements", ("principal",), 256),
        ("organization_constraint_statements", ("scp", "account"), 128),
        ("organization_policy_scopes", ("scp", "account"), 128),
    ],
)
def test_lookup_caches_release_completed_lookups(method, arguments, limit) -> None:
    import gc
    import weakref

    class EmptyConnection:
        def execute(self, *_args, **_kwargs):
            return self

        def fetchone(self):
            return None

        def fetchall(self):
            return []

        def fetchmany(self, *_args):
            return []

        def cursor(self):
            return self

        def close(self):
            pass

    def run_conversion():
        lookup = AWSLookup(EmptyConnection())
        cached = getattr(lookup, method)
        first = cached(*arguments)
        assert cached(*arguments) is first
        assert cached.cache_info().maxsize == limit
        other_lookup = AWSLookup(EmptyConnection())
        assert getattr(other_lookup, method).cache_info().currsize == 0
        for index in range(limit + 1):
            cached(str(index), *arguments[1:])
        assert cached.cache_info().currsize == limit
        reference = weakref.ref(lookup)
        return reference

    reference = run_conversion()
    gc.collect()
    assert reference() is None, (
        "A completed lookup must not be retained by a class cache"
    )


def test_malformed_principal_tag_json_uses_existing_empty_fallback() -> None:
    context = EvaluationContext.from_principal_values(
        "arn:aws:iam::123456789012:user/alice",
        ("123456789012", "IAMUser", "alice", "AIDAALICE", '[{"Key":', True),
    )
    assert context.principal_tags == {}
    assert context.principal_account_id == "123456789012"
