import duckdb
import pytest

from openhound_aws.transforms import (
    LOOKUP_FINALIZATION_TRANSFORMS,
    PERMISSION_REQUEST_TRANSFORMS,
    POLICY_NORMALIZATION_TRANSFORMS,
    SERVICE_INPUT_TRANSFORMS,
    SQL_TRANSFORM_STAGES,
    SQL_TRANSFORMS_FILES,
    SQL_TRANSFORMS_PATH,
)

EXPECTED_LOOKUP_INDEXES = {
    (
        "effective_organization_policy_accounts",
        "effective_organization_policy_accounts_target_account_id_idx",
    ),
    (
        "instance_profile_roles",
        "instance_profile_roles_instance_profile_arn_idx",
    ),
    (
        "organization_policy_statements",
        "organization_policy_statements_target_account_id_idx",
    ),
    ("permission_boundaries", "permission_boundaries_principal_arn_idx"),
    (
        "principal_condition_context",
        "principal_condition_context_principal_arn_idx",
    ),
    (
        "principal_constraint_inputs",
        "principal_constraint_inputs_principal_arn_idx",
    ),
    (
        "resource_condition_context",
        "resource_condition_context_resource_arn_idx",
    ),
    ("role_trusted_services", "role_trusted_services_account_id_idx"),
}


def _setup_index_tables(con: duckdb.DuckDBPyConnection) -> None:
    con.execute(
        """
        CREATE SCHEMA aws;
        CREATE TABLE aws.principal_condition_context (principal_arn VARCHAR);
        CREATE TABLE aws.resource_condition_context (resource_arn VARCHAR);
        CREATE TABLE aws.principal_constraint_inputs (principal_arn VARCHAR);
        CREATE TABLE aws.permission_boundaries (principal_arn VARCHAR);
        CREATE TABLE aws.organization_policy_statements (
            target_account_id VARCHAR
        );
        CREATE TABLE aws.effective_organization_policy_accounts (
            target_account_id VARCHAR
        );
        CREATE TABLE aws.instance_profile_roles (instance_profile_arn VARCHAR);
        CREATE TABLE aws.role_trusted_services (account_id VARCHAR);
        """
    )


def test_lookup_indexes_run_after_lookup_tables() -> None:
    assert SQL_TRANSFORMS_FILES[-5:] == (
        "99_conversion_resource_contexts.sql",
        "105_service_permission_candidates.sql",
        "106_s3_object_permission_requests.sql",
        "106_conversion_s3_partitions.sql",
        "110_lookup_indexes.sql",
    )


def test_sql_transform_stages_preserve_the_complete_phase_order() -> None:
    assert SQL_TRANSFORM_STAGES == (
        ("policy normalization", POLICY_NORMALIZATION_TRANSFORMS),
        ("permission requests", PERMISSION_REQUEST_TRANSFORMS),
        ("service conversion inputs", SERVICE_INPUT_TRANSFORMS),
        ("lookup finalization", LOOKUP_FINALIZATION_TRANSFORMS),
    )
    assert SQL_TRANSFORMS_FILES == tuple(
        filename
        for _, stage_files in SQL_TRANSFORM_STAGES
        for filename in stage_files
    )
    assert len(SQL_TRANSFORMS_FILES) == 21


@pytest.mark.parametrize("with_objects", [False, True])
def test_s3_object_inventory_materialization_handles_optional_input(
    with_objects: bool,
) -> None:
    con = duckdb.connect()
    con.execute("CREATE SCHEMA aws")
    con.execute(
        """CREATE TABLE aws.resources_with_identities (
            arn VARCHAR,
            resource_type VARCHAR
        )"""
    )
    if with_objects:
        con.execute(
            """CREATE TABLE aws.s3_objects (
                bucket_arn VARCHAR,
                object JSON
            );
            INSERT INTO aws.s3_objects VALUES
                ('arn:aws:s3:::example', json('{"Key":"one.txt"}')),
                ('arn:aws:s3:::example', json('{"Key":"two.txt"}'));
            """
        )

    filename = "106_s3_object_permission_requests.sql"
    query = SQL_TRANSFORMS_PATH.joinpath(filename).read_text(
        encoding="utf-8"
    ).replace("__SCHEMA__", "aws")
    object_inventory_sql = query.split(
        "-- __OPENHOUND_TRANSFORM_SECTION__:object_inventory",
        maxsplit=1,
    )[1]
    con.execute(object_inventory_sql)

    rows = con.execute(
        """SELECT bucket_arn, object_arn
        FROM aws.s3_object_inventory
        ORDER BY object_arn"""
    ).fetchall()
    assert rows == (
        [
            ("arn:aws:s3:::example", "arn:aws:s3:::example/one.txt"),
            ("arn:aws:s3:::example", "arn:aws:s3:::example/two.txt"),
        ]
        if with_objects
        else []
    )


def test_lookup_index_transform_creates_expected_indexes() -> None:
    con = duckdb.connect()
    _setup_index_tables(con)

    query = SQL_TRANSFORMS_PATH.joinpath("110_lookup_indexes.sql").read_text(
        encoding="utf-8"
    )
    con.execute(query.replace("__SCHEMA__", "aws"))

    indexes = set(
        con.execute(
            """
            SELECT table_name, index_name
            FROM duckdb_indexes()
            WHERE schema_name = 'aws'
            """
        ).fetchall()
    )

    assert indexes == EXPECTED_LOOKUP_INDEXES


def test_optional_index_pressure_preserves_complete_tables(tmp_path) -> None:
    from openhound_aws.transforms import finalize_conversion_lookups

    with duckdb.connect(
        str(tmp_path / "indexes.db"), config={"memory_limit": "32MB", "threads": 1}
    ) as con:
        _setup_index_tables(con)
        con.execute("""INSERT INTO aws.principal_condition_context
            SELECT 'arn:' || i::VARCHAR || repeat('x', 256) FROM range(200000) t(i)""")
        finalize_conversion_lookups(con, "aws")
        assert con.execute(
            "SELECT count(*) FROM aws.principal_condition_context"
        ).fetchone() == (200000,)
        assert con.execute(
            "SELECT count(*) FROM duckdb_indexes() WHERE table_name = 'principal_condition_context'"
        ).fetchone() == (0,)
        # Other, affordable indexes still run after the large optional index.
        assert con.execute(
            "SELECT count(*) FROM duckdb_indexes() WHERE table_name = 'role_trusted_services'"
        ).fetchone() == (1,)
