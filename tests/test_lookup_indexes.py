import duckdb
import pytest

from openhound_aws.transforms import (
    SQL_TRANSFORMS_FILES,
    SQL_TRANSFORMS_PATH,
)
from scripts.generate_preproc_phase_notebooks import _notebook_sections

EXPECTED_LOOKUP_INDEXES = {
    (
        "effective_organization_policy_accounts",
        "effective_organization_policy_accounts_target_account_id_idx",
    ),
    (
        "direct_grant_permissions",
        "direct_grant_permissions_resource_arn_idx",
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
        "permission_boundary_statements",
        "permission_boundary_statements_principal_arn_idx",
    ),
    ("policy_attachments", "policy_attachments_policy_arn_idx"),
    ("policy_statements", "policy_statements_principal_arn_idx"),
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
    (
        "principal_evaluation_permissions",
        "principal_evaluation_permissions_principal_arn_idx",
    ),
    (
        "principal_permission_edges",
        "principal_permission_edges_resource_arn_idx",
    ),
    (
        "principal_permission_edges",
        "principal_permission_edges_principal_arn_idx",
    ),
    (
        "principal_permission_edges",
        "principal_permission_edges_principal_account_id_idx",
    ),
    (
        "s3_bucket_authorization_context",
        "s3_bucket_authorization_context_bucket_arn_idx",
    ),
    (
        "s3_identity_fast_permissions",
        "s3_identity_fast_permissions_principal_arn_idx",
    ),
    ("role_trusted_services", "role_trusted_services_account_id_idx"),
    (
        "s3_object_permission_requests",
        "s3_object_permission_requests_bucket_arn_idx",
    ),
    ("s3_object_inventory", "s3_object_inventory_bucket_arn_idx"),
    ("s3_permission_candidates", "s3_permission_candidates_resource_arn_idx"),
}


def _setup_index_tables(con: duckdb.DuckDBPyConnection) -> None:
    con.execute(
        """
        CREATE SCHEMA aws;
        CREATE TABLE aws.principal_permission_edges (
            principal_arn VARCHAR,
            principal_account_id VARCHAR,
            resource_arn VARCHAR
        );
        CREATE TABLE aws.identity_resource_route_bundles (output_arn VARCHAR);
        CREATE TABLE aws.permission_resource_bundles (resource_arn VARCHAR);
        CREATE TABLE aws.principal_evaluation_permissions (principal_arn VARCHAR);
        CREATE TABLE aws.s3_permission_candidates (resource_arn VARCHAR);
        CREATE TABLE aws.s3_object_permission_requests (bucket_arn VARCHAR);
        CREATE TABLE aws.s3_object_inventory (bucket_arn VARCHAR);
        CREATE TABLE aws.s3_identity_fast_permissions (principal_arn VARCHAR);
        CREATE TABLE aws.direct_grant_permissions (
            principal_arn VARCHAR,
            resource_arn VARCHAR
        );
        CREATE TABLE aws.principal_condition_context (principal_arn VARCHAR);
        CREATE TABLE aws.resource_condition_context (resource_arn VARCHAR);
        CREATE TABLE aws.principal_constraint_inputs (principal_arn VARCHAR);
        CREATE TABLE aws.policy_statements (principal_arn VARCHAR);
        CREATE TABLE aws.permission_boundary_statements (principal_arn VARCHAR);
        CREATE TABLE aws.permission_boundaries (principal_arn VARCHAR);
        CREATE TABLE aws.s3_bucket_authorization_context (bucket_arn VARCHAR);
        CREATE TABLE aws.organization_policy_statements (
            target_account_id VARCHAR
        );
        CREATE TABLE aws.effective_organization_policy_accounts (
            target_account_id VARCHAR
        );
        CREATE TABLE aws.policy_attachments (policy_arn VARCHAR);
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


def test_permission_candidate_notebook_has_independent_sections() -> None:
    filename = "50_permission_candidates.sql"
    query = SQL_TRANSFORMS_PATH.joinpath(filename).read_text(encoding="utf-8")

    sections = _notebook_sections(filename, query)

    assert [name for name, _ in sections] == [
        f"{filename}:selector_patterns",
        f"{filename}:action_matching",
        f"{filename}:cross_account_s3_identity_matching",
        f"{filename}:resource_pattern_routing",
        f"{filename}:resource_universal_matching",
        f"{filename}:resource_exact_matching",
        f"{filename}:resource_wildcard_matching",
        f"{filename}:resource_variable_candidates",
        f"{filename}:not_resource_pattern_routing",
        f"{filename}:not_resource_static_matching",
        f"{filename}:candidate_bound_identity_denies",
        f"{filename}:statement_projection",
    ]
    assert all(section.endswith(";") for _, section in sections)


def test_s3_cross_account_gate_notebook_has_independent_sections() -> None:
    filename = "47_s3_cross_account_identity_targets.sql"
    query = SQL_TRANSFORMS_PATH.joinpath(filename).read_text(encoding="utf-8")

    sections = _notebook_sections(filename, query)

    assert [name for name, _ in sections] == [
        f"{filename}:policy_target_matching",
        f"{filename}:possible_allow_targets",
        f"{filename}:principal_allow_routes",
    ]
    assert all(section.endswith(";") for _, section in sections)


def test_s3_object_request_notebook_has_independent_sections() -> None:
    filename = "106_s3_object_permission_requests.sql"
    query = SQL_TRANSFORMS_PATH.joinpath(filename).read_text(encoding="utf-8")

    sections = _notebook_sections(filename, query)

    assert [name for name, _ in sections] == [
        f"{filename}:identity_actions",
        f"{filename}:policy_principal_routes",
        f"{filename}:bucket_request_routing",
        f"{filename}:object_inventory",
    ]
    assert all(section.endswith(";") for _, section in sections)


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
    sections = dict(_notebook_sections(filename, query))
    con.execute(sections[f"{filename}:object_inventory"])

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
