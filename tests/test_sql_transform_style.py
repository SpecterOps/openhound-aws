import ast
import re
from pathlib import Path

SQL_TRANSFORM_PATH = (
    Path(__file__).parents[1] / "src" / "openhound_aws" / "sql"
)
TRANSFORM_MODULE_PATH = SQL_TRANSFORM_PATH.parent / "transforms.py"
WILDCARD_PROJECTION = re.compile(
    r"\bSELECT\s+(?:DISTINCT\s+)?(?:[A-Za-z_][A-Za-z0-9_]*\.)?\*",
    re.IGNORECASE,
)
WILDCARD_EXCLUSION = re.compile(r"\*\s+EXCLUDE\s*\(", re.IGNORECASE)
SYNTHETIC_DESCRIPTION_LABEL = re.compile(
    r"^-- (?:Purpose|Inputs?|Outputs?|Output grain|Authorization|Consumers):",
    re.MULTILINE,
)

NATIVE_REQUEST_TEMP_TABLES = {
    "61_native_program_setup.sql": {"native_authorization_sources"},
    "61_native_resource_program_batch.sql": {"native_authorization_source_programs"},
    "55_s3_direct_grant_candidates.sql": {
        "s3_direct_policy_candidates",
        "s3_acl_candidates",
    },
    "56_native_independent_permission_requests.sql": {
        "direct_resource_policy_action_target_matches",
        "direct_resource_policy_requests",
        "kms_grant_requests",
        "native_independent_permission_requests",
    },
}

IDENTITY_SELECTOR_TEMP_TABLES = {
    "action_patterns",
    "not_action_patterns",
    "resource_patterns",
    "not_resource_patterns",
}

UNUSED_SELECTOR_TABLES = {
    "boundary_action_patterns",
    "boundary_not_action_patterns",
    "boundary_resource_patterns",
    "boundary_not_resource_patterns",
    "organization_action_patterns",
    "organization_not_action_patterns",
    "organization_resource_patterns",
    "organization_not_resource_patterns",
}


def test_sql_transforms_use_explicit_projections() -> None:
    violations: list[str] = []

    for path in sorted(SQL_TRANSFORM_PATH.glob("*.sql")):
        sql = path.read_text(encoding="utf-8")
        if WILDCARD_PROJECTION.search(sql) or WILDCARD_EXCLUSION.search(sql):
            violations.append(path.name)

    assert violations == []


def test_transform_orchestration_references_existing_sql_files() -> None:
    tree = ast.parse(TRANSFORM_MODULE_PATH.read_text(encoding="utf-8"))
    referenced_files = {
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and node.value.endswith(".sql")
    }

    missing_files = sorted(
        filename
        for filename in referenced_files
        if not SQL_TRANSFORM_PATH.joinpath(filename).is_file()
    )

    assert missing_files == []


def test_sql_transform_descriptions_use_plain_language() -> None:
    violations = [
        path.name
        for path in sorted(SQL_TRANSFORM_PATH.glob("*.sql"))
        if SYNTHETIC_DESCRIPTION_LABEL.search(
            path.read_text(encoding="utf-8")
        )
    ]

    assert violations == []


def test_native_request_staging_tables_are_temporary() -> None:
    for filename, table_names in NATIVE_REQUEST_TEMP_TABLES.items():
        sql = SQL_TRANSFORM_PATH.joinpath(filename).read_text(encoding="utf-8")
        for table_name in table_names:
            assert f"OR REPLACE TEMP TABLE {table_name} AS" in sql
            assert f"OR REPLACE TABLE __SCHEMA__.{table_name} AS" not in sql


def test_native_independent_requests_do_not_copy_s3_candidates() -> None:
    filename = "56_native_independent_permission_requests.sql"
    sql = SQL_TRANSFORM_PATH.joinpath(filename).read_text(encoding="utf-8")
    request_sql = sql.split(
        "OR REPLACE TEMP TABLE native_independent_permission_requests AS",
        maxsplit=1,
    )[1]

    assert "FROM s3_direct_policy_candidates" not in request_sql
    assert "FROM s3_acl_candidates" not in request_sql


def test_native_independent_requests_are_dropped_after_consumption() -> None:
    sql = SQL_TRANSFORM_PATH.joinpath(
        "61_native_policy_evaluation.sql"
    ).read_text(encoding="utf-8")

    assert "DROP TABLE native_independent_permission_requests;" in sql


def test_identity_selector_patterns_are_bounded_preprocessing_scratch() -> None:
    selector_sql = SQL_TRANSFORM_PATH.joinpath(
        "50_policy_selector_patterns.sql"
    ).read_text(encoding="utf-8")
    route_sql = SQL_TRANSFORM_PATH.joinpath(
        "60_conversion_policy_routes.sql"
    ).read_text(encoding="utf-8")
    object_sql = SQL_TRANSFORM_PATH.joinpath(
        "106_s3_object_permission_requests.sql"
    ).read_text(encoding="utf-8")

    for table_name in IDENTITY_SELECTOR_TEMP_TABLES:
        assert f"OR REPLACE TEMP TABLE {table_name} AS" in selector_sql
        assert f"OR REPLACE TABLE {table_name} AS" not in selector_sql

    assert "DROP TABLE not_resource_patterns;" in route_sql
    for table_name in IDENTITY_SELECTOR_TEMP_TABLES - {
        "not_resource_patterns"
    }:
        assert f"DROP TABLE {table_name};" in object_sql


def test_unused_policy_ceiling_selector_tables_are_not_materialized() -> None:
    sql = SQL_TRANSFORM_PATH.joinpath(
        "50_policy_selector_patterns.sql"
    ).read_text(encoding="utf-8")

    for table_name in UNUSED_SELECTOR_TABLES:
        assert f"TABLE {table_name} AS" not in sql
