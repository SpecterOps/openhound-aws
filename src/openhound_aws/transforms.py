from pathlib import Path

import duckdb

from openhound_aws.permissions.catalog import PERMISSION_DEFINITIONS

AWS_ACTIONS_PATH = Path(__file__).parent / "data" / "aws_actionsv2.json"
AWS_ACTION_TARGETS_PATH = Path(__file__).parent / "data" / "aws_action_targets.json"
AWS_PRINCIPAL_EVALUATION_ACTIONS_PATH = (
    Path(__file__).parent / "data" / "aws_principal_evaluation_actions.json"
)
SQL_TRANSFORMS_PATH = Path(__file__).parent / "sql"

SQL_TRANSFORMS_FILES = (
    "00_catalogs_and_resources.sql",
    "10_policy_macros.sql",
    "20_policy_inputs.sql",
    "30_policy_statements.sql",
    "40_condition_evaluation.sql",
    "50_permission_candidates.sql",
    "60_identity_evaluation.sql",
    "70_boundary_evaluation.sql",
    "80_scp_evaluation.sql",
    "90_rcp_evaluation.sql",
    "95_final_permissions.sql",
    "98_service_relationships.sql",
    "99_lookup_tables.sql",
)


def _render_sql(query: str, schema: str) -> str:
    """TODO: Replace this with JINJA2? Not necessarily needed for now."""
    return (
        query.replace("__SCHEMA__", schema)
        .replace("__AWS_ACTIONS_PATH__", str(AWS_ACTIONS_PATH))
        .replace("__AWS_ACTION_TARGETS_PATH__", str(AWS_ACTION_TARGETS_PATH))
        .replace(
            "__AWS_PRINCIPAL_EVALUATION_ACTIONS_PATH__",
            str(AWS_PRINCIPAL_EVALUATION_ACTIONS_PATH),
        )
    )


def create_action_resource_types(
    con: duckdb.DuckDBPyConnection,
    schema: str,
) -> None:
    con.execute(
        f"""CREATE OR REPLACE TABLE {schema}.action_resource_types (
            action VARCHAR,
            resource_type VARCHAR
        )"""
    )
    con.executemany(
        f"INSERT INTO {schema}.action_resource_types VALUES (?, ?)",
        tuple(
            (definition.action, resource_type)
            for definition in PERMISSION_DEFINITIONS
            for resource_type in sorted(definition.resource_types)
        ),
    )


def transforms(con: duckdb.DuckDBPyConnection, schema: str = "aws") -> None:
    create_action_resource_types(con, schema)

    for filename in SQL_TRANSFORMS_FILES:
        query_content = SQL_TRANSFORMS_PATH.joinpath(filename).read_text(
            encoding="utf-8"
        )
        query_rendered = _render_sql(query_content, schema)
        con.execute(query_rendered)
