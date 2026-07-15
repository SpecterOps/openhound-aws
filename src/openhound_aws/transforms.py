from pathlib import Path

import duckdb

AWS_ACTIONS_PATH = Path(__file__).parent / "data" / "aws_actionsv2.json"
AWS_TYPES_PATH = Path(__file__).parent / "data" / "aws_types.json"
AWS_ACTION_TARGETS_PATH = Path(__file__).parent / "data" / "aws_action_targets.json"
AWS_AUTHORIZATION_SOURCES_PATH = (
    Path(__file__).parent / "data" / "aws_authorization_sources.json"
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
    "75_independent_permission_sources.sql",
    "80_scp_evaluation.sql",
    "90_rcp_evaluation.sql",
    "95_resource_policy_evaluation.sql",
    "96_kms_evaluation.sql",
    "97_permission_finalization.sql",
    "98_service_relationships.sql",
    "99_lookup_tables.sql",
)


def _render_sql(query: str, schema: str) -> str:
    """TODO: Replace this with JINJA2? Not necessarily needed for now."""
    return (
        query.replace("__SCHEMA__", schema)
        .replace("__AWS_ACTIONS_PATH__", str(AWS_ACTIONS_PATH))
        .replace("__AWS_TYPES_PATH__", str(AWS_TYPES_PATH))
        .replace("__AWS_ACTION_TARGETS_PATH__", str(AWS_ACTION_TARGETS_PATH))
        .replace(
            "__AWS_AUTHORIZATION_SOURCES_PATH__",
            str(AWS_AUTHORIZATION_SOURCES_PATH),
        )
    )


def transforms(con: duckdb.DuckDBPyConnection, schema: str = "aws") -> None:
    for filename in SQL_TRANSFORMS_FILES:
        query_content = SQL_TRANSFORMS_PATH.joinpath(filename).read_text(
            encoding="utf-8"
        )
        query_rendered = _render_sql(query_content, schema)
        con.execute(query_rendered)
