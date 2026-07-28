from pathlib import Path
from time import perf_counter

import duckdb

from openhound_aws.permissions.catalog import PERMISSION_DEFINITIONS
from openhound_aws.permissions.principal_evaluation import (
    PRINCIPAL_EVALUATION_ACTIONS,
)

AWS_ACTIONS_PATH = Path(__file__).parent / "data" / "aws_actions.jsonl"
SQL_TRANSFORMS_PATH = Path(__file__).parent / "sql"
SQL_TRANSFORM_SECTION_MARKER = "-- __OPENHOUND_TRANSFORM_SECTION__:"

LEGACY_TRANSFORM_VIEWS = (
    "universal_resource_selector_matches",
)

SQL_TRANSFORMS_FILES = (
    "00_catalogs_and_resources.sql",
    "10_policy_macros.sql",
    "20_policy_inputs.sql",
    "30_policy_statements.sql",
    "45_s3_authorization_context.sql",
    "40_condition_evaluation.sql",
    "47_s3_cross_account_identity_targets.sql",
    "50_permission_candidates.sql",
    "55_s3_direct_grant_candidates.sql",
    "56_direct_grant_requests.sql",
    "60_identity_evaluation.sql",
    "65_direct_resource_policy_matching.sql",
    "65_direct_resource_policy_condition_contexts.sql",
    "65_direct_resource_policy_condition_evaluation.sql",
    "65_direct_resource_policy_condition_projection.sql",
    "65_direct_resource_policy_decisions.sql",
    "66_direct_identity_deny_evaluation.sql",
    "67_constraint_candidate_keys.sql",
    "68_organization_scope_metadata.sql",
    "70_boundary_evaluation.sql",
    "80_scp_evaluation.sql",
    "90_rcp_evaluation.sql",
    "95_final_permissions.sql",
    "96_direct_grant_permissions.sql",
    "98_service_relationships.sql",
    "99_lookup_tables.sql",
    "105_service_permission_candidates.sql",
    "110_lookup_indexes.sql",
)


def drop_legacy_transform_views(
        con: duckdb.DuckDBPyConnection,
) -> None:
    """Remove views replaced by materialized transform tables."""
    legacy_views = {
        row[0]
        for row in con.execute(
            """
            SELECT view_name
            FROM duckdb_views()
            WHERE schema_name = current_schema()
              AND view_name IN (
                  'universal_resource_selector_matches'
              )
            """
        ).fetchall()
    }
    for view_name in LEGACY_TRANSFORM_VIEWS:
        if view_name in legacy_views:
            con.execute(f'DROP VIEW "{view_name}"')


def _render_sql(query: str, schema: str) -> str:
    """TODO: Replace this with JINJA2? Not necessarily needed for now."""
    return query.replace("__SCHEMA__", schema).replace(
        "__AWS_ACTIONS_PATH__", str(AWS_ACTIONS_PATH)
    )


def _transform_sections(
        filename: str,
        query: str,
) -> tuple[tuple[str, str], ...]:
    """Split an explicitly marked transform into independently timed sections."""
    sections: list[tuple[str, str]] = []
    section_name: str | None = None
    section_lines: list[str] = []

    for line in query.splitlines(keepends=True):
        if line.startswith(SQL_TRANSFORM_SECTION_MARKER):
            section_query = "".join(section_lines).strip()
            if section_query:
                display_name = (
                    filename
                    if section_name is None
                    else f"{filename}:{section_name}"
                )
                sections.append((display_name, section_query))
            section_name = line.removeprefix(
                SQL_TRANSFORM_SECTION_MARKER
            ).strip()
            section_lines = []
            continue
        section_lines.append(line)

    section_query = "".join(section_lines).strip()
    if section_query:
        display_name = (
            filename
            if section_name is None
            else f"{filename}:{section_name}"
        )
        sections.append((display_name, section_query))
    return tuple(sections)


def create_action_resource_types(
        con: duckdb.DuckDBPyConnection,
        schema: str,
) -> None:
    """Materialize every modeled action/resource-type pair for SQL matching."""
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
            for resource_type in definition.resource_types
        ),
    )


def create_action_evaluation_routes(
        con: duckdb.DuckDBPyConnection,
        schema: str,
) -> None:
    """Materialize the Python component that owns each action's final evaluation."""
    resource_reasons = {
        "kms": "kms_key_policy_or_grant",
        "lambda": "lambda_resource_policy",
        "s3": "s3_resource_policy_or_acl",
        "ssm": "ssm_collected_resource_state",
        "sts": "iam_role_trust_policy",
    }
    principal_reasons = {
        "cloudformation": "cloudformation_principal_composition",
        "iam": "pass_role_composition",
        "sts": "sts_principal_self_projection",
    }

    def evaluation_reason(action: str, owner: str) -> str | None:
        service = action.partition(":")[0]
        if owner == "resource_model":
            return resource_reasons.get(service, "resource_model_state")
        if owner == "principal_model":
            return principal_reasons.get(service, "principal_composition")
        return None

    con.execute(
        f"""CREATE OR REPLACE TABLE {schema}.action_evaluation_routes (
            action VARCHAR,
            evaluation_owner VARCHAR,
            evaluation_reason VARCHAR
        )"""
    )
    con.executemany(
        f"INSERT INTO {schema}.action_evaluation_routes VALUES (?, ?, ?)",
        tuple(
            (
                definition.action,
                definition.evaluation_owner.value,
                evaluation_reason(
                    definition.action,
                    definition.evaluation_owner.value,
                ),
            )
            for definition in PERMISSION_DEFINITIONS
        ),
    )


def create_principal_evaluation_actions(
        con: duckdb.DuckDBPyConnection,
        schema: str,
) -> None:
    """Materialize actions required by principal-owned evaluators."""
    con.execute(
        f"""CREATE OR REPLACE TABLE {schema}.principal_evaluation_actions (
            action VARCHAR
        )"""
    )
    con.executemany(
        f"INSERT INTO {schema}.principal_evaluation_actions VALUES (?)",
        tuple((action,) for action in PRINCIPAL_EVALUATION_ACTIONS),
    )


def action_target_rule_rows() -> tuple[tuple[object, ...], ...]:
    """Return SQL rows for modeled actions with exceptional target behavior."""
    rows: list[tuple[object, ...]] = []
    for definition in PERMISSION_DEFINITIONS:
        target = definition.target
        if target is None:
            continue
        if len(definition.resource_types) != 1:
            raise ValueError(
                f"Targeted action {definition.action} must have one resource type"
            )

        rows.append(
            (
                definition.action,
                target.mode,
                definition.action.partition(":")[0],
                target.resource_path,
                next(iter(definition.resource_types)),
                target.action_scope,
                target.region_scope,
                target.preserve_evaluation_target,
                target.account_local,
                target.parent_resource_type,
                target.resource_suffix,
            )
        )
    return tuple(rows)


def create_action_target_rules(
        con: duckdb.DuckDBPyConnection,
        schema: str,
) -> None:
    """Materialize exceptional policy-evaluation and graph-target rules."""
    con.execute(
        f"""CREATE OR REPLACE TABLE {schema}.action_target_rules (
            action VARCHAR,
            target_mode VARCHAR,
            evaluation_service VARCHAR,
            evaluation_resource_path VARCHAR,
            evaluation_resource_type VARCHAR,
            evaluation_action_scope VARCHAR,
            evaluation_region_scope VARCHAR,
            preserve_evaluation_target BOOLEAN,
            account_local BOOLEAN,
            evaluation_parent_resource_type VARCHAR,
            evaluation_resource_suffix VARCHAR
        )"""
    )
    con.executemany(
        f"INSERT INTO {schema}.action_target_rules VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        action_target_rule_rows(),
    )


def transforms(con: duckdb.DuckDBPyConnection, schema: str = "aws") -> None:
    """Create the permission catalog, then execute SQL transforms in phase order."""
    drop_legacy_transform_views(con)
    create_action_resource_types(con, schema)
    create_action_evaluation_routes(con, schema)
    create_principal_evaluation_actions(con, schema)
    create_action_target_rules(con, schema)

    for filename in SQL_TRANSFORMS_FILES:
        query_content = SQL_TRANSFORMS_PATH.joinpath(filename).read_text(
            encoding="utf-8"
        )
        query_content = query_content.replace(
            "__CONSTRAINT_STATEMENT_MATCHER__",
            "match_policy_statements",
        )
        query_rendered = _render_sql(query_content, schema)
        for section_name, section_query in _transform_sections(
            filename,
            query_rendered,
        ):
            print(f"Running query phase {section_name}")
            started = perf_counter()
            con.execute(section_query)
            print(
                f"Finished query phase {section_name} "
                f"in {perf_counter() - started:.3f} seconds"
            )
