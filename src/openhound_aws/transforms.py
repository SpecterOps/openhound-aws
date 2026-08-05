from pathlib import Path

import duckdb

from openhound_aws.permissions.catalog import (
    PERMISSION_DEFINITIONS,
    action_target_rule_rows,
)
from openhound_aws.permissions.principal_evaluation import (
    PRINCIPAL_EVALUATION_ACTIONS,
)

SQL_TRANSFORMS_PATH = Path(__file__).parent / "sql"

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
    "106_s3_object_permission_requests.sql",
    "110_lookup_indexes.sql",
)


def create_permission_catalogs(
        con: duckdb.DuckDBPyConnection,
        schema: str,
) -> None:
    """Materialize the modeled actions used by preprocessing and conversion."""
    con.execute(
        f"""
        CREATE OR REPLACE TABLE {schema}.action_resource_types (
            action VARCHAR,
            resource_type VARCHAR
        );
        CREATE OR REPLACE TABLE {schema}.action_evaluation_routes (
            action VARCHAR,
            evaluation_owner VARCHAR
        );
        CREATE OR REPLACE TABLE {schema}.action_target_rules (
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
        );
        CREATE OR REPLACE TABLE {schema}.principal_evaluation_actions (
            action VARCHAR
        );
        """
    )
    con.executemany(
        f"INSERT INTO {schema}.action_resource_types VALUES (?, ?)",
        tuple(
            (definition.action, resource_type)
            for definition in PERMISSION_DEFINITIONS
            for resource_type in sorted(definition.resource_types)
        ),
    )
    con.executemany(
        f"INSERT INTO {schema}.action_evaluation_routes VALUES (?, ?)",
        tuple(
            (
                definition.action,
                definition.evaluation_owner.value,
            )
            for definition in PERMISSION_DEFINITIONS
        ),
    )
    con.executemany(
        f"INSERT INTO {schema}.action_target_rules VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        action_target_rule_rows(),
    )
    con.executemany(
        f"INSERT INTO {schema}.principal_evaluation_actions VALUES (?)",
        tuple((action,) for action in sorted(PRINCIPAL_EVALUATION_ACTIONS)),
    )


def transforms(
    con: duckdb.DuckDBPyConnection,
    schema: str = "aws",
) -> None:
    """Create the permission catalog, then execute SQL transforms in phase order."""
    create_permission_catalogs(con, schema)

    for filename in SQL_TRANSFORMS_FILES:
        query = SQL_TRANSFORMS_PATH.joinpath(filename).read_text(
            encoding="utf-8"
        )
        query = query.replace("__SCHEMA__", schema).replace(
            "__CONSTRAINT_STATEMENT_MATCHER__",
            "match_policy_statements",
        )
        con.execute(query)
