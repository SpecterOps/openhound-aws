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
    "49_permission_dimensions.sql",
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
    "100_permission_lookup_storage.sql",
    "105_service_permission_candidates.sql",
    "106_s3_object_permission_requests.sql",
    "107_drop_legacy_permission_lookup.sql",
    "110_lookup_indexes.sql",
)


def _defer_scp_candidates(query: str) -> str:
    """Keep the boundary candidate table when no SCP scope can filter it."""
    replaced = query.replace(
        "OR REPLACE TEMP TABLE scp_effective_candidates AS",
        "OR REPLACE TEMP VIEW scp_effective_candidates AS",
    ).replace("\nDROP TABLE boundary_effective_candidates;", "")
    if replaced == query:
        raise ValueError("Phase 80 SCP deferral substitutions did not apply")
    return replaced


def _consume_deferred_scp_candidates(query: str) -> str:
    """Drop the deferred Phase 80 view and its Phase 70 backing table."""
    replaced = query.replace(
        "DROP TABLE scp_effective_candidates;",
        "DROP VIEW scp_effective_candidates;\n"
        "DROP TABLE boundary_effective_candidates;",
    )
    if replaced == query:
        raise ValueError("Phase 90 SCP deferral substitutions did not apply")
    return replaced


def _defer_rcp_candidates(query: str) -> str:
    """Keep the SCP candidate relation when no RCP scope can filter it."""
    replaced = query.replace(
        "OR REPLACE TEMP TABLE rcp_effective_candidates AS",
        "OR REPLACE TEMP VIEW rcp_effective_candidates AS",
    )
    for statement in (
        "DROP TABLE scp_effective_candidates;",
        "DROP VIEW scp_effective_candidates;",
        "DROP TABLE boundary_effective_candidates;",
        "DROP TABLE organization_policy_scope_requirements;",
        "DROP TABLE organization_policy_evaluation_statements;",
    ):
        replaced = replaced.replace(f"\n{statement}", "")
    if replaced == query:
        raise ValueError("Phase 90 RCP deferral substitutions did not apply")
    return replaced


def _consume_deferred_rcp_candidates(
    query: str,
    *,
    scp_candidates_deferred: bool,
) -> str:
    """Drop the deferred Phase 90 view and its upstream candidate relation."""
    scp_cleanup = (
        "DROP VIEW scp_effective_candidates;\n"
        "DROP TABLE boundary_effective_candidates;\n"
        if scp_candidates_deferred
        else "DROP TABLE scp_effective_candidates;\n"
    )
    replaced = query.replace(
        "DROP TABLE rcp_effective_candidates;",
        "DROP VIEW rcp_effective_candidates;\n"
        + scp_cleanup
        + "DROP TABLE organization_policy_scope_requirements;\n"
        "DROP TABLE organization_policy_evaluation_statements;",
    )
    if replaced == query:
        raise ValueError("Phase 96 RCP deferral substitutions did not apply")
    return replaced


def _use_permission_grain_resource_policy_presence(
    query: str,
    *,
    schema: str,
) -> str:
    """Avoid rescanning a deferred RCP view to precompute distinct resources."""
    statement_start = query.index(
        "CREATE\nOR REPLACE TEMP TABLE final_permission_triples AS"
    )
    evidence_start = query.index(
        "-- This query retains unresolved Allow conditions/selectors"
    )
    permission_grain_statement = f"""CREATE
OR REPLACE TEMP TABLE final_permission_triples AS
SELECT
    permissions.principal_arn,
    permissions.principal_account_id,
    permissions.action,
    permissions.resource_arn,
    permissions.resource_account_id,
    permissions.resource_type,
    EXISTS (
        SELECT 1
        FROM {schema}.resource_policy_statements statements
        WHERE statements.policy_resource_arn = permissions.resource_arn
           OR starts_with(
               permissions.resource_arn,
               statements.policy_resource_arn || '/'
           )
    ) AS resource_has_policy
FROM rcp_effective_candidates permissions
WHERE permissions.has_identity_path;

"""
    return (
        query[:statement_start]
        + permission_grain_statement
        + query[evidence_start:]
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


def populate_permission_resource_bundles(
    con: duckdb.DuckDBPyConnection,
    schema: str,
    *,
    batch_resources: int = 500,
) -> None:
    """Populate compact point-lookup bundles with bounded aggregation state."""
    if batch_resources < 1:
        raise ValueError("batch_resources must be greater than zero")
    resource_count_row = con.execute(
        f"SELECT count(*) FROM {schema}.permission_lookup_resources"
    ).fetchone()
    resource_count = resource_count_row[0] if resource_count_row else 0
    for resource_start in range(0, resource_count, batch_resources):
        resource_end = min(resource_count, resource_start + batch_resources)
        con.execute(
            f"""
            INSERT INTO {schema}.permission_resource_bundles
            SELECT
                resources.resource_id,
                resources.resource_arn,
                resources.resource_account_id,
                resources.resource_type,
                list(
                    struct_pack(
                        principal_id := facts.principal_id,
                        action_id := facts.action_id,
                        flags := facts.flags,
                        conditions := facts.conditions
                    ) ORDER BY facts.action_id, facts.principal_id
                ) AS facts
            FROM {schema}.permission_lookup_resources resources
            JOIN {schema}.permission_lookup_facts facts USING (resource_id)
            WHERE resources.resource_id >= ?
              AND resources.resource_id < ?
            GROUP BY
                resources.resource_id,
                resources.resource_arn,
                resources.resource_account_id,
                resources.resource_type
            ORDER BY resources.resource_id
            """,
            [resource_start, resource_end],
        )

    counts = con.execute(
        f"""SELECT
            (SELECT count(*)
             FROM {schema}.principal_permission_edges),
            (SELECT count(*)
             FROM {schema}.permission_lookup_facts),
            (SELECT count(*)
             FROM {schema}.permission_lookup_resources),
            (SELECT count(*)
             FROM {schema}.permission_resource_bundles),
            (SELECT coalesce(sum(len(facts)), 0)
             FROM {schema}.permission_resource_bundles)"""
    ).fetchone()
    if counts is None or not (
        counts[0] == counts[1] == counts[4]
        and counts[2] == counts[3]
    ):
        raise RuntimeError("Compact permission lookup cardinality mismatch")
    con.execute(
        f"INSERT INTO {schema}.permission_lookup_metadata VALUES (TRUE)"
    )


def _drop_legacy_permission_lookup_view(
    con: duckdb.DuckDBPyConnection,
    schema: str,
) -> None:
    """Allow Phase 99 to replace the prior run's compatibility view."""
    existing_view = con.execute(
        """SELECT EXISTS (
            SELECT 1
            FROM information_schema.views
            WHERE table_schema = ?
              AND table_name = 'principal_permission_edges'
        )""",
        [schema],
    ).fetchone()
    if existing_view and existing_view[0]:
        con.execute(f"DROP VIEW {schema}.principal_permission_edges")


def transforms(
    con: duckdb.DuckDBPyConnection,
    schema: str = "aws",
) -> None:
    """Create the permission catalog, then execute SQL transforms in phase order."""
    create_permission_catalogs(con, schema)
    defer_scp_candidates = False
    defer_rcp_candidates = False

    for filename in SQL_TRANSFORMS_FILES:
        print(f"Transforming {filename}")
        query = SQL_TRANSFORMS_PATH.joinpath(filename).read_text(encoding="utf-8")
        query = query.replace("__SCHEMA__", schema).replace(
            "__CONSTRAINT_STATEMENT_MATCHER__",
            "match_policy_statements",
        )
        if filename == "99_lookup_tables.sql":
            _drop_legacy_permission_lookup_view(con, schema)
        elif filename == "80_scp_evaluation.sql":
            has_scp_requirements = con.execute(
                """
                SELECT EXISTS (
                    SELECT 1
                    FROM organization_policy_scope_requirements
                    WHERE policy_eval_type = 'scp'
                )
                """
            ).fetchone()
            defer_scp_candidates = (
                has_scp_requirements is None or not has_scp_requirements[0]
            )
            if defer_scp_candidates:
                query = _defer_scp_candidates(query)
        elif filename == "90_rcp_evaluation.sql":
            has_rcp_requirements = con.execute(
                """
                SELECT EXISTS (
                    SELECT 1
                    FROM organization_policy_scope_requirements
                    WHERE policy_eval_type = 'rcp'
                )
                """
            ).fetchone()
            defer_rcp_candidates = (
                has_rcp_requirements is None or not has_rcp_requirements[0]
            )
            if defer_rcp_candidates:
                query = _defer_rcp_candidates(query)
            elif defer_scp_candidates:
                query = _consume_deferred_scp_candidates(query)
        elif filename == "96_direct_grant_permissions.sql" and defer_rcp_candidates:
            query = _consume_deferred_rcp_candidates(
                query,
                scp_candidates_deferred=defer_scp_candidates,
            )
        elif filename == "95_final_permissions.sql" and defer_rcp_candidates:
            query = _use_permission_grain_resource_policy_presence(
                query,
                schema=schema,
            )
        con.execute(query)
        if filename == "100_permission_lookup_storage.sql":
            populate_permission_resource_bundles(con, schema)
