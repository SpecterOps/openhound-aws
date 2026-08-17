from pathlib import Path
from time import perf_counter

import duckdb
import pyarrow as pa  # type: ignore[import-untyped]

from openhound_aws.permissions.catalog import (
    PERMISSION_DEFINITIONS,
    action_target_rule_rows,
)
from openhound_aws.permissions.conversion_evaluation import (
    ConversionIdentityEvaluator,
)
from openhound_aws.permissions.principal_evaluation import (
    PRINCIPAL_EVALUATION_ACTIONS,
)
from openhound_aws.permissions.route_bitmaps import (
    ROUTE_BITMAP_CODEC,
    ROUTE_BITMAP_VERSION,
    encode_principal_route_maps,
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
    "50_policy_selector_patterns.sql",
    "55_s3_direct_grant_candidates.sql",
    "56_direct_grant_requests.sql",
    "60_conversion_policy_routes.sql",
    "61_identity_route_partitions.sql",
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
    "99_conversion_resource_contexts.sql",
    "100_permission_lookup_storage.sql",
    "105_service_permission_candidates.sql",
    "106_s3_object_permission_requests.sql",
    "106_conversion_s3_partitions.sql",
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


def _create_direct_grant_identity_placeholders(
    con: duckdb.DuckDBPyConnection,
) -> None:
    """Provide empty identity inputs while SQL finalizes direct grants."""
    con.execute(
        """
        CREATE OR REPLACE TEMP TABLE identity_effective_candidates (
            principal_arn VARCHAR,
            principal_account_id VARCHAR,
            action VARCHAR,
            resource_arn VARCHAR,
            resource_account_id VARCHAR,
            resource_type VARCHAR,
            principal_id UINTEGER,
            action_id USMALLINT,
            target_id UINTEGER
        );
        CREATE OR REPLACE TEMP TABLE identity_known_true_deny_keys (
            principal_arn VARCHAR,
            action VARCHAR,
            resource_arn VARCHAR
        );
        CREATE OR REPLACE TEMP TABLE identity_statement_resolutions (
            principal_arn VARCHAR,
            principal_account_id VARCHAR,
            action VARCHAR,
            resource_arn VARCHAR,
            resource_account_id VARCHAR,
            resource_type VARCHAR,
            evaluation_type VARCHAR,
            evaluation_scope VARCHAR,
            statement_id VARCHAR,
            policy_identifier VARCHAR,
            effect VARCHAR,
            condition JSON,
            resource_selector_result BOOLEAN,
            condition_result BOOLEAN
        );
        CREATE OR REPLACE TEMP TABLE identity_known_true_allow_keys (
            principal_arn VARCHAR,
            action VARCHAR,
            resource_arn VARCHAR,
            evaluation_type VARCHAR,
            evaluation_scope VARCHAR
        );
        """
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


def populate_identity_selector_target_maps(
    con: duckdb.DuckDBPyConnection,
    schema: str,
    *,
    batch_targets: int = 500,
) -> None:
    """Resolve each shared static resource selector once per target shard."""
    if batch_targets < 1:
        raise ValueError("batch_targets must be greater than zero")

    target_count_row = con.execute(
        "SELECT coalesce(max(target_id) + 1, 0) FROM permission_target_dimensions"
    ).fetchone()
    target_count = target_count_row[0] if target_count_row else 0
    for target_start in range(0, target_count, batch_targets):
        target_end = min(target_count, target_start + batch_targets)
        con.execute(
            f"""
            INSERT INTO {schema}.identity_selector_target_maps
            SELECT
                programs.selector_id,
                (? // ?)::UINTEGER AS target_shard_id,
                list(
                    DISTINCT targets.target_id
                    ORDER BY targets.target_id
                ) AS target_ids
            FROM {schema}.identity_resource_selector_programs programs
            CROSS JOIN unnest(programs.selector_patterns) patterns(pattern)
            JOIN permission_target_dimensions targets
              ON targets.target_id >= ?
             AND targets.target_id < ?
             AND targets.arn GLOB patterns.pattern
            WHERE programs.selector_mode IN ('include', 'exclude')
            GROUP BY programs.selector_id
            ORDER BY programs.selector_id
            """,
            [target_start, batch_targets, target_start, target_end],
        )

    con.execute(
        f"""INSERT INTO {schema}.identity_selector_target_map_metadata
        VALUES (TRUE, ?, ?)""",
        [batch_targets, target_count],
    )


def materialize_identity_candidate_routes(
    con: duckdb.DuckDBPyConnection,
    schema: str,
    *,
    batch_targets: int = 500,
) -> None:
    """Persist resolved identity routes in bounded target batches."""
    if batch_targets < 1:
        raise ValueError("batch_targets must be greater than zero")

    populate_identity_selector_target_maps(
        con,
        schema,
        batch_targets=batch_targets,
    )

    con.execute(
        f"""
        CREATE OR REPLACE TABLE {schema}.identity_route_principals AS
        SELECT
            dimensions.principal_id,
            dimensions.principal_arn,
            dimensions.principal_account_id
        FROM permission_principal_dimensions dimensions
        SEMI JOIN {schema}.identity_principal_action_routes routes
          ON routes.principal_arn = dimensions.principal_arn
         AND routes.principal_account_id
             IS NOT DISTINCT FROM dimensions.principal_account_id
        ORDER BY dimensions.principal_id;

        CREATE OR REPLACE TABLE {schema}.identity_route_actions AS
        SELECT dimensions.action_id, dimensions.action
        FROM permission_action_dimensions dimensions
        SEMI JOIN {schema}.identity_principal_action_routes routes
          ON routes.action = dimensions.action
        ORDER BY dimensions.action_id;

        CREATE OR REPLACE TABLE {schema}.identity_route_resources AS
        SELECT
            (row_number() OVER (
                ORDER BY resource_arn, resource_account_id, resource_type
            ) - 1)::UINTEGER AS resource_id,
            resource_arn,
            resource_account_id,
            resource_type
        FROM (
            SELECT
                targets.output_arn AS resource_arn,
                targets.output_account_id AS resource_account_id,
                targets.output_resource_type AS resource_type
            FROM {schema}.identity_action_target_routes targets
            SEMI JOIN {schema}.identity_route_actions actions
              ON actions.action = targets.action
            WHERE targets.target_mode IS DISTINCT FROM 'account'
              AND targets.output_arn IS NOT NULL

            UNION

            SELECT
                'arn:aws:iam::' || principals.principal_account_id || ':root',
                principals.principal_account_id,
                'aws:account'::VARCHAR
            FROM {schema}.identity_route_principals principals
        ) resources
        ORDER BY resource_id;

        CREATE OR REPLACE TABLE {schema}.identity_candidate_routes (
            principal_id UINTEGER,
            action_id USMALLINT,
            evaluation_target_id UINTEGER,
            output_resource_id UINTEGER,
            evaluation_owner VARCHAR,
            evaluation_arn VARCHAR,
            evaluation_account_id VARCHAR,
            evaluation_resource_type VARCHAR,
            output_arn VARCHAR,
            output_account_id VARCHAR,
            output_resource_type VARCHAR,
            resource_has_policy BOOLEAN,
            same_account BOOLEAN
        );

        CREATE OR REPLACE TABLE {schema}.identity_broad_principal_actions AS
        SELECT DISTINCT
            principals.principal_id,
            actions.action_id,
            principals.principal_account_id
        FROM {schema}.identity_statement_action_routes statement_routes
        JOIN {schema}.identity_route_principals principals
          ON principals.principal_arn = statement_routes.principal_arn
         AND principals.principal_account_id
             IS NOT DISTINCT FROM statement_routes.principal_account_id
        JOIN {schema}.identity_route_actions actions
          ON actions.action = statement_routes.action
        WHERE statement_routes.selector_mode IN ('all', 'dynamic')
        ORDER BY actions.action_id, principals.principal_id;

        CREATE OR REPLACE TABLE {schema}.identity_broad_route_targets AS
        WITH routed AS (
            SELECT DISTINCT
                actions.action_id,
                evaluation_targets.target_id AS evaluation_target_id,
                targets.evaluation_owner,
                targets.evaluation_arn,
                targets.evaluation_account_id,
                targets.evaluation_resource_type,
                CASE
                    WHEN targets.target_mode = 'account'
                        THEN 'arn:aws:iam::'
                            || targets.evaluation_account_id
                            || ':root'
                    ELSE targets.output_arn
                END AS output_arn,
                CASE
                    WHEN targets.target_mode = 'account'
                        THEN targets.evaluation_account_id
                    ELSE targets.output_account_id
                END AS output_account_id,
                targets.output_resource_type,
                targets.resource_has_policy,
                split_part(targets.action, ':', 1) IN ('iam', 's3')
                    OR targets.account_local
                    OR targets.evaluation_resource_type = 'aws:account'
                    OR targets.target_mode = 'account'
                    AS requires_same_principal_account
            FROM {schema}.identity_action_target_routes targets
            JOIN {schema}.identity_route_actions actions
              ON actions.action = targets.action
            JOIN permission_target_dimensions evaluation_targets
              ON evaluation_targets.arn = targets.evaluation_arn
             AND evaluation_targets.owning_account_id
                 IS NOT DISTINCT FROM targets.evaluation_account_id
             AND evaluation_targets.resource_type
                 = targets.evaluation_resource_type
            SEMI JOIN {schema}.identity_broad_principal_actions broad_actions
              ON broad_actions.action_id = actions.action_id
        )
        SELECT
            routed.action_id,
            routed.evaluation_target_id,
            output_resources.resource_id AS output_resource_id,
            routed.evaluation_owner,
            routed.evaluation_arn,
            routed.evaluation_account_id,
            routed.evaluation_resource_type,
            routed.output_arn,
            routed.output_account_id,
            routed.output_resource_type,
            routed.resource_has_policy,
            routed.requires_same_principal_account
        FROM routed
        JOIN {schema}.identity_route_resources output_resources
          ON output_resources.resource_arn = routed.output_arn
         AND output_resources.resource_account_id
             IS NOT DISTINCT FROM routed.output_account_id
         AND output_resources.resource_type = routed.output_resource_type
        WHERE routed.output_arn IS NOT NULL
          AND (
                NOT routed.requires_same_principal_account
                OR EXISTS (
                    SELECT 1
                    FROM {schema}.identity_broad_principal_actions principals
                    WHERE principals.action_id = routed.action_id
                      AND principals.principal_account_id
                          IS NOT DISTINCT FROM routed.evaluation_account_id
                )
              )
        ORDER BY
            routed.action_id,
            routed.evaluation_target_id,
            output_resources.resource_id;
        """
    )

    target_count_row = con.execute(
        "SELECT coalesce(max(target_id) + 1, 0) FROM permission_target_dimensions"
    ).fetchone()
    target_count = target_count_row[0] if target_count_row else 0
    for target_start in range(0, target_count, batch_targets):
        target_end = min(target_count, target_start + batch_targets)
        con.execute(
            f"""
            INSERT INTO {schema}.identity_candidate_routes
            WITH selector_target_ids AS (
                SELECT
                    maps.selector_id,
                    unnest(maps.target_ids) AS target_id
                FROM {schema}.identity_selector_target_maps maps
                WHERE maps.target_shard_id = ?
            ), regular_routes AS (
                SELECT
                    principals.principal_id,
                    principals.principal_account_id,
                    actions.action_id,
                    evaluation_targets.target_id AS evaluation_target_id,
                    targets.evaluation_owner,
                    targets.evaluation_arn,
                    targets.evaluation_account_id,
                    targets.evaluation_resource_type,
                    CASE
                        WHEN targets.target_mode = 'account'
                            THEN 'arn:aws:iam::'
                                || principals.principal_account_id
                                || ':root'
                        ELSE targets.output_arn
                    END AS output_arn,
                    CASE
                        WHEN targets.target_mode = 'account'
                            THEN principals.principal_account_id
                        ELSE targets.output_account_id
                    END AS output_account_id,
                    targets.output_resource_type,
                    targets.resource_has_policy
                FROM {schema}.identity_statement_action_routes statement_routes
                JOIN {schema}.identity_route_principals principals
                  ON principals.principal_arn = statement_routes.principal_arn
                 AND principals.principal_account_id
                     IS NOT DISTINCT FROM statement_routes.principal_account_id
                JOIN {schema}.identity_route_actions actions
                  ON actions.action = statement_routes.action
                LEFT JOIN {schema}.identity_broad_principal_actions broad_actions
                  ON broad_actions.principal_id = principals.principal_id
                 AND broad_actions.action_id = actions.action_id
                JOIN {schema}.identity_action_target_routes targets
                  ON targets.action = actions.action
                JOIN permission_target_dimensions evaluation_targets
                  ON evaluation_targets.arn = targets.evaluation_arn
                 AND evaluation_targets.owning_account_id
                     IS NOT DISTINCT FROM targets.evaluation_account_id
                 AND evaluation_targets.resource_type
                     = targets.evaluation_resource_type
                LEFT JOIN selector_target_ids selector_targets
                  ON selector_targets.selector_id = statement_routes.selector_id
                 AND selector_targets.target_id = evaluation_targets.target_id
                WHERE evaluation_targets.target_id >= ?
                  AND evaluation_targets.target_id < ?
                  AND broad_actions.principal_id IS NULL
                  AND (
                        statement_routes.selector_mode IN ('all', 'dynamic')
                        OR statement_routes.selector_mode = 'include'
                           AND selector_targets.target_id IS NOT NULL
                        OR statement_routes.selector_mode = 'exclude'
                           AND selector_targets.target_id IS NULL
                      )
                  AND (
                        split_part(targets.action, ':', 1) != 'iam'
                        OR principals.principal_account_id
                            = targets.evaluation_account_id
                      )
                  AND (
                        NOT targets.account_local
                        OR principals.principal_account_id
                            = targets.evaluation_account_id
                      )
                  AND (
                        targets.evaluation_resource_type != 'aws:account'
                        OR principals.principal_account_id
                            = targets.evaluation_account_id
                      )
                  AND (
                        targets.target_mode IS DISTINCT FROM 'account'
                        OR principals.principal_account_id
                            = targets.evaluation_account_id
                      )
                  AND (
                        split_part(targets.action, ':', 1) != 's3'
                        OR principals.principal_account_id
                            = targets.evaluation_account_id
                      )
            ), cross_account_s3_routes AS (
                SELECT
                    principals.principal_id,
                    principals.principal_account_id,
                    actions.action_id,
                    evaluation_targets.target_id AS evaluation_target_id,
                    targets.evaluation_owner,
                    targets.evaluation_arn,
                    targets.evaluation_account_id,
                    targets.evaluation_resource_type,
                    targets.output_arn,
                    targets.output_account_id,
                    targets.output_resource_type,
                    targets.resource_has_policy
                FROM {schema}.identity_cross_account_s3_routes cross_account
                JOIN {schema}.identity_statement_action_routes statement_routes
                  ON statement_routes.principal_arn
                     = cross_account.principal_arn
                 AND statement_routes.principal_account_id
                     IS NOT DISTINCT FROM cross_account.principal_account_id
                 AND statement_routes.action = cross_account.action
                JOIN {schema}.identity_route_principals principals
                  ON principals.principal_arn = cross_account.principal_arn
                 AND principals.principal_account_id
                     IS NOT DISTINCT FROM cross_account.principal_account_id
                JOIN {schema}.identity_route_actions actions
                  ON actions.action = cross_account.action
                JOIN {schema}.identity_action_target_routes targets
                  ON targets.action = cross_account.action
                 AND targets.evaluation_arn = cross_account.evaluation_arn
                JOIN permission_target_dimensions evaluation_targets
                  ON evaluation_targets.arn = targets.evaluation_arn
                 AND evaluation_targets.owning_account_id
                     IS NOT DISTINCT FROM targets.evaluation_account_id
                 AND evaluation_targets.resource_type
                     = targets.evaluation_resource_type
                LEFT JOIN selector_target_ids selector_targets
                  ON selector_targets.selector_id = statement_routes.selector_id
                 AND selector_targets.target_id = evaluation_targets.target_id
                WHERE evaluation_targets.target_id >= ?
                  AND evaluation_targets.target_id < ?
                  AND (
                        statement_routes.selector_mode IN ('all', 'dynamic')
                        OR statement_routes.selector_mode = 'include'
                           AND selector_targets.target_id IS NOT NULL
                        OR statement_routes.selector_mode = 'exclude'
                           AND selector_targets.target_id IS NULL
                      )
            ), routes AS (
                SELECT * FROM regular_routes
                UNION ALL
                SELECT * FROM cross_account_s3_routes
            )
            SELECT DISTINCT
                routes.principal_id,
                routes.action_id,
                routes.evaluation_target_id,
                output_resources.resource_id AS output_resource_id,
                routes.evaluation_owner,
                routes.evaluation_arn,
                routes.evaluation_account_id,
                routes.evaluation_resource_type,
                routes.output_arn,
                routes.output_account_id,
                routes.output_resource_type,
                routes.resource_has_policy,
                routes.output_account_id IS NULL
                    OR routes.principal_account_id = routes.output_account_id
                    AS same_account
            FROM routes
            JOIN {schema}.identity_route_resources output_resources
              ON output_resources.resource_arn = routes.output_arn
             AND output_resources.resource_account_id
                 IS NOT DISTINCT FROM routes.output_account_id
             AND output_resources.resource_type = routes.output_resource_type
            WHERE routes.output_arn IS NOT NULL
            ORDER BY
                routes.output_arn,
                routes.principal_id,
                routes.action_id,
                routes.evaluation_target_id
            """,
            [
                target_start // batch_targets,
                target_start,
                target_end,
                target_start,
                target_end,
            ],
        )

    con.execute(
        f"""
        DROP TABLE {schema}.identity_cross_account_s3_routes;
        DROP TABLE {schema}.identity_action_target_routes;
        DROP TABLE {schema}.identity_principal_action_routes;
        DROP TABLE {schema}.identity_statement_action_routes;
        DROP TABLE {schema}.identity_selector_target_maps;
        DROP TABLE {schema}.identity_selector_target_map_metadata;
        DROP TABLE {schema}.identity_statement_selectors;
        DROP TABLE {schema}.identity_resource_selector_programs;
        """
    )


def _route_partition_arrow_frame(
    column_names: list[str],
    encoded_rows: list[tuple],
) -> pa.Table:
    """Build one Arrow frame from an already-bounded encoded route shard."""
    return pa.Table.from_pylist(
        [dict(zip(column_names, row, strict=True)) for row in encoded_rows]
    )


class _RouteOutcomeLookup:
    """Minimal prepared-program source used only during phase-99 compilation."""

    def __init__(
        self,
        schema: str,
        programs: tuple[dict, ...],
        broad_principal_actions: tuple[dict, ...],
    ) -> None:
        self.schema = schema
        self._identity_evaluation_programs = programs
        self._identity_broad_principal_actions = broad_principal_actions


def _route_outcome_evaluator(
    con: duckdb.DuckDBPyConnection,
    schema: str,
) -> ConversionIdentityEvaluator:
    """Build the evaluator reused while completing bounded partition rows."""
    programs = tuple(
        {
            "evaluation_type": evaluation_type,
            "program_key": program_key,
            "program": program,
        }
        for evaluation_type, program_key, program in con.execute(
            f"""SELECT evaluation_type, program_key, program
            FROM {schema}.identity_evaluation_programs
            ORDER BY evaluation_type, program_key"""
        ).fetchall()
    )
    broad_principal_actions = tuple(
        {
            "principal_id": principal_id,
            "principal_arn": principal_arn,
            "principal_account_id": principal_account_id,
            "action_id": action_id,
        }
        for principal_id, principal_arn, principal_account_id, action_id in con.execute(
            f"""SELECT
                routes.principal_id,
                principals.principal_arn,
                routes.principal_account_id,
                routes.action_id
            FROM {schema}.identity_broad_principal_actions routes
            JOIN {schema}.identity_route_principals principals USING (principal_id)
            ORDER BY routes.action_id, routes.principal_id"""
        ).fetchall()
    )
    return ConversionIdentityEvaluator(
        _RouteOutcomeLookup(schema, programs, broad_principal_actions)  # type: ignore[arg-type]
    )


def _persist_route_partition_rows(
    con: duckdb.DuckDBPyConnection,
    schema: str,
    column_names: list[str],
    rows: list[tuple],
) -> None:
    """Persist already encoded and classified rows through one Arrow insert."""
    if not rows:
        return
    if len(column_names) != len(rows[0]):
        raise RuntimeError("Identity route partition schema does not match encoded rows")
    encoded_frame = _route_partition_arrow_frame(column_names, rows)
    frame_name = "identity_encoded_route_partitions"
    projected_columns = ", ".join(f'"{name}"' for name in column_names)
    con.register(frame_name, encoded_frame)
    try:
        con.execute(
            f"INSERT INTO {schema}.identity_route_partitions "
            f"({projected_columns}) "
            f"SELECT {projected_columns} FROM {frame_name}"
        )
    finally:
        con.unregister(frame_name)


def _complete_exact_route_partition_rows(
    staged_rows: list[tuple],
    evaluator: ConversionIdentityEvaluator,
) -> list[tuple]:
    """Encode and classify exact route rows while their aligned IDs are in memory."""
    completed: list[tuple] = []
    for row in staged_rows:
        routes = evaluator.candidate_routes_from_aligned_ids(
            partition_account_id=row[2],
            resource_org_id=row[4],
            resource_org_path=row[5],
            action_dimensions=row[9],
            principals=row[21],
            evaluation_targets=row[22],
            output_resources=row[23],
            route_action_ids=row[24],
            route_principal_ids=row[25],
            route_evaluation_target_ids=row[26],
            route_output_resource_ids=row[27],
            route_flags=row[28],
        )
        definite, fallback = evaluator.classify_route_outcomes(routes)
        dimensions, principal_maps = encode_principal_route_maps(
            row[24],
            row[25],
            row[26],
            row[27],
            row[28],
        )
        completed.append(
            (
                *row[:24],
                ROUTE_BITMAP_CODEC,
                ROUTE_BITMAP_VERSION,
                len(row[24]),
                dimensions,
                principal_maps,
                *row[29:],
                len(routes),
                definite.serialize(),
                fallback.serialize(),
            )
        )
    return completed


def _complete_broad_route_partition_rows(
    staged_rows: list[tuple],
    evaluator: ConversionIdentityEvaluator,
) -> list[tuple]:
    """Classify already factored broad route rows before their only write."""
    completed: list[tuple] = []
    for row in staged_rows:
        routes = evaluator.candidate_routes_from_aligned_ids(
            partition_account_id=row[2],
            resource_org_id=row[4],
            resource_org_path=row[5],
            action_dimensions=row[9],
            principals=row[21],
            evaluation_targets=row[22],
            output_resources=row[23],
            broad_route_action_ids=row[29],
            broad_route_evaluation_target_ids=row[30],
            broad_route_output_resource_ids=row[31],
            broad_route_flags=row[32],
        )
        definite, fallback = evaluator.classify_route_outcomes(routes)
        completed.append(
            (
                *row,
                len(routes),
                definite.serialize(),
                fallback.serialize(),
            )
        )
    return completed


def populate_identity_route_partitions(
    con: duckdb.DuckDBPyConnection,
    schema: str,
    *,
    batch_targets: int = 32,
    batch_principals: int = 2_048,
) -> None:
    """Store sparse facts and factored broad dimensions in bounded batches."""
    if batch_targets < 1:
        raise ValueError("batch_targets must be greater than zero")
    if batch_principals < 1:
        raise ValueError("batch_principals must be greater than zero")

    evaluator = _route_outcome_evaluator(con, schema)
    column_names = [
        row[0]
        for row in con.execute(
            f"DESCRIBE {schema}.identity_route_partitions"
        ).fetchall()
    ]
    target_count_row = con.execute(
        f"""SELECT greatest(
            (SELECT coalesce(max(evaluation_target_id) + 1, 0)
             FROM {schema}.identity_candidate_routes),
            (SELECT coalesce(max(evaluation_target_id) + 1, 0)
             FROM {schema}.identity_broad_route_targets)
        )"""
    ).fetchone()
    target_count = target_count_row[0] if target_count_row else 0
    principal_batch_ids = [
        row[0]
        for row in con.execute(
            f"""SELECT DISTINCT (principal_id // ?)::UINTEGER
            FROM {schema}.identity_candidate_routes
            ORDER BY 1""",
            [batch_principals],
        ).fetchall()
    ] or [0]
    for target_start, principal_batch_index, principal_batch_id in (
        (target_start, principal_batch_index, principal_batch_id)
        for target_start in range(0, target_count, batch_targets)
        for principal_batch_index, principal_batch_id in enumerate(
            principal_batch_ids
        )
    ):
        target_end = min(target_count, target_start + batch_targets)
        principal_start = principal_batch_id * batch_principals
        principal_end = principal_start + batch_principals
        staged_rows = con.execute(
            f"""
            SELECT
                (? // ?)::UINTEGER AS shard_id,
                FALSE AS has_broad_routes,
                routes.evaluation_account_id,
                routes.evaluation_resource_type,
                account_context.org_id AS resource_org_id,
                account_context.org_path AS resource_org_path,
                list(
                    DISTINCT routes.action_id
                    ORDER BY routes.action_id
                ) AS action_ids,
                list(
                    DISTINCT actions.action
                    ORDER BY actions.action
                ) AS actions,
                list(
                    DISTINCT routes.evaluation_owner
                    ORDER BY routes.evaluation_owner
                ) AS evaluation_owners,
                list(
                    DISTINCT struct_pack(
                        action_id := routes.action_id,
                        action := actions.action,
                        evaluation_owner := routes.evaluation_owner
                    )
                    ORDER BY struct_pack(
                        action_id := routes.action_id,
                        action := actions.action,
                        evaluation_owner := routes.evaluation_owner
                    )
                ) AS action_dimensions,
                list(
                    DISTINCT routes.principal_id
                    ORDER BY routes.principal_id
                ) AS principal_ids,
                list(
                    DISTINCT principals.principal_arn
                    ORDER BY principals.principal_arn
                ) AS principal_arns,
                list(
                    DISTINCT principals.principal_account_id
                    ORDER BY principals.principal_account_id
                ) AS principal_account_ids,
                []::UINTEGER[] AS broad_principal_ids,
                []::VARCHAR[] AS broad_principal_arns,
                []::VARCHAR[] AS broad_principal_account_ids,
                list(
                    DISTINCT routes.evaluation_target_id
                    ORDER BY routes.evaluation_target_id
                ) AS evaluation_target_ids,
                list(
                    DISTINCT routes.output_resource_id
                    ORDER BY routes.output_resource_id
                ) AS output_resource_ids,
                list(
                    DISTINCT routes.output_arn
                    ORDER BY routes.output_arn
                ) AS output_arns,
                list(
                    DISTINCT routes.output_account_id
                    ORDER BY routes.output_account_id
                ) AS output_account_ids,
                list(
                    DISTINCT routes.output_resource_type
                    ORDER BY routes.output_resource_type
                ) AS output_resource_types,
                list(
                    DISTINCT struct_pack(
                        principal_id := routes.principal_id,
                        principal_arn := principals.principal_arn,
                        principal_account_id := principals.principal_account_id
                    )
                    ORDER BY struct_pack(
                        principal_id := routes.principal_id,
                        principal_arn := principals.principal_arn,
                        principal_account_id := principals.principal_account_id
                    )
                ) AS principals,
                list(
                    DISTINCT struct_pack(
                        evaluation_target_id := routes.evaluation_target_id,
                        evaluation_arn := routes.evaluation_arn,
                        evaluation_account_id := routes.evaluation_account_id,
                        evaluation_resource_type := routes.evaluation_resource_type,
                        resource_tags := resource_context.tags::VARCHAR
                    )
                    ORDER BY struct_pack(
                        evaluation_target_id := routes.evaluation_target_id,
                        evaluation_arn := routes.evaluation_arn,
                        evaluation_account_id := routes.evaluation_account_id,
                        evaluation_resource_type := routes.evaluation_resource_type,
                        resource_tags := resource_context.tags::VARCHAR
                    )
                ) AS evaluation_targets,
                list(
                    DISTINCT struct_pack(
                        output_resource_id := routes.output_resource_id,
                        output_arn := routes.output_arn,
                        output_account_id := routes.output_account_id,
                        output_resource_type := routes.output_resource_type
                    )
                    ORDER BY struct_pack(
                        output_resource_id := routes.output_resource_id,
                        output_arn := routes.output_arn,
                        output_account_id := routes.output_account_id,
                        output_resource_type := routes.output_resource_type
                    )
                ) AS output_resources,
                list(
                    routes.action_id
                    ORDER BY
                        routes.action_id,
                        routes.evaluation_target_id,
                        routes.output_resource_id,
                        routes.principal_id
                ) AS route_action_ids,
                list(
                    routes.principal_id
                    ORDER BY
                        routes.action_id,
                        routes.evaluation_target_id,
                        routes.output_resource_id,
                        routes.principal_id
                ) AS route_principal_ids,
                list(
                    routes.evaluation_target_id
                    ORDER BY
                        routes.action_id,
                        routes.evaluation_target_id,
                        routes.output_resource_id,
                        routes.principal_id
                ) AS route_evaluation_target_ids,
                list(
                    routes.output_resource_id
                    ORDER BY
                        routes.action_id,
                        routes.evaluation_target_id,
                        routes.output_resource_id,
                        routes.principal_id
                ) AS route_output_resource_ids,
                list(
                    (
                        CASE WHEN routes.resource_has_policy THEN 1 ELSE 0 END
                        | CASE WHEN routes.same_account THEN 2 ELSE 0 END
                    )::UTINYINT
                    ORDER BY
                        routes.action_id,
                        routes.evaluation_target_id,
                        routes.output_resource_id,
                        routes.principal_id
                ) AS route_flags,
                []::USMALLINT[] AS broad_route_action_ids,
                []::UINTEGER[] AS broad_route_evaluation_target_ids,
                []::UINTEGER[] AS broad_route_output_resource_ids,
                []::UTINYINT[] AS broad_route_flags
            FROM {schema}.identity_candidate_routes routes
            JOIN {schema}.identity_route_principals principals
              ON principals.principal_id = routes.principal_id
            JOIN {schema}.identity_route_actions actions
              ON actions.action_id = routes.action_id
            LEFT JOIN {schema}.account_organization_context account_context
              ON account_context.account_id = routes.evaluation_account_id
            LEFT JOIN {schema}.resource_condition_context resource_context
              ON resource_context.resource_arn = routes.evaluation_arn
             AND resource_context.resource_tags_known
            WHERE routes.evaluation_target_id >= ?
              AND routes.evaluation_target_id < ?
              AND routes.principal_id >= ?
              AND routes.principal_id < ?
            GROUP BY
                routes.evaluation_account_id,
                routes.evaluation_resource_type,
                account_context.org_id,
                account_context.org_path
            ORDER BY
                routes.evaluation_account_id,
                routes.evaluation_resource_type
            """,
            [
                target_start,
                batch_targets,
                target_start,
                target_end,
                principal_start,
                principal_end,
            ],
        ).fetchall()
        _persist_route_partition_rows(
            con,
            schema,
            column_names,
            _complete_exact_route_partition_rows(staged_rows, evaluator),
        )
        if principal_batch_index < len(principal_batch_ids) - 1:
            continue
        broad_rows = con.execute(
            f"""
            SELECT
                (? // ?)::UINTEGER AS shard_id,
                TRUE AS has_broad_routes,
                routes.evaluation_account_id,
                routes.evaluation_resource_type,
                account_context.org_id AS resource_org_id,
                account_context.org_path AS resource_org_path,
                list(
                    DISTINCT routes.action_id
                    ORDER BY routes.action_id
                ) AS action_ids,
                list(
                    DISTINCT actions.action
                    ORDER BY actions.action
                ) AS actions,
                list(
                    DISTINCT routes.evaluation_owner
                    ORDER BY routes.evaluation_owner
                ) AS evaluation_owners,
                list(
                    DISTINCT struct_pack(
                        action_id := routes.action_id,
                        action := actions.action,
                        evaluation_owner := routes.evaluation_owner
                    )
                    ORDER BY struct_pack(
                        action_id := routes.action_id,
                        action := actions.action,
                        evaluation_owner := routes.evaluation_owner
                    )
                ) AS action_dimensions,
                []::UINTEGER[] AS principal_ids,
                []::VARCHAR[] AS principal_arns,
                []::VARCHAR[] AS principal_account_ids,
                []::UINTEGER[] AS broad_principal_ids,
                []::VARCHAR[] AS broad_principal_arns,
                []::VARCHAR[] AS broad_principal_account_ids,
                list(
                    DISTINCT routes.evaluation_target_id
                    ORDER BY routes.evaluation_target_id
                ) AS evaluation_target_ids,
                list(
                    DISTINCT routes.output_resource_id
                    ORDER BY routes.output_resource_id
                ) AS output_resource_ids,
                list(
                    DISTINCT routes.output_arn
                    ORDER BY routes.output_arn
                ) AS output_arns,
                list(
                    DISTINCT routes.output_account_id
                    ORDER BY routes.output_account_id
                ) AS output_account_ids,
                list(
                    DISTINCT routes.output_resource_type
                    ORDER BY routes.output_resource_type
                ) AS output_resource_types,
                [] AS principals,
                list(
                    DISTINCT struct_pack(
                        evaluation_target_id := routes.evaluation_target_id,
                        evaluation_arn := routes.evaluation_arn,
                        evaluation_account_id := routes.evaluation_account_id,
                        evaluation_resource_type := routes.evaluation_resource_type,
                        resource_tags := resource_context.tags::VARCHAR
                    )
                    ORDER BY struct_pack(
                        evaluation_target_id := routes.evaluation_target_id,
                        evaluation_arn := routes.evaluation_arn,
                        evaluation_account_id := routes.evaluation_account_id,
                        evaluation_resource_type := routes.evaluation_resource_type,
                        resource_tags := resource_context.tags::VARCHAR
                    )
                ) AS evaluation_targets,
                list(
                    DISTINCT struct_pack(
                        output_resource_id := routes.output_resource_id,
                        output_arn := routes.output_arn,
                        output_account_id := routes.output_account_id,
                        output_resource_type := routes.output_resource_type
                    )
                    ORDER BY struct_pack(
                        output_resource_id := routes.output_resource_id,
                        output_arn := routes.output_arn,
                        output_account_id := routes.output_account_id,
                        output_resource_type := routes.output_resource_type
                    )
                ) AS output_resources,
                ?::VARCHAR AS route_bitmap_codec,
                ?::UTINYINT AS route_bitmap_version,
                0::UINTEGER AS exact_route_count,
                [] AS route_dimensions,
                [] AS principal_route_maps,
                list(
                    routes.action_id
                    ORDER BY
                        routes.action_id,
                        routes.evaluation_target_id,
                        routes.output_resource_id
                ) AS broad_route_action_ids,
                list(
                    routes.evaluation_target_id
                    ORDER BY
                        routes.action_id,
                        routes.evaluation_target_id,
                        routes.output_resource_id
                ) AS broad_route_evaluation_target_ids,
                list(
                    routes.output_resource_id
                    ORDER BY
                        routes.action_id,
                        routes.evaluation_target_id,
                        routes.output_resource_id
                ) AS broad_route_output_resource_ids,
                list(
                    (
                        CASE WHEN routes.resource_has_policy THEN 1 ELSE 0 END
                        | CASE
                            WHEN routes.requires_same_principal_account THEN 2
                            ELSE 0
                          END
                    )::UTINYINT
                    ORDER BY
                        routes.action_id,
                        routes.evaluation_target_id,
                        routes.output_resource_id
                ) AS broad_route_flags
            FROM {schema}.identity_broad_route_targets routes
            JOIN {schema}.identity_route_actions actions
              ON actions.action_id = routes.action_id
            LEFT JOIN {schema}.account_organization_context account_context
              ON account_context.account_id = routes.evaluation_account_id
            LEFT JOIN {schema}.resource_condition_context resource_context
              ON resource_context.resource_arn = routes.evaluation_arn
             AND resource_context.resource_tags_known
            WHERE routes.evaluation_target_id >= ?
              AND routes.evaluation_target_id < ?
            GROUP BY
                routes.evaluation_account_id,
                routes.evaluation_resource_type,
                account_context.org_id,
                account_context.org_path
            ORDER BY
                routes.evaluation_account_id,
                routes.evaluation_resource_type
            """,
            [
                target_start,
                batch_targets,
                ROUTE_BITMAP_CODEC,
                ROUTE_BITMAP_VERSION,
                target_start,
                target_end,
            ],
        ).fetchall()
        _persist_route_partition_rows(
            con,
            schema,
            column_names,
            _complete_broad_route_partition_rows(broad_rows, evaluator),
        )

    con.execute(
        f"""
        CREATE OR REPLACE TEMP TABLE identity_broad_partition_principals AS
        WITH partition_actions AS (
            SELECT
                partitions.shard_id,
                partitions.evaluation_account_id,
                partitions.evaluation_resource_type,
                unnest(partitions.broad_route_action_ids) AS action_id,
                unnest(partitions.broad_route_flags) AS flags
            FROM {schema}.identity_route_partitions partitions
            WHERE partitions.has_broad_routes
        )
        SELECT
            routes.shard_id,
            routes.evaluation_account_id,
            routes.evaluation_resource_type,
            list(
                DISTINCT broad.principal_id
                ORDER BY broad.principal_id
            ) AS principal_ids,
            list(
                DISTINCT principals.principal_arn
                ORDER BY principals.principal_arn
            ) AS principal_arns,
            list(
                DISTINCT broad.principal_account_id
                ORDER BY broad.principal_account_id
            ) AS principal_account_ids
        FROM partition_actions routes
        JOIN {schema}.identity_broad_principal_actions broad
          ON broad.action_id = routes.action_id
         AND (
                NOT (routes.flags & 2) = 2
                OR broad.principal_account_id
                    IS NOT DISTINCT FROM routes.evaluation_account_id
             )
        JOIN {schema}.identity_route_principals principals
          ON principals.principal_id = broad.principal_id
        GROUP BY
            shard_id,
            routes.evaluation_account_id,
            routes.evaluation_resource_type
        """
    )
    con.execute(
        f"""
        UPDATE {schema}.identity_route_partitions partitions
        SET
            broad_principal_ids = principals.principal_ids,
            broad_principal_arns = principals.principal_arns,
            broad_principal_account_ids = principals.principal_account_ids
        FROM identity_broad_partition_principals principals
        WHERE partitions.has_broad_routes
          AND partitions.shard_id = principals.shard_id
          AND partitions.evaluation_account_id
              IS NOT DISTINCT FROM principals.evaluation_account_id
          AND partitions.evaluation_resource_type
              = principals.evaluation_resource_type;
        DROP TABLE identity_broad_partition_principals;
        """
    )

    counts = con.execute(
        f"""SELECT
            (SELECT count(*) FROM {schema}.identity_candidate_routes),
            (SELECT coalesce(sum(exact_route_count), 0)
             FROM {schema}.identity_route_partitions),
            (SELECT count(*) FROM {schema}.identity_broad_route_targets),
            (SELECT coalesce(sum(len(broad_route_action_ids)), 0)
             FROM {schema}.identity_route_partitions)"""
    ).fetchone()
    if counts is None or counts[0] != counts[1] or counts[2] != counts[3]:
        raise RuntimeError("Identity route partition cardinality mismatch")
    con.execute(
        f"""INSERT INTO {schema}.identity_route_partition_metadata
        SELECT
            TRUE,
            ?,
            ?,
            ?,
            list(
                struct_pack(
                    evaluation_type := evaluation_type,
                    program_key := program_key,
                    program := program
                )
                ORDER BY evaluation_type, program_key
            ),
            (
                SELECT list(
                    struct_pack(
                        principal_id := routes.principal_id,
                        principal_arn := principals.principal_arn,
                        principal_account_id := principals.principal_account_id,
                        action_id := routes.action_id
                    ) ORDER BY routes.action_id, routes.principal_id
                )
                FROM {schema}.identity_broad_principal_actions routes
                JOIN {schema}.identity_route_principals principals
                  ON principals.principal_id = routes.principal_id
            )
        FROM {schema}.identity_evaluation_programs""",
        [batch_targets, ROUTE_BITMAP_CODEC, ROUTE_BITMAP_VERSION],
    )


def create_identity_evaluation_programs(
    con: duckdb.DuckDBPyConnection,
    schema: str,
) -> None:
    """Persist deduplicated policy programs consumed by route partitions."""
    con.execute(
        f"""
        CREATE OR REPLACE TABLE {schema}.identity_principal_programs AS
        SELECT
            principals.principal_id,
            inputs.principal_arn,
            to_json(struct_pack(
                principal_arn := inputs.principal_arn,
                has_context := bool_or(inputs.has_context),
                account_id := first(inputs.account_id),
                principal_type := first(inputs.principal_type),
                username := first(inputs.username),
                userid := first(inputs.userid),
                tags := first(inputs.tags),
                principal_tags_known := bool_or(inputs.principal_tags_known),
                org_id := first(inputs.org_id),
                org_path := first(inputs.org_path),
                has_boundary := bool_or(inputs.has_boundary),
                statements := list(
                    struct_pack(
                        statement_id := inputs.statement_id,
                        evaluation_type := inputs.policy_eval_type,
                        evaluation_scope := inputs.evaluation_scope,
                        policy_identifier := inputs.policy_identifier,
                        statement_json := inputs.statement_json,
                        condition := inputs.condition,
                        policy_version := inputs.policy_version
                    ) ORDER BY
                        inputs.policy_eval_type,
                        inputs.evaluation_scope,
                        inputs.statement_id
                ) FILTER (WHERE inputs.statement_id IS NOT NULL)
            ))::VARCHAR AS program
        FROM {schema}.principal_constraint_inputs inputs
        JOIN {schema}.identity_route_principals principals
          ON principals.principal_arn = inputs.principal_arn
        GROUP BY principals.principal_id, inputs.principal_arn
        ORDER BY principals.principal_id;

        CREATE OR REPLACE TABLE {schema}.identity_organization_programs AS
        WITH program_accounts AS (
            SELECT DISTINCT
                policies.policy_eval_type AS evaluation_type,
                policies.target_account_id AS account_id
            FROM {schema}.effective_organization_policy_accounts policies
            WHERE policies.policy_eval_type IN ('scp', 'rcp')
              AND policies.policy_document IS NOT NULL

            UNION

            SELECT DISTINCT
                statements.policy_eval_type,
                statements.target_account_id
            FROM {schema}.organization_policy_statements statements
            WHERE statements.policy_eval_type IN ('scp', 'rcp')
        ), scopes AS (
            SELECT
                policies.policy_eval_type AS evaluation_type,
                policies.target_account_id AS account_id,
                list(
                    DISTINCT policies.attachment_target_id
                    ORDER BY policies.attachment_target_id
                ) AS required_scopes
            FROM {schema}.effective_organization_policy_accounts policies
            WHERE policies.policy_eval_type IN ('scp', 'rcp')
              AND policies.policy_document IS NOT NULL
            GROUP BY policies.policy_eval_type, policies.target_account_id
        ), statements AS (
            SELECT
                rows.policy_eval_type AS evaluation_type,
                rows.target_account_id AS account_id,
                list(
                    struct_pack(
                        statement_id := rows.statement_id,
                        evaluation_type := rows.policy_eval_type,
                        evaluation_scope := rows.attachment_target_id,
                        policy_identifier := rows.policy_id,
                        statement_json := rows.statement_json::VARCHAR,
                        condition := rows.condition::VARCHAR,
                        policy_version := rows.policy_version
                    ) ORDER BY
                        rows.attachment_target_id,
                        rows.policy_id,
                        rows.statement_id
                ) AS statements
            FROM {schema}.organization_policy_statements rows
            WHERE rows.policy_eval_type IN ('scp', 'rcp')
            GROUP BY rows.policy_eval_type, rows.target_account_id
        )
        SELECT
            accounts.evaluation_type,
            accounts.account_id,
            to_json(struct_pack(
                required_scopes := scopes.required_scopes,
                statements := statements.statements
            ))::VARCHAR AS program
        FROM program_accounts accounts
        LEFT JOIN scopes
          ON scopes.evaluation_type = accounts.evaluation_type
         AND scopes.account_id = accounts.account_id
        LEFT JOIN statements
          ON statements.evaluation_type = accounts.evaluation_type
         AND statements.account_id = accounts.account_id
        ORDER BY accounts.evaluation_type, accounts.account_id;

        CREATE OR REPLACE TABLE {schema}.identity_evaluation_programs AS
        SELECT
            'principal'::VARCHAR AS evaluation_type,
            principal_id,
            principal_arn AS program_key,
            program
        FROM {schema}.identity_principal_programs

        UNION ALL

        SELECT
            evaluation_type,
            NULL::UINTEGER AS principal_id,
            account_id AS program_key,
            program
        FROM {schema}.identity_organization_programs;
        """
    )


def populate_identity_resource_route_bundles(
    con: duckdb.DuckDBPyConnection,
    schema: str,
) -> None:
    """Store join-free sparse and factored route bundles per output resource."""
    con.execute(
        f"""
        INSERT INTO {schema}.identity_resource_route_bundles
        SELECT
            routes.output_arn,
            routes.output_account_id,
            routes.output_resource_type,
            list(
                DISTINCT struct_pack(
                    action_id := routes.action_id,
                    action := actions.action,
                    evaluation_owner := routes.evaluation_owner
                )
                ORDER BY struct_pack(
                    action_id := routes.action_id,
                    action := actions.action,
                    evaluation_owner := routes.evaluation_owner
                )
            ) AS action_dimensions,
            list(
                DISTINCT struct_pack(
                    principal_id := routes.principal_id,
                    principal_arn := principals.principal_arn,
                    principal_account_id := principals.principal_account_id
                )
                ORDER BY struct_pack(
                    principal_id := routes.principal_id,
                    principal_arn := principals.principal_arn,
                    principal_account_id := principals.principal_account_id
                )
            ) AS principals,
            list(
                DISTINCT struct_pack(
                    evaluation_target_id := routes.evaluation_target_id,
                    evaluation_arn := routes.evaluation_arn,
                    evaluation_account_id := routes.evaluation_account_id,
                    evaluation_resource_type := routes.evaluation_resource_type,
                    resource_tags := resource_context.tags::VARCHAR,
                    resource_org_id := account_context.org_id,
                    resource_org_path := account_context.org_path
                )
                ORDER BY struct_pack(
                    evaluation_target_id := routes.evaluation_target_id,
                    evaluation_arn := routes.evaluation_arn,
                    evaluation_account_id := routes.evaluation_account_id,
                    evaluation_resource_type := routes.evaluation_resource_type,
                    resource_tags := resource_context.tags::VARCHAR,
                    resource_org_id := account_context.org_id,
                    resource_org_path := account_context.org_path
                )
            ) AS evaluation_targets,
            list(
                routes.action_id
                ORDER BY
                    routes.action_id,
                    routes.evaluation_target_id,
                    routes.principal_id
            ) AS route_action_ids,
            list(
                routes.principal_id
                ORDER BY
                    routes.action_id,
                    routes.evaluation_target_id,
                    routes.principal_id
            ) AS route_principal_ids,
            list(
                routes.evaluation_target_id
                ORDER BY
                    routes.action_id,
                    routes.evaluation_target_id,
                    routes.principal_id
            ) AS route_evaluation_target_ids,
            list(
                (
                    CASE WHEN routes.resource_has_policy THEN 1 ELSE 0 END
                    | CASE WHEN routes.same_account THEN 2 ELSE 0 END
                )::UTINYINT
                ORDER BY
                    routes.action_id,
                    routes.evaluation_target_id,
                    routes.principal_id
            ) AS route_flags,
            []::USMALLINT[] AS broad_route_action_ids,
            []::UINTEGER[] AS broad_route_evaluation_target_ids,
            []::UTINYINT[] AS broad_route_flags
        FROM {schema}.identity_candidate_routes routes
        JOIN {schema}.identity_route_principals principals
          ON principals.principal_id = routes.principal_id
        JOIN {schema}.identity_route_actions actions
          ON actions.action_id = routes.action_id
        LEFT JOIN {schema}.account_organization_context account_context
          ON account_context.account_id = routes.evaluation_account_id
        LEFT JOIN {schema}.resource_condition_context resource_context
          ON resource_context.resource_arn = routes.evaluation_arn
         AND resource_context.resource_tags_known
        WHERE routes.output_arn IS NOT NULL
        GROUP BY
            routes.output_arn,
            routes.output_account_id,
            routes.output_resource_type
        ORDER BY
            routes.output_arn,
            routes.output_resource_type
        """
    )
    con.execute(
        f"""
        INSERT INTO {schema}.identity_resource_route_bundles
        SELECT
            routes.output_arn,
            routes.output_account_id,
            routes.output_resource_type,
            list(
                DISTINCT struct_pack(
                    action_id := routes.action_id,
                    action := actions.action,
                    evaluation_owner := routes.evaluation_owner
                )
                ORDER BY struct_pack(
                    action_id := routes.action_id,
                    action := actions.action,
                    evaluation_owner := routes.evaluation_owner
                )
            ) AS action_dimensions,
            [] AS principals,
            list(
                DISTINCT struct_pack(
                    evaluation_target_id := routes.evaluation_target_id,
                    evaluation_arn := routes.evaluation_arn,
                    evaluation_account_id := routes.evaluation_account_id,
                    evaluation_resource_type := routes.evaluation_resource_type,
                    resource_tags := resource_context.tags::VARCHAR,
                    resource_org_id := account_context.org_id,
                    resource_org_path := account_context.org_path
                )
                ORDER BY struct_pack(
                    evaluation_target_id := routes.evaluation_target_id,
                    evaluation_arn := routes.evaluation_arn,
                    evaluation_account_id := routes.evaluation_account_id,
                    evaluation_resource_type := routes.evaluation_resource_type,
                    resource_tags := resource_context.tags::VARCHAR,
                    resource_org_id := account_context.org_id,
                    resource_org_path := account_context.org_path
                )
            ) AS evaluation_targets,
            []::USMALLINT[] AS route_action_ids,
            []::UINTEGER[] AS route_principal_ids,
            []::UINTEGER[] AS route_evaluation_target_ids,
            []::UTINYINT[] AS route_flags,
            list(
                routes.action_id
                ORDER BY routes.action_id, routes.evaluation_target_id
            ) AS broad_route_action_ids,
            list(
                routes.evaluation_target_id
                ORDER BY routes.action_id, routes.evaluation_target_id
            ) AS broad_route_evaluation_target_ids,
            list(
                (
                    CASE WHEN routes.resource_has_policy THEN 1 ELSE 0 END
                    | CASE
                        WHEN routes.requires_same_principal_account THEN 2
                        ELSE 0
                      END
                )::UTINYINT
                ORDER BY routes.action_id, routes.evaluation_target_id
            ) AS broad_route_flags
        FROM {schema}.identity_broad_route_targets routes
        JOIN {schema}.identity_route_actions actions
          ON actions.action_id = routes.action_id
        LEFT JOIN {schema}.account_organization_context account_context
          ON account_context.account_id = routes.evaluation_account_id
        LEFT JOIN {schema}.resource_condition_context resource_context
          ON resource_context.resource_arn = routes.evaluation_arn
         AND resource_context.resource_tags_known
        WHERE routes.output_arn IS NOT NULL
        GROUP BY
            routes.output_arn,
            routes.output_account_id,
            routes.output_resource_type
        ORDER BY
            routes.output_arn,
            routes.output_resource_type
        """
    )
    counts = con.execute(
        f"""SELECT
            (SELECT count(*)
             FROM {schema}.identity_candidate_routes
             WHERE output_arn IS NOT NULL),
            (SELECT coalesce(sum(len(route_action_ids)), 0)
             FROM {schema}.identity_resource_route_bundles),
            (SELECT count(*) FROM {schema}.identity_broad_route_targets),
            (SELECT coalesce(sum(len(broad_route_action_ids)), 0)
             FROM {schema}.identity_resource_route_bundles)"""
    ).fetchone()
    if counts is None or counts[0] != counts[1] or counts[2] != counts[3]:
        raise RuntimeError("Identity resource route bundle cardinality mismatch")
    con.execute(
        f"""DROP TABLE {schema}.identity_broad_route_targets;
        DROP TABLE {schema}.identity_broad_principal_actions;"""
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
        elif filename == "60_conversion_policy_routes.sql":
            _create_direct_grant_identity_placeholders(con)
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
        if filename == "60_conversion_policy_routes.sql":
            materialize_identity_candidate_routes(con, schema)
        elif filename == "99_lookup_tables.sql":
            phase_started = perf_counter()
            create_identity_evaluation_programs(con, schema)
            print(
                "Phase 99: identity evaluation programs completed in "
                f"{perf_counter() - phase_started:.1f}s"
            )

            phase_started = perf_counter()
            populate_identity_route_partitions(con, schema)
            print(
                "Phase 99: route partitions and outcomes completed in "
                f"{perf_counter() - phase_started:.1f}s"
            )

            phase_started = perf_counter()
            populate_identity_resource_route_bundles(con, schema)
            print(
                "Phase 99: resource route bundles completed in "
                f"{perf_counter() - phase_started:.1f}s"
            )
            con.execute(
                f"""DROP TABLE {schema}.identity_principal_programs;
                DROP TABLE {schema}.identity_organization_programs;
                DROP TABLE {schema}.identity_evaluation_programs;"""
            )
        elif filename == "100_permission_lookup_storage.sql":
            populate_permission_resource_bundles(con, schema)
