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

POLICY_NORMALIZATION_TRANSFORMS = (
    "00_catalogs_and_resources.sql",
    "10_policy_macros.sql",
    "20_policy_inputs.sql",
    "30_policy_statements.sql",
    "45_s3_authorization_context.sql",
    "40_condition_evaluation.sql",
    "47_s3_cross_account_identity_targets.sql",
)

PERMISSION_REQUEST_TRANSFORMS = (
    "49_permission_dimensions.sql",
    "50_policy_selector_patterns.sql",
    "55_s3_direct_grant_candidates.sql",
    "56_direct_grant_requests.sql",
    "60_conversion_policy_routes.sql",
    "61_native_policy_evaluation.sql",
    "62_specialized_direct_grant_handoff.sql",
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
    "96_direct_grant_permissions.sql",
)

SERVICE_INPUT_TRANSFORMS = (
    "98_service_relationships.sql",
    "99_lookup_tables.sql",
    "99_conversion_resource_contexts.sql",
    "105_service_permission_candidates.sql",
    "106_s3_object_permission_requests.sql",
    "106_conversion_s3_partitions.sql",
)

LOOKUP_FINALIZATION_TRANSFORMS = (
    "110_lookup_indexes.sql",
)

SQL_TRANSFORM_STAGES = (
    ("policy normalization", POLICY_NORMALIZATION_TRANSFORMS),
    ("permission requests", PERMISSION_REQUEST_TRANSFORMS),
    ("service conversion inputs", SERVICE_INPUT_TRANSFORMS),
    ("lookup finalization", LOOKUP_FINALIZATION_TRANSFORMS),
)

SQL_TRANSFORMS_FILES = tuple(
    filename
    for _, stage_files in SQL_TRANSFORM_STAGES
    for filename in stage_files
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
        CREATE OR REPLACE TABLE {schema}.action_routes (
            action VARCHAR,
            projection VARCHAR,
            dispatch_to_resource_account BOOLEAN,
            accepts_resource_policy BOOLEAN,
            resource_policy_mode VARCHAR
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
        f"INSERT INTO {schema}.action_routes VALUES (?, ?, ?, ?, ?)",
        tuple(
            (
                definition.action,
                definition.projection.value,
                definition.projection.dispatch_to_resource_account,
                definition.accepts_resource_policy,
                definition.resource_policy_mode.value,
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
            dispatch_to_resource_account BOOLEAN,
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
                targets.dispatch_to_resource_account,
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
            routed.dispatch_to_resource_account,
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
                    targets.dispatch_to_resource_account,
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
                    targets.dispatch_to_resource_account,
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
                routes.dispatch_to_resource_account,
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


def _run_sql_transforms(
    con: duckdb.DuckDBPyConnection,
    schema: str,
    filenames: tuple[str, ...],
) -> None:
    """Execute one ordered SQL stage with its existing conditional behavior."""
    defer_scp_candidates = False
    defer_rcp_candidates = False

    for filename in filenames:
        print(f"Transforming {filename}")
        query = SQL_TRANSFORMS_PATH.joinpath(filename).read_text(encoding="utf-8")
        query = query.replace("__SCHEMA__", schema).replace(
            "__CONSTRAINT_STATEMENT_MATCHER__",
            "match_policy_statements",
        )
        if filename == "60_conversion_policy_routes.sql":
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
        con.execute(query)
        if filename == "60_conversion_policy_routes.sql":
            materialize_identity_candidate_routes(con, schema)


def normalize_policies(
    con: duckdb.DuckDBPyConnection,
    schema: str,
) -> None:
    """Normalize policies for every later evaluation path.

    Durable outputs include normalized identity, boundary, organization, and
    resource-policy statements plus principal/resource condition contexts.
    They are consumed by permission request construction and condition lookups.
    """
    _run_sql_transforms(con, schema, POLICY_NORMALIZATION_TRANSFORMS)


def build_permission_requests(
    con: duckdb.DuckDBPyConnection,
    schema: str,
) -> None:
    """Build native authorization and specialized direct-source inputs.

    `native_conversion_batches` is streamed to the Rust evaluator during
    conversion. `direct_grant_permissions` contains only SQL-final S3 inputs
    that have not moved to native evaluation yet.
    """
    _run_sql_transforms(con, schema, PERMISSION_REQUEST_TRANSFORMS)


def build_service_inputs(
    con: duckdb.DuckDBPyConnection,
    schema: str,
) -> None:
    """Build service-specific conversion data after authorization inputs.

    Outputs include role/EKS relationships, principal constraint inputs,
    resource contexts, and bounded S3 bucket/object conversion partitions.
    Lookup methods read these tables directly during conversion.
    """
    _run_sql_transforms(con, schema, SERVICE_INPUT_TRANSFORMS)


def finalize_conversion_lookups(
    con: duckdb.DuckDBPyConnection,
    schema: str,
) -> None:
    """Create indexes used by selective conversion-time lookups."""
    _run_sql_transforms(con, schema, LOOKUP_FINALIZATION_TRANSFORMS)


def transforms(
    con: duckdb.DuckDBPyConnection,
    schema: str = "aws",
) -> None:
    """Build conversion lookup data through four explicit preprocessing stages."""
    create_permission_catalogs(con, schema)

    print("Transform stage: policy normalization")
    normalize_policies(con, schema)

    print("Transform stage: permission requests")
    build_permission_requests(con, schema)

    print("Transform stage: service conversion inputs")
    build_service_inputs(con, schema)

    print("Transform stage: lookup finalization")
    finalize_conversion_lookups(con, schema)
