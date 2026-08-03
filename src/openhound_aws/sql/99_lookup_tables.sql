-- This phase reshapes preprocessing results for efficient conversion-time
-- lookups. It resolves instance profiles, records managed policies that are
-- actually referenced, packages principal-local statements and condition
-- context, normalizes graph-facing permission targets, and groups permissions
-- in the physical order used by resource and principal evaluators. It does not
-- introduce new authorization decisions.

-- This query resolves collected instance profiles to their attached IAM roles.
-- It uses role instance_profile_list JSON.
-- Each output row represents one distinct account/profile/role relation.
-- These rows are used later by EC2 instance conversion.
CREATE
OR REPLACE TABLE __SCHEMA__.instance_profile_roles AS
SELECT DISTINCT roles.account_id,
                json_extract_string(profiles.value, '$.Arn') AS instance_profile_arn,
                roles.arn AS role_arn
FROM __SCHEMA__.roles roles
CROSS JOIN json_each(coalesce(roles.instance_profile_list, '[]'::JSON)) profiles
WHERE json_extract_string(profiles.value, '$.Arn') IS NOT NULL;

-- This query identifies managed policies referenced by attachments or boundaries.
-- It uses policy_attachments and permission_boundaries.
-- Each output row represents one distinct used policy ARN.
-- These rows are used later by Managed-policy model conversion.
CREATE
OR REPLACE TABLE __SCHEMA__.used_policies AS
SELECT policy_arn
FROM __SCHEMA__.policy_attachments
WHERE policy_arn IS NOT NULL
UNION
SELECT boundary_policy_arn
FROM __SCHEMA__.permission_boundaries
WHERE boundary_policy_arn IS NOT NULL;

-- This query materializes all principal-local inputs needed for concrete
-- permissions-boundary and identity-policy reevaluation.
-- It uses principal condition context, effective identity statements, and
-- permissions-boundary statements.
-- Each output row represents one principal/constraint-statement row, or one row with a null
-- statement for a known principal without constraint statements.
-- These rows are used later by Batched conversion-time constraint lookup.
CREATE
OR REPLACE TABLE __SCHEMA__.principal_constraint_inputs AS
WITH principal_arns AS (
    SELECT context.principal_arn
    FROM __SCHEMA__.principal_condition_context context
    WHERE context.principal_arn IS NOT NULL
    UNION
    SELECT statements.principal_arn
    FROM __SCHEMA__.policy_statements statements
    WHERE statements.principal_arn IS NOT NULL
    UNION
    SELECT statements.principal_arn
    FROM __SCHEMA__.permission_boundary_statements statements
    WHERE statements.principal_arn IS NOT NULL
    UNION
    SELECT boundaries.principal_arn
    FROM __SCHEMA__.permission_boundaries boundaries
    WHERE boundaries.principal_arn IS NOT NULL
), constraint_statements AS (
    SELECT
        statements.principal_arn,
        statements.statement_id,
        statements.policy_eval_type,
        statements.policy_identifier AS evaluation_scope,
        statements.policy_identifier,
        statements.statement_json::VARCHAR AS statement_json,
        statements.condition::VARCHAR AS condition,
        statements.policy_version
    FROM __SCHEMA__.policy_statements statements

    UNION ALL

    SELECT
        statements.principal_arn,
        statements.statement_id,
        statements.policy_eval_type,
        statements.policy_identifier AS evaluation_scope,
        statements.policy_identifier,
        statements.statement_json::VARCHAR AS statement_json,
        statements.condition::VARCHAR AS condition,
        statements.policy_version
    FROM __SCHEMA__.permission_boundary_statements statements
)
SELECT
    principals.principal_arn,
    context.principal_arn IS NOT NULL AS has_context,
    context.account_id,
    context.principal_type,
    context.username,
    context.userid,
    coalesce(context.tags, json('[]'))::VARCHAR AS tags,
    coalesce(context.principal_tags_known, FALSE) AS principal_tags_known,
    context.org_id,
    context.org_path,
    EXISTS (
        SELECT 1
        FROM __SCHEMA__.permission_boundaries boundaries
        WHERE boundaries.principal_arn = principals.principal_arn
    ) AS has_boundary,
    statements.statement_id,
    statements.policy_eval_type,
    statements.evaluation_scope,
    statements.policy_identifier,
    statements.statement_json,
    statements.condition,
    statements.policy_version
FROM principal_arns principals
LEFT JOIN __SCHEMA__.principal_condition_context context
  ON context.principal_arn = principals.principal_arn
LEFT JOIN constraint_statements statements
  ON statements.principal_arn = principals.principal_arn;

-- This query normalizes effective permissions to their graph-facing resource targets.
-- It uses final permissions, target rules, synthetic targets, and unresolved evidence.
-- Each output row represents one principal/action/normalized-resource permission with condition metadata,
-- ordered by resource ARN for conversion-time point lookups.
-- This is a permission lookup rather than a graph edge. Resource-policy
-- evaluation may still be deferred to the target model.
-- These rows are used later by Generic resource evaluators and principal-wide composite evaluators.
CREATE
OR REPLACE TABLE __SCHEMA__.principal_permission_edges_unordered AS
WITH normalized_permission_rows AS (
    SELECT
        permissions.principal_arn,
        permissions.principal_account_id,
        permissions.action,
        CASE
            WHEN target_rules.target_mode = 'account'
                THEN 'arn:aws:iam::' || permissions.principal_account_id || ':root'
            WHEN evaluation_targets.output_arn IS NOT NULL
                THEN evaluation_targets.output_arn
            ELSE permissions.resource_arn
        END AS resource_arn,
        CASE
            WHEN target_rules.target_mode = 'account'
                THEN permissions.principal_account_id
            ELSE permissions.resource_account_id
        END AS resource_account_id,
        CASE
            WHEN target_rules.target_mode = 'account' THEN 'aws:account'
            WHEN evaluation_targets.output_resource_type IS NOT NULL
                THEN evaluation_targets.output_resource_type
            ELSE permissions.resource_type
        END AS resource_type,
        permissions.resource_has_policy
    FROM __SCHEMA__.final_permission_triples permissions
    LEFT JOIN __SCHEMA__.action_target_rules target_rules
        ON target_rules.action = permissions.action
    LEFT JOIN evaluation_policy_resources evaluation_targets
        ON evaluation_targets.arn = permissions.resource_arn
       AND evaluation_targets.evaluation_action = permissions.action
    WHERE permissions.action != 'sts:AssumeRole'
       OR permissions.principal_arn != permissions.resource_arn
    -- Preserve selector proof for composites in addition to the account edge.
    UNION ALL
    SELECT
        permissions.principal_arn,
        permissions.principal_account_id,
        permissions.action,
        permissions.resource_arn,
        permissions.resource_account_id,
        permissions.resource_type,
        permissions.resource_has_policy
    FROM __SCHEMA__.final_permission_triples permissions
    JOIN evaluation_policy_resources targets
      ON targets.arn = permissions.resource_arn
     AND targets.preserve_action = permissions.action
), permission_rows AS (
    SELECT
        principal_arn,
        principal_account_id,
        action,
        resource_arn,
        resource_account_id,
        resource_type,
        bool_or(resource_has_policy) AS resource_has_policy,
        count(*) AS normalization_input_rows
    FROM normalized_permission_rows
    GROUP BY principal_arn,
             principal_account_id,
             action,
             resource_arn,
             resource_account_id,
             resource_type
),
normalized_evidence_rows AS (
    SELECT
        evidence.principal_arn,
        evidence.action,
        CASE
            WHEN target_rules.target_mode = 'account'
                THEN 'arn:aws:iam::'
                    || split_part(evidence.principal_arn, ':', 5)
                    || ':root'
            WHEN evaluation_targets.output_arn IS NOT NULL
                THEN evaluation_targets.output_arn
            ELSE evidence.resource_arn
        END AS resource_arn,
        evidence.evaluation_type,
        evidence.evaluation_scope,
        evidence.statement_id,
        evidence.policy_identifier,
        evidence.condition,
        evidence.effect,
        evidence.resource,
        evidence.not_resource,
        evidence.policy_version,
        evidence.evaluation_resource_arn,
        evidence.resolution,
        evidence.defaulted
    FROM __SCHEMA__.final_permission_condition_evidence evidence
    LEFT JOIN __SCHEMA__.action_target_rules target_rules
        ON target_rules.action = evidence.action
    LEFT JOIN evaluation_policy_resources evaluation_targets
        ON evaluation_targets.arn = evidence.resource_arn
       AND evaluation_targets.evaluation_action = evidence.action
    -- Attach the same unresolved evidence to the preserved wildcard proof.
    UNION ALL
    SELECT
        evidence.principal_arn,
        evidence.action,
        evidence.resource_arn,
        evidence.evaluation_type,
        evidence.evaluation_scope,
        evidence.statement_id,
        evidence.policy_identifier,
        evidence.condition,
        evidence.effect,
        evidence.resource,
        evidence.not_resource,
        evidence.policy_version,
        evidence.evaluation_resource_arn,
        evidence.resolution,
        evidence.defaulted
    FROM __SCHEMA__.final_permission_condition_evidence evidence
    WHERE EXISTS (
        SELECT 1
        FROM evaluation_policy_resources targets
        WHERE targets.arn = evidence.resource_arn
          AND targets.preserve_action = evidence.action
    )
),
normalized_evidence AS (
    SELECT
        principal_arn,
        action,
        resource_arn,
        evaluation_type,
        evaluation_scope,
        statement_id,
        policy_identifier,
        condition,
        effect,
        resource,
        not_resource,
        policy_version,
        evaluation_resource_arn,
        resolution,
        defaulted,
        count(*) AS normalization_input_rows
    FROM normalized_evidence_rows
    GROUP BY
        principal_arn,
        action,
        resource_arn,
        evaluation_type,
        evaluation_scope,
        statement_id,
        policy_identifier,
        condition,
        effect,
        resource,
        not_resource,
        policy_version,
        evaluation_resource_arn,
        resolution,
        defaulted
),
scope_evidence AS (
    SELECT
        principal_arn,
        action,
        resource_arn,
        evaluation_type,
        evaluation_scope,
        list(
            struct_pack(
                statement_id := statement_id,
                policy_identifier := policy_identifier,
                condition := condition,
                effect := effect,
                resource := resource,
                not_resource := not_resource,
                policy_version := policy_version,
                evaluation_resource_arn := evaluation_resource_arn,
                resolution := resolution,
                defaulted := defaulted
            ) ORDER BY statement_id, evaluation_resource_arn
        ) AS alternatives,
        sum(normalization_input_rows) AS normalization_input_rows,
        count(*) AS normalized_evidence_rows
    FROM normalized_evidence
    GROUP BY
        principal_arn,
        action,
        resource_arn,
        evaluation_type,
        evaluation_scope
),
condition_metadata AS (
    SELECT
        principal_arn,
        action,
        resource_arn,
        to_json(
            list(
                struct_pack(
                    evaluation_type := evaluation_type,
                    evaluation_scope := evaluation_scope,
                    alternatives := alternatives
                ) ORDER BY evaluation_type, evaluation_scope
            )
        )::VARCHAR AS conditions,
        sum(normalization_input_rows) AS normalization_input_rows,
        sum(normalized_evidence_rows) AS normalized_evidence_rows
    FROM scope_evidence
    GROUP BY principal_arn, action, resource_arn
)
SELECT
    permissions.principal_arn,
    permissions.principal_account_id,
    permissions.action,
    permissions.resource_arn,
    permissions.resource_account_id,
    permissions.resource_type,
    permissions.resource_has_policy,
    coalesce(metadata.conditions, '') AS conditions,
    permissions.normalization_input_rows,
    coalesce(metadata.normalization_input_rows, 0) AS evidence_input_rows,
    coalesce(metadata.normalized_evidence_rows, 0) AS normalized_evidence_rows
FROM permission_rows permissions
LEFT JOIN condition_metadata metadata
    ON metadata.principal_arn = permissions.principal_arn
   AND metadata.action = permissions.action
   AND metadata.resource_arn = permissions.resource_arn;

-- __OPENHOUND_TRANSFORM_SECTION__:benchmark_materialization_metrics
-- Persist only scalar cardinalities needed to measure the blocking phase
-- without replaying its large normalization joins in the benchmark.
CREATE
OR REPLACE TABLE __SCHEMA__.lookup_materialization_metrics AS
WITH totals AS MATERIALIZED (
    SELECT
        sum(permissions.normalization_input_rows)::HUGEINT
            AS permission_input_rows,
        count(*)::HUGEINT AS permission_output_rows,
        sum(permissions.evidence_input_rows)::HUGEINT
            AS evidence_input_rows,
        sum(permissions.normalized_evidence_rows)::HUGEINT
            AS evidence_output_rows
    FROM __SCHEMA__.principal_permission_edges_unordered permissions
), s3_route_totals AS MATERIALIZED (
    SELECT
        (
            SELECT count(*)::HUGEINT
            FROM s3_policy_possible_allow_targets
        ) AS possible_allow_targets,
        (
            SELECT count(*)::HUGEINT
            FROM s3_policy_exact_principal_allow_targets
        ) AS exact_principal_routes,
        (
            SELECT count(*)::HUGEINT
            FROM s3_policy_account_principal_allow_targets
        ) AS account_principal_routes,
        (
            SELECT count(*)::HUGEINT
            FROM s3_policy_wildcard_principal_allow_targets
        ) AS wildcard_principal_routes,
        (
            SELECT count(*)::HUGEINT
            FROM s3_policy_not_principal_allow_targets
        ) AS not_principal_routes,
        (
            SELECT count(*)::HUGEINT
            FROM s3_cross_account_identity_matches
        ) AS identity_matches
)
SELECT
    'phase99'::VARCHAR AS phase,
    'permission_normalization'::VARCHAR AS component,
    totals.permission_input_rows AS input_rows,
    totals.permission_output_rows AS output_rows
FROM totals
UNION ALL
SELECT
    'phase99',
    'condition_evidence_normalization',
    totals.evidence_input_rows,
    totals.evidence_output_rows
FROM totals
UNION ALL
SELECT
    'phase99',
    'principal_permission_sort',
    totals.permission_output_rows,
    totals.permission_output_rows
FROM totals
UNION ALL
SELECT
    'phase47',
    's3_possible_allow_targets',
    s3_route_totals.possible_allow_targets,
    s3_route_totals.possible_allow_targets
FROM s3_route_totals
UNION ALL
SELECT
    'phase47',
    's3_exact_principal_routes',
    s3_route_totals.exact_principal_routes,
    s3_route_totals.exact_principal_routes
FROM s3_route_totals
UNION ALL
SELECT
    'phase47',
    's3_account_principal_routes',
    s3_route_totals.account_principal_routes,
    s3_route_totals.account_principal_routes
FROM s3_route_totals
UNION ALL
SELECT
    'phase47',
    's3_wildcard_principal_routes',
    s3_route_totals.wildcard_principal_routes,
    s3_route_totals.wildcard_principal_routes
FROM s3_route_totals
UNION ALL
SELECT
    'phase47',
    's3_not_principal_routes',
    s3_route_totals.not_principal_routes,
    s3_route_totals.not_principal_routes
FROM s3_route_totals
UNION ALL
SELECT
    'phase50',
    's3_cross_account_identity_matching',
    s3_route_totals.identity_matches,
    s3_route_totals.identity_matches
FROM s3_route_totals;

-- __OPENHOUND_TRANSFORM_SECTION__:principal_permission_sort
-- Keep the large sort separate from the aggregation/evidence query above so
-- DuckDB can complete and spill each blocking workload independently.
CREATE
OR REPLACE TABLE __SCHEMA__.principal_permission_edges AS
SELECT
    permissions.principal_arn,
    permissions.principal_account_id,
    permissions.action,
    permissions.resource_arn,
    permissions.resource_account_id,
    permissions.resource_type,
    permissions.resource_has_policy,
    permissions.conditions
FROM __SCHEMA__.principal_permission_edges_unordered permissions
ORDER BY
    permissions.resource_arn,
    permissions.action,
    permissions.principal_arn;

DROP TABLE __SCHEMA__.principal_permission_edges_unordered;

-- This query retains only permissions used by principal-owned evaluators.
-- It uses principal_permission_edges and principal_evaluation_actions.
-- Each output row represents one selected permission row, ordered by principal.
-- When evaluating access, no new decision occurs; this is a fixed action subset.
-- These rows are used later by User/role principal evaluation; ordering keeps each principal's rows grouped.
CREATE
OR REPLACE TABLE __SCHEMA__.principal_evaluation_permissions AS
SELECT
    permissions.principal_arn,
    permissions.principal_account_id,
    permissions.action,
    permissions.resource_arn,
    permissions.resource_account_id,
    permissions.resource_type,
    permissions.resource_has_policy,
    permissions.conditions
FROM __SCHEMA__.principal_permission_edges permissions
SEMI JOIN __SCHEMA__.principal_evaluation_actions actions
  ON actions.action = permissions.action
ORDER BY
    permissions.principal_arn,
    permissions.resource_type,
    permissions.resource_arn,
    permissions.action;
