-- Phase 60: build sparse staging routes for conversion-time identity evaluation.
-- transforms.py combines these relations in bounded target batches into the
-- persistent identity_candidate_routes table, then drops the staging tables.

-- Classify every identity Allow statement's Resource/NotResource selector. Static
-- selectors retain their patterns; '*' and variable-bearing selectors become compact
-- broad modes so later phases avoid eagerly expanding them against every target.
CREATE OR REPLACE TEMP TABLE identity_statement_selector_programs AS
WITH statement_patterns AS (
    -- Present positive and negative resource patterns through one normalized column.
    SELECT statement_id, resource_pattern AS pattern
    FROM resource_patterns
    WHERE policy_eval_type = 'identity'
      AND effect = 'Allow'

    UNION ALL

    SELECT statement_id, not_resource_pattern AS pattern
    FROM not_resource_patterns
    WHERE policy_eval_type = 'identity'
      AND effect = 'Allow'
), normalized AS (
    -- Recover statement flags even when a selector expands to no pattern rows.
    SELECT
        statements.statement_id,
        statements.has_resource_variables,
        statements.has_resource,
        statements.has_not_resource,
        coalesce(
            list(
                DISTINCT patterns.pattern
                ORDER BY patterns.pattern
            ) FILTER (WHERE patterns.pattern IS NOT NULL),
            []::VARCHAR[]
        ) AS selector_patterns
    FROM __SCHEMA__.policy_statements statements
    LEFT JOIN statement_patterns patterns USING (statement_id)
    WHERE statements.policy_eval_type = 'identity'
      AND statements.effect = 'Allow'
    GROUP BY
        statements.statement_id,
        statements.has_resource_variables,
        statements.has_resource,
        statements.has_not_resource
), programs AS (
    -- Reduce IAM selector shapes to the four routing behaviors used downstream:
    -- include, exclude, broad all/dynamic, or none.
    SELECT
        statement_id,
        CASE
            WHEN has_resource_variables THEN 'dynamic'
            WHEN has_resource AND NOT has_not_resource
                 AND list_contains(selector_patterns, '*') THEN 'all'
            WHEN has_resource AND NOT has_not_resource
                 AND len(selector_patterns) > 0 THEN 'include'
            WHEN has_not_resource AND NOT has_resource
                 AND list_contains(selector_patterns, '*') THEN 'none'
            WHEN has_not_resource AND NOT has_resource THEN 'exclude'
            ELSE 'none'
        END AS selector_mode,
        CASE
            WHEN has_resource_variables
              OR list_contains(selector_patterns, '*')
              OR NOT (has_resource != has_not_resource)
                THEN []::VARCHAR[]
            ELSE selector_patterns
        END AS selector_patterns
    FROM normalized
)
SELECT
    statement_id,
    selector_mode,
    selector_patterns,
    to_json(struct_pack(
        selector_mode := selector_mode,
        selector_patterns := selector_patterns
    ))::VARCHAR AS selector_key
FROM programs;

-- Deduplicate identical selector programs across statements. Bounded pattern matching
-- is performed once per selector ID rather than once per policy statement.
CREATE OR REPLACE TABLE __SCHEMA__.identity_resource_selector_programs AS
SELECT
    (row_number() OVER (ORDER BY selector_key) - 1)::UINTEGER AS selector_id,
    selector_key,
    first(selector_mode) AS selector_mode,
    first(selector_patterns) AS selector_patterns,
    min(statement_id) AS representative_statement_id
FROM identity_statement_selector_programs
GROUP BY selector_key
ORDER BY selector_id;

-- Retain the statement-to-shared-selector association for action route construction.
CREATE OR REPLACE TABLE __SCHEMA__.identity_statement_selectors AS
SELECT
    statements.statement_id,
    programs.selector_id
FROM identity_statement_selector_programs statements
JOIN __SCHEMA__.identity_resource_selector_programs programs USING (selector_key)
ORDER BY statements.statement_id;

-- Receive per-shard lists of target IDs matched by each static selector program.
CREATE OR REPLACE TABLE __SCHEMA__.identity_selector_target_maps (
    selector_id UINTEGER,
    target_shard_id UINTEGER,
    target_ids UINTEGER[]
);

-- The durable selector catalog and statement mapping now replace this scratch table.
DROP TABLE identity_statement_selector_programs;

-- Expand identity Allow statements only across modeled actions that satisfy their
-- Action/NotAction selectors. Resource expansion remains deferred and bounded.
CREATE OR REPLACE TABLE __SCHEMA__.identity_statement_action_routes AS
WITH modeled_actions AS (
    SELECT DISTINCT action
    FROM __SCHEMA__.action_resource_types
), matched_actions AS (
    -- Match positive patterns before joining statements. A correlated selector
    -- macro over statements CROSS JOIN actions buffers every candidate pair,
    -- including the many pairs that are immediately rejected.
    SELECT patterns.statement_id, actions.action
    FROM action_patterns patterns
    JOIN modeled_actions actions
      ON lower(actions.action) GLOB lower(patterns.action_pattern)

    UNION

    SELECT statements.statement_id, actions.action
    FROM __SCHEMA__.policy_statements statements
    CROSS JOIN modeled_actions actions
    ANTI JOIN (
        SELECT patterns.statement_id, actions.action
        FROM not_action_patterns patterns
        JOIN modeled_actions actions
          ON lower(actions.action) GLOB lower(patterns.not_action_pattern)
    ) excluded
      ON excluded.statement_id = statements.statement_id
     AND excluded.action = actions.action
    WHERE statements.has_not_action
)
SELECT DISTINCT
    statements.statement_id,
    selectors.selector_id,
    selector_programs.selector_mode,
    statements.principal_arn,
    split_part(statements.principal_arn, ':', 5) AS principal_account_id,
    matches.action
FROM __SCHEMA__.policy_statements statements
JOIN __SCHEMA__.identity_statement_selectors selectors USING (statement_id)
JOIN __SCHEMA__.identity_resource_selector_programs selector_programs
  USING (selector_id)
JOIN matched_actions matches USING (statement_id)
WHERE statements.policy_eval_type = 'identity'
  AND statements.effect = 'Allow'
ORDER BY principal_account_id, principal_arn, action, statement_id;

-- Collapse statement detail when only the existence of a principal/action identity
-- route is needed, notably for cross-account S3 policy routing.
CREATE OR REPLACE TABLE __SCHEMA__.identity_principal_action_routes AS
SELECT DISTINCT
    principal_arn,
    principal_account_id,
    action
FROM __SCHEMA__.identity_statement_action_routes
ORDER BY principal_account_id, principal_arn, action;

-- Resolve modeled action/resource compatibility to concrete evaluation targets.
-- account_local is aggregated because multiple catalog resource types can converge on
-- the same action and evaluation target.
CREATE OR REPLACE TEMP TABLE conversion_action_target_routes AS
SELECT
    actions.action,
    targets.arn AS evaluation_arn,
    targets.owning_account_id AS evaluation_account_id,
    targets.resource_type AS evaluation_resource_type,
    bool_and(resources.account_local) AS account_local
FROM permission_action_resource_type_ids compatible
JOIN permission_action_dimensions actions USING (action_id)
JOIN permission_resource_dimensions resources USING (resource_type_id)
JOIN permission_target_dimensions targets USING (target_id)
WHERE resources.evaluation_action IS NULL
   OR resources.evaluation_action = actions.action
GROUP BY
    actions.action,
    targets.arn,
    targets.owning_account_id,
    targets.resource_type
ORDER BY actions.action, targets.arn;

-- Separate the resource Rust evaluates from the graph endpoint Python emits. Target
-- rules may redirect output to an account or parent resource; preserve rules retain an
-- additional edge to the original evaluation target.
CREATE OR REPLACE TABLE __SCHEMA__.identity_action_target_routes AS
WITH primary_routes AS (
    -- Apply the ordinary output redirect defined by the action's target rule.
    SELECT
        routes.action,
        action_routes.dispatch_to_resource_account,
        routes.evaluation_arn,
        routes.evaluation_account_id,
        routes.evaluation_resource_type,
        CASE
            WHEN target_rules.target_mode = 'account' THEN NULL::VARCHAR
            WHEN evaluation.output_arn IS NOT NULL THEN evaluation.output_arn
            ELSE routes.evaluation_arn
        END AS output_arn,
        CASE
            WHEN target_rules.target_mode = 'account' THEN NULL::VARCHAR
            ELSE routes.evaluation_account_id
        END AS output_account_id,
        CASE
            WHEN target_rules.target_mode = 'account' THEN 'aws:account'
            WHEN evaluation.output_resource_type IS NOT NULL
                THEN evaluation.output_resource_type
            ELSE routes.evaluation_resource_type
        END AS output_resource_type,
        target_rules.target_mode,
        routes.account_local,
        FALSE AS preserved_evaluation_target
    FROM conversion_action_target_routes routes
    JOIN __SCHEMA__.action_routes action_routes USING (action)
    LEFT JOIN __SCHEMA__.action_target_rules target_rules USING (action)
    LEFT JOIN evaluation_policy_resources evaluation
      ON evaluation.arn = routes.evaluation_arn
     AND evaluation.evaluation_action = routes.action
), preserved_routes AS (
    -- Add the original evaluation target when a definition explicitly requires both
    -- redirected and direct graph routes.
    SELECT
        routes.action,
        action_routes.dispatch_to_resource_account,
        routes.evaluation_arn,
        routes.evaluation_account_id,
        routes.evaluation_resource_type,
        routes.evaluation_arn AS output_arn,
        routes.evaluation_account_id AS output_account_id,
        routes.evaluation_resource_type AS output_resource_type,
        NULL::VARCHAR AS target_mode,
        routes.account_local,
        TRUE AS preserved_evaluation_target
    FROM conversion_action_target_routes routes
    JOIN __SCHEMA__.action_routes action_routes USING (action)
    JOIN evaluation_policy_resources evaluation
      ON evaluation.arn = routes.evaluation_arn
     AND evaluation.preserve_action = routes.action
)
SELECT
    routed.action,
    routed.dispatch_to_resource_account,
    routed.evaluation_arn,
    routed.evaluation_account_id,
    routed.evaluation_resource_type,
    routed.output_arn,
    routed.output_account_id,
    routed.output_resource_type,
    routed.target_mode,
    routed.account_local,
    routed.preserved_evaluation_target,
    EXISTS (
        SELECT 1
        FROM __SCHEMA__.resource_policy_statements policies
        WHERE policies.policy_resource_arn = routed.evaluation_arn
           OR starts_with(
               routed.evaluation_arn,
               policies.policy_resource_arn || '/'
           )
    ) AS resource_has_policy
FROM (
    SELECT
        action,
        dispatch_to_resource_account,
        evaluation_arn,
        evaluation_account_id,
        evaluation_resource_type,
        output_arn,
        output_account_id,
        output_resource_type,
        target_mode,
        account_local,
        preserved_evaluation_target
    FROM primary_routes
    UNION ALL
    SELECT
        action,
        dispatch_to_resource_account,
        evaluation_arn,
        evaluation_account_id,
        evaluation_resource_type,
        output_arn,
        output_account_id,
        output_resource_type,
        target_mode,
        account_local,
        preserved_evaluation_target
    FROM preserved_routes
) routed
ORDER BY
    output_account_id,
    output_resource_type,
    output_arn,
    action,
    evaluation_arn;

-- Bound cross-account S3 identity candidates to buckets whose policy Principal form
-- could delegate the same action. Full Resource, condition, Deny, and policy-ceiling
-- evaluation still occurs later; these rows only prevent an all-bucket expansion.
CREATE OR REPLACE TABLE __SCHEMA__.identity_cross_account_s3_routes AS
WITH candidates AS (
    -- Exact user/role principals.
    SELECT
        principals.principal_arn,
        principals.principal_account_id,
        targets.action,
        targets.evaluation_arn
    FROM s3_policy_exact_principal_allow_targets targets
    JOIN __SCHEMA__.identity_principal_action_routes principals
      ON principals.principal_arn = targets.principal_arn
     AND principals.action = targets.action
     AND principals.principal_account_id != targets.resource_account_id

    UNION ALL

    -- Account IDs and account-root principals include identities from that account.
    SELECT
        principals.principal_arn,
        principals.principal_account_id,
        targets.action,
        targets.evaluation_arn
    FROM s3_policy_account_principal_allow_targets targets
    JOIN __SCHEMA__.identity_principal_action_routes principals
      ON principals.principal_account_id = targets.principal_account_id
     AND principals.action = targets.action
     AND principals.principal_account_id != targets.resource_account_id

    UNION ALL

    -- Wildcard principals may include any external identity with the action route.
    SELECT
        principals.principal_arn,
        principals.principal_account_id,
        targets.action,
        targets.evaluation_arn
    FROM s3_policy_wildcard_principal_allow_targets targets
    JOIN __SCHEMA__.identity_principal_action_routes principals
      ON principals.action = targets.action
     AND principals.principal_account_id != targets.resource_account_id

    UNION ALL

    -- NotPrincipal includes every external identity except matching exclusions.
    SELECT
        principals.principal_arn,
        principals.principal_account_id,
        targets.action,
        targets.evaluation_arn
    FROM s3_policy_not_principal_allow_targets targets
    JOIN __SCHEMA__.identity_principal_action_routes principals
      ON principals.action = targets.action
     AND principals.principal_account_id != targets.resource_account_id
    WHERE NOT EXISTS (
        SELECT 1
        FROM s3_policy_not_principal_selectors selectors
        WHERE selectors.statement_id = targets.constraint_statement_id
          AND matches_aws_principal_selector(
              principals.principal_arn,
              principals.principal_account_id,
              selectors.principal_selector
          )
    )
)
SELECT DISTINCT
    candidates.principal_arn,
    candidates.principal_account_id,
    candidates.action,
    candidates.evaluation_arn
FROM candidates
ORDER BY principal_account_id, principal_arn, action, evaluation_arn;

-- Target routing has been persisted. not_resource_patterns is also no longer needed
-- after selector programs and the S3 cross-account bounds have been constructed.
DROP TABLE conversion_action_target_routes;
DROP TABLE not_resource_patterns;
DROP TABLE IF EXISTS not_resource_patterns;
