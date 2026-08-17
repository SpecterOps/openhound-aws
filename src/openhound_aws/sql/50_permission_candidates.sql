-- __OPENHOUND_TRANSFORM_SECTION__:selector_patterns
-- Legacy full-materialization phase retained for benchmark comparison only.
-- The active pipeline uses 50_policy_selector_patterns.sql and evaluates
-- identity-policy routes during conversion.

-- This phase turns normalized identity-policy statements into concrete
-- principal/action/resource candidates. Action and NotAction selectors expand
-- only over actions for which OpenHound can emit or evaluate an edge. Resource
-- and NotResource selectors expand only over collected or deliberately modeled
-- targets. A row produced here is still a candidate: phase 60 applies identity
-- conditions and Deny precedence, and phases 70-90 apply boundaries, SCPs, and
-- RCPs.

-- This query normalizes identity Action/NotAction and Resource/NotResource selectors.
-- It uses policy_statements and policy_statement_patterns.
-- Each output row represents one identity statement/selector value in the corresponding table.
-- These rows are used later by identity action/resource expansion below.
CREATE
OR REPLACE TABLE action_patterns AS
SELECT statement_id,
       policy_eval_type,
       effect,
       pattern AS action_pattern
FROM policy_statement_patterns('__SCHEMA__.policy_statements', 'Action')
WHERE has_action
  AND NOT has_not_action;

-- This query normalizes identity NotAction selectors.
-- Each output row represents one statement/NotAction pattern.
-- These rows are used later by identity action complement expansion.
CREATE
OR REPLACE TABLE not_action_patterns AS
SELECT statement_id,
       policy_eval_type,
       effect,
       pattern AS not_action_pattern
FROM policy_statement_patterns('__SCHEMA__.policy_statements', 'NotAction')
WHERE has_not_action
  AND NOT has_action;

-- This query normalizes identity Resource selectors.
-- Each output row represents one statement/Resource pattern.
-- These rows are used later by identity resource expansion.
CREATE
OR REPLACE TABLE resource_patterns AS
SELECT statement_id,
       policy_eval_type,
       effect,
       policy_version,
       pattern AS resource_pattern
FROM policy_statement_patterns('__SCHEMA__.policy_statements', 'Resource')
WHERE has_resource
  AND NOT has_not_resource;

-- This query normalizes identity NotResource selectors.
-- Each output row represents one statement/NotResource pattern.
-- These rows are used later by identity resource complement expansion.
CREATE
OR REPLACE TABLE not_resource_patterns AS
SELECT statement_id,
       policy_eval_type,
       effect,
       policy_version,
       pattern AS not_resource_pattern
FROM policy_statement_patterns('__SCHEMA__.policy_statements', 'NotResource')
WHERE has_not_resource
  AND NOT has_resource;

-- This query normalizes permissions-boundary selectors for candidate intersection.
-- It uses permission_boundary_statements and policy_statement_patterns.
-- Each output row represents one boundary statement/selector value in the corresponding table.
-- These rows are used later by boundary matching in 70_boundary_evaluation.sql.
CREATE
OR REPLACE TABLE boundary_action_patterns AS
SELECT statement_id,
       pattern AS action_pattern
FROM policy_statement_patterns(
        '__SCHEMA__.permission_boundary_statements',
        'Action'
     )
WHERE has_action
  AND NOT has_not_action;

-- This query normalizes boundary NotAction selectors.
-- Each output row represents one statement/NotAction pattern.
-- These rows are used later by boundary action complement matching.
CREATE
OR REPLACE TABLE boundary_not_action_patterns AS
SELECT statement_id,
       pattern AS not_action_pattern
FROM policy_statement_patterns(
        '__SCHEMA__.permission_boundary_statements',
        'NotAction'
     )
WHERE has_not_action
  AND NOT has_action;

-- This query normalizes boundary Resource selectors.
-- Each output row represents one statement/Resource pattern.
-- These rows are used later by boundary resource matching.
CREATE
OR REPLACE TABLE boundary_resource_patterns AS
SELECT statement_id,
       pattern AS resource_pattern
FROM policy_statement_patterns(
        '__SCHEMA__.permission_boundary_statements',
        'Resource'
     )
WHERE has_resource
  AND NOT has_not_resource;

-- This query normalizes boundary NotResource selectors.
-- Each output row represents one statement/NotResource pattern.
-- These rows are used later by boundary resource complement matching.
CREATE
OR REPLACE TABLE boundary_not_resource_patterns AS
SELECT statement_id,
       pattern AS not_resource_pattern
FROM policy_statement_patterns(
        '__SCHEMA__.permission_boundary_statements',
        'NotResource'
     )
WHERE has_not_resource
  AND NOT has_resource;

-- This query normalizes shared SCP/RCP selectors for organization constraints.
-- It uses organization_policy_statements and policy_statement_patterns.
-- Each output row represents one organization statement/selector value in the corresponding table.
-- These rows are used later by SCP and RCP matching phases.
CREATE
OR REPLACE TABLE organization_action_patterns AS
SELECT statement_id,
       pattern AS action_pattern
FROM policy_statement_patterns(
        '__SCHEMA__.organization_policy_statements',
        'Action'
     )
WHERE has_action
  AND NOT has_not_action;

-- This query normalizes organization-policy NotAction selectors.
-- Each output row represents one statement/NotAction pattern.
-- These rows are used later by SCP/RCP action complement matching.
CREATE
OR REPLACE TABLE organization_not_action_patterns AS
SELECT statement_id,
       pattern AS not_action_pattern
FROM policy_statement_patterns(
        '__SCHEMA__.organization_policy_statements',
        'NotAction'
     )
WHERE has_not_action
  AND NOT has_action;

-- This query normalizes organization-policy Resource selectors.
-- Each output row represents one statement/Resource pattern.
-- These rows are used later by SCP/RCP resource matching.
CREATE
OR REPLACE TABLE organization_resource_patterns AS
SELECT statement_id,
       pattern AS resource_pattern
FROM policy_statement_patterns(
        '__SCHEMA__.organization_policy_statements',
        'Resource'
     )
WHERE has_resource
  AND NOT has_not_resource;

-- This query normalizes organization-policy NotResource selectors.
-- Each output row represents one statement/NotResource pattern.
-- These rows are used later by SCP/RCP resource complement matching.
CREATE
OR REPLACE TABLE organization_not_resource_patterns AS
SELECT statement_id,
       pattern AS not_resource_pattern
FROM policy_statement_patterns(
        '__SCHEMA__.organization_policy_statements',
        'NotResource'
     )
WHERE has_not_resource
  AND NOT has_resource;

-- __OPENHOUND_TRANSFORM_SECTION__:action_matching
-- This query expands positive identity Action patterns over supported modeled actions.
-- It uses identity action patterns and action_resource_types.
-- Each output row represents one statement/matched action pair.
-- When evaluating access, action matching is case-insensitive and excludes unsupported actions.
-- These rows are used later by matched_actions and compatible resource expansion.
CREATE
OR REPLACE TEMP TABLE matched_action_patterns AS
WITH supported_actions AS (
    SELECT DISTINCT
        action,
        lower(action) AS action_low
    FROM __SCHEMA__.action_resource_types
), prepared_patterns AS (
    SELECT DISTINCT
        statement_id,
        policy_eval_type,
        effect,
        lower(action_pattern) AS action_pattern,
        CASE
            WHEN action_pattern = '*' THEN 'universal'
            WHEN strpos(action_pattern, '*') = 0
             AND strpos(action_pattern, '?') = 0 THEN 'exact'
            ELSE 'wildcard'
        END AS pattern_type
    FROM action_patterns
), matches AS (
    SELECT
        patterns.statement_id,
        patterns.policy_eval_type,
        patterns.effect,
        actions.action
    FROM prepared_patterns patterns
    CROSS JOIN supported_actions actions
    WHERE patterns.pattern_type = 'universal'

    UNION ALL

    SELECT
        patterns.statement_id,
        patterns.policy_eval_type,
        patterns.effect,
        actions.action
    FROM prepared_patterns patterns
    JOIN supported_actions actions
      ON actions.action_low = patterns.action_pattern
    WHERE patterns.pattern_type = 'exact'

    UNION ALL

    SELECT
        patterns.statement_id,
        patterns.policy_eval_type,
        patterns.effect,
        actions.action
    FROM prepared_patterns patterns
    JOIN supported_actions actions
      ON actions.action_low GLOB patterns.action_pattern
    WHERE patterns.pattern_type = 'wildcard'
)
SELECT DISTINCT
    statement_id,
    policy_eval_type,
    effect,
    action
FROM matches;

-- This query expands NotAction as a complement over supported modeled actions.
-- It uses identity NotAction patterns and action_resource_types.
-- Each output row represents one statement/action pair not matched by any negative pattern.
-- When evaluating access, complements are bounded by supported modeled actions.
-- These rows are used later by matched_actions and compatible resource expansion.
-- Important: This only uses the supported actions/edges, not the full AWS catalog
CREATE
OR REPLACE TEMP TABLE matched_not_action_patterns AS
WITH supported_actions AS (
    SELECT DISTINCT
        action,
        lower(action) AS action_low
    FROM __SCHEMA__.action_resource_types
), negative_statements AS (
    SELECT DISTINCT
        statement_id,
        policy_eval_type,
        effect
    FROM not_action_patterns
), prepared_patterns AS (
    SELECT DISTINCT
        statement_id,
        lower(not_action_pattern) AS not_action_pattern
    FROM not_action_patterns
)
SELECT
    statements.statement_id,
    statements.policy_eval_type,
    statements.effect,
    actions.action AS not_action
FROM negative_statements statements
CROSS JOIN supported_actions actions
WHERE NOT EXISTS (
    SELECT 1
    FROM prepared_patterns patterns
    WHERE patterns.statement_id = statements.statement_id
      AND (
          patterns.not_action_pattern = '*'
          OR actions.action_low GLOB patterns.not_action_pattern
      )
);

-- This query presents Action and statement-wide NotAction expansion through one relation.
-- It uses positive and negative action-match tables.
-- Each output row represents one unique statement/matched action pair.
-- These rows are used later by resource expansion.
CREATE
OR REPLACE TEMP TABLE matched_actions AS
SELECT statement_id, policy_eval_type, effect, action
FROM matched_action_patterns
UNION ALL
SELECT statement_id, policy_eval_type, effect, not_action AS action
FROM matched_not_action_patterns;

DROP TABLE matched_action_patterns;
DROP TABLE matched_not_action_patterns;

-- This query adds the principal-account and target-mode context needed to reject
-- account-local resources while each selector branch is being expanded.
-- It uses matched actions, policy statements, and action target rules.
-- Each output row represents one statement/action with its account-local evaluation context.
-- These rows are used later by positive and negative Resource expansion.
CREATE
OR REPLACE TABLE matched_action_contexts AS
SELECT
    actions.statement_id,
    actions.policy_eval_type,
    actions.effect,
    actions.action,
    action_dimensions.action_id,
    statements.principal_arn,
    split_part(statements.principal_arn, ':', 5) AS principal_account_id,
    statements.has_resource_variables,
    statements.has_resource,
    statements.has_not_resource,
    target_rules.target_mode
FROM matched_actions actions
JOIN permission_action_dimensions action_dimensions
  ON action_dimensions.action = actions.action
JOIN __SCHEMA__.policy_statements statements
  ON statements.statement_id = actions.statement_id
LEFT JOIN __SCHEMA__.action_target_rules target_rules
  ON target_rules.action = actions.action
WHERE actions.effect = 'Allow';

DROP TABLE matched_actions;

-- This query establishes the cross-phase output before resource branches run.
-- Each completed branch appends directly to this table and is then released,
-- avoiding full-size union intermediates while preserving the phase-60 contract.
CREATE
OR REPLACE TEMP TABLE identity_statement_matches AS
SELECT
    statements.principal_arn,
    split_part(statements.principal_arn, ':', 5) AS principal_account_id,
    statements.statement_id,
    statements.policy_source,
    statements.policy_identifier,
    statements.policy_eval_type,
    statements.effect,
    statements.condition,
    NULL::BOOLEAN AS resource_selector_result,
    NULL::VARCHAR AS action,
    resources.arn AS resource_arn,
    resources.owning_account_id AS resource_account_id,
    resources.resource_type
FROM __SCHEMA__.policy_statements statements
CROSS JOIN policy_resources resources
WHERE FALSE;

-- __OPENHOUND_TRANSFORM_SECTION__:cross_account_s3_identity_matching
-- This query matches cross-account S3 identity statements directly to compact
-- bucket-policy principal routes and applies the identity Resource selector.
-- It uses matched identity action contexts and compact S3 Allow routes.
-- Each output row represents one matched identity statement/action/evaluation target.
-- When evaluating access, the bucket policy only keeps a target possible. Its exact
-- condition and variable evaluation remains deferred to the S3 evaluator.
-- These rows are appended directly to identity_statement_matches.
CREATE
OR REPLACE TEMP TABLE s3_cross_account_identity_matches AS
WITH candidate_routes AS (
    SELECT
        actions.statement_id,
        actions.policy_eval_type,
        actions.effect,
        actions.principal_arn,
        actions.principal_account_id,
        actions.has_resource_variables,
        actions.has_resource,
        actions.has_not_resource,
        targets.action,
        targets.evaluation_arn,
        targets.resource_account_id,
        targets.resource_type
    FROM s3_policy_exact_principal_allow_targets targets
    JOIN matched_action_contexts actions
      ON actions.action = targets.action
     AND actions.principal_arn = targets.principal_arn
     AND actions.principal_account_id != targets.resource_account_id

    UNION ALL

    SELECT
        actions.statement_id,
        actions.policy_eval_type,
        actions.effect,
        actions.principal_arn,
        actions.principal_account_id,
        actions.has_resource_variables,
        actions.has_resource,
        actions.has_not_resource,
        targets.action,
        targets.evaluation_arn,
        targets.resource_account_id,
        targets.resource_type
    FROM s3_policy_account_principal_allow_targets targets
    JOIN matched_action_contexts actions
      ON actions.action = targets.action
     AND actions.principal_account_id = targets.principal_account_id
     AND actions.principal_account_id != targets.resource_account_id

    UNION ALL

    SELECT
        actions.statement_id,
        actions.policy_eval_type,
        actions.effect,
        actions.principal_arn,
        actions.principal_account_id,
        actions.has_resource_variables,
        actions.has_resource,
        actions.has_not_resource,
        targets.action,
        targets.evaluation_arn,
        targets.resource_account_id,
        targets.resource_type
    FROM s3_policy_wildcard_principal_allow_targets targets
    JOIN matched_action_contexts actions
      ON actions.action = targets.action
     AND actions.principal_account_id != targets.resource_account_id

    UNION ALL

    SELECT
        actions.statement_id,
        actions.policy_eval_type,
        actions.effect,
        actions.principal_arn,
        actions.principal_account_id,
        actions.has_resource_variables,
        actions.has_resource,
        actions.has_not_resource,
        targets.action,
        targets.evaluation_arn,
        targets.resource_account_id,
        targets.resource_type
    FROM s3_policy_not_principal_allow_targets targets
    JOIN matched_action_contexts actions
      ON actions.action = targets.action
     AND actions.principal_account_id != targets.resource_account_id
    WHERE NOT EXISTS (
        SELECT 1
        FROM s3_policy_not_principal_selectors selectors
        WHERE selectors.statement_id = targets.constraint_statement_id
          AND matches_aws_principal_selector(
              actions.principal_arn,
              actions.principal_account_id,
              selectors.principal_selector
          )
    )
), resolutions AS (
    SELECT
        candidates.statement_id,
        candidates.policy_eval_type,
        candidates.effect,
        candidates.principal_arn,
        candidates.principal_account_id,
        candidates.action,
        candidates.evaluation_arn AS resource_arn,
        candidates.resource_account_id,
        candidates.resource_type,
        resource_policy_selector_result(
            candidates.statement_id,
            candidates.evaluation_arn,
            candidates.has_resource_variables,
            candidates.has_resource,
            candidates.has_not_resource,
            'resource_patterns',
            'not_resource_patterns'
        ) AS resource_selector_result
    FROM candidate_routes candidates
)
SELECT DISTINCT
    resolutions.statement_id,
    resolutions.policy_eval_type,
    resolutions.effect,
    resolutions.principal_arn,
    resolutions.principal_account_id,
    resolutions.action,
    resolutions.resource_arn,
    resolutions.resource_account_id,
    resolutions.resource_type,
    resolutions.resource_selector_result
FROM resolutions
WHERE resolutions.resource_selector_result IS NOT FALSE;

INSERT INTO identity_statement_matches
SELECT
    statements.principal_arn,
    split_part(statements.principal_arn, ':', 5) AS principal_account_id,
    resources.statement_id,
    statements.policy_source,
    statements.policy_identifier,
    resources.policy_eval_type,
    resources.effect,
    statements.condition,
    resources.resource_selector_result,
    resources.action,
    resources.resource_arn,
    resources.resource_account_id,
    resources.resource_type
FROM s3_cross_account_identity_matches resources
JOIN __SCHEMA__.policy_statements statements
  ON statements.statement_id = resources.statement_id;

DROP TABLE s3_cross_account_identity_matches;

-- __OPENHOUND_TRANSFORM_SECTION__:resource_pattern_routing
-- This query classifies and deduplicates positive identity Resource patterns before
-- expanding them over the resource inventory.
-- It uses identity resource patterns and statement variable flags.
-- Each output row represents one static statement/resource-pattern/classification row.
-- When evaluating access, variable-bearing statements bypass selector matching and are
-- transported as compatible candidates for exact Python evaluation.
-- These rows are used later by static universal, exact, and wildcard selector branches.
CREATE
OR REPLACE TEMP TABLE prepared_resource_patterns AS
SELECT DISTINCT
    patterns.statement_id,
    patterns.policy_eval_type,
    patterns.effect,
    patterns.resource_pattern,
    CASE
        WHEN patterns.resource_pattern = '*' THEN 'universal'
        WHEN strpos(patterns.resource_pattern, '*') = 0
         AND strpos(patterns.resource_pattern, '?') = 0 THEN 'exact'
        ELSE 'wildcard'
    END AS pattern_type
FROM resource_patterns patterns
WHERE NOT EXISTS (
    SELECT 1
    FROM __SCHEMA__.policy_statements statements
    WHERE statements.statement_id = patterns.statement_id
      AND statements.has_resource_variables
);

-- __OPENHOUND_TRANSFORM_SECTION__:resource_universal_matching
-- This query materializes universal Resource expansion independently so its
-- action/resource joins can finish and spill before another branch starts.
-- It uses matched actions, classified patterns, action types, and policy resources.
-- Each output row represents one raw universal selector match.
-- These rows are used later by static_matched_resource_patterns.
CREATE
OR REPLACE TEMP TABLE universal_resource_selector_matches AS
SELECT
    actions.statement_id,
    actions.policy_eval_type,
    actions.effect,
    actions.action_id,
    resources.target_id
FROM matched_action_contexts actions
SEMI JOIN prepared_resource_patterns patterns
  ON patterns.statement_id = actions.statement_id
 AND patterns.policy_eval_type = actions.policy_eval_type
 AND patterns.effect = actions.effect
 AND patterns.pattern_type = 'universal'
JOIN permission_action_resource_type_ids types
  ON types.action_id = actions.action_id
JOIN permission_resource_dimensions resources
  ON resources.resource_type_id = types.resource_type_id
 AND (
     resources.evaluation_action IS NULL
     OR resources.evaluation_action = actions.action
 )
 AND (
     split_part(actions.action, ':', 1) != 'iam'
     OR actions.principal_account_id = resources.owning_account_id
 )
 AND (
     NOT resources.account_local
     OR actions.principal_account_id = resources.owning_account_id
 )
 AND (
     resources.resource_type != 'aws:account'
     OR actions.principal_account_id = resources.owning_account_id
 )
 AND (
     actions.target_mode IS DISTINCT FROM 'account'
     OR actions.principal_account_id = resources.owning_account_id
 )
 AND (
     split_part(actions.action, ':', 1) != 's3'
     OR actions.principal_account_id = resources.owning_account_id
 );

-- __OPENHOUND_TRANSFORM_SECTION__:resource_exact_matching
-- This query materializes exact Resource expansion independently.
-- It uses matched actions, classified patterns, action types, and policy resources.
-- Each output row represents one raw exact selector match.
-- These rows are consolidated with the other static selector branches.
CREATE
OR REPLACE TEMP TABLE exact_resource_selector_matches AS
SELECT
    actions.statement_id,
    actions.policy_eval_type,
    actions.effect,
    actions.action_id,
    resources.target_id
FROM matched_action_contexts actions
JOIN prepared_resource_patterns patterns
  ON patterns.statement_id = actions.statement_id
 AND patterns.policy_eval_type = actions.policy_eval_type
 AND patterns.effect = actions.effect
 AND patterns.pattern_type = 'exact'
JOIN permission_action_resource_type_ids types
  ON types.action_id = actions.action_id
JOIN permission_resource_dimensions resources
  ON resources.resource_type_id = types.resource_type_id
 AND resources.arn = patterns.resource_pattern
 AND (
     resources.evaluation_action IS NULL
     OR resources.evaluation_action = actions.action
 )
 AND (
     split_part(actions.action, ':', 1) != 'iam'
     OR actions.principal_account_id = resources.owning_account_id
 )
 AND (
     NOT resources.account_local
     OR actions.principal_account_id = resources.owning_account_id
 )
 AND (
     resources.resource_type != 'aws:account'
     OR actions.principal_account_id = resources.owning_account_id
 )
 AND (
     actions.target_mode IS DISTINCT FROM 'account'
     OR actions.principal_account_id = resources.owning_account_id
 )
 AND (
     split_part(actions.action, ':', 1) != 's3'
     OR actions.principal_account_id = resources.owning_account_id
 );

-- __OPENHOUND_TRANSFORM_SECTION__:resource_wildcard_matching
-- This query materializes wildcard Resource expansion independently.
-- It uses matched actions, classified patterns, action types, and policy resources.
-- Each output row represents one raw wildcard selector match.
-- These rows are consolidated with the other static selector branches.
CREATE
OR REPLACE TEMP TABLE wildcard_resource_selector_matches AS
SELECT
    actions.statement_id,
    actions.policy_eval_type,
    actions.effect,
    actions.action_id,
    resources.target_id
FROM matched_action_contexts actions
JOIN prepared_resource_patterns patterns
  ON patterns.statement_id = actions.statement_id
 AND patterns.policy_eval_type = actions.policy_eval_type
 AND patterns.effect = actions.effect
 AND patterns.pattern_type = 'wildcard'
JOIN permission_action_resource_type_ids types
  ON types.action_id = actions.action_id
JOIN permission_resource_dimensions resources
  ON resources.resource_type_id = types.resource_type_id
 AND resources.arn GLOB patterns.resource_pattern
 AND (
     resources.evaluation_action IS NULL
     OR resources.evaluation_action = actions.action
 )
 AND (
     split_part(actions.action, ':', 1) != 'iam'
     OR actions.principal_account_id = resources.owning_account_id
 )
 AND (
     NOT resources.account_local
     OR actions.principal_account_id = resources.owning_account_id
 )
 AND (
     resources.resource_type != 'aws:account'
     OR actions.principal_account_id = resources.owning_account_id
 )
 AND (
     actions.target_mode IS DISTINCT FROM 'account'
     OR actions.principal_account_id = resources.owning_account_id
 )
 AND (
     split_part(actions.action, ':', 1) != 's3'
     OR actions.principal_account_id = resources.owning_account_id
 );

DROP TABLE prepared_resource_patterns;

-- This query consolidates the already-evaluated static Resource branches once.
-- It uses Universal, exact, and wildcard selector matches.
-- Each output row represents one unique statement/action/complete policy-resource row.
-- These rows are appended directly to identity_statement_matches.
CREATE
OR REPLACE TEMP TABLE static_matched_resource_patterns AS
SELECT DISTINCT
    statement_id,
    policy_eval_type,
    effect,
    action_id,
    target_id
FROM (
    SELECT
        statement_id,
        policy_eval_type,
        effect,
        action_id,
        target_id
    FROM universal_resource_selector_matches

    UNION ALL

    SELECT
        statement_id,
        policy_eval_type,
        effect,
        action_id,
        target_id
    FROM exact_resource_selector_matches

    UNION ALL

    SELECT
        statement_id,
        policy_eval_type,
        effect,
        action_id,
        target_id
    FROM wildcard_resource_selector_matches
);

DROP TABLE universal_resource_selector_matches;
DROP TABLE exact_resource_selector_matches;
DROP TABLE wildcard_resource_selector_matches;

INSERT INTO identity_statement_matches
SELECT
    statements.principal_arn,
    split_part(statements.principal_arn, ':', 5) AS principal_account_id,
    resources.statement_id,
    statements.policy_source,
    statements.policy_identifier,
    resources.policy_eval_type,
    resources.effect,
    statements.condition,
    TRUE AS resource_selector_result,
    actions.action,
    targets.arn,
    targets.owning_account_id,
    targets.resource_type
FROM static_matched_resource_patterns resources
JOIN __SCHEMA__.policy_statements statements
  ON statements.statement_id = resources.statement_id
JOIN permission_action_dimensions actions
  ON actions.action_id = resources.action_id
JOIN permission_target_dimensions targets
  ON targets.target_id = resources.target_id;

DROP TABLE static_matched_resource_patterns;

-- __OPENHOUND_TRANSFORM_SECTION__:resource_variable_candidates
-- This query expands the rare variable-bearing identity statements only over
-- structurally compatible resources.
-- It uses matched actions, statement variable flags, action types, and resources.
-- Each output row represents one possible variable statement/action/resource match.
-- When evaluating access, no policy variable is resolved here. The raw statement is
-- transported as unknown evidence and Python evaluates it with request context.
-- These rows are appended directly to identity_statement_matches for final condition evidence.
CREATE
OR REPLACE TEMP TABLE variable_resource_selector_matches AS
SELECT
    actions.statement_id,
    actions.policy_eval_type,
    actions.effect,
    actions.action_id,
    resources.target_id,
    NULL::BOOLEAN AS resource_selector_result
FROM matched_action_contexts actions
JOIN __SCHEMA__.policy_statements statements
  ON statements.statement_id = actions.statement_id
 AND statements.has_resource_variables
JOIN permission_action_resource_type_ids types
  ON types.action_id = actions.action_id
JOIN permission_resource_dimensions resources
  ON resources.resource_type_id = types.resource_type_id
 AND (
     resources.evaluation_action IS NULL
     OR resources.evaluation_action = actions.action
 )
 AND (
     split_part(actions.action, ':', 1) != 'iam'
     OR actions.principal_account_id = resources.owning_account_id
 )
 AND (
     NOT resources.account_local
     OR actions.principal_account_id = resources.owning_account_id
 )
 AND (
     resources.resource_type != 'aws:account'
     OR actions.principal_account_id = resources.owning_account_id
 )
 AND (
     actions.target_mode IS DISTINCT FROM 'account'
     OR actions.principal_account_id = resources.owning_account_id
 )
 AND (
     split_part(actions.action, ':', 1) != 's3'
     OR actions.principal_account_id = resources.owning_account_id
 );

INSERT INTO identity_statement_matches
SELECT
    statements.principal_arn,
    split_part(statements.principal_arn, ':', 5) AS principal_account_id,
    resources.statement_id,
    statements.policy_source,
    statements.policy_identifier,
    resources.policy_eval_type,
    resources.effect,
    statements.condition,
    resources.resource_selector_result,
    actions.action,
    targets.arn,
    targets.owning_account_id,
    targets.resource_type
FROM variable_resource_selector_matches resources
JOIN __SCHEMA__.policy_statements statements
  ON statements.statement_id = resources.statement_id
JOIN permission_action_dimensions actions
  ON actions.action_id = resources.action_id
JOIN permission_target_dimensions targets
  ON targets.target_id = resources.target_id;

DROP TABLE variable_resource_selector_matches;

-- __OPENHOUND_TRANSFORM_SECTION__:not_resource_pattern_routing
-- This query deduplicates static NotResource patterns before complement expansion.
-- It uses identity NotResource patterns and statement variable flags.
-- Each output row represents one static statement/NotResource pattern.
-- When evaluating access, variable-bearing statements use the compatible candidate
-- branch above and are evaluated exactly by Python.
-- These rows are used later by not_resource_pattern_statements and matched_not_resource_patterns.
CREATE
OR REPLACE TEMP TABLE prepared_not_resource_patterns AS
SELECT DISTINCT
    patterns.statement_id,
    patterns.not_resource_pattern
FROM not_resource_patterns patterns
WHERE NOT EXISTS (
    SELECT 1
    FROM __SCHEMA__.policy_statements statements
    WHERE statements.statement_id = patterns.statement_id
      AND statements.has_resource_variables
);

-- This query materializes static statement keys that use NotResource.
-- It uses static NotResource patterns.
-- Each output row represents one negative-resource statement.
-- These rows are used later by matched_not_resource_patterns.
CREATE
OR REPLACE TEMP TABLE not_resource_pattern_statements AS
SELECT DISTINCT
    patterns.statement_id,
    patterns.policy_eval_type,
    patterns.effect
FROM not_resource_patterns patterns
WHERE NOT EXISTS (
    SELECT 1
    FROM __SCHEMA__.policy_statements statements
    WHERE statements.statement_id = patterns.statement_id
      AND statements.has_resource_variables
);

-- __OPENHOUND_TRANSFORM_SECTION__:not_resource_static_matching
-- This query expands static NotResource statements through the original fast
-- anti-join path.
-- It uses matched actions and static NotResource patterns.
-- Each output row represents one statement/action/complete resource row.
-- These rows are appended directly to identity_statement_matches.
CREATE
OR REPLACE TEMP TABLE matched_not_resource_patterns AS
SELECT
    actions.statement_id,
    actions.policy_eval_type,
    actions.effect,
    actions.action_id,
    resources.target_id,
    TRUE AS resource_selector_result
FROM matched_action_contexts actions
JOIN not_resource_pattern_statements statements
  ON statements.statement_id = actions.statement_id
 AND statements.policy_eval_type = actions.policy_eval_type
 AND statements.effect = actions.effect
JOIN permission_action_resource_type_ids types
  ON types.action_id = actions.action_id
JOIN permission_resource_dimensions resources
  ON resources.resource_type_id = types.resource_type_id
 AND (
     resources.evaluation_action IS NULL
     OR resources.evaluation_action = actions.action
 )
 AND (
     split_part(actions.action, ':', 1) != 'iam'
     OR actions.principal_account_id = resources.owning_account_id
 )
 AND (
     NOT resources.account_local
     OR actions.principal_account_id = resources.owning_account_id
 )
 AND (
     resources.resource_type != 'aws:account'
     OR actions.principal_account_id = resources.owning_account_id
 )
 AND (
     actions.target_mode IS DISTINCT FROM 'account'
     OR actions.principal_account_id = resources.owning_account_id
 )
 AND (
     split_part(actions.action, ':', 1) != 's3'
     OR actions.principal_account_id = resources.owning_account_id
 )
WHERE NOT EXISTS (
    SELECT 1
    FROM prepared_not_resource_patterns patterns
    WHERE patterns.statement_id = actions.statement_id
      AND (
          patterns.not_resource_pattern = '*'
          OR resources.arn GLOB patterns.not_resource_pattern
      )
);

DROP TABLE prepared_not_resource_patterns;
DROP TABLE not_resource_pattern_statements;

INSERT INTO identity_statement_matches
SELECT
    statements.principal_arn,
    split_part(statements.principal_arn, ':', 5) AS principal_account_id,
    resources.statement_id,
    statements.policy_source,
    statements.policy_identifier,
    resources.policy_eval_type,
    resources.effect,
    statements.condition,
    resources.resource_selector_result,
    actions.action,
    targets.arn,
    targets.owning_account_id,
    targets.resource_type
FROM matched_not_resource_patterns resources
JOIN __SCHEMA__.policy_statements statements
  ON statements.statement_id = resources.statement_id
JOIN permission_action_dimensions actions
  ON actions.action_id = resources.action_id
JOIN permission_target_dimensions targets
  ON targets.target_id = resources.target_id;

DROP TABLE matched_not_resource_patterns;

-- __OPENHOUND_TRANSFORM_SECTION__:candidate_bound_identity_denies
-- Identity Denies cannot change an identity decision unless an Allow produced the
-- same principal/action/resource candidate. Match Denies against that compact key
-- set instead of expanding them independently over the complete resource catalog.
CREATE
OR REPLACE TEMP TABLE identity_deny_candidate_matches AS
WITH candidate_statements AS (
    SELECT
        candidates.principal_arn,
        candidates.principal_account_id,
        candidates.action,
        candidates.resource_arn,
        candidates.resource_account_id,
        candidates.resource_type,
        statements.statement_id,
        statements.policy_source,
        statements.policy_identifier,
        statements.policy_eval_type,
        statements.effect,
        statements.condition,
        statements.has_resource_variables,
        statements.has_resource,
        statements.has_not_resource
    FROM __SCHEMA__.policy_statements statements
    JOIN identity_statement_matches candidates
      ON candidates.principal_arn = statements.principal_arn
    WHERE statements.effect = 'Deny'
      AND policy_action_selectors_match(
            statements.statement_id,
            candidates.action,
            statements.has_action,
            statements.has_not_action,
            'action_patterns',
            'not_action_patterns'
          )
), resolutions AS (
    SELECT
        candidates.principal_arn,
        candidates.principal_account_id,
        candidates.action,
        candidates.resource_arn,
        candidates.resource_account_id,
        candidates.resource_type,
        candidates.statement_id,
        candidates.policy_source,
        candidates.policy_identifier,
        candidates.policy_eval_type,
        candidates.effect,
        candidates.condition,
        resource_policy_selector_result(
            candidates.statement_id,
            candidates.resource_arn,
            candidates.has_resource_variables,
            candidates.has_resource,
            candidates.has_not_resource,
            'resource_patterns',
            'not_resource_patterns'
        ) AS resource_selector_result
    FROM candidate_statements candidates
)
SELECT DISTINCT
    principal_arn,
    principal_account_id,
    statement_id,
    policy_source,
    policy_identifier,
    policy_eval_type,
    effect,
    condition,
    resource_selector_result,
    action,
    resource_arn,
    resource_account_id,
    resource_type
FROM resolutions
WHERE resource_selector_result IS NOT FALSE;

INSERT INTO identity_statement_matches
SELECT
    principal_arn,
    principal_account_id,
    statement_id,
    policy_source,
    policy_identifier,
    policy_eval_type,
    effect,
    condition,
    resource_selector_result,
    action,
    resource_arn,
    resource_account_id,
    resource_type
FROM identity_deny_candidate_matches;

DROP TABLE identity_deny_candidate_matches;

-- __OPENHOUND_TRANSFORM_SECTION__:statement_projection
-- Account-local filtering above prevents wildcard IAM statements such as
-- Resource: "*" from expanding across users, roles, and groups in other accounts.
-- This query names the statement-match output as the input boundary of identity decisions.
-- It uses identity_statement_matches.
-- The output rows are identical to identity_statement_matches; no transformation is applied.
-- These rows are used later by 60_identity_evaluation.sql.
CREATE
OR REPLACE TEMP VIEW statement_permission_triples AS
SELECT
    principal_arn,
    principal_account_id,
    statement_id,
    policy_source,
    policy_identifier,
    policy_eval_type,
    effect,
    condition,
    resource_selector_result,
    action,
    resource_arn,
    resource_account_id,
    resource_type
FROM identity_statement_matches;
