-- __OPENHOUND_TRANSFORM_SECTION__:selector_patterns
-- Expand identity-policy selectors over the finite modeled action/resource universe.

-- Purpose: Normalize identity Action/NotAction and Resource/NotResource selectors.
-- Inputs: policy_statements and policy_statement_patterns.
-- Output grain: One row per identity statement/selector value in the corresponding table.
-- Consumers: Identity action/resource expansion below.
CREATE
OR REPLACE TABLE action_patterns AS
SELECT statement_id,
       policy_eval_type,
       effect,
       pattern AS action_pattern
FROM policy_statement_patterns('__SCHEMA__.policy_statements', 'Action')
WHERE has_action
  AND NOT has_not_action;

-- Purpose: Normalize identity NotAction selectors.
-- Output grain: One statement/NotAction pattern.
-- Consumers: Identity action complement expansion.
CREATE
OR REPLACE TABLE not_action_patterns AS
SELECT statement_id,
       policy_eval_type,
       effect,
       pattern AS not_action_pattern
FROM policy_statement_patterns('__SCHEMA__.policy_statements', 'NotAction')
WHERE has_not_action
  AND NOT has_action;

-- Purpose: Normalize identity Resource selectors.
-- Output grain: One statement/Resource pattern.
-- Consumers: Identity resource expansion.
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

-- Purpose: Normalize identity NotResource selectors.
-- Output grain: One statement/NotResource pattern.
-- Consumers: Identity resource complement expansion.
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

-- Purpose: Normalize permissions-boundary selectors for candidate intersection.
-- Inputs: permission_boundary_statements and policy_statement_patterns.
-- Output grain: One row per boundary statement/selector value in the corresponding table.
-- Consumers: Boundary matching in 70_boundary_evaluation.sql.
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

-- Purpose: Normalize boundary NotAction selectors.
-- Output grain: One statement/NotAction pattern.
-- Consumers: Boundary action complement matching.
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

-- Purpose: Normalize boundary Resource selectors.
-- Output grain: One statement/Resource pattern.
-- Consumers: Boundary resource matching.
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

-- Purpose: Normalize boundary NotResource selectors.
-- Output grain: One statement/NotResource pattern.
-- Consumers: Boundary resource complement matching.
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

-- Purpose: Normalize shared SCP/RCP selectors for organization constraints.
-- Inputs: organization_policy_statements and policy_statement_patterns.
-- Output grain: One row per organization statement/selector value in the corresponding table.
-- Consumers: SCP and RCP matching phases.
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

-- Purpose: Normalize organization-policy NotAction selectors.
-- Output grain: One statement/NotAction pattern.
-- Consumers: SCP/RCP action complement matching.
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

-- Purpose: Normalize organization-policy Resource selectors.
-- Output grain: One statement/Resource pattern.
-- Consumers: SCP/RCP resource matching.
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

-- Purpose: Normalize organization-policy NotResource selectors.
-- Output grain: One statement/NotResource pattern.
-- Consumers: SCP/RCP resource complement matching.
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
-- Purpose: Expand positive identity Action patterns over supported modeled actions.
-- Inputs: Identity action patterns and action_resource_types.
-- Output grain: One statement/matched action pair.
-- Authorization: Action matching is case-insensitive and excludes unsupported actions.
-- Consumers: matched_actions and compatible resource expansion.
CREATE
OR REPLACE TABLE matched_action_patterns AS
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

-- Purpose: Expand NotAction as a complement over supported modeled actions.
-- Inputs: Identity NotAction patterns and action_resource_types.
-- Output grain: One statement/action pair not matched by any negative pattern.
-- Authorization: Complements are bounded by supported modeled actions.
-- Consumers: matched_actions and compatible resource expansion.
-- IMPORTANT: This only uses the supported actions/edges, not the full AWS catalog
CREATE
OR REPLACE TABLE matched_not_action_patterns AS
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

-- Purpose: Present Action and statement-wide NotAction expansion through one relation.
-- Inputs: Positive and negative action-match tables.
-- Output grain: One unique statement/matched action pair.
-- Consumers: Resource expansion.
CREATE
OR REPLACE TABLE matched_actions AS
SELECT statement_id, policy_eval_type, effect, action
FROM matched_action_patterns
UNION ALL
SELECT statement_id, policy_eval_type, effect, not_action AS action
FROM matched_not_action_patterns;

-- Purpose: Add the principal-account and target-mode context needed to reject
-- account-local resources while each selector branch is being expanded.
-- Inputs: Matched actions, policy statements, and action target rules.
-- Output grain: One statement/action with its account-local evaluation context.
-- Consumers: Positive and negative Resource expansion.
CREATE
OR REPLACE TABLE matched_action_contexts AS
SELECT
    actions.statement_id,
    actions.policy_eval_type,
    actions.effect,
    actions.action,
    statements.principal_arn,
    split_part(statements.principal_arn, ':', 5) AS principal_account_id,
    statements.has_resource_variables,
    statements.has_resource,
    statements.has_not_resource,
    target_rules.target_mode
FROM matched_actions actions
JOIN __SCHEMA__.policy_statements statements
  ON statements.statement_id = actions.statement_id
LEFT JOIN __SCHEMA__.action_target_rules target_rules
  ON target_rules.action = actions.action;

-- __OPENHOUND_TRANSFORM_SECTION__:cross_account_s3_identity_matching
-- Purpose: Match cross-account S3 identity statements directly to compact
-- bucket-policy Principal routes and apply the identity Resource selector.
-- Inputs: Matched identity action contexts and compact S3 Allow routes.
-- Output grain: One matched identity statement/action/evaluation target.
-- Authorization: The bucket policy only keeps a target possible. Its exact
-- condition and variable evaluation remains deferred to the S3 evaluator.
-- Consumers: matched_resources and phase-105 S3 routing.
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

-- __OPENHOUND_TRANSFORM_SECTION__:resource_pattern_routing
-- Purpose: Classify and deduplicate positive identity Resource patterns before
-- expanding them over the resource inventory.
-- Inputs: Identity resource patterns and statement variable flags.
-- Output grain: One static statement/resource-pattern/classification row.
-- Authorization: Variable-bearing statements bypass selector matching and are
-- transported as compatible candidates for exact Python evaluation.
-- Consumers: Static universal, exact, and wildcard selector branches.
CREATE
OR REPLACE TABLE prepared_resource_patterns AS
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
-- Purpose: Materialize universal Resource expansion independently so its
-- action/resource joins can finish and spill before another branch starts.
-- Inputs: Matched actions, classified patterns, action types, and policy resources.
-- Output grain: One raw universal selector match.
-- Consumers: static_matched_resource_patterns.
CREATE
OR REPLACE TABLE universal_resource_selector_matches AS
SELECT
    actions.statement_id,
    actions.policy_eval_type,
    actions.effect,
    actions.action,
    resources.arn AS resource_arn,
    resources.owning_account_id AS resource_account_id,
    resources.resource_type
FROM matched_action_contexts actions
JOIN prepared_resource_patterns patterns
  ON patterns.statement_id = actions.statement_id
 AND patterns.policy_eval_type = actions.policy_eval_type
 AND patterns.effect = actions.effect
 AND patterns.pattern_type = 'universal'
JOIN __SCHEMA__.action_resource_types types
  ON types.action = actions.action
JOIN policy_resources resources
  ON resources.resource_type = types.resource_type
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
-- Purpose: Materialize exact Resource expansion independently.
-- Inputs: Matched actions, classified patterns, action types, and policy resources.
-- Output grain: One raw exact selector match.
-- Consumers: matched_resource_patterns.
CREATE
OR REPLACE TABLE exact_resource_selector_matches AS
SELECT
    actions.statement_id,
    actions.policy_eval_type,
    actions.effect,
    actions.action,
    resources.arn AS resource_arn,
    resources.owning_account_id AS resource_account_id,
    resources.resource_type
FROM matched_action_contexts actions
JOIN prepared_resource_patterns patterns
  ON patterns.statement_id = actions.statement_id
 AND patterns.policy_eval_type = actions.policy_eval_type
 AND patterns.effect = actions.effect
 AND patterns.pattern_type = 'exact'
JOIN __SCHEMA__.action_resource_types types
  ON types.action = actions.action
JOIN policy_resources resources
  ON resources.resource_type = types.resource_type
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
-- Purpose: Materialize wildcard Resource expansion independently.
-- Inputs: Matched actions, classified patterns, action types, and policy resources.
-- Output grain: One raw wildcard selector match.
-- Consumers: matched_resource_patterns.
CREATE
OR REPLACE TABLE wildcard_resource_selector_matches AS
SELECT
    actions.statement_id,
    actions.policy_eval_type,
    actions.effect,
    actions.action,
    resources.arn AS resource_arn,
    resources.owning_account_id AS resource_account_id,
    resources.resource_type
FROM matched_action_contexts actions
JOIN prepared_resource_patterns patterns
  ON patterns.statement_id = actions.statement_id
 AND patterns.policy_eval_type = actions.policy_eval_type
 AND patterns.effect = actions.effect
 AND patterns.pattern_type = 'wildcard'
JOIN __SCHEMA__.action_resource_types types
  ON types.action = actions.action
JOIN policy_resources resources
  ON resources.resource_type = types.resource_type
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

-- Purpose: Consolidate the already-evaluated static Resource branches once.
-- Inputs: Universal, exact, and wildcard selector matches.
-- Output grain: One unique statement/action/complete policy-resource row.
-- Consumers: Variable-match suppression and matched_resource_patterns.
CREATE
OR REPLACE TABLE static_matched_resource_patterns AS
SELECT DISTINCT
    statement_id,
    policy_eval_type,
    effect,
    action,
    resource_arn,
    resource_account_id,
    resource_type
FROM (
    SELECT
        statement_id,
        policy_eval_type,
        effect,
        action,
        resource_arn,
        resource_account_id,
        resource_type
    FROM universal_resource_selector_matches

    UNION ALL

    SELECT
        statement_id,
        policy_eval_type,
        effect,
        action,
        resource_arn,
        resource_account_id,
        resource_type
    FROM exact_resource_selector_matches

    UNION ALL

    SELECT
        statement_id,
        policy_eval_type,
        effect,
        action,
        resource_arn,
        resource_account_id,
        resource_type
    FROM wildcard_resource_selector_matches
);

-- __OPENHOUND_TRANSFORM_SECTION__:resource_variable_candidates
-- Purpose: Expand the rare variable-bearing identity statements only over
-- structurally compatible resources.
-- Inputs: Matched actions, statement variable flags, action types, and resources.
-- Output grain: One possible variable statement/action/resource match.
-- Authorization: No policy variable is resolved here. The raw statement is
-- transported as unknown evidence and Python evaluates it with request context.
-- Consumers: matched_resource_patterns and final condition evidence.
CREATE
OR REPLACE TABLE variable_resource_selector_matches AS
SELECT
    actions.statement_id,
    actions.policy_eval_type,
    actions.effect,
    actions.action,
    resources.arn AS resource_arn,
    resources.owning_account_id AS resource_account_id,
    resources.resource_type,
    NULL::BOOLEAN AS resource_selector_result
FROM matched_action_contexts actions
JOIN __SCHEMA__.policy_statements statements
  ON statements.statement_id = actions.statement_id
 AND statements.has_resource_variables
JOIN __SCHEMA__.action_resource_types types
  ON types.action = actions.action
JOIN policy_resources resources
  ON resources.resource_type = types.resource_type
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

-- Purpose: Append static selector matches and deferred variable candidates.
-- Inputs: Consolidated static and variable matches.
-- Output grain: One unique statement/action/complete policy-resource row.
-- Consumers: matched_resources.
CREATE
OR REPLACE TABLE matched_resource_patterns AS
SELECT
    statement_id,
    policy_eval_type,
    effect,
    action,
    resource_arn,
    resource_account_id,
    resource_type,
    TRUE AS resource_selector_result
FROM static_matched_resource_patterns

UNION ALL

SELECT
    statement_id,
    policy_eval_type,
    effect,
    action,
    resource_arn,
    resource_account_id,
    resource_type,
    resource_selector_result
FROM variable_resource_selector_matches;

-- __OPENHOUND_TRANSFORM_SECTION__:not_resource_pattern_routing
-- Purpose: Deduplicate static NotResource patterns before complement expansion.
-- Inputs: Identity NotResource patterns and statement variable flags.
-- Output grain: One static statement/NotResource pattern.
-- Authorization: Variable-bearing statements use the compatible candidate
-- branch above and are evaluated exactly by Python.
-- Consumers: not_resource_pattern_statements and matched_not_resource_patterns.
CREATE
OR REPLACE TABLE prepared_not_resource_patterns AS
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

-- Purpose: Materialize static statement keys that use NotResource.
-- Inputs: Static NotResource patterns.
-- Output grain: One negative-resource statement.
-- Consumers: matched_not_resource_patterns.
CREATE
OR REPLACE TABLE not_resource_pattern_statements AS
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
-- Purpose: Expand static NotResource statements through the original fast
-- anti-join path.
-- Inputs: Matched actions and static NotResource patterns.
-- Output grain: One statement/action/complete resource row.
-- Consumers: matched_resources.
CREATE
OR REPLACE TABLE matched_not_resource_patterns AS
SELECT
    actions.statement_id,
    actions.policy_eval_type,
    actions.effect,
    actions.action,
    resources.arn AS resource_arn,
    resources.owning_account_id AS resource_account_id,
    resources.resource_type,
    TRUE AS resource_selector_result
FROM matched_action_contexts actions
JOIN not_resource_pattern_statements statements
  ON statements.statement_id = actions.statement_id
 AND statements.policy_eval_type = actions.policy_eval_type
 AND statements.effect = actions.effect
JOIN __SCHEMA__.action_resource_types types
  ON types.action = actions.action
JOIN policy_resources resources
  ON resources.resource_type = types.resource_type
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

-- __OPENHOUND_TRANSFORM_SECTION__:statement_projection
-- Purpose: Present Resource and statement-wide NotResource expansion through one relation.
-- Inputs: Positive and negative complete resource-match tables.
-- Output grain: One unique statement/action/complete resource row.
-- Consumers: identity_statement_matches.
CREATE
OR REPLACE TABLE matched_resources AS
SELECT
    statement_id,
    policy_eval_type,
    effect,
    action,
    resource_arn,
    resource_account_id,
    resource_type,
    resource_selector_result
FROM matched_resource_patterns
UNION ALL
SELECT
    statement_id,
    policy_eval_type,
    effect,
    action,
    resource_arn,
    resource_account_id,
    resource_type,
    resource_selector_result
FROM matched_not_resource_patterns

UNION ALL

SELECT
    statement_id,
    policy_eval_type,
    effect,
    action,
    resource_arn,
    resource_account_id,
    resource_type,
    resource_selector_result
FROM s3_cross_account_identity_matches;

-- Purpose: Join identity statements to every compatible modeled action/resource target.
-- Inputs: Expanded selectors, policy statements, action/resource type definitions, and target rules.
-- Output grain: One contributing statement/principal/action/resource match.
-- Authorization: Enforces modeled type compatibility and configured account-local target rules.
-- Consumers: Identity evaluation and concrete constraint reevaluation.
CREATE
OR REPLACE TABLE __SCHEMA__.identity_statement_matches AS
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
FROM matched_resources resources
JOIN __SCHEMA__.policy_statements statements
  ON statements.statement_id = resources.statement_id;
-- Account-local filtering above prevents wildcard IAM statements such as
-- Resource: "*" from expanding across users, roles, and groups in other accounts.
-- Purpose: Name the statement-match output as the input boundary of identity decisions.
-- Inputs: identity_statement_matches.
-- Output grain: Identical to identity_statement_matches; no transformation is applied.
-- Consumers: 60_identity_evaluation.sql.
CREATE
OR REPLACE VIEW __SCHEMA__.statement_permission_triples AS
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
FROM __SCHEMA__.identity_statement_matches;
