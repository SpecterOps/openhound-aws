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

-- Purpose: Expand positive identity Resource patterns over modeled policy resources.
-- Inputs: Identity resource patterns and policy_resources.
-- Output grain: One statement/matched resource pair.
-- Authorization: Wildcards are bounded by collected and synthetic policy resources.
-- Consumers: matched_resources.
CREATE
OR REPLACE TABLE matched_resource_patterns AS
        WITH cached_resource_patterns AS (
            SELECT statement_id, policy_eval_type, effect, resource_pattern
            FROM resource_patterns
        ), distinct_resource_patterns AS (
            SELECT DISTINCT resource_pattern
            FROM cached_resource_patterns
        ), matched_patterns AS (
            SELECT patterns.resource_pattern, resources.arn
            FROM distinct_resource_patterns patterns
            JOIN policy_resources resources
              ON patterns.resource_pattern = '*'
              OR resources.arn GLOB patterns.resource_pattern
        )
SELECT patterns.statement_id,
       patterns.policy_eval_type,
       patterns.effect,
       matches.arn AS resource
FROM cached_resource_patterns patterns
         JOIN matched_patterns matches
              ON matches.resource_pattern = patterns.resource_pattern;

-- Purpose: Expand NotResource as a complement over modeled policy resources.
-- Inputs: Identity NotResource patterns and policy_resources.
-- Output grain: One statement/resource pair not matched by the negative pattern.
-- Authorization: Complements are bounded by the same finite resource universe.
-- Consumers: matched_resources.
CREATE
OR REPLACE TABLE matched_not_resource_patterns AS
        WITH cached_not_resource_patterns AS (
            SELECT statement_id, policy_eval_type, effect, not_resource_pattern
            FROM not_resource_patterns
        ), distinct_not_resource_patterns AS (
            SELECT DISTINCT not_resource_pattern
            FROM cached_not_resource_patterns
        ), matched_patterns AS (
            SELECT patterns.not_resource_pattern, resources.arn
            FROM distinct_not_resource_patterns patterns
            JOIN policy_resources resources
              ON NOT (
                  patterns.not_resource_pattern = '*'
                  OR resources.arn GLOB patterns.not_resource_pattern
              )
        )
SELECT patterns.statement_id,
       patterns.policy_eval_type,
       patterns.effect,
       matches.arn AS not_resource
FROM cached_not_resource_patterns patterns
         JOIN matched_patterns matches
              ON matches.not_resource_pattern = patterns.not_resource_pattern;

-- Purpose: Present Resource and NotResource expansion through one relation.
-- Inputs: Positive and negative resource-match tables.
-- Output grain: One statement/matched resource pair.
-- Consumers: identity_statement_matches.
CREATE
OR REPLACE TABLE matched_resources AS
SELECT statement_id, policy_eval_type, effect, resource
FROM matched_resource_patterns
UNION ALL
SELECT statement_id, policy_eval_type, effect, not_resource
FROM matched_not_resource_patterns;

-- Purpose: Expand positive identity Action patterns over supported modeled actions.
-- Inputs: Identity action patterns and action_resource_types.
-- Output grain: One statement/matched action pair.
-- Authorization: Action matching is case-insensitive and excludes unsupported actions.
-- Consumers: identity_statement_matches.
CREATE
OR REPLACE TABLE matched_action_patterns AS
        WITH cached_action_patterns AS (
            SELECT statement_id, policy_eval_type, effect, action_pattern
            FROM action_patterns
        ), distinct_action_patterns AS (
            SELECT DISTINCT action_pattern
            FROM cached_action_patterns
        ), matched_patterns AS (
            SELECT DISTINCT patterns.action_pattern, actions.action
            FROM distinct_action_patterns patterns
            JOIN __SCHEMA__.action_resource_types actions
              ON patterns.action_pattern = '*'
              OR lower(actions.action) GLOB lower(patterns.action_pattern)
        )
SELECT patterns.statement_id,
       patterns.policy_eval_type,
       patterns.effect,
       matches.action
FROM cached_action_patterns patterns
         JOIN matched_patterns matches
              ON matches.action_pattern = patterns.action_pattern;

-- Purpose: Expand NotAction as a complement over supported modeled actions.
-- Inputs: Identity NotAction patterns and action_resource_types.
-- Output grain: One statement/action pair not matched by the negative pattern.
-- Authorization: Complements are bounded by supported modeled actions.
-- Consumers: identity_statement_matches.
-- IMPORTANT: This only uses the supported actions/edges, not the full AWS catalog
CREATE
OR REPLACE TABLE matched_not_action_patterns AS
        WITH cached_not_action_patterns AS (
            SELECT statement_id, policy_eval_type, effect, not_action_pattern
            FROM not_action_patterns
        ), distinct_not_action_patterns AS (
            SELECT DISTINCT not_action_pattern
            FROM cached_not_action_patterns
        ), matched_patterns AS (
            SELECT DISTINCT patterns.not_action_pattern, actions.action
            FROM distinct_not_action_patterns patterns
            JOIN __SCHEMA__.action_resource_types actions
              ON NOT (
                  patterns.not_action_pattern = '*'
                  OR lower(actions.action) GLOB lower(patterns.not_action_pattern)
              )
        )
SELECT patterns.statement_id,
       patterns.policy_eval_type,
       patterns.effect,
       matches.action AS not_action
FROM cached_not_action_patterns patterns
         JOIN matched_patterns matches
              ON matches.not_action_pattern = patterns.not_action_pattern;

-- Purpose: Join identity statements to every compatible modeled action/resource target.
-- Inputs: Expanded selectors, policy statements, action/resource type definitions, and target rules.
-- Output grain: One contributing statement/principal/action/resource match.
-- Authorization: Enforces modeled type compatibility and configured account-local target rules.
-- Consumers: Identity evaluation and concrete constraint reevaluation.
CREATE
OR REPLACE TABLE __SCHEMA__.identity_statement_matches AS
        WITH statement_actions AS (
            SELECT statement_id, policy_eval_type, effect, action
            FROM matched_action_patterns
            UNION ALL
            SELECT statement_id, policy_eval_type, effect, not_action AS action
            FROM matched_not_action_patterns
        ), statement_resources AS (
            SELECT
                matches.statement_id,
                matches.policy_eval_type,
                matches.effect,
                matches.resource AS resource_arn,
                inventory.owning_account_id AS resource_account_id,
                inventory.resource_type,
                inventory.evaluation_action,
                inventory.account_local
            FROM matched_resources matches
            JOIN policy_resources inventory
              ON inventory.arn = matches.resource
        )
SELECT DISTINCT statements.principal_arn,
                split_part(statements.principal_arn, ':', 5) AS principal_account_id,
                actions.statement_id,
                statements.policy_source,
                statements.policy_identifier,
                actions.policy_eval_type,
                actions.effect,
                statements.condition,
                actions.action,
                resources.resource_arn,
                resources.resource_account_id,
                resources.resource_type
FROM statement_actions actions
         JOIN statement_resources resources
              ON resources.statement_id = actions.statement_id
                  AND resources.policy_eval_type = actions.policy_eval_type
                  AND resources.effect = actions.effect
         JOIN __SCHEMA__.policy_statements statements
              ON statements.statement_id = actions.statement_id
         JOIN __SCHEMA__.action_resource_types types
              ON types.action = actions.action
                  AND types.resource_type = resources.resource_type
         LEFT JOIN __SCHEMA__.action_target_rules target_rules
              ON target_rules.action = actions.action
WHERE (
      split_part(actions.action, ':', 1) != 'iam'
      OR split_part(statements.principal_arn, ':', 5) = resources.resource_account_id
  )
  AND (
      NOT resources.account_local
      OR split_part(statements.principal_arn, ':', 5) = resources.resource_account_id
  )
  AND (
      resources.resource_type != 'aws:account'
      OR split_part(statements.principal_arn, ':', 5) = resources.resource_account_id
  )
  AND (
      target_rules.target_mode IS DISTINCT FROM 'account'
      OR split_part(statements.principal_arn, ':', 5) = resources.resource_account_id
  )
  AND (
      resources.evaluation_action IS NULL
      OR resources.evaluation_action = actions.action
  );
--  ^ This prevents wildcard IAM statements such as Resource: "*" from being expanded across users, roles, and groups in every account. IAM resources are account-local
-- Purpose: Name the statement-match output as the input boundary of identity decisions.
-- Inputs: identity_statement_matches.
-- Output grain: Identical to identity_statement_matches; no transformation is applied.
-- Consumers: 60_identity_evaluation.sql.
CREATE
OR REPLACE VIEW __SCHEMA__.statement_permission_triples AS
SELECT *
FROM __SCHEMA__.identity_statement_matches;
