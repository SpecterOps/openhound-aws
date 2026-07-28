-- Evaluate permissions boundaries once for shared identity/direct authorization keys.

-- Purpose: Pair shared authorization keys with every statement in their attached boundary.
-- Inputs: constraint_candidate_keys and permission_boundary_statements.
-- Output grain: One candidate/boundary-statement pair.
-- Consumers: boundary_statement_matches.
CREATE
OR REPLACE TEMP VIEW boundary_candidate_statements AS
SELECT
    candidates.principal_arn,
    candidates.principal_account_id,
    candidates.action,
    candidates.resource_arn,
    candidates.resource_account_id,
    candidates.resource_type,
    candidates.action AS candidate_action,
    candidates.resource_arn AS candidate_resource_arn,
    'permissions_boundary' AS constraint_type,
    statements.statement_id AS constraint_statement_id,
    statements.policy_identifier AS constraint_policy_identifier,
    NULL::VARCHAR AS constraint_level_id,
    statements.effect AS constraint_effect,
    statements.condition AS constraint_condition,
    statements.policy_version,
    statements.has_resource_variables,
    statements.has_action,
    statements.has_not_action,
    statements.has_resource,
    statements.has_not_resource
FROM constraint_candidate_keys candidates
JOIN __SCHEMA__.permission_boundary_statements statements
  ON statements.principal_arn = candidates.principal_arn;

-- Purpose: Retain boundary statements whose action and resource selectors match.
-- Inputs: Boundary candidate pairs and normalized boundary selector tables.
-- Output grain: One matched candidate/boundary-statement pair.
-- Consumers: boundary_policy_statement_matches.
CREATE
OR REPLACE TABLE boundary_statement_matches AS
SELECT
    matches.principal_arn,
    matches.principal_account_id,
    matches.action,
    matches.resource_arn,
    matches.resource_account_id,
    matches.resource_type,
    matches.candidate_action,
    matches.candidate_resource_arn,
    matches.constraint_type,
    matches.constraint_statement_id,
    matches.constraint_policy_identifier,
    matches.constraint_level_id,
    matches.constraint_effect,
    matches.constraint_condition,
    matches.policy_version,
    matches.has_resource_variables,
    matches.has_action,
    matches.has_not_action,
    matches.has_resource,
    matches.has_not_resource,
    matches.resource_selector_result
FROM __CONSTRAINT_STATEMENT_MATCHER__(
        'boundary_candidate_statements',
        'boundary_action_patterns',
        'boundary_not_action_patterns',
        'boundary_resource_patterns',
        'boundary_not_resource_patterns'
     ) matches;

-- Purpose: Project boundary matches into the shared condition-evaluator shape.
-- Inputs: boundary_statement_matches.
-- Output grain: One matched boundary statement per candidate.
-- Consumers: boundary_statement_resolutions.
CREATE
OR REPLACE TEMP VIEW boundary_policy_statement_matches AS
SELECT principal_arn,
       principal_account_id, action, resource_arn, resource_account_id, resource_type, constraint_type AS evaluation_type, constraint_policy_identifier AS evaluation_scope, constraint_statement_id AS statement_id, constraint_policy_identifier AS policy_identifier, constraint_effect AS effect, constraint_condition AS condition, resource_selector_result
FROM boundary_statement_matches;

-- Purpose: Resolve every matching boundary statement condition.
-- Inputs: boundary_policy_statement_matches and shared condition evaluation.
-- Output grain: One resolved boundary statement match.
-- Consumers: Boundary decisions and final unresolved condition evidence.
CREATE
OR REPLACE TABLE boundary_statement_resolutions AS
SELECT
    resolutions.principal_arn,
    resolutions.principal_account_id,
    resolutions.action,
    resolutions.resource_arn,
    resolutions.resource_account_id,
    resolutions.resource_type,
    resolutions.evaluation_type,
    resolutions.evaluation_scope,
    resolutions.statement_id,
    resolutions.policy_identifier,
    resolutions.effect,
    resolutions.condition,
    resolutions.resource_selector_result,
    resolutions.condition_result
FROM evaluate_policy_statement_conditions(
        'boundary_policy_statement_matches'
     ) resolutions;

-- Purpose: Materialize reusable boundary decisions for every authorization key.
-- Inputs: Shared authorization keys, known boundary documents, and resolutions.
-- Output grain: One principal/action/resource boundary decision.
-- Consumers: Identity/direct path filtering and SCP candidate selection.
CREATE
OR REPLACE TABLE boundary_constraint_decisions AS
WITH known_boundary_principals AS (
    SELECT DISTINCT principal_arn
    FROM __SCHEMA__.permission_boundary_policies
    WHERE policy_document IS NOT NULL
), decisions AS (
    SELECT
        principal_arn,
        action,
        resource_arn,
        bool_or(
            effect = 'Allow'
            AND condition_result IS NOT FALSE
        ) AS has_allow,
        bool_or(
            effect = 'Deny'
            AND condition_result IS TRUE
        ) AS has_deny
    FROM boundary_statement_resolutions
    GROUP BY principal_arn, action, resource_arn
)
SELECT
    candidates.principal_arn,
    candidates.action,
    candidates.resource_arn,
    boundaries.principal_arn IS NOT NULL AS has_boundary,
    coalesce(decisions.has_allow, FALSE) AS has_allow,
    coalesce(decisions.has_deny, FALSE) AS has_deny
FROM constraint_candidate_keys candidates
LEFT JOIN known_boundary_principals boundaries
  ON boundaries.principal_arn = candidates.principal_arn
LEFT JOIN decisions
  ON decisions.principal_arn = candidates.principal_arn
 AND decisions.action = candidates.action
 AND decisions.resource_arn = candidates.resource_arn;

-- Purpose: Retain keys for which at least one identity or direct path survives.
-- Authorization: Identity and require-Allow direct paths need a possible
-- boundary Allow; deny-only direct paths need only avoid a known-true Deny.
CREATE
OR REPLACE TABLE boundary_effective_candidates AS
WITH effective_paths AS (
    SELECT
        candidates.principal_arn,
        candidates.principal_account_id,
        candidates.action,
        candidates.resource_arn,
        candidates.resource_account_id,
        candidates.resource_type,
        (
            candidates.has_identity_path
            AND (
                NOT decisions.has_boundary
                OR (
                    decisions.has_allow
                    AND NOT decisions.has_deny
                )
            )
        ) AS has_identity_path,
        (
            candidates.has_direct_require_allow_path
            AND (
                NOT decisions.has_boundary
                OR (
                    decisions.has_allow
                    AND NOT decisions.has_deny
                )
            )
        ) AS has_direct_require_allow_path,
        (
            candidates.has_direct_deny_only_path
            AND (
                NOT decisions.has_boundary
                OR NOT decisions.has_deny
            )
        ) AS has_direct_deny_only_path
    FROM constraint_candidate_keys candidates
    JOIN boundary_constraint_decisions decisions
      ON decisions.principal_arn = candidates.principal_arn
     AND decisions.action = candidates.action
     AND decisions.resource_arn = candidates.resource_arn
)
SELECT
    paths.principal_arn,
    paths.principal_account_id,
    paths.action,
    paths.resource_arn,
    paths.resource_account_id,
    paths.resource_type,
    paths.has_identity_path,
    paths.has_direct_require_allow_path,
    paths.has_direct_deny_only_path
FROM effective_paths paths
WHERE paths.has_identity_path
   OR paths.has_direct_require_allow_path
   OR paths.has_direct_deny_only_path;
