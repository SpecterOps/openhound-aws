-- A permissions boundary is a maximum-permissions policy; it never grants
-- access by itself. This phase matches each authorization key against the
-- principal's boundary, evaluates matching conditions, and records whether the
-- boundary has a possible Allow or a known Deny. Identity paths and direct
-- paths marked require-Allow need a possible boundary Allow. Deny-only direct
-- paths only need to avoid a known-true boundary Deny.

-- This query pairs shared authorization keys with every statement in their attached boundary.
-- It uses constraint_candidate_keys and permission_boundary_statements.
-- Each output row represents one candidate/boundary-statement pair.
-- These rows are used later by boundary_statement_matches.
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

-- This query retains boundary statements whose action and resource selectors match.
-- It uses boundary candidate pairs and normalized boundary selector tables.
-- Each output row represents one matched candidate/boundary-statement pair.
-- These rows are used later by boundary_policy_statement_matches.
CREATE
OR REPLACE TEMP TABLE boundary_statement_matches AS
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

-- This query projects boundary matches into the shared condition-evaluator shape.
-- It uses boundary_statement_matches.
-- Each output row represents one matched boundary statement per candidate.
-- These rows are used later by boundary_statement_resolutions.
CREATE
OR REPLACE TEMP VIEW boundary_policy_statement_matches AS
SELECT principal_arn,
       principal_account_id, action, resource_arn, resource_account_id, resource_type, constraint_type AS evaluation_type, constraint_policy_identifier AS evaluation_scope, constraint_statement_id AS statement_id, constraint_policy_identifier AS policy_identifier, constraint_effect AS effect, constraint_condition AS condition, resource_selector_result
FROM boundary_statement_matches;

-- This query resolves every matching boundary statement condition.
-- It uses boundary_policy_statement_matches and shared condition evaluation.
-- Each output row represents one resolved boundary statement match.
-- These rows are used later by boundary decisions and final unresolved condition evidence.
CREATE
OR REPLACE TEMP TABLE boundary_statement_resolutions AS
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

DROP VIEW boundary_policy_statement_matches;
DROP VIEW boundary_candidate_statements;
DROP TABLE boundary_statement_matches;

-- This query retains keys for which at least one identity or direct path survives.
-- When evaluating access, identity and require-Allow direct paths need a possible
-- boundary Allow; deny-only direct paths need only avoid a known-true Deny.
-- Boundary decisions are joined directly into the surviving candidates so the
-- full candidate set is not materialized once as decisions and again as output.
CREATE
OR REPLACE TEMP TABLE boundary_effective_candidates AS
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
), effective_paths AS (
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
                boundaries.principal_arn IS NULL
                OR (
                    coalesce(decisions.has_allow, FALSE)
                    AND NOT coalesce(decisions.has_deny, FALSE)
                )
            )
        ) AS has_identity_path,
        (
            candidates.has_direct_require_allow_path
            AND (
                boundaries.principal_arn IS NULL
                OR (
                    coalesce(decisions.has_allow, FALSE)
                    AND NOT coalesce(decisions.has_deny, FALSE)
                )
            )
        ) AS has_direct_require_allow_path,
        (
            candidates.has_direct_deny_only_path
            AND (
                boundaries.principal_arn IS NULL
                OR NOT coalesce(decisions.has_deny, FALSE)
            )
        ) AS has_direct_deny_only_path,
        candidates.principal_id,
        candidates.action_id,
        candidates.target_id
    FROM constraint_candidate_keys candidates
    LEFT JOIN known_boundary_principals boundaries
      ON boundaries.principal_arn = candidates.principal_arn
    LEFT JOIN decisions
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
    paths.has_direct_deny_only_path,
    paths.principal_id,
    paths.action_id,
    paths.target_id
FROM effective_paths paths
WHERE paths.has_identity_path
   OR paths.has_direct_require_allow_path
   OR paths.has_direct_deny_only_path;

DROP TABLE constraint_candidate_keys;
