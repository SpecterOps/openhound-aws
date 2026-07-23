-- Intersect identity-effective permissions with each principal's permissions boundary.

-- Purpose: Pair identity candidates with every statement in their attached boundary.
-- Inputs: identity_effective_candidates and permission_boundary_statements.
-- Output grain: One candidate/boundary-statement pair.
-- Consumers: boundary_statement_matches.
CREATE
OR REPLACE TEMP VIEW boundary_candidate_statements AS
SELECT candidates.*,
       candidates.action            AS candidate_action,
       candidates.resource_arn      AS candidate_resource_arn,
       'permissions_boundary'       AS constraint_type,
       statements.statement_id      AS constraint_statement_id,
       statements.policy_identifier AS constraint_policy_identifier,
       NULL::VARCHAR AS constraint_level_id, statements.effect AS constraint_effect,
       statements.condition         AS constraint_condition,
       statements.has_action,
       statements.has_not_action,
       statements.has_resource,
       statements.has_not_resource
FROM identity_effective_candidates candidates
         JOIN __SCHEMA__.permission_boundary_statements statements
              ON statements.principal_arn = candidates.principal_arn;

-- Purpose: Retain boundary statements whose action and resource selectors match.
-- Inputs: Boundary candidate pairs and normalized boundary selector tables.
-- Output grain: One matched candidate/boundary-statement pair.
-- Consumers: boundary_policy_statement_matches.
CREATE
OR REPLACE TABLE boundary_statement_matches AS
SELECT *
FROM match_policy_statements(
        'boundary_candidate_statements',
        'boundary_action_patterns',
        'boundary_not_action_patterns',
        'boundary_resource_patterns',
        'boundary_not_resource_patterns'
     );

-- Purpose: Project boundary matches into the shared condition-evaluator shape.
-- Inputs: boundary_statement_matches.
-- Output grain: One matched boundary statement per candidate.
-- Consumers: boundary_statement_resolutions.
CREATE
OR REPLACE TEMP VIEW boundary_policy_statement_matches AS
SELECT principal_arn,
       principal_account_id, action, resource_arn, resource_account_id, resource_type, constraint_type AS evaluation_type, constraint_policy_identifier AS evaluation_scope, constraint_statement_id AS statement_id, constraint_policy_identifier AS policy_identifier, constraint_effect AS effect, constraint_condition AS condition
FROM boundary_statement_matches;

-- Purpose: Resolve every matching boundary statement condition.
-- Inputs: boundary_policy_statement_matches and shared condition evaluation.
-- Output grain: One resolved boundary statement match.
-- Consumers: Boundary decisions and final unresolved condition evidence.
CREATE
OR REPLACE TABLE boundary_statement_resolutions AS
SELECT *
FROM evaluate_policy_statement_conditions(
        'boundary_policy_statement_matches'
     );

-- Purpose: Apply the boundary as a maximum-permissions intersection.
-- Inputs: Identity candidates, known boundary documents, and boundary resolutions.
-- Output grain: One surviving principal/action/resource candidate.
-- Authorization: Known boundaries require a possible Allow and reject known-true Denies.
-- Consumers: SCP evaluation.
CREATE
OR REPLACE TABLE boundary_effective_candidates AS
        WITH known_boundary_principals AS (
            SELECT DISTINCT principal_arn
            FROM __SCHEMA__.permission_boundary_policies
            WHERE policy_document IS NOT NULL
        ), boundary_decisions AS (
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
SELECT candidates.*
FROM identity_effective_candidates candidates
         LEFT JOIN known_boundary_principals boundaries
                   ON boundaries.principal_arn = candidates.principal_arn
         LEFT JOIN boundary_decisions decisions
                   ON decisions.principal_arn = candidates.principal_arn
                       AND decisions.action = candidates.action
                       AND decisions.resource_arn = candidates.resource_arn
WHERE boundaries.principal_arn IS NULL
   OR (
    coalesce(decisions.has_allow, FALSE)
        AND NOT coalesce(decisions.has_deny, FALSE)
    );
