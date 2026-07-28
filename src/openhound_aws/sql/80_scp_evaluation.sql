-- Intersect shared boundary-effective keys with applicable SCP hierarchy scopes.

-- Purpose: Pair candidates only with SCP statements that can still affect
-- their principal account's scope decision.
-- Inputs: Boundary-effective candidates and compact organization evaluation
-- statements.
-- Output grain: One candidate/SCP-statement pair.
-- Authorization: Service-linked roles bypass control-policy evaluation.
-- Consumers: scp_statement_matches.
CREATE
OR REPLACE TEMP VIEW scp_candidate_statements AS
SELECT
    candidates.principal_arn,
    candidates.principal_account_id,
    candidates.action,
    candidates.resource_arn,
    candidates.resource_account_id,
    candidates.resource_type,
    candidates.action AS candidate_action,
    candidates.resource_arn AS candidate_resource_arn,
    statements.policy_eval_type AS constraint_type,
    statements.statement_id AS constraint_statement_id,
    statements.policy_id AS constraint_policy_identifier,
    statements.attachment_target_id AS constraint_level_id,
    statements.effect AS constraint_effect,
    statements.condition AS constraint_condition,
    statements.policy_version,
    statements.has_resource_variables,
    statements.has_action,
    statements.has_not_action,
    statements.has_resource,
    statements.has_not_resource
FROM boundary_effective_candidates candidates
JOIN organization_policy_evaluation_statements statements
  ON statements.target_account_id = candidates.principal_account_id
 AND statements.policy_eval_type = 'scp'
WHERE NOT is_service_linked_role(candidates.principal_arn);

-- Purpose: Retain SCP statements whose action and resource selectors match.
-- Inputs: SCP candidate pairs and normalized organization selector tables.
-- Output grain: One matched candidate/SCP-statement pair.
-- Consumers: scp_policy_statement_matches.
CREATE
OR REPLACE TABLE scp_statement_matches AS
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
        'scp_candidate_statements',
        'organization_action_patterns',
        'organization_not_action_patterns',
        'organization_resource_patterns',
        'organization_not_resource_patterns'
     ) matches;

-- Purpose: Project SCP matches into the shared condition-evaluator shape.
-- Inputs: scp_statement_matches.
-- Output grain: One matched SCP statement per candidate and attachment scope.
-- Consumers: scp_statement_resolutions.
CREATE
OR REPLACE TEMP VIEW scp_policy_statement_matches AS
SELECT
    matches.principal_arn,
    matches.principal_account_id,
    matches.action,
    matches.resource_arn,
    matches.resource_account_id,
    matches.resource_type,
    matches.constraint_type AS evaluation_type,
    matches.constraint_level_id AS evaluation_scope,
    matches.constraint_statement_id AS statement_id,
    matches.constraint_policy_identifier AS policy_identifier,
    matches.constraint_effect AS effect,
    matches.constraint_condition AS condition,
    matches.resource_selector_result
FROM scp_statement_matches matches;

-- Purpose: Resolve every matching SCP statement condition.
-- Inputs: scp_policy_statement_matches and shared condition evaluation.
-- Output grain: One resolved SCP statement match.
-- Consumers: SCP decisions and final unresolved condition evidence.
CREATE
OR REPLACE TABLE scp_statement_resolutions AS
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
        'scp_policy_statement_matches'
     ) resolutions;

-- Purpose: Apply SCP scope union/intersection semantics to each candidate.
-- Inputs: Boundary-effective candidates, compact scope requirements, and SCP
-- resolutions.
-- Output grain: One surviving principal/action/resource candidate.
-- Authorization: Known universal-Allow scopes are already allowed. Every
-- non-baseline scope still requires a possible Allow, and a known Deny in any
-- scope blocks the candidate.
-- Consumers: RCP evaluation.
CREATE
OR REPLACE TABLE scp_effective_candidates AS
WITH candidate_decisions AS (
    SELECT
        resolutions.principal_arn,
        resolutions.action,
        resolutions.resource_arn,
        count(DISTINCT resolutions.evaluation_scope) FILTER (
            WHERE resolutions.effect = 'Allow'
              AND resolutions.condition_result IS NOT FALSE
        ) AS allowed_nonbaseline_scope_count,
        bool_or(
            resolutions.effect = 'Deny'
            AND resolutions.condition_result IS TRUE
        ) AS has_deny
    FROM scp_statement_resolutions resolutions
    GROUP BY
        resolutions.principal_arn,
        resolutions.action,
        resolutions.resource_arn
)
SELECT
    candidates.principal_arn,
    candidates.principal_account_id,
    candidates.action,
    candidates.resource_arn,
    candidates.resource_account_id,
    candidates.resource_type,
    candidates.has_identity_path,
    candidates.has_direct_require_allow_path,
    candidates.has_direct_deny_only_path
FROM boundary_effective_candidates candidates
LEFT JOIN organization_policy_scope_requirements requirements
  ON requirements.policy_eval_type = 'scp'
 AND requirements.target_account_id = candidates.principal_account_id
LEFT JOIN candidate_decisions decisions
  ON decisions.principal_arn = candidates.principal_arn
 AND decisions.action = candidates.action
 AND decisions.resource_arn = candidates.resource_arn
WHERE is_service_linked_role(candidates.principal_arn)
   OR (
       coalesce(decisions.allowed_nonbaseline_scope_count, 0)
           = coalesce(requirements.nonbaseline_scope_count, 0)
       AND NOT coalesce(decisions.has_deny, FALSE)
   );
