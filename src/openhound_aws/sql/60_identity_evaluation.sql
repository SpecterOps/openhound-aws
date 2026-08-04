-- This phase decides which identity-policy candidates remain possible. It
-- evaluates each matching statement condition, keeps permissions supported by
-- at least one true or unresolved Allow, and removes any permission blocked by
-- a known-true explicit Deny. The result is then passed to permissions-boundary
-- and organization-policy evaluation.

-- This query projects identity statement matches into the shared condition-evaluator shape.
-- It uses statement_permission_triples.
-- Each output row represents one matched identity statement/principal/action/resource row.
-- These rows are used later by identity_statement_resolutions.
CREATE
OR REPLACE TEMP VIEW identity_policy_statement_matches AS
SELECT principal_arn,
       principal_account_id, action, resource_arn, resource_account_id, resource_type, policy_eval_type AS evaluation_type, 'identity' AS evaluation_scope, statement_id, policy_identifier, effect, condition, resource_selector_result
FROM __SCHEMA__.statement_permission_triples;

-- This query resolves every identity statement condition to true, false, or unknown.
-- It uses identity_policy_statement_matches and shared condition macros/context.
-- Each output row represents one resolved identity statement match.
-- These rows are used later by identity decisions and final unresolved condition evidence.
CREATE
OR REPLACE TABLE identity_statement_resolutions AS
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
        'identity_policy_statement_matches'
     ) resolutions;

-- This query produces permissions allowed by identity policies after Deny precedence.
-- It uses identity_statement_resolutions.
-- Each output row represents one distinct principal/action/resource candidate.
-- When evaluating access, possible Allows survive; a known-true matching Deny blocks.
-- These rows are used later by Permissions-boundary evaluation.
CREATE
OR REPLACE TABLE identity_effective_candidates AS
        WITH applicable_allows AS (
            SELECT DISTINCT principal_arn,
                            principal_account_id,
                            action,
                            resource_arn,
                            resource_account_id,
                            resource_type
            FROM identity_statement_resolutions
            WHERE effect = 'Allow'
              AND condition_result IS NOT FALSE
        ), applicable_denies AS (
            SELECT DISTINCT principal_arn, action, resource_arn
            FROM identity_statement_resolutions
            WHERE effect = 'Deny'
              AND condition_result IS TRUE
        )
SELECT
    allowed.principal_arn,
    allowed.principal_account_id,
    allowed.action,
    allowed.resource_arn,
    allowed.resource_account_id,
    allowed.resource_type
FROM applicable_allows allowed ANTI JOIN applicable_denies denied
ON denied.principal_arn = allowed.principal_arn
    AND denied.action = allowed.action
    AND denied.resource_arn = allowed.resource_arn;
