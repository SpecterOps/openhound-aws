-- Resolve identity-policy conditions and explicit Deny precedence.

-- Purpose: Project identity statement matches into the shared condition-evaluator shape.
-- Inputs: statement_permission_triples.
-- Output grain: One matched identity statement/principal/action/resource row.
-- Consumers: identity_statement_resolutions.
CREATE
OR REPLACE TEMP VIEW identity_policy_statement_matches AS
SELECT principal_arn,
       principal_account_id, action, resource_arn, resource_account_id, resource_type, policy_eval_type AS evaluation_type, 'identity' AS evaluation_scope, statement_id, policy_identifier, effect, condition, resource_selector_result
FROM __SCHEMA__.statement_permission_triples;

-- Purpose: Resolve every identity statement condition to true, false, or unknown.
-- Inputs: identity_policy_statement_matches and shared condition macros/context.
-- Output grain: One resolved identity statement match.
-- Consumers: Identity decisions and final unresolved condition evidence.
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

-- Purpose: Produce permissions allowed by identity policies after Deny precedence.
-- Inputs: identity_statement_resolutions.
-- Output grain: One distinct principal/action/resource candidate.
-- Authorization: Possible Allows survive; a known-true matching Deny blocks.
-- Consumers: Permissions-boundary evaluation.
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
