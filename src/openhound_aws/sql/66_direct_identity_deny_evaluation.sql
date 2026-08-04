-- A resource policy, ACL, or grant can authorize access without an identity
-- Allow, but an explicit identity-policy Deny still wins. This phase reuses the
-- identity statement results from phase 60 and removes direct requests blocked
-- by a known-true Deny.

-- This query reuses identity statement resolutions already materialized in phase 60.
-- Each output row represents one direct authorization key/matching identity-policy Deny.
-- When evaluating access, direct grants do not require an identity Allow, but a
-- known-true identity Deny still blocks them.
CREATE
OR REPLACE TABLE direct_identity_deny_resolutions AS
WITH request_keys AS (
    SELECT DISTINCT
        principal_arn,
        action,
        evaluation_arn
    FROM direct_policy_effective_requests
)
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
FROM identity_statement_resolutions resolutions
SEMI JOIN request_keys requests
  ON requests.principal_arn = resolutions.principal_arn
 AND requests.action = resolutions.action
 AND requests.evaluation_arn = resolutions.resource_arn
WHERE resolutions.effect = 'Deny';

-- This query removes direct requests blocked by a known-true identity Deny.
-- It uses resource-policy-effective direct requests and key-grain Deny resolutions.
-- Each output row represents one surviving direct authorization request.
CREATE
OR REPLACE TABLE direct_identity_effective_requests AS
SELECT
    requests.request_id,
    requests.principal_arn,
    requests.principal_account_id,
    requests.action,
    requests.resource_arn,
    requests.resource_account_id,
    requests.resource_type,
    requests.authorization_source,
    requests.boundary_mode,
    requests.evaluation_arn,
    requests.policy_resource_arn,
    requests.resource_has_policy,
    requests.require_policy_allow,
    requests.source_evaluation_type,
    requests.source_statement_id,
    requests.source_condition,
    requests.requires_python_evaluation
FROM direct_policy_effective_requests requests
WHERE NOT EXISTS (
    SELECT 1
    FROM direct_identity_deny_resolutions denied
    WHERE denied.principal_arn = requests.principal_arn
      AND denied.action = requests.action
      AND denied.resource_arn = requests.evaluation_arn
      AND denied.condition_result IS TRUE
);
