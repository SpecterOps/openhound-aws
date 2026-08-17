-- A resource policy, ACL, or grant can authorize access without an identity
-- Allow, but an explicit identity-policy Deny still wins. Phase 50 bounds Deny
-- expansion by identity Allow candidates, so this phase independently matches
-- Denies against the surviving direct-request keys.

-- This query matches identity Deny selectors only against direct-request keys.
-- Each output row represents one possibly applicable Deny statement/request pair.
CREATE
OR REPLACE TEMP TABLE direct_identity_deny_statement_matches AS
WITH request_keys AS (
    SELECT DISTINCT
        principal_arn,
        principal_account_id,
        action,
        evaluation_arn,
        resource_account_id,
        resource_type
    FROM direct_policy_effective_requests
), candidate_statements AS (
    SELECT
        requests.principal_arn,
        requests.principal_account_id,
        requests.action,
        requests.evaluation_arn AS resource_arn,
        requests.resource_account_id,
        requests.resource_type,
        statements.policy_eval_type AS evaluation_type,
        'identity'::VARCHAR AS evaluation_scope,
        statements.statement_id,
        statements.policy_identifier,
        statements.effect,
        statements.condition,
        statements.has_resource_variables,
        statements.has_resource,
        statements.has_not_resource
    FROM request_keys requests
    JOIN __SCHEMA__.policy_statements statements
      ON statements.principal_arn = requests.principal_arn
     AND statements.effect = 'Deny'
    WHERE policy_action_selectors_match(
        statements.statement_id,
        requests.action,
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
        candidates.evaluation_type,
        candidates.evaluation_scope,
        candidates.statement_id,
        candidates.policy_identifier,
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
SELECT
    principal_arn,
    principal_account_id,
    action,
    resource_arn,
    resource_account_id,
    resource_type,
    evaluation_type,
    evaluation_scope,
    statement_id,
    policy_identifier,
    effect,
    condition,
    resource_selector_result
FROM resolutions
WHERE resource_selector_result IS NOT FALSE;

-- Evaluate conditions only after direct-request bounding. Unknown results remain
-- available to conversion as evidence; known-true results suppress requests.
CREATE
OR REPLACE TEMP TABLE direct_identity_deny_statement_resolutions AS
SELECT
    principal_arn,
    principal_account_id,
    action,
    resource_arn,
    resource_account_id,
    resource_type,
    evaluation_type,
    evaluation_scope,
    statement_id,
    policy_identifier,
    effect,
    condition,
    resource_selector_result,
    condition_result
FROM evaluate_policy_statement_conditions(
    'direct_identity_deny_statement_matches'
);

CREATE
OR REPLACE TEMP TABLE direct_identity_deny_resolutions AS
SELECT
    principal_arn,
    principal_account_id,
    action,
    resource_arn,
    resource_account_id,
    resource_type,
    evaluation_type,
    evaluation_scope,
    statement_id,
    policy_identifier,
    effect,
    condition,
    resource_selector_result,
    condition_result
FROM direct_identity_deny_statement_resolutions
WHERE condition_result IS NULL;

CREATE
OR REPLACE TEMP TABLE direct_identity_known_true_deny_keys AS
SELECT DISTINCT
    principal_arn,
    action,
    resource_arn
FROM direct_identity_deny_statement_resolutions
WHERE condition_result IS TRUE;

-- This query removes direct requests blocked by a known-true identity Deny.
-- It uses resource-policy-effective direct requests and key-grain Deny resolutions.
-- Each output row represents one surviving direct authorization request.
CREATE
OR REPLACE TEMP TABLE direct_identity_effective_requests AS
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
    FROM direct_identity_known_true_deny_keys denied
    WHERE denied.principal_arn = requests.principal_arn
      AND denied.action = requests.action
      AND denied.resource_arn = requests.evaluation_arn
);

DROP TABLE direct_identity_deny_statement_matches;
DROP TABLE direct_identity_deny_statement_resolutions;
DROP TABLE direct_identity_known_true_deny_keys;
DROP TABLE identity_known_true_deny_keys;
DROP TABLE direct_policy_effective_requests;
