-- Many concrete direct requests can share the same policy statement, principal,
-- and policy-owning resource. Because those requests expose the same condition
-- context, this phase deduplicates them before condition evaluation. This avoids
-- repeatedly evaluating an identical policy condition for every graph target or
-- authorization source.

-- This query identifies the distinct principal/policy-resource contexts that require
-- condition evaluation.
-- It uses Applicable direct resource-policy statements.
-- Each output row represents one statement/principal/policy-resource condition key.
-- When evaluating access, concrete graph targets and actions do not alter any context
-- value currently exposed by the shared condition evaluator. The policy-owning
-- resource remains the evaluation resource, preserving IAM resource context.
CREATE
OR REPLACE TEMP TABLE direct_resource_policy_condition_keys AS
SELECT DISTINCT
    principal_arn,
    principal_account_id,
    evaluation_scope AS resource_arn,
    resource_account_id,
    evaluation_type,
    statement_id
FROM direct_resource_policy_matches
WHERE condition IS NOT NULL;

-- This query adds the condition document required by the shared evaluator.
-- It uses Deduplicated condition keys and normalized resource-policy statements.
-- Each output row represents one statement/principal/policy-resource condition context.
CREATE
OR REPLACE TEMP TABLE direct_resource_policy_condition_contexts AS
SELECT
    keys.principal_arn,
    keys.principal_account_id,
    ''::VARCHAR AS action,
    keys.resource_arn,
    keys.resource_account_id,
    NULL::VARCHAR AS resource_type,
    keys.evaluation_type,
    keys.resource_arn AS evaluation_scope,
    keys.statement_id,
    NULL::VARCHAR AS policy_identifier,
    NULL::VARCHAR AS effect,
    statements.condition,
    TRUE AS resource_selector_result
FROM direct_resource_policy_condition_keys keys
JOIN __SCHEMA__.resource_policy_statements statements
 ON statements.policy_eval_type = keys.evaluation_type
 AND statements.statement_id = keys.statement_id;

DROP TABLE direct_resource_policy_condition_keys;
