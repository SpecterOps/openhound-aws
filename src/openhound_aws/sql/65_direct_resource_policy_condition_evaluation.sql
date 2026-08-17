Ag-- This phase evaluates each deduplicated direct resource-policy condition once.
-- TRUE means the statement applies, FALSE means it does not, and NULL preserves
-- an unresolved condition for the conversion-time evaluator.

-- This query evaluates every principal/policy-resource condition context once.
-- It uses Deduplicated condition contexts and shared condition macros/context.
-- Each output row represents one resolved statement/principal/policy-resource context.
CREATE
OR REPLACE TEMP TABLE direct_resource_policy_condition_resolutions AS
SELECT
    principal_arn,
    principal_account_id,
    resource_arn,
    resource_account_id,
    evaluation_type,
    statement_id,
    condition_result
FROM evaluate_policy_statement_conditions(
    'direct_resource_policy_condition_contexts'
);

DROP TABLE direct_resource_policy_condition_contexts;
