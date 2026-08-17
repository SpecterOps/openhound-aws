-- This phase joins each shared condition result back to every concrete direct
-- request that used it. Unconditioned statements are treated as known TRUE;
-- conditioned statements reuse the TRUE, FALSE, or unresolved result produced
-- by the preceding phase.

-- This query projects policy-resource condition results onto concrete requests.
-- When evaluating access, unconditioned statements are known true; conditioned results
-- are reused by every matching action, concrete target, and authorization source.
CREATE
OR REPLACE TEMP TABLE direct_resource_policy_resolutions AS
SELECT
    matches.request_id,
    matches.principal_arn,
    matches.resource_arn,
    matches.evaluation_type,
    matches.evaluation_scope,
    matches.statement_id,
    matches.policy_identifier,
    matches.condition,
    matches.effect,
    matches.has_resource_variables,
    matches.has_condition_variables,
    matches.resource_selector_result AS condition_result
FROM direct_resource_policy_matches matches
WHERE matches.condition IS NULL

UNION ALL

SELECT
    matches.request_id,
    matches.principal_arn,
    matches.resource_arn,
    matches.evaluation_type,
    matches.evaluation_scope,
    matches.statement_id,
    matches.policy_identifier,
    matches.condition,
    matches.effect,
    matches.has_resource_variables,
    matches.has_condition_variables,
    CASE
        WHEN resolutions.condition_result IS FALSE THEN FALSE
        WHEN matches.resource_selector_result IS NULL
          OR resolutions.condition_result IS NULL THEN NULL::BOOLEAN
        ELSE TRUE
    END AS condition_result
FROM direct_resource_policy_matches matches
JOIN direct_resource_policy_condition_resolutions resolutions
  ON resolutions.principal_arn = matches.principal_arn
 AND resolutions.principal_account_id
     IS NOT DISTINCT FROM matches.principal_account_id
 AND resolutions.resource_arn = matches.evaluation_scope
 AND resolutions.resource_account_id
     IS NOT DISTINCT FROM matches.resource_account_id
 AND resolutions.evaluation_type = matches.evaluation_type
 AND resolutions.statement_id = matches.statement_id
WHERE matches.condition IS NOT NULL;

DROP TABLE direct_resource_policy_matches;
DROP TABLE direct_resource_policy_condition_resolutions;
