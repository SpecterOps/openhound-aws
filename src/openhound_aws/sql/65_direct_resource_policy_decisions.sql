-- This phase makes the resource-policy decision for each direct request. A
-- known-true Deny always removes the request. Resource-policy authorization
-- paths also need at least one possible Allow. S3 ACL and KMS grant paths do not
-- need a resource-policy Allow, but a matching resource-policy Deny still blocks
-- them.

-- This query keeps requests allowed by their resource-policy layer.
-- When evaluating access, known Deny wins; policy-backed sources require a possible
-- Allow, while ACL and KMS grant sources use the policy only as a Deny filter.
CREATE
OR REPLACE TEMP TABLE direct_policy_effective_requests AS
WITH decisions AS (
    SELECT
        request_id,
        bool_or(
            effect = 'Deny'
            AND condition_result IS TRUE
        ) AS has_deny,
        bool_or(
            effect = 'Allow'
            AND condition_result IS NOT FALSE
        ) AS has_allow,
        bool_or(
            has_resource_variables OR has_condition_variables
        ) AS requires_python_evaluation
    FROM direct_resource_policy_resolutions
    GROUP BY request_id
)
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
        OR coalesce(decisions.requires_python_evaluation, FALSE)
        AS requires_python_evaluation
FROM direct_grant_requests requests
LEFT JOIN decisions
  ON decisions.request_id = requests.request_id
WHERE NOT coalesce(decisions.has_deny, FALSE)
  AND (
      NOT requests.require_policy_allow
      OR coalesce(decisions.has_allow, FALSE)
  );

DROP TABLE direct_grant_requests;
