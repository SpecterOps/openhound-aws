-- Phase 105: normalize remaining service-specific permission candidates.
-- Native identity decisions use the flat native conversion handoff.
-- Keep only bounded S3 source expansion in SQL; the S3 converter applies the
-- resource policy, identity Denies, boundaries, SCPs, and RCPs.

-- Normalize the remaining bucket-policy and ACL candidates into one conversion
-- contract. These rows are deliberately marked incomplete: the bounded S3 converter
-- still applies policy ceilings, conditions, public-access settings, and object scope.
CREATE OR REPLACE TABLE __SCHEMA__.s3_permission_candidates AS
SELECT
    candidates.principal_arn,
    candidates.principal_account_id,
    candidates.action,
    candidates.resource_arn,
    candidates.resource_account_id,
    candidates.resource_type,
    candidates.authorization_source,
    candidates.source_statement_id AS statement_id,
    NULL::JSON AS condition,
    candidates.boundary_mode,
    ''::VARCHAR AS conditions,
    candidates.evaluation_arn,
    candidates.policy_resource_arn,
    candidates.resource_has_policy,
    FALSE AS evaluation_complete,
    candidates.requires_python_evaluation AS contains_policy_variables,
    FALSE AS requires_resource_context,
    FALSE AS requires_condition_evaluation
FROM s3_direct_policy_candidates candidates

UNION ALL

SELECT
    candidates.principal_arn,
    candidates.principal_account_id,
    candidates.action,
    candidates.resource_arn,
    candidates.resource_account_id,
    candidates.resource_type,
    candidates.authorization_source,
    NULL::VARCHAR AS statement_id,
    NULL::JSON AS condition,
    candidates.boundary_mode,
    ''::VARCHAR AS conditions,
    candidates.evaluation_arn,
    candidates.policy_resource_arn,
    candidates.resource_has_policy,
    FALSE AS evaluation_complete,
    FALSE AS contains_policy_variables,
    FALSE AS requires_resource_context,
    FALSE AS requires_condition_evaluation
FROM s3_acl_candidates candidates
ORDER BY
    resource_arn,
    action,
    principal_arn,
    authorization_source;

-- The normalized table is the durable service-input contract; discard its two source
-- relations so conversion cannot accidentally depend on obsolete representations.
DROP TABLE s3_direct_policy_candidates;
DROP TABLE s3_acl_candidates;
