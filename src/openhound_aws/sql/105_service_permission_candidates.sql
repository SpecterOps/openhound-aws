-- Native identity decisions are transported in native_conversion_batches.
-- This table therefore contains only S3 grants originating from resource
-- policies and ACLs that still require service-specific conversion logic.

CREATE OR REPLACE TABLE __SCHEMA__.s3_permission_candidates AS
SELECT
    permissions.principal_arn,
    permissions.principal_account_id,
    permissions.action,
    permissions.resource_arn,
    permissions.resource_account_id,
    permissions.resource_type,
    permissions.authorization_source,
    NULL::VARCHAR AS statement_id,
    NULL::JSON AS condition,
    NULL::VARCHAR AS boundary_mode,
    permissions.conditions,
    permissions.evaluation_arn,
    permissions.policy_resource_arn,
    permissions.resource_has_policy,
    NOT permissions.requires_python_evaluation AS evaluation_complete,
    permissions.requires_python_evaluation
        OR contains(permissions.conditions, '$' || chr(123))
        AS contains_policy_variables,
    contains(
        lower(coalesce(permissions.conditions, '')),
        'aws:resourcetag/'
    ) AS requires_resource_context,
    contains(permissions.conditions, '$' || chr(123))
        OR contains(
            lower(coalesce(permissions.conditions, '')),
            'aws:resourcetag/'
        ) AS requires_condition_evaluation
FROM __SCHEMA__.direct_grant_permissions permissions
WHERE permissions.resource_type = 's3:bucket'
ORDER BY
    permissions.resource_arn,
    permissions.action,
    permissions.principal_arn,
    permissions.authorization_source;

DROP TABLE s3_acl_candidates;
