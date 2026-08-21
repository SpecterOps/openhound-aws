-- Phase 40: build principal, organization, and resource condition context consumed by
-- native authorization and conversion-time service evaluators. SQL no longer
-- evaluates policy conditions.

-- This query builds organization-aware condition context for collected accounts.
-- It uses organization entity/account mappings and organization metadata.
-- Each output row represents one account/organization membership.
CREATE OR REPLACE TABLE __SCHEMA__.account_organization_context AS
WITH account_paths AS (
    SELECT target_account_id AS account_id,
           organization_id,
           string_agg(
               entity_id,
               '/' ORDER BY distance_to_account DESC
           ) FILTER (WHERE entity_type <> 'ACCOUNT') AS hierarchy
    FROM __SCHEMA__.organization_entity_accounts
    GROUP BY target_account_id, organization_id
)
SELECT paths.account_id,
       paths.organization_id AS org_id,
       paths.organization_id || '/' || paths.hierarchy || '/' AS org_path,
       coalesce(
           organizations.organization ->> '$.ManagementAccountId',
           organizations.organization ->> '$.MasterAccountId'
       ) AS management_account_id
FROM account_paths paths
LEFT JOIN __SCHEMA__.organizations organizations
  ON organizations.organization ->> '$.Id' = paths.organization_id;

-- This query builds the statically known IAM principal condition context.
-- It uses users, roles, and account organization context.
-- Each output row represents one IAM user or role.
CREATE OR REPLACE TABLE __SCHEMA__.principal_condition_context AS
WITH principals AS (
    SELECT arn       AS principal_arn,
           account_id,
           'IAMUser' AS principal_type,
           user_name AS username,
           user_id   AS userid,
           NULL::VARCHAR AS userid_prefix,
           coalesce(
               json_extract(to_json(users), '$.tags'),
               json('[]')
           ) AS tags,
           TRUE AS principal_tags_known
    FROM __SCHEMA__.users
    UNION ALL
    SELECT arn,
           account_id,
           'AssumedRole',
           NULL::VARCHAR, NULL::VARCHAR, role_id || ':',
           coalesce(
               json_extract(to_json(roles), '$.tags'),
               json('[]')
           ),
           TRUE
    FROM __SCHEMA__.roles
)
SELECT principals.principal_arn,
       principals.account_id,
       principals.principal_type,
       principals.username,
       principals.userid,
       principals.userid_prefix,
       principals.tags,
       principals.principal_tags_known,
       organizations.org_id,
       organizations.org_path
FROM principals
LEFT JOIN __SCHEMA__.account_organization_context organizations
  ON organizations.account_id = principals.account_id;

-- This query records tag context for collected resources. IAM principal
-- resources reuse the context above; EC2 instance tags come from DescribeInstances.
CREATE OR REPLACE TABLE __SCHEMA__.resource_condition_context AS
SELECT
    principals.principal_arn AS resource_arn,
    principals.tags,
    principals.principal_tags_known AS resource_tags_known
FROM __SCHEMA__.principal_condition_context principals
UNION ALL
SELECT
    instances.arn AS resource_arn,
    coalesce(
        json_extract(instances.instance, '$.Tags'),
        json('[]')
    ) AS tags,
    TRUE AS resource_tags_known
FROM __SCHEMA__.ec2_instances instances;

-- Apply one static resource-policy selector while leaving variable-bearing
-- selectors unresolved for the native or conversion-time evaluator.
CREATE OR REPLACE TEMP MACRO resource_policy_selector_result(
            statement_id,
            candidate_resource_arn,
            has_resource_variables,
            has_resource,
            has_not_resource,
            resource_patterns_table,
            not_resource_patterns_table
        ) AS (
            CASE
                WHEN has_resource_variables
                    THEN NULL::BOOLEAN
                WHEN has_resource
                    THEN EXISTS (
                        SELECT 1
                        FROM query_table(resource_patterns_table) patterns
                        WHERE patterns.statement_id = statement_id
                          AND (
                              patterns.resource_pattern = '*'
                              OR candidate_resource_arn
                                  GLOB patterns.resource_pattern
                          )
                    )
                WHEN has_not_resource
                    THEN NOT EXISTS (
                        SELECT 1
                        FROM query_table(
                            not_resource_patterns_table
                        ) patterns
                        WHERE patterns.statement_id = statement_id
                          AND (
                              patterns.not_resource_pattern = '*'
                              OR candidate_resource_arn
                                  GLOB patterns.not_resource_pattern
                          )
                    )
                ELSE FALSE
            END
        );
