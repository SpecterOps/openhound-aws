CREATE
OR REPLACE TABLE __SCHEMA__.role_trust_statements AS
SELECT roles.arn,
       roles.role_name,
       json_extract_string(statement.value, '$.Effect') AS effect,
       json_extract_string(statement.value, '$.Action') AS action,
            json_extract(statement.value, '$.Condition') AS condition,
            json_extract(statement.value, '$.Principal') AS principal
FROM __SCHEMA__.roles roles, json_each(
    CASE json_type(roles.assume_role_policy_document, '$.Statement')
    WHEN 'ARRAY' THEN json_extract(roles.assume_role_policy_document, '$.Statement')
    WHEN 'OBJECT' THEN json_array(json_extract(roles.assume_role_policy_document, '$.Statement'))
    ELSE '[]'::JSON
    END
    ) statement;

CREATE
OR REPLACE TABLE __SCHEMA__.used_policies AS
SELECT policy_arn
FROM __SCHEMA__.policy_attachments
WHERE policy_arn IS NOT NULL
UNION
SELECT boundary_policy_arn
FROM __SCHEMA__.permission_boundaries
WHERE boundary_policy_arn IS NOT NULL;

CREATE
OR REPLACE TABLE __SCHEMA__.account_organization_context AS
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
       paths.organization_id                                  AS org_id,
       paths.organization_id || '/' || paths.hierarchy || '/' AS org_path,
       coalesce(
               organizations.organization ->> '$.ManagementAccountId',
           organizations.organization ->> '$.MasterAccountId'
       )           AS management_account_id
FROM account_paths paths
         JOIN __SCHEMA__.organizations organizations
              ON organizations.organization ->> '$.Id' = paths.organization_id;
