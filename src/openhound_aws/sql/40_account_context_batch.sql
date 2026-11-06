INSERT INTO __SCHEMA__.account_organization_context
WITH account_paths AS (
    SELECT target_account_id AS account_id,
           organization_id,
           string_agg(
               entity_id,
               '/' ORDER BY distance_to_account DESC
           ) FILTER (WHERE entity_type <> 'ACCOUNT') AS hierarchy
    FROM __SCHEMA__.organization_entity_accounts
    SEMI JOIN organization_context_batch USING (target_account_id, organization_id)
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
