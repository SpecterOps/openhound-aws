CREATE OR REPLACE TEMP TABLE organization_context_keys AS
SELECT row_number() OVER (ORDER BY target_account_id, organization_id) - 1 AS batch_row,
       target_account_id, organization_id
FROM (SELECT DISTINCT target_account_id, organization_id
      FROM __SCHEMA__.organization_entity_accounts);
CREATE OR REPLACE TABLE __SCHEMA__.account_organization_context (
    account_id VARCHAR, org_id VARCHAR, org_path VARCHAR, management_account_id VARCHAR
);
