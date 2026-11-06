DROP TABLE IF EXISTS __SCHEMA__.conversion_s3_principal_inputs;
-- Number distinct principal/account pairs before nonspillable list aggregation.
CREATE OR REPLACE TEMP TABLE conversion_s3_principal_keys AS
SELECT
    row_number() OVER (ORDER BY target_account_id, principal_arn) - 1 AS batch_row,
    target_account_id,
    principal_arn
FROM (
    -- Same-account principals may be selected by wildcard or account-root policies.
    SELECT DISTINCT
        buckets.account_id AS target_account_id,
        principals.principal_arn
    FROM (
        SELECT DISTINCT account_id
        FROM __SCHEMA__.s3_bucket_authorization_context
    ) buckets
    JOIN __SCHEMA__.principal_condition_context principals
      ON principals.account_id = buckets.account_id

    UNION

    SELECT DISTINCT
        buckets.account_id,
        requests.principal_arn
    FROM __SCHEMA__.s3_object_permission_requests requests
    JOIN __SCHEMA__.s3_bucket_authorization_context buckets
      ON buckets.bucket_arn = requests.bucket_arn
) targets;
