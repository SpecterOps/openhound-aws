-- This phase combines bucket-level and account-level S3 public-access settings.
-- The collected S3 tables are optional, so the first two queries select either
-- the real source table or an empty table with the same columns. The final
-- table gives later S3 evaluators one row per bucket with all relevant public
-- access controls already combined.

-- This query selects the collected S3 bucket input or an empty typed fallback query.
-- It uses information_schema table inventory.
-- Each output row represents one DuckDB query string variable.
-- These rows are used later by S3 authorization context and S3 candidate expansion.
SET VARIABLE s3_bucket_input_query = (
    SELECT CASE
        WHEN EXISTS (
            SELECT 1
            FROM information_schema.tables
            WHERE table_schema = '__SCHEMA__'
              AND table_name = 's3_buckets'
        ) THEN 'SELECT to_json(buckets) AS row_json FROM __SCHEMA__.s3_buckets buckets'
        ELSE 'SELECT NULL::JSON AS row_json WHERE FALSE'
    END
);

-- This query selects account-level S3 public-access blocks or an empty typed fallback.
-- It uses information_schema table inventory.
-- Each output row represents one DuckDB query string variable.
-- These rows are used later by s3_bucket_authorization_context.
SET VARIABLE s3_account_public_access_block_input_query = (
    SELECT CASE
        WHEN EXISTS (
            SELECT 1
            FROM information_schema.tables
            WHERE table_schema = '__SCHEMA__'
              AND table_name = 's3_account_public_access_blocks'
        ) THEN 'SELECT to_json(blocks) AS row_json FROM __SCHEMA__.s3_account_public_access_blocks blocks'
        ELSE 'SELECT NULL::JSON AS row_json WHERE FALSE'
    END
);

-- This query combines bucket and account controls relevant to public S3 authorization.
-- It uses optional buckets and account public-access-block rows.
-- Each output row represents one authorization-context row per bucket.
-- When evaluating access, account and bucket IgnorePublicAcls/RestrictPublicBuckets combine with OR.
-- These rows are used later by S3 ACL and public-policy evaluation.
CREATE
OR REPLACE TABLE __SCHEMA__.s3_bucket_authorization_context AS
WITH account_block_rows AS (
    SELECT
        json_extract_string(blocks.row_json, '$.account_id') AS account_id,
        coalesce(try_cast(json_extract_string(
            blocks.row_json,
            '$.public_access_block_configuration.IgnorePublicAcls'
        ) AS BOOLEAN), FALSE) AS ignore_public_acls,
        coalesce(try_cast(json_extract_string(
            blocks.row_json,
            '$.public_access_block_configuration.RestrictPublicBuckets'
        ) AS BOOLEAN), FALSE) AS restrict_public_buckets
    FROM query(
        getvariable('s3_account_public_access_block_input_query')
    ) blocks
), account_settings AS (
    SELECT
        account_id,
        bool_or(ignore_public_acls) AS ignore_public_acls,
        bool_or(restrict_public_buckets) AS restrict_public_buckets
    FROM account_block_rows
    GROUP BY account_id
)
SELECT
    json_extract_string(buckets.row_json, '$.arn') AS bucket_arn,
    json_extract_string(buckets.row_json, '$.account_id') AS account_id,
    json_extract_string(
        buckets.row_json,
        '$.ownership_controls.Rules[0].ObjectOwnership'
    ) AS object_ownership,
    coalesce(try_cast(json_extract_string(
        buckets.row_json,
        '$.public_access_block_configuration.IgnorePublicAcls'
    ) AS BOOLEAN), FALSE)
        OR coalesce(accounts.ignore_public_acls, FALSE) AS ignore_public_acls,
    coalesce(try_cast(json_extract_string(
        buckets.row_json,
        '$.public_access_block_configuration.RestrictPublicBuckets'
    ) AS BOOLEAN), FALSE)
        OR coalesce(accounts.restrict_public_buckets, FALSE)
            AS restrict_public_buckets,
    coalesce(
        json_extract(buckets.row_json, '$.tags'),
        json('[]')
    ) AS resource_tags,
    coalesce(
        try_cast(
            json_extract_string(
                buckets.row_json,
                '$.tags_known'
            ) AS BOOLEAN
        ),
        FALSE
    ) AS resource_tags_known
FROM query(getvariable('s3_bucket_input_query')) buckets
LEFT JOIN account_settings accounts
  ON accounts.account_id = json_extract_string(
      buckets.row_json,
      '$.account_id'
  );
