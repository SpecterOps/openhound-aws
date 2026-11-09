-- Phase 106: package bucket-owned S3 evaluation into bounded conversion partitions.
-- Account conversion owns S3 permission evaluation in hybrid lookups. Persist
-- one bounded row per bucket/object partition so conversion can load all bucket
-- inputs through one simple account-filtered scan without point queries.

-- Raw bucket collection is optional. Store a schema-safe query string that returns
-- collected bucket JSON when present and an empty typed relation otherwise.
SET VARIABLE conversion_s3_bucket_input_query = (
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

-- Scalar bucket and object rows can sort/spill. Lists are built only after
-- selecting a fixed number of these rows in a separate query.
CREATE OR REPLACE TEMP TABLE conversion_s3_bucket_rows AS
SELECT row_number() OVER (ORDER BY account_id, bucket_arn) - 1 AS batch_row,
       account_id, bucket_arn, object_ownership, ignore_public_acls,
       restrict_public_buckets, resource_tags, resource_tags_known, policy_is_public
FROM (

    -- Combine normalized authorization settings with optional raw public-policy state.
    SELECT
        context.account_id,
        context.bucket_arn,
        context.object_ownership,
        context.ignore_public_acls,
        context.restrict_public_buckets,
        context.resource_tags::VARCHAR AS resource_tags,
        context.resource_tags_known,
        try_cast(json_extract_string(
            buckets.row_json,
            '$.policy_is_public'
        ) AS BOOLEAN) AS policy_is_public
    FROM __SCHEMA__.s3_bucket_authorization_context context
    LEFT JOIN query(
        getvariable('conversion_s3_bucket_input_query')
    ) buckets
      ON json_extract_string(buckets.row_json, '$.arn') = context.bucket_arn
     AND json_extract_string(buckets.row_json, '$.account_id') = context.account_id) buckets;

CREATE OR REPLACE TEMP TABLE conversion_s3_object_rows AS
SELECT bucket_arn, object_arn,
       row_number() OVER (ORDER BY bucket_arn, object_arn) - 1 AS batch_row,
       ((row_number() OVER (ORDER BY bucket_arn, object_arn) - 1)
           // 4096 + 1)::UINTEGER AS partition_id
FROM __SCHEMA__.s3_object_inventory;

DROP TABLE IF EXISTS __SCHEMA__.conversion_s3_partitions;
