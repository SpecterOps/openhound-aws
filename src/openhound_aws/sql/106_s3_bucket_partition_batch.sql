CREATE OR REPLACE TEMP TABLE conversion_s3_statement_batch AS
SELECT statements.statement_id, statements.policy_eval_type,
       statements.policy_resource_arn, statements.resource_type,
       statements.resource_account_id, statements.statement_json,
       statements.effect, statements.principal_json, statements.condition,
       statements.has_action, statements.has_not_action, statements.has_resource,
       statements.has_not_resource, statements.policy_version
FROM __SCHEMA__.resource_policy_statements statements
SEMI JOIN conversion_s3_bucket_batch buckets
  ON buckets.bucket_arn = statements.policy_resource_arn
WHERE statements.resource_type = 's3:bucket';

CREATE TABLE IF NOT EXISTS __SCHEMA__.conversion_s3_partitions AS
WITH statement_rows AS (
    -- Package complete bucket-policy statements for remaining S3-specific evaluation.
    SELECT
        statements.policy_resource_arn AS bucket_arn,
        list(struct_pack(
            statement_id := statements.statement_id,
            policy_eval_type := statements.policy_eval_type,
            policy_resource_arn := statements.policy_resource_arn,
            resource_type := statements.resource_type,
            resource_account_id := statements.resource_account_id,
            statement_json := statements.statement_json::VARCHAR,
            effect := statements.effect,
            principal_json := statements.principal_json::VARCHAR,
            condition := statements.condition::VARCHAR,
            has_action := statements.has_action,
            has_not_action := statements.has_not_action,
            has_resource := statements.has_resource,
            has_not_resource := statements.has_not_resource,
            policy_version := json_extract_string(
                to_json(statements),
                '$.policy_version'
            )
        ) ORDER BY statements.statement_id) AS statements
    FROM conversion_s3_statement_batch statements
    WHERE statements.resource_type = 's3:bucket'
    GROUP BY statements.policy_resource_arn
)
SELECT buckets.account_id, buckets.bucket_arn, 0::UINTEGER AS partition_id,
       buckets.object_ownership, buckets.ignore_public_acls,
       buckets.restrict_public_buckets, buckets.resource_tags,
       buckets.resource_tags_known, buckets.policy_is_public,
       statements.statements, NULL::VARCHAR[] AS object_arns
FROM conversion_s3_bucket_batch buckets
LEFT JOIN statement_rows statements USING (bucket_arn)
WHERE FALSE;

INSERT INTO __SCHEMA__.conversion_s3_partitions
WITH statement_rows AS (
    -- Package complete bucket-policy statements for remaining S3-specific evaluation.
    SELECT
        statements.policy_resource_arn AS bucket_arn,
        list(struct_pack(
            statement_id := statements.statement_id,
            policy_eval_type := statements.policy_eval_type,
            policy_resource_arn := statements.policy_resource_arn,
            resource_type := statements.resource_type,
            resource_account_id := statements.resource_account_id,
            statement_json := statements.statement_json::VARCHAR,
            effect := statements.effect,
            principal_json := statements.principal_json::VARCHAR,
            condition := statements.condition::VARCHAR,
            has_action := statements.has_action,
            has_not_action := statements.has_not_action,
            has_resource := statements.has_resource,
            has_not_resource := statements.has_not_resource,
            policy_version := json_extract_string(
                to_json(statements),
                '$.policy_version'
            )
        ) ORDER BY statements.statement_id) AS statements
    FROM conversion_s3_statement_batch statements
    WHERE statements.resource_type = 's3:bucket'
    GROUP BY statements.policy_resource_arn
)
SELECT buckets.account_id, buckets.bucket_arn, 0::UINTEGER AS partition_id,
       buckets.object_ownership, buckets.ignore_public_acls,
       buckets.restrict_public_buckets, buckets.resource_tags,
       buckets.resource_tags_known, buckets.policy_is_public,
       statements.statements, NULL::VARCHAR[] AS object_arns
FROM conversion_s3_bucket_batch buckets
LEFT JOIN statement_rows statements USING (bucket_arn);
