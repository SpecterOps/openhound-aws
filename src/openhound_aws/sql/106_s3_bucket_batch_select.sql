CREATE OR REPLACE TEMP TABLE conversion_s3_bucket_batch AS
SELECT account_id, bucket_arn, object_ownership, ignore_public_acls,
       restrict_public_buckets, resource_tags, resource_tags_known, policy_is_public
FROM conversion_s3_bucket_rows WHERE batch_row >= ? AND batch_row < ?;
