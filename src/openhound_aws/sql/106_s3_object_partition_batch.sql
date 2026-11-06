INSERT INTO __SCHEMA__.conversion_s3_partitions
WITH objects AS (
    SELECT bucket_arn, partition_id,
           list(object_arn ORDER BY object_arn) AS object_arns
    FROM conversion_s3_object_batch
    GROUP BY bucket_arn, partition_id
)
SELECT buckets.account_id, buckets.bucket_arn, objects.partition_id,
       buckets.object_ownership, buckets.ignore_public_acls,
       buckets.restrict_public_buckets, buckets.resource_tags,
       buckets.resource_tags_known, buckets.policy_is_public,
       NULL AS statements, objects.object_arns
FROM objects JOIN conversion_s3_bucket_rows buckets USING (bucket_arn);
