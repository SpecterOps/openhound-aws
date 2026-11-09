-- Bound TOTAL live list state, not just the size of each output group.
CREATE OR REPLACE TEMP TABLE conversion_s3_object_batch AS
SELECT bucket_arn, partition_id, object_arn
FROM conversion_s3_object_rows WHERE batch_row >= ? AND batch_row < ?;
