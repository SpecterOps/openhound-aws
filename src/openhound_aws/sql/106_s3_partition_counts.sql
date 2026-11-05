SELECT (SELECT count(*) FROM conversion_s3_bucket_rows),
       (SELECT count(*) FROM conversion_s3_object_rows);
