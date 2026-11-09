CREATE OR REPLACE TEMP TABLE s3_object_statement_batch AS
SELECT statement_id, principal_arn, has_not_resource, has_resource, has_action, has_not_action,
       effect, policy_eval_type
FROM s3_object_statement_keys WHERE batch_row >= ? AND batch_row < ?;
