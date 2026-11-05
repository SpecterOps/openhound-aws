CREATE OR REPLACE TEMP TABLE s3_object_statement_keys AS
SELECT row_number() OVER (ORDER BY statement_id) - 1 AS batch_row,
       statement_id, principal_arn, has_not_resource, has_resource, has_action, has_not_action,
       effect, policy_eval_type
FROM __SCHEMA__.policy_statements WHERE effect = 'Allow';
CREATE OR REPLACE TEMP TABLE s3_object_identity_actions (
    principal_arn VARCHAR, principal_account_id VARCHAR, action VARCHAR, bucket_pattern VARCHAR
);
