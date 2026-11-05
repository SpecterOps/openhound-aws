CREATE OR REPLACE TEMP TABLE identity_action_statement_batch AS
SELECT statement_id, principal_arn, has_not_action, policy_eval_type, effect
FROM identity_action_statements
WHERE batch_row >= ? AND batch_row < ?;
