-- Restrict ordered, nonspillable statement lists to a fixed number of principals.
CREATE OR REPLACE TEMP TABLE native_evaluation_principal_batch AS
SELECT principal_id, account_principal_id, principal_arn, principal_account_id
FROM native_numbered_principals
WHERE principal_id >= ? AND principal_id < ?;
