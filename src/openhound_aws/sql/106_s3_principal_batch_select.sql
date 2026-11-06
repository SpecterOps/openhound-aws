-- Materialize the bounded keys before joining complete statement inputs.
CREATE OR REPLACE TEMP TABLE conversion_s3_principal_batch AS
SELECT target_account_id, principal_arn
FROM conversion_s3_principal_keys
WHERE batch_row >= ? AND batch_row < ?;
