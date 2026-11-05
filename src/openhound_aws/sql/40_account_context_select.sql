CREATE OR REPLACE TEMP TABLE organization_context_batch AS
SELECT target_account_id, organization_id FROM organization_context_keys
WHERE batch_row >= ? AND batch_row < ?;
