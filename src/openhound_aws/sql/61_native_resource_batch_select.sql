CREATE OR REPLACE TEMP TABLE native_resource_target_batch AS
SELECT target_id, arn, owning_account_id, resource_type FROM permission_target_dimensions
WHERE target_id >= ? AND target_id < ?;
