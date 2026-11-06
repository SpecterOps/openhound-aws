-- Only this batch's ordered statement lists are live at once.
CREATE OR REPLACE TEMP TABLE conversion_s3_principal_input_batch AS
WITH grouped_inputs AS (
    -- Package principal context and all identity/boundary statements once per target
    -- account so each bucket partition can reuse them during Python evaluation.
    SELECT
        targets.target_account_id,
        inputs.principal_arn,
        bool_or(inputs.has_context) AS has_context,
        first(inputs.account_id) AS account_id,
        first(inputs.principal_type) AS principal_type,
        first(inputs.username) AS username,
        first(inputs.userid) AS userid,
        first(inputs.tags) AS tags,
        bool_or(inputs.principal_tags_known) AS principal_tags_known,
        first(inputs.org_id) AS org_id,
        first(inputs.org_path) AS org_path,
        bool_or(inputs.has_boundary) AS has_boundary,
        list(struct_pack(
            statement_id := inputs.statement_id,
            evaluation_type := inputs.policy_eval_type,
            evaluation_scope := inputs.evaluation_scope,
            policy_identifier := inputs.policy_identifier,
            statement_json := inputs.statement_json,
            condition := inputs.condition,
            policy_version := inputs.policy_version
        ) ORDER BY
            inputs.policy_eval_type,
            inputs.evaluation_scope,
            inputs.statement_id
        ) FILTER (WHERE inputs.statement_id IS NOT NULL) AS statements
    FROM conversion_s3_principal_batch targets
    JOIN __SCHEMA__.principal_constraint_inputs inputs
      ON inputs.principal_arn = targets.principal_arn
    GROUP BY targets.target_account_id, inputs.principal_arn
)
SELECT
    target_account_id,
    principal_arn,
    has_context,
    account_id,
    principal_type,
    username,
    userid,
    tags,
    principal_tags_known,
    org_id,
    org_path,
    has_boundary,
    statements
FROM grouped_inputs
ORDER BY target_account_id, principal_arn;

-- Derive the durable schema from an empty batch, including optional inputs.
CREATE TABLE IF NOT EXISTS __SCHEMA__.conversion_s3_principal_inputs AS
SELECT
    target_account_id, principal_arn, has_context, account_id, principal_type,
    username, userid, tags, principal_tags_known, org_id, org_path, has_boundary,
    statements
FROM conversion_s3_principal_input_batch WHERE FALSE;

INSERT INTO __SCHEMA__.conversion_s3_principal_inputs
SELECT
    target_account_id, principal_arn, has_context, account_id, principal_type,
    username, userid, tags, principal_tags_known, org_id, org_path, has_boundary,
    statements
FROM conversion_s3_principal_input_batch;
