-- Phase 106: package bucket-owned S3 evaluation into bounded conversion partitions.
-- Account conversion owns S3 permission evaluation in hybrid lookups. Persist
-- one bounded row per bucket/object partition so conversion can load all bucket
-- inputs through one simple account-filtered scan without point queries.

-- Raw bucket collection is optional. Store a schema-safe query string that returns
-- collected bucket JSON when present and an empty typed relation otherwise.
SET VARIABLE conversion_s3_bucket_input_query = (
    SELECT CASE
        WHEN EXISTS (
            SELECT 1
            FROM information_schema.tables
            WHERE table_schema = '__SCHEMA__'
              AND table_name = 's3_buckets'
        ) THEN 'SELECT to_json(buckets) AS row_json FROM __SCHEMA__.s3_buckets buckets'
        ELSE 'SELECT NULL::JSON AS row_json WHERE FALSE'
    END
);

-- Object evaluation also needs principal and ceiling programs. Materialize the
-- distinct principals relevant to each bucket account once, including external
-- principals routed by identity policy and every same-account principal that a
-- wildcard bucket policy can name.
CREATE OR REPLACE TABLE __SCHEMA__.conversion_s3_principal_inputs AS
WITH target_principals AS (
    -- Same-account principals may be selected by wildcard or account-root policies.
    SELECT DISTINCT
        buckets.account_id AS target_account_id,
        principals.principal_arn
    FROM __SCHEMA__.s3_bucket_authorization_context buckets
    JOIN __SCHEMA__.principal_condition_context principals
      ON principals.account_id = buckets.account_id

    UNION

    SELECT DISTINCT
        buckets.account_id,
        requests.principal_arn
    FROM __SCHEMA__.s3_object_permission_requests requests
    JOIN __SCHEMA__.s3_bucket_authorization_context buckets
      ON buckets.bucket_arn = requests.bucket_arn
), grouped_inputs AS (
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
    FROM target_principals targets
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

-- Assemble bounded, account-clustered S3 conversion rows. Large object inventories
-- are split into 4,096-object partitions while bucket-wide inputs appear only in the
-- first partition to avoid multiplying policies, candidates, and requests.
CREATE OR REPLACE TABLE __SCHEMA__.conversion_s3_partitions AS
WITH object_rows AS (
    -- Assign a deterministic partition to every collected object within its bucket.
    SELECT
        inventory.bucket_arn,
        ((row_number() OVER (
            PARTITION BY inventory.bucket_arn
            ORDER BY inventory.object_arn
        ) - 1) // 4096)::UINTEGER AS partition_id,
        inventory.object_arn
    FROM __SCHEMA__.s3_object_inventory inventory
), object_partitions AS (
    -- Materialize each partition as a sorted object ARN list for one conversion call.
    SELECT
        bucket_arn,
        partition_id,
        list(object_arn ORDER BY object_arn) AS object_arns
    FROM object_rows
    GROUP BY bucket_arn, partition_id
), candidate_rows AS (
    -- Package independent bucket-policy and ACL candidates. Identity candidates are
    -- supplied through principal inputs and object request rows instead.
    SELECT
        candidates.resource_arn AS bucket_arn,
        list(struct_pack(
            principal_arn := candidates.principal_arn,
            principal_account_id := candidates.principal_account_id,
            action := candidates.action,
            resource_arn := candidates.resource_arn,
            resource_account_id := candidates.resource_account_id,
            resource_type := candidates.resource_type,
            authorization_source := candidates.authorization_source,
            statement_id := candidates.statement_id,
            condition := candidates.condition::VARCHAR,
            boundary_mode := candidates.boundary_mode,
            conditions := candidates.conditions,
            evaluation_arn := candidates.evaluation_arn,
            policy_resource_arn := candidates.policy_resource_arn,
            resource_has_policy := candidates.resource_has_policy,
            evaluation_complete := candidates.evaluation_complete,
            contains_policy_variables := candidates.contains_policy_variables,
            requires_resource_context := candidates.requires_resource_context,
            requires_condition_evaluation := candidates.requires_condition_evaluation
        ) ORDER BY
            candidates.action,
            candidates.principal_arn,
            candidates.authorization_source
        ) AS candidates
    FROM __SCHEMA__.s3_permission_candidates candidates
    WHERE candidates.authorization_source != 'identity'
    GROUP BY candidates.resource_arn
), statement_rows AS (
    -- Package complete bucket-policy statements for remaining S3-specific evaluation.
    SELECT
        statements.policy_resource_arn AS bucket_arn,
        list(struct_pack(
            statement_id := statements.statement_id,
            policy_eval_type := statements.policy_eval_type,
            policy_resource_arn := statements.policy_resource_arn,
            resource_type := statements.resource_type,
            resource_account_id := statements.resource_account_id,
            statement_json := statements.statement_json::VARCHAR,
            effect := statements.effect,
            principal_json := statements.principal_json::VARCHAR,
            condition := statements.condition::VARCHAR,
            has_action := statements.has_action,
            has_not_action := statements.has_not_action,
            has_resource := statements.has_resource,
            has_not_resource := statements.has_not_resource,
            policy_version := json_extract_string(
                to_json(statements),
                '$.policy_version'
            )
        ) ORDER BY statements.statement_id) AS statements
    FROM __SCHEMA__.resource_policy_statements statements
    WHERE statements.resource_type = 's3:bucket'
    GROUP BY statements.policy_resource_arn
), request_rows AS (
    -- Reduce object identity routes to the principal/action pairs needed per bucket.
    SELECT
        requests.bucket_arn,
        list(struct_pack(
            principal_arn := requests.principal_arn,
            principal_account_id := requests.principal_account_id,
            action := requests.action
        ) ORDER BY requests.principal_arn, requests.action) AS object_requests
    FROM __SCHEMA__.s3_object_permission_requests requests
    GROUP BY requests.bucket_arn
), bucket_rows AS (
    -- Combine normalized authorization settings with optional raw public-policy state.
    SELECT
        context.account_id,
        context.bucket_arn,
        context.object_ownership,
        context.ignore_public_acls,
        context.restrict_public_buckets,
        context.resource_tags::VARCHAR AS resource_tags,
        context.resource_tags_known,
        try_cast(json_extract_string(
            buckets.row_json,
            '$.policy_is_public'
        ) AS BOOLEAN) AS policy_is_public
    FROM __SCHEMA__.s3_bucket_authorization_context context
    LEFT JOIN query(
        getvariable('conversion_s3_bucket_input_query')
    ) buckets
      ON json_extract_string(buckets.row_json, '$.arn') = context.bucket_arn
     AND json_extract_string(buckets.row_json, '$.account_id') = context.account_id
)
-- Emit at least partition zero for every bucket, including buckets with no objects.
-- Bucket-wide payloads are attached only to partition zero; later partitions contain
-- only their object lists and inherit the already-compiled bucket evaluator.
SELECT
    buckets.account_id,
    buckets.bucket_arn,
    coalesce(objects.partition_id, 0)::UINTEGER AS partition_id,
    buckets.object_ownership,
    buckets.ignore_public_acls,
    buckets.restrict_public_buckets,
    buckets.resource_tags,
    buckets.resource_tags_known,
    buckets.policy_is_public,
    CASE
        WHEN coalesce(objects.partition_id, 0) = 0
            THEN candidates.candidates
        ELSE NULL
    END AS candidates,
    CASE
        WHEN coalesce(objects.partition_id, 0) = 0
            THEN statements.statements
        ELSE NULL
    END AS statements,
    CASE
        WHEN coalesce(objects.partition_id, 0) = 0
            THEN requests.object_requests
        ELSE NULL
    END AS object_requests,
    objects.object_arns
FROM bucket_rows buckets
LEFT JOIN object_partitions objects USING (bucket_arn)
LEFT JOIN candidate_rows candidates USING (bucket_arn)
LEFT JOIN statement_rows statements USING (bucket_arn)
LEFT JOIN request_rows requests USING (bucket_arn)
ORDER BY buckets.account_id, buckets.bucket_arn, partition_id;
