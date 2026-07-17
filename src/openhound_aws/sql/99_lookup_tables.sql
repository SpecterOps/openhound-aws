SET VARIABLE s3_bucket_input_query = (
    SELECT CASE
        WHEN EXISTS (
            SELECT 1
            FROM information_schema.tables
            WHERE table_schema = '__SCHEMA__'
              AND table_name = 's3_buckets'
        ) THEN 'SELECT * FROM __SCHEMA__.s3_buckets'
        ELSE 'SELECT NULL::VARCHAR AS arn, NULL::VARCHAR AS account_id WHERE FALSE'
    END
);

SET VARIABLE s3_account_public_access_block_input_query = (
    SELECT CASE
        WHEN EXISTS (
            SELECT 1
            FROM information_schema.tables
            WHERE table_schema = '__SCHEMA__'
              AND table_name = 's3_account_public_access_blocks'
        ) THEN 'SELECT * FROM __SCHEMA__.s3_account_public_access_blocks'
        ELSE 'SELECT NULL::VARCHAR AS account_id WHERE FALSE'
    END
);

CREATE
OR REPLACE TABLE __SCHEMA__.s3_bucket_authorization_context AS
WITH account_block_rows AS (
    SELECT
        json_extract_string(to_json(blocks), '$.account_id') AS account_id,
        coalesce(try_cast(json_extract_string(
            to_json(blocks),
            '$.public_access_block_configuration.BlockPublicAcls'
        ) AS BOOLEAN), FALSE) AS block_public_acls,
        coalesce(try_cast(json_extract_string(
            to_json(blocks),
            '$.public_access_block_configuration.IgnorePublicAcls'
        ) AS BOOLEAN), FALSE) AS ignore_public_acls,
        coalesce(try_cast(json_extract_string(
            to_json(blocks),
            '$.public_access_block_configuration.BlockPublicPolicy'
        ) AS BOOLEAN), FALSE) AS block_public_policy,
        coalesce(try_cast(json_extract_string(
            to_json(blocks),
            '$.public_access_block_configuration.RestrictPublicBuckets'
        ) AS BOOLEAN), FALSE) AS restrict_public_buckets
    FROM query(
        getvariable('s3_account_public_access_block_input_query')
    ) blocks
), account_settings AS (
    SELECT
        account_id,
        bool_or(block_public_acls) AS block_public_acls,
        bool_or(ignore_public_acls) AS ignore_public_acls,
        bool_or(block_public_policy) AS block_public_policy,
        bool_or(restrict_public_buckets) AS restrict_public_buckets
    FROM account_block_rows
    GROUP BY account_id
)
SELECT
    json_extract_string(to_json(buckets), '$.arn') AS bucket_arn,
    json_extract_string(to_json(buckets), '$.account_id') AS account_id,
    json_extract_string(
        to_json(buckets),
        '$.ownership_controls.Rules[0].ObjectOwnership'
    ) AS object_ownership,
    coalesce(try_cast(json_extract_string(
        to_json(buckets),
        '$.public_access_block_configuration.BlockPublicAcls'
    ) AS BOOLEAN), FALSE)
        OR coalesce(accounts.block_public_acls, FALSE) AS block_public_acls,
    coalesce(try_cast(json_extract_string(
        to_json(buckets),
        '$.public_access_block_configuration.IgnorePublicAcls'
    ) AS BOOLEAN), FALSE)
        OR coalesce(accounts.ignore_public_acls, FALSE) AS ignore_public_acls,
    coalesce(try_cast(json_extract_string(
        to_json(buckets),
        '$.public_access_block_configuration.BlockPublicPolicy'
    ) AS BOOLEAN), FALSE)
        OR coalesce(accounts.block_public_policy, FALSE) AS block_public_policy,
    coalesce(try_cast(json_extract_string(
        to_json(buckets),
        '$.public_access_block_configuration.RestrictPublicBuckets'
    ) AS BOOLEAN), FALSE)
        OR coalesce(accounts.restrict_public_buckets, FALSE)
            AS restrict_public_buckets
FROM query(getvariable('s3_bucket_input_query')) buckets
LEFT JOIN account_settings accounts
  ON accounts.account_id = json_extract_string(
      to_json(buckets),
      '$.account_id'
  )
ORDER BY bucket_arn;

CREATE
OR REPLACE TABLE __SCHEMA__.instance_profile_roles AS
SELECT DISTINCT roles.account_id,
                json_extract_string(profiles.value, '$.Arn') AS instance_profile_arn,
                roles.arn AS role_arn
FROM __SCHEMA__.roles roles
CROSS JOIN json_each(coalesce(roles.instance_profile_list, '[]'::JSON)) profiles
WHERE json_extract_string(profiles.value, '$.Arn') IS NOT NULL;

CREATE
OR REPLACE TABLE __SCHEMA__.used_policies AS
SELECT policy_arn
FROM __SCHEMA__.policy_attachments
WHERE policy_arn IS NOT NULL
UNION
SELECT boundary_policy_arn
FROM __SCHEMA__.permission_boundaries
WHERE boundary_policy_arn IS NOT NULL;

CREATE
OR REPLACE TABLE __SCHEMA__.principal_permission_edges AS
WITH normalized_permissions AS (
    SELECT DISTINCT
        permissions.principal_arn,
        permissions.principal_account_id,
        permissions.action,
        CASE
            WHEN target_rules.target_mode = 'account'
                THEN 'arn:aws:iam::' || permissions.principal_account_id || ':root'
            WHEN target_rules.target_mode = 'parent'
                 AND evaluation_targets.output_arn IS NOT NULL
                THEN evaluation_targets.output_arn
            ELSE permissions.resource_arn
        END AS resource_arn,
        CASE
            WHEN target_rules.target_mode = 'account'
                THEN permissions.principal_account_id
            ELSE permissions.resource_account_id
        END AS resource_account_id,
        CASE
            WHEN target_rules.target_mode = 'account' THEN 'aws:account'
            WHEN target_rules.target_mode = 'parent'
                 AND evaluation_targets.output_resource_type IS NOT NULL
                THEN evaluation_targets.output_resource_type
            ELSE permissions.resource_type
        END AS resource_type,
        permissions.resource_has_policy,
        permissions.resource_has_conditions
    FROM __SCHEMA__.final_permission_triples permissions
    LEFT JOIN __SCHEMA__.action_target_rules target_rules
        ON target_rules.action = permissions.action
    LEFT JOIN evaluation_policy_resources evaluation_targets
        ON evaluation_targets.arn = permissions.resource_arn
       AND evaluation_targets.evaluation_action = permissions.action
    WHERE permissions.action != 'sts:AssumeRole'
       OR permissions.principal_arn != permissions.resource_arn
    -- Preserve selector proof for composites in addition to the account edge.
    UNION
    SELECT DISTINCT
        permissions.principal_arn,
        permissions.principal_account_id,
        permissions.action,
        permissions.resource_arn,
        permissions.resource_account_id,
        permissions.resource_type,
        permissions.resource_has_policy,
        permissions.resource_has_conditions
    FROM __SCHEMA__.final_permission_triples permissions
    JOIN evaluation_policy_resources targets
      ON targets.arn = permissions.resource_arn
     AND targets.preserve_action = permissions.action
), permission_rows AS (
    SELECT principal_arn,
           principal_account_id,
           action,
           resource_arn,
           resource_account_id,
           resource_type,
           bool_or(resource_has_policy) AS resource_has_policy,
           bool_or(resource_has_conditions) AS resource_has_conditions
    FROM normalized_permissions
    GROUP BY principal_arn,
             principal_account_id,
             action,
             resource_arn,
             resource_account_id,
             resource_type
),
normalized_evidence AS (
    SELECT DISTINCT
        evidence.principal_arn,
        evidence.action,
        CASE
            WHEN target_rules.target_mode = 'account'
                THEN 'arn:aws:iam::' || permissions.principal_account_id || ':root'
            WHEN target_rules.target_mode = 'parent'
                 AND evaluation_targets.output_arn IS NOT NULL
                THEN evaluation_targets.output_arn
            ELSE evidence.resource_arn
        END AS resource_arn,
        evidence.evaluation_type,
        evidence.evaluation_scope,
        evidence.statement_id,
        evidence.policy_identifier,
        evidence.condition,
        evidence.resolution,
        evidence.defaulted
    FROM __SCHEMA__.final_permission_condition_evidence evidence
    JOIN __SCHEMA__.final_permission_triples permissions
        ON permissions.principal_arn = evidence.principal_arn
       AND permissions.action = evidence.action
       AND permissions.resource_arn = evidence.resource_arn
    LEFT JOIN __SCHEMA__.action_target_rules target_rules
        ON target_rules.action = evidence.action
    LEFT JOIN evaluation_policy_resources evaluation_targets
        ON evaluation_targets.arn = evidence.resource_arn
       AND evaluation_targets.evaluation_action = evidence.action
    -- Attach the same unresolved evidence to the preserved wildcard proof.
    UNION
    SELECT DISTINCT
        evidence.principal_arn,
        evidence.action,
        evidence.resource_arn,
        evidence.evaluation_type,
        evidence.evaluation_scope,
        evidence.statement_id,
        evidence.policy_identifier,
        evidence.condition,
        evidence.resolution,
        evidence.defaulted
    FROM __SCHEMA__.final_permission_condition_evidence evidence
    JOIN evaluation_policy_resources targets
      ON targets.arn = evidence.resource_arn
     AND targets.preserve_action = evidence.action
),
scope_evidence AS (
    SELECT
        principal_arn,
        action,
        resource_arn,
        evaluation_type,
        evaluation_scope,
        list(
            struct_pack(
                statement_id := statement_id,
                policy_identifier := policy_identifier,
                condition := condition,
                resolution := resolution,
                defaulted := defaulted
            ) ORDER BY statement_id
        ) AS alternatives
    FROM normalized_evidence
    GROUP BY
        principal_arn,
        action,
        resource_arn,
        evaluation_type,
        evaluation_scope
),
condition_metadata AS (
    SELECT
        principal_arn,
        action,
        resource_arn,
        to_json(
            list(
                struct_pack(
                    evaluation_type := evaluation_type,
                    evaluation_scope := evaluation_scope,
                    alternatives := alternatives
                ) ORDER BY evaluation_type, evaluation_scope
            )
        )::VARCHAR AS conditions
    FROM scope_evidence
    GROUP BY principal_arn, action, resource_arn
)
SELECT
    permissions.principal_arn,
    permissions.principal_account_id,
    permissions.action,
    permissions.resource_arn,
    permissions.resource_account_id,
    permissions.resource_type,
    permissions.resource_has_policy,
    permissions.resource_has_conditions,
    coalesce(metadata.conditions, '') AS conditions
FROM permission_rows permissions
LEFT JOIN condition_metadata metadata
    ON metadata.principal_arn = permissions.principal_arn
   AND metadata.action = permissions.action
   AND metadata.resource_arn = permissions.resource_arn;

-- Principal-owned composite evaluators use only this fixed action subset.
-- Clustering by principal keeps conversion lookups sequential without an ART index.
CREATE
OR REPLACE TABLE __SCHEMA__.principal_evaluation_permissions AS
SELECT permissions.*
FROM __SCHEMA__.principal_permission_edges permissions
SEMI JOIN __SCHEMA__.principal_evaluation_actions actions
  ON actions.action = permissions.action
ORDER BY permissions.principal_arn;
