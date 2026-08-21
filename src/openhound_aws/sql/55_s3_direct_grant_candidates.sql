-- Phase 55: build bounded S3 bucket-policy and ACL authorization candidates.
-- S3 access can originate from a bucket policy or a public ACL even when an
-- identity policy does not grant the action. This phase expands those direct
-- S3 authorization sources to concrete collected principals and buckets. The
-- output is not final access: the bounded S3 converter still applies matching
-- Denies, permissions boundaries, SCPs, RCPs, public-access controls, and
-- unresolved conditions.

-- This query expands direct and wildcard S3 resource-policy grants over collected principals.
-- It uses matched statements, normalized principal selectors, and principal context.
-- Each output row represents one source Allow/principal/action/resource authorization request.
-- When evaluating access, exact roles require boundary Allow; users and broad selectors use deny-only mode.
-- These rows are packed into bounded S3 conversion partitions.
CREATE
OR REPLACE TEMP TABLE s3_policy_principal_candidates AS
WITH exact_candidates AS (
    SELECT DISTINCT
        principals.principal_arn,
        principals.account_id AS principal_account_id,
        statements.action,
        statements.resource_arn,
        statements.resource_account_id,
        statements.resource_type,
        'resource_policy_exact'::VARCHAR AS authorization_source,
        CASE
            WHEN principals.principal_type = 'AssumedRole'
                THEN 'require_allow'
            ELSE 'deny_only'
        END AS boundary_mode,
        statements.evaluation_arn,
        statements.policy_resource_arn,
        TRUE AS resource_has_policy,
        statements.constraint_statement_id AS source_statement_id,
        statements.candidate_action,
        statements.candidate_resource_arn,
        statements.constraint_statement_id,
        statements.policy_version,
        statements.has_resource_variables,
        statements.has_condition_variables,
        statements.has_action,
        statements.has_not_action,
        statements.has_resource,
        statements.has_not_resource
    FROM s3_policy_action_target_matches statements
    JOIN s3_policy_principal_selectors selectors
      ON selectors.statement_id = statements.constraint_statement_id
    JOIN __SCHEMA__.principal_condition_context principals
      ON principals.principal_arn = selectors.principal_selector
     AND principals.account_id = statements.resource_account_id
    WHERE strpos(selectors.principal_selector, '*') = 0
      AND NOT EXISTS (
          SELECT 1
          FROM s3_policy_principal_selectors broad_selectors
          WHERE broad_selectors.statement_id
              = statements.constraint_statement_id
            AND broad_selectors.principal_selector = '*'
      )
      AND (
          strpos(selectors.principal_selector, ':user/') > 0
          OR strpos(selectors.principal_selector, ':role/') > 0
      )
), wildcard_candidates AS (
    SELECT DISTINCT
        principals.principal_arn,
        principals.account_id AS principal_account_id,
        statements.action,
        statements.resource_arn,
        statements.resource_account_id,
        statements.resource_type,
        'resource_policy_wildcard'::VARCHAR AS authorization_source,
        'deny_only'::VARCHAR AS boundary_mode,
        statements.evaluation_arn,
        statements.policy_resource_arn,
        TRUE AS resource_has_policy,
        statements.constraint_statement_id AS source_statement_id,
        statements.candidate_action,
        statements.candidate_resource_arn,
        statements.constraint_statement_id,
        statements.policy_version,
        statements.has_resource_variables,
        statements.has_condition_variables,
        statements.has_action,
        statements.has_not_action,
        statements.has_resource,
        statements.has_not_resource
    FROM s3_policy_action_target_matches statements
    JOIN __SCHEMA__.principal_condition_context principals
      ON principals.account_id = statements.resource_account_id
    WHERE (
        EXISTS (
            SELECT 1
            FROM s3_policy_principal_selectors selectors
            WHERE selectors.statement_id = statements.constraint_statement_id
              AND selectors.principal_selector = '*'
        )
        OR (
            statements.principal_json IS NULL
            AND statements.not_principal_json IS NOT NULL
            AND NOT EXISTS (
                SELECT 1
                FROM s3_policy_not_principal_selectors selectors
                WHERE selectors.statement_id = statements.constraint_statement_id
                  AND (
                      selectors.principal_selector = '*'
                      OR principals.principal_arn
                          GLOB selectors.principal_selector
                      OR selectors.principal_selector IN (
                          principals.account_id,
                          'arn:aws:iam::' || principals.account_id || ':root'
                      )
                  )
            )
        )
    )
)
SELECT
    principal_arn,
    principal_account_id,
    action,
    resource_arn,
    resource_account_id,
    resource_type,
    authorization_source,
    boundary_mode,
    evaluation_arn,
    policy_resource_arn,
    resource_has_policy,
    source_statement_id,
    candidate_action,
    candidate_resource_arn,
    constraint_statement_id,
    policy_version,
    has_resource_variables,
    has_condition_variables,
    has_action,
    has_not_action,
    has_resource,
    has_not_resource
FROM exact_candidates
UNION ALL
SELECT
    principal_arn,
    principal_account_id,
    action,
    resource_arn,
    resource_account_id,
    resource_type,
    authorization_source,
    boundary_mode,
    evaluation_arn,
    policy_resource_arn,
    resource_has_policy,
    source_statement_id,
    candidate_action,
    candidate_resource_arn,
    constraint_statement_id,
    policy_version,
    has_resource_variables,
    has_condition_variables,
    has_action,
    has_not_action,
    has_resource,
    has_not_resource
FROM wildcard_candidates;

-- This query resolves S3 Resource/NotResource selectors after principal expansion.
-- It uses principal-specific S3 candidates and normalized policy selectors.
-- Each output row represents one source Allow/principal/action/resource authorization request.
-- When evaluating access, variable selectors use principal and bucket-tag context.
-- These rows are packed into bounded S3 conversion partitions.
CREATE
OR REPLACE TEMP TABLE s3_direct_policy_candidates AS
WITH resolutions AS (
    SELECT
        candidates.principal_arn,
        candidates.principal_account_id,
        candidates.action,
        candidates.resource_arn,
        candidates.resource_account_id,
        candidates.resource_type,
        candidates.authorization_source,
        candidates.boundary_mode,
        candidates.evaluation_arn,
        candidates.policy_resource_arn,
        candidates.resource_has_policy,
        candidates.source_statement_id,
        candidates.has_resource_variables,
        candidates.has_condition_variables,
        resource_policy_selector_result(
            candidates.constraint_statement_id,
            candidates.candidate_resource_arn,
            candidates.has_resource_variables,
            candidates.has_resource,
            candidates.has_not_resource,
            '__SCHEMA__.resource_policy_resource_patterns',
            '__SCHEMA__.resource_policy_not_resource_patterns'
        ) AS resource_selector_result
    FROM s3_policy_principal_candidates candidates
)
SELECT
    principal_arn,
    principal_account_id,
    action,
    resource_arn,
    resource_account_id,
    resource_type,
    authorization_source,
    boundary_mode,
    evaluation_arn,
    policy_resource_arn,
    resource_has_policy,
    source_statement_id,
    resource_selector_result AS source_selector_result,
    has_resource_variables OR has_condition_variables
        AS requires_python_evaluation
FROM resolutions
WHERE resource_selector_result IS NOT FALSE;

-- Resource selectors are now resolved into the durable direct-policy candidates.
DROP TABLE s3_policy_principal_candidates;

-- This query expands public S3 ACL grants over collected principals and modeled actions.
-- It uses bucket ACLs, S3 authorization context, resource policies, and principal context.
-- Each output row represents one principal/action/bucket ACL authorization request.
-- When evaluating access, disabled ACLs are excluded here; generic Denies,
-- ceilings, and S3 public-access controls remain in Python.
-- These rows are packed into bounded S3 conversion partitions.
CREATE
OR REPLACE TEMP TABLE s3_acl_candidates AS
WITH acl_actions(permission, action, resource_type) AS (
    VALUES
        ('READ', 's3:ListBucket', 's3:bucket'),
        ('READ_ACP', 's3:GetBucketAcl', 's3:bucket'),
        ('WRITE', 's3:PutObject', 's3:bucket'),
        ('WRITE_ACP', 's3:PutBucketAcl', 's3:bucket')
), bucket_grants AS (
    SELECT
        json_extract_string(buckets.row_json, '$.arn') AS bucket_arn,
        json_extract_string(buckets.row_json, '$.account_id') AS account_id,
        grants.key AS grant_index,
        grants.value AS grant
    FROM query(getvariable('s3_bucket_input_query')) buckets,
    json_each(
        coalesce(
            json_extract(buckets.row_json, '$.acl.Grants'),
            '[]'::JSON
        )
    ) grants
)
SELECT DISTINCT
    principals.principal_arn,
    principals.account_id AS principal_account_id,
    actions.action,
    grants.bucket_arn AS resource_arn,
    grants.account_id AS resource_account_id,
    actions.resource_type,
    's3_acl'::VARCHAR AS authorization_source,
    'deny_only'::VARCHAR AS boundary_mode,
    CASE
        WHEN actions.action = 's3:PutObject'
            THEN grants.bucket_arn || '/*'
        ELSE grants.bucket_arn
    END AS evaluation_arn,
    grants.bucket_arn AS policy_resource_arn,
    EXISTS (
        SELECT 1
        FROM __SCHEMA__.resource_policy_statements statements
        WHERE statements.policy_resource_arn = grants.bucket_arn
    ) AS resource_has_policy
FROM bucket_grants grants
JOIN __SCHEMA__.s3_bucket_authorization_context context
  ON context.bucket_arn = grants.bucket_arn
 AND context.account_id = grants.account_id
JOIN acl_actions actions
  ON json_extract_string(grants.grant, '$.Permission') = actions.permission
  OR json_extract_string(grants.grant, '$.Permission') = 'FULL_CONTROL'
CROSS JOIN __SCHEMA__.principal_condition_context principals
WHERE context.object_ownership IS DISTINCT FROM 'BucketOwnerEnforced'
  AND NOT context.ignore_public_acls
  AND json_extract_string(grants.grant, '$.Grantee.Type') = 'Group'
  AND (
      ends_with(
          json_extract_string(grants.grant, '$.Grantee.URI'),
          '/AllUsers'
      )
      OR ends_with(
          json_extract_string(grants.grant, '$.Grantee.URI'),
          '/AuthenticatedUsers'
      )
  );
