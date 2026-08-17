-- This phase divides S3 permissions into two conversion paths. Same-account
-- identity permissions with no target-owned policy, public ACL, unresolved
-- variable, or resource context can use a SQL-final fast path. Every remaining
-- identity or direct request is written to the exceptional candidate table for
-- complete S3 evaluation during conversion.

-- Remove the abandoned action-bitmap transport from lookups upgraded in place.
DROP TABLE IF EXISTS __SCHEMA__.principal_final_permission_groups_unordered;
DROP TABLE IF EXISTS __SCHEMA__.principal_final_permission_groups;

-- This query reconstructs only S3 permissions from compact facts and retains
-- the flags and target forms reused by every phase-105 consumer.
CREATE
OR REPLACE TEMP TABLE s3_identity_permission_base AS
SELECT
    principals.principal_arn,
    principals.principal_account_id,
    actions.action,
    resources.resource_arn,
    resources.resource_account_id,
    resources.resource_type,
    (facts.flags & 1) = 1 AS resource_has_policy,
    facts.conditions,
    CASE
        WHEN actions.action IN (
             's3:DeleteObject',
             's3:GetObject',
             's3:GetObjectAcl',
             's3:PutObject',
             's3:PutObjectAcl'
         )
            THEN resources.resource_arn || '/*'
        ELSE resources.resource_arn
    END AS evaluation_arn,
    resources.resource_arn AS policy_resource_arn,
    contains(facts.conditions, '$' || chr(123))
        AS contains_policy_variables,
    contains(
        lower(coalesce(facts.conditions, '')),
        'aws:resourcetag/'
    ) AS requires_resource_context,
    actions.evaluation_owner = 'resource_model' AS uses_resource_model
FROM __SCHEMA__.permission_lookup_facts facts
JOIN __SCHEMA__.permission_lookup_principals principals USING (principal_id)
JOIN __SCHEMA__.permission_lookup_actions actions USING (action_id)
JOIN __SCHEMA__.permission_lookup_resources resources USING (resource_id)
WHERE resources.resource_type = 's3:bucket';

-- This query classifies S3 graph targets that still require resource-owned evaluation.
-- It uses S3 identity permission base and effective public ACL candidates.
-- Each output row represents one S3 graph target/action with its resource-evaluation requirement.
-- When evaluating access, a policy keeps every action resource-owned so its Denies are
-- evaluated. An effective public ACL keeps only the action it grants
-- resource-owned; unrelated identity actions remain on the SQL-final path.
-- These rows are used later by S3 identity fast-path and exceptional candidate materialization.
CREATE
OR REPLACE TEMP TABLE s3_resource_evaluation_requirements AS
WITH identity_targets AS (
    SELECT
        permissions.resource_arn,
        permissions.resource_account_id,
        permissions.resource_type,
        permissions.action,
        bool_or(permissions.resource_has_policy) AS resource_has_policy
    FROM s3_identity_permission_base permissions
    GROUP BY
        permissions.resource_arn,
        permissions.resource_account_id,
        permissions.resource_type,
        permissions.action
), effective_acl_targets AS (
    SELECT DISTINCT
        candidates.resource_arn,
        candidates.resource_account_id,
        candidates.resource_type,
        candidates.action
    FROM s3_acl_candidates candidates
)
SELECT
    targets.resource_arn,
    targets.resource_account_id,
    targets.resource_type,
    targets.action,
    targets.resource_has_policy,
    acl.resource_arn IS NOT NULL AS has_effective_public_acl,
    targets.resource_has_policy
        OR acl.resource_arn IS NOT NULL AS requires_s3_evaluation
FROM identity_targets targets
LEFT JOIN effective_acl_targets acl
 ON acl.resource_arn = targets.resource_arn
 AND acl.resource_account_id = targets.resource_account_id
 AND acl.resource_type = targets.resource_type
 AND acl.action = targets.action;

-- This query materializes same-account S3 permissions needing no service checks.
-- It uses S3 identity permission base and resource-evaluation requirements.
-- Each output row represents one SQL-final identity permission ordered for principal dispatch.
-- When evaluating access, these rows have no applicable policy, effective public ACL,
-- cross-account resource-policy requirement, resource context, or policy
-- variable requiring target-aware evaluation.
-- These rows are used later by principal-owned conversion transport.
CREATE
OR REPLACE TABLE __SCHEMA__.s3_identity_fast_permissions AS
SELECT
    permissions.principal_arn,
    permissions.principal_account_id,
    permissions.action,
    permissions.resource_arn,
    permissions.resource_account_id,
    permissions.resource_type,
    permissions.resource_has_policy,
    permissions.conditions
FROM s3_identity_permission_base permissions
JOIN s3_resource_evaluation_requirements requirements
 ON requirements.resource_arn = permissions.resource_arn
 AND requirements.resource_account_id = permissions.resource_account_id
 AND requirements.resource_type = permissions.resource_type
 AND requirements.action = permissions.action
WHERE permissions.principal_account_id = permissions.resource_account_id
  AND NOT requirements.requires_s3_evaluation
  AND NOT permissions.requires_resource_context
  AND NOT permissions.contains_policy_variables
ORDER BY
    permissions.principal_arn,
    permissions.resource_type,
    permissions.resource_arn,
    permissions.action;

-- This query combines exceptional identity requests with SQL-final S3 grants.
-- It uses S3 identity permission base and direct_grant_permissions.
-- Each output row represents one S3 authorization request per source and boundary behavior.
-- When evaluating access, direct rows already survived resource policy and all generic
-- ceilings; identity rows still require S3-specific resource-policy controls.
-- These rows are used later by AWSLookup.s3_permission_candidates and S3Permissions.
CREATE
OR REPLACE TEMP TABLE s3_permission_candidates_unordered AS
SELECT
    permissions.principal_arn,
    permissions.principal_account_id,
    permissions.action,
    permissions.resource_arn,
    permissions.resource_account_id,
    permissions.resource_type,
    'identity'::VARCHAR AS authorization_source,
    NULL::VARCHAR AS statement_id,
    NULL::JSON AS condition,
    NULL::VARCHAR AS boundary_mode,
    permissions.conditions,
    permissions.evaluation_arn,
    permissions.policy_resource_arn,
    permissions.resource_has_policy,
    FALSE AS evaluation_complete,
    permissions.contains_policy_variables,
    permissions.requires_resource_context,
    permissions.contains_policy_variables
        OR permissions.requires_resource_context
        AS requires_condition_evaluation
FROM s3_identity_permission_base permissions
JOIN s3_resource_evaluation_requirements requirements
 ON requirements.resource_arn = permissions.resource_arn
 AND requirements.resource_account_id = permissions.resource_account_id
 AND requirements.resource_type = permissions.resource_type
 AND requirements.action = permissions.action
WHERE permissions.uses_resource_model
  AND (
      (
          permissions.principal_account_id = permissions.resource_account_id
          AND (
              requirements.requires_s3_evaluation
              OR permissions.requires_resource_context
              OR permissions.contains_policy_variables
          )
      )
      OR (
          permissions.principal_account_id != permissions.resource_account_id
          AND requirements.resource_has_policy
      )
  )

UNION ALL

SELECT
    permissions.principal_arn,
    permissions.principal_account_id,
    permissions.action,
    permissions.resource_arn,
    permissions.resource_account_id,
    permissions.resource_type,
    permissions.authorization_source,
    NULL::VARCHAR,
    NULL::JSON,
    NULL::VARCHAR,
    permissions.conditions,
    permissions.evaluation_arn,
    permissions.policy_resource_arn,
    permissions.resource_has_policy,
    NOT permissions.requires_python_evaluation,
    permissions.requires_python_evaluation
        OR contains(permissions.conditions, '$' || chr(123)),
    contains(
        lower(coalesce(permissions.conditions, '')),
        'aws:resourcetag/'
    ),
    contains(permissions.conditions, '$' || chr(123))
        OR contains(
            lower(coalesce(permissions.conditions, '')),
            'aws:resourcetag/'
        )
FROM __SCHEMA__.direct_grant_permissions permissions
WHERE permissions.resource_type = 's3:bucket';

-- __OPENHOUND_TRANSFORM_SECTION__:candidate_sort
-- Cluster exceptional S3 requests by the resource lookup used during conversion.
-- Materializing the union first keeps the final physical sort independent from
-- the joins and permits DuckDB to spill that blocking operator on its own.
CREATE
OR REPLACE TABLE __SCHEMA__.s3_permission_candidates AS
SELECT
    candidates.principal_arn,
    candidates.principal_account_id,
    candidates.action,
    candidates.resource_arn,
    candidates.resource_account_id,
    candidates.resource_type,
    candidates.authorization_source,
    candidates.statement_id,
    candidates.condition,
    candidates.boundary_mode,
    candidates.conditions,
    candidates.evaluation_arn,
    candidates.policy_resource_arn,
    candidates.resource_has_policy,
    candidates.evaluation_complete,
    candidates.contains_policy_variables,
    candidates.requires_resource_context,
    candidates.requires_condition_evaluation
FROM s3_permission_candidates_unordered candidates
ORDER BY
    candidates.resource_arn,
    candidates.action,
    candidates.principal_arn,
    candidates.authorization_source;

DROP TABLE s3_permission_candidates_unordered;
DROP TABLE s3_identity_permission_base;
DROP TABLE s3_resource_evaluation_requirements;
DROP TABLE s3_acl_candidates;
