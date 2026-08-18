-- This phase reshapes preprocessing results for efficient conversion-time
-- lookups. It resolves instance profiles, records managed policies that are
-- actually referenced, packages principal-local statements and condition
-- context, normalizes graph-facing permission targets, and groups permissions
-- in the physical order used by resource and principal evaluators. It does not
-- introduce new authorization decisions.

-- This query resolves collected instance profiles to their attached IAM roles.
-- It uses role instance_profile_list JSON.
-- Each output row represents one distinct account/profile/role relation.
-- These rows are used later by EC2 instance conversion.
CREATE
OR REPLACE TABLE __SCHEMA__.instance_profile_roles AS
SELECT DISTINCT roles.account_id,
                json_extract_string(profiles.value, '$.Arn') AS instance_profile_arn,
                roles.arn AS role_arn
FROM __SCHEMA__.roles roles
CROSS JOIN json_each(coalesce(roles.instance_profile_list, '[]'::JSON)) profiles
WHERE json_extract_string(profiles.value, '$.Arn') IS NOT NULL;

-- This query identifies managed policies referenced by attachments or boundaries.
-- It uses policy_attachments and permission_boundaries.
-- Each output row represents one distinct used policy ARN.
-- These rows are used later by Managed-policy model conversion.
CREATE
OR REPLACE TABLE __SCHEMA__.used_policies AS
SELECT policy_arn
FROM __SCHEMA__.policy_attachments
WHERE policy_arn IS NOT NULL
UNION
SELECT boundary_policy_arn
FROM __SCHEMA__.permission_boundaries
WHERE boundary_policy_arn IS NOT NULL;

-- This query materializes all principal-local inputs needed for concrete
-- permissions-boundary and identity-policy reevaluation.
-- It uses principal condition context, effective identity statements, and
-- permissions-boundary statements.
-- Each output row represents one principal/constraint-statement row, or one row with a null
-- statement for a known principal without constraint statements.
-- These rows are used later by Batched conversion-time constraint lookup.
CREATE
OR REPLACE TABLE __SCHEMA__.principal_constraint_inputs AS
WITH principal_arns AS (
    SELECT context.principal_arn
    FROM __SCHEMA__.principal_condition_context context
    WHERE context.principal_arn IS NOT NULL
    UNION
    SELECT statements.principal_arn
    FROM __SCHEMA__.policy_statements statements
    WHERE statements.principal_arn IS NOT NULL
    UNION
    SELECT statements.principal_arn
    FROM __SCHEMA__.permission_boundary_statements statements
    WHERE statements.principal_arn IS NOT NULL
    UNION
    SELECT boundaries.principal_arn
    FROM __SCHEMA__.permission_boundaries boundaries
    WHERE boundaries.principal_arn IS NOT NULL
), constraint_statements AS (
    SELECT
        statements.principal_arn,
        statements.statement_id,
        statements.policy_eval_type,
        statements.policy_identifier AS evaluation_scope,
        statements.policy_identifier,
        statements.statement_json::VARCHAR AS statement_json,
        statements.condition::VARCHAR AS condition,
        statements.policy_version
    FROM __SCHEMA__.policy_statements statements

    UNION ALL

    SELECT
        statements.principal_arn,
        statements.statement_id,
        statements.policy_eval_type,
        statements.policy_identifier AS evaluation_scope,
        statements.policy_identifier,
        statements.statement_json::VARCHAR AS statement_json,
        statements.condition::VARCHAR AS condition,
        statements.policy_version
    FROM __SCHEMA__.permission_boundary_statements statements
)
SELECT
    principals.principal_arn,
    context.principal_arn IS NOT NULL AS has_context,
    context.account_id,
    context.principal_type,
    context.username,
    context.userid,
    coalesce(context.tags, json('[]'))::VARCHAR AS tags,
    coalesce(context.principal_tags_known, FALSE) AS principal_tags_known,
    context.org_id,
    context.org_path,
    EXISTS (
        SELECT 1
        FROM __SCHEMA__.permission_boundaries boundaries
        WHERE boundaries.principal_arn = principals.principal_arn
    ) AS has_boundary,
    statements.statement_id,
    statements.policy_eval_type,
    statements.evaluation_scope,
    statements.policy_identifier,
    statements.statement_json,
    statements.condition,
    statements.policy_version
FROM principal_arns principals
LEFT JOIN __SCHEMA__.principal_condition_context context
  ON context.principal_arn = principals.principal_arn
LEFT JOIN constraint_statements statements
  ON statements.principal_arn = principals.principal_arn;
