-- This phase assigns compact connection-local IDs to the principals, actions,
-- resource types, and policy resources used by permission evaluation. The IDs
-- are deterministic within one generated lookup and are never graph IDs.

-- This query assigns one ID to each modeled action.
-- It uses the action/resource catalog.
-- Each output row represents one action used by candidate expansion.
CREATE
OR REPLACE TEMP TABLE permission_action_dimensions AS
SELECT
    (row_number() OVER (ORDER BY action) - 1)::USMALLINT AS action_id,
    action,
    lower(action) AS action_low
FROM (
    SELECT DISTINCT action
    FROM __SCHEMA__.action_resource_types
)
ORDER BY action_id;

-- This query assigns one ID to each resource type used by either the action
-- catalog or policy-resource inventory.
-- Each output row represents one candidate-expansion resource type.
CREATE
OR REPLACE TEMP TABLE permission_resource_type_dimensions AS
SELECT
    (row_number() OVER (ORDER BY resource_type) - 1)::USMALLINT
        AS resource_type_id,
    resource_type
FROM (
    SELECT resource_type
    FROM __SCHEMA__.action_resource_types
    UNION
    SELECT resource_type
    FROM policy_resources
)
ORDER BY resource_type_id;

-- This query translates modeled action/resource-type compatibility to IDs.
-- Each output row represents one supported action/resource-type pair.
CREATE
OR REPLACE TEMP TABLE permission_action_resource_type_ids AS
SELECT DISTINCT
    actions.action_id,
    resource_types.resource_type_id
FROM __SCHEMA__.action_resource_types routes
JOIN permission_action_dimensions actions
  ON actions.action = routes.action
JOIN permission_resource_type_dimensions resource_types
  ON resource_types.resource_type = routes.resource_type
ORDER BY actions.action_id, resource_types.resource_type_id;

-- This query assigns one ID to each distinct policy-evaluation resource row.
-- It retains every field used by selector and account-local matching.
-- Each output row represents one distinct resource-expansion target.
CREATE
OR REPLACE TEMP TABLE permission_target_dimensions AS
SELECT
    (row_number() OVER (
        ORDER BY arn, owning_account_id, resource_type
    ) - 1)::UINTEGER AS target_id,
    arn,
    owning_account_id,
    resource_type
FROM (
    SELECT arn, owning_account_id, resource_type
    FROM policy_resources
    UNION
    SELECT
        evaluation_arn AS arn,
        resource_account_id AS owning_account_id,
        resource_type
    FROM s3_policy_action_target_matches
)
ORDER BY target_id;

-- This query assigns one ID to each distinct policy-evaluation resource row.
-- It retains every field used by selector and account-local matching and maps
-- each row to its normalized permission target.
-- Each output row represents one distinct resource-expansion input.
CREATE
OR REPLACE TEMP TABLE permission_resource_dimensions AS
WITH resources AS (
    SELECT DISTINCT
        arn,
        owning_account_id,
        region,
        resource_type,
        service,
        evaluation_action,
        preserve_action,
        account_local
    FROM policy_resources
)
SELECT
    (row_number() OVER (
        ORDER BY
            resources.arn,
            resources.owning_account_id,
            resources.region,
            resources.resource_type,
            resources.service,
            resources.evaluation_action,
            resources.preserve_action,
            resources.account_local
    ) - 1)::UINTEGER AS resource_id,
    targets.target_id,
    resource_types.resource_type_id,
    resources.arn,
    resources.owning_account_id,
    resources.region,
    resources.resource_type,
    resources.service,
    resources.evaluation_action,
    resources.preserve_action,
    resources.account_local
FROM resources
JOIN permission_resource_type_dimensions resource_types
  ON resource_types.resource_type = resources.resource_type
JOIN permission_target_dimensions targets
  ON targets.arn = resources.arn
 AND targets.owning_account_id IS NOT DISTINCT FROM resources.owning_account_id
 AND targets.resource_type = resources.resource_type
ORDER BY resource_id;

-- This query assigns one ID to each principal consumed by identity or direct
-- grant evaluation. Direct grants can name principals without identity-policy
-- statements, so the complete condition-context inventory is included.
CREATE
OR REPLACE TEMP TABLE permission_principal_dimensions AS
SELECT
    (row_number() OVER (ORDER BY principal_arn) - 1)::UINTEGER AS principal_id,
    principal_arn,
    split_part(principal_arn, ':', 5) AS principal_account_id
FROM (
    SELECT principal_arn
    FROM __SCHEMA__.policy_statements
    WHERE principal_arn IS NOT NULL

    UNION

    SELECT principal_arn
    FROM __SCHEMA__.principal_condition_context
    WHERE principal_arn IS NOT NULL
)
ORDER BY principal_id;
