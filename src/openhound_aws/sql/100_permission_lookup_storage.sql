-- This phase adds a compact compatibility representation of normalized
-- permissions. The existing string lookup remains available until fresh
-- preprocessing and conversion runs confirm the compact path at scale.

-- This query assigns a deterministic ID to each normalized permission
-- principal. Principal account IDs remain in the dimension so facts need only
-- carry the principal ID.
CREATE
OR REPLACE TABLE __SCHEMA__.permission_lookup_principals AS
SELECT
    (row_number() OVER (
        ORDER BY principal_arn, principal_account_id
    ) - 1)::UINTEGER AS principal_id,
    principal_arn,
    principal_account_id
FROM (
    SELECT DISTINCT principal_arn, principal_account_id
    FROM __SCHEMA__.principal_permission_edges
)
ORDER BY principal_id;

-- This query assigns a deterministic ID to each normalized action and retains
-- its conversion-time evaluation owner.
CREATE
OR REPLACE TABLE __SCHEMA__.permission_lookup_actions AS
SELECT
    (row_number() OVER (ORDER BY actions.action) - 1)::USMALLINT AS action_id,
    actions.action,
    routes.evaluation_owner
FROM (
    SELECT DISTINCT action
    FROM __SCHEMA__.principal_permission_edges
) actions
JOIN __SCHEMA__.action_evaluation_routes routes
  ON routes.action = actions.action
ORDER BY action_id;

-- This query assigns a deterministic ID to each normalized graph resource.
-- Resource strings are stored once here and once in the point-lookup bundle,
-- rather than once per permission fact.
CREATE
OR REPLACE TABLE __SCHEMA__.permission_lookup_resources AS
SELECT
    (row_number() OVER (
        ORDER BY resource_arn, resource_account_id, resource_type
    ) - 1)::UINTEGER AS resource_id,
    resource_arn,
    resource_account_id,
    resource_type
FROM (
    SELECT DISTINCT resource_arn, resource_account_id, resource_type
    FROM __SCHEMA__.principal_permission_edges
)
ORDER BY resource_id;

-- This query stores the account-streaming representation in resource order.
-- The low bit records resource-policy presence; remaining bits are reserved for
-- future measured flags without changing the public permission tuple.
CREATE
OR REPLACE TABLE __SCHEMA__.permission_lookup_facts AS
SELECT
    principals.principal_id,
    actions.action_id,
    resources.resource_id,
    CASE
        WHEN permissions.resource_has_policy THEN 1
        ELSE 0
    END::UTINYINT AS flags,
    permissions.conditions
FROM __SCHEMA__.principal_permission_edges permissions
JOIN __SCHEMA__.permission_lookup_principals principals
  ON principals.principal_arn = permissions.principal_arn
 AND principals.principal_account_id
     IS NOT DISTINCT FROM permissions.principal_account_id
JOIN __SCHEMA__.permission_lookup_actions actions
  ON actions.action = permissions.action
JOIN __SCHEMA__.permission_lookup_resources resources
  ON resources.resource_arn = permissions.resource_arn
 AND resources.resource_account_id
     IS NOT DISTINCT FROM permissions.resource_account_id
 AND resources.resource_type
     IS NOT DISTINCT FROM permissions.resource_type
ORDER BY resources.resource_id, actions.action_id, principals.principal_id;

-- Bundle rows are inserted in bounded resource-ID batches by transforms.py.
-- Keeping the blocking list aggregation out of this statement prevents its
-- state from growing with the complete permission table.
CREATE
OR REPLACE TABLE __SCHEMA__.permission_resource_bundles (
    resource_id UINTEGER,
    resource_arn VARCHAR,
    resource_account_id VARCHAR,
    resource_type VARCHAR,
    facts STRUCT(
        principal_id UINTEGER,
        action_id USMALLINT,
        flags UTINYINT,
        conditions VARCHAR
    )[]
);

-- The marker remains empty until transforms.py validates the completed batch
-- population. Conversion uses the compact path only when a true row exists.
CREATE
OR REPLACE TABLE __SCHEMA__.permission_lookup_metadata (
    is_complete BOOLEAN
);
