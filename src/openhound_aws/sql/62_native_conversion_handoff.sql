-- Phase 62: persist compact evaluator inputs without constructing nested request lists.
-- Conversion streams these account-clustered scalar rows and forms one bounded
-- resource-partition batch in Python immediately before Rust evaluates it.

-- Package principal and organization programs once per dispatch account. Requests use
-- account-local array indexes, so conversion does not repeat program JSON per row.
CREATE OR REPLACE TABLE __SCHEMA__.native_conversion_account_headers AS
WITH principal_headers AS (
    SELECT
        dispatch_account_id,
        list(program ORDER BY dispatch_principal_id) AS principal_programs
    FROM native_dispatch_principal_programs
    GROUP BY dispatch_account_id
), organization_headers AS (
    SELECT
        dispatch_account_id,
        list(program ORDER BY account_program_id) AS organization_programs
    FROM native_account_organization_programs
    GROUP BY dispatch_account_id
)
SELECT
    principals.dispatch_account_id AS account_id,
    principals.principal_programs,
    organizations.organization_programs
FROM principal_headers principals
LEFT JOIN organization_headers organizations USING (dispatch_account_id)
ORDER BY account_id;

-- Package each bounded resource partition once. Multiple accounts and requests can
-- reference the same serialized resource-program batch without duplicating it.
CREATE OR REPLACE TABLE __SCHEMA__.native_conversion_resource_batches AS
SELECT
    partition_id,
    list(program ORDER BY resource_id) AS resource_programs
FROM __SCHEMA__.native_resource_programs
GROUP BY partition_id
ORDER BY partition_id;

-- Compact program IDs are resolved once. Clustering by account makes each
-- conversion lookup selective; partition clustering bounds each Rust call to
-- one native resource partition.
CREATE OR REPLACE TABLE __SCHEMA__.native_conversion_requests AS
SELECT
    requests.dispatch_account_id AS account_id,
    requests.partition_id,
    principals.dispatch_principal_id AS principal_id,
    requests.action,
    requests.partition_resource_id AS resource_id,
    coalesce(scp.account_program_id, native_no_program_id())::UINTEGER
        AS scp_program_id,
    coalesce(rcp.account_program_id, native_no_program_id())::UINTEGER
        AS rcp_program_id,
    requests.authorization_source_id,
    requests.output_arn,
    requests.output_account_id,
    requests.output_resource_type,
    requests.resource_has_policy,
    requests.same_account,
    requests.consumer,
    requests.require_identity_allow,
    requests.evaluate_resource_policy,
    requests.require_resource_policy_allow,
    requests.require_boundary_allow
FROM native_dispatch_permission_requests requests
JOIN native_dispatch_principal_programs principals
  ON principals.dispatch_account_id = requests.dispatch_account_id
 AND principals.principal_id = requests.principal_id
LEFT JOIN native_account_organization_programs scp
  ON scp.dispatch_account_id = requests.dispatch_account_id
 AND scp.program_id = requests.scp_program_id
LEFT JOIN native_account_organization_programs rcp
  ON rcp.dispatch_account_id = requests.dispatch_account_id
 AND rcp.program_id = requests.rcp_program_id
ORDER BY
    account_id,
    requests.partition_id,
    requests.partition_resource_id,
    principals.dispatch_principal_id,
    requests.action,
    requests.output_arn;

-- The three native_conversion_* tables are now the durable Python/Rust handoff.
-- Remove all global IDs, expansion tables, and temporary program relations so the
-- lookup database retains only conversion inputs and later service lookups.
DROP TABLE native_account_organization_programs;
DROP TABLE native_dispatch_principal_programs;
DROP TABLE native_dispatch_permission_requests;
DROP TABLE native_authorization_source_programs;
DROP TABLE native_authorization_sources;
DROP TABLE __SCHEMA__.native_principal_programs;
DROP TABLE __SCHEMA__.native_organization_programs;
DROP TABLE __SCHEMA__.native_resource_programs;
DROP TABLE __SCHEMA__.native_permission_requests;
DROP TABLE native_evaluation_principals;
DROP TABLE __SCHEMA__.identity_route_principals;
DROP TABLE __SCHEMA__.identity_route_actions;
DROP TABLE __SCHEMA__.identity_route_resources;
DROP TABLE __SCHEMA__.identity_candidate_routes;
DROP TABLE __SCHEMA__.identity_broad_principal_actions;
DROP TABLE __SCHEMA__.identity_broad_route_targets;
