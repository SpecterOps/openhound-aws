-- Phase 62: persist compact evaluator inputs without constructing nested request lists.
-- Conversion streams these account-clustered scalar rows and forms one bounded
-- resource-partition batch in Python immediately before Rust evaluates it.

-- Package principal programs in partitions within each dispatch account. Requests
-- use partition-local array indexes instead of repeating program JSON per row.
-- Headers and resource batches are serialized in bounded batches by transforms.py.

-- Compact program IDs are resolved once. Clustering by account makes each
-- conversion lookup selective; partition clustering bounds each Rust call to
-- one native resource partition.
CREATE OR REPLACE TABLE __SCHEMA__.native_conversion_requests AS
SELECT
    requests.dispatch_account_id AS account_id,
    requests.partition_id,
    principals.dispatch_principal_id // 64 AS principal_partition_id,
    (principals.dispatch_principal_id % 64)::UINTEGER AS principal_id,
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
    principal_partition_id,
    requests.partition_id,
    requests.partition_resource_id,
    principals.dispatch_principal_id,
    requests.action,
    requests.output_arn;

-- Persist each independent source as one small payload, never as a key-wide
-- list. Lookup selects only source IDs referenced by a bounded request chunk.
CREATE OR REPLACE TABLE __SCHEMA__.native_conversion_authorization_sources AS
SELECT
    (resource_id // native_resource_partition_size())::UINTEGER AS partition_id,
    (resource_id % native_resource_partition_size())::UINTEGER AS resource_id,
    source_id,
    to_json(struct_pack(
        statement_id := statement_id,
        evaluation_type := evaluation_type,
        evaluation_scope := evaluation_scope,
        policy_identifier := NULL::VARCHAR,
        policy_version := NULL::VARCHAR,
        has_condition := condition IS NOT NULL,
        statement := json_object('Effect', 'Allow', 'Condition', condition)
    ))::VARCHAR AS program
FROM native_authorization_sources
ORDER BY partition_id, resource_id, source_id;

-- The native_conversion_* tables are now the durable Python/Rust handoff.
-- Remove all global IDs, expansion tables, and temporary program relations so the
-- lookup database retains only conversion inputs and later service lookups.
DROP TABLE native_account_organization_programs;
DROP TABLE native_dispatch_principal_programs;
DROP TABLE native_dispatch_permission_requests;
DROP TABLE IF EXISTS native_resource_target_batch;
DROP TABLE native_authorization_sources;
DROP TABLE __SCHEMA__.native_principal_programs;
DROP TABLE __SCHEMA__.native_organization_programs;
DROP TABLE native_organization_program_keys;
DROP TABLE __SCHEMA__.native_resource_programs;
DROP TABLE __SCHEMA__.native_permission_requests;
DROP TABLE native_evaluation_principals;
DROP TABLE __SCHEMA__.identity_route_principals;
DROP TABLE __SCHEMA__.identity_route_actions;
DROP TABLE __SCHEMA__.identity_route_resources;
DROP TABLE __SCHEMA__.identity_candidate_routes;
DROP TABLE __SCHEMA__.identity_broad_principal_actions;
DROP TABLE __SCHEMA__.identity_broad_route_targets;
