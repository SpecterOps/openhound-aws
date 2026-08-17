-- Persist the hybrid route-storage boundary. Sparse selectors and cross-account
-- S3 grants remain exact facts. Broad and variable selectors are factored into
-- principal/action templates plus action/target/output dimensions, preventing
-- their principal-target cross product from being stored.

-- Each exact row contains one evaluation-context slice within a bounded
-- target-ID shard and principal-ID batch. The distinct integer arrays are used for
-- cheap set filtering. Exact routes use a local dimension catalog plus one
-- portable Roaring bitmap per principal. Parallel broad-route
-- arrays store only the target/output dimension and its routing flags; Python
-- combines these with the shared principal/action templates loaded from
-- completion metadata.
CREATE
OR REPLACE TABLE __SCHEMA__.identity_route_partitions (
    shard_id UINTEGER,
    has_broad_routes BOOLEAN,
    evaluation_account_id VARCHAR,
    evaluation_resource_type VARCHAR,
    resource_org_id VARCHAR,
    resource_org_path VARCHAR,
    action_ids USMALLINT[],
    actions VARCHAR[],
    evaluation_owners VARCHAR[],
    action_dimensions STRUCT(
        action_id USMALLINT,
        action VARCHAR,
        evaluation_owner VARCHAR
    )[],
    principal_ids UINTEGER[],
    principal_arns VARCHAR[],
    principal_account_ids VARCHAR[],
    broad_principal_ids UINTEGER[],
    broad_principal_arns VARCHAR[],
    broad_principal_account_ids VARCHAR[],
    evaluation_target_ids UINTEGER[],
    output_resource_ids UINTEGER[],
    output_arns VARCHAR[],
    output_account_ids VARCHAR[],
    output_resource_types VARCHAR[],
    principals STRUCT(
        principal_id UINTEGER,
        principal_arn VARCHAR,
        principal_account_id VARCHAR
    )[],
    evaluation_targets STRUCT(
        evaluation_target_id UINTEGER,
        evaluation_arn VARCHAR,
        evaluation_account_id VARCHAR,
        evaluation_resource_type VARCHAR,
        resource_tags VARCHAR
    )[],
    output_resources STRUCT(
        output_resource_id UINTEGER,
        output_arn VARCHAR,
        output_account_id VARCHAR,
        output_resource_type VARCHAR
    )[],
    route_bitmap_codec VARCHAR,
    route_bitmap_version UTINYINT,
    exact_route_count UINTEGER,
    route_dimensions STRUCT(
        action_id USMALLINT,
        evaluation_target_id UINTEGER,
        output_resource_id UINTEGER,
        flags UTINYINT
    )[],
    principal_route_maps STRUCT(
        principal_id UINTEGER,
        cardinality UINTEGER,
        route_dimension_ids BLOB
    )[],
    broad_route_action_ids USMALLINT[],
    broad_route_evaluation_target_ids UINTEGER[],
    broad_route_output_resource_ids UINTEGER[],
    broad_route_flags UTINYINT[],
    outcome_route_count UINTEGER,
    definite_route_ids BLOB,
    fallback_route_ids BLOB
);

-- The marker is written only after bounded population verifies that every
-- exact candidate route occurs once in the partition representation.
CREATE
OR REPLACE TABLE __SCHEMA__.identity_route_partition_metadata (
    is_complete BOOLEAN,
    target_shard_size UINTEGER,
    route_bitmap_codec VARCHAR,
    route_bitmap_version UTINYINT,
    programs STRUCT(
        evaluation_type VARCHAR,
        program_key VARCHAR,
        program VARCHAR
    )[],
    broad_principal_actions STRUCT(
        principal_id UINTEGER,
        principal_arn VARCHAR,
        principal_account_id VARCHAR,
        action_id USMALLINT
    )[]
);

-- Resource conversion is point-oriented. Keep one join-free bundle per output
-- resource so those lookups can use equality instead of scanning list columns.
-- Policy programs remain factored and are deliberately not repeated here.
CREATE
OR REPLACE TABLE __SCHEMA__.identity_resource_route_bundles (
    output_arn VARCHAR,
    output_account_id VARCHAR,
    output_resource_type VARCHAR,
    action_dimensions STRUCT(
        action_id USMALLINT,
        action VARCHAR,
        evaluation_owner VARCHAR
    )[],
    principals STRUCT(
        principal_id UINTEGER,
        principal_arn VARCHAR,
        principal_account_id VARCHAR
    )[],
    evaluation_targets STRUCT(
        evaluation_target_id UINTEGER,
        evaluation_arn VARCHAR,
        evaluation_account_id VARCHAR,
        evaluation_resource_type VARCHAR,
        resource_tags VARCHAR,
        resource_org_id VARCHAR,
        resource_org_path VARCHAR
    )[],
    route_action_ids USMALLINT[],
    route_principal_ids UINTEGER[],
    route_evaluation_target_ids UINTEGER[],
    route_flags UTINYINT[],
    broad_route_action_ids USMALLINT[],
    broad_route_evaluation_target_ids UINTEGER[],
    broad_route_flags UTINYINT[]
);
