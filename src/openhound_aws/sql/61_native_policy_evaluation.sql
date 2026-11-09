-- Resource programs are serialized in bounded batches by transforms.py.

-- Build scalar native requests for identity-derived candidates. Statically selected
-- routes are already expanded; broad principal/action pairs are joined to their shared
-- targets here to avoid materializing that Cartesian product during phase 60.
CREATE OR REPLACE TABLE __SCHEMA__.native_permission_requests AS
WITH resolved_routes AS (
    SELECT
        routes.principal_id,
        routes.action_id,
        routes.evaluation_target_id,
        routes.output_resource_id,
        routes.evaluation_account_id,
        routes.resource_has_policy,
        routes.same_account
    FROM __SCHEMA__.identity_candidate_routes routes

    UNION ALL

    SELECT
        principals.principal_id,
        routes.action_id,
        routes.evaluation_target_id,
        routes.output_resource_id,
        routes.evaluation_account_id,
        routes.resource_has_policy,
        routes.output_account_id IS NULL
            OR principals.principal_account_id = routes.output_account_id
            AS same_account
    FROM __SCHEMA__.identity_broad_route_targets routes
    JOIN __SCHEMA__.identity_broad_principal_actions principals USING (action_id)
    WHERE NOT routes.requires_same_principal_account
       OR principals.principal_account_id = routes.evaluation_account_id
)
SELECT
    principal_programs.principal_account_id,
    principal_programs.principal_id,
    actions.action,
    action_routes.dispatch_to_resource_account,
    routes.evaluation_target_id AS resource_id,
    (routes.evaluation_target_id // native_resource_partition_size())::UINTEGER
        AS partition_id,
    (routes.evaluation_target_id % native_resource_partition_size())::UINTEGER
        AS partition_resource_id,
    coalesce(scp.program_id, native_no_program_id())::UINTEGER
        AS scp_program_id,
    coalesce(rcp.program_id, native_no_program_id())::UINTEGER
        AS rcp_program_id,
    native_no_program_id() AS authorization_source_id,
    output_resources.resource_arn AS output_arn,
    output_resources.resource_account_id AS output_account_id,
    output_resources.resource_type AS output_resource_type,
    routes.resource_has_policy,
    routes.same_account,
    'primary'::VARCHAR AS consumer,
    TRUE AS require_identity_allow,
    action_routes.resource_policy_mode != 'none'
        AS evaluate_resource_policy,
    (
        action_routes.resource_policy_mode = 'require_allow'
        OR (
            action_routes.resource_policy_mode = 'cross_account_allow'
            AND NOT routes.same_account
        )
    ) AS require_resource_policy_allow,
    FALSE AS require_boundary_allow
FROM resolved_routes routes
JOIN __SCHEMA__.native_principal_programs principal_programs
  ON principal_programs.principal_id = routes.principal_id
JOIN __SCHEMA__.identity_route_actions actions
  ON actions.action_id = routes.action_id
JOIN __SCHEMA__.action_routes action_routes
  ON action_routes.action = actions.action
JOIN __SCHEMA__.identity_route_resources output_resources
  ON output_resources.resource_id = routes.output_resource_id
LEFT JOIN __SCHEMA__.native_organization_programs scp
  ON scp.policy_eval_type = 'scp'
 AND scp.target_account_id = principal_programs.principal_account_id
LEFT JOIN __SCHEMA__.native_organization_programs rcp
  ON rcp.policy_eval_type = 'rcp'
 AND rcp.target_account_id = routes.evaluation_account_id;

-- Duplicate selected primary requests for principal compositions. The same native
-- decision is delivered to a separate consumer without consulting resource policy.
INSERT INTO __SCHEMA__.native_permission_requests
SELECT
    requests.principal_account_id,
    requests.principal_id,
    requests.action,
    FALSE AS dispatch_to_resource_account,
    requests.resource_id,
    requests.partition_id,
    requests.partition_resource_id,
    requests.scp_program_id,
    requests.rcp_program_id,
    requests.authorization_source_id,
    requests.output_arn,
    requests.output_account_id,
    requests.output_resource_type,
    requests.resource_has_policy,
    requests.same_account,
    'principal'::VARCHAR AS consumer,
    TRUE AS require_identity_allow,
    FALSE AS evaluate_resource_policy,
    FALSE AS require_resource_policy_allow,
    FALSE AS require_boundary_allow
FROM __SCHEMA__.native_permission_requests requests
SEMI JOIN __SCHEMA__.principal_evaluation_actions actions
  ON actions.action = requests.action
WHERE requests.consumer = 'primary';

-- The composition consumer needs legitimate self-management evidence. Only after
-- making that copy, remove same-node graph routes from both regular and broad
-- identity expansion; matching the evaluation target would lose account redirects.
DELETE FROM __SCHEMA__.native_permission_requests requests
USING __SCHEMA__.native_principal_programs principals
WHERE requests.principal_id = principals.principal_id
  AND requests.consumer = 'primary'
  AND requests.output_arn = principals.principal_arn;

-- Add requests authorized by an independent resource-policy or direct-grant source.
-- Every account-root role trust requires the caller's sts:AssumeRole identity
-- Allow. Existing exact and broad direct-grant behavior remains
-- resource-policy-only. Boundaries and resource-policy requirements are explicit
-- booleans consumed generically by Rust.
INSERT INTO __SCHEMA__.native_permission_requests
SELECT
    requests.principal_account_id,
    principals.principal_id,
    requests.action,
    action_routes.dispatch_to_resource_account,
    targets.target_id AS resource_id,
    (targets.target_id // native_resource_partition_size())::UINTEGER
        AS partition_id,
    (targets.target_id % native_resource_partition_size())::UINTEGER
        AS partition_resource_id,
    coalesce(scp.program_id, native_no_program_id())::UINTEGER
        AS scp_program_id,
    coalesce(rcp.program_id, native_no_program_id())::UINTEGER
        AS rcp_program_id,
    coalesce(sources.source_id, native_no_program_id())::UINTEGER
        AS authorization_source_id,
    requests.resource_arn AS output_arn,
    requests.resource_account_id AS output_account_id,
    requests.resource_type AS output_resource_type,
    requests.resource_has_policy,
    requests.principal_account_id IS NOT DISTINCT FROM requests.resource_account_id,
    'primary'::VARCHAR AS consumer,
    requests.resource_type = 'iam:role'
        AND requests.principal_selector_shape = 'account_root'
        AS require_identity_allow,
    TRUE AS evaluate_resource_policy,
    requests.require_policy_allow AS require_resource_policy_allow,
    requests.boundary_mode = 'require_allow' AS require_boundary_allow
FROM native_independent_permission_requests requests
JOIN __SCHEMA__.native_principal_programs principals
  ON principals.principal_arn = requests.principal_arn
 AND principals.principal_account_id
     IS NOT DISTINCT FROM requests.principal_account_id
JOIN permission_target_dimensions targets
  ON targets.arn = requests.evaluation_arn
 AND targets.resource_type = requests.resource_type
JOIN __SCHEMA__.action_routes action_routes
  ON action_routes.action = requests.action
LEFT JOIN __SCHEMA__.native_organization_programs scp
  ON scp.policy_eval_type = 'scp'
 AND scp.target_account_id = requests.principal_account_id
LEFT JOIN __SCHEMA__.native_organization_programs rcp
  ON rcp.policy_eval_type = 'rcp'
 AND rcp.target_account_id = requests.resource_account_id
LEFT JOIN native_authorization_sources sources
  ON sources.resource_id = targets.target_id
 AND sources.evaluation_type
     IS NOT DISTINCT FROM requests.source_evaluation_type
 AND sources.evaluation_scope
     IS NOT DISTINCT FROM requests.policy_resource_arn
 AND sources.statement_id
     IS NOT DISTINCT FROM requests.source_statement_id
 AND sources.condition
     IS NOT DISTINCT FROM requests.source_condition
-- A direct resource-policy grant to the owning role itself is authorization
-- evidence, not a relationship to another graph node.
WHERE requests.principal_arn != requests.resource_arn;

-- All independent candidates have now been converted into the common request table.
DROP TABLE native_independent_permission_requests;

-- Assign every request to the account conversion pass that must receive its output.
-- Cross-account service projections are copied to the resource account while the
-- principal account retains its own copy.
CREATE OR REPLACE TEMP TABLE native_dispatch_permission_requests AS
SELECT
    principal_account_id AS dispatch_account_id,
    principal_account_id,
    principal_id,
    action,
    dispatch_to_resource_account,
    resource_id,
    partition_id,
    partition_resource_id,
    scp_program_id,
    rcp_program_id,
    authorization_source_id,
    output_arn,
    output_account_id,
    output_resource_type,
    resource_has_policy,
    same_account,
    consumer,
    require_identity_allow,
    evaluate_resource_policy,
    require_resource_policy_allow,
    require_boundary_allow
FROM __SCHEMA__.native_permission_requests requests

UNION ALL

SELECT
    output_account_id AS dispatch_account_id,
    principal_account_id,
    principal_id,
    action,
    dispatch_to_resource_account,
    resource_id,
    partition_id,
    partition_resource_id,
    scp_program_id,
    rcp_program_id,
    authorization_source_id,
    output_arn,
    output_account_id,
    output_resource_type,
    resource_has_policy,
    same_account,
    consumer,
    require_identity_allow,
    evaluate_resource_policy,
    require_resource_policy_allow,
    require_boundary_allow
FROM __SCHEMA__.native_permission_requests requests
WHERE dispatch_to_resource_account
  AND output_account_id IS NOT NULL
  AND output_account_id != principal_account_id;

-- Renumber referenced principal programs densely within each dispatch account. This
-- makes the program list small and lets request rows carry array-local IDs.
CREATE OR REPLACE TEMP TABLE native_dispatch_principal_programs AS
WITH referenced_principals AS (
    SELECT DISTINCT dispatch_account_id, principal_id
    FROM native_dispatch_permission_requests
)
SELECT
    referenced.dispatch_account_id,
    referenced.principal_id,
    (row_number() OVER (
        PARTITION BY referenced.dispatch_account_id
        ORDER BY referenced.principal_id
    ) - 1)::UINTEGER AS dispatch_principal_id,
    programs.program
FROM referenced_principals referenced
JOIN __SCHEMA__.native_principal_programs programs USING (principal_id);

-- Apply the same dispatch-account-local renumbering to referenced SCP/RCP programs.
-- The unsigned sentinel is excluded because it represents “no program”.
CREATE OR REPLACE TEMP TABLE native_account_organization_programs AS
WITH referenced_programs AS (
    SELECT DISTINCT dispatch_account_id, scp_program_id AS program_id
    FROM native_dispatch_permission_requests
    WHERE scp_program_id != native_no_program_id()

    UNION

    SELECT DISTINCT dispatch_account_id, rcp_program_id
    FROM native_dispatch_permission_requests
    WHERE rcp_program_id != native_no_program_id()
)
SELECT
    referenced.dispatch_account_id,
    referenced.program_id,
    (row_number() OVER (
        PARTITION BY referenced.dispatch_account_id
        ORDER BY referenced.program_id
    ) - 1)::UINTEGER AS account_program_id,
    programs.program
FROM referenced_programs referenced
JOIN __SCHEMA__.native_organization_programs programs USING (program_id);
