-- Expand identity routes for one bounded principal and target shard.
INSERT INTO __SCHEMA__.identity_candidate_routes
-- Build the principal/action/resource combinations that may require native IAM
-- evaluation for one bounded shard of collected targets. This query only selects
-- candidates and resolves their graph destinations; Rust later decides whether each
-- candidate is authorized, including conditions and explicit Denies.
--
-- transforms.materialize_identity_candidate_routes executes this file once per
-- target shard. Parameters, in order, are:
--   1. selector-map shard ID;
--   2-3. inclusive target start ID and exclusive target end ID for regular routes;
--   4-5. the same target range for cross-account S3 routes.
WITH selector_target_ids AS (
    -- Static Resource/NotResource patterns were matched against this shard once in
    -- 60_identity_selector_target_map_batch.sql. Unnest only this shard's compact
    -- lists instead of repeatedly matching every selector against every resource.
    SELECT
        maps.selector_id,
        unnest(maps.target_ids) AS target_id
    FROM __SCHEMA__.identity_selector_target_maps maps
    WHERE maps.target_shard_id = ?
), regular_routes AS (
    -- Expand ordinary identity-policy action routes to compatible collected targets.
    -- Integer IDs keep this large intermediate relation compact; ARNs and resource
    -- types are retained because they form the native request and final graph route.
    SELECT
        principals.principal_id,
        principals.principal_account_id,
        actions.action_id,
        evaluation_targets.target_id AS evaluation_target_id,
        targets.dispatch_to_resource_account,
        targets.evaluation_arn,
        targets.evaluation_account_id,
        targets.evaluation_resource_type,
        -- The evaluation target is the resource whose policy context Rust evaluates.
        -- The output target is the graph endpoint. Account-targeted definitions emit
        -- to the principal's account node, so their output ARN is synthesized here.
        CASE
            WHEN targets.target_mode = 'account'
                THEN 'arn:aws:iam::'
                    || principals.principal_account_id
                    || ':root'
            ELSE targets.output_arn
        END AS output_arn,
        CASE
            WHEN targets.target_mode = 'account'
                THEN principals.principal_account_id
            ELSE targets.output_account_id
        END AS output_account_id,
        targets.output_resource_type,
        targets.resource_has_policy
    FROM identity_statement_action_route_batch statement_routes
    JOIN __SCHEMA__.identity_route_principals principals
      ON principals.principal_arn = statement_routes.principal_arn
     AND principals.principal_account_id
         IS NOT DISTINCT FROM statement_routes.principal_account_id
    JOIN __SCHEMA__.identity_route_actions actions
      ON actions.action = statement_routes.action
    LEFT JOIN __SCHEMA__.identity_broad_principal_actions broad_actions
      ON broad_actions.principal_id = principals.principal_id
     AND broad_actions.action_id = actions.action_id
    JOIN __SCHEMA__.identity_action_target_routes targets
      ON targets.action = actions.action
    JOIN permission_target_dimensions evaluation_targets
      ON evaluation_targets.arn = targets.evaluation_arn
     AND evaluation_targets.owning_account_id
         IS NOT DISTINCT FROM targets.evaluation_account_id
     AND evaluation_targets.resource_type
         = targets.evaluation_resource_type
    LEFT JOIN selector_target_ids selector_targets
      ON selector_targets.selector_id = statement_routes.selector_id
     AND selector_targets.target_id = evaluation_targets.target_id
    -- Restrict every execution to its target-ID shard. This bounds both memory use
    -- and the number of selector/target combinations considered by DuckDB at once.
    WHERE evaluation_targets.target_id >= ?
      AND evaluation_targets.target_id < ?
      -- Resource '*' and dynamic-variable actions use the compact broad-route path
      -- assembled by 60_identity_route_setup.sql and expanded in phase 61. If any
      -- broad statement exists for this principal/action, that path also covers its
      -- narrower statements, avoiding a duplicate Cartesian expansion here.
      AND broad_actions.principal_id IS NULL
      -- 'all' and 'dynamic' are documented for completeness but reach this branch
      -- only when the principal/action has not been assigned to the broad path.
      -- Static include/exclude selectors use the precomputed shard membership above.
      AND (
            statement_routes.selector_mode IN ('all', 'dynamic')
            OR statement_routes.selector_mode = 'include'
               AND selector_targets.target_id IS NOT NULL
            OR statement_routes.selector_mode = 'exclude'
               AND selector_targets.target_id IS NULL
          )
      -- IAM actions are evaluated only within the principal's account. Cross-account
      -- role trust is represented through resource-policy evaluation, not by making
      -- an identity-policy IAM action target an arbitrary external account.
      AND (
            split_part(targets.action, ':', 1) != 'iam'
            OR principals.principal_account_id
                = targets.evaluation_account_id
          )
      -- Definitions marked account_local cannot produce cross-account candidates.
      AND (
            NOT targets.account_local
            OR principals.principal_account_id
                = targets.evaluation_account_id
          )
      -- Account-node and explicit account-target routes always belong to the
      -- principal's account; they cannot be redirected to another account node.
      AND (
            targets.evaluation_resource_type != 'aws:account'
            OR principals.principal_account_id
                = targets.evaluation_account_id
          )
      AND (
            targets.target_mode IS DISTINCT FROM 'account'
            OR principals.principal_account_id
                = targets.evaluation_account_id
          )
      -- Ordinary S3 identity routes remain same-account. Cross-account S3 candidates
      -- must also be reachable through the bounded resource-policy-aware path below.
      AND (
            split_part(targets.action, ':', 1) != 's3'
            OR principals.principal_account_id
                = targets.evaluation_account_id
          )
), cross_account_s3_routes AS (
    -- Reintroduce only cross-account S3 targets selected by the earlier exact-
    -- principal bucket-policy analysis. The identity statement must still cover the
    -- action and resource; Rust later evaluates the full identity/resource programs.
    SELECT
        principals.principal_id,
        principals.principal_account_id,
        actions.action_id,
        evaluation_targets.target_id AS evaluation_target_id,
        targets.dispatch_to_resource_account,
        targets.evaluation_arn,
        targets.evaluation_account_id,
        targets.evaluation_resource_type,
        targets.output_arn,
        targets.output_account_id,
        targets.output_resource_type,
        targets.resource_has_policy
    FROM __SCHEMA__.identity_cross_account_s3_routes cross_account
    JOIN identity_statement_action_route_batch statement_routes
      ON statement_routes.principal_arn
         = cross_account.principal_arn
     AND statement_routes.principal_account_id
         IS NOT DISTINCT FROM cross_account.principal_account_id
     AND statement_routes.action = cross_account.action
    JOIN __SCHEMA__.identity_route_principals principals
      ON principals.principal_arn = cross_account.principal_arn
     AND principals.principal_account_id
         IS NOT DISTINCT FROM cross_account.principal_account_id
    JOIN __SCHEMA__.identity_route_actions actions
      ON actions.action = cross_account.action
    JOIN __SCHEMA__.identity_action_target_routes targets
      ON targets.action = cross_account.action
     AND targets.evaluation_arn = cross_account.evaluation_arn
    JOIN permission_target_dimensions evaluation_targets
      ON evaluation_targets.arn = targets.evaluation_arn
     AND evaluation_targets.owning_account_id
         IS NOT DISTINCT FROM targets.evaluation_account_id
     AND evaluation_targets.resource_type
         = targets.evaluation_resource_type
    LEFT JOIN selector_target_ids selector_targets
      ON selector_targets.selector_id = statement_routes.selector_id
     AND selector_targets.target_id = evaluation_targets.target_id
    -- Use the same bounded target shard and selector semantics as regular routes.
    WHERE evaluation_targets.target_id >= ?
      AND evaluation_targets.target_id < ?
      AND (
            statement_routes.selector_mode IN ('all', 'dynamic')
            OR statement_routes.selector_mode = 'include'
               AND selector_targets.target_id IS NOT NULL
            OR statement_routes.selector_mode = 'exclude'
               AND selector_targets.target_id IS NULL
          )
), routes AS (
    -- Both branches now share the same evaluation-target/output-target contract and
    -- can be finalized together. UNION ALL avoids an unnecessary intermediate
    -- deduplication; the final SELECT removes duplicates after output ID resolution.
    SELECT
        principal_id,
        principal_account_id,
        action_id,
        evaluation_target_id,
        dispatch_to_resource_account,
        evaluation_arn,
        evaluation_account_id,
        evaluation_resource_type,
        output_arn,
        output_account_id,
        output_resource_type,
        resource_has_policy
    FROM regular_routes
    UNION ALL
    SELECT
        principal_id,
        principal_account_id,
        action_id,
        evaluation_target_id,
        dispatch_to_resource_account,
        evaluation_arn,
        evaluation_account_id,
        evaluation_resource_type,
        output_arn,
        output_account_id,
        output_resource_type,
        resource_has_policy
    FROM cross_account_s3_routes
)
-- Resolve the graph endpoint to its compact ID and persist one candidate route.
-- DISTINCT collapses routes discovered through multiple matching Allow statements;
-- native evaluation receives the principal's complete policy program separately.
SELECT DISTINCT
    routes.principal_id,
    routes.action_id,
    routes.evaluation_target_id,
    output_resources.resource_id AS output_resource_id,
    routes.dispatch_to_resource_account,
    routes.evaluation_arn,
    routes.evaluation_account_id,
    routes.evaluation_resource_type,
    routes.output_arn,
    routes.output_account_id,
    routes.output_resource_type,
    routes.resource_has_policy,
    -- Policy combination rules depend on whether the principal and graph target are
    -- in the same account. A NULL output account represents an unowned/global target
    -- and is treated as same-account for this routing flag.
    routes.output_account_id IS NULL
        OR routes.principal_account_id = routes.output_account_id
        AS same_account
FROM routes
-- Keep repeated ARN/type strings out of downstream request tables by resolving the
-- final graph endpoint to the resource dimension created during route setup.
JOIN __SCHEMA__.identity_route_resources output_resources
  ON output_resources.resource_arn = routes.output_arn
 AND output_resources.resource_account_id
     IS NOT DISTINCT FROM routes.output_account_id
 AND output_resources.resource_type = routes.output_resource_type
WHERE routes.output_arn IS NOT NULL
-- Cluster inserted rows by graph endpoint, principal, action, and evaluation target.
-- This gives later request construction deterministic, locality-friendly input.
ORDER BY
    routes.output_arn,
    routes.principal_id,
    routes.action_id,
    routes.evaluation_target_id;
