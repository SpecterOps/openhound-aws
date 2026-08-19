-- Expand identity routes for one bounded target shard.
INSERT INTO __SCHEMA__.identity_candidate_routes
WITH selector_target_ids AS (
    SELECT
        maps.selector_id,
        unnest(maps.target_ids) AS target_id
    FROM __SCHEMA__.identity_selector_target_maps maps
    WHERE maps.target_shard_id = ?
), regular_routes AS (
    SELECT
        principals.principal_id,
        principals.principal_account_id,
        actions.action_id,
        evaluation_targets.target_id AS evaluation_target_id,
        targets.dispatch_to_resource_account,
        targets.evaluation_arn,
        targets.evaluation_account_id,
        targets.evaluation_resource_type,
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
    FROM __SCHEMA__.identity_statement_action_routes statement_routes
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
    WHERE evaluation_targets.target_id >= ?
      AND evaluation_targets.target_id < ?
      AND broad_actions.principal_id IS NULL
      AND (
            statement_routes.selector_mode IN ('all', 'dynamic')
            OR statement_routes.selector_mode = 'include'
               AND selector_targets.target_id IS NOT NULL
            OR statement_routes.selector_mode = 'exclude'
               AND selector_targets.target_id IS NULL
          )
      AND (
            split_part(targets.action, ':', 1) != 'iam'
            OR principals.principal_account_id
                = targets.evaluation_account_id
          )
      AND (
            NOT targets.account_local
            OR principals.principal_account_id
                = targets.evaluation_account_id
          )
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
      AND (
            split_part(targets.action, ':', 1) != 's3'
            OR principals.principal_account_id
                = targets.evaluation_account_id
          )
), cross_account_s3_routes AS (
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
    JOIN __SCHEMA__.identity_statement_action_routes statement_routes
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
    routes.output_account_id IS NULL
        OR routes.principal_account_id = routes.output_account_id
        AS same_account
FROM routes
JOIN __SCHEMA__.identity_route_resources output_resources
  ON output_resources.resource_arn = routes.output_arn
 AND output_resources.resource_account_id
     IS NOT DISTINCT FROM routes.output_account_id
 AND output_resources.resource_type = routes.output_resource_type
WHERE routes.output_arn IS NOT NULL
ORDER BY
    routes.output_arn,
    routes.principal_id,
    routes.action_id,
    routes.evaluation_target_id;
