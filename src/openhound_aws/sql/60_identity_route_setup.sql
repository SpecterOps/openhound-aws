-- Build compact route dimensions before bounded identity-route expansion.
CREATE OR REPLACE TABLE __SCHEMA__.identity_route_principals AS
SELECT
    dimensions.principal_id,
    dimensions.principal_arn,
    dimensions.principal_account_id
FROM permission_principal_dimensions dimensions
SEMI JOIN __SCHEMA__.identity_principal_action_routes routes
  ON routes.principal_arn = dimensions.principal_arn
 AND routes.principal_account_id
     IS NOT DISTINCT FROM dimensions.principal_account_id
ORDER BY dimensions.principal_id;

CREATE OR REPLACE TABLE __SCHEMA__.identity_route_actions AS
SELECT dimensions.action_id, dimensions.action
FROM permission_action_dimensions dimensions
SEMI JOIN __SCHEMA__.identity_principal_action_routes routes
  ON routes.action = dimensions.action
ORDER BY dimensions.action_id;

CREATE OR REPLACE TABLE __SCHEMA__.identity_route_resources AS
SELECT
    (row_number() OVER (
        ORDER BY resource_arn, resource_account_id, resource_type
    ) - 1)::UINTEGER AS resource_id,
    resource_arn,
    resource_account_id,
    resource_type
FROM (
    SELECT
        targets.output_arn AS resource_arn,
        targets.output_account_id AS resource_account_id,
        targets.output_resource_type AS resource_type
    FROM __SCHEMA__.identity_action_target_routes targets
    SEMI JOIN __SCHEMA__.identity_route_actions actions
      ON actions.action = targets.action
    WHERE targets.target_mode IS DISTINCT FROM 'account'
      AND targets.output_arn IS NOT NULL

    UNION

    SELECT
        'arn:aws:iam::' || principals.principal_account_id || ':root',
        principals.principal_account_id,
        'aws:account'::VARCHAR
    FROM __SCHEMA__.identity_route_principals principals
) resources
ORDER BY resource_id;

CREATE OR REPLACE TABLE __SCHEMA__.identity_candidate_routes (
    principal_id UINTEGER,
    action_id USMALLINT,
    evaluation_target_id UINTEGER,
    output_resource_id UINTEGER,
    dispatch_to_resource_account BOOLEAN,
    evaluation_arn VARCHAR,
    evaluation_account_id VARCHAR,
    evaluation_resource_type VARCHAR,
    output_arn VARCHAR,
    output_account_id VARCHAR,
    output_resource_type VARCHAR,
    resource_has_policy BOOLEAN,
    same_account BOOLEAN
);

CREATE OR REPLACE TABLE __SCHEMA__.identity_broad_principal_actions AS
SELECT DISTINCT
    principals.principal_id,
    actions.action_id,
    principals.principal_account_id
FROM __SCHEMA__.identity_statement_action_routes statement_routes
JOIN __SCHEMA__.identity_route_principals principals
  ON principals.principal_arn = statement_routes.principal_arn
 AND principals.principal_account_id
     IS NOT DISTINCT FROM statement_routes.principal_account_id
JOIN __SCHEMA__.identity_route_actions actions
  ON actions.action = statement_routes.action
WHERE statement_routes.selector_mode IN ('all', 'dynamic')
ORDER BY actions.action_id, principals.principal_id;

CREATE OR REPLACE TABLE __SCHEMA__.identity_broad_route_targets AS
WITH routed AS (
    SELECT DISTINCT
        actions.action_id,
        evaluation_targets.target_id AS evaluation_target_id,
        targets.dispatch_to_resource_account,
        targets.evaluation_arn,
        targets.evaluation_account_id,
        targets.evaluation_resource_type,
        CASE
            WHEN targets.target_mode = 'account'
                THEN 'arn:aws:iam::'
                    || targets.evaluation_account_id
                    || ':root'
            ELSE targets.output_arn
        END AS output_arn,
        CASE
            WHEN targets.target_mode = 'account'
                THEN targets.evaluation_account_id
            ELSE targets.output_account_id
        END AS output_account_id,
        targets.output_resource_type,
        targets.resource_has_policy,
        split_part(targets.action, ':', 1) IN ('iam', 's3')
            OR targets.account_local
            OR targets.evaluation_resource_type = 'aws:account'
            OR targets.target_mode = 'account'
            AS requires_same_principal_account
    FROM __SCHEMA__.identity_action_target_routes targets
    JOIN __SCHEMA__.identity_route_actions actions
      ON actions.action = targets.action
    JOIN permission_target_dimensions evaluation_targets
      ON evaluation_targets.arn = targets.evaluation_arn
     AND evaluation_targets.owning_account_id
         IS NOT DISTINCT FROM targets.evaluation_account_id
     AND evaluation_targets.resource_type
         = targets.evaluation_resource_type
    SEMI JOIN __SCHEMA__.identity_broad_principal_actions broad_actions
      ON broad_actions.action_id = actions.action_id
)
SELECT
    routed.action_id,
    routed.evaluation_target_id,
    output_resources.resource_id AS output_resource_id,
    routed.dispatch_to_resource_account,
    routed.evaluation_arn,
    routed.evaluation_account_id,
    routed.evaluation_resource_type,
    routed.output_arn,
    routed.output_account_id,
    routed.output_resource_type,
    routed.resource_has_policy,
    routed.requires_same_principal_account
FROM routed
JOIN __SCHEMA__.identity_route_resources output_resources
  ON output_resources.resource_arn = routed.output_arn
 AND output_resources.resource_account_id
     IS NOT DISTINCT FROM routed.output_account_id
 AND output_resources.resource_type = routed.output_resource_type
WHERE routed.output_arn IS NOT NULL
  AND (
        NOT routed.requires_same_principal_account
        OR EXISTS (
            SELECT 1
            FROM __SCHEMA__.identity_broad_principal_actions principals
            WHERE principals.action_id = routed.action_id
              AND principals.principal_account_id
                  IS NOT DISTINCT FROM routed.evaluation_account_id
        )
      )
ORDER BY
    routed.action_id,
    routed.evaluation_target_id,
    output_resources.resource_id;
