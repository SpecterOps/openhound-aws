-- Materialize before target joins so the optimizer cannot expand all principals.
CREATE OR REPLACE TEMP TABLE identity_statement_action_route_batch AS
SELECT
    routes.statement_id,
    routes.selector_id,
    routes.selector_mode,
    routes.principal_arn,
    routes.principal_account_id,
    routes.action
FROM __SCHEMA__.identity_statement_action_routes routes
JOIN identity_candidate_principals principals
  ON principals.principal_arn = routes.principal_arn
 AND principals.principal_account_id
     IS NOT DISTINCT FROM routes.principal_account_id
WHERE principals.batch_row >= ? AND principals.batch_row < ?;
