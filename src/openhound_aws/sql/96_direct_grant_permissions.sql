-- This phase returns from shared authorization keys to individual direct-grant
-- requests. It keeps only resource/identity-effective requests whose boundary,
-- SCP, and RCP path remains possible, then attaches any unresolved Allow or
-- Deny evidence required by conversion-time service evaluators.

-- This query applies the shared boundary, SCP, and RCP results to each direct path.
-- It uses resource/identity-effective direct requests and phases 70-90.
-- Each output row represents one surviving direct authorization request.
-- When evaluating access, boundary behavior remains path-specific; organization
-- control-policy decisions are shared by every authorization path for the key.
CREATE
OR REPLACE TEMP TABLE direct_ceiling_effective_requests AS
SELECT
    requests.request_id,
    requests.principal_arn,
    requests.principal_account_id,
    requests.action,
    requests.resource_arn,
    requests.resource_account_id,
    requests.resource_type,
    requests.authorization_source,
    requests.boundary_mode,
    requests.evaluation_arn,
    requests.policy_resource_arn,
    requests.resource_has_policy,
    requests.require_policy_allow,
    requests.source_evaluation_type,
    requests.source_statement_id,
    requests.source_condition,
    requests.requires_python_evaluation
FROM direct_identity_effective_requests requests
WHERE EXISTS (
    SELECT 1
    FROM rcp_effective_candidates effective
    WHERE effective.principal_arn = requests.principal_arn
      AND effective.principal_account_id
          IS NOT DISTINCT FROM requests.principal_account_id
      AND effective.action = requests.action
      AND effective.resource_arn = requests.evaluation_arn
      AND effective.resource_account_id
          IS NOT DISTINCT FROM requests.resource_account_id
      AND (
          (
              requests.boundary_mode = 'require_allow'
              AND effective.has_direct_require_allow_path
          )
          OR (
              requests.boundary_mode = 'deny_only'
              AND effective.has_direct_deny_only_path
          )
      )
);

-- This query preserves unresolved conditions required by surviving direct requests.
-- Each output row represents one evidence alternative/group per request and policy scope.
-- When evaluating access, unknown Denies are separate required scopes; unknown Allows
-- are alternatives only when no known-true Allow satisfies the same scope.
CREATE
OR REPLACE TEMP TABLE direct_grant_condition_evidence AS
WITH evidence AS (
    SELECT
        resolutions.request_id,
        resolutions.evaluation_type,
        resolutions.evaluation_scope,
        'deny:' || resolutions.statement_id AS evidence_group,
        resolutions.statement_id,
        resolutions.policy_identifier,
        resolutions.condition,
        'Deny'::VARCHAR AS effect
    FROM direct_resource_policy_resolutions resolutions
    SEMI JOIN direct_ceiling_effective_requests requests USING (request_id)
    WHERE resolutions.effect = 'Deny'
      AND resolutions.condition_result IS NULL

    UNION ALL

    SELECT
        resolutions.request_id,
        resolutions.evaluation_type,
        resolutions.evaluation_scope,
        'allow'::VARCHAR,
        resolutions.statement_id,
        resolutions.policy_identifier,
        resolutions.condition,
        'Allow'::VARCHAR
    FROM direct_resource_policy_resolutions resolutions
    JOIN direct_ceiling_effective_requests requests USING (request_id)
    WHERE requests.require_policy_allow
      AND resolutions.effect = 'Allow'
      AND resolutions.condition_result IS NULL
      AND NOT EXISTS (
          SELECT 1
          FROM direct_resource_policy_resolutions known
          WHERE known.request_id = resolutions.request_id
            AND known.effect = 'Allow'
            AND known.condition_result IS TRUE
      )

    UNION ALL

    SELECT
        requests.request_id,
        resolutions.evaluation_type,
        resolutions.evaluation_scope,
        'deny:' || resolutions.statement_id,
        resolutions.statement_id,
        resolutions.policy_identifier,
        resolutions.condition,
        'Deny'::VARCHAR
    FROM direct_identity_deny_resolutions resolutions
    JOIN direct_ceiling_effective_requests requests
      ON requests.principal_arn = resolutions.principal_arn
     AND requests.action = resolutions.action
     AND requests.evaluation_arn = resolutions.resource_arn
    WHERE resolutions.condition_result IS NULL

    UNION ALL

    SELECT
        requests.request_id,
        resolutions.evaluation_type,
        resolutions.evaluation_scope,
        'deny:' || resolutions.statement_id,
        resolutions.statement_id,
        resolutions.policy_identifier,
        resolutions.condition,
        'Deny'::VARCHAR
    FROM boundary_statement_resolutions resolutions
    JOIN direct_ceiling_effective_requests requests
      ON requests.principal_arn = resolutions.principal_arn
     AND requests.action = resolutions.action
     AND requests.evaluation_arn = resolutions.resource_arn
    WHERE resolutions.effect = 'Deny'
      AND resolutions.condition_result IS NULL

    UNION ALL

    SELECT
        requests.request_id,
        resolutions.evaluation_type,
        resolutions.evaluation_scope,
        'allow'::VARCHAR,
        resolutions.statement_id,
        resolutions.policy_identifier,
        resolutions.condition,
        'Allow'::VARCHAR
    FROM boundary_statement_resolutions resolutions
    JOIN direct_ceiling_effective_requests requests
      ON requests.principal_arn = resolutions.principal_arn
     AND requests.action = resolutions.action
     AND requests.evaluation_arn = resolutions.resource_arn
    WHERE requests.boundary_mode = 'require_allow'
      AND resolutions.effect = 'Allow'
      AND resolutions.condition_result IS NULL
      AND NOT EXISTS (
          SELECT 1
          FROM boundary_statement_resolutions known
          WHERE known.principal_arn = resolutions.principal_arn
            AND known.action = resolutions.action
            AND known.resource_arn = resolutions.resource_arn
            AND known.effect = 'Allow'
            AND known.condition_result IS TRUE
      )

    UNION ALL

    SELECT
        requests.request_id,
        resolutions.evaluation_type,
        resolutions.evaluation_scope,
        CASE
            WHEN resolutions.effect = 'Deny'
                THEN 'deny:' || resolutions.statement_id
            ELSE 'allow'
        END,
        resolutions.statement_id,
        resolutions.policy_identifier,
        resolutions.condition,
        resolutions.effect
    FROM scp_statement_resolutions resolutions
    JOIN direct_ceiling_effective_requests requests
      ON requests.principal_arn = resolutions.principal_arn
     AND requests.action = resolutions.action
     AND requests.evaluation_arn = resolutions.resource_arn
    WHERE resolutions.condition_result IS NULL
      AND (
          resolutions.effect = 'Deny'
          OR (
              resolutions.effect = 'Allow'
              AND NOT EXISTS (
                  SELECT 1
                  FROM scp_statement_resolutions known
                  WHERE known.principal_arn = resolutions.principal_arn
                    AND known.action = resolutions.action
                    AND known.resource_arn = resolutions.resource_arn
                    AND known.evaluation_scope
                        = resolutions.evaluation_scope
                    AND known.effect = 'Allow'
                    AND known.condition_result IS TRUE
              )
          )
      )

    UNION ALL

    SELECT
        requests.request_id,
        resolutions.evaluation_type,
        resolutions.evaluation_scope,
        CASE
            WHEN resolutions.effect = 'Deny'
                THEN 'deny:' || resolutions.statement_id
            ELSE 'allow'
        END,
        resolutions.statement_id,
        resolutions.policy_identifier,
        resolutions.condition,
        resolutions.effect
    FROM rcp_statement_resolutions resolutions
    JOIN direct_ceiling_effective_requests requests
      ON requests.principal_arn = resolutions.principal_arn
     AND requests.action = resolutions.action
     AND requests.evaluation_arn = resolutions.resource_arn
    WHERE resolutions.condition_result IS NULL
      AND (
          resolutions.effect = 'Deny'
          OR (
              resolutions.effect = 'Allow'
              AND NOT EXISTS (
                  SELECT 1
                  FROM rcp_statement_resolutions known
                  WHERE known.principal_arn = resolutions.principal_arn
                    AND known.action = resolutions.action
                    AND known.resource_arn = resolutions.resource_arn
                    AND known.evaluation_scope
                        = resolutions.evaluation_scope
                    AND known.effect = 'Allow'
                    AND known.condition_result IS TRUE
              )
          )
      )

    UNION ALL

    SELECT
        requests.request_id,
        requests.source_evaluation_type,
        requests.policy_resource_arn,
        'source'::VARCHAR,
        requests.source_statement_id,
        NULL::VARCHAR,
        requests.source_condition,
        'Allow'::VARCHAR
    FROM direct_ceiling_effective_requests requests
    WHERE requests.source_condition IS NOT NULL
), scope_evidence AS (
    SELECT
        request_id,
        evaluation_type,
        evaluation_scope,
        evidence_group,
        list(
            struct_pack(
                statement_id := statement_id,
                policy_identifier := policy_identifier,
                condition := condition,
                effect := effect,
                resolution := 'unknown',
                defaulted := TRUE
            ) ORDER BY statement_id
        ) AS alternatives
    FROM evidence
    GROUP BY
        request_id,
        evaluation_type,
        evaluation_scope,
        evidence_group
)
SELECT
    request_id,
    to_json(
        list(
            struct_pack(
                evaluation_type := evaluation_type,
                evaluation_scope := evaluation_scope,
                alternatives := alternatives
            ) ORDER BY evaluation_type, evaluation_scope, evidence_group
        )
    )::VARCHAR AS conditions
FROM scope_evidence
GROUP BY request_id;

-- This query materializes generic SQL-final direct grants for conversion.
-- Each output row represents one request-grain direct permission with serialized evidence.
-- These rows are used later by service-specific model evaluators and S3 candidate compaction.
CREATE
OR REPLACE TEMP TABLE direct_grant_permissions_unordered AS
SELECT
    requests.principal_arn,
    requests.principal_account_id,
    requests.action,
    requests.resource_arn,
    requests.resource_account_id,
    requests.resource_type,
    requests.authorization_source,
    requests.boundary_mode,
    coalesce(evidence.conditions, '') AS conditions,
    requests.evaluation_arn,
    requests.policy_resource_arn,
    requests.resource_has_policy,
    requests.requires_python_evaluation,
    requests.requires_python_evaluation
        OR contains(coalesce(evidence.conditions, ''), '$' || chr(123))
        AS contains_policy_variables
FROM direct_ceiling_effective_requests requests
LEFT JOIN direct_grant_condition_evidence evidence
  ON evidence.request_id = requests.request_id;

-- Keep the conversion-facing transport clustered by its primary resource lookup.
-- The separate statement gives DuckDB one blocking sort at a time and permits
-- larger-than-memory sorting without retaining the preceding joins.
CREATE
OR REPLACE TABLE __SCHEMA__.direct_grant_permissions AS
SELECT
    permissions.principal_arn,
    permissions.principal_account_id,
    permissions.action,
    permissions.resource_arn,
    permissions.resource_account_id,
    permissions.resource_type,
    permissions.authorization_source,
    permissions.boundary_mode,
    permissions.conditions,
    permissions.evaluation_arn,
    permissions.policy_resource_arn,
    permissions.resource_has_policy,
    permissions.requires_python_evaluation,
    permissions.contains_policy_variables
FROM direct_grant_permissions_unordered permissions
ORDER BY
    permissions.resource_arn,
    permissions.action,
    permissions.principal_arn,
    permissions.authorization_source;

DROP TABLE direct_grant_permissions_unordered;
DROP TABLE identity_known_true_allow_keys;
DROP TABLE identity_statement_resolutions;
DROP TABLE direct_identity_deny_resolutions;
DROP TABLE direct_identity_effective_requests;
DROP TABLE direct_resource_policy_resolutions;
DROP TABLE boundary_statement_resolutions;
DROP TABLE scp_statement_resolutions;
DROP TABLE rcp_statement_resolutions;
DROP TABLE rcp_effective_candidates;
DROP TABLE direct_ceiling_effective_requests;
DROP TABLE direct_grant_condition_evidence;
