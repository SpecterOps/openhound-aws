-- Build conversion-facing lookup tables from collected and evaluated data.

-- Purpose: Resolve collected instance profiles to their attached IAM roles.
-- Inputs: Role instance_profile_list JSON.
-- Output grain: One distinct account/profile/role relation.
-- Consumers: EC2 instance conversion.
CREATE
OR REPLACE TABLE __SCHEMA__.instance_profile_roles AS
SELECT DISTINCT roles.account_id,
                json_extract_string(profiles.value, '$.Arn') AS instance_profile_arn,
                roles.arn AS role_arn
FROM __SCHEMA__.roles roles
CROSS JOIN json_each(coalesce(roles.instance_profile_list, '[]'::JSON)) profiles
WHERE json_extract_string(profiles.value, '$.Arn') IS NOT NULL;

-- Purpose: Identify managed policies referenced by attachments or boundaries.
-- Inputs: policy_attachments and permission_boundaries.
-- Output grain: One distinct used policy ARN.
-- Consumers: Managed-policy model conversion.
CREATE
OR REPLACE TABLE __SCHEMA__.used_policies AS
SELECT policy_arn
FROM __SCHEMA__.policy_attachments
WHERE policy_arn IS NOT NULL
UNION
SELECT boundary_policy_arn
FROM __SCHEMA__.permission_boundaries
WHERE boundary_policy_arn IS NOT NULL;

-- Purpose: Normalize effective permissions to their graph-facing resource targets.
-- Inputs: Final permissions, target rules, synthetic targets, and unresolved evidence.
-- Output grain: One principal/action/normalized-resource permission with condition metadata,
-- ordered by resource ARN for conversion-time point lookups.
-- Authorization: This is a permission lookup, not a graph edge; resource policies may remain deferred.
-- Consumers: Generic resource evaluators and principal-wide composite evaluators.
CREATE
OR REPLACE TABLE __SCHEMA__.principal_permission_edges_unordered AS
WITH normalized_permissions AS (
    SELECT DISTINCT
        permissions.principal_arn,
        permissions.principal_account_id,
        permissions.action,
        CASE
            WHEN target_rules.target_mode = 'account'
                THEN 'arn:aws:iam::' || permissions.principal_account_id || ':root'
            WHEN target_rules.target_mode = 'parent'
                 AND evaluation_targets.output_arn IS NOT NULL
                THEN evaluation_targets.output_arn
            ELSE permissions.resource_arn
        END AS resource_arn,
        CASE
            WHEN target_rules.target_mode = 'account'
                THEN permissions.principal_account_id
            ELSE permissions.resource_account_id
        END AS resource_account_id,
        CASE
            WHEN target_rules.target_mode = 'account' THEN 'aws:account'
            WHEN target_rules.target_mode = 'parent'
                 AND evaluation_targets.output_resource_type IS NOT NULL
                THEN evaluation_targets.output_resource_type
            ELSE permissions.resource_type
        END AS resource_type,
        permissions.resource_has_policy
    FROM __SCHEMA__.final_permission_triples permissions
    LEFT JOIN __SCHEMA__.action_target_rules target_rules
        ON target_rules.action = permissions.action
    LEFT JOIN evaluation_policy_resources evaluation_targets
        ON evaluation_targets.arn = permissions.resource_arn
       AND evaluation_targets.evaluation_action = permissions.action
    WHERE permissions.action != 'sts:AssumeRole'
       OR permissions.principal_arn != permissions.resource_arn
    -- Preserve selector proof for composites in addition to the account edge.
    UNION
    SELECT DISTINCT
        permissions.principal_arn,
        permissions.principal_account_id,
        permissions.action,
        permissions.resource_arn,
        permissions.resource_account_id,
        permissions.resource_type,
        permissions.resource_has_policy
    FROM __SCHEMA__.final_permission_triples permissions
    JOIN evaluation_policy_resources targets
      ON targets.arn = permissions.resource_arn
     AND targets.preserve_action = permissions.action
), permission_rows AS (
    SELECT principal_arn,
           principal_account_id,
           action,
           resource_arn,
           resource_account_id,
           resource_type,
           bool_or(resource_has_policy) AS resource_has_policy
    FROM normalized_permissions
    GROUP BY principal_arn,
             principal_account_id,
             action,
             resource_arn,
             resource_account_id,
             resource_type
),
normalized_evidence AS (
    SELECT DISTINCT
        evidence.principal_arn,
        evidence.action,
        CASE
            WHEN target_rules.target_mode = 'account'
                THEN 'arn:aws:iam::' || permissions.principal_account_id || ':root'
            WHEN target_rules.target_mode = 'parent'
                 AND evaluation_targets.output_arn IS NOT NULL
                THEN evaluation_targets.output_arn
            ELSE evidence.resource_arn
        END AS resource_arn,
        evidence.evaluation_type,
        evidence.evaluation_scope,
        evidence.statement_id,
        evidence.policy_identifier,
        evidence.condition,
        evidence.resolution,
        evidence.defaulted
    FROM __SCHEMA__.final_permission_condition_evidence evidence
    JOIN __SCHEMA__.final_permission_triples permissions
        ON permissions.principal_arn = evidence.principal_arn
       AND permissions.action = evidence.action
       AND permissions.resource_arn = evidence.resource_arn
    LEFT JOIN __SCHEMA__.action_target_rules target_rules
        ON target_rules.action = evidence.action
    LEFT JOIN evaluation_policy_resources evaluation_targets
        ON evaluation_targets.arn = evidence.resource_arn
       AND evaluation_targets.evaluation_action = evidence.action
    -- Attach the same unresolved evidence to the preserved wildcard proof.
    UNION
    SELECT DISTINCT
        evidence.principal_arn,
        evidence.action,
        evidence.resource_arn,
        evidence.evaluation_type,
        evidence.evaluation_scope,
        evidence.statement_id,
        evidence.policy_identifier,
        evidence.condition,
        evidence.resolution,
        evidence.defaulted
    FROM __SCHEMA__.final_permission_condition_evidence evidence
    JOIN evaluation_policy_resources targets
      ON targets.arn = evidence.resource_arn
     AND targets.preserve_action = evidence.action
),
scope_evidence AS (
    SELECT
        principal_arn,
        action,
        resource_arn,
        evaluation_type,
        evaluation_scope,
        list(
            struct_pack(
                statement_id := statement_id,
                policy_identifier := policy_identifier,
                condition := condition,
                resolution := resolution,
                defaulted := defaulted
            ) ORDER BY statement_id
        ) AS alternatives
    FROM normalized_evidence
    GROUP BY
        principal_arn,
        action,
        resource_arn,
        evaluation_type,
        evaluation_scope
),
condition_metadata AS (
    SELECT
        principal_arn,
        action,
        resource_arn,
        to_json(
            list(
                struct_pack(
                    evaluation_type := evaluation_type,
                    evaluation_scope := evaluation_scope,
                    alternatives := alternatives
                ) ORDER BY evaluation_type, evaluation_scope
            )
        )::VARCHAR AS conditions
    FROM scope_evidence
    GROUP BY principal_arn, action, resource_arn
)
SELECT
    permissions.principal_arn,
    permissions.principal_account_id,
    permissions.action,
    permissions.resource_arn,
    permissions.resource_account_id,
    permissions.resource_type,
    permissions.resource_has_policy,
    coalesce(metadata.conditions, '') AS conditions
FROM permission_rows permissions
LEFT JOIN condition_metadata metadata
    ON metadata.principal_arn = permissions.principal_arn
   AND metadata.action = permissions.action
   AND metadata.resource_arn = permissions.resource_arn;

-- Keep the large sort separate from the aggregation/evidence query above so
-- DuckDB can complete and spill each blocking workload independently.
CREATE
OR REPLACE TABLE __SCHEMA__.principal_permission_edges AS
SELECT
    permissions.principal_arn,
    permissions.principal_account_id,
    permissions.action,
    permissions.resource_arn,
    permissions.resource_account_id,
    permissions.resource_type,
    permissions.resource_has_policy,
    permissions.conditions
FROM __SCHEMA__.principal_permission_edges_unordered permissions
ORDER BY
    permissions.resource_arn,
    permissions.action,
    permissions.principal_arn;

DROP TABLE __SCHEMA__.principal_permission_edges_unordered;

-- Purpose: Retain only permissions used by principal-owned evaluators.
-- Inputs: principal_permission_edges and principal_evaluation_actions.
-- Output grain: One selected permission row, ordered by principal.
-- Authorization: No new decision occurs; this is a fixed action subset.
-- Consumers: User/role principal evaluation; ordering keeps each principal's rows grouped.
CREATE
OR REPLACE TABLE __SCHEMA__.principal_evaluation_permissions AS
SELECT
    permissions.principal_arn,
    permissions.principal_account_id,
    permissions.action,
    permissions.resource_arn,
    permissions.resource_account_id,
    permissions.resource_type,
    permissions.resource_has_policy,
    permissions.conditions
FROM __SCHEMA__.principal_permission_edges permissions
SEMI JOIN __SCHEMA__.principal_evaluation_actions actions
  ON actions.action = permissions.action
ORDER BY
    permissions.principal_arn,
    permissions.resource_type,
    permissions.resource_arn,
    permissions.action;
