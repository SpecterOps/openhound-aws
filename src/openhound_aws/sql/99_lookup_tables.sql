CREATE
OR REPLACE TABLE __SCHEMA__.instance_profile_roles AS
SELECT DISTINCT roles.account_id,
                json_extract_string(profiles.value, '$.Arn') AS instance_profile_arn,
                roles.arn AS role_arn
FROM __SCHEMA__.roles roles
CROSS JOIN json_each(coalesce(roles.instance_profile_list, '[]'::JSON)) profiles
WHERE json_extract_string(profiles.value, '$.Arn') IS NOT NULL;

CREATE
OR REPLACE TABLE __SCHEMA__.principal_managed_policy_attachments AS
WITH memberships AS (
    SELECT users.arn AS user_arn,
           groups.arn AS group_arn
    FROM __SCHEMA__.users users,
         json_each(coalesce(users.group_list, '[]'::JSON)) membership
         JOIN __SCHEMA__.groups groups
           ON groups.account_id = users.account_id
          AND groups.group_name = json_extract_string(membership.value, '$')
)
SELECT DISTINCT attachments.entity_arn AS principal_arn,
                attachments.policy_arn
FROM __SCHEMA__.policy_attachments attachments
WHERE attachments.entity_type IN ('User', 'Role')
  AND split_part(attachments.policy_arn, ':', 5) != 'aws'
UNION
SELECT DISTINCT memberships.user_arn,
                attachments.policy_arn
FROM memberships
JOIN __SCHEMA__.policy_attachments attachments
  ON attachments.entity_type = 'Group'
 AND attachments.entity_arn = memberships.group_arn
WHERE split_part(attachments.policy_arn, ':', 5) != 'aws';

CREATE
OR REPLACE TABLE __SCHEMA__.role_trust_statements AS
SELECT statements.policy_resource_arn AS arn,
       roles.role_name,
       statements.effect,
       'sts:AssumeRole' AS action,
       statements.condition,
       statements.principal_json AS principal
FROM __SCHEMA__.resource_policy_statements statements
JOIN __SCHEMA__.roles roles
  ON roles.arn = statements.policy_resource_arn
WHERE statements.policy_eval_type = 'role_trust'
  AND (
      (
          statements.has_action
          AND EXISTS (
              SELECT 1
              FROM __SCHEMA__.resource_policy_action_patterns patterns
              WHERE patterns.statement_id = statements.statement_id
                AND (
                    patterns.action_pattern = '*'
                    OR lower('sts:AssumeRole') GLOB lower(patterns.action_pattern)
                )
          )
      )
      OR (
          statements.has_not_action
          AND NOT EXISTS (
              SELECT 1
              FROM __SCHEMA__.resource_policy_not_action_patterns patterns
              WHERE patterns.statement_id = statements.statement_id
                AND (
                    patterns.not_action_pattern = '*'
                    OR lower('sts:AssumeRole') GLOB lower(patterns.not_action_pattern)
                )
          )
      )
  );

CREATE
OR REPLACE TABLE __SCHEMA__.used_policies AS
SELECT policy_arn
FROM __SCHEMA__.policy_attachments
WHERE policy_arn IS NOT NULL
UNION
SELECT boundary_policy_arn
FROM __SCHEMA__.permission_boundaries
WHERE boundary_policy_arn IS NOT NULL;

CREATE
OR REPLACE TABLE __SCHEMA__.pretrust_assume_role_edges AS
WITH permissions AS (
    SELECT DISTINCT rcp.*
    FROM rcp_effective_candidates rcp
    JOIN boundary_effective_candidates identity
      USING (
          principal_arn,
          principal_account_id,
          action,
          resource_arn,
          resource_account_id,
          resource_type
      )
    SEMI JOIN __SCHEMA__.final_permission_triples updates
      ON updates.principal_arn = rcp.principal_arn
     AND updates.action = 'iam:UpdateAssumeRolePolicy'
     AND updates.resource_arn = rcp.resource_arn
    WHERE rcp.action = 'sts:AssumeRole'
      AND rcp.principal_arn != rcp.resource_arn
), resolutions AS (
    SELECT * FROM identity_statement_resolutions
    UNION ALL
    SELECT * FROM boundary_statement_resolutions
    UNION ALL
    SELECT * FROM scp_statement_resolutions
    UNION ALL
    SELECT * FROM rcp_statement_resolutions
), evidence AS (
    SELECT unresolved.principal_arn,
           unresolved.resource_arn,
           unresolved.evaluation_type,
           unresolved.evaluation_scope,
           unresolved.statement_id,
           unresolved.policy_identifier,
           unresolved.condition,
           'unknown'::VARCHAR AS resolution,
           TRUE AS defaulted
    FROM resolutions unresolved
    SEMI JOIN permissions
      ON permissions.principal_arn = unresolved.principal_arn
     AND permissions.action = unresolved.action
     AND permissions.resource_arn = unresolved.resource_arn
    WHERE unresolved.effect = 'Allow'
      AND unresolved.condition_result IS NULL
      AND NOT EXISTS (
          SELECT 1
          FROM resolutions resolved
          WHERE resolved.principal_arn = unresolved.principal_arn
            AND resolved.action = unresolved.action
            AND resolved.resource_arn = unresolved.resource_arn
            AND resolved.evaluation_type = unresolved.evaluation_type
            AND resolved.evaluation_scope IS NOT DISTINCT FROM unresolved.evaluation_scope
            AND resolved.effect = 'Allow'
            AND resolved.condition_result IS TRUE
      )
), scope_evidence AS (
    SELECT principal_arn,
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
    FROM evidence
    GROUP BY principal_arn,
             resource_arn,
             evaluation_type,
             evaluation_scope
), condition_metadata AS (
    SELECT principal_arn,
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
    GROUP BY principal_arn, resource_arn
)
SELECT permissions.principal_arn,
       permissions.resource_arn AS role_arn,
       coalesce(metadata.conditions, '') AS conditions
FROM permissions
LEFT JOIN condition_metadata metadata
  ON metadata.principal_arn = permissions.principal_arn
 AND metadata.resource_arn = permissions.resource_arn;

CREATE
OR REPLACE TABLE __SCHEMA__.principal_permission_edges AS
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
        END AS resource_type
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
        permissions.resource_type
    FROM __SCHEMA__.final_permission_triples permissions
    JOIN evaluation_policy_resources targets
      ON targets.arn = permissions.resource_arn
     AND targets.preserve_action = permissions.action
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
    coalesce(metadata.conditions, '') AS conditions
FROM normalized_permissions permissions
LEFT JOIN condition_metadata metadata
    ON metadata.principal_arn = permissions.principal_arn
   AND metadata.action = permissions.action
   AND metadata.resource_arn = permissions.resource_arn;
