-- This file mirrors the ordered transformations in notebooks/lookup.py.

CREATE OR REPLACE TABLE __SCHEMA__.final_permission_triples AS
        SELECT
            principal_arn,
            principal_account_id,
            action,
            resource_arn,
            resource_account_id,
            resource_type
        FROM rcp_effective_candidates;

CREATE OR REPLACE TABLE __SCHEMA__.final_permission_condition_evidence AS
        WITH resolutions AS (
            SELECT * FROM identity_statement_resolutions
            UNION ALL
            SELECT * FROM boundary_statement_resolutions
            UNION ALL
            SELECT * FROM scp_statement_resolutions
            UNION ALL
            SELECT * FROM rcp_statement_resolutions
        ), evidence AS (
            SELECT
                unresolved.principal_arn,
                unresolved.action,
                unresolved.resource_arn,
                unresolved.evaluation_type,
                unresolved.evaluation_scope,
                unresolved.statement_id,
                unresolved.policy_identifier,
                unresolved.condition,
                'unknown'::VARCHAR AS resolution,
                TRUE AS defaulted
            FROM resolutions unresolved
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
        )
        SELECT DISTINCT evidence.*
        FROM evidence
        SEMI JOIN __SCHEMA__.final_permission_triples permissions
          ON permissions.principal_arn = evidence.principal_arn
         AND permissions.action = evidence.action
         AND permissions.resource_arn = evidence.resource_arn;

CREATE OR REPLACE TABLE __SCHEMA__.final_permission_condition_metadata AS
        WITH scope_evidence AS (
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
            FROM __SCHEMA__.final_permission_condition_evidence
            GROUP BY
                principal_arn,
                action,
                resource_arn,
                evaluation_type,
                evaluation_scope
        )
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
        GROUP BY principal_arn, action, resource_arn;
