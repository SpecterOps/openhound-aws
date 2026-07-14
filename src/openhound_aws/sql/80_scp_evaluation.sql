-- This file mirrors the ordered transformations in notebooks/lookup.py.

CREATE OR REPLACE TEMP VIEW scp_candidate_statements AS
        SELECT
            candidates.*,
            candidates.action AS candidate_action,
            candidates.resource_arn AS candidate_resource_arn,
            statements.policy_eval_type AS constraint_type,
            statements.statement_id AS constraint_statement_id,
            statements.policy_id AS constraint_policy_identifier,
            statements.attachment_target_id AS constraint_level_id,
            statements.effect AS constraint_effect,
            statements.condition AS constraint_condition,
            statements.has_action,
            statements.has_not_action,
            statements.has_resource,
            statements.has_not_resource
        FROM boundary_effective_candidates candidates
        JOIN __SCHEMA__.organization_policy_statements statements
          ON statements.target_account_id = candidates.principal_account_id
         AND statements.policy_eval_type = 'scp';

CREATE OR REPLACE TEMP TABLE scp_statement_matches AS
        SELECT *
        FROM match_policy_statements(
            'scp_candidate_statements',
            'organization_action_patterns',
            'organization_not_action_patterns',
            'organization_resource_patterns',
            'organization_not_resource_patterns'
        );

CREATE OR REPLACE TEMP VIEW scp_policy_statement_matches AS
        SELECT
            principal_arn,
            principal_account_id,
            action,
            resource_arn,
            resource_account_id,
            resource_type,
            constraint_type AS evaluation_type,
            constraint_level_id AS evaluation_scope,
            constraint_statement_id AS statement_id,
            constraint_policy_identifier AS policy_identifier,
            constraint_effect AS effect,
            constraint_condition AS condition
        FROM scp_statement_matches;

CREATE OR REPLACE TEMP TABLE scp_statement_resolutions AS
        SELECT *
        FROM evaluate_policy_statement_conditions(
            'scp_policy_statement_matches'
        );

CREATE OR REPLACE TEMP TABLE scp_effective_candidates AS
        WITH required_scopes AS (
            SELECT
                target_account_id,
                count(DISTINCT attachment_target_id) AS required_scope_count
            FROM __SCHEMA__.effective_organization_policy_accounts
            WHERE policy_eval_type = 'scp'
              AND policy_document IS NOT NULL
            GROUP BY target_account_id
        ), scope_decisions AS (
            SELECT
                principal_arn,
                action,
                resource_arn,
                evaluation_scope,
                bool_or(
                    effect = 'Allow'
                    AND condition_result IS NOT FALSE
                ) AS has_allow,
                bool_or(
                    effect = 'Deny'
                    AND condition_result IS TRUE
                ) AS has_deny
            FROM scp_statement_resolutions
            GROUP BY principal_arn, action, resource_arn, evaluation_scope
        ), candidate_decisions AS (
            SELECT
                principal_arn,
                action,
                resource_arn,
                count(*) FILTER (WHERE has_allow) AS allowed_scope_count,
                bool_or(has_deny) AS has_deny
            FROM scope_decisions
            GROUP BY principal_arn, action, resource_arn
        )
        SELECT candidates.*
        FROM boundary_effective_candidates candidates
        LEFT JOIN required_scopes scopes
          ON scopes.target_account_id = candidates.principal_account_id
        LEFT JOIN candidate_decisions decisions
          ON decisions.principal_arn = candidates.principal_arn
         AND decisions.action = candidates.action
         AND decisions.resource_arn = candidates.resource_arn
        WHERE coalesce(scopes.required_scope_count, 0) = 0
           OR (
               coalesce(decisions.allowed_scope_count, 0) = scopes.required_scope_count
               AND NOT coalesce(decisions.has_deny, FALSE)
           );
