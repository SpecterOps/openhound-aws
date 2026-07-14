-- This file mirrors the ordered transformations in notebooks/lookup.py.

CREATE OR REPLACE TEMP VIEW boundary_candidate_statements AS
        SELECT
            candidates.*,
            candidates.action AS candidate_action,
            candidates.resource_arn AS candidate_resource_arn,
            'permissions_boundary' AS constraint_type,
            statements.statement_id AS constraint_statement_id,
            statements.policy_identifier AS constraint_policy_identifier,
            NULL::VARCHAR AS constraint_level_id,
            statements.effect AS constraint_effect,
            statements.condition AS constraint_condition,
            statements.has_action,
            statements.has_not_action,
            statements.has_resource,
            statements.has_not_resource
        FROM identity_effective_candidates candidates
        JOIN __SCHEMA__.permission_boundary_statements statements
          ON statements.principal_arn = candidates.principal_arn;

CREATE OR REPLACE TEMP TABLE boundary_statement_matches AS
        SELECT *
        FROM match_policy_statements(
            'boundary_candidate_statements',
            'boundary_action_patterns',
            'boundary_not_action_patterns',
            'boundary_resource_patterns',
            'boundary_not_resource_patterns'
        );

CREATE OR REPLACE TEMP VIEW boundary_policy_statement_matches AS
        SELECT
            principal_arn,
            principal_account_id,
            action,
            resource_arn,
            resource_account_id,
            resource_type,
            constraint_type AS evaluation_type,
            constraint_policy_identifier AS evaluation_scope,
            constraint_statement_id AS statement_id,
            constraint_policy_identifier AS policy_identifier,
            constraint_effect AS effect,
            constraint_condition AS condition
        FROM boundary_statement_matches;

CREATE OR REPLACE TEMP TABLE boundary_statement_resolutions AS
        SELECT *
        FROM evaluate_policy_statement_conditions(
            'boundary_policy_statement_matches'
        );

CREATE OR REPLACE TEMP TABLE boundary_effective_candidates AS
        WITH known_boundary_principals AS (
            SELECT DISTINCT principal_arn
            FROM __SCHEMA__.permission_boundary_policies
            WHERE policy_document IS NOT NULL
        ), boundary_decisions AS (
            SELECT
                principal_arn,
                action,
                resource_arn,
                bool_or(
                    effect = 'Allow'
                    AND condition_result IS NOT FALSE
                ) AS has_allow,
                bool_or(
                    effect = 'Deny'
                    AND condition_result IS TRUE
                ) AS has_deny
            FROM boundary_statement_resolutions
            GROUP BY principal_arn, action, resource_arn
        )
        SELECT
            candidates.*
        FROM identity_effective_candidates candidates
        LEFT JOIN known_boundary_principals boundaries
          ON boundaries.principal_arn = candidates.principal_arn
        LEFT JOIN boundary_decisions decisions
          ON decisions.principal_arn = candidates.principal_arn
         AND decisions.action = candidates.action
         AND decisions.resource_arn = candidates.resource_arn
        WHERE boundaries.principal_arn IS NULL
           OR (
               coalesce(decisions.has_allow, FALSE)
               AND NOT coalesce(decisions.has_deny, FALSE)
           );
