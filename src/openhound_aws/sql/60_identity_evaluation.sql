-- This file mirrors the ordered transformations in notebooks/lookup.py.

CREATE OR REPLACE TEMP VIEW identity_policy_statement_matches AS
        SELECT
            principal_arn,
            principal_account_id,
            action,
            resource_arn,
            resource_account_id,
            resource_type,
            policy_eval_type AS evaluation_type,
            'identity' AS evaluation_scope,
            statement_id,
            policy_identifier,
            effect,
            condition
        FROM __SCHEMA__.statement_permission_triples;

CREATE OR REPLACE TEMP TABLE identity_statement_resolutions AS
        SELECT *
        FROM evaluate_policy_statement_conditions(
            'identity_policy_statement_matches'
        );

CREATE OR REPLACE TEMP TABLE identity_effective_candidates AS
        WITH applicable_denies AS (
            SELECT principal_arn, action, resource_arn
            FROM identity_statement_resolutions
            WHERE effect = 'Deny'
              AND condition_result IS TRUE
        )
        SELECT DISTINCT
            allowed.principal_arn,
            allowed.principal_account_id,
            allowed.action,
            allowed.resource_arn,
            allowed.resource_account_id,
            allowed.resource_type
        FROM identity_statement_resolutions allowed
        ANTI JOIN applicable_denies denied
          ON denied.principal_arn = allowed.principal_arn
         AND denied.action = allowed.action
         AND denied.resource_arn = allowed.resource_arn
        WHERE allowed.effect = 'Allow'
          AND allowed.condition_result IS NOT FALSE;
