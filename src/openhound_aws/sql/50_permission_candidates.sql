-- This file mirrors the ordered transformations in notebooks/lookup.py.

CREATE OR REPLACE TEMP TABLE action_patterns AS
        SELECT
            statement_id,
            policy_eval_type,
            effect,
            pattern AS action_pattern
        FROM policy_statement_patterns('__SCHEMA__.policy_statements', 'Action')
        WHERE
            has_action
            AND NOT has_not_action;

CREATE OR REPLACE TEMP TABLE not_action_patterns AS
        SELECT
            statement_id,
            policy_eval_type,
            effect,
            pattern AS not_action_pattern
        FROM policy_statement_patterns('__SCHEMA__.policy_statements', 'NotAction')
        WHERE
            has_not_action
            AND NOT has_action;

CREATE OR REPLACE TEMP TABLE resource_patterns AS
        SELECT
            statement_id,
            policy_eval_type,
            effect,
            pattern AS resource_pattern
        FROM policy_statement_patterns('__SCHEMA__.policy_statements', 'Resource')
        WHERE
            has_resource
            AND NOT has_not_resource;

CREATE OR REPLACE TEMP TABLE not_resource_patterns AS
        SELECT
            statement_id,
            policy_eval_type,
            effect,
            pattern AS not_resource_pattern
        FROM policy_statement_patterns('__SCHEMA__.policy_statements', 'NotResource')
        WHERE
            has_not_resource
            AND NOT has_resource;

CREATE OR REPLACE TEMP TABLE boundary_action_patterns AS
        SELECT
            statement_id,
            pattern AS action_pattern
        FROM policy_statement_patterns(
            '__SCHEMA__.permission_boundary_statements',
            'Action'
        )
        WHERE
            has_action
            AND NOT has_not_action;

CREATE OR REPLACE TEMP TABLE boundary_not_action_patterns AS
        SELECT
            statement_id,
            pattern AS not_action_pattern
        FROM policy_statement_patterns(
            '__SCHEMA__.permission_boundary_statements',
            'NotAction'
        )
        WHERE
            has_not_action
            AND NOT has_action;

CREATE OR REPLACE TEMP TABLE boundary_resource_patterns AS
        SELECT
            statement_id,
            pattern AS resource_pattern
        FROM policy_statement_patterns(
            '__SCHEMA__.permission_boundary_statements',
            'Resource'
        )
        WHERE
            has_resource
            AND NOT has_not_resource;

CREATE OR REPLACE TEMP TABLE boundary_not_resource_patterns AS
        SELECT
            statement_id,
            pattern AS not_resource_pattern
        FROM policy_statement_patterns(
            '__SCHEMA__.permission_boundary_statements',
            'NotResource'
        )
        WHERE
            has_not_resource
            AND NOT has_resource;

CREATE OR REPLACE TEMP TABLE organization_action_patterns AS
        SELECT
            statement_id,
            pattern AS action_pattern
        FROM policy_statement_patterns(
            '__SCHEMA__.organization_policy_statements',
            'Action'
        )
        WHERE
            has_action
            AND NOT has_not_action;

CREATE OR REPLACE TEMP TABLE organization_not_action_patterns AS
        SELECT
            statement_id,
            pattern AS not_action_pattern
        FROM policy_statement_patterns(
            '__SCHEMA__.organization_policy_statements',
            'NotAction'
        )
        WHERE
            has_not_action
            AND NOT has_action;

CREATE OR REPLACE TEMP TABLE organization_resource_patterns AS
        SELECT
            statement_id,
            pattern AS resource_pattern
        FROM policy_statement_patterns(
            '__SCHEMA__.organization_policy_statements',
            'Resource'
        )
        WHERE
            has_resource
            AND NOT has_not_resource;

CREATE OR REPLACE TEMP TABLE organization_not_resource_patterns AS
        SELECT
            statement_id,
            pattern AS not_resource_pattern
        FROM policy_statement_patterns(
            '__SCHEMA__.organization_policy_statements',
            'NotResource'
        )
        WHERE
            has_not_resource
            AND NOT has_resource;

CREATE OR REPLACE TEMP TABLE matched_resource_patterns AS
        WITH distinct_resource_patterns AS (
            SELECT DISTINCT resource_pattern
            FROM resource_patterns
        ), matched_patterns AS (
            SELECT patterns.resource_pattern, resources.arn
            FROM distinct_resource_patterns patterns
            JOIN __SCHEMA__.resources_with_identities resources
              ON patterns.resource_pattern = '*'
              OR resources.arn GLOB patterns.resource_pattern
        )
        SELECT
            patterns.statement_id,
            patterns.policy_eval_type,
            patterns.effect,
            matches.arn AS resource
        FROM resource_patterns patterns
        JOIN matched_patterns matches
          ON matches.resource_pattern = patterns.resource_pattern;

CREATE OR REPLACE TEMP TABLE matched_not_resource_patterns AS
        WITH distinct_not_resource_patterns AS (
            SELECT DISTINCT not_resource_pattern
            FROM not_resource_patterns
        ), matched_patterns AS (
            SELECT patterns.not_resource_pattern, resources.arn
            FROM distinct_not_resource_patterns patterns
            JOIN __SCHEMA__.resources_with_identities resources
              ON NOT (
                  patterns.not_resource_pattern = '*'
                  OR resources.arn GLOB patterns.not_resource_pattern
              )
        )
        SELECT
            patterns.statement_id,
            patterns.policy_eval_type,
            patterns.effect,
            matches.arn AS not_resource
        FROM not_resource_patterns patterns
        JOIN matched_patterns matches
          ON matches.not_resource_pattern = patterns.not_resource_pattern;

CREATE OR REPLACE TEMP TABLE matched_resources AS
        SELECT statement_id, policy_eval_type, effect, resource
        FROM matched_resource_patterns
        UNION ALL
        SELECT statement_id, policy_eval_type, effect, not_resource
        FROM matched_not_resource_patterns;

CREATE OR REPLACE TEMP TABLE matched_services AS
        SELECT DISTINCT inventory.service
        FROM matched_resources matches
        JOIN __SCHEMA__.resources_with_identities inventory
          ON inventory.arn = matches.resource;

CREATE OR REPLACE TEMP TABLE matched_action_patterns AS
        WITH distinct_action_patterns AS (
            SELECT DISTINCT action_pattern
            FROM action_patterns
        ), matched_patterns AS (
            SELECT patterns.action_pattern, actions.action
            FROM distinct_action_patterns patterns
            JOIN __SCHEMA__.action_catalog actions
              ON patterns.action_pattern = '*'
              OR actions.action GLOB patterns.action_pattern
        )
        SELECT
            patterns.statement_id,
            patterns.policy_eval_type,
            patterns.effect,
            matches.action
        FROM action_patterns patterns
        JOIN matched_patterns matches
          ON matches.action_pattern = patterns.action_pattern
        JOIN matched_services services
          ON services.service = split_part(matches.action, ':', 1);

CREATE OR REPLACE TEMP TABLE matched_not_action_patterns AS
        WITH distinct_not_action_patterns AS (
            SELECT DISTINCT not_action_pattern
            FROM not_action_patterns
        ), matched_patterns AS (
            SELECT patterns.not_action_pattern, actions.action
            FROM distinct_not_action_patterns patterns
            JOIN __SCHEMA__.action_catalog actions
              ON NOT (
                  patterns.not_action_pattern = '*'
                  OR actions.action GLOB patterns.not_action_pattern
              )
        )
        SELECT
            patterns.statement_id,
            patterns.policy_eval_type,
            patterns.effect,
            matches.action AS not_action
        FROM not_action_patterns patterns
        JOIN matched_patterns matches
          ON matches.not_action_pattern = patterns.not_action_pattern
        JOIN matched_services services
          ON services.service = split_part(matches.action, ':', 1);

CREATE OR REPLACE TABLE __SCHEMA__.identity_statement_matches AS
        WITH statement_actions AS (
            SELECT statement_id, policy_eval_type, effect, action
            FROM matched_action_patterns
            UNION ALL
            SELECT statement_id, policy_eval_type, effect, not_action AS action
            FROM matched_not_action_patterns
        ), statement_resources AS (
            SELECT
                matches.statement_id,
                matches.policy_eval_type,
                matches.effect,
                matches.resource AS resource_arn,
                inventory.owning_account_id AS resource_account_id,
                inventory.resource_type
            FROM matched_resources matches
            JOIN __SCHEMA__.resources_with_identities inventory
              ON inventory.arn = matches.resource
        )
        SELECT DISTINCT
            statements.principal_arn,
            split_part(statements.principal_arn, ':', 5) AS principal_account_id,
            actions.statement_id,
            statements.policy_source,
            statements.policy_identifier,
            actions.policy_eval_type,
            actions.effect,
            statements.condition,
            actions.action,
            resources.resource_arn,
            resources.resource_account_id,
            resources.resource_type
        FROM statement_actions actions
        JOIN statement_resources resources
          ON resources.statement_id = actions.statement_id
         AND resources.policy_eval_type = actions.policy_eval_type
         AND resources.effect = actions.effect
        JOIN __SCHEMA__.policy_statements statements
          ON statements.statement_id = actions.statement_id
        JOIN __SCHEMA__.action_resource_types types
          ON types.action = actions.action
         AND types.resource_type = resources.resource_type;

CREATE OR REPLACE VIEW __SCHEMA__.statement_permission_triples AS
        SELECT * FROM __SCHEMA__.identity_statement_matches;

CREATE OR REPLACE TABLE __SCHEMA__.permission_candidates AS
        SELECT DISTINCT principal_arn, principal_account_id, action,
                        resource_arn, resource_account_id, resource_type
        FROM __SCHEMA__.identity_statement_matches
        WHERE effect = 'Allow';
