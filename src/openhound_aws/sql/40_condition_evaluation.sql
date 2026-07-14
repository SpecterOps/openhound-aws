-- This file mirrors the ordered transformations in notebooks/lookup.py.

CREATE OR REPLACE TEMP VIEW policy_statements_with_conditions AS
        WITH statements AS (
            SELECT policy_eval_type, statement_id, principal_arn, condition
            FROM __SCHEMA__.policy_statements
            UNION ALL
            SELECT policy_eval_type, statement_id, principal_arn, condition
            FROM __SCHEMA__.permission_boundary_statements
            UNION ALL
            SELECT policy_eval_type, statement_id,
                   NULL::VARCHAR AS principal_arn, condition
            FROM __SCHEMA__.organization_policy_statements
        )
        SELECT *
        FROM statements
        WHERE condition IS NOT NULL;

CREATE OR REPLACE TEMP TABLE policy_condition_atoms AS
        SELECT
            policy_eval_type,
            statement_id,
            principal_arn,
            operator,
            nullif(
                regexp_extract(operator, '^(ForAnyValue|ForAllValues):', 1),
                ''
            ) AS set_operator,
            regexp_replace(
                regexp_replace(operator, '^(ForAnyValue|ForAllValues):', ''),
                'IfExists$',
                ''
            ) AS base_operator,
            ends_with(operator, 'IfExists') AS if_exists,
            context_key,
            policy_values
        FROM extract_condition_atoms('policy_statements_with_conditions');

CREATE OR REPLACE TEMP VIEW principal_condition_context AS
        SELECT
            arn AS principal_arn,
            account_id,
            'IAMUser' AS principal_type,
            user_name AS username,
            user_id AS userid,
            NULL::VARCHAR AS userid_prefix
        FROM __SCHEMA__.users
        UNION ALL
        SELECT
            arn,
            account_id,
            'AssumedRole',
            NULL::VARCHAR,
            NULL::VARCHAR,
            role_id || ':'
        FROM __SCHEMA__.roles;

CREATE OR REPLACE TEMP VIEW account_organization_context AS
        WITH account_paths AS (
            SELECT
                target_account_id AS account_id,
                organization_id,
                string_agg(
                    entity_id,
                    '/' ORDER BY distance_to_account DESC
                ) FILTER (WHERE entity_type <> 'ACCOUNT') AS hierarchy
            FROM __SCHEMA__.organization_entity_accounts
            GROUP BY target_account_id, organization_id
        )
        SELECT
            account_id,
            organization_id AS org_id,
            organization_id || '/' || hierarchy || '/' AS org_path
        FROM account_paths;

CREATE OR REPLACE TEMP MACRO resolve_condition_key(
            condition_key,
            condition_context
        ) AS (
            (
                WITH resolved AS (
                    SELECT
                        CASE lower(condition_key)
                            WHEN 'aws:principalarn' THEN struct_extract(condition_context, 'principal_arn')
                            WHEN 'aws:principalaccount' THEN struct_extract(condition_context, 'principal_account_id')
                            WHEN 'aws:principalorgid' THEN struct_extract(condition_context, 'principal_org_id')
                            WHEN 'aws:principalorgpaths' THEN struct_extract(condition_context, 'principal_org_paths')
                            WHEN 'aws:principaltype' THEN struct_extract(condition_context, 'principal_type')
                            WHEN 'aws:username' THEN struct_extract(condition_context, 'username')
                            WHEN 'aws:userid' THEN struct_extract(condition_context, 'userid')
                            WHEN 'aws:resourceaccount' THEN struct_extract(condition_context, 'resource_account_id')
                            WHEN 'aws:resourceorgid' THEN struct_extract(condition_context, 'resource_org_id')
                            WHEN 'aws:resourceorgpaths' THEN struct_extract(condition_context, 'resource_org_paths')
                        END::VARCHAR AS resolved_value
                ), classified AS (
                    SELECT
                        resolved_value,
                        CASE
                            WHEN resolved_value IS NOT NULL THEN 'present'
                            ELSE 'unknown'
                        END AS state
                    FROM resolved
                )
                SELECT struct_pack(
                    state := state,
                    resolved_values := CASE
                        WHEN state = 'present' THEN [resolved_value]::VARCHAR[]
                        ELSE []::VARCHAR[]
                    END
                )
                FROM classified
            )
        );

CREATE OR REPLACE TEMP MACRO evaluate_condition_operator(
            base_operator,
            set_operator,
            if_exists,
            key_resolution,
            policy_values
        ) AS (
            CASE
                WHEN struct_extract(key_resolution, 'state') = 'unknown'
                    THEN NULL::BOOLEAN
                WHEN EXISTS (
                    SELECT 1
                    FROM unnest(policy_values::VARCHAR[]) values(expected)
                    WHERE contains(expected, '$' || chr(123))
                ) THEN NULL::BOOLEAN
                WHEN base_operator = 'Null' THEN (
                    SELECT coalesce(
                        bool_or(lower(expected) = 'false'),
                        FALSE
                    )
                    FROM unnest(policy_values::VARCHAR[]) values(expected)
                )
                WHEN base_operator NOT IN (
                    'StringEquals',
                    'StringNotEquals',
                    'StringEqualsIgnoreCase',
                    'StringNotEqualsIgnoreCase',
                    'StringLike',
                    'StringNotLike',
                    'ArnEquals',
                    'ArnNotEquals',
                    'ArnLike',
                    'ArnNotLike',
                    'Bool'
                ) THEN NULL::BOOLEAN
                ELSE (
                    WITH operator_settings AS (
                        SELECT base_operator IN (
                            'StringNotEquals',
                            'StringNotEqualsIgnoreCase',
                            'StringNotLike',
                            'ArnNotEquals',
                            'ArnNotLike'
                        ) AS negated
                    ), value_results AS (
                        SELECT
                            actual,
                            coalesce(
                                bool_or(
                                    CASE
                                        WHEN base_operator IN (
                                            'StringEquals',
                                            'StringNotEquals',
                                            'ArnEquals',
                                            'ArnNotEquals'
                                        ) THEN actual = expected
                                        WHEN base_operator IN (
                                            'StringEqualsIgnoreCase',
                                            'StringNotEqualsIgnoreCase',
                                            'Bool'
                                        ) THEN lower(actual) = lower(expected)
                                        WHEN base_operator IN (
                                            'StringLike',
                                            'StringNotLike',
                                            'ArnLike',
                                            'ArnNotLike'
                                        ) THEN actual GLOB expected
                                        ELSE FALSE
                                    END
                                ),
                                FALSE
                            ) AS base_matches
                        FROM unnest(
                            struct_extract(key_resolution, 'resolved_values')
                        ) context(actual)
                        LEFT JOIN unnest(policy_values::VARCHAR[]) policy(expected)
                            ON TRUE
                        GROUP BY actual
                    )
                    SELECT CASE
                        WHEN set_operator = 'ForAllValues' THEN bool_and(
                            CASE WHEN negated THEN NOT base_matches ELSE base_matches END
                        )
                        ELSE bool_or(
                            CASE WHEN negated THEN NOT base_matches ELSE base_matches END
                        )
                    END
                    FROM value_results
                    CROSS JOIN operator_settings
                )
            END
        );

CREATE OR REPLACE TEMP MACRO evaluate_policy_statement_conditions(
            source_table
        ) AS TABLE (
            WITH statements AS (
                SELECT *
                FROM query_table(source_table)
            ), matched_atoms AS (
                SELECT
                    statements.principal_arn,
                    statements.principal_account_id,
                    statements.action,
                    statements.resource_arn,
                    statements.resource_account_id,
                    statements.evaluation_type,
                    statements.statement_id,
                    atoms.set_operator,
                    atoms.base_operator,
                    atoms.if_exists,
                    atoms.context_key,
                    atoms.policy_values,
                    struct_pack(
                        principal_arn := statements.principal_arn,
                        principal_account_id := statements.principal_account_id,
                        principal_org_id := principal_organization.org_id,
                        principal_org_paths := principal_organization.org_path,
                        principal_type := principal_context.principal_type,
                        username := principal_context.username,
                        userid := principal_context.userid,
                        resource_account_id := statements.resource_account_id,
                        resource_org_id := resource_organization.org_id,
                        resource_org_paths := resource_organization.org_path
                    ) AS condition_context
                FROM statements
                JOIN policy_condition_atoms atoms
                  ON atoms.policy_eval_type = statements.evaluation_type
                 AND atoms.statement_id = statements.statement_id
                LEFT JOIN principal_condition_context principal_context
                  ON principal_context.principal_arn = statements.principal_arn
                LEFT JOIN account_organization_context principal_organization
                  ON principal_organization.account_id = statements.principal_account_id
                LEFT JOIN account_organization_context resource_organization
                  ON resource_organization.account_id = statements.resource_account_id
                WHERE statements.condition IS NOT NULL
            ), atom_results AS (
                SELECT
                    principal_arn,
                    action,
                    resource_arn,
                    evaluation_type,
                    statement_id,
                    evaluate_condition_operator(
                        base_operator,
                        set_operator,
                        if_exists,
                        resolve_condition_key(context_key, condition_context),
                        policy_values
                    ) AS atom_result
                FROM matched_atoms
            ), conditioned_statements AS (
                SELECT
                    principal_arn,
                    action,
                    resource_arn,
                    evaluation_type,
                    statement_id,
                    CASE
                        WHEN count(*) FILTER (WHERE atom_result IS FALSE) > 0
                            THEN FALSE
                        WHEN count(*) FILTER (WHERE atom_result IS NULL) > 0
                            THEN NULL::BOOLEAN
                        ELSE TRUE
                    END AS condition_result
                FROM atom_results
                GROUP BY
                    principal_arn,
                    action,
                    resource_arn,
                    evaluation_type,
                    statement_id
            )
            SELECT
                statements.*,
                CASE
                    WHEN statements.condition IS NULL THEN TRUE
                    ELSE conditioned.condition_result
                END AS condition_result
            FROM statements
            LEFT JOIN conditioned_statements conditioned
              ON conditioned.principal_arn = statements.principal_arn
             AND conditioned.action = statements.action
             AND conditioned.resource_arn = statements.resource_arn
             AND conditioned.evaluation_type = statements.evaluation_type
             AND conditioned.statement_id = statements.statement_id
        );
