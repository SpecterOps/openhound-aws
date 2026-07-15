CREATE
OR REPLACE TEMP MACRO unnest_policy_statements(source_table) AS TABLE (
            SELECT
                policies.* EXCLUDE (policy_document),
                statement.key::VARCHAR AS statement_index,
                statement.value AS statement_json,
                statement.value ->> '$.Effect' AS effect,
                coalesce(json_type(statement.value, '$.Action'), 'NULL') != 'NULL' AS has_action,
                coalesce(json_type(statement.value, '$.NotAction'), 'NULL') != 'NULL' AS has_not_action,
                coalesce(json_type(statement.value, '$.Resource'), 'NULL') != 'NULL' AS has_resource,
                coalesce(json_type(statement.value, '$.NotResource'), 'NULL') != 'NULL' AS has_not_resource,
                CASE
                    WHEN coalesce(json_type(statement.value, '$.Principal'), 'NULL') != 'NULL'
                        THEN json_extract(statement.value, '$.Principal')
                END AS principal_json,
                CASE
                    WHEN coalesce(json_type(statement.value, '$.Condition'), 'NULL') != 'NULL'
                         AND len(json_keys(statement.value, '$.Condition')) > 0
                        THEN json_extract(statement.value, '$.Condition')
                END AS condition
            FROM query_table(source_table) policies,
                 json_each(
                     CASE json_type(policies.policy_document, '$.Statement')
                         WHEN 'ARRAY' THEN json_extract(policies.policy_document, '$.Statement')
                         WHEN 'OBJECT' THEN json_array(json_extract(policies.policy_document, '$.Statement'))
                         ELSE '[]'::JSON
                     END
                 ) statement
            WHERE policies.policy_document IS NOT NULL
        );

CREATE
OR REPLACE TEMP MACRO policy_statement_patterns(
            source_table, selector_name
        ) AS TABLE (
            SELECT
                statements.statement_id,
                statements.policy_eval_type,
                statements.effect,
                statements.has_action,
                statements.has_not_action,
                statements.has_resource,
                statements.has_not_resource,
                statements.condition,
                json_extract_string(item.value, '$') AS pattern
            FROM query_table(source_table) statements,
                 json_each(
                     CASE
                         WHEN json_type(statements.statement_json, '$.' || selector_name) = 'ARRAY'
                             THEN json_extract(statements.statement_json, '$.' || selector_name)
                         WHEN coalesce(
                                  json_type(statements.statement_json, '$.' || selector_name),
                                  'NULL'
                              ) != 'NULL'
                             THEN json_array(json_extract(statements.statement_json, '$.' || selector_name))
                         ELSE '[]'::JSON
                     END
                 ) item
        );

CREATE
OR REPLACE TEMP MACRO match_policy_statements(
            source_table,
            action_patterns_table,
            not_action_patterns_table,
            resource_patterns_table,
            not_resource_patterns_table
        ) AS TABLE (
            SELECT pairs.*
            FROM query_table(source_table) pairs
            WHERE (
                (pairs.has_action AND EXISTS (
                    SELECT 1 FROM query_table(action_patterns_table) patterns
                    WHERE patterns.statement_id = pairs.constraint_statement_id
                      AND (patterns.action_pattern = '*'
                           OR lower(pairs.candidate_action)
                              GLOB lower(patterns.action_pattern))
                ))
                OR
                (pairs.has_not_action AND NOT EXISTS (
                    SELECT 1 FROM query_table(not_action_patterns_table) patterns
                    WHERE patterns.statement_id = pairs.constraint_statement_id
                      AND (patterns.not_action_pattern = '*'
                           OR lower(pairs.candidate_action)
                              GLOB lower(patterns.not_action_pattern))
                ))
            )
            AND (
                (pairs.has_resource AND EXISTS (
                    SELECT 1 FROM query_table(resource_patterns_table) patterns
                    WHERE patterns.statement_id = pairs.constraint_statement_id
                      AND (patterns.resource_pattern = '*'
                           OR pairs.candidate_resource_arn GLOB patterns.resource_pattern)
                ))
                OR
                (pairs.has_not_resource AND NOT EXISTS (
                    SELECT 1 FROM query_table(not_resource_patterns_table) patterns
                    WHERE patterns.statement_id = pairs.constraint_statement_id
                      AND (patterns.not_resource_pattern = '*'
                           OR pairs.candidate_resource_arn GLOB patterns.not_resource_pattern)
                ))
            )
        );

CREATE
OR REPLACE TEMP MACRO extract_condition_atoms(source_table) AS TABLE (
            WITH condition_operators AS (
                SELECT
                    statements.policy_eval_type,
                    statements.statement_id,
                    statements.principal_arn,
                    operator.key AS operator,
                    operator.value AS condition_entries
                FROM query_table(source_table) statements,
                     json_each(statements.condition) operator
                WHERE statements.condition IS NOT NULL
            )
            SELECT
                policy_eval_type,
                statement_id,
                principal_arn,
                operator,
                condition_entry.key AS context_key,
                CASE json_type(condition_entry.value)
                    WHEN 'ARRAY' THEN condition_entry.value
                    ELSE json_array(condition_entry.value)
                END AS policy_values
            FROM condition_operators,
                 json_each(condition_entries) condition_entry
        );

CREATE
OR REPLACE TEMP MACRO aws_principal_matches(
            principal_selector,
            candidate_principal_arn,
            candidate_account_id
        ) AS (
            coalesce(
                EXISTS (
                    SELECT 1
                    FROM json_each(
                        CASE
                            WHEN json_type(principal_selector) = 'VARCHAR'
                                THEN json_array(principal_selector)
                            WHEN json_type(principal_selector, '$.AWS') = 'ARRAY'
                                THEN json_extract(principal_selector, '$.AWS')
                            WHEN json_type(principal_selector, '$.AWS') IS NOT NULL
                                THEN json_array(json_extract(principal_selector, '$.AWS'))
                            ELSE '[]'::JSON
                        END
                    ) principals
                    WHERE json_extract_string(principals.value, '$') = '*'
                       OR candidate_principal_arn GLOB json_extract_string(principals.value, '$')
                       OR json_extract_string(principals.value, '$') IN (
                           candidate_account_id,
                           'arn:aws:iam::' || candidate_account_id || ':root'
                       )
                ),
                FALSE
            )
        );

CREATE
OR REPLACE TEMP MACRO resource_policy_principal_matches(
            principal_selector,
            not_principal_selector,
            candidate_principal_arn,
            candidate_account_id
        ) AS (
            CASE
                WHEN principal_selector IS NOT NULL THEN aws_principal_matches(
                    principal_selector,
                    candidate_principal_arn,
                    candidate_account_id
                )
                WHEN not_principal_selector IS NOT NULL THEN NOT aws_principal_matches(
                    not_principal_selector,
                    candidate_principal_arn,
                    candidate_account_id
                )
                ELSE FALSE
            END
        );

-- AWS Organizations control policies do not restrict service-linked roles.
CREATE
OR REPLACE TEMP MACRO is_service_linked_role(principal_arn) AS (
    starts_with(
        split_part(principal_arn, ':', 6),
        'role/aws-service-role/'
    )
);
