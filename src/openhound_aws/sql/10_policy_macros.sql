-- Reusable normalization and matching primitives shared by all policy layers.

-- This query normalizes policy documents into one row per statement.
-- It accepts one policy document.
-- Each output row represents one normalized statement row from that document.
-- This helper records selector presence and raw condition/principal JSON. It
-- does not decide access.
-- These rows are used later by identity, boundary, organization, resource, and role-trust statement tables.
CREATE
OR REPLACE MACRO unnest_policy_statements(policy_document) AS TABLE (
            SELECT
                policy_document ->> '$.Version' AS policy_version,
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
            FROM json_each(
                     CASE json_type(policy_document, '$.Statement')
                         WHEN 'ARRAY' THEN json_extract(policy_document, '$.Statement')
                         WHEN 'OBJECT' THEN json_array(json_extract(policy_document, '$.Statement'))
                         ELSE '[]'::JSON
                     END
                 ) statement
            WHERE policy_document IS NOT NULL
        );

-- This query normalizes a scalar or array policy selector into pattern rows.
-- It accepts a normalized statement relation and selector field name.
-- Each output row represents one statement/selector value.
-- These rows are used later by action/resource pattern tables for every policy evaluation layer.
CREATE
OR REPLACE  MACRO policy_statement_patterns(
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
                statements.policy_version,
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

-- This query applies Action/NotAction and Resource/NotResource selectors to candidates.
-- It uses Candidate/constraint pairs and four normalized selector-pattern relations.
-- Each output row represents one candidate/statement pair satisfying both selector dimensions.
-- When evaluating access, positive selectors require a match; negative selectors require no match.
-- These rows are used later by boundary, SCP, and RCP statement-matching phases.
CREATE
OR REPLACE MACRO match_policy_statements(
            source_table,
            action_patterns_table,
            not_action_patterns_table,
            resource_patterns_table,
            not_resource_patterns_table
        ) AS TABLE (
            SELECT
                pairs.principal_arn,
                pairs.principal_account_id,
                pairs.action,
                pairs.resource_arn,
                pairs.resource_account_id,
                pairs.resource_type,
                pairs.candidate_action,
                pairs.candidate_resource_arn,
                pairs.constraint_type,
                pairs.constraint_statement_id,
                pairs.constraint_policy_identifier,
                pairs.constraint_level_id,
                pairs.constraint_effect,
                pairs.constraint_condition,
                pairs.policy_version,
                pairs.has_resource_variables,
                pairs.has_action,
                pairs.has_not_action,
                pairs.has_resource,
                pairs.has_not_resource,
                CASE
                    WHEN pairs.has_resource_variables THEN NULL::BOOLEAN
                    ELSE TRUE
                END AS resource_selector_result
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
                pairs.has_resource_variables
                OR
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

-- This query tests Action/NotAction before a principal-specific request context exists.
-- It accepts one candidate/statement key plus normalized action pattern relations.
-- Each output row represents one boolean scalar.
-- These rows are used later by direct S3 and non-S3 resource-policy principal expansion.
CREATE
OR REPLACE MACRO policy_action_selectors_match(
            statement_id,
            candidate_action,
            has_action,
            has_not_action,
            action_patterns_table,
            not_action_patterns_table
        ) AS (
            (
                (has_action AND EXISTS (
                    SELECT 1
                    FROM query_table(action_patterns_table) patterns
                    WHERE patterns.statement_id = statement_id
                      AND (
                          patterns.action_pattern = '*'
                          OR lower(candidate_action)
                              GLOB lower(patterns.action_pattern)
                      )
                ))
                OR
                (has_not_action AND NOT EXISTS (
                    SELECT 1
                    FROM query_table(not_action_patterns_table) patterns
                    WHERE patterns.statement_id = statement_id
                      AND (
                          patterns.not_action_pattern = '*'
                          OR lower(candidate_action)
                              GLOB lower(patterns.not_action_pattern)
                      )
                ))
            )
        );

-- This query normalizes condition JSON into independently evaluable atoms.
-- It accepts a normalized statement relation containing condition JSON.
-- Each output row represents one statement/operator/context-key combination.
-- These rows are used later by policy_condition_atoms in 40_condition_evaluation.sql.
CREATE
OR REPLACE  MACRO extract_condition_atoms(source_table) AS TABLE (
            WITH condition_operators AS (
                SELECT
                    statements.policy_eval_type,
                    statements.statement_id,
                    statements.principal_arn,
                    statements.policy_version,
                    statements.has_condition_variables,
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
                policy_version,
                has_condition_variables,
                operator,
                condition_entry.key AS context_key,
                CASE json_type(condition_entry.value)
                    WHEN 'ARRAY' THEN condition_entry.value
                    ELSE json_array(condition_entry.value)
                END AS policy_values
            FROM condition_operators,
                 json_each(condition_entries) condition_entry
        );


-- This query identifies IAM service-linked role ARNs.
-- It accepts a principal ARN.
-- Each output row represents one boolean scalar.
-- When evaluating access, AWS Organizations control policies do not restrict service-linked roles.
-- These rows are used later by SCP and RCP candidate evaluation.
CREATE
OR REPLACE  MACRO is_service_linked_role(principal_arn) AS (
    starts_with(
        split_part(principal_arn, ':', 6),
        'role/aws-service-role/'
    )
);

-- This query applies the AWS-account forms supported by resource-policy Principal.
-- It accepts a collected IAM principal and one normalized AWS principal selector.
-- Each output row represents one boolean scalar.
-- Supported selector forms include exact ARNs, account IDs, account-root delegation, and "*".
-- These rows are used later by direct resource-policy request generation and statement evaluation.
CREATE
OR REPLACE MACRO matches_aws_principal_selector(
            principal_arn,
            principal_account_id,
            selector
        ) AS (
            selector = '*'
            OR selector = principal_arn
            OR selector = principal_account_id
            OR (
                ends_with(selector, ':root')
                AND split_part(selector, ':', 5) = principal_account_id
            )
        );
