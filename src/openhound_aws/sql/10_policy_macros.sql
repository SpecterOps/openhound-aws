-- Phase 10: define normalization and matching primitives shared by all policy layers.

-- Native request IDs are unsigned 32-bit array indexes. The maximum value is
-- reserved to mean that an optional policy program is absent.
CREATE OR REPLACE MACRO native_no_program_id() AS 4294967295::UINTEGER;

-- Resource programs and requests use the same fixed-size partition contract.
CREATE OR REPLACE MACRO native_resource_partition_size() AS 512::UINTEGER;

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
