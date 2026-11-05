-- Phase 60: build sparse staging routes for conversion-time identity evaluation.
-- transforms.py combines these relations in bounded target batches into the
-- persistent identity_candidate_routes table, then drops the staging tables.

-- Classify every identity Allow statement's Resource/NotResource selector. Static
-- selectors retain their patterns; '*' and variable-bearing selectors become compact
-- broad modes so later phases avoid eagerly expanding them against every target.
CREATE OR REPLACE TEMP TABLE identity_statement_selector_programs AS
WITH statement_patterns AS (
    -- Present positive and negative resource patterns through one normalized column.
    SELECT statement_id, resource_pattern AS pattern
    FROM resource_patterns
    WHERE policy_eval_type = 'identity'
      AND effect = 'Allow'

    UNION ALL

    SELECT statement_id, not_resource_pattern AS pattern
    FROM not_resource_patterns
    WHERE policy_eval_type = 'identity'
      AND effect = 'Allow'
), normalized AS (
    -- Recover statement flags even when a selector expands to no pattern rows.
    SELECT
        statements.statement_id,
        statements.has_resource_variables,
        statements.has_resource,
        statements.has_not_resource,
        coalesce(
            list(
                DISTINCT patterns.pattern
                ORDER BY patterns.pattern
            ) FILTER (WHERE patterns.pattern IS NOT NULL),
            []::VARCHAR[]
        ) AS selector_patterns
    FROM __SCHEMA__.policy_statements statements
    LEFT JOIN statement_patterns patterns USING (statement_id)
    WHERE statements.policy_eval_type = 'identity'
      AND statements.effect = 'Allow'
    GROUP BY
        statements.statement_id,
        statements.has_resource_variables,
        statements.has_resource,
        statements.has_not_resource
), programs AS (
    -- Reduce IAM selector shapes to the four routing behaviors used downstream:
    -- include, exclude, broad all/dynamic, or none.
    SELECT
        statement_id,
        CASE
            WHEN has_resource_variables THEN 'dynamic'
            WHEN has_resource AND NOT has_not_resource
                 AND list_contains(selector_patterns, '*') THEN 'all'
            WHEN has_resource AND NOT has_not_resource
                 AND len(selector_patterns) > 0 THEN 'include'
            WHEN has_not_resource AND NOT has_resource
                 AND list_contains(selector_patterns, '*') THEN 'none'
            WHEN has_not_resource AND NOT has_resource THEN 'exclude'
            ELSE 'none'
        END AS selector_mode,
        CASE
            WHEN has_resource_variables
              OR list_contains(selector_patterns, '*')
              OR NOT (has_resource != has_not_resource)
                THEN []::VARCHAR[]
            ELSE selector_patterns
        END AS selector_patterns
    FROM normalized
)
SELECT
    statement_id,
    selector_mode,
    selector_patterns,
    to_json(struct_pack(
        selector_mode := selector_mode,
        selector_patterns := selector_patterns
    ))::VARCHAR AS selector_key
FROM programs;

-- Deduplicate identical selector programs across statements. Bounded pattern matching
-- is performed once per selector ID rather than once per policy statement.
CREATE OR REPLACE TABLE __SCHEMA__.identity_resource_selector_programs AS
SELECT
    (row_number() OVER (ORDER BY selector_key) - 1)::UINTEGER AS selector_id,
    selector_key,
    first(selector_mode) AS selector_mode,
    first(selector_patterns) AS selector_patterns,
    min(statement_id) AS representative_statement_id
FROM identity_statement_selector_programs
GROUP BY selector_key
ORDER BY selector_id;

-- Retain the statement-to-shared-selector association for action route construction.
CREATE OR REPLACE TABLE __SCHEMA__.identity_statement_selectors AS
SELECT
    statements.statement_id,
    programs.selector_id
FROM identity_statement_selector_programs statements
JOIN __SCHEMA__.identity_resource_selector_programs programs USING (selector_key)
ORDER BY statements.statement_id;

-- Receive per-shard lists of target IDs matched by each static selector program.
CREATE OR REPLACE TABLE __SCHEMA__.identity_selector_target_maps (
    selector_id UINTEGER,
    target_shard_id UINTEGER,
    target_ids UINTEGER[]
);

-- The durable selector catalog and statement mapping now replace this scratch table.
DROP TABLE identity_statement_selector_programs;

-- Number only eligible statements so action expansion stays bounded even for
-- NotAction and wildcard Action policies over the entire modeled catalog.
CREATE OR REPLACE TEMP TABLE identity_action_statements AS
SELECT
    row_number() OVER (ORDER BY statement_id) - 1 AS batch_row,
    statement_id,
    principal_arn,
    has_not_action,
    policy_eval_type,
    effect
FROM __SCHEMA__.policy_statements
WHERE policy_eval_type = 'identity' AND effect = 'Allow';

CREATE OR REPLACE TABLE __SCHEMA__.identity_statement_action_routes (
    statement_id VARCHAR,
    selector_id UINTEGER,
    selector_mode VARCHAR,
    principal_arn VARCHAR,
    principal_account_id VARCHAR,
    action VARCHAR
);
