# /// script
# requires-python = ">=3.14"
# dependencies = [
#     "duckdb==1.5.4",
#     "marimo>=0.23.11",
#     "pandas==3.0.3",
#     "polars[pyarrow]==1.40.1",
#     "sqlglot==30.8.0",
# ]
# ///

import marimo

__generated_with = "0.23.14"
app = marimo.App(width="medium")


@app.cell
def _():
    import duckdb
    import marimo as mo
    import sqlglot

    return (mo,)


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        attach 'lookup.duckdb' (READ_ONLY);
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        select * FROM lookup.aws.resources_with_identities where service = 's3'
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    mo.md(r"""
    ## Lookup table initialization
    """)
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        CREATE SCHEMA aws;
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        SET preserve_insertion_order = false;
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    mo.md(r"""
    ## Helper methods/tables
    Create macros and action/resource types lookups
    """)
    return


@app.cell(hide_code=True)
def _(mo):
    mo.md(r"""
    ### Macros
    Re-usable functions for DuckDB
    """)
    return


@app.cell
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TEMP MACRO unnest_policy_statements (source_table) AS TABLE (
            -- Register a macro which parses/unnests policy statements based on the source table/selector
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
                    WHEN coalesce(json_type(statement.value, '$.Principal'), 'NULL') != 'NULL' THEN json_extract(statement.value, '$.Principal')
                END AS principal_json,
                CASE
                    WHEN coalesce(json_type(statement.value, '$.Condition'), 'NULL') != 'NULL'
                         AND len(json_keys(statement.value, '$.Condition')) > 0
                        THEN json_extract(statement.value, '$.Condition')
                END AS condition
            FROM
                query_table (source_table) AS policies,
                json_each (
                    CASE json_type(policies.policy_document, '$.Statement')
                        WHEN 'ARRAY' THEN json_extract(policies.policy_document, '$.Statement')
                        WHEN 'OBJECT' THEN json_array(
                            json_extract(policies.policy_document, '$.Statement')
                        )
                        ELSE '[]'::JSON
                    END
                ) AS statement
            WHERE
                policies.policy_document IS NOT NULL
        )
        """
    )
    return


@app.cell
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TEMP MACRO policy_statement_patterns (source_table, selector_name) AS TABLE (
            -- Register a macro which which parses/unnests actions, notActions, resources and notResources based on the statement table source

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
            FROM
                query_table (source_table) statements,
                json_each (
                    CASE
                        WHEN json_type(statements.statement_json, '$.' || selector_name) = 'ARRAY' THEN json_extract(statements.statement_json, '$.' || selector_name)
                        WHEN coalesce(json_type(statements.statement_json, '$.' || selector_name), 'NULL') != 'NULL' THEN json_array(
                            json_extract(statements.statement_json, '$.' || selector_name)
                        )
                        ELSE '[]'::JSON
                    END
                ) item
        )
        """
    )
    return


@app.cell
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TEMP MACRO match_policy_statements (
            source_table,
            action_patterns_table,
            not_action_patterns_table,
            resource_patterns_table,
            not_resource_patterns_table
        ) AS TABLE (
            -- Register a macro which checks if the source principal has any matching constraints for actions, notActions, resources and notResources
            SELECT
                pairs.*
            FROM
                query_table (source_table) pairs
            WHERE
                (
                    (
                        pairs.has_action
                        AND EXISTS (
                            SELECT
                                1
                            FROM
                                query_table (action_patterns_table) patterns
                            WHERE
                                patterns.statement_id = pairs.constraint_statement_id
                                AND (
                                    patterns.action_pattern = '*'
                                    OR lower(pairs.candidate_action) GLOB lower(patterns.action_pattern)
                                )
                        )
                    )
                    OR (
                        pairs.has_not_action
                        AND NOT EXISTS (
                            SELECT
                                1
                            FROM
                                query_table (not_action_patterns_table) patterns
                            WHERE
                                patterns.statement_id = pairs.constraint_statement_id
                                AND (
                                    patterns.not_action_pattern = '*'
                                    OR lower(pairs.candidate_action) GLOB lower(patterns.not_action_pattern)
                                )
                        )
                    )
                )
                AND (
                    (
                        pairs.has_resource
                        AND EXISTS (
                            SELECT
                                1
                            FROM
                                query_table (resource_patterns_table) patterns
                            WHERE
                                patterns.statement_id = pairs.constraint_statement_id
                                AND (
                                    patterns.resource_pattern = '*'
                                    OR pairs.candidate_resource_arn GLOB patterns.resource_pattern
                                )
                        )
                    )
                    OR (
                        pairs.has_not_resource
                        AND NOT EXISTS (
                            SELECT
                                1
                            FROM
                                query_table (not_resource_patterns_table) patterns
                            WHERE
                                patterns.statement_id = pairs.constraint_statement_id
                                AND (
                                    patterns.not_resource_pattern = '*'
                                    OR pairs.candidate_resource_arn GLOB patterns.not_resource_pattern
                                )
                        )
                    )
                )
        )
        """
    )
    return


@app.cell
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TEMP MACRO extract_condition_atoms (source_table) AS TABLE (
            -- Register a macro to unnest/parse conditions and create 1 row per condition, operator and entry
            WITH
                condition_operators AS (
                    SELECT
                        statements.policy_eval_type,
                        statements.statement_id,
            			statements.principal_arn,
                        operator.key AS operator,
                        operator.value AS condition_entries
                    FROM
                        query_table (source_table) statements,
                        json_each (statements.condition) operator
                    WHERE
                        statements.condition IS NOT NULL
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
            FROM
                condition_operators,
                json_each (condition_entries) condition_entry
        )
        """
    )
    return


@app.cell
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TEMP MACRO aws_principal_matches (
            principal_selector,
            candidate_principal_arn,
            candidate_account_id
        ) AS (
            coalesce(
                EXISTS (
                    SELECT 1
                    FROM json_each(
                        CASE
                            WHEN json_type(principal_selector) = 'VARCHAR' THEN json_array(principal_selector)
                            WHEN json_type(principal_selector, '$.AWS') = 'ARRAY' THEN json_extract(principal_selector, '$.AWS')
                            WHEN json_type(principal_selector, '$.AWS') IS NOT NULL THEN json_array(json_extract(principal_selector, '$.AWS'))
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

        CREATE OR REPLACE TEMP MACRO resource_policy_principal_matches (
            principal_selector,
            not_principal_selector,
            candidate_principal_arn,
            candidate_account_id,
            allow_wildcard_principal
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
        CREATE OR REPLACE TEMP MACRO is_service_linked_role(principal_arn) AS (
            starts_with(
                split_part(principal_arn, ':', 6),
                'role/aws-service-role/'
            )
        );
        """
    )
    return


@app.cell
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TEMP MACRO resolve_condition_key (condition_key, condition_context) AS (
        -- Based on the list of static (possible) conditions, extract the corresponding value based on the field mapping
            (
                WITH
                    classified AS (
                        SELECT
                            lower(condition_key) AS normalized_key,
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
                    ),
                    resolved AS (
                        SELECT
                            CASE
                                WHEN starts_with(normalized_key, 'aws:principaltag/')
                                AND coalesce(
                                    struct_extract(condition_context, 'principal_tags_known'),
                                    FALSE
                                ) THEN (
                                    SELECT
                                        coalesce(
                                            list(
                                                coalesce(
                                                    json_extract_string(tag.value, '$.Value'),
                                                    json_extract_string(tag.value, '$.value')
                                                )
                                            ) FILTER (
                                                WHERE
                                                    coalesce(
                                                        json_extract_string(tag.value, '$.Value'),
                                                        json_extract_string(tag.value, '$.value')
                                                    ) IS NOT NULL
                                            ),
                                            []::VARCHAR[]
                                        )
                                    FROM
                                        json_each(
                                            coalesce(
                                                struct_extract(condition_context, 'principal_tags'),
                                                json('[]')
                                            )
                                        ) tag
                                    WHERE
                                        lower(
                                            coalesce(
                                                json_extract_string(tag.value, '$.Key'),
                                                json_extract_string(tag.value, '$.key')
                                            )
                                        ) = lower(
                                            substring(
                                                condition_key,
                                                strpos(condition_key, '/') + 1
                                            )
                                        )
                                )
                                WHEN starts_with(normalized_key, 'aws:resourcetag/')
                                AND coalesce(
                                    struct_extract(condition_context, 'resource_tags_known'),
                                    FALSE
                                ) THEN (
                                    SELECT
                                        coalesce(
                                            list(
                                                coalesce(
                                                    json_extract_string(tag.value, '$.Value'),
                                                    json_extract_string(tag.value, '$.value')
                                                )
                                            ) FILTER (
                                                WHERE
                                                    coalesce(
                                                        json_extract_string(tag.value, '$.Value'),
                                                        json_extract_string(tag.value, '$.value')
                                                    ) IS NOT NULL
                                            ),
                                            []::VARCHAR[]
                                        )
                                    FROM
                                        json_each(
                                            coalesce(
                                                struct_extract(condition_context, 'resource_tags'),
                                                json('[]')
                                            )
                                        ) tag
                                    WHERE
                                        lower(
                                            coalesce(
                                                json_extract_string(tag.value, '$.Key'),
                                                json_extract_string(tag.value, '$.key')
                                            )
                                        ) = lower(
                                            substring(
                                                condition_key,
                                                strpos(condition_key, '/') + 1
                                            )
                                        )
                                )
                                WHEN resolved_value IS NOT NULL THEN [resolved_value]::VARCHAR[]
                            END AS resolved_values,
                            CASE
                                WHEN starts_with(normalized_key, 'aws:principaltag/') THEN coalesce(
                                    struct_extract(condition_context, 'principal_tags_known'),
                                    FALSE
                                )
                                WHEN starts_with(normalized_key, 'aws:resourcetag/') THEN coalesce(
                                    struct_extract(condition_context, 'resource_tags_known'),
                                    FALSE
                                )
                                ELSE resolved_value IS NOT NULL
                            END AS known
                        FROM
                            classified
                    )
                SELECT
                    struct_pack(
                        state := CASE
                            WHEN known THEN 'present'
                            ELSE 'unknown'
                        END,
                        resolved_values := coalesce(resolved_values, []::VARCHAR[])
                    )
                FROM
                    resolved
            )
        )
        """
    )
    return


@app.cell
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TEMP MACRO evaluate_condition_operator (
            base_operator,
            set_operator,
            if_exists,
            key_resolution,
            policy_values,
            condition_context
        ) AS (
            (
                WITH
                    operator_settings AS (
                        SELECT
                            base_operator IN (
                                'StringNotEquals',
                                'StringNotEqualsIgnoreCase',
                                'StringNotLike',
                                'ArnNotEquals',
                                'ArnNotLike'
                            ) AS negated
                    ),
                    expected_resolutions AS (
                        SELECT
                            CASE
                                WHEN starts_with(expected, chr(36) || chr(123))
                                AND ends_with(expected, chr(125))
                                AND length(expected) > 3
                                AND NOT contains(
                                    substring(expected, 3, length(expected) - 3),
                                    chr(125)
                                ) THEN resolve_condition_key (
                                    substring(expected, 3, length(expected) - 3),
                                    condition_context
                                )
                                WHEN contains(expected, '$' || chr(123)) THEN struct_pack(
                                    state := 'unknown',
                                    resolved_values := []::VARCHAR[]
                                )
                                ELSE struct_pack(
                                    state := 'present',
                                    resolved_values := [expected]::VARCHAR[]
                                )
                            END AS resolution
                        FROM
                            unnest(policy_values::VARCHAR[]) values (expected)
                    ),
                    expected_summary AS (
                        SELECT
                            coalesce(
                                bool_or(struct_extract(resolution, 'state') = 'unknown'),
                                FALSE
                            ) AS has_unknown
                        FROM
                            expected_resolutions
                    ),
                    expected_values AS (
                        SELECT
                            resolved.expected
                        FROM
                            expected_resolutions
                            CROSS JOIN unnest(
                                struct_extract(resolution, 'resolved_values')
                            ) resolved (expected)
                    ),
                    value_results AS (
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
                            ) AS known_match,
                            expected_summary.has_unknown
                        FROM
                            unnest(struct_extract(key_resolution, 'resolved_values')) context (actual)
                            LEFT JOIN expected_values ON TRUE
                            CROSS JOIN expected_summary
                        GROUP BY
                            actual,
                            expected_summary.has_unknown
                    ),
                    comparison_results AS (
                        SELECT
                            CASE
                                WHEN known_match THEN NOT operator_settings.negated
                                WHEN has_unknown THEN NULL::BOOLEAN
                                ELSE operator_settings.negated
                            END AS comparison_result
                        FROM
                            value_results
                            CROSS JOIN operator_settings
                    ),
                    comparison_summary AS (
                        SELECT
                            count(*) FILTER(
                                WHERE
                                    comparison_result IS TRUE
                            ) AS true_count,
                            count(*) FILTER(
                                WHERE
                                    comparison_result IS FALSE
                            ) AS false_count,
                            count(*) FILTER(
                                WHERE
                                    comparison_result IS NULL
                            ) AS unknown_count
                        FROM
                            comparison_results
                    )
                SELECT
                    CASE
                        WHEN struct_extract(key_resolution, 'state') = 'unknown' THEN NULL::BOOLEAN
                        WHEN base_operator = 'Null' THEN (
                            SELECT
                                coalesce(
                                    bool_or(
                                        (lower(expected) = 'true') = (
                                            len(
                                                struct_extract(key_resolution, 'resolved_values')
                                            ) = 0
                                        )
                                    ),
                                    FALSE
                                )
                            FROM
                                unnest(policy_values::VARCHAR[]) values (expected)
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
                        WHEN len(struct_extract(key_resolution, 'resolved_values')) = 0
                        AND if_exists THEN TRUE
                        WHEN len(struct_extract(key_resolution, 'resolved_values')) = 0
                        AND set_operator = 'ForAllValues' THEN TRUE
                        WHEN len(struct_extract(key_resolution, 'resolved_values')) = 0
                        AND set_operator = 'ForAnyValue' THEN FALSE
                        WHEN len(struct_extract(key_resolution, 'resolved_values')) = 0 THEN (
                            SELECT
                                negated
                            FROM
                                operator_settings
                        )
                        WHEN set_operator = 'ForAllValues' THEN CASE
                            WHEN false_count > 0 THEN FALSE
                            WHEN unknown_count > 0 THEN NULL::BOOLEAN
                            ELSE TRUE
                        END
                        ELSE CASE
                            WHEN true_count > 0 THEN TRUE
                            WHEN unknown_count > 0 THEN NULL::BOOLEAN
                            ELSE FALSE
                        END
                    END
                FROM
                    comparison_summary
            )
        );
        """
    )
    return


@app.cell
def _(
    account_organization_context,
    mo,
    policy_condition_atoms,
    principal_condition_context,
):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TEMP MACRO evaluate_policy_statement_conditions (source_table) AS TABLE (
            WITH
                statements AS (
                    SELECT
                        *
                    FROM
                        query_table (source_table)
                ),
                matched_atoms AS (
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
                            principal_tags := principal_context.tags,
                            principal_tags_known := principal_context.principal_tags_known,
                            resource_account_id := statements.resource_account_id,
                            resource_org_id := resource_organization.org_id,
                            resource_org_paths := resource_organization.org_path,
                            resource_tags := resource_context.tags,
                            resource_tags_known := resource_context.principal_arn IS NOT NULL
                        ) AS condition_context
                    FROM
                        statements
                        JOIN policy_condition_atoms atoms ON atoms.policy_eval_type = statements.evaluation_type
                        AND atoms.statement_id = statements.statement_id
                        LEFT JOIN principal_condition_context principal_context ON principal_context.principal_arn = statements.principal_arn
                        LEFT JOIN principal_condition_context resource_context ON resource_context.principal_arn = statements.resource_arn
                        LEFT JOIN account_organization_context principal_organization ON principal_organization.account_id = statements.principal_account_id
                        LEFT JOIN account_organization_context resource_organization ON resource_organization.account_id = statements.resource_account_id
                    WHERE
                        statements.condition IS NOT NULL
                ),
                atom_results AS (
                    SELECT
                        principal_arn,
                        action,
                        resource_arn,
                        evaluation_type,
                        statement_id,
                        evaluate_condition_operator (
                            base_operator,
                            set_operator,
                            if_exists,
                            resolve_condition_key (context_key, condition_context),
                            policy_values,
                            condition_context
                        ) AS atom_result
                    FROM
                        matched_atoms
                ),
                conditioned_statements AS (
                    SELECT
                        principal_arn,
                        action,
                        resource_arn,
                        evaluation_type,
                        statement_id,
                        CASE
                            WHEN count(*) FILTER(
                                WHERE
                                    atom_result IS FALSE
                            ) > 0 THEN FALSE
                            WHEN count(*) FILTER(
                                WHERE
                                    atom_result IS NULL
                            ) > 0 THEN NULL::BOOLEAN
                            ELSE TRUE
                        END AS condition_result
                    FROM
                        atom_results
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
            FROM
                statements
                LEFT JOIN conditioned_statements conditioned ON conditioned.principal_arn = statements.principal_arn
                AND conditioned.action = statements.action
                AND conditioned.resource_arn = statements.resource_arn
                AND conditioned.evaluation_type = statements.evaluation_type
                AND conditioned.statement_id = statements.statement_id
        )
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    mo.md(r"""
    ### Catalogues
    Creates helper tables containing all aws actions, services and policy conditions
    """)
    return


@app.cell
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TABLE aws.action_catalog AS
        SELECT
            alias as action,
            service as service
        FROM
            read_json_auto('src/openhound_aws/data/aws_actionsv2.json')
        """
    )
    return


@app.cell
def _():
    from openhound_aws.permissions.catalog import PERMISSION_DEFINITIONS
    from openhound_aws.transforms import action_target_rule_rows

    action_resource_type_values = ",\n".join(
        f"({definition.action!r}, {resource_type!r})"
        for definition in PERMISSION_DEFINITIONS
        for resource_type in sorted(definition.resource_types)
    )

    def sql_literal(value):
        if value is None:
            return "NULL"
        if isinstance(value, bool):
            return str(value).upper()
        return repr(value)

    action_target_rule_values = ",\n".join(
        f"({', '.join(sql_literal(value) for value in row)})"
        for row in action_target_rule_rows()
    )
    return action_resource_type_values, action_target_rule_values


@app.cell
def _(action_resource_type_values, mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TABLE aws.action_resource_types AS
        SELECT
            action,
            resource_type
        FROM
            (VALUES {action_resource_type_values}) AS types(action, resource_type)
        """
    )
    return


@app.cell
def _(action_target_rule_values, mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TABLE aws.action_target_rules AS
        SELECT
            *
        FROM
            (VALUES {action_target_rule_values}) AS rules(
                action,
                target_mode,
                evaluation_service,
                evaluation_resource_path,
                evaluation_resource_type,
                evaluation_action_scope,
                evaluation_region_scope,
                preserve_evaluation_target,
                account_local,
                evaluation_parent_resource_type,
                evaluation_resource_suffix
            )
        """
    )
    return


@app.cell
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TABLE aws.authorization_source_rules AS
        SELECT *
        FROM read_json_auto('src/openhound_aws/data/aws_authorization_sources.json')
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    mo.md(r"""
    ## Resources with Identities
    Use the unified resource inventory collected by DLT.
    """)
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE VIEW aws.resources_with_identities AS
        SELECT
            arn,
            owning_account_id,
            region,
            resource_type,
            service
        FROM
            lookup.aws.resources_with_identities
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TEMP VIEW account_evaluation_policy_resources AS
        SELECT
            concat(
                'arn:aws:',
                rules.evaluation_service,
                '::',
                accounts.account_id,
                ':',
                rules.evaluation_resource_path
            ) AS arn,
            accounts.account_id AS owning_account_id,
            'global' AS region,
            rules.evaluation_resource_type AS resource_type,
            rules.evaluation_service AS service,
            CASE
                WHEN rules.evaluation_action_scope = 'action' THEN rules.action
            END AS evaluation_action,
            CASE
                WHEN rules.preserve_evaluation_target THEN rules.action
            END AS preserve_action,
            rules.account_local,
            NULL::VARCHAR AS output_arn,
            NULL::VARCHAR AS output_resource_type
        FROM
            aws.action_target_rules rules
            CROSS JOIN lookup.aws.accounts accounts
        WHERE
            rules.evaluation_resource_path IS NOT NULL
            AND coalesce(rules.evaluation_region_scope, 'global') = 'global';

        CREATE OR REPLACE TEMP VIEW regional_evaluation_policy_resources AS
        WITH account_regions AS (
            SELECT DISTINCT
                owning_account_id AS account_id,
                region
            FROM aws.resources_with_identities
            WHERE region IS NOT NULL
              AND region <> 'global'
        )
        SELECT
            concat(
                'arn:aws:',
                rules.evaluation_service,
                ':',
                regions.region,
                ':',
                regions.account_id,
                ':',
                rules.evaluation_resource_path
            ) AS arn,
            regions.account_id AS owning_account_id,
            regions.region,
            rules.evaluation_resource_type AS resource_type,
            rules.evaluation_service AS service,
            CASE
                WHEN rules.evaluation_action_scope = 'action' THEN rules.action
            END AS evaluation_action,
            CASE
                WHEN rules.preserve_evaluation_target THEN rules.action
            END AS preserve_action,
            rules.account_local,
            NULL::VARCHAR AS output_arn,
            NULL::VARCHAR AS output_resource_type
        FROM
            aws.action_target_rules rules
            JOIN account_regions regions ON TRUE
        WHERE
            rules.evaluation_resource_path IS NOT NULL
            AND rules.evaluation_region_scope = 'regional';

        CREATE OR REPLACE TEMP VIEW parent_evaluation_policy_resources AS
        SELECT
            concat(parents.arn, rules.evaluation_resource_suffix) AS arn,
            parents.owning_account_id,
            parents.region,
            rules.evaluation_resource_type AS resource_type,
            rules.evaluation_service AS service,
            CASE
                WHEN rules.evaluation_action_scope = 'action' THEN rules.action
            END AS evaluation_action,
            CASE
                WHEN rules.preserve_evaluation_target THEN rules.action
            END AS preserve_action,
            rules.account_local,
            parents.arn AS output_arn,
            parents.resource_type AS output_resource_type
        FROM
            aws.action_target_rules rules
            JOIN aws.resources_with_identities parents ON parents.resource_type = rules.evaluation_parent_resource_type
        WHERE
            rules.evaluation_resource_suffix IS NOT NULL;

        CREATE OR REPLACE TEMP VIEW evaluation_policy_resources AS
        SELECT * FROM account_evaluation_policy_resources
        UNION ALL
        SELECT * FROM regional_evaluation_policy_resources
        UNION ALL
        SELECT * FROM parent_evaluation_policy_resources;

        CREATE OR REPLACE TEMP VIEW policy_resources AS
        SELECT
            arn,
            owning_account_id,
            region,
            resource_type,
            service,
            NULL::VARCHAR AS evaluation_action,
            NULL::VARCHAR AS preserve_action,
            FALSE AS account_local
        FROM
            aws.resources_with_identities
        UNION ALL
        SELECT
            concat('arn:aws:iam::', account_id, ':root') AS arn,
            account_id AS owning_account_id,
            'global' AS region,
            'aws:account' AS resource_type,
            'aws' AS service,
            NULL::VARCHAR AS evaluation_action,
            NULL::VARCHAR AS preserve_action,
            FALSE AS account_local
        FROM
            lookup.aws.accounts accounts
            WHERE
                NOT EXISTS (
                    SELECT
                        1
                FROM
                    aws.resources_with_identities resources
                    WHERE
                        resources.resource_type = 'aws:account'
                        AND resources.owning_account_id = accounts.account_id
                )
        UNION ALL
        SELECT
            arn,
            owning_account_id,
            region,
            resource_type,
            service,
            evaluation_action,
            preserve_action,
            account_local
        FROM
            evaluation_policy_resources
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        SELECT
            *
        FROM
            aws.resources_with_identities
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    mo.md(r"""
    ## Normalizing Organization SCP/RCP
    Expand each organization entity to the accounts beneath it, then resolve direct
    SCP and RCP attachments to their effective account scope.
    """)
    return


@app.cell(hide_code=True)
def _(mo):
    mo.md(r"""
    ### Create a unified table for all policies attached to an org account
    Creates a single table for RCPs/SCPs attached to an organizational account / organizational unit
    """)
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TABLE aws.organization_entity_accounts AS
        -- Recursively create a table of account memberships. Each row indicates the source (account/ou) and target account ID. The source data only contains direct memberships, not inherited memberships from parent OUs.
        WITH RECURSIVE entity_accounts AS (
            SELECT
                organization_id,
                child_id AS entity_id,
                child_type AS entity_type,
                child_id AS target_account_id,
                0 AS distance_to_account
            FROM
                lookup.aws.organization_relationships
            WHERE
                child_type = 'ACCOUNT'

            UNION ALL

            SELECT
                relationships.organization_id,
                relationships.parent_id AS entity_id,
                relationships.parent_type AS entity_type,
                entity_accounts.target_account_id,
                entity_accounts.distance_to_account + 1 AS distance_to_account
            FROM
                lookup.aws.organization_relationships relationships
                JOIN entity_accounts ON entity_accounts.organization_id = relationships.organization_id
                AND entity_accounts.entity_id = relationships.child_id
        )
        SELECT DISTINCT
            organization_id,
            entity_id,
            entity_type,
            target_account_id,
            distance_to_account
        FROM
            entity_accounts;
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TABLE aws.organization_policy_attachments AS
        -- First create a combined table for both policy types
        WITH policies AS (
            SELECT
                'scp' AS policy_eval_type,
                account_id AS management_account_id,
                id AS policy_id,
                name AS policy_name,
                content AS policy_document,
                targets
            FROM
                lookup.aws.service_control_policies

            UNION ALL

            SELECT
                'rcp' AS policy_eval_type,
                account_id AS management_account_id,
                id AS policy_id,
                name AS policy_name,
                content AS policy_document,
                targets
            FROM
                lookup.aws.resource_control_policies
        )
        -- Then create a row for each target listed in the policy scope  (matched where the org matches the collected org id)
        SELECT
            policies.policy_eval_type,
            policies.management_account_id,
            organizations.organization ->> '$.Id' AS organization_id,
            policies.policy_id,
            policies.policy_name,
            policies.policy_document,
            target.value ->> '$.TargetId' AS attachment_target_id,
            target.value ->> '$.Type' AS attachment_target_type
        FROM
            policies
            JOIN lookup.aws.organizations organizations ON organizations.account_id = policies.management_account_id,
            -- Expand for each target in the policy attachments
            json_each(COALESCE(policies.targets, CAST('[]' AS JSON))) target;
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TABLE aws.effective_organization_policy_accounts AS
        -- Create final table containing the policy document for each account with the (inheritec) policy content/document attached
        SELECT
            attachments.policy_eval_type,
            attachments.management_account_id,
            attachments.organization_id,
            attachments.policy_id,
            attachments.policy_name,
            attachments.policy_document,
            attachments.attachment_target_id,
            attachments.attachment_target_type,
            entity_accounts.target_account_id,
            entity_accounts.distance_to_account
        FROM
            aws.organization_policy_attachments attachments
            JOIN aws.organization_entity_accounts entity_accounts ON entity_accounts.organization_id = attachments.organization_id
            AND entity_accounts.entity_id = attachments.attachment_target_id
        WHERE
            entity_accounts.target_account_id != attachments.management_account_id;
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        -- Structural policy edges describe direct and inherited attachments. Unlike
        -- policy enforcement, they also retain management-account coverage.
        CREATE OR REPLACE TABLE aws.organization_policy_account_edges AS
        SELECT DISTINCT
            attachments.policy_eval_type,
            attachments.policy_id,
            entity_accounts.target_account_id
        FROM
            aws.organization_policy_attachments attachments
            JOIN aws.organization_entity_accounts entity_accounts ON entity_accounts.organization_id = attachments.organization_id
            AND entity_accounts.entity_id = attachments.attachment_target_id;
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    mo.md(r"""
    ### Unnesting organization statements and patterns
    Unnest each statement and create temporary tables for each action, notAction, resource and notResource
    """)
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TABLE aws.organization_policy_statements AS
        SELECT
            concat_ws(
                ':',
                organization_id,
                policy_eval_type,
                policy_id,
                attachment_target_id,
                target_account_id,
                statement_index
            ) AS statement_id,
            organization_id,
            policy_eval_type,
            target_account_id,
            attachment_target_id,
            policy_id,
            statement_json,
            effect,
            condition,
            has_action,
            has_not_action,
            has_resource,
            has_not_resource
        FROM
            unnest_policy_statements ('aws.effective_organization_policy_accounts')
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TEMP TABLE organization_action_patterns AS
        SELECT
            statement_id,
            pattern AS action_pattern
        FROM
            policy_statement_patterns ('aws.organization_policy_statements', 'Action')
        WHERE
            has_action
            AND NOT has_not_action;
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TEMP TABLE organization_not_action_patterns AS
        SELECT
            statement_id,
            pattern AS not_action_pattern
        FROM
            policy_statement_patterns ('aws.organization_policy_statements', 'NotAction')
        WHERE
            has_not_action
            AND NOT has_action
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TEMP TABLE organization_resource_patterns AS
        SELECT
            statement_id,
            pattern AS resource_pattern
        FROM
            policy_statement_patterns ('aws.organization_policy_statements', 'Resource')
        WHERE
            has_resource
            AND NOT has_not_resource
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TEMP TABLE organization_not_resource_patterns AS
        SELECT
            statement_id,
            pattern AS not_resource_pattern
        FROM
            policy_statement_patterns (
                'aws.organization_policy_statements',
                'NotResource'
            )
        WHERE
            has_not_resource
            AND NOT has_resource;
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    mo.md(r"""
    #### SCP/RCP Action Patterns
    Show how many distinct action patterns are used vs. the total for organizational boundaries (RCP/SCP)
    """)
    return


@app.cell(hide_code=True)
def _(mo, organization_action_patterns):
    organization_action_pattern_stats = mo.sql(
        f"""
        SELECT
            count(DISTINCT action_pattern) AS distinct_patterns,
            count(action_pattern) AS total_patterns
        FROM
            organization_action_patterns
        """,
        output=False
    )
    return (organization_action_pattern_stats,)


@app.cell(hide_code=True)
def _(mo, organization_not_action_patterns):
    organization_not_action_pattern_stats = mo.sql(
        f"""
        SELECT
            count(DISTINCT not_action_pattern) AS distinct_patterns,
            count(not_action_pattern) AS total_patterns
        FROM
            organization_not_action_patterns
        """,
        output=False
    )
    return (organization_not_action_pattern_stats,)


@app.cell(hide_code=True)
def _(
    mo,
    organization_action_pattern_stats,
    organization_not_action_pattern_stats,
):
    org_tap = mo.stat(
        value=organization_action_pattern_stats["total_patterns"][0],
        label="Total Organization Action Patterns",
    )

    org_uap = mo.stat(
        value=organization_action_pattern_stats["distinct_patterns"][0],
        label="Unique Organization Action Patterns",
    )

    org_ntap = mo.stat(
        value=organization_not_action_pattern_stats["total_patterns"][0],
        label="Total Organization NotAction Patterns",
    )

    org_nuap = mo.stat(
        value=organization_not_action_pattern_stats["distinct_patterns"][0],
        label="Unique Organization NotAction Patterns",
    )

    mo.hstack(
        [org_tap, org_uap, org_ntap, org_nuap],
        justify="center",
        gap="2rem",
    )
    return


@app.cell(hide_code=True)
def _(mo):
    mo.md(r"""
    #### SCP/RCP Resource Patterns
    Show how many distinct resource patterns are used vs. the total for organizational boundaries (RCP/SCP)
    """)
    return


@app.cell(hide_code=True)
def _(mo, organization_resource_patterns):
    organization_resource_pattern_stats = mo.sql(
        f"""
        SELECT
            count(DISTINCT resource_pattern) AS distinct_patterns,
            count(resource_pattern) AS total_patterns
        FROM
            organization_resource_patterns
        """,
        output=False
    )
    return (organization_resource_pattern_stats,)


@app.cell(hide_code=True)
def _(mo, organization_not_resource_patterns):
    organization_not_resource_pattern_stats = mo.sql(
        f"""
        SELECT
            count(DISTINCT not_resource_pattern) AS distinct_patterns,
            count(not_resource_pattern) AS total_patterns
        FROM
            organization_not_resource_patterns
        """,
        output=False
    )
    return (organization_not_resource_pattern_stats,)


@app.cell(hide_code=True)
def _(
    mo,
    organization_not_resource_pattern_stats,
    organization_resource_pattern_stats,
):
    org_trp = mo.stat(
        value=organization_resource_pattern_stats["total_patterns"][0],
        label="Total Organization Resource Patterns",
    )

    org_urp = mo.stat(
        value=organization_resource_pattern_stats["distinct_patterns"][0],
        label="Unique Organization Resource Patterns",
    )

    org_ntrp = mo.stat(
        value=organization_not_resource_pattern_stats["total_patterns"][0],
        label="Total Organization NotResource Patterns",
    )

    org_utrp = mo.stat(
        value=organization_not_resource_pattern_stats["distinct_patterns"][0],
        label="Unique Organization NotResource Patterns",
    )

    mo.hstack(
        [org_trp, org_urp, org_ntrp, org_utrp],
        justify="center",
        gap="2rem",
    )
    return


@app.cell(hide_code=True)
def _(mo):
    mo.md(r"""
    ## Normalizing Resource Policies
    Resource policies remain attached to their owning resource and are not expanded across principals.
    """)
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TABLE aws.resource_policy_statements AS
        WITH
            resource_policy_inputs AS (
                SELECT
                    'resource' AS policy_eval_type,
                    policies.resource_arn,
                    policies.resource_type,
                    resources.owning_account_id AS resource_account_id,
                    policies.policy AS policy_document
                FROM
                    lookup.aws.resource_policies policies
                    LEFT JOIN lookup.aws.resources_with_identities resources ON resources.arn = policies.resource_arn
                UNION ALL
                SELECT
                    'role_trust',
                    roles.arn,
                    'iam:role',
                    roles.account_id,
                    roles.assume_role_policy_document
                FROM
                    lookup.aws.roles roles
            )
        SELECT
            concat_ws(':', resource_arn, statement_index) AS statement_id,
            policy_eval_type,
            resource_arn AS policy_resource_arn,
            resource_type,
            resource_account_id,
            statement_json,
            effect,
            principal_json,
            CASE
                WHEN coalesce(
                    json_type(statement_json, '$.NotPrincipal'),
                    'NULL'
                ) != 'NULL' THEN json_extract(
                    statement_json,
                    '$.NotPrincipal'
                )
            END AS not_principal_json,
            condition,
            has_action,
            has_not_action,
            has_resource,
            has_not_resource
        FROM
            unnest_policy_statements ('resource_policy_inputs')
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TABLE aws.resource_policy_action_patterns AS
        SELECT statement_id, pattern AS action_pattern
        FROM policy_statement_patterns(
            'aws.resource_policy_statements',
            'Action'
        )
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TABLE aws.resource_policy_not_action_patterns AS
        SELECT statement_id, pattern AS not_action_pattern
        FROM policy_statement_patterns(
            'aws.resource_policy_statements',
            'NotAction'
        )
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TABLE aws.resource_policy_resource_patterns AS
        SELECT statement_id, pattern AS resource_pattern
        FROM policy_statement_patterns(
            'aws.resource_policy_statements',
            'Resource'
        )
        UNION ALL
        SELECT statement_id, policy_resource_arn
        FROM aws.resource_policy_statements
        WHERE policy_eval_type = 'role_trust'
          AND NOT has_resource
          AND NOT has_not_resource
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TABLE aws.resource_policy_not_resource_patterns AS
        SELECT statement_id, pattern AS not_resource_pattern
        FROM policy_statement_patterns(
            'aws.resource_policy_statements',
            'NotResource'
        )
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    mo.md(r"""
    ## Normalizing Permission boundaries
    """)
    return


@app.cell(hide_code=True)
def _(mo):
    mo.md(r"""
    ### Unnesting permission boundaries statements and patterns
    Unnest each statement and create temporary tables for each action, notAction, resource and notResource
    """)
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TABLE aws.permission_boundary_policies AS
        SELECT
            'permissions_boundary' AS policy_source,
            'permissions_boundary' AS policy_eval_type,
            pb.principal_arn,
            pb.boundary_policy_arn AS policy_identifier,
            to_json(p.policy_document) AS policy_document
        FROM
            lookup.aws.permission_boundaries pb
            LEFT JOIN lookup.aws.policies p ON p.arn = pb.boundary_policy_arn;
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TABLE aws.permission_boundary_statements AS
        SELECT
            concat_ws(
                ':',
                policy_source,
                principal_arn,
                policy_identifier,
                statement_index
            ) AS statement_id,
            policy_source,
            policy_eval_type,
            principal_arn,
            policy_identifier,
            statement_json,
            effect,
            condition,
            has_action,
            has_not_action,
            has_resource,
            has_not_resource
        FROM
            unnest_policy_statements ('aws.permission_boundary_policies')
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TEMP TABLE boundary_action_patterns AS
        SELECT
            statement_id,
            pattern AS action_pattern
        FROM
            policy_statement_patterns ('aws.permission_boundary_statements', 'Action')
        WHERE
            has_action
            AND NOT has_not_action;
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TEMP TABLE boundary_not_action_patterns AS
        SELECT
            statement_id,
            pattern AS not_action_pattern
        FROM
            policy_statement_patterns ('aws.permission_boundary_statements', 'NotAction')
        WHERE
            has_not_action
            AND NOT has_action
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TEMP TABLE boundary_resource_patterns AS
        SELECT
            statement_id,
            pattern AS resource_pattern
        FROM
            policy_statement_patterns ('aws.permission_boundary_statements', 'Resource')
        WHERE
            has_resource
            AND NOT has_not_resource
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TEMP TABLE boundary_not_resource_patterns AS
        SELECT
            statement_id,
            pattern AS not_resource_pattern
        FROM
            policy_statement_patterns (
                'aws.permission_boundary_statements',
                'NotResource'
            )
        WHERE
            has_not_resource
            AND NOT has_resource;
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    mo.md(r"""
    #### Boundary Action Patterns
    Show how many distinct action patterns are used vs. the total for permission boundaries
    """)
    return


@app.cell(hide_code=True)
def _(boundary_action_patterns, mo):
    boundary_action_pattern_stats = mo.sql(
        f"""
        SELECT
            count(DISTINCT action_pattern) AS distinct_patterns,
            count(action_pattern) AS total_patterns
        FROM boundary_action_patterns
        """,
        output=False
    )
    return (boundary_action_pattern_stats,)


@app.cell(hide_code=True)
def _(boundary_not_action_patterns, mo):
    boundary_not_action_pattern_stats = mo.sql(
        f"""
        SELECT
            count(DISTINCT not_action_pattern) AS distinct_patterns,
            count(not_action_pattern) AS total_patterns
        FROM boundary_not_action_patterns
        """,
        output=False
    )
    return (boundary_not_action_pattern_stats,)


@app.cell(hide_code=True)
def _(boundary_action_pattern_stats, boundary_not_action_pattern_stats, mo):
    boundary_tap = mo.stat(
        value=boundary_action_pattern_stats["total_patterns"][0],
        label="Total Boundary Action Patterns",
    )

    boundary_uap = mo.stat(
        value=boundary_action_pattern_stats["distinct_patterns"][0],
        label="Unique Boundary Action Patterns",
    )

    boundary_ntap = mo.stat(
        value=boundary_not_action_pattern_stats["total_patterns"][0],
        label="Total Boundary NotAction Patterns",
    )

    boundary_nuap = mo.stat(
        value=boundary_not_action_pattern_stats["distinct_patterns"][0],
        label="Unique Boundary NotAction Patterns",
    )

    mo.hstack(
        [boundary_tap, boundary_uap, boundary_ntap, boundary_nuap],
        justify="center",
        gap="2rem",
    )
    return


@app.cell(hide_code=True)
def _(mo):
    mo.md(r"""
    #### Boundary Resource Patterns
    Show how many distinct resource patterns are used vs. the total for permission boundaries
    """)
    return


@app.cell(hide_code=True)
def _(boundary_resource_patterns, mo):
    boundary_resource_pattern_stats = mo.sql(
        f"""
        SELECT
            count(DISTINCT resource_pattern) AS distinct_patterns,
            count(resource_pattern) AS total_patterns
        FROM boundary_resource_patterns
        """,
        output=False
    )
    return (boundary_resource_pattern_stats,)


@app.cell(hide_code=True)
def _(boundary_not_resource_patterns, mo):
    boundary_not_resource_pattern_stats = mo.sql(
        f"""
        SELECT
            count(DISTINCT not_resource_pattern) AS distinct_patterns,
            count(not_resource_pattern) AS total_patterns
        FROM boundary_not_resource_patterns
        """,
        output=False
    )
    return (boundary_not_resource_pattern_stats,)


@app.cell(hide_code=True)
def _(
    boundary_not_resource_pattern_stats,
    boundary_resource_pattern_stats,
    mo,
):
    boundary_trp = mo.stat(
        value=boundary_resource_pattern_stats["total_patterns"][0],
        label="Total Boundary Resource Patterns",
    )

    boundary_urp = mo.stat(
        value=boundary_resource_pattern_stats["distinct_patterns"][0],
        label="Unique Boundary Resource Patterns",
    )

    boundary_ntrp = mo.stat(
        value=boundary_not_resource_pattern_stats["total_patterns"][0],
        label="Total Boundary NotResource Patterns",
    )

    boundary_utrp = mo.stat(
        value=boundary_not_resource_pattern_stats["distinct_patterns"][0],
        label="Unique Boundary NotResource Patterns",
    )

    mo.hstack(
        [boundary_trp, boundary_urp, boundary_ntrp, boundary_utrp],
        justify="center",
        gap="2rem",
    )
    return


@app.cell(hide_code=True)
def _(mo):
    mo.md(r"""
    ## Normalizing Principal Policies
    All policies/statements related to principals, ie. users and roles. Groups are automatically expanded/inherited.
    """)
    return


@app.cell(hide_code=True)
def _(mo):
    mo.md(r"""
    ### Create a unified table for all policies
    Creates a single table for attached managed policies, inline policies and inherited policies via groups for users and roles
    """)
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TABLE aws.principal_policies AS
        WITH
            derived_user_group_memberships AS (
                SELECT
                    u.arn AS user_arn,
                    g.arn AS group_arn
                FROM
                    lookup.aws.users u
                    CROSS JOIN json_each (
                        COALESCE(CAST(u.group_list AS JSON), CAST('[]' AS JSON))
                    ) AS gl
                    JOIN lookup.aws.groups g ON g.account_id = u.account_id
                    AND g.group_name = json_extract_string(gl.value, '$')
            )
        SELECT
            'inline' AS policy_source,
            'identity' AS policy_eval_type,
            ip.entity_arn AS principal_arn,
            ip.entity_arn || '/inline-policy/' || ip.policy_name AS policy_identifier,
            to_json(ip.policy_document) AS policy_document
        FROM
            lookup.aws.inline_policies ip
        WHERE
            ip.entity_type IN ('User', 'Role')
        UNION ALL
        SELECT
            'managed' AS policy_source,
            'identity' AS policy_eval_type,
            pa.entity_arn AS principal_arn,
            pa.policy_arn AS policy_identifier,
            to_json(p.policy_document) AS policy_document
        FROM
            lookup.aws.policy_attachments pa
            LEFT JOIN lookup.aws.policies p ON p.arn = pa.policy_arn
        WHERE
            pa.entity_type IN ('User', 'Role')
        UNION ALL
        SELECT
            'group_inline' AS policy_source,
            'identity' AS policy_eval_type,
            dugm.user_arn AS principal_arn,
            dugm.group_arn || '/inline-policy/' || ip.policy_name AS policy_identifier,
            to_json(ip.policy_document) AS policy_document
        FROM
            derived_user_group_memberships dugm
            JOIN lookup.aws.inline_policies ip ON ip.entity_type = 'Group'
            AND ip.entity_arn = dugm.group_arn
        UNION ALL
        SELECT
            'group_managed' AS policy_source,
            'identity' AS policy_eval_type,
            dugm.user_arn AS principal_arn,
            dugm.group_arn || '/managed-policy/' || pa.policy_arn AS policy_identifier,
            to_json(p.policy_document) AS policy_document
        FROM
            derived_user_group_memberships dugm
            JOIN lookup.aws.policy_attachments pa ON pa.entity_type = 'Group'
            AND pa.entity_arn = dugm.group_arn
            LEFT JOIN lookup.aws.policies p ON p.arn = pa.policy_arn
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    mo.md(r"""
    ### Unnesting principal statements and patterns
    Unnest each statement and create temporary tables for each action, notAction, resource and notResource
    """)
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TABLE aws.policy_statements AS
        SELECT
            concat_ws(
                ':',
                policy_source,
                principal_arn,
                policy_identifier,
                statement_index
            ) AS statement_id,
            policy_source,
            policy_eval_type,
            principal_arn,
            policy_identifier,
            statement_json,
            effect,
            condition,
            has_action,
            has_not_action,
            has_resource,
            has_not_resource
        FROM
            unnest_policy_statements ('aws.principal_policies')
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TEMP TABLE action_patterns AS
        SELECT
            statement_id,
            policy_eval_type,
            effect,
            pattern AS action_pattern
        FROM
            policy_statement_patterns ('aws.policy_statements', 'Action')
        WHERE
            has_action
            AND NOT has_not_action
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TEMP TABLE not_action_patterns AS
        SELECT
            statement_id,
            policy_eval_type,
            effect,
            pattern AS not_action_pattern
        FROM
            policy_statement_patterns ('aws.policy_statements', 'NotAction')
        WHERE
            has_not_action
            AND NOT has_action
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TEMP TABLE resource_patterns AS
        SELECT
            statement_id,
            policy_eval_type,
            effect,
            pattern AS resource_pattern
        FROM
            policy_statement_patterns ('aws.policy_statements', 'Resource')
        WHERE
            has_resource
            AND NOT has_not_resource
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TEMP TABLE not_resource_patterns AS
        SELECT
            statement_id,
            policy_eval_type,
            effect,
            pattern AS not_resource_pattern
        FROM
            policy_statement_patterns ('aws.policy_statements', 'NotResource')
        WHERE
            has_not_resource
            AND NOT has_resource
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    mo.md(r"""
    #### Principal Action Patterns
    Show how many distinct action patterns are used vs. the total
    """)
    return


@app.cell(hide_code=True)
def _(action_patterns, mo):
    action_pattern_stats = mo.sql(
        f"""
        SELECT count(distinct action_pattern) as distinct_patterns, count(action_pattern) as total_patterns FROM action_patterns
        """,
        output=False
    )
    return (action_pattern_stats,)


@app.cell(hide_code=True)
def _(mo, not_action_patterns):
    not_action_pattern_stats = mo.sql(
        f"""
        SELECT count(distinct not_action_pattern) as distinct_patterns, count(not_action_pattern) as total_patterns FROM not_action_patterns
        """,
        output=False
    )
    return (not_action_pattern_stats,)


@app.cell(hide_code=True)
def _(action_pattern_stats, mo, not_action_pattern_stats):
    tap = mo.stat(
        value=action_pattern_stats["total_patterns"][0],
        label="Total Action Patterns",
    )

    uap = mo.stat(
        value=action_pattern_stats["distinct_patterns"][0],
        label="Unique Action Patterns",
    )

    ntap = mo.stat(
        value=not_action_pattern_stats["total_patterns"][0],
        label="Total NotAction Patterns",
    )

    nuap = mo.stat(
        value=not_action_pattern_stats["distinct_patterns"][0],
        label="Unique NotAction Patterns",
    )

    mo.hstack([tap, uap, ntap, nuap], justify="center", gap="2rem")
    return


@app.cell(hide_code=True)
def _(mo):
    mo.md(r"""
    #### Principal Resource Selectors
    Show how many distinct resource patterns are used vs. the total.
    """)
    return


@app.cell(hide_code=True)
def _(mo, resource_patterns):
    resource_pattern_stats = mo.sql(
        f"""
        SELECT count(distinct resource_pattern) as distinct_patterns, count(resource_pattern) as total_patterns FROM resource_patterns
        """,
        output=False
    )
    return (resource_pattern_stats,)


@app.cell(hide_code=True)
def _(mo, not_resource_patterns):
    not_resource_pattern_stats = mo.sql(
        f"""
        SELECT count(distinct not_resource_pattern) as distinct_patterns, count(not_resource_pattern) as total_patterns FROM not_resource_patterns
        """,
        output=False
    )
    return (not_resource_pattern_stats,)


@app.cell(hide_code=True)
def _(mo, not_resource_pattern_stats, resource_pattern_stats):
    trp = mo.stat(
        value=resource_pattern_stats["total_patterns"][0],
        label="Total Resource Patterns",
    )

    urp = mo.stat(
        value=resource_pattern_stats["distinct_patterns"][0],
        label="Unique Resource Patterns",
    )

    ntrp = mo.stat(
        value=not_resource_pattern_stats["total_patterns"][0],
        label="Total NotResource Patterns",
    )

    utrp = mo.stat(
        value=not_resource_pattern_stats["distinct_patterns"][0],
        label="Unique NotResource Patterns",
    )

    mo.hstack([trp, urp, ntrp, utrp], justify="center", gap="2rem")
    return


@app.cell(hide_code=True)
def _(mo):
    mo.md(r"""
    ### Principal Resource/action lookups
    Generate (not)action and (not) resource table lookups which contain the resolved actions and resolved resources that match with the policy patterns. For optimizations, base this on a list of distinct patterns and and join the results later. Saves about 50% in execution time
    """)
    return


@app.cell
def _(mo, policy_resources, resource_patterns):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TEMP TABLE matched_resource_patterns AS
        -- Create a table containing all resolved resources patterns based on the combined resources_with_identities table
        WITH
            distinct_resource_patterns AS (
                SELECT DISTINCT
                    resource_pattern
                FROM
                    resource_patterns
            ),
            matched_patterns AS (
                SELECT
                    drp.resource_pattern,
                    r.arn
                FROM
                    distinct_resource_patterns drp
                    JOIN policy_resources r ON drp.resource_pattern = '*'
                    OR r.arn GLOB drp.resource_pattern
            )
        SELECT
            rp.statement_id,
            rp.policy_eval_type,
            rp.effect,
            mp.arn AS resource
        FROM
            resource_patterns rp
            JOIN matched_patterns mp ON mp.resource_pattern = rp.resource_pattern
        """
    )
    return


@app.cell
def _(mo, not_resource_patterns, policy_resources):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TEMP TABLE matched_not_resource_patterns AS
        -- Create a table containing all resolved (not) resources patterns based on the combined resources_with_identities table
        WITH
            distinct_not_resource_patterns AS (
                SELECT DISTINCT
                    not_resource_pattern
                FROM
                    not_resource_patterns
            ),
            matched_patterns AS (
                SELECT
                    dnrp.not_resource_pattern,
                    r.arn
                FROM
                    distinct_not_resource_patterns dnrp
                    JOIN policy_resources r ON NOT (
                        dnrp.not_resource_pattern = '*'
                        OR r.arn GLOB dnrp.not_resource_pattern
                    )
            )
        SELECT
            nrp.statement_id,
            nrp.policy_eval_type,
            nrp.effect,
            mp.arn AS not_resource
        FROM
            not_resource_patterns nrp
            JOIN matched_patterns mp ON mp.not_resource_pattern = nrp.not_resource_pattern
        """
    )
    return


@app.cell
def _(matched_not_resource_patterns, matched_resource_patterns, mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TEMP TABLE matched_resources AS
        SELECT
            statement_id,
            policy_eval_type,
            effect,
            resource
        FROM
            matched_resource_patterns
        UNION ALL
        SELECT
            statement_id,
            policy_eval_type,
            effect,
            not_resource
        FROM
            matched_not_resource_patterns
        """
    )
    return


@app.cell
def _(action_patterns, mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TEMP TABLE matched_action_patterns AS
        -- Resolve only actions supported by the current edge catalog.
        WITH
            distinct_action_patterns AS (
                SELECT DISTINCT
                    action_pattern
                FROM
                    action_patterns ap
            ),
            matched_patterns AS (
                SELECT DISTINCT
                    dap.action_pattern,
                    ac.action
                FROM
                    distinct_action_patterns dap
                    JOIN aws.action_catalog ac ON dap.action_pattern = '*'
                    OR lower(ac.action) GLOB lower(dap.action_pattern)
                    JOIN aws.action_resource_types supported ON supported.action = ac.action
            )
        SELECT
            ap.statement_id,
            ap.policy_eval_type,
            ap.effect,
            mp.action
        FROM
            action_patterns ap
            JOIN matched_patterns mp ON mp.action_pattern = ap.action_pattern
        """
    )
    return


@app.cell
def _(mo, not_action_patterns):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TEMP TABLE matched_not_action_patterns AS
        -- Resolve only not-actions supported by the current edge catalog.
        WITH
            distinct_not_action_patterns AS (
                SELECT DISTINCT
                    not_action_pattern
                FROM
                    not_action_patterns nap
            ),
            matched_patterns AS (
                SELECT DISTINCT
                    dnap.not_action_pattern,
                    ac.action
                FROM
                    distinct_not_action_patterns dnap
                    JOIN aws.action_catalog ac ON NOT (
                        dnap.not_action_pattern = '*'
                        OR lower(ac.action) GLOB lower(dnap.not_action_pattern)
                    )
                    JOIN aws.action_resource_types supported ON supported.action = ac.action
            )
        SELECT
            nap.statement_id,
            nap.policy_eval_type,
            nap.effect,
            mp.action AS not_action
        FROM
            not_action_patterns nap
            JOIN matched_patterns mp ON mp.not_action_pattern = nap.not_action_pattern
        """
    )
    return


@app.cell
def _(
    matched_action_patterns,
    matched_not_action_patterns,
    matched_resources,
    mo,
    policy_resources,
):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TABLE aws.identity_statement_matches AS
        -- Create a table, where each row contains the principal_arn, resource_arn, effect and action
        WITH
            statement_actions AS (
                SELECT
                    statement_id,
                    policy_eval_type,
                    effect,
                    action
                FROM
                    matched_action_patterns
                UNION ALL
                SELECT
                    statement_id,
                    policy_eval_type,
                    effect,
                    not_action AS action
                FROM
                    matched_not_action_patterns
            ),
            statement_resources AS (
                SELECT
                    mr.statement_id,
                    mr.policy_eval_type,
                    mr.effect,
                    mr.resource AS resource_arn,
                    ri.owning_account_id AS resource_account_id,
                    ri.resource_type,
                    ri.evaluation_action,
                    ri.account_local
                FROM
                    matched_resources mr
                    JOIN policy_resources ri ON ri.arn = mr.resource
            )
        SELECT DISTINCT
            ps.principal_arn,
            split_part(ps.principal_arn, ':', 5) AS principal_account_id,
            sa.statement_id,
            ps.policy_source,
            ps.policy_identifier,
            sa.policy_eval_type,
            sa.effect,
            ps.condition,
            sa.action,
            sr.resource_arn,
            sr.resource_account_id,
            sr.resource_type
        FROM
            statement_actions sa
            JOIN statement_resources sr ON sr.statement_id = sa.statement_id
            AND sr.policy_eval_type = sa.policy_eval_type
            AND sr.effect = sa.effect
            JOIN aws.policy_statements ps ON ps.statement_id = sa.statement_id
            JOIN aws.action_resource_types art ON art.action = sa.action
            AND art.resource_type = sr.resource_type
            LEFT JOIN aws.action_target_rules target_rules ON target_rules.action = sa.action
        WHERE
            (
                split_part(sa.action, ':', 1) != 'iam'
                OR split_part(ps.principal_arn, ':', 5) = sr.resource_account_id
            )
            AND (
                NOT sr.account_local
                OR split_part(ps.principal_arn, ':', 5) = sr.resource_account_id
            )
            AND (
                target_rules.target_mode IS DISTINCT FROM 'account'
                OR split_part(ps.principal_arn, ':', 5) = sr.resource_account_id
            )
            AND (
                sr.evaluation_action IS NULL
                OR sr.evaluation_action = sa.action
            )
        """
    )
    return


@app.cell
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE VIEW aws.statement_permission_triples AS
        SELECT
            *
        FROM
            aws.identity_statement_matches
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        SELECT * FROM aws.statement_permission_triples
        """
    )
    return


@app.cell
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TABLE aws.permission_candidates AS
        SELECT DISTINCT
            principal_arn,
            principal_account_id,
            action,
            resource_arn,
            resource_account_id,
            resource_type
        FROM
            aws.identity_statement_matches
        WHERE
            effect = 'Allow'
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    mo.md(r"""
    ## Conditions
    """)
    return


@app.cell
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TEMP VIEW policy_statements_with_conditions AS
        -- Create a table with all statements that contain a condition from policies, boundaries and SCP/RCP
        WITH
            policy_statements AS (
                SELECT
                    policy_eval_type,
                    statement_id,
                    principal_arn,
                    condition
                FROM
                    aws.policy_statements
                UNION ALL
                SELECT
                    policy_eval_type,
                    statement_id,
                    principal_arn,
                    condition
                FROM
                    aws.permission_boundary_statements
                UNION ALL
                SELECT
                    policy_eval_type,
                    statement_id,
                    NULL::VARCHAR AS principal_arn,
                    condition
                FROM
                    aws.organization_policy_statements
                UNION ALL
                SELECT
                    policy_eval_type,
                    statement_id,
                    NULL::VARCHAR AS principal_arn,
                    condition
                FROM
                    aws.resource_policy_statements
            )
        SELECT
            *
        FROM
            policy_statements
        WHERE
            condition IS NOT NULL
        """
    )
    return


@app.cell
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TEMP TABLE policy_condition_atoms AS
        -- Unnest/normalize all conditions from the combined statements
        WITH
            statement_conditions AS (
                SELECT
                    *
                FROM
                    extract_condition_atoms ('policy_statements_with_conditions')
            )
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
        FROM
            statement_conditions
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TEMP VIEW principal_condition_context AS
        SELECT
            arn AS principal_arn,
            account_id,
            'IAMUser' AS principal_type,
            user_name AS username,
            user_id AS userid,
            NULL::VARCHAR AS userid_prefix,
            coalesce(
                json_extract(to_json(users), '$.tags'),
                json('[]')
            ) AS tags,
            TRUE AS principal_tags_known
        FROM
            lookup.aws.users
        UNION ALL
        SELECT
            arn AS principal_arn,
            account_id,
            'AssumedRole' AS principal_type,
            NULL::VARCHAR AS username,
            NULL::VARCHAR AS userid,
            role_id || ':' AS userid_prefix,
            coalesce(
                json_extract(to_json(roles), '$.tags'),
                json('[]')
            ) AS tags,
            FALSE AS principal_tags_known
        FROM
            lookup.aws.roles
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TABLE aws.account_organization_context AS
        WITH
            account_paths AS (
                SELECT
                    target_account_id AS account_id,
                    organization_id,
                    string_agg(
                        entity_id,
                        '/'
                        ORDER BY
                            distance_to_account DESC
                    ) FILTER(
                        WHERE
                            entity_type <> 'ACCOUNT'
                    ) AS hierarchy
                FROM
                    aws.organization_entity_accounts
                GROUP BY
                    target_account_id,
                    organization_id
            )
        SELECT
            paths.account_id,
            paths.organization_id AS org_id,
            paths.organization_id || '/' || paths.hierarchy || '/' AS org_path,
            coalesce(
                organizations.organization ->> '$.ManagementAccountId',
                organizations.organization ->> '$.MasterAccountId'
            ) AS management_account_id
        FROM
            account_paths paths
            LEFT JOIN lookup.aws.organizations organizations ON organizations.organization ->> '$.Id' = paths.organization_id;
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    mo.md(r"""
    ## Evaluating conditions
    """)
    return


@app.cell(hide_code=True)
def _(mo):
    mo.md(r"""
    ### Evaluate principal policies
    """)
    return


@app.cell
def _(mo):
    _df = mo.sql(
        f"""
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
        FROM
            aws.statement_permission_triples
        """
    )
    return


@app.cell
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TEMP TABLE identity_statement_resolutions AS
        SELECT
            *
        FROM
            evaluate_policy_statement_conditions ('identity_policy_statement_matches')
        """
    )
    return


@app.cell
def _(identity_statement_resolutions, mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TEMP TABLE identity_effective_candidates AS
        WITH
            applicable_denies AS (
                SELECT
                    principal_arn,
                    action,
                    resource_arn
                FROM
                    identity_statement_resolutions
                WHERE
                    effect = 'Deny'
                    AND condition_result IS TRUE
            )
        SELECT DISTINCT
            allowed.principal_arn,
            allowed.principal_account_id,
            allowed.action,
            allowed.resource_arn,
            allowed.resource_account_id,
            allowed.resource_type
        FROM
            identity_statement_resolutions allowed
            ANTI JOIN applicable_denies denied ON denied.principal_arn = allowed.principal_arn
            AND denied.action = allowed.action
            AND denied.resource_arn = allowed.resource_arn
        WHERE
            allowed.effect = 'Allow'
            AND allowed.condition_result IS NOT FALSE
        """
    )
    return


@app.cell(hide_code=True)
def _(identity_statement_resolutions, mo):
    _df = mo.sql(
        f"""
        SELECT
            effect,
            condition_result,
            count(*) AS statement_count
        FROM
            identity_statement_resolutions
        GROUP BY
            effect,
            condition_result
        ORDER BY
            effect,
            condition_result
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    mo.md(r"""
    ### Evaluate permission boundaries
    """)
    return


@app.cell
def _(identity_effective_candidates, mo):
    _df = mo.sql(
        f"""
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
        FROM
            identity_effective_candidates candidates
            JOIN aws.permission_boundary_statements statements ON statements.principal_arn = candidates.principal_arn
        """
    )
    return


@app.cell
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TEMP TABLE boundary_statement_matches AS
        SELECT
            *
        FROM
            match_policy_statements (
                'boundary_candidate_statements',
                'boundary_action_patterns',
                'boundary_not_action_patterns',
                'boundary_resource_patterns',
                'boundary_not_resource_patterns'
            )
        """
    )
    return


@app.cell
def _(boundary_statement_matches, mo):
    _df = mo.sql(
        f"""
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
        FROM
            boundary_statement_matches
        """
    )
    return


@app.cell
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TEMP TABLE boundary_statement_resolutions AS
        SELECT
            *
        FROM
            evaluate_policy_statement_conditions ('boundary_policy_statement_matches')
        """
    )
    return


@app.cell(hide_code=True)
def _(
    boundary_statement_matches,
    identity_effective_candidates,
    mo,
    permission_candidates,
):
    _df = mo.sql(
        f"""
        SELECT
            (
                SELECT
                    count(*)
                FROM
                    permission_candidates
            ) AS initial_candidates,
            (
                SELECT
                    count(*)
                FROM
                    identity_effective_candidates
            ) AS identity_candidates,
            (
                SELECT
                    count(*)
                FROM
                    boundary_statement_matches
            ) AS boundary_matches
        """
    )
    return


@app.cell
def _(boundary_statement_resolutions, identity_effective_candidates, mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TEMP TABLE boundary_effective_candidates AS
        WITH
            known_boundary_principals AS (
                SELECT DISTINCT
                    principal_arn
                FROM
                    aws.permission_boundary_policies
                WHERE
                    policy_document IS NOT NULL
            ),
            boundary_decisions AS (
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
                FROM
                    boundary_statement_resolutions
                GROUP BY
                    principal_arn,
                    action,
                    resource_arn
            )
        SELECT
            candidates.*
        FROM
            identity_effective_candidates candidates
            LEFT JOIN known_boundary_principals boundaries ON boundaries.principal_arn = candidates.principal_arn
            LEFT JOIN boundary_decisions decisions ON decisions.principal_arn = candidates.principal_arn
            AND decisions.action = candidates.action
            AND decisions.resource_arn = candidates.resource_arn
        WHERE
            boundaries.principal_arn IS NULL
            OR (
                coalesce(decisions.has_allow, FALSE)
                AND NOT coalesce(decisions.has_deny, FALSE)
            )
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    mo.md(r"""
    ### Generate independent permission sources
    Direct KMS key-policy permissions, KMS grants, controlled same-account Lambda and S3 resource-policy permissions, and public S3 ACL grants enter the shared SCP, RCP, and resource-policy phases here without requiring an identity-policy Allow.
    """)
    return


@app.cell(hide_code=True)
def _(boundary_effective_candidates, mo, policy_resources):
    _df = mo.sql(
        f"""
        -- Independent permission sources do not require an identity-policy Allow.
        -- They enter the shared organization-policy pipeline after identity candidates
        -- have already passed permissions-boundary evaluation.
        CREATE
        OR REPLACE TEMP VIEW known_iam_principals AS
        SELECT arn AS principal_arn,
               account_id AS principal_account_id,
               'user' AS principal_type
        FROM lookup.aws.users
        UNION ALL
        SELECT arn, account_id, 'role'
        FROM lookup.aws.roles;

        CREATE
        OR REPLACE TEMP MACRO direct_principal_matches(
            principal_selector,
            not_principal_selector,
            candidate_principal_arn,
            candidate_account_id,
            allow_wildcard_principal
        ) AS (
            CASE
                WHEN principal_selector IS NOT NULL THEN coalesce(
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
                        WHERE json_extract_string(principals.value, '$') != candidate_account_id
                          AND json_extract_string(principals.value, '$')
                              != 'arn:aws:iam::' || candidate_account_id || ':root'
                          AND (
                              (
                                  allow_wildcard_principal
                                  AND json_extract_string(principals.value, '$') = '*'
                              )
                              OR (
                                  json_extract_string(principals.value, '$') != '*'
                                  AND candidate_principal_arn GLOB json_extract_string(principals.value, '$')
                              )
                          )
                    ),
                    FALSE
                )
                WHEN not_principal_selector IS NOT NULL THEN NOT aws_principal_matches(
                    not_principal_selector,
                    candidate_principal_arn,
                    candidate_account_id
                )
                ELSE FALSE
            END
        );

        CREATE
        OR REPLACE TEMP MACRO is_public_aws_principal(principal_selector) AS (
            CASE
                WHEN json_type(principal_selector) = 'VARCHAR'
                    THEN json_extract_string(principal_selector, '$') = '*'
                WHEN json_type(principal_selector, '$.AWS') = 'VARCHAR'
                    THEN json_extract_string(principal_selector, '$.AWS') = '*'
                WHEN json_type(principal_selector, '$.AWS') = 'ARRAY'
                    THEN EXISTS (
                        SELECT 1
                        FROM json_each(json_extract(principal_selector, '$.AWS')) principals
                        WHERE json_extract_string(principals.value, '$') = '*'
                    )
                ELSE FALSE
            END
        );

        CREATE
        OR REPLACE TEMP TABLE s3_bucket_authorization_context AS
        WITH account_bpa_inputs AS (
            SELECT account_id,
                   json_extract(
                       to_json(blocks),
                       '$.public_access_block_configuration'
                   ) AS public_access_block_configuration
            FROM lookup.aws.s3_account_public_access_blocks blocks
        ), account_bpa AS (
            SELECT account_id,
                   bool_or(coalesce(
                       (public_access_block_configuration ->> '$.BlockPublicAcls')::BOOLEAN,
                       FALSE
                   )) AS block_public_acls,
                   bool_or(coalesce(
                       (public_access_block_configuration ->> '$.IgnorePublicAcls')::BOOLEAN,
                       FALSE
                   )) AS ignore_public_acls,
                   bool_or(coalesce(
                       (public_access_block_configuration ->> '$.BlockPublicPolicy')::BOOLEAN,
                       FALSE
                   )) AS block_public_policy,
                   bool_or(coalesce(
                       (public_access_block_configuration ->> '$.RestrictPublicBuckets')::BOOLEAN,
                       FALSE
                   )) AS restrict_public_buckets
            FROM account_bpa_inputs
            GROUP BY account_id
        ), bucket_inputs AS (
            SELECT buckets.arn,
                   buckets.account_id,
                   buckets.region,
                   json_extract(
                       to_json(buckets),
                       '$.ownership_controls'
                   ) AS ownership_controls,
                   json_extract(
                       to_json(buckets),
                       '$.public_access_block_configuration'
                   ) AS public_access_block_configuration
            FROM lookup.aws.s3_buckets buckets
        )
        SELECT buckets.arn AS bucket_arn,
               buckets.account_id AS bucket_account_id,
               buckets.region,
               buckets.ownership_controls ->> '$.Rules[0].ObjectOwnership'
                   AS object_ownership,
               coalesce(
                   (buckets.public_access_block_configuration ->> '$.BlockPublicAcls')::BOOLEAN,
                   FALSE
               ) OR coalesce(accounts.block_public_acls, FALSE) AS block_public_acls,
               coalesce(
                   (buckets.public_access_block_configuration ->> '$.IgnorePublicAcls')::BOOLEAN,
                   FALSE
               ) OR coalesce(accounts.ignore_public_acls, FALSE) AS ignore_public_acls,
               coalesce(
                   (buckets.public_access_block_configuration ->> '$.BlockPublicPolicy')::BOOLEAN,
                   FALSE
               ) OR coalesce(accounts.block_public_policy, FALSE) AS block_public_policy,
               coalesce(
                   (buckets.public_access_block_configuration ->> '$.RestrictPublicBuckets')::BOOLEAN,
                   FALSE
               ) OR coalesce(accounts.restrict_public_buckets, FALSE)
                   AS restrict_public_buckets,
               EXISTS (
                   SELECT 1
                   FROM aws.resource_policy_statements statements
                   WHERE statements.policy_resource_arn = buckets.arn
                     AND statements.effect = 'Allow'
                     AND is_public_aws_principal(statements.principal_json)
               ) AS has_public_policy
        FROM bucket_inputs buckets
        LEFT JOIN account_bpa accounts
          ON accounts.account_id = buckets.account_id;

        -- These profiles define the narrow cases where a resource-policy Allow can
        -- independently authorize a known same-account IAM principal. Account-root
        -- selectors remain delegation, not direct grants.
        CREATE
        OR REPLACE TEMP VIEW direct_policy_source_actions AS
        SELECT rules.policy_eval_type,
               rules.policy_resource_type,
               rules.resource_type,
               rules.policy_resource_scope,
               actions.action,
               rules.authorization_source,
               rules.allow_wildcard_principal,
               rules.user_boundary_mode,
               rules.role_boundary_mode
        FROM aws.authorization_source_rules rules
        JOIN aws.action_resource_types actions
          ON actions.resource_type = rules.resource_type
         AND (
             rules.action_scope = 'resource_type'
             OR (
                 rules.action_scope = 'action'
                 AND actions.action = rules.action
             )
         );

        CREATE
        OR REPLACE TEMP VIEW direct_policy_allow_candidate_statements AS
        SELECT principals.principal_arn,
               principals.principal_account_id,
               principals.principal_type,
               sources.action,
               targets.arn AS resource_arn,
               targets.owning_account_id AS resource_account_id,
               targets.resource_type,
               sources.authorization_source,
               sources.user_boundary_mode,
               sources.role_boundary_mode,
               sources.action AS candidate_action,
               targets.arn AS candidate_resource_arn,
               statements.policy_eval_type AS constraint_type,
               statements.statement_id AS constraint_statement_id,
               statements.policy_resource_arn AS constraint_policy_identifier,
               statements.policy_resource_arn AS constraint_level_id,
               statements.effect AS constraint_effect,
               statements.condition AS constraint_condition,
               statements.has_action,
               statements.has_not_action,
               statements.has_resource
                   OR statements.policy_eval_type = 'role_trust' AS has_resource,
               statements.has_not_resource
        FROM aws.resource_policy_statements statements
        JOIN direct_policy_source_actions sources
          ON sources.policy_eval_type = statements.policy_eval_type
         AND sources.policy_resource_type = statements.resource_type
        JOIN policy_resources targets
          ON targets.resource_type = sources.resource_type
         AND (
             targets.evaluation_action IS NULL
             OR targets.evaluation_action = sources.action
         )
         AND (
             (
                 sources.policy_resource_scope = 'self'
                 AND targets.arn = statements.policy_resource_arn
             )
             OR (
                 sources.policy_resource_scope = 'descendant'
                 AND starts_with(targets.arn, statements.policy_resource_arn || '/')
             )
         )
        JOIN known_iam_principals principals
          ON principals.principal_account_id = targets.owning_account_id
         AND direct_principal_matches(
                statements.principal_json,
                statements.not_principal_json,
                principals.principal_arn,
                principals.principal_account_id,
                sources.allow_wildcard_principal
             )
        WHERE statements.effect = 'Allow'
          AND (
              statements.policy_eval_type != 'role_trust'
              OR statements.principal_json IS NOT NULL
          );

        CREATE
        OR REPLACE TEMP TABLE direct_policy_statement_matches AS
        SELECT *
        FROM match_policy_statements(
            'direct_policy_allow_candidate_statements',
            'aws.resource_policy_action_patterns',
            'aws.resource_policy_not_action_patterns',
            'aws.resource_policy_resource_patterns',
            'aws.resource_policy_not_resource_patterns'
        );

        CREATE
        OR REPLACE TEMP TABLE direct_policy_candidate_sources AS
        SELECT DISTINCT principal_arn,
                        principal_account_id,
                        action,
                        resource_arn,
                        resource_account_id,
                        resource_type,
                        authorization_source,
                        constraint_statement_id AS source_id,
                        constraint_condition AS source_condition,
                        CASE
                            WHEN principal_type = 'role' THEN role_boundary_mode
                            ELSE user_boundary_mode
                        END AS boundary_mode
        FROM direct_policy_statement_matches;

        -- KMS grant operation names are normalized only for actions represented by the
        -- graph edge catalog.
        CREATE
        OR REPLACE TEMP TABLE kms_grant_candidate_sources AS
        WITH grant_actions(operation, action) AS (
            VALUES
                ('CreateGrant', 'kms:CreateGrant'),
                ('Decrypt', 'kms:Decrypt'),
                ('Encrypt', 'kms:Encrypt'),
                ('GenerateDataKey', 'kms:GenerateDataKey')
        )
        SELECT DISTINCT principals.principal_arn,
                        principals.principal_account_id,
                        actions.action,
                        keys.arn AS resource_arn,
                        keys.account_id AS resource_account_id,
                        'kms:key' AS resource_type,
                        'grant' AS authorization_source,
                        coalesce(grant.value ->> '$.GrantId', 'unknown') AS source_id,
                        CASE
                            WHEN coalesce(json_type(grant.value, '$.Constraints'), 'NULL') != 'NULL'
                                 AND len(json_keys(grant.value, '$.Constraints')) > 0
                                THEN json_extract(grant.value, '$.Constraints')
                        END AS source_condition,
                        'deny_only' AS boundary_mode
        FROM lookup.aws.kms_keys keys,
             json_each(coalesce(keys.grants, '[]'::JSON)) grant,
             json_each(coalesce(json_extract(grant.value, '$.Operations'), '[]'::JSON)) operation
        JOIN grant_actions actions
          ON actions.operation = json_extract_string(operation.value, '$')
        JOIN known_iam_principals principals
          ON principals.principal_arn = (grant.value ->> '$.GranteePrincipal');

        -- Existing public ACL grants are independent resource authorization sources.
        -- BlockPublicAcls affects ACL writes; IgnorePublicAcls controls whether an
        -- already-present public grant participates in authorization.
        CREATE
        OR REPLACE TEMP TABLE s3_acl_candidate_sources AS
        WITH acl_actions(permission, action, resource_type) AS (
            VALUES
                ('READ', 's3:ListBucket', 's3:bucket'),
                ('READ_ACP', 's3:GetBucketAcl', 's3:bucket'),
                ('WRITE', 's3:PutObject', 's3:object'),
                ('WRITE_ACP', 's3:PutBucketAcl', 's3:bucket')
        )
        SELECT DISTINCT principals.principal_arn,
                        principals.principal_account_id,
                        actions.action,
                        CASE actions.resource_type
                            WHEN 's3:object' THEN buckets.arn || '/*'
                            ELSE buckets.arn
                        END AS resource_arn,
                        buckets.account_id AS resource_account_id,
                        actions.resource_type,
                        's3_acl' AS authorization_source,
                        buckets.arn || '/acl/' || grants.key || '/' || actions.action
                            AS source_id,
                        NULL::JSON AS source_condition,
                        'deny_only' AS boundary_mode
        FROM lookup.aws.s3_buckets buckets
        JOIN s3_bucket_authorization_context context
          ON context.bucket_arn = buckets.arn
        CROSS JOIN json_each(coalesce(json_extract(buckets.acl, '$.Grants'), '[]'::JSON)) grants
        JOIN acl_actions actions
          ON (grants.value ->> '$.Permission') = actions.permission
          OR (grants.value ->> '$.Permission') = 'FULL_CONTROL'
        CROSS JOIN known_iam_principals principals
        WHERE context.object_ownership IS DISTINCT FROM 'BucketOwnerEnforced'
          AND NOT context.ignore_public_acls
          AND (grants.value ->> '$.Grantee.Type') = 'Group'
          AND (
              ends_with((grants.value ->> '$.Grantee.URI'), '/AllUsers')
              OR ends_with((grants.value ->> '$.Grantee.URI'), '/AuthenticatedUsers')
          );

        CREATE
        OR REPLACE TEMP TABLE independent_permission_sources AS
        SELECT * FROM direct_policy_candidate_sources
        UNION ALL
        SELECT * FROM kms_grant_candidate_sources
        UNION ALL
        SELECT * FROM s3_acl_candidate_sources;

        CREATE
        OR REPLACE TEMP VIEW independent_boundary_candidate_statements AS
        SELECT sources.*,
               sources.action AS candidate_action,
               sources.resource_arn AS candidate_resource_arn,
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
        FROM independent_permission_sources sources
        JOIN aws.permission_boundary_statements statements
          ON statements.principal_arn = sources.principal_arn;

        CREATE
        OR REPLACE TEMP TABLE independent_boundary_statement_matches AS
        SELECT *
        FROM match_policy_statements(
            'independent_boundary_candidate_statements',
            'boundary_action_patterns',
            'boundary_not_action_patterns',
            'boundary_resource_patterns',
            'boundary_not_resource_patterns'
        );

        CREATE
        OR REPLACE TEMP VIEW independent_boundary_policy_statement_matches AS
        SELECT principal_arn,
               principal_account_id,
               action,
               resource_arn,
               resource_account_id,
               resource_type,
               boundary_mode,
               constraint_type AS evaluation_type,
               constraint_policy_identifier AS evaluation_scope,
               constraint_statement_id AS statement_id,
               constraint_policy_identifier AS policy_identifier,
               constraint_effect AS effect,
               constraint_condition AS condition
        FROM independent_boundary_statement_matches;

        CREATE
        OR REPLACE TEMP TABLE independent_boundary_statement_resolutions AS
        SELECT *
        FROM evaluate_policy_statement_conditions(
            'independent_boundary_policy_statement_matches'
        );

        CREATE
        OR REPLACE TEMP TABLE boundary_effective_independent_sources AS
        WITH known_boundary_principals AS (
            SELECT DISTINCT principal_arn
            FROM aws.permission_boundary_policies
            WHERE policy_document IS NOT NULL
        ), boundary_decisions AS (
            SELECT principal_arn,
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
            FROM independent_boundary_statement_resolutions
            GROUP BY principal_arn, action, resource_arn
        )
        SELECT sources.*
        FROM independent_permission_sources sources
        LEFT JOIN known_boundary_principals boundaries
          ON boundaries.principal_arn = sources.principal_arn
        LEFT JOIN boundary_decisions decisions
          ON decisions.principal_arn = sources.principal_arn
         AND decisions.action = sources.action
         AND decisions.resource_arn = sources.resource_arn
        WHERE boundaries.principal_arn IS NULL
           OR CASE sources.boundary_mode
                  WHEN 'require_allow' THEN
                      coalesce(decisions.has_allow, FALSE)
                      AND NOT coalesce(decisions.has_deny, FALSE)
                  WHEN 'deny_only' THEN NOT coalesce(decisions.has_deny, FALSE)
                  ELSE FALSE
              END;

        CREATE
        OR REPLACE TEMP TABLE independent_permission_candidates AS
        SELECT DISTINCT principal_arn,
                        principal_account_id,
                        action,
                        resource_arn,
                        resource_account_id,
                        resource_type
        FROM boundary_effective_independent_sources;

        CREATE
        OR REPLACE TEMP TABLE organization_input_candidates AS
        SELECT * FROM boundary_effective_candidates
        UNION
        SELECT * FROM independent_permission_candidates;
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    mo.md(r"""
    ### Evaluate organizational SCP boundaries
    """)
    return


@app.cell
def _(mo, organization_input_candidates):
    _df = mo.sql(
        f"""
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
        FROM
            organization_input_candidates candidates
            JOIN aws.organization_policy_statements statements ON statements.target_account_id = candidates.principal_account_id
            AND statements.policy_eval_type = 'scp'
        WHERE
            NOT is_service_linked_role(candidates.principal_arn)
        """
    )
    return


@app.cell
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TEMP TABLE scp_statement_matches AS
        SELECT
            *
        FROM
            match_policy_statements (
                'scp_candidate_statements',
                'organization_action_patterns',
                'organization_not_action_patterns',
                'organization_resource_patterns',
                'organization_not_resource_patterns'
            )
        """
    )
    return


@app.cell
def _(mo, scp_statement_matches):
    _df = mo.sql(
        f"""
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
        FROM
            scp_statement_matches;

        CREATE OR REPLACE TEMP TABLE scp_statement_resolutions AS
        SELECT
            *
        FROM
            evaluate_policy_statement_conditions ('scp_policy_statement_matches')
        """
    )
    return


@app.cell
def _(mo, organization_input_candidates, scp_statement_resolutions):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TEMP TABLE scp_effective_candidates AS
        WITH
            required_scopes AS (
                SELECT
                    target_account_id,
                    count(DISTINCT attachment_target_id) AS required_scope_count
                FROM
                    aws.effective_organization_policy_accounts
                WHERE
                    policy_eval_type = 'scp'
                    AND policy_document IS NOT NULL
                GROUP BY
                    target_account_id
            ),
            scope_decisions AS (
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
                FROM
                    scp_statement_resolutions
                GROUP BY
                    principal_arn,
                    action,
                    resource_arn,
                    evaluation_scope
            ),
            candidate_decisions AS (
                SELECT
                    principal_arn,
                    action,
                    resource_arn,
                    count(*) FILTER(
                        WHERE
                            has_allow
                    ) AS allowed_scope_count,
                    bool_or(has_deny) AS has_deny
                FROM
                    scope_decisions
                GROUP BY
                    principal_arn,
                    action,
                    resource_arn
            )
        SELECT
            candidates.*
        FROM
            organization_input_candidates candidates
            LEFT JOIN required_scopes scopes ON scopes.target_account_id = candidates.principal_account_id
            LEFT JOIN candidate_decisions decisions ON decisions.principal_arn = candidates.principal_arn
            AND decisions.action = candidates.action
            AND decisions.resource_arn = candidates.resource_arn
        WHERE
            is_service_linked_role(candidates.principal_arn)
            OR coalesce(scopes.required_scope_count, 0) = 0
            OR (
                coalesce(decisions.allowed_scope_count, 0) = scopes.required_scope_count
                AND NOT coalesce(decisions.has_deny, FALSE)
            )
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    mo.md(r"""
    ### Evaluate organizational RCP boundaries
    """)
    return


@app.cell
def _(mo, scp_effective_candidates):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TEMP VIEW rcp_candidate_statements AS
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
        FROM
            scp_effective_candidates candidates
            JOIN aws.organization_policy_statements statements ON statements.target_account_id = candidates.resource_account_id
            AND statements.policy_eval_type = 'rcp'
        WHERE
            NOT is_service_linked_role(candidates.principal_arn)
        """
    )
    return


@app.cell
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TEMP TABLE rcp_statement_matches AS
        SELECT
            *
        FROM
            match_policy_statements (
                'rcp_candidate_statements',
                'organization_action_patterns',
                'organization_not_action_patterns',
                'organization_resource_patterns',
                'organization_not_resource_patterns'
            )
        """
    )
    return


@app.cell
def _(mo, rcp_statement_matches):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TEMP VIEW rcp_policy_statement_matches AS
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
        FROM
            rcp_statement_matches
        """
    )
    return


@app.cell
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TEMP TABLE rcp_statement_resolutions AS
        SELECT
            *
        FROM
            evaluate_policy_statement_conditions ('rcp_policy_statement_matches')
        """
    )
    return


@app.cell
def _(mo, rcp_statement_resolutions, scp_effective_candidates):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TEMP TABLE rcp_effective_candidates AS
        WITH
            required_scopes AS (
                SELECT
                    target_account_id,
                    count(DISTINCT attachment_target_id) AS required_scope_count
                FROM
                    aws.effective_organization_policy_accounts
                WHERE
                    policy_eval_type = 'rcp'
                    AND policy_document IS NOT NULL
                GROUP BY
                    target_account_id
            ),
            scope_decisions AS (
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
                FROM
                    rcp_statement_resolutions
                GROUP BY
                    principal_arn,
                    action,
                    resource_arn,
                    evaluation_scope
            ),
            candidate_decisions AS (
                SELECT
                    principal_arn,
                    action,
                    resource_arn,
                    count(*) FILTER(
                        WHERE
                            has_allow
                    ) AS allowed_scope_count,
                    bool_or(has_deny) AS has_deny
                FROM
                    scope_decisions
                GROUP BY
                    principal_arn,
                    action,
                    resource_arn
            )
        SELECT
            candidates.*
        FROM
            scp_effective_candidates candidates
            LEFT JOIN required_scopes scopes ON scopes.target_account_id = candidates.resource_account_id
            LEFT JOIN candidate_decisions decisions ON decisions.principal_arn = candidates.principal_arn
            AND decisions.action = candidates.action
            AND decisions.resource_arn = candidates.resource_arn
        WHERE
            is_service_linked_role(candidates.principal_arn)
            OR coalesce(scopes.required_scope_count, 0) = 0
            OR (
                coalesce(decisions.allowed_scope_count, 0) = scopes.required_scope_count
                AND NOT coalesce(decisions.has_deny, FALSE)
            )
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    mo.md(r"""
    ## Resource policy evaluation
    Match the RCP-filtered candidates against resource policy principals, selectors, and conditions.
    """)
    return


@app.cell(hide_code=True)
def _(mo, rcp_effective_candidates):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TEMP VIEW resource_policy_candidate_statements AS
        SELECT
            candidates.*,
            candidates.action AS candidate_action,
            candidates.resource_arn AS candidate_resource_arn,
            statements.policy_eval_type AS constraint_type,
            statements.statement_id AS constraint_statement_id,
            statements.policy_resource_arn AS constraint_policy_identifier,
            statements.policy_resource_arn AS constraint_level_id,
            statements.effect AS constraint_effect,
            statements.condition AS constraint_condition,
            statements.has_action,
            statements.has_not_action,
            statements.has_resource
                OR statements.policy_eval_type = 'role_trust' AS has_resource,
            statements.has_not_resource
        FROM
            rcp_effective_candidates candidates
            JOIN aws.resource_policy_statements statements ON statements.policy_resource_arn = candidates.resource_arn
            OR (
                statements.resource_type = 's3:bucket'
                AND starts_with(
                    candidates.resource_arn,
                    statements.policy_resource_arn || '/'
                )
            )
        WHERE
            resource_policy_principal_matches(
                statements.principal_json,
                statements.not_principal_json,
                candidates.principal_arn,
                candidates.principal_account_id
            )
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TEMP TABLE resource_policy_statement_matches AS
        SELECT *
        FROM match_policy_statements(
            'resource_policy_candidate_statements',
            'aws.resource_policy_action_patterns',
            'aws.resource_policy_not_action_patterns',
            'aws.resource_policy_resource_patterns',
            'aws.resource_policy_not_resource_patterns'
        )
        """
    )
    return


@app.cell(hide_code=True)
def _(mo, resource_policy_statement_matches):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TEMP VIEW resource_policy_condition_matches AS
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
        FROM
            resource_policy_statement_matches
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TEMP TABLE resource_policy_statement_resolutions AS
        SELECT *
        FROM evaluate_policy_statement_conditions(
            'resource_policy_condition_matches'
        )
        """
    )
    return


@app.cell(hide_code=True)
def _(mo, resource_policy_statement_resolutions):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TEMP TABLE resource_policy_decisions AS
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
        FROM
            resource_policy_statement_resolutions
        GROUP BY
            principal_arn,
            action,
            resource_arn
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    mo.md(r"""
    ## Standard effective permissions
    Finalize identity-derived non-KMS permissions, controlled direct resource-policy sources, and public S3 ACL grants. KMS keys are evaluated in their own service-specific phase below.
    """)
    return


@app.cell(hide_code=True)
def _(
    boundary_effective_candidates,
    boundary_effective_independent_sources,
    identity_statement_resolutions,
    mo,
    rcp_effective_candidates,
    resource_policy_decisions,
    resource_policy_statement_resolutions,
    s3_bucket_authorization_context,
):
    _df = mo.sql(
        f"""
        -- Only identity-policy candidates use the generic IAM authorization rules.
        -- Independent resource-policy sources are finalized separately so the exact
        -- statement that created a candidate must resolve as an applicable Allow.
        CREATE
        OR REPLACE TEMP TABLE standard_iam_effective_permissions AS
        SELECT DISTINCT candidates.principal_arn,
               candidates.principal_account_id,
               candidates.action,
               candidates.resource_arn,
               candidates.resource_account_id,
               candidates.resource_type
        FROM rcp_effective_candidates candidates
        JOIN boundary_effective_candidates identity_candidates
          ON identity_candidates.principal_arn = candidates.principal_arn
         AND identity_candidates.action = candidates.action
         AND identity_candidates.resource_arn = candidates.resource_arn
        LEFT JOIN resource_policy_decisions decisions
          ON decisions.principal_arn = candidates.principal_arn
         AND decisions.action = candidates.action
         AND decisions.resource_arn = candidates.resource_arn
        LEFT JOIN s3_bucket_authorization_context s3_context
          ON s3_context.bucket_arn = CASE candidates.resource_type
              WHEN 's3:object' THEN split_part(candidates.resource_arn, '/', 1)
              WHEN 's3:bucket' THEN candidates.resource_arn
          END
        WHERE candidates.resource_type != 'kms:key'
          AND NOT (
              candidates.resource_type IN ('s3:bucket', 's3:object')
              AND candidates.principal_account_id != candidates.resource_account_id
              AND coalesce(s3_context.restrict_public_buckets, FALSE)
              AND coalesce(s3_context.has_public_policy, FALSE)
          )
          AND (
              (
                  -- The attacker authors the trust policy of a not-yet-created role.
                  -- The synthetic wildcard therefore needs only identity-side authorization.
                  candidates.action = 'sts:AssumeRole'
                  AND (
                      coalesce(decisions.has_allow, FALSE)
                      OR ends_with(candidates.resource_arn, ':role/*')
                  )
                  AND NOT coalesce(decisions.has_deny, FALSE)
              )
              OR (
                  candidates.action != 'sts:AssumeRole'
                  AND (
                      (
                          candidates.principal_account_id = candidates.resource_account_id
                          AND NOT coalesce(decisions.has_deny, FALSE)
                      )
                      OR (
                          candidates.principal_account_id != candidates.resource_account_id
                          AND coalesce(decisions.has_allow, FALSE)
                          AND NOT coalesce(decisions.has_deny, FALSE)
                      )
                  )
              )
          );

        CREATE
        OR REPLACE TEMP TABLE guardrail_effective_independent_sources AS
        SELECT sources.*
        FROM boundary_effective_independent_sources sources
        JOIN rcp_effective_candidates candidates
          ON candidates.principal_arn = sources.principal_arn
         AND candidates.principal_account_id = sources.principal_account_id
         AND candidates.action = sources.action
         AND candidates.resource_arn = sources.resource_arn
         AND candidates.resource_account_id = sources.resource_account_id
         AND candidates.resource_type = sources.resource_type
        LEFT JOIN resource_policy_decisions decisions
          ON decisions.principal_arn = sources.principal_arn
         AND decisions.action = sources.action
         AND decisions.resource_arn = sources.resource_arn
        WHERE NOT coalesce(decisions.has_deny, FALSE)
          AND NOT EXISTS (
              SELECT 1
              FROM identity_statement_resolutions denies
              WHERE denies.principal_arn = sources.principal_arn
                AND denies.action = sources.action
                AND denies.resource_arn = sources.resource_arn
                AND denies.effect = 'Deny'
                AND denies.condition_result IS TRUE
          );

        CREATE
        OR REPLACE TEMP TABLE effective_direct_policy_sources AS
        SELECT sources.*
        FROM guardrail_effective_independent_sources sources
        JOIN resource_policy_statement_resolutions allows
          ON allows.principal_arn = sources.principal_arn
         AND allows.action = sources.action
         AND allows.resource_arn = sources.resource_arn
         AND allows.statement_id = sources.source_id
        WHERE sources.authorization_source IN ('resource_policy', 'key_policy')
          AND allows.effect = 'Allow'
          AND allows.condition_result IS NOT FALSE;

        CREATE
        OR REPLACE TEMP TABLE effective_s3_acl_sources AS
        SELECT sources.*
        FROM guardrail_effective_independent_sources sources
        JOIN s3_bucket_authorization_context context
          ON context.bucket_arn = CASE sources.resource_type
              WHEN 's3:object' THEN split_part(sources.resource_arn, '/', 1)
              ELSE sources.resource_arn
          END
        WHERE sources.authorization_source = 's3_acl'
          AND NOT (
              sources.principal_account_id != sources.resource_account_id
              AND context.restrict_public_buckets
              AND context.has_public_policy
          );

        CREATE
        OR REPLACE TEMP TABLE standard_effective_permissions AS
        SELECT * FROM standard_iam_effective_permissions
        UNION
        SELECT principal_arn,
               principal_account_id,
               action,
               resource_arn,
               resource_account_id,
               resource_type
        FROM effective_direct_policy_sources
        WHERE authorization_source = 'resource_policy'
        UNION
        SELECT principal_arn,
               principal_account_id,
               action,
               resource_arn,
               resource_account_id,
               resource_type
        FROM effective_s3_acl_sources;
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    mo.md(r"""
    ## KMS effective permissions
    Evaluate delegated IAM permissions, same-account direct key-policy permissions, and KMS grants. Independent candidates still pass through SCP and RCP guardrails.
    """)
    return


@app.cell(hide_code=True)
def _(
    boundary_effective_candidates,
    effective_direct_policy_sources,
    guardrail_effective_independent_sources,
    mo,
    rcp_effective_candidates,
    resource_policy_decisions,
):
    _df = mo.sql(
        f"""
        -- IAM-derived candidates require key-policy authorization. Membership in
        -- boundary_effective_candidates distinguishes them from independent sources
        -- that entered the shared SCP/RCP pipeline later.
        CREATE
        OR REPLACE TEMP TABLE kms_iam_effective_permissions AS
        SELECT candidates.principal_arn,
               candidates.principal_account_id,
               candidates.action,
               candidates.resource_arn,
               candidates.resource_account_id,
               candidates.resource_type
        FROM rcp_effective_candidates candidates
        JOIN boundary_effective_candidates identity_candidates
          ON identity_candidates.principal_arn = candidates.principal_arn
         AND identity_candidates.action = candidates.action
         AND identity_candidates.resource_arn = candidates.resource_arn
        JOIN resource_policy_decisions decisions
          ON decisions.principal_arn = candidates.principal_arn
         AND decisions.action = candidates.action
         AND decisions.resource_arn = candidates.resource_arn
        WHERE candidates.resource_type = 'kms:key'
          AND coalesce(decisions.has_allow, FALSE)
          AND NOT coalesce(decisions.has_deny, FALSE);

        -- Direct key-policy sources use the shared exact-statement finalizer from the
        -- resource-policy phase. The authorization-source profile excludes account-root
        -- delegation statements from direct principal grants.
        CREATE
        OR REPLACE TEMP VIEW kms_effective_direct_sources AS
        SELECT *
        FROM effective_direct_policy_sources
        WHERE authorization_source = 'key_policy';

        -- Grants are themselves an Allow mechanism. They need no key-policy Allow but
        -- remain subject to shared organization guardrails and explicit Denies.
        CREATE
        OR REPLACE TEMP TABLE kms_effective_grant_sources AS
        SELECT sources.*
        FROM guardrail_effective_independent_sources sources
        WHERE sources.authorization_source = 'grant';

        CREATE
        OR REPLACE TEMP TABLE kms_effective_permissions AS
        WITH permissions AS (
            SELECT * FROM kms_iam_effective_permissions
            UNION
            SELECT principal_arn,
                   principal_account_id,
                   action,
                   resource_arn,
                   resource_account_id,
                   resource_type
            FROM kms_effective_direct_sources
            UNION
            SELECT principal_arn,
                   principal_account_id,
                   action,
                   resource_arn,
                   resource_account_id,
                   resource_type
            FROM kms_effective_grant_sources
        )
        SELECT permissions.*
        FROM permissions
        JOIN lookup.aws.kms_keys keys
          ON keys.arn = permissions.resource_arn
        WHERE permissions.action NOT IN (
                  'kms:DisableKey',
                  'kms:PutKeyPolicy',
                  'kms:ScheduleKeyDeletion'
              )
           OR (keys.key_metadata ->> '$.KeyManager') = 'CUSTOMER';
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    mo.md(r"""
    ## Final output
    Combine the generic and service-specific effective permission tables before materializing condition evidence.
    """)
    return


@app.cell(hide_code=True)
def _(kms_effective_permissions, mo, standard_effective_permissions):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TABLE aws.final_permission_triples AS
        SELECT * FROM standard_effective_permissions
        UNION
        SELECT * FROM kms_effective_permissions
        """
    )
    return


@app.cell(hide_code=True)
def _(
    boundary_statement_resolutions,
    identity_statement_resolutions,
    independent_boundary_statement_resolutions,
    kms_effective_grant_sources,
    mo,
    rcp_statement_resolutions,
    resource_policy_statement_resolutions,
    scp_statement_resolutions,
):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TABLE aws.final_permission_condition_evidence AS
        WITH
            resolutions AS (
                SELECT
                    *
                FROM
                    identity_statement_resolutions
                UNION ALL
                SELECT
                    *
                FROM
                    boundary_statement_resolutions
                UNION ALL
                SELECT
                    * EXCLUDE (boundary_mode)
                FROM
                    independent_boundary_statement_resolutions
                WHERE
                    boundary_mode = 'require_allow'
                UNION ALL
                SELECT
                    *
                FROM
                    scp_statement_resolutions
                UNION ALL
                SELECT
                    *
                FROM
                    rcp_statement_resolutions
                UNION ALL
                SELECT
                    *
                FROM
                    resource_policy_statement_resolutions
            ),
            evidence AS (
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
                FROM
                    resolutions unresolved
                WHERE
                    unresolved.effect = 'Allow'
                    AND unresolved.condition_result IS NULL
                    AND NOT EXISTS (
                        SELECT
                            1
                        FROM
                            resolutions resolved
                        WHERE
                            resolved.principal_arn = unresolved.principal_arn
                            AND resolved.action = unresolved.action
                            AND resolved.resource_arn = unresolved.resource_arn
                            AND resolved.evaluation_type = unresolved.evaluation_type
                            AND resolved.evaluation_scope IS NOT DISTINCT FROM unresolved.evaluation_scope
                            AND resolved.effect = 'Allow'
                            AND resolved.condition_result IS TRUE
                    )
            ),
            grant_evidence AS (
                SELECT
                    grants.principal_arn,
                    grants.action,
                    grants.resource_arn,
                    'kms_grant'::VARCHAR AS evaluation_type,
                    grants.resource_arn AS evaluation_scope,
                    grants.source_id AS statement_id,
                    grants.source_id AS policy_identifier,
                    grants.source_condition AS condition,
                    'unknown'::VARCHAR AS resolution,
                    TRUE AS defaulted
                FROM
                    kms_effective_grant_sources grants
                WHERE
                    grants.source_condition IS NOT NULL
            )
        SELECT DISTINCT
            evidence.*
        FROM
            evidence
            SEMI JOIN aws.final_permission_triples permissions ON permissions.principal_arn = evidence.principal_arn
            AND permissions.action = evidence.action
            AND permissions.resource_arn = evidence.resource_arn
        UNION
        SELECT
            *
        FROM
            grant_evidence
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        -- External role trust is an account-level declaration. Aggregate every
        -- role trust and fan wildcard selectors out over collected accounts.
        CREATE OR REPLACE TABLE aws.external_role_trust_accounts AS
        WITH
            trust_principals AS (
                SELECT
                    statements.resource_account_id AS source_account_id,
                    json_extract_string(principal.value, '$') AS principal_selector
                FROM
                    aws.resource_policy_statements statements
                    CROSS JOIN json_each(
                        CASE
                            WHEN json_type(statements.principal_json) = 'VARCHAR' THEN json_array(statements.principal_json)
                            WHEN json_type(statements.principal_json, '$.AWS') = 'ARRAY' THEN json_extract(statements.principal_json, '$.AWS')
                            WHEN json_type(statements.principal_json, '$.AWS') = 'VARCHAR' THEN json_array(json_extract(statements.principal_json, '$.AWS'))
                            ELSE '[]'::JSON
                        END
                    ) principal
                WHERE
                    statements.policy_eval_type = 'role_trust'
                    AND statements.effect = 'Allow'
                    AND (
                        (
                            statements.has_action
                            AND EXISTS (
                                SELECT
                                    1
                                FROM
                                    aws.resource_policy_action_patterns patterns
                                WHERE
                                    patterns.statement_id = statements.statement_id
                                    AND (
                                        patterns.action_pattern = '*'
                                        OR lower('sts:AssumeRole') GLOB lower(patterns.action_pattern)
                                    )
                            )
                        )
                        OR (
                            statements.has_not_action
                            AND NOT EXISTS (
                                SELECT
                                    1
                                FROM
                                    aws.resource_policy_not_action_patterns patterns
                                WHERE
                                    patterns.statement_id = statements.statement_id
                                    AND (
                                        patterns.not_action_pattern = '*'
                                        OR lower('sts:AssumeRole') GLOB lower(patterns.not_action_pattern)
                                    )
                            )
                        )
                    )
            )
        SELECT DISTINCT
            trusts.source_account_id,
            accounts.account_id AS trusted_account_id
        FROM
            trust_principals trusts
            CROSS JOIN lookup.aws.accounts accounts
        WHERE
            trusts.source_account_id != accounts.account_id
            AND (
                trusts.principal_selector = '*'
                OR (
                    regexp_full_match(trusts.principal_selector, '[0-9]{12}')
                    AND trusts.principal_selector = accounts.account_id
                )
                OR (
                    starts_with(trusts.principal_selector, 'arn:')
                    AND split_part(trusts.principal_selector, ':', 5) != ''
                    AND accounts.account_id GLOB split_part(
                        trusts.principal_selector,
                        ':',
                        5
                    )
                )
            );
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        -- Match EKS OIDC issuers to Federated principals in role trust policies.
        SET VARIABLE eks_cluster_input_query = (
            SELECT CASE
                WHEN EXISTS (
                    SELECT 1
                    FROM information_schema.tables
                    WHERE table_catalog = 'lookup'
                      AND table_schema = 'aws'
                      AND table_name = 'eks_clusters'
                ) THEN 'SELECT arn, identity FROM lookup.aws.eks_clusters'
                ELSE 'SELECT NULL::VARCHAR AS arn, NULL::JSON AS identity WHERE FALSE'
            END
        );

        CREATE OR REPLACE TABLE aws.eks_irsa_role_edges AS
        WITH
            cluster_issuers AS (
                SELECT
                    arn AS cluster_arn,
                    rtrim(
                        replace(identity ->> '$.oidc.issuer', 'https://', ''),
                        '/'
                    ) AS issuer_path
                FROM
                    query(getvariable('eks_cluster_input_query'))
                WHERE
                    identity ->> '$.oidc.issuer' IS NOT NULL
            ),
            federated_trusts AS (
                SELECT
                    statements.statement_id,
                    statements.policy_resource_arn AS role_arn,
                    statements.condition,
                    json_extract_string(federated.value, '$') AS federated_principal
                FROM
                    aws.resource_policy_statements statements
                    CROSS JOIN json_each(
                        CASE
                            WHEN json_type(statements.principal_json, '$.Federated') = 'ARRAY' THEN json_extract(statements.principal_json, '$.Federated')
                            WHEN json_type(statements.principal_json, '$.Federated') = 'VARCHAR' THEN json_array(json_extract(statements.principal_json, '$.Federated'))
                            ELSE '[]'::JSON
                        END
                    ) federated
                WHERE
                    statements.policy_eval_type = 'role_trust'
                    AND statements.effect = 'Allow'
                    AND (
                        (
                            statements.has_action
                            AND EXISTS (
                                SELECT
                                    1
                                FROM
                                    aws.resource_policy_action_patterns patterns
                                WHERE
                                    patterns.statement_id = statements.statement_id
                                    AND (
                                        patterns.action_pattern = '*'
                                        OR lower('sts:AssumeRoleWithWebIdentity') GLOB lower(patterns.action_pattern)
                                    )
                            )
                        )
                        OR (
                            statements.has_not_action
                            AND NOT EXISTS (
                                SELECT
                                    1
                                FROM
                                    aws.resource_policy_not_action_patterns patterns
                                WHERE
                                    patterns.statement_id = statements.statement_id
                                    AND (
                                        patterns.not_action_pattern = '*'
                                        OR lower('sts:AssumeRoleWithWebIdentity') GLOB lower(patterns.not_action_pattern)
                                    )
                            )
                        )
                    )
            )
        SELECT DISTINCT
            clusters.cluster_arn,
            trusts.role_arn,
            coalesce(trusts.condition::VARCHAR, '') AS conditions
        FROM
            cluster_issuers clusters
            JOIN federated_trusts trusts ON ends_with(
                trusts.federated_principal,
                ':oidc-provider/' || clusters.issuer_path
            );
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        -- Resolve SSM parameter KeyId values once. DescribeParameters may return a
        -- key ARN, key ID, alias name, or alias ARN.
        CREATE OR REPLACE TABLE aws.ssm_parameter_encryption AS
        WITH
            parameter_metadata AS (
                SELECT
                    coalesce(
                        parameter ->> '$.ARN',
                        concat(
                            'arn:aws:ssm:',
                            region,
                            ':',
                            account_id,
                            ':parameter',
                            CASE
                                WHEN starts_with(parameter ->> '$.Name', '/') THEN parameter ->> '$.Name'
                                ELSE '/' || (parameter ->> '$.Name')
                            END
                        )
                    ) AS parameter_arn,
                    account_id,
                    region,
                    parameter ->> '$.Type' AS parameter_type,
                    parameter ->> '$.KeyId' AS key_id
                FROM
                    lookup.aws.ssm_parameters
            ),
            key_identifiers AS (
                SELECT
                    keys.account_id,
                    keys.region,
                    keys.arn AS key_arn,
                    keys.key_metadata ->> '$.KeyId' AS native_key_id,
                    keys.key_metadata ->> '$.KeyManager' AS key_manager,
                    json_extract_string(alias.value, '$.AliasName') AS alias_name,
                    json_extract_string(alias.value, '$.AliasArn') AS alias_arn
                FROM
                    lookup.aws.kms_keys keys
                    LEFT JOIN json_each(
                        coalesce(keys.aliases, '[]'::JSON)
                    ) alias ON TRUE
            )
        SELECT DISTINCT
            parameters.parameter_arn,
            parameters.parameter_type,
            parameters.key_id,
            keys.key_arn,
            keys.key_manager
        FROM
            parameter_metadata parameters
            LEFT JOIN key_identifiers keys ON keys.account_id = parameters.account_id
            AND keys.region = parameters.region
            AND parameters.key_id IN (
                keys.key_arn,
                keys.native_key_id,
                keys.alias_name,
                keys.alias_arn
            )
        """
    )
    return


@app.cell(hide_code=True)
def _(
    boundary_effective_candidates,
    boundary_statement_resolutions,
    identity_statement_resolutions,
    mo,
    rcp_effective_candidates,
    rcp_statement_resolutions,
    scp_statement_resolutions,
):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TABLE aws.pretrust_assume_role_edges AS
        WITH
            permissions AS (
                SELECT DISTINCT
                    rcp.*
                FROM
                    rcp_effective_candidates rcp
                    JOIN boundary_effective_candidates identity USING (
                        principal_arn,
                        principal_account_id,
                        action,
                        resource_arn,
                        resource_account_id,
                        resource_type
                    )
                    SEMI JOIN aws.final_permission_triples updates ON updates.principal_arn = rcp.principal_arn
                    AND updates.action = 'iam:UpdateAssumeRolePolicy'
                    AND updates.resource_arn = rcp.resource_arn
                WHERE
                    rcp.action = 'sts:AssumeRole'
                    AND rcp.principal_arn != rcp.resource_arn
            ),
            resolutions AS (
                SELECT
                    *
                FROM
                    identity_statement_resolutions
                UNION ALL
                SELECT
                    *
                FROM
                    boundary_statement_resolutions
                UNION ALL
                SELECT
                    *
                FROM
                    scp_statement_resolutions
                UNION ALL
                SELECT
                    *
                FROM
                    rcp_statement_resolutions
            ),
            evidence AS (
                SELECT
                    unresolved.principal_arn,
                    unresolved.resource_arn,
                    unresolved.evaluation_type,
                    unresolved.evaluation_scope,
                    unresolved.statement_id,
                    unresolved.policy_identifier,
                    unresolved.condition,
                    'unknown'::VARCHAR AS resolution,
                    TRUE AS defaulted
                FROM
                    resolutions unresolved
                    SEMI JOIN permissions ON permissions.principal_arn = unresolved.principal_arn
                    AND permissions.action = unresolved.action
                    AND permissions.resource_arn = unresolved.resource_arn
                WHERE
                    unresolved.effect = 'Allow'
                    AND unresolved.condition_result IS NULL
                    AND NOT EXISTS (
                        SELECT
                            1
                        FROM
                            resolutions resolved
                        WHERE
                            resolved.principal_arn = unresolved.principal_arn
                            AND resolved.action = unresolved.action
                            AND resolved.resource_arn = unresolved.resource_arn
                            AND resolved.evaluation_type = unresolved.evaluation_type
                            AND resolved.evaluation_scope IS NOT DISTINCT FROM unresolved.evaluation_scope
                            AND resolved.effect = 'Allow'
                            AND resolved.condition_result IS TRUE
                    )
            ),
            scope_evidence AS (
                SELECT
                    principal_arn,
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
                        )
                        ORDER BY
                            statement_id
                    ) AS alternatives
                FROM
                    evidence
                GROUP BY
                    principal_arn,
                    resource_arn,
                    evaluation_type,
                    evaluation_scope
            ),
            condition_metadata AS (
                SELECT
                    principal_arn,
                    resource_arn,
                    to_json(
                        list(
                            struct_pack(
                                evaluation_type := evaluation_type,
                                evaluation_scope := evaluation_scope,
                                alternatives := alternatives
                            )
                            ORDER BY
                                evaluation_type,
                                evaluation_scope
                        )
                    )::VARCHAR AS conditions
                FROM
                    scope_evidence
                GROUP BY
                    principal_arn,
                    resource_arn
            )
        SELECT
            permissions.principal_arn,
            permissions.resource_arn AS role_arn,
            coalesce(metadata.conditions, '') AS conditions
        FROM
            permissions
            LEFT JOIN condition_metadata metadata ON metadata.principal_arn = permissions.principal_arn
            AND metadata.resource_arn = permissions.resource_arn;
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TABLE aws.principal_managed_policy_attachments AS
        WITH memberships AS (
            SELECT
                users.arn AS user_arn,
                groups.arn AS group_arn
            FROM
                lookup.aws.users users,
                json_each(coalesce(users.group_list, '[]'::JSON)) membership
                JOIN lookup.aws.groups groups ON groups.account_id = users.account_id
                AND groups.group_name = json_extract_string(membership.value, '$')
        )
        SELECT DISTINCT
            attachments.entity_arn AS principal_arn,
            attachments.policy_arn
        FROM
            lookup.aws.policy_attachments attachments
        WHERE
            attachments.entity_type IN ('User', 'Role')
            AND split_part(attachments.policy_arn, ':', 5) != 'aws'
        UNION
        SELECT DISTINCT
            memberships.user_arn,
            attachments.policy_arn
        FROM
            memberships
            JOIN lookup.aws.policy_attachments attachments ON attachments.entity_type = 'Group'
            AND attachments.entity_arn = memberships.group_arn
        WHERE
            split_part(attachments.policy_arn, ':', 5) != 'aws';
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TABLE aws.role_trust_statements AS
        SELECT
            statements.policy_resource_arn AS arn,
            roles.role_name,
            statements.effect,
            'sts:AssumeRole' AS action,
            statements.condition,
            statements.principal_json AS principal
        FROM
            aws.resource_policy_statements statements
            JOIN lookup.aws.roles roles ON roles.arn = statements.policy_resource_arn
        WHERE
            statements.policy_eval_type = 'role_trust'
            AND (
                (
                    statements.has_action
                    AND EXISTS (
                        SELECT
                            1
                        FROM
                            aws.resource_policy_action_patterns patterns
                        WHERE
                            patterns.statement_id = statements.statement_id
                            AND (
                                patterns.action_pattern = '*'
                                OR lower('sts:AssumeRole') GLOB lower(patterns.action_pattern)
                            )
                    )
                )
                OR (
                    statements.has_not_action
                    AND NOT EXISTS (
                        SELECT
                            1
                        FROM
                            aws.resource_policy_not_action_patterns patterns
                        WHERE
                            patterns.statement_id = statements.statement_id
                            AND (
                                patterns.not_action_pattern = '*'
                                OR lower('sts:AssumeRole') GLOB lower(patterns.not_action_pattern)
                            )
                    )
                )
            );
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TABLE aws.used_policies AS
        SELECT
            policy_arn
        FROM
            lookup.aws.policy_attachments
        WHERE
            policy_arn IS NOT NULL
        UNION
        SELECT
            boundary_policy_arn
        FROM
            lookup.aws.permission_boundaries
        WHERE
            boundary_policy_arn IS NOT NULL;
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TABLE aws.instance_profile_roles AS
        SELECT DISTINCT
            roles.account_id,
            json_extract_string(profiles.value, '$.Arn') AS instance_profile_arn,
            roles.arn AS role_arn
        FROM
            lookup.aws.roles roles
            CROSS JOIN json_each(
                coalesce(roles.instance_profile_list, '[]'::JSON)
            ) profiles
        WHERE
            json_extract_string(profiles.value, '$.Arn') IS NOT NULL;
        """
    )
    return


@app.cell(hide_code=True)
def _(evaluation_policy_resources, mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TABLE aws.principal_permission_edges AS
        WITH
            normalized_permissions AS (
                SELECT DISTINCT
                    permissions.principal_arn,
                    permissions.principal_account_id,
                    permissions.action,
                    CASE
                        WHEN target_rules.target_mode = 'account' THEN concat(
                            'arn:aws:iam::',
                            permissions.principal_account_id,
                            ':root'
                        )
                        WHEN target_rules.target_mode = 'parent'
                            AND evaluation_targets.output_arn IS NOT NULL
                            THEN evaluation_targets.output_arn
                        ELSE permissions.resource_arn
                    END AS resource_arn,
                    CASE
                        WHEN target_rules.target_mode = 'account' THEN permissions.principal_account_id
                        ELSE permissions.resource_account_id
                    END AS resource_account_id,
                    CASE
                        WHEN target_rules.target_mode = 'account' THEN 'aws:account'
                        WHEN target_rules.target_mode = 'parent'
                            AND evaluation_targets.output_resource_type IS NOT NULL
                            THEN evaluation_targets.output_resource_type
                        ELSE permissions.resource_type
                    END AS resource_type
                FROM
                    aws.final_permission_triples permissions
                    LEFT JOIN aws.action_target_rules target_rules ON target_rules.action = permissions.action
                    LEFT JOIN evaluation_policy_resources evaluation_targets ON evaluation_targets.arn = permissions.resource_arn
                    AND evaluation_targets.evaluation_action = permissions.action
                WHERE
                    permissions.action != 'sts:AssumeRole'
                    OR permissions.principal_arn != permissions.resource_arn
                -- Preserve selector proof for composites in addition to the account edge.
                UNION
                SELECT DISTINCT
                    permissions.principal_arn,
                    permissions.principal_account_id,
                    permissions.action,
                    permissions.resource_arn,
                    permissions.resource_account_id,
                    permissions.resource_type
                FROM
                    aws.final_permission_triples permissions
                    JOIN evaluation_policy_resources targets ON targets.arn = permissions.resource_arn
                    AND targets.preserve_action = permissions.action
            ),
            normalized_evidence AS (
                SELECT DISTINCT
                    evidence.principal_arn,
                    evidence.action,
                    CASE
                        WHEN target_rules.target_mode = 'account' THEN concat(
                            'arn:aws:iam::',
                            permissions.principal_account_id,
                            ':root'
                        )
                        WHEN target_rules.target_mode = 'parent'
                            AND evaluation_targets.output_arn IS NOT NULL
                            THEN evaluation_targets.output_arn
                        ELSE evidence.resource_arn
                    END AS resource_arn,
                    evidence.evaluation_type,
                    evidence.evaluation_scope,
                    evidence.statement_id,
                    evidence.policy_identifier,
                    evidence.condition,
                    evidence.resolution,
                    evidence.defaulted
                FROM
                    aws.final_permission_condition_evidence evidence
                    JOIN aws.final_permission_triples permissions ON permissions.principal_arn = evidence.principal_arn
                    AND permissions.action = evidence.action
                    AND permissions.resource_arn = evidence.resource_arn
                    LEFT JOIN aws.action_target_rules target_rules ON target_rules.action = evidence.action
                    LEFT JOIN evaluation_policy_resources evaluation_targets ON evaluation_targets.arn = evidence.resource_arn
                    AND evaluation_targets.evaluation_action = evidence.action
                -- Attach the same unresolved evidence to the preserved wildcard proof.
                UNION
                SELECT DISTINCT
                    evidence.principal_arn,
                    evidence.action,
                    evidence.resource_arn,
                    evidence.evaluation_type,
                    evidence.evaluation_scope,
                    evidence.statement_id,
                    evidence.policy_identifier,
                    evidence.condition,
                    evidence.resolution,
                    evidence.defaulted
                FROM
                    aws.final_permission_condition_evidence evidence
                    JOIN evaluation_policy_resources targets ON targets.arn = evidence.resource_arn
                    AND targets.preserve_action = evidence.action
            ),
            scope_evidence AS (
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
                        )
                        ORDER BY
                            statement_id
                    ) AS alternatives
                FROM
                    normalized_evidence
                GROUP BY
                    principal_arn,
                    action,
                    resource_arn,
                    evaluation_type,
                    evaluation_scope
            ),
            condition_metadata AS (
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
                            )
                            ORDER BY
                                evaluation_type,
                                evaluation_scope
                        )
                    )::VARCHAR AS conditions
                FROM
                    scope_evidence
                GROUP BY
                    principal_arn,
                    action,
                    resource_arn
            )
        SELECT
            permissions.principal_arn,
            permissions.principal_account_id,
            permissions.action,
            permissions.resource_arn,
            permissions.resource_account_id,
            permissions.resource_type,
            coalesce(metadata.conditions, '') AS conditions
        FROM
            normalized_permissions permissions
            LEFT JOIN condition_metadata metadata ON metadata.principal_arn = permissions.principal_arn
            AND metadata.action = permissions.action
            AND metadata.resource_arn = permissions.resource_arn
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        SELECT * FROM aws.principal_permission_edges;
        """
    )
    return


@app.cell
def _():
    return


if __name__ == "__main__":
    app.run()
