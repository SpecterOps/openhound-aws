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
                json_type(statement.value, '$.Action') IS NOT NULL AS has_action,
                json_type(statement.value, '$.NotAction') IS NOT NULL AS has_not_action,
                json_type(statement.value, '$.Resource') IS NOT NULL AS has_resource,
                json_type(statement.value, '$.NotResource') IS NOT NULL AS has_not_resource,
                CASE
                    WHEN coalesce(json_type(statement.value, '$.Principal'), 'NULL') != 'NULL' THEN json_extract(statement.value, '$.Principal')
                END AS principal_json,
                CASE
                    WHEN coalesce(json_type(statement.value, '$.Condition'), 'NULL') != 'NULL' THEN json_extract(statement.value, '$.Condition')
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
                        WHEN json_type(statements.statement_json, '$.' || selector_name) IS NOT NULL THEN json_array(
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
                                    OR pairs.candidate_action GLOB patterns.action_pattern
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
                                    OR pairs.candidate_action GLOB patterns.not_action_pattern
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
        CREATE OR REPLACE TEMP MACRO resolve_condition_key (condition_key, condition_context) AS (
            (
                WITH
                    resolved AS (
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
                            END::VARCHAR AS resolved_value,
                            CASE lower(condition_key)
                                WHEN 'aws:principalarn' THEN CASE
                                    WHEN struct_extract(condition_context, 'principal_arn') IS NOT NULL THEN 'present'
                                    ELSE 'unknown'
                                END
                                WHEN 'aws:principalaccount' THEN CASE
                                    WHEN struct_extract(condition_context, 'principal_account_id') IS NOT NULL THEN 'present'
                                    ELSE 'unknown'
                                END
                                WHEN 'aws:principalorgid' THEN CASE
                                    WHEN struct_extract(condition_context, 'principal_org_id') IS NOT NULL THEN 'present'
                                    WHEN struct_extract(condition_context, 'principal_org_known') THEN 'absent'
                                    ELSE 'unknown'
                                END
                                WHEN 'aws:principalorgpaths' THEN CASE
                                    WHEN struct_extract(condition_context, 'principal_org_paths') IS NOT NULL THEN 'present'
                                    WHEN struct_extract(condition_context, 'principal_org_known') THEN 'absent'
                                    ELSE 'unknown'
                                END
                                WHEN 'aws:principaltype' THEN CASE
                                    WHEN struct_extract(condition_context, 'principal_type') IS NOT NULL THEN 'present'
                                    ELSE 'unknown'
                                END
                                WHEN 'aws:username' THEN CASE
                                    WHEN struct_extract(condition_context, 'username') IS NOT NULL THEN 'present'
                                    WHEN struct_extract(condition_context, 'principal_known') THEN 'absent'
                                    ELSE 'unknown'
                                END
                                WHEN 'aws:userid' THEN CASE
                                    WHEN struct_extract(condition_context, 'userid') IS NOT NULL THEN 'present'
                                    ELSE 'unknown'
                                END
                                WHEN 'aws:resourceaccount' THEN CASE
                                    WHEN struct_extract(condition_context, 'resource_account_id') IS NOT NULL THEN 'present'
                                    WHEN struct_extract(condition_context, 'resource_account_known') THEN 'absent'
                                    ELSE 'unknown'
                                END
                                WHEN 'aws:resourceorgid' THEN CASE
                                    WHEN struct_extract(condition_context, 'resource_org_id') IS NOT NULL THEN 'present'
                                    WHEN struct_extract(condition_context, 'resource_org_known') THEN 'absent'
                                    ELSE 'unknown'
                                END
                                WHEN 'aws:resourceorgpaths' THEN CASE
                                    WHEN struct_extract(condition_context, 'resource_org_paths') IS NOT NULL THEN 'present'
                                    WHEN struct_extract(condition_context, 'resource_org_known') THEN 'absent'
                                    ELSE 'unknown'
                                END
                                ELSE 'unknown'
                            END AS state
                    )
                SELECT
                    struct_pack(
                        state := state,
                        resolved_values := (
                            CASE
                                WHEN state = 'present' THEN [resolved_value]::VARCHAR[]
                                ELSE []::VARCHAR[]
                            END
                        )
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
            policy_values
        ) AS (
            CASE
                WHEN struct_extract(key_resolution, 'state') = 'unknown' THEN NULL::BOOLEAN
                -- Policy-variable substitution is not implemented yet.
                WHEN EXISTS (
                    SELECT
                        1
                    FROM
                        unnest(policy_values::VARCHAR[])
                    values
                        (expected)
                    WHERE
                        contains(expected, '$' || chr(123))
                ) THEN NULL::BOOLEAN
                WHEN base_operator = 'Null' THEN (
                    SELECT
                        coalesce(
                            bool_or(
                                lower(expected) = CASE
                                    WHEN struct_extract(key_resolution, 'state') = 'absent' THEN 'true'
                                    ELSE 'false'
                                END
                            ),
                            FALSE
                        )
                    FROM
                        unnest(policy_values::VARCHAR[])
                    values
                        (expected)
                )
                WHEN struct_extract(key_resolution, 'state') = 'absent' THEN CASE
                    WHEN if_exists
                    OR set_operator = 'ForAllValues' THEN TRUE
                    WHEN base_operator IN (
                        'StringNotEquals',
                        'StringNotEqualsIgnoreCase',
                        'StringNotLike',
                        'ArnNotEquals',
                        'ArnNotLike'
                    ) THEN TRUE
                    ELSE FALSE
                END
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
                                ) AS base_matches
                            FROM
                                unnest(struct_extract(key_resolution, 'resolved_values')) context (actual)
                                LEFT JOIN unnest(policy_values::VARCHAR[]) policy (expected) ON TRUE
                            GROUP BY
                                actual
                        )
                    SELECT
                        CASE
                            WHEN set_operator = 'ForAllValues' THEN bool_and(
                                CASE
                                    WHEN negated THEN NOT base_matches
                                    ELSE base_matches
                                END
                            )
                            ELSE bool_or(
                                CASE
                                    WHEN negated THEN NOT base_matches
                                    ELSE base_matches
                                END
                            )
                        END
                    FROM
                        value_results
                        CROSS JOIN operator_settings
                )
            END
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
                            resource_account_id := statements.resource_account_id,
                            resource_org_id := resource_organization.org_id,
                            resource_org_paths := resource_organization.org_path,
                            principal_known := (principal_context.principal_arn IS NOT NULL),
                            principal_org_known := (principal_organization.account_id IS NOT NULL),
                            resource_account_known := (statements.resource_account_id IS NOT NULL),
                            resource_org_known := (resource_organization.account_id IS NOT NULL)
                        ) AS condition_context
                    FROM
                        statements
                        JOIN policy_condition_atoms atoms ON atoms.policy_eval_type = statements.evaluation_type
                        AND atoms.statement_id = statements.statement_id
                        LEFT JOIN principal_condition_context principal_context ON principal_context.principal_arn = statements.principal_arn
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
                            policy_values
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
            read_json_auto('notebooks/aws_actionsv2.json')
        """
    )
    return


@app.cell
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TABLE aws.action_resource_types AS
        SELECT
            action,
            resource_type
        FROM
            read_json_auto('notebooks/aws_types.json'),
            UNNEST(resource_types) AS t(resource_type)
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    mo.md(r"""
    ## Resources with Identities
    Create a unified table containing identities + AWS resources
    """)
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TABLE aws.resources_with_identities AS
        -- Make sure the service is lowercase when adding additional resources
        SELECT
            arn,
            account_id AS owning_account_id,
            'global' AS region,
            'iam:group' AS resource_type,
            'iam' AS service
        FROM
            lookup.aws.groups
        UNION ALL
        SELECT
            arn,
            account_id AS owning_account_id,
            'global' AS region,
            'iam:user' AS resource_type,
            'iam' AS service
        FROM
            lookup.aws.users
        UNION ALL
        SELECT
            arn,
            account_id AS owning_account_id,
            'global' AS region,
            'iam:role' AS resource_type,
            'iam' AS service
        FROM
            lookup.aws.roles
        UNION ALL
        SELECT
            arn,
            account_id AS owning_account_id,
            'global' AS region,
            'iam:policy' AS resource_type,
            'iam' AS service
        FROM
            lookup.aws.policies
        UNION ALL
        SELECT
            arn,
            account_id AS owning_account_id,
            region,
            'ec2:instance' AS resource_type,
            'ec2' AS service
        FROM
            lookup.aws.ec2_instances
        UNION ALL
        SELECT
            arn,
            account_id AS owning_account_id,
            region,
            's3:bucket' AS resource_type,
            's3' AS service
        FROM
            lookup.aws.s3_buckets
        UNION ALL
        SELECT
            function_arn as arn,
            account_id AS owning_account_id,
            region,
            'lambda:function' AS resource_type,
            'lambda' AS service
        FROM
            lookup.aws.lambda_functions
        UNION ALL
        SELECT
            arn,
            account_id AS owning_account_id,
            region,
            'kms:key' AS resource_type,
            'kms' AS service
        FROM
            lookup.aws.kms_keys
        UNION ALL
        SELECT
            stack->>'$.StackId' as arn,
            account_id AS owning_account_id,
            region,
            'cloudformation:stacks' AS resource_type,
            'cloudformation' AS service
        FROM
            lookup.aws.cloudformation_stacks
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
def _(mo, resource_patterns):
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
                    JOIN aws.resources_with_identities r ON drp.resource_pattern = '*'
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
def _(mo, not_resource_patterns):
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
                    JOIN aws.resources_with_identities r ON NOT (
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
        -- Create a (pre) table containing both resources and notresources
        WITH
            resource_rows AS (
                SELECT
                    statement_id,
                    policy_eval_type,
                    effect,
                    resource AS resource,
                    NULL::VARCHAR AS action
                FROM
                    matched_resource_patterns
                UNION ALL
                SELECT
                    statement_id,
                    policy_eval_type,
                    effect,
                    not_resource AS resource,
                    NULL::VARCHAR AS action
                FROM
                    matched_not_resource_patterns
            )
        SELECT
            statement_id,
            policy_eval_type,
            effect,
            resource,
            action
        FROM
            resource_rows
        """
    )
    return


@app.cell
def _(matched_resources, mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TEMP TABLE matched_services AS
        -- Create a table with distinct services actually used based on all discovered resources
        SELECT distinct
            (ri.service)
        FROM
            matched_resources rp
            JOIN aws.resources_with_identities ri ON rp.resource = ri.arn
        """
    )
    return


@app.cell
def _(action_patterns, matched_services, mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TEMP TABLE matched_action_patterns AS
        -- Create a table of resolved actions based on our actions inventory, but only if we actually use/discovered the target service based on our resources inventory->matched_services
        WITH
            distinct_action_patterns AS (
                SELECT DISTINCT
                    action_pattern
                FROM
                    action_patterns ap
            ),
            matched_patterns AS (
                SELECT
                    dap.action_pattern,
                    ac.action
                FROM
                    distinct_action_patterns dap
                    JOIN aws.action_catalog ac ON dap.action_pattern = '*'
                    OR ac.action GLOB dap.action_pattern
            )
        SELECT
            ap.statement_id,
            ap.policy_eval_type,
            ap.effect,
            mp.action
        FROM
            action_patterns ap
            JOIN matched_patterns mp ON mp.action_pattern = ap.action_pattern
        	JOIN matched_services ms ON ms.service = split_part(mp.action, ':', 1)
        """
    )
    return


@app.cell
def _(matched_services, mo, not_action_patterns):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TEMP TABLE matched_not_action_patterns AS
        -- Create a table of resolved notActions based on our actions inventory, but only if we actually use/discovered the target service based on our resources inventory->matched_services
        WITH
            distinct_not_action_patterns AS (
                SELECT DISTINCT
                    not_action_pattern
                FROM
                    not_action_patterns nap
            ),
            matched_patterns AS (
                SELECT
                    dnap.not_action_pattern,
                    ac.action
                FROM
                    distinct_not_action_patterns dnap
                    JOIN aws.action_catalog ac ON NOT (
                        dnap.not_action_pattern = '*'
                        OR ac.action GLOB dnap.not_action_pattern
                    )
            )
        SELECT
            nap.statement_id,
            nap.policy_eval_type,
            nap.effect,
            mp.action AS not_action
        FROM
            not_action_patterns nap
            JOIN matched_patterns mp ON mp.not_action_pattern = nap.not_action_pattern
        	JOIN matched_services ms ON ms.service = split_part(mp.action, ':', 1)
        """
    )
    return


@app.cell
def _(
    matched_action_patterns,
    matched_not_action_patterns,
    matched_resources,
    mo,
):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TEMP TABLE statement_permission_triples AS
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
                    ri.resource_type
                FROM
                    matched_resources mr
                    JOIN aws.resources_with_identities ri ON ri.arn = mr.resource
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
        """
    )
    return


@app.cell(hide_code=True)
def _(mo, statement_permission_triples):
    _df = mo.sql(
        f"""
        SELECT * FROM statement_permission_triples
        """
    )
    return


@app.cell
def _(mo, statement_permission_triples):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TEMP TABLE permission_candidates AS
        SELECT DISTINCT
            principal_arn,
            principal_account_id,
            action,
            resource_arn,
            resource_account_id,
            resource_type
        FROM
            statement_permission_triples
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
            NULL::VARCHAR AS userid_prefix
        FROM
            lookup.aws.users
        UNION ALL
        SELECT
            arn AS principal_arn,
            account_id,
            'AssumedRole' AS principal_type,
            NULL::VARCHAR AS username,
            NULL::VARCHAR AS userid,
            role_id || ':' AS userid_prefix
        FROM
            lookup.aws.roles
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TEMP VIEW account_organization_context AS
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
            account_id,
            organization_id AS org_id,
            organization_id || '/' || hierarchy || '/' AS org_path
        FROM
            account_paths;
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
def _(mo, statement_permission_triples):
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
            statement_permission_triples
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


app._unparsable_cell(
    r"""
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
    """,
    name="_"
)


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
    ### Evaluate organizational SCP boundaries
    """)
    return


@app.cell
def _(boundary_effective_candidates, mo):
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
            boundary_effective_candidates candidates
            JOIN aws.organization_policy_statements statements ON statements.target_account_id = candidates.principal_account_id
            AND statements.policy_eval_type = 'scp'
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
def _(boundary_effective_candidates, mo, scp_statement_resolutions):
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
            boundary_effective_candidates candidates
            LEFT JOIN required_scopes scopes ON scopes.target_account_id = candidates.principal_account_id
            LEFT JOIN candidate_decisions decisions ON decisions.principal_arn = candidates.principal_arn
            AND decisions.action = candidates.action
            AND decisions.resource_arn = candidates.resource_arn
        WHERE
            coalesce(scopes.required_scope_count, 0) = 0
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
            coalesce(scopes.required_scope_count, 0) = 0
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
    ## Final output
    """)
    return


@app.cell(hide_code=True)
def _(mo, rcp_effective_candidates):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TABLE aws.final_permission_triples AS
        SELECT
            principal_arn,
            principal_account_id,
            action,
            resource_arn,
            resource_account_id,
            resource_type
        FROM
            rcp_effective_candidates
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        SELECT * FROM aws.final_permission_triples;
        """
    )
    return


@app.cell
def _():
    return


if __name__ == "__main__":
    app.run()
