# /// script
# requires-python = ">=3.14"
# dependencies = [
#     "duckdb==1.5.4",
#     "marimo>=0.23.11",
#     "polars[pyarrow]==1.40.1",
#     "sqlglot==30.8.0",
# ]
# ///

import marimo

__generated_with = "0.23.11"
app = marimo.App(width="medium")


@app.cell
def _():
    import duckdb
    import marimo as mo
    import sqlglot

    return (mo,)


@app.cell(hide_code=True)
def _(mo):
    mo.md(r"""
    ## Index collected users/roles/actions

    Store our (OpenHound) collected AWS resources in DuckDB. The aws_actions table contains all existing AWS actions that can be used as a lookup to determine which type if action matches with potential wildcard matches from the AWS action selectors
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


@app.cell
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TABLE aws.resources AS SELECT * FROM read_json_auto('/tmp/output/raw/aws/resources/*.jsonl.gz');
        CREATE OR REPLACE TABLE aws.users AS SELECT * FROM read_json_auto('/tmp/output/raw/aws/users/*.jsonl.gz');
        CREATE OR REPLACE TABLE aws.groups AS SELECT * FROM read_json_auto('/tmp/output/raw/aws/groups/*.jsonl.gz');
        CREATE OR REPLACE TABLE aws.roles AS SELECT * FROM read_json_auto('/tmp/output/raw/aws/roles/*.jsonl.gz');
        CREATE OR REPLACE TABLE aws.policies AS SELECT * FROM read_json_auto('/tmp/output/raw/aws/policies/*.jsonl.gz');
        CREATE OR REPLACE TABLE aws.inline_policies AS SELECT * FROM read_json_auto('/tmp/output/raw/aws/inline_policies/*.jsonl.gz');
        CREATE OR REPLACE TABLE aws.policy_attachments AS SELECT * FROM read_json_auto('/tmp/output/raw/aws/policy_attachments/*.jsonl.gz');
        CREATE OR REPLACE TABLE aws.user_group_memberships AS SELECT * FROM read_json_auto('/tmp/output/raw/aws/user_group_memberships/*.jsonl.gz');
        -- CREATE OR REPLACE TABLE organizations AS SELECT * FROM read_json_auto('/tmp/output/raw/aws/organizations/*.jsonl.gz');
        CREATE OR REPLACE TABLE aws.action_catalog AS (select * from read_json_auto('notebooks/aws_actionsv2.json'))

        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    mo.md(r"""
    ## Create union of attached and inline policies

    Creates a table called **principal_policies** containing both inline policies and attached policies
    """)
    return


@app.cell
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TABLE aws.principal_policies AS
            SELECT
                'inline' AS policy_source,
                entity_type AS principal_type,
                entity_name AS principal_name,
                entity_arn AS principal_arn,
                policy_name,
                NULL AS policy_arn,
                account_id,
                policy_document
            FROM aws.inline_policies

            UNION ALL

            SELECT
                'managed' AS policy_source,
                pa.entity_type AS principal_type,
                pa.entity_name AS principal_name,
                pa.entity_arn AS principal_arn,
                COALESCE(p.policy_name, pa.policy_name) AS policy_name,
                pa.policy_arn,
                pa.account_id,
                p.policy_document
            FROM aws.policy_attachments pa
            LEFT JOIN aws.policies p
                ON p.arn = pa.policy_arn
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
         CREATE OR REPLACE TABLE aws.unnested_policies AS
                WITH policy_statements AS (
                    SELECT
                        principal_policies.*,
                        CAST(statement.key AS INTEGER) AS statement_index,
                        statement.value AS statement_json
                    FROM aws.principal_policies,
                         json_each(
                             CASE
                                 WHEN json_type(policy_document, '$.Statement') = 'ARRAY'
                                     THEN json_extract(policy_document, '$.Statement')
                                 ELSE json_array(json_extract(policy_document, '$.Statement'))
                             END
                         ) AS statement
                ),
                statement_actions AS (
                    SELECT
                        policy_statements.*,
                        json_extract_string(action.value, '$') AS action
                    FROM policy_statements,
                         json_each(
                             CASE
                                 WHEN json_type(statement_json, '$.Action') = 'ARRAY'
                                     THEN json_extract(statement_json, '$.Action')
                                 ELSE json_array(json_extract(statement_json, '$.Action'))
                             END
                         ) AS action
                ),
                statement_not_actions AS (
                    SELECT
                        statement_actions.*,
                        json_extract_string(not_action.value, '$') AS not_action
                    FROM statement_actions,
                         json_each(
                             CASE
                                 WHEN json_type(statement_json, '$.NotAction') = 'ARRAY'
                                     THEN json_extract(statement_json, '$.NotAction')
                                 ELSE json_array(json_extract(statement_json, '$.NotAction'))
                             END
                         ) AS not_action
                ),
                statement_resources AS (
                    SELECT
                        statement_not_actions.*,
                        json_extract_string(resource.value, '$') AS resource
                    FROM statement_not_actions,
                         json_each(
                             CASE
                                 WHEN json_type(statement_json, '$.Resource') = 'ARRAY'
                                     THEN json_extract(statement_json, '$.Resource')
                                 ELSE json_array(json_extract(statement_json, '$.Resource'))
                             END
                         ) AS resource
                ),
                statement_not_resources AS (
                    SELECT
                        statement_resources.*,
                        json_extract_string(not_resource.value, '$') AS not_resource
                    FROM statement_resources,
                         json_each(
                             CASE
                                 WHEN json_type(statement_json, '$.NotResource') = 'ARRAY'
                                     THEN json_extract(statement_json, '$.NotResource')
                                 ELSE json_array(json_extract(statement_json, '$.NotResource'))
                             END
                         ) AS not_resource
                )
                SELECT
                    policy_source,
                    principal_type,
                    principal_name,
                    principal_arn,
                    policy_name,
                    policy_arn,
                    statement_index,
                    policy_source || ':' || principal_type || ':' || principal_arn || ':' ||
                        COALESCE(policy_arn, policy_name) || ':' || statement_index AS statement_id,
                    account_id,
                    statement_json->>'$.Effect' AS effect,
                    statement_json->>'$.Condition' AS condition,
                    action,
                    not_action,
                    string_split(action, ':')[1] as action_service,
                    string_split(resource, ':')[3] AS resource_service,
                    string_split(action, ':')[2] as action_permission,
                    resource,
                    not_resource,
                    statement_json
                FROM statement_not_resources;
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    mo.md(r"""
    ## Unnest policy actions, resources etc

    Creates a new table containing called expanded_policy_statements, which contains each policy action, action pattern, statement as individual rows.
    """)
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TABLE aws.unnested_policies AS
            WITH policy_statements AS (
            	-- unnest all policy statements
                SELECT
                    principal_policies.*,
                    CAST(statement.key AS INTEGER) AS statement_index,
                    statement.value AS statement_json
                FROM aws.principal_policies,
                     json_each(
                         CASE
                             WHEN json_type(policy_document, '$.Statement') = 'ARRAY'
                                 THEN json_extract(policy_document, '$.Statement')
                             ELSE json_array(json_extract(policy_document, '$.Statement'))
                         END
                     ) AS statement
            ),
            statement_actions AS (
            	-- From the unnested statements, unnest all allowed actions
                SELECT
                    policy_statements.*,
                    json_extract_string(action.value, '$') AS action
                FROM policy_statements,
                     json_each(
                         CASE
                             WHEN json_type(statement_json, '$.Action') = 'ARRAY'
                                 THEN json_extract(statement_json, '$.Action')
                             ELSE json_array(json_extract(statement_json, '$.Action'))
                         END
                     ) AS action
            ),
            statement_not_actions AS (
            	-- From the unnested actions, unnest all actions that are not allowed
                SELECT
                    statement_actions.*,
                    json_extract_string(not_action.value, '$') AS not_action
                FROM statement_actions,
                     json_each(
                         CASE
                             WHEN json_type(statement_json, '$.NotAction') = 'ARRAY'
                                 THEN json_extract(statement_json, '$.NotAction')
                             ELSE json_array(json_extract(statement_json, '$.NotAction'))
                         END
                     ) AS not_action
            ),
            statement_resources AS (
            	-- From the unnested actions, unnest all scoped resources that are allowed
                SELECT
                    statement_not_actions.*,
                    json_extract_string(resource.value, '$') AS resource
                FROM statement_not_actions,
                     json_each(
                         CASE
                             WHEN json_type(statement_json, '$.Resource') = 'ARRAY'
                                 THEN json_extract(statement_json, '$.Resource')
                             ELSE json_array(json_extract(statement_json, '$.Resource'))
                         END
                     ) AS resource
            ),
            statement_not_resources AS (
            	-- From the unnested resources, unnest all scoped resources that are not allowed
                SELECT
                    statement_resources.*,
                    json_extract_string(not_resource.value, '$') AS not_resource
                FROM statement_resources,
                     json_each(
                         CASE
                             WHEN json_type(statement_json, '$.NotResource') = 'ARRAY'
                                 THEN json_extract(statement_json, '$.NotResource')
                             ELSE json_array(json_extract(statement_json, '$.NotResource'))
                         END
                     ) AS not_resource
            )
            SELECT
                policy_source,
                principal_type,
                principal_name,
                principal_arn,
                policy_name,
                policy_arn,
                statement_index,
                policy_source || ':' || principal_type || ':' || principal_arn || ':' ||
                    COALESCE(policy_arn, policy_name) || ':' || statement_index AS statement_id,
                account_id,
                statement_json->>'$.Effect' AS effect,
                statement_json->>'$.Condition' AS condition,
                action,
                not_action,
                string_split(action, ':')[1] as action_service,
                string_split(resource, ':')[3] AS resource_service,
                string_split(action, ':')[2] as action_permission,
                resource,
                not_resource,
                statement_json
            FROM statement_not_resources;
        """
    )
    return


@app.cell
def _():
    return


if __name__ == "__main__":
    app.run()
