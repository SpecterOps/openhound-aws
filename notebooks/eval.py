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

__generated_with = "0.23.13"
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
def _():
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
        CREATE OR REPLACE TABLE aws.inline_policies AS SELECT * FROM read_json_auto('/tmp/output/raw/aws/inline_policies/*.jsonl');
        CREATE OR REPLACE TABLE aws.policy_attachments AS SELECT * FROM read_json_auto('/tmp/output/raw/aws/policy_attachments/*.jsonl.gz');
        CREATE OR REPLACE TABLE aws.user_group_memberships AS SELECT * FROM read_json_auto('/tmp/output/raw/aws/user_group_memberships/*.jsonl.gz');
        -- CREATE OR REPLACE TABLE organizations AS SELECT * FROM read_json_auto('/tmp/output/raw/aws/organizations/*.jsonl.gz');
        CREATE OR REPLACE TABLE aws.action_catalog AS (select * from read_json_auto('notebooks/aws_actionsv2.json'))
        """
    )
    return


@app.cell
def _(mo):
    _df = mo.sql(
        f"""
        select * from aws.inline_policies;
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
            ip.entity_type AS principal_type,
            ip.entity_name AS principal_name,
            ip.entity_arn AS principal_arn,
            ip.policy_name,
            NULL AS policy_arn,
            ip.account_id,
            to_json(ip.policy_document) as policy_document
        FROM
            aws.inline_policies ip
        UNION ALL
        SELECT
            'managed' AS policy_source,
            pa.entity_type AS principal_type,
            pa.entity_name AS principal_name,
            pa.entity_arn AS principal_arn,
            COALESCE(p.policy_name, pa.policy_name) AS policy_name,
            pa.policy_arn,
            pa.account_id,
            to_json(p.policy_document) as policy_document
        FROM
            aws.policy_attachments pa
            LEFT JOIN aws.policies p ON p.arn = pa.policy_arn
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


app._unparsable_cell(
    r"""
    CREATE OR REPLACE TABLE aws.policy_statements AS
    WITH
        policy_statements AS (
            -- unnest all policy statements
            SELECT
                principal_policies.*,
                statement.value AS statement_json
            FROM
                aws.principal_policies,
                json_each (
                    CASE
                        WHEN json_type(policy_document, '$.Statement') = 'ARRAY' THEN json_extract(policy_document, '$.Statement')
                        ELSE json_array(json_extract(policy_document, '$.Statement'))
                    END
                ) AS statement
        )
    SELECT
        policy_source,
        principal_type,
        principal_name,
        principal_arn,
        policy_name,
        policy_arn,
        account_id,
        statement_json,
        statement_json ->> '$.Effect' AS effect,
        statement_json ->> '$.Condition' AS condition
    FROM
        policy_statements;
    """,
    column=None, disabled=False, hide_code=True, name="_"
)


app._unparsable_cell(
    r"""
    select
        *
    from
        aws.policy_statements;
    """,
    name="_"
)


@app.cell
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TABLE aws.unnested_policies AS
        WITH
            statement_actions AS (
                -- unnest actions from supported Action/Resource statements only
                SELECT
                    policy_statements.*,
                    json_extract_string(action.value, '$') AS action
                FROM
                    aws.policy_statements,
                    json_each (
                        CASE
                            WHEN json_type(statement_json, '$.Action') = 'ARRAY' THEN json_extract(statement_json, '$.Action')
                            WHEN json_extract(statement_json, '$.Action') IS NOT NULL THEN json_array(json_extract(statement_json, '$.Action'))
                            ELSE CAST('[]' AS JSON)
                        END
                    ) AS action
            ),
            statement_resources AS (
                -- unnest resources from supported Action/Resource statements only
                SELECT
                    statement_actions.*,
                    json_extract_string(resource.value, '$') AS resource
                FROM
                    statement_actions,
                    json_each (
                        CASE
                            WHEN json_type(statement_json, '$.Resource') = 'ARRAY' THEN json_extract(statement_json, '$.Resource')
                            WHEN json_extract(statement_json, '$.Resource') IS NOT NULL THEN json_array(json_extract(statement_json, '$.Resource'))
                            ELSE CAST('[]' AS JSON)
                        END
                    ) AS resource
            )
        SELECT
            policy_source,
            principal_type,
            principal_name,
            principal_arn,
            policy_name,
            policy_arn,
            account_id,
            effect,
            condition,
            action,
            string_split(action, ':') [1] AS action_service,
            string_split(action, ':') [2] AS action_permission,
            resource,
            string_split(resource, ':') [3] AS resource_service
        FROM
            statement_resources;
        """
    )
    return


@app.cell(disabled=True, hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TABLE aws.unnested_policies_old AS
            WITH policy_statements AS (
            	-- unnest all policy statements
                SELECT
                    principal_policies.*,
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
                account_id,
                statement_json->>'$.Effect' AS effect,
                statement_json->>'$.Condition' AS condition,
                action,
                not_action,
                string_split(action, ':')[1] as action_service,
                string_split(resource, ':')[3] AS resource_service,
                string_split(action, ':')[2] as action_permission,
                resource,
                not_resource
            FROM statement_not_resources;
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    mo.md(r"""
    ## Create table with all resources
    Creates a table containing all resources discovered via AWS' resource API (v2) + all IAM roles, users, groups and policies
    """)
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TABLE aws.resources_with_identities AS
        SELECT
            arn,
            owning_account_id as account_id,
            region,
            resource_type,
            service
        FROM
            aws.resources
        UNION ALL
        SELECT
            arn,
            account_id,
            'global' AS region,
            'iam:group' AS resource_type,
            'iam' AS service
        FROM
            aws.groups
        UNION ALL
        SELECT
            arn,
            account_id,
            'global' AS region,
            'iam:user' AS resource_type,
            'iam' AS service
        FROM
            aws.users
        UNION ALL
        SELECT
            arn,
            account_id,
            'global' AS region,
            'iam:role' AS resource_type,
            'iam' AS service
        FROM
            aws.roles
        UNION ALL
        SELECT
            arn,
            account_id,
            'global' AS region,
            'iam:policy' AS resource_type,
            'iam' AS service
        FROM
            aws.policies
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        SELECT * FROM aws.resources_with_identities;
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        -- SELECT * FROM aws.unnested_policies WHERE not_action is null;
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    mo.md(r"""
    ## IAM Permission Matching

    For each principal (IAM user/role/group) and each policy statement, determine which AWS resources
    the principal has access to (does not include NotAction or NotResource yet)

    1. **Service match** — the policy action's service prefix must match the resource's service (or action is `*`)
    2. **Resource ARN pattern match** — the policy's resource pattern must match the resource ARN using
       glob synta

    Output is a `principal_permissions` table with one row per (principal, policy, resource, action)
    """)
    return


@app.cell
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TABLE aws.principal_permissions AS
        SELECT
            up.principal_type,
            up.principal_name,
            up.principal_arn,
            up.effect,
            up.action AS policy_action,
            up.action_service,
            up.action_permission,
            up.resource AS policy_resource_pattern,
            up.condition,
            r.arn AS resource_arn,
            r.account_id AS resource_account_id,
            r.region AS resource_region,
            r.resource_type,
            r.service AS resource_service
        FROM
            aws.unnested_policies up
            JOIN aws.resources_with_identities r ON (
                up.action = '*'
                OR lower(up.action_service) = lower(r.service)
            )
            AND (
                up.resource = '*'
                OR r.arn GLOB up.resource
            )
        WHERE
            up.action IS NOT NULL
            AND up.resource IS NOT NULL
        ORDER BY
            up.principal_name,
            r.service,
            r.arn;
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        SELECT * FROM aws.principal_permissions where principal_name = 'Tines_Automation' and resource_service = 's3';
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    mo.md(r"""
    **Note**: This only handles `Action` + `Resource` statements (the common case). `NotAction` / `NotResource`
    require inverse matching and will be added later.
    """)
    return


@app.cell
def _(mo):
    mo.md(r"""
    ### Explore Permissions

    Select a principal and resource type to see the effective permissions:
    """)
    return


@app.cell(hide_code=True)
def _(mo):
    available_principals = mo.sql(
        f"""
        SELECT DISTINCT principal_name FROM aws.principal_permissions ORDER BY principal_name;
        """,
        output=False
    )
    return (available_principals,)


@app.cell(hide_code=True)
def _(mo):
    available_resource_types = mo.sql(
        f"""
        SELECT DISTINCT resource_type FROM aws.principal_permissions ORDER BY resource_type;
        """,
        output=False
    )
    return


@app.cell
def _(available_principals, mo):
    principal_sel = mo.ui.dropdown.from_series(available_principals["principal_name"])
    # resource_type_sel = mo.ui.dropdown.from_series(available_resource_types["resource_type"])
    effect_filter = mo.ui.dropdown(
        options=["Allow", "Deny"],
        value="Allow",
        label="Effect",
    )
    mo.hstack([principal_sel, effect_filter])
    return (principal_sel,)


@app.cell
def _(mo, principal_sel):
    _df = mo.sql(
        f"""
        SELECT
            principal_name,
            principal_arn,
            effect,
            policy_action,
            resource_arn,
            resource_type,
            resource_service,
            condition,
        FROM aws.principal_permissions pp
        WHERE principal_name = '{principal_sel.value}' and resource_service = 's3'
        ORDER BY resource_service, resource_arn, policy_action
        LIMIT 500;
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TABLE aws.principal_permission_sets AS
        SELECT
            pp.principal_type,
            pp.principal_name,
            pp.principal_arn,
            pp.effect,
            pp.policy_action,
            pp.action_service,
            pp.action_permission,
            pp.policy_resource_pattern,
            pp.condition,
            pp.resource_arn,
            pp.resource_account_id,
            pp.resource_region,
            pp.resource_type,
            pp.resource_service,
            ARRAY(
                SELECT DISTINCT
                    ac.alias
                FROM
                    aws.action_catalog ac
                WHERE
                    lower(ac.service) = lower(pp.resource_service)
                    AND (
                        pp.policy_action = '*'
                        OR lower(ac.alias) GLOB lower(pp.policy_action)
                    )
                ORDER BY
                    ac.alias
            ) AS permissions
        FROM
            aws.principal_permissions pp
        WHERE
            pp.policy_action IS NOT NULL
            AND pp.resource_arn IS NOT NULL
        """
    )
    return


@app.cell
def _(mo):
    _df = mo.sql(
        f"""
        select * from aws.principal_permission_sets
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TABLE aws.principal_permission_lookup AS
        SELECT
            list_sort(
                list_distinct(
                    flatten(
                        list(permissions) FILTER(
                            WHERE
                                effect = 'Allow'
                        )
                    )
                )
            ) AS allowed_permissions,
            list_sort(
                list_distinct(
                    flatten(
                        list(permissions) FILTER(
                            WHERE
                                effect = 'Deny'
                                and condition IS NULL
                        )
                    )
                )
            ) AS denied_permissions,
            resource_arn,
            principal_arn
        FROM
            aws.principal_permission_sets
        GROUP BY
            resource_arn,
            principal_arn;
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TABLE aws.effective_principal_permission_lookup AS
        WITH
            permission_effects AS (
                SELECT
                    list_filter(
                        COALESCE(allowed_permissions, []::VARCHAR[]),
                        permission -> NOT list_contains(
                            COALESCE(denied_permissions, []::VARCHAR[]),
                            permission
                        )
                    ) AS effective_permissions,
                    resource_arn,
                    principal_arn,
                    allowed_permissions,
                    denied_permissions,
                FROM
                    aws.principal_permission_lookup
            )
        SELECT
            effective_permissions,
            resource_arn,
            allowed_permissions,
            denied_permissions,
            principal_arn
        FROM
            permission_effects
        WHERE
            array_length(effective_permissions) > 0;
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        SELECT
            effective_permissions,
            principal_arn,
            resource_arn,
        FROM aws.effective_principal_permission_lookup
        WHERE principal_arn LIKE '%Tines_Automation%' and resource_arn like '%s3%';
        """
    )
    return


@app.cell
def _():
    return


if __name__ == "__main__":
    app.run()
