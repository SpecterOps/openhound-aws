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
    _df = mo.sql(
        f"""
        select * from aws.principal_policies where principal_name = 'Tines_Automation'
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
    mo.md(r"""
    ## Unnest policy actions, resources etc

    Creates a new table containing called expanded_policy_statements, which contains each policy action, action pattern, statement as individual rows.
    """)
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TABLE aws.policy_statements AS
        WITH policy_statements AS (
            -- unnest all policy statements
            SELECT
                principal_policies.*,
                policy_source || ':' ||
                    principal_arn || ':' ||
                    COALESCE(policy_arn, policy_name) || ':' ||
                    CAST(statement.key AS VARCHAR) AS statement_id,
                statement.value AS statement_json
            FROM
                aws.principal_policies,
                json_each(
                    CASE
                        WHEN json_type(policy_document, '$.Statement') = 'ARRAY'
                            THEN json_extract(policy_document, '$.Statement')
                        WHEN json_type(policy_document, '$.Statement') = 'OBJECT'
                            THEN json_array(json_extract(policy_document, '$.Statement'))
                        ELSE CAST('[]' AS JSON)
                    END
                ) AS statement
            WHERE policy_document IS NOT NULL
        )
        SELECT
            policy_source,
            principal_type,
            principal_name,
            principal_arn,
            policy_name,
            policy_arn,
            account_id,
            statement_id,
            statement_json,
            statement_json ->> '$.Effect' AS effect,
            CASE
                WHEN json_type(statement_json, '$.Condition') IS NOT NULL
                 AND json_type(statement_json, '$.Condition') != 'NULL'
                    THEN statement_json ->> '$.Condition'
                ELSE NULL
            END AS condition
        FROM policy_statements;
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TABLE aws.normalized_principal_permission_sets AS
        WITH
            statement_shapes AS (
                SELECT
                    *,
                    json_type(statement_json, '$.Action') IS NOT NULL
                    AND json_type(statement_json, '$.Action') != 'NULL' AS has_action,
                    json_type(statement_json, '$.NotAction') IS NOT NULL
                    AND json_type(statement_json, '$.NotAction') != 'NULL' AS has_not_action,
                    json_type(statement_json, '$.Resource') IS NOT NULL
                    AND json_type(statement_json, '$.Resource') != 'NULL' AS has_resource,
                    json_type(statement_json, '$.NotResource') IS NOT NULL
                    AND json_type(statement_json, '$.NotResource') != 'NULL' AS has_not_resource,
                    CASE
                        WHEN (
                            json_type(statement_json, '$.Action') IS NOT NULL
                            AND json_type(statement_json, '$.Action') != 'NULL'
                        )
                        AND (
                            json_type(statement_json, '$.Resource') IS NOT NULL
                            AND json_type(statement_json, '$.Resource') != 'NULL'
                        ) THEN 'ActionResource'
                        WHEN (
                            json_type(statement_json, '$.Action') IS NOT NULL
                            AND json_type(statement_json, '$.Action') != 'NULL'
                        )
                        AND (
                            json_type(statement_json, '$.NotResource') IS NOT NULL
                            AND json_type(statement_json, '$.NotResource') != 'NULL'
                        ) THEN 'ActionNotResource'
                        WHEN (
                            json_type(statement_json, '$.NotAction') IS NOT NULL
                            AND json_type(statement_json, '$.NotAction') != 'NULL'
                        )
                        AND (
                            json_type(statement_json, '$.Resource') IS NOT NULL
                            AND json_type(statement_json, '$.Resource') != 'NULL'
                        ) THEN 'NotActionResource'
                        WHEN (
                            json_type(statement_json, '$.NotAction') IS NOT NULL
                            AND json_type(statement_json, '$.NotAction') != 'NULL'
                        )
                        AND (
                            json_type(statement_json, '$.NotResource') IS NOT NULL
                            AND json_type(statement_json, '$.NotResource') != 'NULL'
                        ) THEN 'NotActionNotResource'
                        ELSE 'Unsupported'
                    END AS statement_shape
                FROM
                    aws.policy_statements
            ),
            -- Parse the Action as an Array
            action_patterns AS (
                SELECT
                    statement_id,
                    json_extract_string(action.value, '$') AS action_pattern
                FROM
                    statement_shapes,
                    json_each (
                        CASE
                            WHEN json_type(statement_json, '$.Action') = 'ARRAY' THEN json_extract(statement_json, '$.Action')
                            WHEN has_action THEN json_array(json_extract(statement_json, '$.Action'))
                            ELSE CAST('[]' AS JSON)
                        END
                    ) AS action
                WHERE
                    has_action
            ),
            -- Parse/extract the NotAction as an Array
            not_action_patterns AS (
                SELECT
                    statement_id,
                    json_extract_string(not_action.value, '$') AS not_action_pattern
                FROM
                    statement_shapes,
                    json_each (
                        CASE
                            WHEN json_type(statement_json, '$.NotAction') = 'ARRAY' THEN json_extract(statement_json, '$.NotAction')
                            WHEN has_not_action THEN json_array(json_extract(statement_json, '$.NotAction'))
                            ELSE CAST('[]' AS JSON)
                        END
                    ) AS not_action
                WHERE
                    has_not_action
            ),
            -- Parse/extract the Resource selector as an Array
            resource_patterns AS (
                SELECT
                    statement_id,
                    json_extract_string(resource.value, '$') AS resource_pattern
                FROM
                    statement_shapes,
                    json_each (
                        CASE
                            WHEN json_type(statement_json, '$.Resource') = 'ARRAY' THEN json_extract(statement_json, '$.Resource')
                            WHEN has_resource THEN json_array(json_extract(statement_json, '$.Resource'))
                            ELSE CAST('[]' AS JSON)
                        END
                    ) AS resource
                WHERE
                    has_resource
            ),
            -- Parse/extract the NotResource selector as an Array
            not_resource_patterns AS (
                SELECT
                    statement_id,
                    json_extract_string(not_resource.value, '$') AS not_resource_pattern
                FROM
                    statement_shapes,
                    json_each (
                        CASE
                            WHEN json_type(statement_json, '$.NotResource') = 'ARRAY' THEN json_extract(statement_json, '$.NotResource')
                            WHEN has_not_resource THEN json_array(json_extract(statement_json, '$.NotResource'))
                            ELSE CAST('[]' AS JSON)
                        END
                    ) AS not_resource
                WHERE
                    has_not_resource
            ),
            -- Now check which resources are in scope
            matched_resources AS (
                SELECT
                    ss.statement_id,
                    r.arn AS resource_arn,
                    r.account_id AS resource_account_id,
                    r.region AS resource_region,
                    r.resource_type,
                    r.service AS resource_service
                FROM
                    statement_shapes ss
                    JOIN aws.resources_with_identities r ON (
                        ss.has_resource
                        AND EXISTS (
                            SELECT
                                1
                            FROM
                                resource_patterns rp
                            WHERE
                                rp.statement_id = ss.statement_id
                                AND (
                                    rp.resource_pattern = '*'
                                    OR r.arn GLOB rp.resource_pattern
                                )
                        )
                    )
                    OR (
                        ss.has_not_resource
                        AND NOT EXISTS (
                            SELECT
                                1
                            FROM
                                not_resource_patterns nrp
                            WHERE
                                nrp.statement_id = ss.statement_id
                                AND (
                                    nrp.not_resource_pattern = '*'
                                    OR r.arn GLOB nrp.not_resource_pattern
                                )
                        )
                    )
            )
        SELECT
            ss.statement_id,
            ss.principal_type,
            ss.principal_name,
            ss.principal_arn,
            ss.policy_source,
            ss.policy_name,
            ss.policy_arn,
            ss.account_id,
            ss.effect,
            ss.condition,
            ss.statement_shape,
            mr.resource_arn,
            mr.resource_account_id,
            mr.resource_region,
            mr.resource_type,
            mr.resource_service,
            ARRAY(
                SELECT DISTINCT
                    ac.alias
                FROM
                    aws.action_catalog ac
                WHERE
                    lower(ac.service) = lower(mr.resource_service)
                    AND (
                        (
                            ss.has_action
                            AND EXISTS (
                                SELECT
                                    1
                                FROM
                                    action_patterns ap
                                WHERE
                                    ap.statement_id = ss.statement_id
                                    AND (
                                        ap.action_pattern = '*'
                                        OR lower(ac.alias) GLOB lower(ap.action_pattern)
                                    )
                            )
                        )
                        OR (
                            ss.has_not_action
                            AND NOT EXISTS (
                                SELECT
                                    1
                                FROM
                                    not_action_patterns nap
                                WHERE
                                    nap.statement_id = ss.statement_id
                                    AND (
                                        nap.not_action_pattern = '*'
                                        OR lower(ac.alias) GLOB lower(nap.not_action_pattern)
                                    )
                            )
                        )
                    )
                ORDER BY
                    ac.alias
            ) AS permissions
        FROM
            statement_shapes ss
            JOIN matched_resources mr ON mr.statement_id = ss.statement_id
        WHERE
            ss.statement_shape != 'Unsupported'
            AND array_length(permissions) > 0;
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
        SELECT DISTINCT principal_name FROM aws.normalized_principal_permission_sets ORDER BY principal_name;
        """,
        output=False
    )
    return (available_principals,)


@app.cell(hide_code=True)
def _(mo):
    available_resource_types = mo.sql(
        f"""
        SELECT DISTINCT resource_type FROM aws.normalized_principal_permission_sets ORDER BY resource_type;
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
    return effect_filter, principal_sel


@app.cell(hide_code=True)
def _(effect_filter, mo, principal_sel):
    _df = mo.sql(
        f"""
        select principal_name, principal_arn, effect, resource_arn, permissions from aws.normalized_principal_permission_sets WHERE principal_name = '{principal_sel.value}' and effect = '{effect_filter.value}'
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        select * from aws.normalized_principal_permission_sets WHERE principal_arn like '%Tines%' and resource_arn like '%s3%'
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
                                AND condition IS NULL
                        )
                    )
                )
            ) AS denied_permissions,
            resource_arn,
            principal_arn
        FROM
            aws.normalized_principal_permission_sets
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
        select * from aws.principal_permission_lookup WHERE principal_arn like '%Tines%' and resource_arn like '%s3%'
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
                    denied_permissions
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
        SELECT * FROM aws.effective_principal_permission_lookup where principal_arn like '%Tines%' and 's3:PutObject' in effective_permissions;
        """
    )
    return


@app.cell
def _():
    return


if __name__ == "__main__":
    app.run()
