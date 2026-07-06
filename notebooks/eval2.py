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


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        attach 'lookup.duckdb'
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
        CREATE OR REPLACE TABLE aws.permission_boundaries AS SELECT * FROM read_json_auto('/tmp/output/raw/aws/permission_boundaries/*.jsonl.gz');
        -- CREATE OR REPLACE TABLE organizations AS SELECT * FROM read_json_auto('/tmp/output/raw/aws/organizations/*.jsonl.gz');
        CREATE OR REPLACE TABLE aws.action_catalog AS (select * from read_json_auto('notebooks/aws_actionsv2.json'));
        CREATE OR REPLACE TABLE aws.action_catalog_eval AS
        SELECT
            alias,
            lower(alias) AS alias_lower,
            lower(service) AS service_lower
        FROM aws.action_catalog
        WHERE alias IS NOT NULL
          AND service IS NOT NULL;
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
            'identity' AS policy_eval_type,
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
            'identity' AS policy_eval_type,
            pa.entity_type AS principal_type,
            pa.entity_name AS principal_name,
            pa.entity_arn AS principal_arn,
            p.policy_name,
            pa.policy_arn,
            pa.account_id,
            to_json(p.policy_document) as policy_document
        FROM
            aws.policy_attachments pa
            LEFT JOIN aws.policies p ON p.arn = pa.policy_arn

        UNION ALL

        SELECT
            'permissions_boundary' AS policy_source,
            'permissions_boundary' AS policy_eval_type,
            pb.principal_type,
            pb.principal_name,
            pb.principal_arn,
            p.policy_name,
            pb.boundary_policy_arn AS policy_arn,
            pb.account_id,
            to_json(p.policy_document) AS policy_document
        FROM aws.permission_boundaries pb
        LEFT JOIN aws.policies p
            ON p.arn = pb.boundary_policy_arn
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        select * from aws.principal_policies;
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
            service,
            lower(service) AS service_lower
        FROM
            aws.resources
        UNION ALL
        SELECT
            arn,
            account_id,
            'global' AS region,
            'iam:group' AS resource_type,
            'iam' AS service,
            'iam' AS service_lower
        FROM
            aws.groups
        UNION ALL
        SELECT
            arn,
            account_id,
            'global' AS region,
            'iam:user' AS resource_type,
            'iam' AS service,
            'iam' AS service_lower
        FROM
            aws.users
        UNION ALL
        SELECT
            arn,
            account_id,
            'global' AS region,
            'iam:role' AS resource_type,
            'iam' AS service,
            'iam' AS service_lower
        FROM
            aws.roles
        UNION ALL
        SELECT
            arn,
            account_id,
            'global' AS region,
            'iam:policy' AS resource_type,
            'iam' AS service,
            'iam' AS service_lower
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
        WITH
            policy_statements AS (
                SELECT
                    principal_policies.policy_source || ':' || principal_policies.principal_arn || ':' || COALESCE(
                        principal_policies.policy_arn,
                        principal_policies.policy_name
                    ) || ':' || CAST(statement.key AS VARCHAR) AS statement_id,
                    principal_policies.policy_source,
                    principal_policies.policy_eval_type,
                    principal_policies.principal_type,
                    principal_policies.principal_name,
                    principal_policies.principal_arn,
                    principal_policies.policy_name,
                    principal_policies.policy_arn,
                    principal_policies.account_id,
                    statement.value AS statement_json
                FROM
                    aws.principal_policies,
                    json_each (
                        CASE
                            WHEN json_type(policy_document, '$.Statement') = 'ARRAY' THEN json_extract(policy_document, '$.Statement')
                            WHEN json_type(policy_document, '$.Statement') = 'OBJECT' THEN json_array(json_extract(policy_document, '$.Statement'))
                            ELSE CAST('[]' AS JSON)
                        END
                    ) AS statement
                WHERE
                    policy_document IS NOT NULL
            )
        SELECT
            statement_id,
            policy_source,
            policy_eval_type,
            principal_type,
            principal_name,
            principal_arn,
            policy_name,
            policy_arn,
            account_id,
            statement_json,
            statement_json ->> '$.Effect' AS effect,
            CASE
                WHEN json_type(statement_json, '$.Condition') IS NOT NULL
                AND json_type(statement_json, '$.Condition') != 'NULL' THEN statement_json ->> '$.Condition'
                ELSE NULL
            END AS condition
        FROM
            policy_statements
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TABLE aws.normalized_principal_permission_sets AS
        WITH
            statement_selectors AS (
                SELECT
                    *,
                    json_type(statement_json, '$.Action') IS NOT NULL
                    AND json_type(statement_json, '$.Action') != 'NULL' AS has_action,
                    json_type(statement_json, '$.NotAction') IS NOT NULL
                    AND json_type(statement_json, '$.NotAction') != 'NULL' AS has_not_action,
                    json_type(statement_json, '$.Resource') IS NOT NULL
                    AND json_type(statement_json, '$.Resource') != 'NULL' AS has_resource,
                    json_type(statement_json, '$.NotResource') IS NOT NULL
                    AND json_type(statement_json, '$.NotResource') != 'NULL' AS has_not_resource
                FROM
                    aws.policy_statements
            ),
            statement_shapes AS (
                SELECT
                    *,
                    CASE
                        WHEN has_action
                        AND has_not_action THEN 'InvalidActionSelector'
                        WHEN has_resource
                        AND has_not_resource THEN 'InvalidResourceSelector'
                        WHEN has_action
                        AND has_resource THEN 'ActionResource'
                        WHEN has_action
                        AND has_not_resource THEN 'ActionNotResource'
                        WHEN has_not_action
                        AND has_resource THEN 'NotActionResource'
                        WHEN has_not_action
                        AND has_not_resource THEN 'NotActionNotResource'
                        ELSE 'Unsupported'
                    END AS statement_shape
                FROM
                    statement_selectors
            ),
            action_patterns AS (
                SELECT
                    statement_id,
                    json_extract_string(action.value, '$') AS action_pattern,
                    lower(json_extract_string(action.value, '$')) AS action_pattern_lower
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
            not_action_patterns AS (
                SELECT
                    statement_id,
                    json_extract_string(not_action.value, '$') AS not_action_pattern,
                    lower(json_extract_string(not_action.value, '$')) AS not_action_pattern_lower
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
            matched_resources AS (
                SELECT
                    ss.statement_id,
                    r.arn AS resource_arn,
                    r.account_id AS resource_account_id,
                    r.region AS resource_region,
                    r.resource_type,
                    r.service AS resource_service,
                    r.service_lower AS resource_service_lower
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
            ss.policy_source,
            ss.policy_eval_type,
            ss.principal_type,
            ss.principal_name,
            ss.principal_arn,
            ss.policy_name,
            ss.policy_arn,
            ss.account_id,
            ss.statement_shape,
            mr.resource_arn,
            mr.resource_account_id,
            mr.resource_region,
            mr.resource_type,
            mr.resource_service,
            ss.effect,
            ss.condition,
            ARRAY(
                SELECT DISTINCT
                    ac.alias
                FROM
                    aws.action_catalog_eval ac
                WHERE
                    ac.service_lower = mr.resource_service_lower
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
                                        OR ac.alias_lower GLOB ap.action_pattern_lower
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
                                        OR ac.alias_lower GLOB nap.not_action_pattern_lower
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
            ss.statement_shape IN (
                'ActionResource',
                'ActionNotResource',
                'NotActionResource',
                'NotActionNotResource'
            )
            AND array_length(permissions) > 0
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
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TABLE aws.principal_permission_lookup AS
        SELECT
            policy_eval_type,
            principal_arn,
            resource_arn,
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
            list_sort(list_distinct(list(principal_name))) AS principal_names,
            list_sort(list_distinct(list(resource_type))) AS resource_types
        FROM
            aws.normalized_principal_permission_sets
        GROUP BY
            policy_eval_type,
            principal_arn,
            resource_arn;
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TABLE aws.effective_principal_permission_lookup AS
        WITH
            identity_effects AS (
                SELECT
                    principal_arn,
                    resource_arn,
                    list_filter(
                        COALESCE(allowed_permissions, []::VARCHAR[]),
                        permission -> NOT list_contains(
                            COALESCE(denied_permissions, []::VARCHAR[]),
                            permission
                        )
                    ) AS identity_effective_permissions
                FROM
                    aws.principal_permission_lookup
                WHERE
                    policy_eval_type = 'identity'
            ),
            boundary_effects AS (
                SELECT
                    principal_arn,
                    resource_arn,
                    list_filter(
                        COALESCE(allowed_permissions, []::VARCHAR[]),
                        permission -> NOT list_contains(
                            COALESCE(denied_permissions, []::VARCHAR[]),
                            permission
                        )
                    ) AS boundary_effective_permissions
                FROM
                    aws.principal_permission_lookup
                WHERE
                    policy_eval_type = 'permissions_boundary'
            ),
            boundary_principals AS (
                SELECT DISTINCT
                    principal_arn
                FROM
                    aws.permission_boundaries
                WHERE
                    boundary_policy_arn IS NOT NULL
            ),
            final_permissions AS (
                SELECT
                    i.principal_arn,
                    i.resource_arn,
                    CASE
                        WHEN bp.principal_arn IS NULL THEN i.identity_effective_permissions
                        ELSE list_filter(
                            i.identity_effective_permissions,
                            permission -> list_contains(
                                COALESCE(b.boundary_effective_permissions, []::VARCHAR[]),
                                permission
                            )
                        )
                    END AS effective_permissions
                FROM
                    identity_effects i
                    LEFT JOIN boundary_principals bp ON bp.principal_arn = i.principal_arn
                    LEFT JOIN boundary_effects b ON b.principal_arn = i.principal_arn
                    AND b.resource_arn = i.resource_arn
            )
        SELECT
            principal_arn,
            resource_arn,
            effective_permissions
        FROM
            final_permissions
        WHERE
            array_length(effective_permissions) > 0;
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TABLE aws.condition_clauses AS
        WITH condition_rows AS (
            SELECT
                statement_id,
                policy_eval_type,
                principal_arn,
                resource_arn,
                effect,
                condition
            FROM aws.normalized_principal_permission_sets
            WHERE condition IS NOT NULL
        ), operator_rows AS (
            SELECT
                cr.*,
                op.key AS condition_operator,
                op.value AS operator_json
            FROM condition_rows cr,
                 json_each(CAST(cr.condition AS JSON)) AS op
        ), key_rows AS (
            SELECT
                operator_rows.*,
                condition_key.key AS condition_key,
                CASE
                    WHEN json_type(condition_key.value) = 'ARRAY'
                        THEN condition_key.value
                    ELSE json_array(condition_key.value)
                END AS condition_values
            FROM operator_rows,
                 json_each(operator_rows.operator_json) AS condition_key
        )
        SELECT
            statement_id,
            policy_eval_type,
            principal_arn,
            resource_arn,
            effect,
            condition_operator,
            condition_key,
            condition_values,
            condition
        FROM key_rows;
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        select * from aws.normalized_principal_permission_sets;
        """
    )
    return


@app.cell
def _():
    return


if __name__ == "__main__":
    app.run()
