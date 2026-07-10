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
        SET preserve_insertion_order = false;
        """
    )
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
        CREATE OR REPLACE TABLE aws.action_catalog AS
        SELECT
            alias as action,
            service as service
        FROM
            read_json_auto('notebooks/aws_actionsv2.json')
        -- CREATE OR REPLACE TABLE aws.action_catalog AS
        -- SELECT
        --     lower(alias) as action,
        --     lower(service) as service
        -- FROM
        --     read_json_auto('notebooks/aws_actionsv2.json')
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


@app.cell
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
        select * from aws.resources_with_identities
        """
    )
    return


@app.cell
def _(mo):
    _df = mo.sql(
        f"""
        -- CREATE OR REPLACE TABLE aws.principal_policies AS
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
        UNION ALL
        SELECT
            'permissions_boundary' AS policy_source,
            'permissions_boundary' AS policy_eval_type,
            pb.principal_arn,
            pb.boundary_policy_arn AS policy_identifier,
            to_json(p.policy_document) AS policy_document
        FROM
            lookup.aws.permission_boundaries pb
            LEFT JOIN lookup.aws.policies p ON p.arn = pb.boundary_policy_arn
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    mo.md(r"""
    ## Unnesting statements and patterns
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
                    concat_ws(
                        ':',
                        pp.policy_source,
                        pp.principal_arn,
                        pp.policy_identifier,
                        CAST(statement.key AS VARCHAR)
                    ) AS statement_id,
                    pp.policy_eval_type,
                    pp.principal_arn,
                    statement.value AS statement_json,
                FROM
                    aws.principal_policies pp,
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
            policy_eval_type,
            principal_arn,
            statement_json,
            statement_json ->> '$.Effect' AS effect,
            json_type(statement_json, '$.Action') IS NOT NULL AS has_action,
            json_type(statement_json, '$.NotAction') IS NOT NULL AS has_not_action,
            json_type(statement_json, '$.Resource') IS NOT NULL AS has_resource,
            json_type(statement_json, '$.NotResource') IS NOT NULL AS has_not_resource,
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


@app.cell
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TEMP TABLE action_patterns AS
        SELECT
            ss.statement_id,
            ss.policy_eval_type,
            ss.effect,
            json_extract_string(action.value, '$') AS action_pattern
        FROM
            aws.policy_statements ss,
            json_each (
                CASE
                    WHEN json_type(ss.statement_json, '$.Action') = 'ARRAY' THEN json_extract(ss.statement_json, '$.Action')
                    ELSE json_array(json_extract(ss.statement_json, '$.Action'))
                END
            ) AS action
        WHERE
            ss.has_action
            AND NOT ss.has_not_action
        """
    )
    return


@app.cell
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TEMP TABLE not_action_patterns AS
        SELECT
            ss.statement_id,
            ss.policy_eval_type,
            ss.effect,
            json_extract_string(not_action.value, '$') AS not_action_pattern
        FROM
            aws.policy_statements ss,
            json_each (
                CASE
                    WHEN json_type(ss.statement_json, '$.NotAction') = 'ARRAY' THEN json_extract(ss.statement_json, '$.NotAction')
                    ELSE json_array(json_extract(ss.statement_json, '$.NotAction'))
                END
            ) AS not_action
        WHERE
            ss.has_not_action
            AND NOT ss.has_action
        """
    )
    return


@app.cell
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TEMP TABLE resource_patterns AS
        SELECT
            ss.statement_id,
            ss.policy_eval_type,
            ss.effect,
            json_extract_string(resource.value, '$') AS resource_pattern
        FROM
            aws.policy_statements ss,
            json_each (
                CASE
                    WHEN json_type(ss.statement_json, '$.Resource') = 'ARRAY' THEN json_extract(ss.statement_json, '$.Resource')
                    ELSE json_array(json_extract(ss.statement_json, '$.Resource'))
                END
            ) AS resource
        WHERE
            ss.has_resource
            AND NOT ss.has_not_resource
        """
    )
    return


@app.cell
def _(mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TEMP TABLE not_resource_patterns AS
        SELECT
            ss.statement_id,
            ss.policy_eval_type,
            ss.effect,
            json_extract_string(not_resource.value, '$') AS not_resource_pattern
        FROM
            aws.policy_statements ss,
            json_each (
                CASE
                    WHEN json_type(ss.statement_json, '$.NotResource') = 'ARRAY' THEN json_extract(ss.statement_json, '$.NotResource')
                    ELSE json_array(json_extract(ss.statement_json, '$.NotResource'))
                END
            ) AS not_resource
        WHERE
            ss.has_not_resource
            AND NOT ss.has_resource
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    mo.md(r"""
    ## Action Patterns
    Show how many distinct action patterns are used vs. the total
    """)
    return


@app.cell(hide_code=True)
def _(action_patterns, mo):
    action_pattern_stats = mo.sql(
        f"""
        SELECT count(distinct action_pattern) as distinct_patterns, count(action_pattern) as total_patterns FROM action_patterns
        """,
        output=False,
    )
    return (action_pattern_stats,)


@app.cell(hide_code=True)
def _(mo, not_action_patterns):
    not_action_pattern_stats = mo.sql(
        f"""
        SELECT count(distinct not_action_pattern) as distinct_patterns, count(not_action_pattern) as total_patterns FROM not_action_patterns
        """,
        output=False,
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
    ## Resource Selectors
    Show how many distinct resource patterns are used vs. the total.
    """)
    return


@app.cell(hide_code=True)
def _(mo, resource_patterns):
    resource_pattern_stats = mo.sql(
        f"""
        SELECT count(distinct resource_pattern) as distinct_patterns, count(resource_pattern) as total_patterns FROM resource_patterns
        """,
        output=False,
    )
    return (resource_pattern_stats,)


@app.cell(hide_code=True)
def _(mo, not_resource_patterns):
    not_resource_pattern_stats = mo.sql(
        f"""
        SELECT count(distinct not_resource_pattern) as distinct_patterns, count(not_resource_pattern) as total_patterns FROM not_resource_patterns
        """,
        output=False,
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
    ## Resource/action lookups
    Generate (not)action and (not) resource table lookups which contain the resolved actions and resolved resources that match with the policy patterns. For optimizations, base this on a list of distinct patterns and and join the results later. Saves about 50% in execution time
    """)
    return


@app.cell
def _(mo, resource_patterns):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TEMP TABLE matched_resource_patterns AS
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
            JOIN matched_patterns mp ON mp.resource_pattern = rp.resource_pattern;
        """
    )
    return


@app.cell
def _(mo, not_resource_patterns):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TEMP TABLE matched_not_resource_patterns AS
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
            JOIN matched_patterns mp ON mp.not_resource_pattern = nrp.not_resource_pattern;
        """
    )
    return


@app.cell
def _(matched_not_resource_patterns, matched_resource_patterns, mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TEMP TABLE matched_resources AS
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
                    ri.resource_type
                FROM
                    matched_resources mr
                    JOIN aws.resources_with_identities ri ON ri.arn = mr.resource
            )
        SELECT
            ps.principal_arn,
            ps.condition,
            sa.statement_id,
            sa.policy_eval_type,
            sa.effect,
            sa.action,
            sr.resource_arn,
            sr.resource_type
        FROM
            statement_actions sa
            JOIN statement_resources sr ON sr.statement_id = sa.statement_id
            AND sr.policy_eval_type = sa.policy_eval_type
            AND sr.effect = sa.effect
            JOIN aws.policy_statements ps ON ps.statement_id = sa.statement_id
            JOIN aws.action_resource_types art ON art.action = sa.action
            AND art.resource_type = sr.resource_type;
        """
    )
    return


@app.cell(hide_code=True)
def _(mo, statement_permission_triples):
    _df = mo.sql(
        f"""
        SELECT * FROM statement_permission_triples;
        """
    )
    return


@app.cell
def _(mo, statement_permission_triples):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TEMP TABLE identity_allowed_triples AS
        SELECT *
        FROM statement_permission_triples
        WHERE policy_eval_type = 'identity'
          AND effect = 'Allow';
        """
    )
    return


@app.cell
def _(mo, statement_permission_triples):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TEMP TABLE identity_denied_triples AS
        SELECT *
        FROM statement_permission_triples
        WHERE policy_eval_type = 'identity'
          AND effect = 'Deny';
        """
    )
    return


@app.cell
def _(mo, statement_permission_triples):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TEMP TABLE boundary_allowed_triples AS
        SELECT *
        FROM statement_permission_triples
        WHERE policy_eval_type = 'permissions_boundary'
          AND effect = 'Allow';
        """
    )
    return


@app.cell
def _(mo, statement_permission_triples):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TEMP TABLE boundary_denied_triples AS
        SELECT *
        FROM statement_permission_triples
        WHERE policy_eval_type = 'permissions_boundary'
          AND effect = 'Deny';
        """
    )
    return


@app.cell
def _(identity_allowed_triples, mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TEMP TABLE identity_effective_triples AS
        SELECT a.*
        FROM identity_allowed_triples a
        ANTI JOIN identity_denied_triples d
            ON d.principal_arn = a.principal_arn
            AND d.action = a.action
            AND d.resource_arn = a.resource_arn;
        """
    )
    return


@app.cell
def _(boundary_allowed_triples, mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TEMP TABLE boundary_effective_triples AS
        SELECT a.*
        FROM boundary_allowed_triples a
        ANTI JOIN boundary_denied_triples d
            ON d.principal_arn = a.principal_arn
            AND d.action = a.action
            AND d.resource_arn = a.resource_arn;
        """
    )
    return


@app.cell
def _(
    boundary_effective_triples,
    identity_effective_triples,
    mo,
    statement_permission_triples,
):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TEMP TABLE final_permission_triples AS
        SELECT ie.*
        FROM identity_effective_triples ie
        WHERE NOT EXISTS (
            SELECT 1
            FROM statement_permission_triples spt
            WHERE spt.principal_arn = ie.principal_arn
              AND spt.policy_eval_type = 'permissions_boundary'
        )

        UNION ALL

        SELECT ie.*
        FROM identity_effective_triples ie
        JOIN boundary_effective_triples be
            ON be.principal_arn = ie.principal_arn
           AND be.action = ie.action
           AND be.resource_arn = ie.resource_arn;
        """
    )
    return


@app.cell(hide_code=True)
def _(final_permission_triples, mo):
    _df = mo.sql(
        f"""
        CREATE OR REPLACE TABLE aws.final_permissions2 AS
        SELECT
            principal_arn,
            resource_arn,
            resource_type,
            list_sort(list_distinct(array_agg(action))) AS effective_permissions
        FROM
            final_permission_triples
        GROUP BY
            principal_arn,
            resource_arn,
            resource_type;
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        select * from aws.final_permissions2;
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    distinct_principals = mo.sql(
        f"""
        SELECT distinct(principal_arn) FROM aws.final_permissions2;
        """,
        output=False,
    )
    return (distinct_principals,)


@app.cell(hide_code=True)
def _(distinct_principals, mo):
    dropdown_principal = mo.ui.dropdown.from_series(
        distinct_principals["principal_arn"], searchable=True, full_width=True
    )
    dropdown_principal
    return (dropdown_principal,)


@app.cell(hide_code=True)
def _(dropdown_principal, mo):
    get_permissions = mo.sql(
        f"""
        SELECT
            resource_type,
            resource_arn,
            effective_permissions
        FROM
            aws.final_permissions2
        WHERE
            principal_arn = '{dropdown_principal.value}'
        ORDER BY
            resource_type,
            resource_arn;
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        SELECT * FROM lookup.aws.organization_policies;
        """
    )
    return


@app.cell
def _():
    return


if __name__ == "__main__":
    app.run()
