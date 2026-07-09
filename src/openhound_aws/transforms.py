from pathlib import Path

import duckdb

AWS_ACTIONS_PATH = Path(__file__).parent / "data" / "aws_actionsv2.json"


def create_action_catalog(con: duckdb.DuckDBPyConnection, schema: str = "aws") -> None:
    """Create lean action lookup table for policy evaluation."""
    con.execute(
        f"""
        CREATE OR REPLACE TABLE {schema}.action_catalog AS
        SELECT
            lower(alias) as action,
            lower(service) as service
        FROM read_json_auto('{AWS_ACTIONS_PATH}')
        """
    )


def resources_with_identities(
    con: duckdb.DuckDBPyConnection, schema: str = "aws"
) -> None:
    con.execute(f"""
        CREATE OR REPLACE TABLE {schema}.resources_with_identities AS
        -- Make sure the service is lowercase when adding additional resources
        SELECT
            arn,
            account_id AS owning_account_id,
            'global' AS region,
            'iam:group' AS resource_type,
            'iam' AS service
        FROM
            {schema}.groups
        UNION ALL
        SELECT
            arn,
            account_id AS owning_account_id,
            'global' AS region,
            'iam:user' AS resource_type,
            'iam' AS service
        FROM
            {schema}.users
        UNION ALL
        SELECT
            arn,
            account_id AS owning_account_id,
            'global' AS region,
            'iam:role' AS resource_type,
            'iam' AS service
        FROM
            {schema}.roles
        UNION ALL
        SELECT
            arn,
            account_id AS owning_account_id,
            'global' AS region,
            'iam:policy' AS resource_type,
            'iam' AS service
        FROM
            {schema}.policies
    """)


def principal_policies(con: duckdb.DuckDBPyConnection, schema: str = "aws") -> None:
    con.execute(f"""
        CREATE OR REPLACE TABLE {schema}.principal_policies AS
        WITH
            derived_user_group_memberships AS (
                SELECT
                    u.arn AS user_arn,
                    g.arn AS group_arn
                FROM
                    {schema}.users u
                    CROSS JOIN json_each (
                        COALESCE(CAST(u.group_list AS JSON), CAST('[]' AS JSON))
                    ) AS gl
                    JOIN {schema}.groups g ON g.account_id = u.account_id
                    AND g.group_name = json_extract_string(gl.value, '$')
            )
        SELECT
            'inline' AS policy_source,
            'identity' AS policy_eval_type,
            ip.entity_arn AS principal_arn,
            ip.entity_arn || '/inline-policy/' || ip.policy_name AS policy_identifier,
            to_json(ip.policy_document) AS policy_document
        FROM
            {schema}.inline_policies ip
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
            {schema}.policy_attachments pa
            LEFT JOIN {schema}.policies p ON p.arn = pa.policy_arn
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
            JOIN {schema}.inline_policies ip ON ip.entity_type = 'Group'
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
            JOIN {schema}.policy_attachments pa ON pa.entity_type = 'Group'
            AND pa.entity_arn = dugm.group_arn
            LEFT JOIN {schema}.policies p ON p.arn = pa.policy_arn
        UNION ALL
        SELECT
            'permissions_boundary' AS policy_source,
            'permissions_boundary' AS policy_eval_type,
            pb.principal_arn,
            pb.boundary_policy_arn AS policy_identifier,
            to_json(p.policy_document) AS policy_document
        FROM
            {schema}.permission_boundaries pb
            LEFT JOIN {schema}.policies p ON p.arn = pb.boundary_policy_arn
    """)


def policy_statements(con: duckdb.DuckDBPyConnection, schema: str = "aws") -> None:
    con.execute(f"""
        CREATE OR REPLACE TABLE {schema}.policy_statements AS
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
                    {schema}.principal_policies pp,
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
    """)


def create_role_trust_statements(
    con: duckdb.DuckDBPyConnection, schema: str = "aws"
) -> None:
    """Extract assume role trust policy statements from roles."""
    con.execute(
        f"""
        CREATE OR REPLACE TABLE {schema}.role_trust_statements AS
        SELECT
            r.arn,
            r.role_name,
            json_extract_string(stmt.value, '$.Effect') AS effect,
            json_extract_string(stmt.value, '$.Action') AS action,
            json_extract(stmt.value, '$.Condition') AS condition,
            json_extract(stmt.value, '$.Principal') AS principal
        FROM {schema}.roles r,
             json_each(
                 CASE
                     WHEN json_type(r.assume_role_policy_document, '$.Statement') = 'ARRAY'
                         THEN json_extract(r.assume_role_policy_document, '$.Statement')
                     WHEN json_type(r.assume_role_policy_document, '$.Statement') = 'OBJECT'
                         THEN json_array(json_extract(r.assume_role_policy_document, '$.Statement'))
                     ELSE CAST('[]' AS JSON)
                 END
             ) AS stmt
        """
    )


def policy_eval(con: duckdb.DuckDBPyConnection, schema: str = "aws"):

    con.execute(f"""
        CREATE OR REPLACE TEMP TABLE action_patterns AS
        WITH
            unnested_actions AS (
                SELECT
                    ss.statement_id,
                    ss.policy_eval_type,
                    ss.effect,
                    lower(json_extract_string(action.value, '$')) AS action_pattern
                FROM
                    {schema}.policy_statements ss,
                    json_each (
                        CASE
                            WHEN json_type(ss.statement_json, '$.Action') = 'ARRAY' THEN json_extract(ss.statement_json, '$.Action')
                            ELSE json_array(json_extract(ss.statement_json, '$.Action'))
                        END
                    ) AS action
                WHERE
                    ss.has_action
                    AND NOT ss.has_not_action
            )
        SELECT
            statement_id,
            policy_eval_type,
            effect,
            action_pattern,
            split_part(action_pattern, ':', 1) as service_pattern
        FROM
            unnested_actions
    """)
    con.execute(f"""
        CREATE OR REPLACE TEMP TABLE not_action_patterns AS
        WITH
            unnested_not_actions AS (
                SELECT
                    ss.statement_id,
                    ss.policy_eval_type,
                    ss.effect,
                    lower(json_extract_string(not_action.value, '$')) AS not_action_pattern
                FROM
                    {schema}.policy_statements ss,
                    json_each (
                        CASE
                            WHEN json_type(ss.statement_json, '$.NotAction') = 'ARRAY' THEN json_extract(ss.statement_json, '$.NotAction')
                            ELSE json_array(json_extract(ss.statement_json, '$.NotAction'))
                        END
                    ) AS not_action
                WHERE
                    ss.has_not_action
                    AND NOT ss.has_action
            )
        SELECT
            statement_id,
            policy_eval_type,
            effect,
            not_action_pattern,
            split_part(not_action_pattern, ':', 1) as not_service_pattern
        FROM
            unnested_not_actions
    """)

    con.execute(f"""
        CREATE OR REPLACE TEMP TABLE resource_patterns AS
        SELECT
            ss.statement_id,
            ss.policy_eval_type,
            ss.effect,
            json_extract_string(resource.value, '$') AS resource_pattern
        FROM
            {schema}.policy_statements ss,
            json_each (
                CASE
                    WHEN json_type(ss.statement_json, '$.Resource') = 'ARRAY' THEN json_extract(ss.statement_json, '$.Resource')
                    ELSE json_array(json_extract(ss.statement_json, '$.Resource'))
                END
            ) AS resource
        WHERE
            ss.has_resource
            AND NOT ss.has_not_resource
            
    """)

    con.execute(f"""
        CREATE OR REPLACE TEMP TABLE not_resource_patterns AS
        SELECT
            ss.statement_id,
            ss.policy_eval_type,
            ss.effect,
            json_extract_string(not_resource.value, '$') AS not_resource_pattern
        FROM
            {schema}.policy_statements ss,
            json_each (
                CASE
                    WHEN json_type(ss.statement_json, '$.NotResource') = 'ARRAY' THEN json_extract(ss.statement_json, '$.NotResource')
                    ELSE json_array(json_extract(ss.statement_json, '$.NotResource'))
                END
            ) AS not_resource
        WHERE
            ss.has_not_resource
            AND NOT ss.has_resource
    """)

    con.execute(f""" 
        CREATE OR REPLACE TEMP TABLE matched_action_patterns AS
        WITH
            distinct_action_patterns AS (
                SELECT DISTINCT
                    action_pattern
                FROM
                    action_patterns
            ),
            matched_patterns AS (
                SELECT
                    dap.action_pattern,
                    ac.action
                FROM
                    distinct_action_patterns dap
                    JOIN {schema}.action_catalog ac ON dap.action_pattern = '*'
                    OR ac.action GLOB dap.action_pattern
            )
        SELECT
            ap.statement_id,
            ap.policy_eval_type,
            ap.effect,
            mp.action
        FROM
            action_patterns ap
            JOIN matched_patterns mp ON mp.action_pattern = ap.action_pattern;
    """)

    con.execute(f"""
        CREATE OR REPLACE TEMP TABLE matched_not_action_patterns AS
        WITH
            distinct_not_action_patterns AS (
                SELECT DISTINCT
                    not_action_pattern
                FROM
                    not_action_patterns
            ),
            matched_patterns AS (
                SELECT
                    dnap.not_action_pattern,
                    ac.action
                FROM
                    distinct_not_action_patterns dnap
                    JOIN {schema}.action_catalog ac ON NOT (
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
            JOIN matched_patterns mp ON mp.not_action_pattern = nap.not_action_pattern;
    """)

    con.execute(f"""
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
                    JOIN {schema}.resources_with_identities r ON drp.resource_pattern = '*'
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
    
    """)

    con.execute(f""" 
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
                    JOIN {schema}.resources_with_identities r ON NOT (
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
    """)

    con.execute("""
        CREATE OR REPLACE TEMP TABLE statement_scope_matches AS
        WITH
            scope_rows AS (
                SELECT
                    statement_id,
                    policy_eval_type,
                    effect,
                    action AS action,
                    NULL::VARCHAR AS resource
                FROM
                    matched_action_patterns
                UNION ALL
                SELECT
                    statement_id,
                    policy_eval_type,
                    effect,
                    not_action AS action,
                    NULL::VARCHAR AS resource
                FROM
                    matched_not_action_patterns
                UNION ALL
                SELECT
                    statement_id,
                    policy_eval_type,
                    effect,
                    NULL::VARCHAR AS action,
                    resource AS resource
                FROM
                    matched_resource_patterns
                UNION ALL
                SELECT
                    statement_id,
                    policy_eval_type,
                    effect,
                    NULL::VARCHAR AS action,
                    not_resource AS resource
                FROM
                    matched_not_resource_patterns
            )
        SELECT
            statement_id,
            policy_eval_type,
            effect,
            list_sort(
                list_distinct(
                    array_agg(action) FILTER(
                        WHERE
                            action IS NOT NULL
                    )
                )
            ) AS actions,
            list_sort(
                list_distinct(
                    array_agg(resource) FILTER(
                        WHERE
                            resource IS NOT NULL
                    )
                )
            ) AS resources
        FROM
            scope_rows
        GROUP BY
            statement_id,
            policy_eval_type,
            effect;
    """)

    con.execute(f"""
        CREATE OR REPLACE TEMP TABLE statement_scope_matches_enriched AS
        SELECT
            ps.principal_arn,
            ps.condition,
            ssm.statement_id,
            ssm.policy_eval_type,
            ssm.effect,
            ssm.actions,
            ssm.resources
        FROM
            statement_scope_matches ssm
            JOIN {schema}.policy_statements ps
                ON ps.statement_id = ssm.statement_id;
            
    """)

    con.execute("""
        CREATE OR REPLACE TEMP TABLE statement_scope_grouped AS 
        SELECT
            principal_arn,
            policy_eval_type,
            list_sort(
                list_distinct(
                    flatten(
                        list(actions) FILTER (
                            WHERE effect = 'Allow'
                        )
                    )
                )
            ) AS allowed_actions,
            list_sort(
                list_distinct(
                    flatten(
                        list(actions) FILTER (
                            WHERE effect = 'Deny'
                        )
                    )
                )
            ) AS denied_actions,
            list_sort(
                list_distinct(
                    flatten(
                        list(resources) FILTER (
                            WHERE effect = 'Allow'
                        )
                    )
                )
            ) AS allowed_resources,
            list_sort(
                list_distinct(
                    flatten(
                        list(resources) FILTER (
                            WHERE effect = 'Deny'
                        )
                    )
                )
            ) AS denied_resources
        FROM
            statement_scope_matches_enriched
        GROUP BY
            principal_arn,
            policy_eval_type;
    """)


def create_used_policies(con: duckdb.DuckDBPyConnection, schema: str = "aws") -> None:
    """Extract distinct managed policies used by attachments or boundaries."""
    con.execute(
        f"""
        CREATE OR REPLACE TABLE {schema}.used_policies AS
        SELECT DISTINCT policy_arn
        FROM (
            SELECT policy_arn
            FROM {schema}.policy_attachments
            WHERE policy_arn IS NOT NULL

            UNION ALL

            SELECT boundary_policy_arn AS policy_arn
            FROM {schema}.permission_boundaries
            WHERE boundary_policy_arn IS NOT NULL
        ) AS policy_refs
        """
    )


def transforms(con: duckdb.DuckDBPyConnection, schema: str = "aws") -> None:
    """Apply AWS preprocessing transformations to DuckDB."""
    create_action_catalog(con, schema)
    resources_with_identities(con, schema)
    principal_policies(con, schema)
    policy_statements(con, schema)
    policy_eval(con, schema)

    # policy_statements(con, schema)

    # create_resources_with_identities(con, schema)

    create_role_trust_statements(con, schema)
    create_used_policies(con, schema)
