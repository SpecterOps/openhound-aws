from collections.abc import Iterable

import duckdb

from openhound_aws.kinds import nodes as nk

POLICY_EVAL_ACTIONS = [
    "sts:AssumeRole",
    "iam:PassRole",
    "lambda:InvokeFunction",
    "lambda:UpdateFunctionCode",
    "lambda:UpdateFunctionConfiguration",
    "lambda:DeleteFunction",
    "ec2:TerminateInstances",
    "ec2:CreateImage",
    "ec2:CreateSnapshot",
    "ssm:GetParameter",
    "ssm:PutParameter",
    "ssm:DeleteParameter",
    "s3:ListBucket",
    "s3:GetObject",
    "s3:PutObject",
    "s3:DeleteObject",
    "kms:Decrypt",
]


def unested_policies(con, schema: str = "aws"):
    con.execute(f"""
        CREATE OR REPLACE TABLE {schema}.unnested_policies AS
        WITH principal_policies AS (
            SELECT
                'inline' AS policy_source,
                entity_type,
                entity_name,
                entity_id,
                policy_name,
                NULL AS policy_arn,
                account_id,
                policy_document
            FROM aws.inline_policies
        
            UNION ALL
        
            SELECT
                'managed' AS policy_source,
                entity_type,
                entity_name,
                entity_id,
                policy_name,
                policy_arn,
                account_id,
                policy_document
            FROM aws.policy_attachments
            WHERE policy_document IS NOT NULL
        ),
        policy_statements AS (
            SELECT
                principal_policies.*,
                statement.value AS statement_json
            FROM principal_policies,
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
            entity_type,
            entity_name,
            entity_id,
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
            not_resource,
            statement_json
        FROM statement_not_resources;
""")


def create_resources_with_identities(
    con: duckdb.DuckDBPyConnection, schema: str = "aws"
) -> None:
    """Create unified table from all AWS resources and IAM identities."""
    con.execute(
        f"""
        CREATE OR REPLACE TABLE {schema}.resources_with_identities AS
        SELECT
            arn,
            owning_account_id,
            region,
            resource_type,
            service,
            CAST(properties AS VARCHAR) AS properties,
            last_reported_at,
            name,
            _dlt_id,
            _dlt_load_id
        FROM {schema}.resources
        UNION ALL
        SELECT
            arn,
            account_id AS owning_account_id,
            'global' AS region,
            'iam:group' AS resource_type,
            'iam' AS service,
            '{{}}' AS properties,
            create_date AS last_reported_at,
            group_name AS name,
            _dlt_id,
            _dlt_load_id
        FROM {schema}.groups
        UNION ALL
        SELECT
            arn,
            account_id AS owning_account_id,
            'global' AS region,
            'iam:user' AS resource_type,
            'iam' AS service,
            '{{}}' AS properties,
            create_date AS last_reported_at,
            user_name AS name,
            _dlt_id,
            _dlt_load_id
        FROM {schema}.users
        UNION ALL
        SELECT
            arn,
            account_id AS owning_account_id,
            'global' AS region,
            'iam:role' AS resource_type,
            'iam' AS service,
            '{{}}' AS properties,
            create_date AS last_reported_at,
            role_name AS name,
            _dlt_id,
            _dlt_load_id
        FROM {schema}.roles
        UNION ALL
        SELECT
            arn,
            account_id AS owning_account_id,
            'global' AS region,
            'iam:policy' AS resource_type,
            'iam' AS service,
            '{{}}' AS properties,
            create_date AS last_reported_at,
            policy_name AS name,
            _dlt_id,
            _dlt_load_id
        FROM {schema}.policies
        """
    )


# (pl.entity_type,)
# (pl.entity_name,)
def has_permissions(con: duckdb.DuckDBPyConnection, schema: str = "aws"):
    con.execute(f"""
        CREATE OR REPLACE TABLE {schema}.has_permissions AS
        SELECT
            pl.entity_id,
            pl.action_permission,
            pl.resource,
            rr.arn,
            rr.owning_account_id
        FROM aws.resources_with_identities as rr
        JOIN 
            aws.unnested_policies pl 
            ON rr.service GLOB pl.action_service AND rr.arn GLOB pl.resource 
    """)


def distinct_permissions(con: duckdb.DuckDBPyConnection, schema: str = "aws"):
    con.execute(f"""
        CREATE OR REPLACE TABLE {schema}.distinct_permissions AS
        SELECT 
            entity_id,
            arn,
            list(DISTINCT action_permission) AS action_permission,
        FROM
            {schema}.has_permissions 
        GROUP BY 
            entity_id, arn;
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
            r.role_id,
            r.account_id,
            CAST(stmt.key AS INTEGER) AS statement_index,
            json_extract_string(stmt.value, '$.Effect') AS effect,
            json_extract_string(stmt.value, '$.Action') AS action,
            json_extract(stmt.value, '$.Condition') AS condition,
            json_extract(stmt.value, '$.Principal') AS principal
        FROM {schema}.roles r,
             json_each(r.assume_role_policy_document, '$.Statement') AS stmt
        """
    )


def create_used_policies(con: duckdb.DuckDBPyConnection, schema: str = "aws") -> None:
    """Extract distinct used policies from policy attachments."""
    con.execute(
        f"""
        CREATE OR REPLACE TABLE {schema}.used_policies AS
        SELECT DISTINCT policy_arn
        FROM {schema}.policy_attachments
        """
    )


def transforms(con: duckdb.DuckDBPyConnection, schema: str = "aws") -> None:
    """Apply all AWS preprocessing transformations to DuckDB."""
    create_resources_with_identities(con, schema)
    create_role_trust_statements(con, schema)
    create_used_policies(con, schema)
    unested_policies(con, schema)
    has_permissions(con, schema)
