import duckdb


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
