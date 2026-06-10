"""DuckDB schema for AWSHound's collected universe.

Tables are normalized: one row per principal/policy/resource, with
JSON columns for opaque payloads. ARN-keyed primary keys give us
O(log N) point lookups on the hot path; secondary indexes cover the
known reverse-lookup queries.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import duckdb

CURRENT_SCHEMA_VERSION = 1

# Each DDL statement is a separate string so we can execute them
# individually and emit clearer errors on failure.
_DDL_STATEMENTS: tuple[str, ...] = (
    # ----- meta ----------------------------------------------------------
    """
    CREATE TABLE IF NOT EXISTS schema_meta (
        key VARCHAR PRIMARY KEY,
        value VARCHAR NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS collection_status (
        account_id VARCHAR NOT NULL,
        service VARCHAR NOT NULL,
        completed_at TIMESTAMP NOT NULL DEFAULT current_timestamp,
        PRIMARY KEY (account_id, service)
    )
    """,
    # ----- organization + accounts --------------------------------------
    """
    CREATE TABLE IF NOT EXISTS organization (
        id VARCHAR PRIMARY KEY,
        blob VARCHAR
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS account (
        id VARCHAR PRIMARY KEY,
        org_id VARCHAR,
        blob VARCHAR
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS scp_policy (
        arn VARCHAR PRIMARY KEY,
        name VARCHAR,
        aws_managed BOOLEAN,
        content VARCHAR,
        blob VARCHAR
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS scp_attachment (
        account_id VARCHAR NOT NULL,
        scp_arn VARCHAR NOT NULL,
        PRIMARY KEY (account_id, scp_arn)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS rcp_policy (
        arn VARCHAR PRIMARY KEY,
        name VARCHAR,
        aws_managed BOOLEAN,
        content VARCHAR,
        blob VARCHAR
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS rcp_attachment (
        account_id VARCHAR NOT NULL,
        rcp_arn VARCHAR NOT NULL,
        PRIMARY KEY (account_id, rcp_arn)
    )
    """,
    # ----- IAM principals + policies ------------------------------------
    """
    CREATE TABLE IF NOT EXISTS principal (
        arn VARCHAR PRIMARY KEY,
        account_id VARCHAR NOT NULL,
        entity_type VARCHAR NOT NULL,           -- 'user' | 'role' | 'group'
        name VARCHAR,
        blob VARCHAR
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS policy (
        arn VARCHAR PRIMARY KEY,
        account_id VARCHAR,                      -- NULL for AWS-managed
        name VARCHAR,
        is_aws_managed BOOLEAN NOT NULL,
        default_version_id VARCHAR,
        blob VARCHAR
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS inline_policy (
        principal_arn VARCHAR NOT NULL,
        name VARCHAR NOT NULL,
        blob VARCHAR,
        PRIMARY KEY (principal_arn, name)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS principal_managed_policy (
        principal_arn VARCHAR NOT NULL,
        policy_arn VARCHAR NOT NULL,
        PRIMARY KEY (principal_arn, policy_arn)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS principal_group (
        user_arn VARCHAR NOT NULL,
        group_arn VARCHAR NOT NULL,
        PRIMARY KEY (user_arn, group_arn)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS role_trust (
        role_arn VARCHAR PRIMARY KEY,
        blob VARCHAR
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS permissions_boundary (
        principal_arn VARCHAR PRIMARY KEY,
        policy_arn VARCHAR NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS instance_profile (
        arn VARCHAR PRIMARY KEY,
        account_id VARCHAR NOT NULL,
        role_arn VARCHAR,
        name VARCHAR,
        blob VARCHAR
    )
    """,
    # ----- S3 -----------------------------------------------------------
    """
    CREATE TABLE IF NOT EXISTS s3_bucket (
        arn VARCHAR PRIMARY KEY,
        account_id VARCHAR NOT NULL,
        name VARCHAR NOT NULL,
        region VARCHAR,
        creation_date VARCHAR,
        policy_blob VARCHAR,
        acl_blob VARCHAR,
        bpa_blob VARCHAR,
        ownership_blob VARCHAR,
        tags_blob VARCHAR
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS s3_object (
        bucket_arn VARCHAR NOT NULL,
        key VARCHAR NOT NULL,
        blob VARCHAR,
        PRIMARY KEY (bucket_arn, key)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS account_public_access_block (
        account_id VARCHAR PRIMARY KEY,
        bpa_blob VARCHAR
    )
    """,
    # ----- KMS ----------------------------------------------------------
    """
    CREATE TABLE IF NOT EXISTS kms_key (
        arn VARCHAR PRIMARY KEY,
        account_id VARCHAR NOT NULL,
        key_id VARCHAR,
        blob VARCHAR,
        policy_blob VARCHAR
    )
    """,
    # ----- Lambda -------------------------------------------------------
    """
    CREATE TABLE IF NOT EXISTS lambda_function (
        arn VARCHAR PRIMARY KEY,
        account_id VARCHAR NOT NULL,
        name VARCHAR,
        blob VARCHAR,
        resource_policy_blob VARCHAR,
        url_config_blob VARCHAR
    )
    """,
    # ----- SSM ----------------------------------------------------------
    """
    CREATE TABLE IF NOT EXISTS ssm_parameter (
        arn VARCHAR PRIMARY KEY,
        account_id VARCHAR NOT NULL,
        name VARCHAR,
        blob VARCHAR
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS ssm_managed_instance (
        account_id VARCHAR NOT NULL,
        instance_id VARCHAR NOT NULL,
        blob VARCHAR,
        PRIMARY KEY (account_id, instance_id)
    )
    """,
    # ----- EC2 ----------------------------------------------------------
    """
    CREATE TABLE IF NOT EXISTS ec2_instance (
        arn VARCHAR PRIMARY KEY,
        account_id VARCHAR NOT NULL,
        instance_id VARCHAR NOT NULL,
        region VARCHAR,
        blob VARCHAR
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS ec2_instance_volume (
        instance_arn VARCHAR NOT NULL,
        volume_arn VARCHAR NOT NULL,
        PRIMARY KEY (instance_arn, volume_arn)
    )
    """,
    # ----- CloudFormation ----------------------------------------------
    """
    CREATE TABLE IF NOT EXISTS cloudformation_stack (
        arn VARCHAR PRIMARY KEY,
        account_id VARCHAR NOT NULL,
        region VARCHAR,
        name VARCHAR,
        blob VARCHAR
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS cloudformation_resource (
        stack_arn VARCHAR NOT NULL,
        physical_id VARCHAR NOT NULL,
        logical_id VARCHAR,
        resource_type VARCHAR,
        blob VARCHAR,
        PRIMARY KEY (stack_arn, physical_id)
    )
    """,
    # ----- EKS ----------------------------------------------------------
    """
    CREATE TABLE IF NOT EXISTS eks_cluster (
        arn VARCHAR PRIMARY KEY,
        account_id VARCHAR NOT NULL,
        name VARCHAR NOT NULL,
        oidc_issuer VARCHAR,
        blob VARCHAR
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS eks_node_group (
        arn VARCHAR PRIMARY KEY,
        cluster_arn VARCHAR,
        role_arn VARCHAR,
        cluster_name VARCHAR NOT NULL,
        name VARCHAR,
        blob VARCHAR
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS eks_access_entry (
        cluster_arn VARCHAR NOT NULL,
        principal_arn VARCHAR NOT NULL,
        blob VARCHAR,
        PRIMARY KEY (cluster_arn, principal_arn)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS eks_pod_identity_association (
        cluster_arn VARCHAR NOT NULL,
        role_arn VARCHAR NOT NULL,
        namespace VARCHAR,
        service_account VARCHAR,
        blob VARCHAR,
        PRIMARY KEY (cluster_arn, role_arn, namespace, service_account)
    )
    """,
)

# Secondary indexes — added after table creation so DDL stays readable.
_INDEX_STATEMENTS: tuple[str, ...] = (
    "CREATE INDEX IF NOT EXISTS idx_principal_account ON principal(account_id)",
    "CREATE INDEX IF NOT EXISTS idx_principal_entity_type ON principal(entity_type)",
    "CREATE INDEX IF NOT EXISTS idx_policy_account ON policy(account_id)",
    "CREATE INDEX IF NOT EXISTS idx_inline_policy_principal ON inline_policy(principal_arn)",
    "CREATE INDEX IF NOT EXISTS idx_pmp_policy ON principal_managed_policy(policy_arn)",
    "CREATE INDEX IF NOT EXISTS idx_principal_group_group ON principal_group(group_arn)",
    "CREATE INDEX IF NOT EXISTS idx_instance_profile_role ON instance_profile(role_arn)",
    "CREATE INDEX IF NOT EXISTS idx_scp_attachment_scp ON scp_attachment(scp_arn)",
    "CREATE INDEX IF NOT EXISTS idx_rcp_attachment_rcp ON rcp_attachment(rcp_arn)",
    "CREATE INDEX IF NOT EXISTS idx_s3_bucket_account ON s3_bucket(account_id)",
    "CREATE INDEX IF NOT EXISTS idx_s3_object_bucket ON s3_object(bucket_arn)",
    "CREATE INDEX IF NOT EXISTS idx_kms_key_account ON kms_key(account_id)",
    "CREATE INDEX IF NOT EXISTS idx_lambda_function_account ON lambda_function(account_id)",
    "CREATE INDEX IF NOT EXISTS idx_ssm_parameter_account ON ssm_parameter(account_id)",
    "CREATE INDEX IF NOT EXISTS idx_ec2_instance_account ON ec2_instance(account_id)",
    "CREATE INDEX IF NOT EXISTS idx_ec2_instance_volume_volume ON ec2_instance_volume(volume_arn)",
    "CREATE INDEX IF NOT EXISTS idx_cfn_stack_account ON cloudformation_stack(account_id)",
    "CREATE INDEX IF NOT EXISTS idx_cfn_resource_stack ON cloudformation_resource(stack_arn)",
    "CREATE INDEX IF NOT EXISTS idx_eks_cluster_account ON eks_cluster(account_id)",
    "CREATE INDEX IF NOT EXISTS idx_eks_node_group_cluster ON eks_node_group(cluster_arn)",
    "CREATE INDEX IF NOT EXISTS idx_eks_node_group_role ON eks_node_group(role_arn)",
)


def apply_schema(con: duckdb.DuckDBPyConnection) -> None:
    """Create all AWSHound tables and indexes on *con* if missing. Idempotent."""
    for stmt in _DDL_STATEMENTS:
        con.execute(stmt)
    for stmt in _INDEX_STATEMENTS:
        con.execute(stmt)
    con.execute(
        "INSERT OR REPLACE INTO schema_meta(key, value) VALUES ('schema_version', ?)",
        [str(CURRENT_SCHEMA_VERSION)],
    )
