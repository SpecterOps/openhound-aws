-- This file mirrors the ordered transformations in notebooks/lookup.py.

CREATE OR REPLACE TABLE __SCHEMA__.action_catalog AS
        SELECT alias AS action, service
        FROM read_json_auto('__AWS_ACTIONS_PATH__');

CREATE OR REPLACE TABLE __SCHEMA__.action_resource_types AS
        SELECT action, resource_type
        FROM read_json_auto('__AWS_TYPES_PATH__'),
             UNNEST(resource_types) AS types(resource_type);

CREATE TABLE IF NOT EXISTS __SCHEMA__.ec2_instances (
            arn VARCHAR, account_id VARCHAR, region VARCHAR
        );
        CREATE TABLE IF NOT EXISTS __SCHEMA__.s3_buckets (
            arn VARCHAR, account_id VARCHAR, region VARCHAR
        );
        CREATE TABLE IF NOT EXISTS __SCHEMA__.lambda_functions (
            function_arn VARCHAR, account_id VARCHAR, region VARCHAR
        );
        CREATE TABLE IF NOT EXISTS __SCHEMA__.kms_keys (
            arn VARCHAR, account_id VARCHAR, region VARCHAR
        );
        CREATE TABLE IF NOT EXISTS __SCHEMA__.cloudformation_stacks (
            stack JSON, account_id VARCHAR, region VARCHAR
        );

CREATE OR REPLACE TABLE __SCHEMA__.resources_with_identities AS
        SELECT
            arn,
            account_id AS owning_account_id,
            'global' AS region,
            'iam:group' AS resource_type,
            'iam' AS service
        FROM __SCHEMA__.groups
        UNION ALL
        SELECT arn, account_id, 'global', 'iam:user', 'iam'
        FROM __SCHEMA__.users
        UNION ALL
        SELECT arn, account_id, 'global', 'iam:role', 'iam'
        FROM __SCHEMA__.roles
        UNION ALL
        SELECT arn, account_id, 'global', 'iam:policy', 'iam'
        FROM __SCHEMA__.policies
        UNION ALL
        SELECT arn, account_id, region, 'ec2:instance', 'ec2'
        FROM __SCHEMA__.ec2_instances
        UNION ALL
        SELECT arn, account_id, region, 's3:bucket', 's3'
        FROM __SCHEMA__.s3_buckets
        UNION ALL
        SELECT function_arn, account_id, region, 'lambda:function', 'lambda'
        FROM __SCHEMA__.lambda_functions
        UNION ALL
        SELECT arn, account_id, region, 'kms:key', 'kms'
        FROM __SCHEMA__.kms_keys
        UNION ALL
        SELECT stack ->> '$.StackId', account_id, region,
               'cloudformation:stacks', 'cloudformation'
        FROM __SCHEMA__.cloudformation_stacks;
