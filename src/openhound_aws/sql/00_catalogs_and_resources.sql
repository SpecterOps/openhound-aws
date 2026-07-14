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

CREATE TABLE IF NOT EXISTS __SCHEMA__.resources_with_identities (
        arn VARCHAR,
        owning_account_id VARCHAR,
        region VARCHAR,
        resource_type VARCHAR,
        service VARCHAR
    );
