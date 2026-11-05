CREATE OR REPLACE TABLE __SCHEMA__.native_conversion_account_headers (
    account_id VARCHAR, principal_partition_id UBIGINT,
    principal_programs VARCHAR[], organization_programs VARCHAR[]
);
CREATE OR REPLACE TABLE __SCHEMA__.native_conversion_resource_batches (
    partition_id UINTEGER, resource_programs VARCHAR[]
);
