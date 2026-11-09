CREATE OR REPLACE TABLE __SCHEMA__.native_conversion_account_headers (
    account_id VARCHAR, principal_partition_id UBIGINT,
    principal_programs VARCHAR[], organization_programs VARCHAR[]
);
CREATE OR REPLACE TABLE __SCHEMA__.native_conversion_resource_batches (
    partition_id UINTEGER, resource_programs VARCHAR[]
);

-- Keep organization programs scalar. The consumer loads only the program IDs
-- referenced by its bounded request chunk, rather than every account program.
CREATE OR REPLACE TABLE __SCHEMA__.native_conversion_organization_programs AS
SELECT dispatch_account_id AS account_id, account_program_id AS program_id, program
FROM native_account_organization_programs;
