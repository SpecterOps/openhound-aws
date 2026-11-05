INSERT INTO __SCHEMA__.native_conversion_account_headers
WITH principal_headers AS (
    SELECT
        dispatch_account_id,
        dispatch_principal_id // 64 AS principal_partition_id,
        list(program ORDER BY dispatch_principal_id) AS principal_programs
    FROM native_dispatch_principal_programs
    WHERE dispatch_account_id = ? AND dispatch_principal_id // 64 = ?
    GROUP BY dispatch_account_id, principal_partition_id
), organization_headers AS (
    SELECT
        dispatch_account_id,
        list(program ORDER BY account_program_id) AS organization_programs
    FROM native_account_organization_programs
    WHERE dispatch_account_id = ?
    GROUP BY dispatch_account_id
)
SELECT
    principals.dispatch_account_id AS account_id,
    principals.principal_partition_id,
    principals.principal_programs,
    organizations.organization_programs
FROM principal_headers principals
LEFT JOIN organization_headers organizations USING (dispatch_account_id)
ORDER BY account_id;
