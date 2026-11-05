INSERT INTO __SCHEMA__.native_conversion_account_headers
WITH principal_headers AS (
    SELECT
        dispatch_account_id,
        dispatch_principal_id // 64 AS principal_partition_id,
        list(program ORDER BY dispatch_principal_id) AS principal_programs
    FROM native_dispatch_principal_programs
    WHERE dispatch_account_id = ? AND dispatch_principal_id // 64 = ?
    GROUP BY dispatch_account_id, principal_partition_id
)
SELECT
    principals.dispatch_account_id AS account_id,
    principals.principal_partition_id,
    principals.principal_programs,
    []::VARCHAR[] AS organization_programs
FROM principal_headers principals
ORDER BY account_id;
