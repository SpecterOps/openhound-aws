SELECT DISTINCT dispatch_account_id, dispatch_principal_id // 64
FROM native_dispatch_principal_programs
ORDER BY 1, 2 LIMIT 64 OFFSET ?;
