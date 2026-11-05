SELECT coalesce(max(principal_id) + 1, 0) FROM native_numbered_principals;
