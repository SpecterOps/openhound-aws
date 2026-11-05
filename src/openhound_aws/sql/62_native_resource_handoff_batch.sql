INSERT INTO __SCHEMA__.native_conversion_resource_batches
SELECT
    partition_id,
    list(program ORDER BY resource_id) AS resource_programs
FROM __SCHEMA__.native_resource_programs
WHERE partition_id = ?
GROUP BY partition_id
ORDER BY partition_id;
