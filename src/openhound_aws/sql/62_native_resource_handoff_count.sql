SELECT coalesce(max(partition_id) + 1, 0) FROM __SCHEMA__.native_resource_programs;
