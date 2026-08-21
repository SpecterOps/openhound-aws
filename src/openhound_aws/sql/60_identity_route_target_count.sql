-- Return the exclusive upper bound for dense target IDs. Python uses this value to
-- schedule bounded selector-map and candidate-route batches, including an empty set.
SELECT coalesce(max(target_id) + 1, 0)
FROM permission_target_dimensions;
