-- Resolve shared static resource selectors for one bounded target shard. Parameters
-- are target-start, shard-size, target-start, and target-end respectively.
-- One selector may be shared by many statements, so resolve it once and store a
-- sorted target-ID list rather than repeating ARN pattern matching per statement.
-- Only one principal/target batch is live; never accumulate selector lists globally.
DELETE FROM __SCHEMA__.identity_selector_target_maps;
INSERT INTO __SCHEMA__.identity_selector_target_maps
SELECT
    programs.selector_id,
    (? // ?)::UINTEGER AS target_shard_id,
    list(
        DISTINCT targets.target_id
        ORDER BY targets.target_id
    ) AS target_ids
FROM identity_resource_selector_program_batch programs
CROSS JOIN unnest(programs.selector_patterns) patterns(pattern)
JOIN permission_target_dimensions targets
  ON targets.target_id >= ?
 AND targets.target_id < ?
 AND targets.arn GLOB patterns.pattern
WHERE programs.selector_mode IN ('include', 'exclude')
GROUP BY programs.selector_id
ORDER BY programs.selector_id;
