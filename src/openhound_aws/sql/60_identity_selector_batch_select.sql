-- Filter the selector catalog before UNNEST/GLOB. A correlated filter in the map
-- query can be planned after matching every selector against the target shard.
CREATE OR REPLACE TEMP TABLE identity_resource_selector_program_batch AS
SELECT programs.selector_id, programs.selector_mode, programs.selector_patterns
FROM __SCHEMA__.identity_resource_selector_programs programs
SEMI JOIN identity_statement_action_route_batch routes USING (selector_id);
