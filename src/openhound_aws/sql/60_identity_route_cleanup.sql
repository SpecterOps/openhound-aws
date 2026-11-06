-- Remove selector and routing staging after every bounded candidate batch has been
-- inserted. Phase 61 retains only the compact dimensions and resolved route tables it
-- needs to construct native requests; those are dropped by phase 62.
DROP TABLE __SCHEMA__.identity_cross_account_s3_routes;
DROP TABLE __SCHEMA__.identity_action_target_routes;
DROP TABLE __SCHEMA__.identity_principal_action_routes;
DROP TABLE __SCHEMA__.identity_statement_action_routes;
DROP TABLE __SCHEMA__.identity_selector_target_maps;
DROP TABLE __SCHEMA__.identity_statement_selectors;
DROP TABLE __SCHEMA__.identity_resource_selector_programs;
DROP TABLE identity_candidate_principals;
DROP TABLE IF EXISTS identity_statement_action_route_batch;
DROP TABLE IF EXISTS identity_resource_selector_program_batch;
