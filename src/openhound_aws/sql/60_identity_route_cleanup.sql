-- Remove route-expansion staging after the bounded batches complete.
DROP TABLE __SCHEMA__.identity_cross_account_s3_routes;
DROP TABLE __SCHEMA__.identity_action_target_routes;
DROP TABLE __SCHEMA__.identity_principal_action_routes;
DROP TABLE __SCHEMA__.identity_statement_action_routes;
DROP TABLE __SCHEMA__.identity_selector_target_maps;
DROP TABLE __SCHEMA__.identity_selector_target_map_metadata;
DROP TABLE __SCHEMA__.identity_statement_selectors;
DROP TABLE __SCHEMA__.identity_resource_selector_programs;
