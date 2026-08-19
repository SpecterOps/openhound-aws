-- Tables populated from the Python permission-definition catalog.
CREATE OR REPLACE TABLE __SCHEMA__.action_resource_types (
    action VARCHAR,
    resource_type VARCHAR
);

CREATE OR REPLACE TABLE __SCHEMA__.action_routes (
    action VARCHAR,
    projection VARCHAR,
    dispatch_to_resource_account BOOLEAN,
    accepts_resource_policy BOOLEAN,
    resource_policy_mode VARCHAR
);

CREATE OR REPLACE TABLE __SCHEMA__.action_target_rules (
    action VARCHAR,
    target_mode VARCHAR,
    evaluation_service VARCHAR,
    evaluation_resource_path VARCHAR,
    evaluation_resource_type VARCHAR,
    evaluation_action_scope VARCHAR,
    evaluation_region_scope VARCHAR,
    preserve_evaluation_target BOOLEAN,
    account_local BOOLEAN,
    evaluation_parent_resource_type VARCHAR,
    evaluation_resource_suffix VARCHAR
);

CREATE OR REPLACE TABLE __SCHEMA__.principal_evaluation_actions (
    action VARCHAR
);
