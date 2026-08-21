-- Phase 00: create the SQL representation of the Python-owned permission catalog.
-- transforms.create_permission_catalogs populates these tables with the parameterized
-- insert files in this directory. SQL consumes the catalog but does not redefine it.

-- Map each modeled AWS action to every resource type it can evaluate against.
CREATE OR REPLACE TABLE __SCHEMA__.action_resource_types (
    action VARCHAR,
    resource_type VARCHAR
);

-- Store authorization and projection behavior for each modeled action. Projection is
-- consumed by Python graph dispatch; resource-policy fields shape generic Rust input.
CREATE OR REPLACE TABLE __SCHEMA__.action_routes (
    action VARCHAR,
    projection VARCHAR,
    dispatch_to_resource_account BOOLEAN,
    accepts_resource_policy BOOLEAN,
    resource_policy_mode VARCHAR
);

-- Describe exceptional graph/evaluation targets such as account, parent, or self.
-- Ordinary principal-to-resource actions do not need a row in this table.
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

-- Identify actions that also feed principal-level compositions after native evaluation.
CREATE OR REPLACE TABLE __SCHEMA__.principal_evaluation_actions (
    action VARCHAR
);
