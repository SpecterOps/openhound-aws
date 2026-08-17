-- Conversion repeatedly looks up small groups of rows by account, principal,
-- resource, or action. These ART indexes are created only after all owning
-- tables have been materialized, allowing DuckDB to serve those point lookups
-- without scanning the full preprocessing result each time.

CREATE INDEX IF NOT EXISTS principal_permission_edges_resource_arn_idx
    ON __SCHEMA__.principal_permission_edges (resource_arn);

CREATE INDEX IF NOT EXISTS principal_permission_edges_principal_arn_idx
    ON __SCHEMA__.principal_permission_edges (principal_arn);

CREATE INDEX IF NOT EXISTS principal_permission_edges_principal_account_id_idx
    ON __SCHEMA__.principal_permission_edges (principal_account_id);

CREATE INDEX IF NOT EXISTS principal_evaluation_permissions_principal_arn_idx
    ON __SCHEMA__.principal_evaluation_permissions (principal_arn);

CREATE INDEX IF NOT EXISTS s3_permission_candidates_resource_arn_idx
    ON __SCHEMA__.s3_permission_candidates (resource_arn);

CREATE INDEX IF NOT EXISTS s3_object_permission_requests_bucket_arn_idx
    ON __SCHEMA__.s3_object_permission_requests (bucket_arn);

CREATE INDEX IF NOT EXISTS s3_object_inventory_bucket_arn_idx
    ON __SCHEMA__.s3_object_inventory (bucket_arn);

CREATE INDEX IF NOT EXISTS s3_identity_fast_permissions_principal_arn_idx
    ON __SCHEMA__.s3_identity_fast_permissions (principal_arn);

CREATE INDEX IF NOT EXISTS direct_grant_permissions_resource_arn_idx
    ON __SCHEMA__.direct_grant_permissions (resource_arn);

CREATE INDEX IF NOT EXISTS principal_constraint_inputs_principal_arn_idx
    ON __SCHEMA__.principal_constraint_inputs (principal_arn);

CREATE INDEX IF NOT EXISTS principal_condition_context_principal_arn_idx
    ON __SCHEMA__.principal_condition_context (principal_arn);

CREATE INDEX IF NOT EXISTS resource_condition_context_resource_arn_idx
    ON __SCHEMA__.resource_condition_context (resource_arn);

CREATE INDEX IF NOT EXISTS policy_statements_principal_arn_idx
    ON __SCHEMA__.policy_statements (principal_arn);

CREATE INDEX IF NOT EXISTS permission_boundary_statements_principal_arn_idx
    ON __SCHEMA__.permission_boundary_statements (principal_arn);

CREATE INDEX IF NOT EXISTS permission_boundaries_principal_arn_idx
    ON __SCHEMA__.permission_boundaries (principal_arn);

CREATE INDEX IF NOT EXISTS s3_bucket_authorization_context_bucket_arn_idx
    ON __SCHEMA__.s3_bucket_authorization_context (bucket_arn);

CREATE INDEX IF NOT EXISTS organization_policy_statements_target_account_id_idx
    ON __SCHEMA__.organization_policy_statements (target_account_id);

CREATE INDEX IF NOT EXISTS effective_organization_policy_accounts_target_account_id_idx
    ON __SCHEMA__.effective_organization_policy_accounts (target_account_id);

CREATE INDEX IF NOT EXISTS policy_attachments_policy_arn_idx
    ON __SCHEMA__.policy_attachments (policy_arn);

CREATE INDEX IF NOT EXISTS role_trusted_services_account_id_idx
    ON __SCHEMA__.role_trusted_services (account_id);

CREATE INDEX IF NOT EXISTS instance_profile_roles_instance_profile_arn_idx
    ON __SCHEMA__.instance_profile_roles (instance_profile_arn);
