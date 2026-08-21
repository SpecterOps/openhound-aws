-- Phase 110: add indexes for selective conversion-time lookups.
-- Conversion repeatedly looks up small groups of rows by account, principal,
-- resource, or action. These ART indexes are created only after all owning
-- tables have been materialized, allowing DuckDB to serve those point lookups
-- without scanning the full preprocessing result each time.

-- Principal constraint lookup used by S3 conversion partitions.
CREATE INDEX IF NOT EXISTS principal_constraint_inputs_principal_arn_idx
    ON __SCHEMA__.principal_constraint_inputs (principal_arn);

-- Principal condition context lookup used while compiling native programs.
CREATE INDEX IF NOT EXISTS principal_condition_context_principal_arn_idx
    ON __SCHEMA__.principal_condition_context (principal_arn);

-- Resource condition context lookup used while compiling native resource programs.
CREATE INDEX IF NOT EXISTS resource_condition_context_resource_arn_idx
    ON __SCHEMA__.resource_condition_context (resource_arn);

-- Boundary lookup used by remaining service-specific permission evaluation.
CREATE INDEX IF NOT EXISTS permission_boundaries_principal_arn_idx
    ON __SCHEMA__.permission_boundaries (principal_arn);

-- Account-scoped organization statement lookup used by conversion evaluators.
CREATE INDEX IF NOT EXISTS organization_policy_statements_target_account_id_idx
    ON __SCHEMA__.organization_policy_statements (target_account_id);

-- Effective organization attachment lookup used to compile policy ceilings.
CREATE INDEX IF NOT EXISTS effective_organization_policy_accounts_target_account_id_idx
    ON __SCHEMA__.effective_organization_policy_accounts (target_account_id);

-- Role trusted-service lookup used by principal and EKS compositions.
CREATE INDEX IF NOT EXISTS role_trusted_services_account_id_idx
    ON __SCHEMA__.role_trusted_services (account_id);

-- Instance-profile role lookup used by EC2 relationship conversion.
CREATE INDEX IF NOT EXISTS instance_profile_roles_instance_profile_arn_idx
    ON __SCHEMA__.instance_profile_roles (instance_profile_arn);
