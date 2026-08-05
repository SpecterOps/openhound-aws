-- Normalize policy attachments and organization hierarchy into evaluation inputs.

-- Organizations collection is optional for standalone accounts. Empty source
-- tables preserve the normal policy pipeline without inventing organization
-- membership or constraints.
-- This query provides an empty organization hierarchy when that collector is absent.
-- Each output row represents one raw parent/child organization relationship when collected.
CREATE TABLE IF NOT EXISTS __SCHEMA__.organization_relationships (
    organization_id VARCHAR,
    parent_id VARCHAR,
    parent_type VARCHAR,
    child_id VARCHAR,
    child_type VARCHAR
);

-- This query provides an empty organization inventory when that collector is absent.
-- Each output row represents one raw organization document per management account when collected.
CREATE TABLE IF NOT EXISTS __SCHEMA__.organizations (
    account_id VARCHAR,
    organization JSON
);

-- This query provides an empty SCP inventory when that collector is absent.
-- Each output row represents one raw service control policy when collected.
CREATE TABLE IF NOT EXISTS __SCHEMA__.service_control_policies (
    account_id VARCHAR,
    id VARCHAR,
    name VARCHAR,
    content JSON,
    targets JSON
);

-- This query provides an empty RCP inventory when that collector is absent.
-- Each output row represents one raw resource control policy when collected.
CREATE TABLE IF NOT EXISTS __SCHEMA__.resource_control_policies (
    account_id VARCHAR,
    id VARCHAR,
    name VARCHAR,
    content JSON,
    targets JSON
);

-- Permissions-boundary collection is also optional. DLT does not create a raw
-- table when none of the collected users or roles has a boundary, so provide
-- the empty relation expected by policy evaluation and conversion lookups.
-- Each row represents one managed-policy boundary attached to a principal.
CREATE TABLE IF NOT EXISTS __SCHEMA__.permission_boundaries (
    principal_arn VARCHAR,
    boundary_policy_arn VARCHAR
);

-- This query assembles every identity policy effective for an IAM user or role.
-- It uses Inline policies, managed policies/attachments, users, and groups.
-- Each output row represents one policy document per effective principal/policy source.
-- When evaluating access, group policies are inherited by users; no statement decision occurs here.
-- These rows are used later by policy_statements in 30_policy_statements.sql.
CREATE
OR REPLACE TABLE __SCHEMA__.principal_policies AS
        WITH memberships AS (
            SELECT users.arn AS user_arn, groups.arn AS group_arn
            FROM __SCHEMA__.users users,
                 json_each(coalesce(users.group_list, '[]'::JSON)) membership
                 JOIN __SCHEMA__.groups groups
                   ON groups.account_id = users.account_id
                  AND groups.group_name = json_extract_string(membership.value, '$')
        )
SELECT 'inline'                                                         AS policy_source,
       'identity'                                                       AS policy_eval_type,
       policies.entity_arn                                              AS principal_arn,
       policies.entity_arn || '/inline-policy/' || policies.policy_name AS policy_identifier,
       to_json(policies.policy_document)                                AS policy_document
FROM __SCHEMA__.inline_policies policies
WHERE policies.entity_type IN ('User', 'Role')
UNION ALL
SELECT 'managed',
       'identity',
       attachments.entity_arn,
       attachments.policy_arn,
       to_json(policies.policy_document)
FROM __SCHEMA__.policy_attachments attachments
         LEFT JOIN __SCHEMA__.policies policies ON policies.arn = attachments.policy_arn
WHERE attachments.entity_type IN ('User', 'Role')
UNION ALL
SELECT 'group_inline',
       'identity',
       memberships.user_arn,
       memberships.group_arn || '/inline-policy/' || policies.policy_name,
       to_json(policies.policy_document)
FROM memberships
         JOIN __SCHEMA__.inline_policies policies
              ON policies.entity_type = 'Group'
                  AND policies.entity_arn = memberships.group_arn
UNION ALL
SELECT 'group_managed',
       'identity',
       memberships.user_arn,
       memberships.group_arn || '/managed-policy/' || attachments.policy_arn,
       to_json(policies.policy_document)
FROM memberships
         JOIN __SCHEMA__.policy_attachments attachments
              ON attachments.entity_type = 'Group'
                  AND attachments.entity_arn = memberships.group_arn
         LEFT JOIN __SCHEMA__.policies policies ON policies.arn = attachments.policy_arn;

-- This query resolves each principal's permissions-boundary policy document.
-- It uses permission_boundaries and managed policies.
-- Each output row represents one principal boundary attachment.
-- Missing policy documents remain visible, but they are not treated as known
-- deny-all boundaries.
-- These rows are used later by permission_boundary_statements and boundary evaluation.
CREATE
OR REPLACE TABLE __SCHEMA__.permission_boundary_policies AS
SELECT 'permissions_boundary'            AS policy_source,
       'permissions_boundary'            AS policy_eval_type,
       boundaries.principal_arn,
       boundaries.boundary_policy_arn    AS policy_identifier,
       to_json(policies.policy_document) AS policy_document
FROM __SCHEMA__.permission_boundaries boundaries
         LEFT JOIN __SCHEMA__.policies policies
                   ON policies.arn = boundaries.boundary_policy_arn;

-- This query maps every organization entity to each descendant account.
-- It uses collected parent/child organization relationships.
-- Each output row represents one entity/account pair with hierarchy distance.
-- These rows are used later by organization attachment inheritance, condition context, and policy edges.
CREATE
OR REPLACE TABLE __SCHEMA__.organization_entity_accounts AS
        WITH RECURSIVE entity_accounts AS (
            SELECT organization_id, child_id AS entity_id,
                   child_type AS entity_type, child_id AS target_account_id,
                   0 AS distance_to_account
            FROM __SCHEMA__.organization_relationships
            WHERE child_type = 'ACCOUNT'
            UNION ALL
            SELECT relationships.organization_id, relationships.parent_id,
                   relationships.parent_type, accounts.target_account_id,
                   accounts.distance_to_account + 1
            FROM __SCHEMA__.organization_relationships relationships
            JOIN entity_accounts accounts
              ON accounts.organization_id = relationships.organization_id
             AND accounts.entity_id = relationships.child_id
        )
SELECT DISTINCT
    organization_id,
    entity_id,
    entity_type,
    target_account_id,
    distance_to_account
FROM entity_accounts;

-- This query normalizes direct SCP and RCP target attachments.
-- It uses organizations, service control policies, and resource control policies.
-- Each output row represents one policy/attachment-target pair.
-- When evaluating access, this records attachment, not enforcement on descendant accounts.
-- These rows are used later by effective_organization_policy_accounts and structural policy edges.
CREATE
OR REPLACE TABLE __SCHEMA__.organization_policy_attachments AS
        WITH policies AS (
            SELECT 'scp' AS policy_eval_type, account_id AS management_account_id,
                   id AS policy_id, name AS policy_name,
                   content AS policy_document, targets
            FROM __SCHEMA__.service_control_policies
            UNION ALL
            SELECT 'rcp', account_id, id, name, content, targets
            FROM __SCHEMA__.resource_control_policies
        )
SELECT policies.policy_eval_type,
       policies.management_account_id,
       organizations.organization ->> '$.Id' AS organization_id, policies.policy_id, policies.policy_name, policies.policy_document, target.value ->> '$.TargetId' AS attachment_target_id, target.value ->> '$.Type' AS attachment_target_type
FROM policies
    JOIN __SCHEMA__.organizations organizations
ON organizations.account_id = policies.management_account_id,
    json_each(coalesce (policies.targets, '[]'::JSON)) target;

-- This query expands direct organization-policy attachments to descendant accounts.
-- It uses normalized attachments and entity/account hierarchy mappings.
-- Each output row represents one policy/attachment-scope/affected-account row.
-- When evaluating access, management accounts are excluded from SCP/RCP enforcement.
-- These rows are used later by organization statements and required-scope evaluation.
CREATE
OR REPLACE TABLE __SCHEMA__.effective_organization_policy_accounts AS
SELECT attachments.policy_eval_type,
       attachments.management_account_id,
       attachments.organization_id,
       attachments.policy_id,
       attachments.policy_name,
       attachments.policy_document,
       attachments.attachment_target_id,
       attachments.attachment_target_type,
       accounts.target_account_id,
       accounts.distance_to_account
FROM __SCHEMA__.organization_policy_attachments attachments
         JOIN __SCHEMA__.organization_entity_accounts accounts
              ON accounts.organization_id = attachments.organization_id
                  AND accounts.entity_id = attachments.attachment_target_id
WHERE accounts.target_account_id != attachments.management_account_id;

-- This query materializes direct and inherited policy-to-account graph coverage.
-- It uses normalized attachments and entity/account hierarchy mappings.
-- Each output row represents one policy type/policy ID/target account relation.
-- When evaluating access, structural coverage retains management accounts, unlike enforcement.
-- These rows are used later by organization policy model conversion.
CREATE
OR REPLACE TABLE __SCHEMA__.organization_policy_account_edges AS
SELECT DISTINCT attachments.policy_eval_type,
                attachments.policy_id,
                accounts.target_account_id
FROM __SCHEMA__.organization_policy_attachments attachments
JOIN __SCHEMA__.organization_entity_accounts accounts
  ON accounts.organization_id = attachments.organization_id
 AND accounts.entity_id = attachments.attachment_target_id;
