-- Organizations collection is optional for standalone accounts. Empty source
-- tables preserve the normal policy pipeline without inventing organization
-- membership or constraints.
CREATE TABLE IF NOT EXISTS __SCHEMA__.organization_relationships (
    organization_id VARCHAR,
    parent_id VARCHAR,
    parent_type VARCHAR,
    child_id VARCHAR,
    child_type VARCHAR
);

CREATE TABLE IF NOT EXISTS __SCHEMA__.organizations (
    account_id VARCHAR,
    organization JSON
);

CREATE TABLE IF NOT EXISTS __SCHEMA__.service_control_policies (
    account_id VARCHAR,
    id VARCHAR,
    name VARCHAR,
    content JSON,
    targets JSON
);

CREATE TABLE IF NOT EXISTS __SCHEMA__.resource_control_policies (
    account_id VARCHAR,
    id VARCHAR,
    name VARCHAR,
    content JSON,
    targets JSON
);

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
SELECT DISTINCT *
FROM entity_accounts;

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

CREATE
OR REPLACE TABLE __SCHEMA__.effective_organization_policy_accounts AS
SELECT attachments.*,
       accounts.target_account_id,
       accounts.distance_to_account
FROM __SCHEMA__.organization_policy_attachments attachments
         JOIN __SCHEMA__.organization_entity_accounts accounts
              ON accounts.organization_id = attachments.organization_id
                  AND accounts.entity_id = attachments.attachment_target_id
WHERE accounts.target_account_id != attachments.management_account_id;

-- Structural policy edges describe direct and inherited attachments. Unlike
-- policy enforcement, they also retain management-account coverage.
CREATE
OR REPLACE TABLE __SCHEMA__.organization_policy_account_edges AS
SELECT DISTINCT attachments.policy_eval_type,
                attachments.policy_id,
                accounts.target_account_id
FROM __SCHEMA__.organization_policy_attachments attachments
JOIN __SCHEMA__.organization_entity_accounts accounts
  ON accounts.organization_id = attachments.organization_id
 AND accounts.entity_id = attachments.attachment_target_id;
