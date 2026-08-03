-- Queries that build synthetic policy-evaluation resources.

SET threads=16;
SET preserve_insertion_order=false;
SET memory_limit='32GB';
SET temp_directory = '/tmp/duckdb.tmp/';

-- Remove the obsolete full AWS action catalog from reused lookup databases.
-- Permission matching is bounded by action_resource_types, which is generated
-- directly from the modeled permission definitions.
DROP TABLE IF EXISTS __SCHEMA__.action_catalog;

-- This query synthesizes global, account-scoped resources required for policy evaluation.
-- It uses action_target_rules and collected accounts.
-- Each output row represents one synthetic evaluation resource per matching rule/account.
-- When evaluating access, action-scoped rows can match only their configured action.
-- These rows are used later by evaluation_policy_resources and final target normalization.
CREATE
OR REPLACE  VIEW account_evaluation_policy_resources AS
WITH account_rules AS (
    SELECT
        action,
        evaluation_service,
        evaluation_resource_path,
        evaluation_resource_type,
        evaluation_action_scope,
        preserve_evaluation_target,
        account_local
    FROM __SCHEMA__.action_target_rules
    WHERE evaluation_resource_path IS NOT NULL
      AND coalesce(evaluation_region_scope, 'global') = 'global'
)
SELECT
    'arn:aws:' || rules.evaluation_service || '::' || accounts.account_id
        || ':' || rules.evaluation_resource_path AS arn,
    accounts.account_id AS owning_account_id,
    'global' AS region,
    rules.evaluation_resource_type AS resource_type,
    rules.evaluation_service AS service,
    CASE
        WHEN rules.evaluation_action_scope = 'action' THEN rules.action
    END AS evaluation_action,
    CASE
        WHEN rules.preserve_evaluation_target THEN rules.action
    END AS preserve_action,
    rules.account_local,
    NULL::VARCHAR AS output_arn,
    NULL::VARCHAR AS output_resource_type
FROM account_rules rules
CROSS JOIN __SCHEMA__.accounts accounts;

-- This query synthesizes regional resources in every collected account/region pair.
-- It uses action_target_rules and regions observed on collected resources.
-- Each output row represents one synthetic evaluation resource per matching rule/account/region.
-- When evaluating access, action-scoped rows can match only their configured action.
-- These rows are used later by evaluation_policy_resources and final target normalization.
CREATE
OR REPLACE VIEW regional_evaluation_policy_resources AS
WITH regional_rules AS (
    SELECT
        action,
        evaluation_service,
        evaluation_resource_path,
        evaluation_resource_type,
        evaluation_action_scope,
        preserve_evaluation_target,
        account_local
    FROM __SCHEMA__.action_target_rules
    WHERE evaluation_resource_path IS NOT NULL
      AND evaluation_region_scope = 'regional'
), account_regions AS (
    SELECT DISTINCT
        owning_account_id AS account_id,
        region
    FROM __SCHEMA__.resources_with_identities
    WHERE region IS NOT NULL
      AND region <> 'global'
)
SELECT
    'arn:aws:' || rules.evaluation_service || ':' || regions.region || ':'
        || regions.account_id || ':' || rules.evaluation_resource_path AS arn,
    regions.account_id AS owning_account_id,
    regions.region,
    rules.evaluation_resource_type AS resource_type,
    rules.evaluation_service AS service,
    CASE
        WHEN rules.evaluation_action_scope = 'action' THEN rules.action
    END AS evaluation_action,
    CASE
        WHEN rules.preserve_evaluation_target THEN rules.action
    END AS preserve_action,
    rules.account_local,
    NULL::VARCHAR AS output_arn,
    NULL::VARCHAR AS output_resource_type
FROM regional_rules rules
CROSS JOIN account_regions regions;

-- This query creates child evaluation targets that project back to a collected parent.
-- It uses action_target_rules and collected parent resources.
-- Each output row represents one synthetic child resource per matching rule/parent.
-- When evaluating access, this query keeps the parent ARN/type used for graph-facing normalization.
-- These rows are used later by evaluation_policy_resources and final target normalization.
CREATE
OR REPLACE VIEW parent_evaluation_policy_resources AS
WITH parent_rules AS (
    SELECT
        action,
        evaluation_service,
        evaluation_resource_type,
        evaluation_action_scope,
        preserve_evaluation_target,
        account_local,
        evaluation_parent_resource_type,
        evaluation_resource_suffix
    FROM __SCHEMA__.action_target_rules
    WHERE evaluation_resource_suffix IS NOT NULL
)
SELECT
    parents.arn || rules.evaluation_resource_suffix AS arn,
    parents.owning_account_id,
    parents.region,
    rules.evaluation_resource_type AS resource_type,
    rules.evaluation_service AS service,
    CASE
        WHEN rules.evaluation_action_scope = 'action' THEN rules.action
    END AS evaluation_action,
    CASE
        WHEN rules.preserve_evaluation_target THEN rules.action
    END AS preserve_action,
    rules.account_local,
    parents.arn AS output_arn,
    parents.resource_type AS output_resource_type
FROM parent_rules rules
JOIN __SCHEMA__.resources_with_identities parents
  ON parents.resource_type = rules.evaluation_parent_resource_type;

-- This query models the not-yet-created access-entry resource used by
-- eks:AssociateAccessPolicy and normalize it back to its collected cluster.
-- It uses collected EKS cluster resources.
-- Each output row represents one synthetic access-entry evaluation target per cluster.
-- When evaluating access, only AssociateAccessPolicy can match this resource type/action.
-- These rows are used later by policy_resources and graph-facing target normalization.
CREATE
OR REPLACE VIEW eks_access_entry_evaluation_policy_resources AS
SELECT
    replace(clusters.arn, ':cluster/', ':access-entry/')
        || '/type/principal-id/entry-id' AS arn,
    clusters.owning_account_id,
    clusters.region,
    'eks:access-entry' AS resource_type,
    'eks' AS service,
    'eks:AssociateAccessPolicy' AS evaluation_action,
    NULL::VARCHAR AS preserve_action,
    FALSE AS account_local,
    clusters.arn AS output_arn,
    clusters.resource_type AS output_resource_type
FROM __SCHEMA__.resources_with_identities clusters
WHERE clusters.resource_type = 'eks:cluster';

-- This query combines every synthetic evaluation-resource source into one relation.
-- It uses account, regional, parent, and EKS evaluation-resource views.
-- Each output row represents one synthetic policy-evaluation resource.
-- These rows are used later by policy_resources and 99_lookup_tables.sql.
CREATE
OR REPLACE TABLE evaluation_policy_resources AS
SELECT
    arn,
    owning_account_id,
    region,
    resource_type,
    service,
    evaluation_action,
    preserve_action,
    account_local,
    output_arn,
    output_resource_type
FROM account_evaluation_policy_resources
UNION ALL
SELECT
    arn,
    owning_account_id,
    region,
    resource_type,
    service,
    evaluation_action,
    preserve_action,
    account_local,
    output_arn,
    output_resource_type
FROM regional_evaluation_policy_resources
UNION ALL
SELECT
    arn,
    owning_account_id,
    region,
    resource_type,
    service,
    evaluation_action,
    preserve_action,
    account_local,
    output_arn,
    output_resource_type
FROM parent_evaluation_policy_resources
UNION ALL
SELECT
    arn,
    owning_account_id,
    region,
    resource_type,
    service,
    evaluation_action,
    preserve_action,
    account_local,
    output_arn,
    output_resource_type
FROM eks_access_entry_evaluation_policy_resources;

-- This query defines the finite resource universe used to expand policy selectors.
-- It uses collected resources, collected accounts, and synthetic evaluation resources.
-- Each output row represents one collected or deliberately synthesized policy target.
-- When evaluating access, resource wildcards are bounded by this modeled universe.
-- These rows are used later by identity statement matching in 50_permission_candidates.sql.
CREATE
OR REPLACE TABLE policy_resources AS
SELECT
    arn,
    owning_account_id,
    region,
    resource_type,
    service,
    NULL::VARCHAR AS evaluation_action,
    NULL::VARCHAR AS preserve_action,
    FALSE AS account_local
FROM __SCHEMA__.resources_with_identities
WHERE resource_type != 's3:object'
UNION ALL
SELECT
    'arn:aws:iam::' || accounts.account_id || ':root' AS arn,
    accounts.account_id AS owning_account_id,
    'global' AS region,
    'aws:account' AS resource_type,
    'aws' AS service,
    NULL::VARCHAR AS evaluation_action,
    NULL::VARCHAR AS preserve_action,
    FALSE AS account_local
FROM __SCHEMA__.accounts accounts
WHERE NOT EXISTS (
    SELECT 1
    FROM __SCHEMA__.resources_with_identities resources
    WHERE resources.resource_type = 'aws:account'
      AND resources.owning_account_id = accounts.account_id
)
UNION ALL
SELECT
    arn,
    owning_account_id,
    region,
    resource_type,
    service,
    evaluation_action,
    preserve_action,
    account_local
FROM evaluation_policy_resources;
