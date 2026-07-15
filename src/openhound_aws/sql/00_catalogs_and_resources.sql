CREATE
OR REPLACE TABLE __SCHEMA__.action_catalog AS
SELECT alias AS action, service
FROM read_json_auto('__AWS_ACTIONS_PATH__');

CREATE
OR REPLACE TABLE __SCHEMA__.action_resource_types AS
SELECT action, resource_type
FROM read_json_auto('__AWS_TYPES_PATH__'), UNNEST(resource_types) AS types(resource_type);

CREATE
OR REPLACE TABLE __SCHEMA__.action_target_rules AS
SELECT *
FROM read_json_auto('__AWS_ACTION_TARGETS_PATH__');

CREATE
OR REPLACE TABLE __SCHEMA__.authorization_source_rules AS
SELECT *
FROM read_json_auto('__AWS_AUTHORIZATION_SOURCES_PATH__');

CREATE
OR REPLACE TEMP VIEW account_evaluation_policy_resources AS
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
FROM __SCHEMA__.action_target_rules rules
CROSS JOIN __SCHEMA__.accounts accounts
WHERE rules.evaluation_resource_path IS NOT NULL
  AND coalesce(rules.evaluation_region_scope, 'global') = 'global';

CREATE
OR REPLACE TEMP VIEW regional_evaluation_policy_resources AS
WITH account_regions AS (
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
FROM __SCHEMA__.action_target_rules rules
JOIN account_regions regions ON TRUE
WHERE rules.evaluation_resource_path IS NOT NULL
  AND rules.evaluation_region_scope = 'regional';

CREATE
OR REPLACE TEMP VIEW parent_evaluation_policy_resources AS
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
FROM __SCHEMA__.action_target_rules rules
JOIN __SCHEMA__.resources_with_identities parents
  ON parents.resource_type = rules.evaluation_parent_resource_type
WHERE rules.evaluation_resource_suffix IS NOT NULL;

CREATE
OR REPLACE TEMP VIEW evaluation_policy_resources AS
SELECT * FROM account_evaluation_policy_resources
UNION ALL
SELECT * FROM regional_evaluation_policy_resources
UNION ALL
SELECT * FROM parent_evaluation_policy_resources;

CREATE
OR REPLACE TEMP VIEW policy_resources AS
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
