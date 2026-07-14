-- This file mirrors the ordered transformations in notebooks/lookup.py.

CREATE OR REPLACE TABLE __SCHEMA__.policy_statements AS
        SELECT
            concat_ws(':', policy_source, principal_arn, policy_identifier, statement_index) AS statement_id,
            policy_source, policy_eval_type, principal_arn, policy_identifier,
            statement_json, effect, condition, has_action, has_not_action,
            has_resource, has_not_resource
        FROM unnest_policy_statements('__SCHEMA__.principal_policies');

CREATE OR REPLACE TABLE __SCHEMA__.permission_boundary_statements AS
        SELECT
            concat_ws(':', policy_source, principal_arn, policy_identifier, statement_index) AS statement_id,
            policy_source, policy_eval_type, principal_arn, policy_identifier,
            statement_json, effect, condition, has_action, has_not_action,
            has_resource, has_not_resource
        FROM unnest_policy_statements('__SCHEMA__.permission_boundary_policies');

CREATE OR REPLACE TABLE __SCHEMA__.organization_policy_statements AS
        SELECT
            concat_ws(':', organization_id, policy_eval_type, policy_id,
                      attachment_target_id, target_account_id, statement_index) AS statement_id,
            organization_id, policy_eval_type, target_account_id,
            attachment_target_id, policy_id, statement_json, effect, condition,
            has_action, has_not_action, has_resource, has_not_resource
        FROM unnest_policy_statements('__SCHEMA__.effective_organization_policy_accounts');
