-- Compact permission facts and resource bundles are now the canonical
-- conversion lookup. Retain the old relation name as a zero-storage view for
-- diagnostics and compatibility without persisting every string-valued row.
DROP TABLE __SCHEMA__.principal_permission_edges;

CREATE VIEW __SCHEMA__.principal_permission_edges AS
SELECT
    principals.principal_arn,
    principals.principal_account_id,
    actions.action,
    resources.resource_arn,
    resources.resource_account_id,
    resources.resource_type,
    (facts.flags & 1) = 1 AS resource_has_policy,
    facts.conditions
FROM __SCHEMA__.permission_lookup_facts facts
JOIN __SCHEMA__.permission_lookup_principals principals USING (principal_id)
JOIN __SCHEMA__.permission_lookup_actions actions USING (action_id)
JOIN __SCHEMA__.permission_lookup_resources resources USING (resource_id);
