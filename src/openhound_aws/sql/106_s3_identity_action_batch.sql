INSERT INTO s3_object_identity_actions
SELECT DISTINCT
    statements.principal_arn,
    split_part(statements.principal_arn, ':', 5) AS principal_account_id,
    actions.action,
    CASE
        WHEN statements.has_not_resource
          OR NOT statements.has_resource
          OR patterns.resource_pattern IS NULL
          OR contains(
              split_part(patterns.resource_pattern, '/', 1),
              '$' || chr(123)
          )
            THEN NULL::VARCHAR
        ELSE split_part(patterns.resource_pattern, '/', 1)
    END AS bucket_pattern
FROM s3_object_statement_batch statements
CROSS JOIN (
    SELECT DISTINCT action
    FROM __SCHEMA__.action_resource_types
    WHERE resource_type = 's3:object'
) actions
LEFT JOIN resource_patterns patterns
  ON patterns.statement_id = statements.statement_id
 AND patterns.policy_eval_type = statements.policy_eval_type
 AND patterns.effect = statements.effect
WHERE statements.effect = 'Allow'
  AND policy_action_selectors_match(
      statements.statement_id,
      actions.action,
      statements.has_action,
      statements.has_not_action,
      'action_patterns',
      'not_action_patterns'
  );
