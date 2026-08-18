-- Native evaluation owns role, KMS-key, and Lambda resource-policy requests
-- after phase 61 has persisted them in native_permission_requests. Keep only
-- the specialized S3 requests in the legacy SQL work queue.

DELETE FROM direct_resource_policy_request_sources
WHERE request_id IN (
    SELECT request_id
    FROM direct_grant_requests
    WHERE require_policy_allow
      AND resource_type IN ('iam:role', 'kms:key', 'lambda:function')
);

DELETE FROM direct_grant_requests
WHERE (
        require_policy_allow
        AND resource_type IN ('iam:role', 'kms:key', 'lambda:function')
      )
   OR source_evaluation_type IS NOT NULL;
