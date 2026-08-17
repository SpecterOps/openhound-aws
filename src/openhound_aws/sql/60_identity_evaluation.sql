-- This phase decides which identity-policy candidates remain possible. It
-- evaluates condition-bearing matches, keeps permissions supported by at least
-- one true or unresolved Allow, and removes permissions blocked by a known-true
-- explicit Deny. Only unresolved statement evidence and compact known-true keys
-- survive this phase.

-- __OPENHOUND_TRANSFORM_SECTION__:conditioned_identity_resolution
-- Unconditioned matches bypass the shared evaluator. Restricting this view to
-- condition-bearing rows prevents its reusable statements CTE from materializing
-- the complete phase-50 relation.
CREATE
OR REPLACE TEMP VIEW conditioned_identity_policy_statement_matches AS
SELECT
    principal_arn,
    principal_account_id,
    action,
    resource_arn,
    resource_account_id,
    resource_type,
    policy_eval_type AS evaluation_type,
    'identity' AS evaluation_scope,
    statement_id,
    policy_identifier,
    effect,
    condition,
    resource_selector_result
FROM statement_permission_triples
WHERE condition IS NOT NULL;

CREATE
OR REPLACE TEMP TABLE conditioned_identity_statement_resolutions AS
SELECT
    resolutions.principal_arn,
    resolutions.principal_account_id,
    resolutions.action,
    resolutions.resource_arn,
    resolutions.resource_account_id,
    resolutions.resource_type,
    resolutions.evaluation_type,
    resolutions.evaluation_scope,
    resolutions.statement_id,
    resolutions.policy_identifier,
    resolutions.effect,
    resolutions.condition,
    resolutions.resource_selector_result,
    resolutions.condition_result
FROM evaluate_policy_statement_conditions(
        'conditioned_identity_policy_statement_matches'
     ) resolutions;

-- These views translate permission decision keys once before the blocking
-- Allow/Deny reductions below. Statement evidence remains in its existing
-- string form, while high-cardinality key operations use compact IDs.
CREATE
OR REPLACE TEMP VIEW statement_permission_key_ids AS
SELECT
    principals.principal_id,
    actions.action_id,
    targets.target_id,
    matches.statement_id,
    matches.policy_eval_type,
    matches.effect,
    matches.condition,
    matches.resource_selector_result
FROM statement_permission_triples matches
JOIN permission_principal_dimensions principals
  ON principals.principal_arn = matches.principal_arn
JOIN permission_action_dimensions actions
  ON actions.action = matches.action
JOIN permission_target_dimensions targets
  ON targets.arn = matches.resource_arn
 AND targets.owning_account_id IS NOT DISTINCT FROM matches.resource_account_id
 AND targets.resource_type = matches.resource_type;

CREATE
OR REPLACE TEMP VIEW conditioned_identity_resolution_ids AS
SELECT
    principals.principal_id,
    actions.action_id,
    targets.target_id,
    resolutions.evaluation_type,
    resolutions.evaluation_scope,
    resolutions.effect,
    resolutions.condition_result
FROM conditioned_identity_statement_resolutions resolutions
JOIN permission_principal_dimensions principals
  ON principals.principal_arn = resolutions.principal_arn
JOIN permission_action_dimensions actions
  ON actions.action = resolutions.action
JOIN permission_target_dimensions targets
  ON targets.arn = resolutions.resource_arn
 AND targets.owning_account_id
     IS NOT DISTINCT FROM resolutions.resource_account_id
 AND targets.resource_type = resolutions.resource_type;

-- __OPENHOUND_TRANSFORM_SECTION__:identity_decision_keys
-- Known-true Allow keys are retained only to suppress unresolved alternatives
-- during final evidence construction.
CREATE
OR REPLACE TEMP TABLE identity_known_true_allow_keys AS
WITH known_true_allow_ids AS (
    SELECT DISTINCT
        principal_id,
        action_id,
        target_id,
        evaluation_type,
        evaluation_scope
    FROM (
        SELECT
            matches.principal_id,
            matches.action_id,
            matches.target_id,
            matches.policy_eval_type AS evaluation_type,
            'identity' AS evaluation_scope
        FROM statement_permission_key_ids matches
        WHERE matches.condition IS NULL
          AND matches.effect = 'Allow'
          AND matches.resource_selector_result IS TRUE

        UNION ALL

        SELECT
            resolutions.principal_id,
            resolutions.action_id,
            resolutions.target_id,
            resolutions.evaluation_type,
            resolutions.evaluation_scope
        FROM conditioned_identity_resolution_ids resolutions
        WHERE resolutions.effect = 'Allow'
          AND resolutions.condition_result IS TRUE
    )
)
SELECT
    principals.principal_arn,
    actions.action,
    targets.arn AS resource_arn,
    allowed.evaluation_type,
    allowed.evaluation_scope
FROM known_true_allow_ids allowed
JOIN permission_principal_dimensions principals
  ON principals.principal_id = allowed.principal_id
JOIN permission_action_dimensions actions
  ON actions.action_id = allowed.action_id
JOIN permission_target_dimensions targets
  ON targets.target_id = allowed.target_id;

-- Known-true identity Denies are needed by direct-grant evaluation in phase 66.
CREATE
OR REPLACE TEMP TABLE identity_known_true_deny_key_ids AS
SELECT DISTINCT
    principal_id,
    action_id,
    target_id
FROM (
    SELECT
        matches.principal_id,
        matches.action_id,
        matches.target_id
    FROM statement_permission_key_ids matches
    WHERE matches.condition IS NULL
      AND matches.effect = 'Deny'
      AND matches.resource_selector_result IS TRUE

    UNION ALL

    SELECT
        resolutions.principal_id,
        resolutions.action_id,
        resolutions.target_id
    FROM conditioned_identity_resolution_ids resolutions
    WHERE resolutions.effect = 'Deny'
      AND resolutions.condition_result IS TRUE
);

CREATE
OR REPLACE TEMP TABLE identity_known_true_deny_keys AS
SELECT
    principals.principal_arn,
    actions.action,
    targets.arn AS resource_arn
FROM identity_known_true_deny_key_ids denied
JOIN permission_principal_dimensions principals
  ON principals.principal_id = denied.principal_id
JOIN permission_action_dimensions actions
  ON actions.action_id = denied.action_id
JOIN permission_target_dimensions targets
  ON targets.target_id = denied.target_id;

-- Only unresolved rows are required after identity decisions. They carry the
-- statement details used by phases 95 and 96 to construct Python evidence.
CREATE
OR REPLACE TEMP TABLE identity_statement_resolutions AS
SELECT
    matches.principal_arn,
    matches.principal_account_id,
    matches.action,
    matches.resource_arn,
    matches.resource_account_id,
    matches.resource_type,
    matches.policy_eval_type AS evaluation_type,
    'identity' AS evaluation_scope,
    matches.statement_id,
    matches.policy_identifier,
    matches.effect,
    matches.condition,
    matches.resource_selector_result,
    NULL::BOOLEAN AS condition_result
FROM statement_permission_triples matches
WHERE matches.condition IS NULL
  AND matches.resource_selector_result IS NULL

UNION ALL

SELECT
    resolutions.principal_arn,
    resolutions.principal_account_id,
    resolutions.action,
    resolutions.resource_arn,
    resolutions.resource_account_id,
    resolutions.resource_type,
    resolutions.evaluation_type,
    resolutions.evaluation_scope,
    resolutions.statement_id,
    resolutions.policy_identifier,
    resolutions.effect,
    resolutions.condition,
    resolutions.resource_selector_result,
    resolutions.condition_result
FROM conditioned_identity_statement_resolutions resolutions
WHERE resolutions.condition_result IS NULL;

-- __OPENHOUND_TRANSFORM_SECTION__:identity_effective_candidates
-- Apply Allow/Deny precedence directly from the phase-50 fast path and the
-- condition-only resolution subset. No full statement-resolution copy is needed.
CREATE
OR REPLACE TEMP TABLE identity_effective_candidates AS
WITH applicable_allow_ids AS (
    SELECT DISTINCT
        principal_id,
        action_id,
        target_id
    FROM (
        SELECT
            matches.principal_id,
            matches.action_id,
            matches.target_id
        FROM statement_permission_key_ids matches
        WHERE matches.condition IS NULL
          AND matches.effect = 'Allow'
          AND matches.resource_selector_result IS NOT FALSE

        UNION ALL

        SELECT
            resolutions.principal_id,
            resolutions.action_id,
            resolutions.target_id
        FROM conditioned_identity_resolution_ids resolutions
        WHERE resolutions.effect = 'Allow'
          AND resolutions.condition_result IS NOT FALSE
    )
)
SELECT
    principals.principal_arn,
    principals.principal_account_id,
    actions.action,
    targets.arn AS resource_arn,
    targets.owning_account_id AS resource_account_id,
    targets.resource_type,
    allowed.principal_id,
    allowed.action_id,
    allowed.target_id
FROM applicable_allow_ids allowed
ANTI JOIN identity_known_true_deny_key_ids denied
  ON denied.principal_id = allowed.principal_id
 AND denied.action_id = allowed.action_id
 AND denied.target_id = allowed.target_id
JOIN permission_principal_dimensions principals
  ON principals.principal_id = allowed.principal_id
JOIN permission_action_dimensions actions
  ON actions.action_id = allowed.action_id
JOIN permission_target_dimensions targets
  ON targets.target_id = allowed.target_id;

DROP VIEW conditioned_identity_policy_statement_matches;
DROP VIEW conditioned_identity_resolution_ids;
DROP VIEW statement_permission_key_ids;
DROP TABLE conditioned_identity_statement_resolutions;
DROP TABLE identity_known_true_deny_key_ids;
DROP VIEW statement_permission_triples;
DROP TABLE identity_statement_matches;
