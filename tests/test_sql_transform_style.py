import re
from pathlib import Path

SQL_TRANSFORM_PATH = (
    Path(__file__).parents[1] / "src" / "openhound_aws" / "sql"
)
WILDCARD_PROJECTION = re.compile(
    r"\bSELECT\s+(?:DISTINCT\s+)?(?:[A-Za-z_][A-Za-z0-9_]*\.)?\*",
    re.IGNORECASE,
)
WILDCARD_EXCLUSION = re.compile(r"\*\s+EXCLUDE\s*\(", re.IGNORECASE)
SYNTHETIC_DESCRIPTION_LABEL = re.compile(
    r"^-- (?:Purpose|Inputs?|Outputs?|Output grain|Authorization|Consumers):",
    re.MULTILINE,
)

PHASE_50_LOCAL_STAGING_TABLES = {
    "exact_resource_selector_matches",
    "identity_deny_candidate_matches",
    "matched_action_patterns",
    "matched_actions",
    "matched_not_action_patterns",
    "matched_not_resource_patterns",
    "not_resource_pattern_statements",
    "prepared_not_resource_patterns",
    "prepared_resource_patterns",
    "s3_cross_account_identity_matches",
    "static_matched_resource_patterns",
    "universal_resource_selector_matches",
    "variable_resource_selector_matches",
    "wildcard_resource_selector_matches",
}

PHASE_50_CROSS_PHASE_TABLES = {
    "action_patterns",
    "boundary_action_patterns",
    "boundary_not_action_patterns",
    "boundary_not_resource_patterns",
    "boundary_resource_patterns",
    "matched_action_contexts",
    "not_action_patterns",
    "not_resource_patterns",
    "organization_action_patterns",
    "organization_not_action_patterns",
    "organization_not_resource_patterns",
    "organization_resource_patterns",
    "resource_patterns",
}

PHASE_4_TEMP_TABLES = {
    "55_s3_direct_grant_candidates.sql": {
        "s3_direct_policy_candidates",
        "s3_acl_candidates",
    },
    "56_direct_grant_requests.sql": {
        "direct_resource_policy_action_target_matches",
        "direct_resource_policy_requests",
        "kms_grant_requests",
        "direct_grant_requests",
        "direct_resource_policy_request_sources",
    },
    "65_direct_resource_policy_matching.sql": {
        "direct_resource_policy_deny_request_targets",
        "direct_resource_policy_deny_statements",
        "direct_resource_policy_deny_action_target_matches",
        "direct_resource_policy_deny_matches",
        "direct_resource_policy_matches",
    },
    "65_direct_resource_policy_condition_contexts.sql": {
        "direct_resource_policy_condition_keys",
        "direct_resource_policy_condition_contexts",
    },
    "65_direct_resource_policy_condition_evaluation.sql": {
        "direct_resource_policy_condition_resolutions",
    },
    "65_direct_resource_policy_condition_projection.sql": {
        "direct_resource_policy_resolutions",
    },
    "65_direct_resource_policy_decisions.sql": {
        "direct_policy_effective_requests",
    },
    "67_constraint_candidate_keys.sql": {"constraint_candidate_keys"},
    "68_organization_scope_metadata.sql": {
        "organization_policy_scope_metadata",
        "organization_policy_scope_requirements",
        "organization_policy_evaluation_statements",
    },
    "70_boundary_evaluation.sql": {
        "boundary_statement_matches",
        "boundary_statement_resolutions",
        "boundary_effective_candidates",
    },
    "80_scp_evaluation.sql": {
        "scp_statement_matches",
        "scp_statement_resolutions",
        "scp_effective_candidates",
    },
    "90_rcp_evaluation.sql": {
        "rcp_statement_matches",
        "rcp_statement_resolutions",
        "rcp_effective_candidates",
    },
    "95_final_permissions.sql": {
        "final_permission_triples",
        "final_permission_condition_evidence",
    },
    "96_direct_grant_permissions.sql": {
        "direct_ceiling_effective_requests",
        "direct_grant_condition_evidence",
        "direct_grant_permissions_unordered",
    },
    "99_lookup_tables.sql": {"principal_permission_edges_unordered"},
    "105_service_permission_candidates.sql": {
        "s3_resource_evaluation_requirements",
        "s3_permission_candidates_unordered",
    },
}


def test_sql_transforms_use_explicit_projections() -> None:
    violations: list[str] = []

    for path in sorted(SQL_TRANSFORM_PATH.glob("*.sql")):
        sql = path.read_text(encoding="utf-8")
        if WILDCARD_PROJECTION.search(sql) or WILDCARD_EXCLUSION.search(sql):
            violations.append(path.name)

    assert violations == []


def test_sql_transform_descriptions_use_plain_language() -> None:
    violations = [
        path.name
        for path in sorted(SQL_TRANSFORM_PATH.glob("*.sql"))
        if SYNTHETIC_DESCRIPTION_LABEL.search(
            path.read_text(encoding="utf-8")
        )
    ]

    assert violations == []


def test_variable_selectors_are_deferred_without_sql_substitution() -> None:
    sql = SQL_TRANSFORM_PATH.joinpath(
        "50_permission_candidates.sql"
    ).read_text(encoding="utf-8")

    assert "regexp_replace" not in sql
    assert "resolve_policy" not in sql
    assert "variable_resource_candidate_matches" not in sql
    assert "NULL::BOOLEAN AS resource_selector_result" in sql


def test_phase_50_only_uses_temporary_tables_for_local_staging() -> None:
    sql = SQL_TRANSFORM_PATH.joinpath(
        "50_permission_candidates.sql"
    ).read_text(encoding="utf-8")

    for table_name in PHASE_50_LOCAL_STAGING_TABLES:
        assert f"OR REPLACE TEMP TABLE {table_name} AS" in sql
        assert f"DROP TABLE {table_name};" in sql

    for table_name in PHASE_50_CROSS_PHASE_TABLES:
        assert f"OR REPLACE TABLE {table_name} AS" in sql
        assert f"OR REPLACE TEMP TABLE {table_name} AS" not in sql

    assert "OR REPLACE TEMP TABLE matched_resource_patterns AS" not in sql
    assert "OR REPLACE TEMP TABLE matched_resources AS" not in sql
    assert sql.count("INSERT INTO identity_statement_matches") == 5
    assert "OR REPLACE TEMP TABLE identity_statement_matches AS" in sql
    assert "SEMI JOIN prepared_resource_patterns patterns" in sql


def test_phase_60_only_sends_conditioned_rows_to_condition_evaluator() -> None:
    sql = SQL_TRANSFORM_PATH.joinpath(
        "60_identity_evaluation.sql"
    ).read_text(encoding="utf-8")

    assert "WHERE matches.condition IS NULL" in sql
    assert "WHERE condition IS NOT NULL" in sql
    assert (
        "evaluate_policy_statement_conditions(\n"
        "        'conditioned_identity_policy_statement_matches'"
    ) in sql
    assert "OR REPLACE TEMP TABLE identity_statement_resolutions AS" in sql
    assert "DROP TABLE identity_statement_matches;" in sql


def test_phase_4_evaluation_and_normalization_tables_are_temporary() -> None:
    for filename, table_names in PHASE_4_TEMP_TABLES.items():
        sql = SQL_TRANSFORM_PATH.joinpath(filename).read_text(encoding="utf-8")
        for table_name in table_names:
            assert f"OR REPLACE TEMP TABLE {table_name} AS" in sql
            assert f"OR REPLACE TABLE __SCHEMA__.{table_name} AS" not in sql
