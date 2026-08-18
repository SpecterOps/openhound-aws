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

PHASE_4_TEMP_TABLES = {
    "61_native_policy_evaluation.sql": {
        "native_authorization_sources",
        "native_authorization_source_programs",
    },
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
    "62_specialized_direct_grant_handoff.sql": set(),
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
    "96_direct_grant_permissions.sql": {
        "direct_ceiling_effective_requests",
        "direct_grant_condition_evidence",
        "direct_grant_permissions_unordered",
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


def test_phase_4_evaluation_and_normalization_tables_are_temporary() -> None:
    for filename, table_names in PHASE_4_TEMP_TABLES.items():
        sql = SQL_TRANSFORM_PATH.joinpath(filename).read_text(encoding="utf-8")
        for table_name in table_names:
            assert f"OR REPLACE TEMP TABLE {table_name} AS" in sql
            assert f"OR REPLACE TABLE __SCHEMA__.{table_name} AS" not in sql
