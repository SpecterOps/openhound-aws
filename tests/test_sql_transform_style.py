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
