"""SSM projection contract; authorization inputs are native-finalized facts."""

import json
from dataclasses import replace

import pytest

from openhound_aws.permissions.edges import permission_edge, permission_edge_definitions
from openhound_aws.permissions.kms_permissions import KMSPermissionProjector
from openhound_aws.permissions.ssm_permissions import SSMParameterPermissionProjector
from openhound_aws.permissions.types import EvaluatedPermission
from openhound_aws.statements import EvaluationContext

ACCOUNT = "123456789012"
USER = f"arn:aws:iam::{ACCOUNT}:user/reader"
ROLE = f"arn:aws:iam::{ACCOUNT}:role/reader"
PARAMETER = f"arn:aws:ssm:us-east-1:{ACCOUNT}:parameter/example"
KEY = f"arn:aws:kms:us-east-1:{ACCOUNT}:key/customer"
NEW = "AWS_CanGetSSMParameter"


def permission(action="ssm:GetParameter", principal=USER):
    return EvaluatedPermission(
        principal, ACCOUNT, action, PARAMETER, ACCOUNT, "ssm:parameter"
    )


def candidates(parameter_type="String", key_id=None, rows=None, kms=None):
    return tuple(
        SSMParameterPermissionProjector(
            ACCOUNT,
            "us-east-1",
            parameter_type,
            key_id,
            object(),
            permission_rows=(permission(),) if rows is None else rows,
            kms_permissions=kms,
        ).permission_candidates
    )


@pytest.mark.parametrize("principal", [USER, ROLE])
@pytest.mark.parametrize(
    ("parameter_type", "key_id"),
    [
        ("String", None),
        ("StringList", None),
        ("SecureString", "alias/aws/ssm"),
        ("SecureString", f"arn:aws:kms:us-east-1:{ACCOUNT}:alias/aws/ssm"),
    ],
)
def test_plain_and_default_key_read_is_traversable(
    monkeypatch, principal, parameter_type, key_id
):
    monkeypatch.setattr(
        EvaluationContext, "from_principal", lambda *args: EvaluationContext()
    )
    monkeypatch.setattr(
        EvaluationContext, "with_resource_account", lambda self, *args: self
    )
    decrypt = replace(
        permission("kms:Decrypt", principal), resource_arn=KEY, resource_type="kms:key"
    )
    qualified_key = (
        f"arn:aws:kms:us-east-1:{ACCOUNT}:{key_id}"
        if key_id and key_id.startswith("alias/")
        else key_id
    )
    kms = {
        qualified_key: KMSPermissionProjector(
            "AWS", [decrypt], key_state="Enabled", ssm_forwarded=True
        )
    }
    (result,) = candidates(
        parameter_type, key_id, [permission(principal=principal)], kms
    )
    assert result.kind == NEW
    edge = permission_edge(result)
    assert edge.start.value == principal and edge.end.value == PARAMETER
    assert edge.properties.is_traversable
    assert edge.properties.composed == (parameter_type == "SecureString")


@pytest.mark.parametrize(
    ("parameter_type", "key_id"),
    [
        (None, None),
        ("", None),
        ("Unknown", None),
        ("SecureString", None),
        ("SecureString", ""),
    ],
)
def test_incomplete_metadata_suppresses_read_preserves_write(parameter_type, key_id):
    rows = [permission(), permission("ssm:PutParameter")]
    result = candidates(parameter_type, key_id, rows)
    assert [candidate.kind for candidate in result] == ["AWS_CanPutParameter"]
    assert any(candidate.kind == NEW for candidate in candidates("String", rows=rows))


def test_only_same_account_getparameter_is_supported():
    rows = [replace(permission(), principal_account_id="999999999999")]
    rows += [
        permission(action)
        for action in (
            "ssm:GetParameters",
            "ssm:GetParametersByPath",
            "ssm:GetParameterHistory",
        )
    ]
    assert candidates(rows=rows) == ()
    assert candidates("SecureString", KEY, [permission()]) == ()


@pytest.mark.parametrize(
    "state",
    [
        "Disabled",
        "PendingDeletion",
        "PendingReplicaDeletion",
        "PendingImport",
        "Unavailable",
        "Creating",
    ],
)
def test_unusable_customer_key_suppresses_read(monkeypatch, state):
    monkeypatch.setattr(
        EvaluationContext, "from_principal", lambda *args: EvaluationContext()
    )
    monkeypatch.setattr(
        EvaluationContext, "with_resource_account", lambda self, *args: self
    )
    decrypt = replace(
        permission("kms:Decrypt"), resource_arn=KEY, resource_type="kms:key"
    )
    kms = KMSPermissionProjector("CUSTOMER", [decrypt], key_state=state)
    assert candidates("SecureString", KEY, kms={KEY: kms}) == ()


@pytest.mark.parametrize("state", ["Enabled", "Updating"])
def test_customer_key_requires_matching_principal_and_records_components(
    monkeypatch, state
):
    monkeypatch.setattr(
        EvaluationContext, "from_principal", lambda *args: EvaluationContext()
    )
    monkeypatch.setattr(
        EvaluationContext, "with_resource_account", lambda self, *args: self
    )
    decrypt = replace(
        permission("kms:Decrypt"), resource_arn=KEY, resource_type="kms:key"
    )
    kms = KMSPermissionProjector("CUSTOMER", [decrypt], key_state=state)
    (result,) = candidates("SecureString", KEY, kms={KEY: kms})
    assert result.kind == NEW and result.traversable and result.composed
    components = json.loads(result.composite_components)
    assert {(c["action"], c["source_arn"], c["target_arn"]) for c in components} == {
        ("ssm:GetParameter", USER, PARAMETER),
        ("kms:Decrypt", USER, KEY),
    }
    assert (
        candidates("SecureString", KEY, [permission(principal=ROLE)], {KEY: kms}) == ()
    )


def test_edge_declarations_have_only_supported_endpoints():
    definitions = permission_edge_definitions("ssm:parameter", ["ssm:GetParameter"])
    assert {(d.start, d.end, d.kind) for d in definitions} == {
        ("AWS_User", "AWS_SSMParameter", NEW),
        ("AWS_Role", "AWS_SSMParameter", NEW),
    }


@pytest.mark.parametrize(
    ("via_service", "expected"),
    [
        ("ssm.us-east-1.amazonaws.com", True),
        ("ec2.us-east-1.amazonaws.com", False),
    ],
)
def test_decrypt_context_resolves_known_conditions(monkeypatch, via_service, expected):
    from openhound_aws.permissions.evidence import ConditionEvidence

    monkeypatch.setattr(
        EvaluationContext, "from_principal", lambda *args: EvaluationContext()
    )
    monkeypatch.setattr(
        EvaluationContext, "with_resource_account", lambda self, *args: self
    )
    evidence = ConditionEvidence.from_scope(
        evaluation_type="identity",
        evaluation_scope=KEY,
        statement_id="decrypt",
        condition={
            "StringEquals": {
                "kms:ViaService": via_service,
                "kms:CallerAccount": ACCOUNT,
            }
        },
    )
    decrypt = replace(
        permission("kms:Decrypt"),
        resource_arn=KEY,
        resource_type="kms:key",
        condition_evidence=evidence,
    )
    kms = KMSPermissionProjector("CUSTOMER", [decrypt], key_state="Enabled")
    results = candidates("SecureString", KEY, kms={KEY: kms})
    assert bool(results) == expected
    if expected:
        assert not results[0].condition_evidence
        assert not permission_edge(results[0]).properties.has_conditions


def test_customer_read_retains_both_unresolved_policy_scopes(monkeypatch):
    from openhound_aws.permissions.evidence import ConditionEvidence

    monkeypatch.setattr(
        EvaluationContext, "from_principal", lambda *args: EvaluationContext()
    )
    monkeypatch.setattr(
        EvaluationContext, "with_resource_account", lambda self, *args: self
    )

    def evidence(scope):
        return ConditionEvidence.from_scope(
            evaluation_type="identity",
            evaluation_scope=scope,
            statement_id=scope,
            condition={"StringEquals": {"aws:SourceVpce": scope}},
        )

    read = replace(permission(), condition_evidence=evidence("ssm-scope"))
    decrypt = replace(
        permission("kms:Decrypt"),
        resource_arn=KEY,
        resource_type="kms:key",
        condition_evidence=evidence("kms-scope"),
    )
    kms = KMSPermissionProjector("CUSTOMER", [decrypt], key_state="Enabled")
    (result,) = candidates("SecureString", KEY, [read], {KEY: kms})
    edge = permission_edge(result)
    assert edge.properties.has_conditions
    assert (
        "ssm-scope" in edge.properties.conditions
        and "kms-scope" in edge.properties.conditions
    )
    components = json.loads(result.composite_components)
    assert all(c["conditions"] for c in components)


def test_bounded_saved_queries_include_canonical_parameter_path():
    import re
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    schema = json.loads((root / "extension/schema.json").read_text())
    traversable = {
        edge["name"]
        for edge in schema["relationship_kinds"]
        if edge.get("is_traversable")
    }
    bundle = json.loads((root / "extension/bundle/saved_queries.json").read_text())
    checked = 0
    for query in bundle["queries"]:
        for kinds in re.findall(r"\[:(AWS_[A-Za-z0-9_|]+)\*1\.\.3\]", query["query"]):
            if "AWS_Contains" not in kinds:
                continue
            assert set(kinds.split("|")) == traversable
            checked += 1
    assert checked


@pytest.mark.parametrize(
    "principal",
    [
        f"arn:aws:iam::{ACCOUNT}:group/readers",
        f"arn:aws:iam::{ACCOUNT}:root",
        f"arn:aws:ec2:us-east-1:{ACCOUNT}:instance/example",
    ],
)
def test_unsupported_direct_sources_are_not_projected(principal):
    assert candidates(rows=[permission(principal=principal)]) == ()


def test_wrong_resource_type_is_not_projected():
    assert candidates(rows=[replace(permission(), resource_type="kms:key")]) == ()


@pytest.mark.parametrize(
    "key_id", ["alias/aws/ssm", f"arn:aws:kms:us-east-1:{ACCOUNT}:alias/aws/ssm"]
)
def test_default_key_without_evaluator_cannot_certify_decryption(key_id):
    assert candidates("SecureString", key_id) == ()
    assert [
        c.kind
        for c in candidates("SecureString", key_id, [permission("ssm:PutParameter")])
    ] == ["AWS_CanPutParameter"]


@pytest.mark.parametrize(
    "identifier", [KEY, f"arn:aws:kms:us-east-1:{ACCOUNT}:alias/parameters"]
)
@pytest.mark.parametrize(
    "resolved",
    [
        KEY.replace("us-east-1", "us-west-2"),
        KEY.replace(ACCOUNT, "999999999999"),
        KEY.replace("arn:aws:", "arn:aws-cn:"),
        KEY.replace("key/customer", "key/other"),
    ],
)
def test_mismatched_resolved_key_cannot_certify_decryption(
    monkeypatch, identifier, resolved
):
    monkeypatch.setattr(
        EvaluationContext, "from_principal", lambda *args: EvaluationContext()
    )
    monkeypatch.setattr(
        EvaluationContext, "with_resource_account", lambda self, *args: self
    )
    decrypt = replace(
        permission("kms:Decrypt"), resource_arn=resolved, resource_type="kms:key"
    )
    kms = KMSPermissionProjector("CUSTOMER", [decrypt], key_state="Enabled")
    results = candidates("SecureString", identifier, kms={identifier: kms})
    # A local alias can resolve to any local key, but a key ARN names one exact key.
    if identifier.endswith("alias/parameters") and resolved == KEY.replace(
        "key/customer", "key/other"
    ):
        assert len(results) == 1
    else:
        assert results == ()
