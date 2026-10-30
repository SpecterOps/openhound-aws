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
def test_plain_and_default_key_read_is_traversable(principal, parameter_type, key_id):
    (result,) = candidates(parameter_type, key_id, [permission(principal=principal)])
    assert result.kind == NEW
    edge = permission_edge(result)
    assert edge.start.value == principal and edge.end.value == PARAMETER
    assert edge.properties.is_traversable
    assert not edge.properties.composed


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
        "Updating",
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


def test_customer_key_requires_matching_principal_and_records_components(monkeypatch):
    monkeypatch.setattr(
        EvaluationContext, "from_principal", lambda *args: EvaluationContext()
    )
    monkeypatch.setattr(
        EvaluationContext, "with_resource_account", lambda self, *args: self
    )
    decrypt = replace(
        permission("kms:Decrypt"), resource_arn=KEY, resource_type="kms:key"
    )
    kms = KMSPermissionProjector("CUSTOMER", [decrypt], key_state="Enabled")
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
