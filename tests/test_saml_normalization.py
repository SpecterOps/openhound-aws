"""SAML metadata normalization, trust candidates and the fail-closed role verdict."""

import json
from xml.etree.ElementTree import ParseError

import duckdb
import pytest
from saml_fixtures import (
    ACS,
    ISSUER,
    NOW,
    account,
    grant,
    metadata,
    provider_arn,
    role_arn,
    role_row,
)

from openhound_aws import transforms
from openhound_aws.models import (
    Role,
    SAMLAccountResolutionField,
    SAMLAccountResolutionRule,
    SAMLAssertionConsumerService,
    SAMLIssuer,
    SAMLServiceProvider,
)
from openhound_aws.models.saml import role_candidates
from openhound_aws.saml_metadata import (
    STATUS_COMPLETE,
    STATUS_WITHHELD,
    normalize_provider_metadata,
)

A = account(0)
PROVIDER = provider_arn(A)
SECOND_ACS = "https://us-east-2.signin.aws.amazon.com/saml"


def normalize(document, valid_until=None, encryption_mode=None, now=NOW):
    return normalize_provider_metadata(
        document, valid_until=valid_until, encryption_mode=encryption_mode, now=now
    )


@pytest.mark.parametrize(
    "mutation",
    [
        lambda xml: xml.replace(ISSUER, ""),
        lambda xml: xml.replace(ISSUER, "a&#10;b"),
        lambda xml: xml.replace('use="signing"', 'use="encryption"'),
        lambda xml: xml.replace("urn:oasis:names:tc:SAML:2.0:protocol", "unsupported"),
        lambda xml: "<broken>",
        lambda xml: '<!DOCTYPE e [<!ENTITY x SYSTEM "file:///etc/passwd">]><e>&x;</e>',
    ],
)
def test_unreadable_metadata_gives_no_issuer(mutation):
    with pytest.raises((ValueError, ParseError)):
        normalize(mutation(metadata()))


def test_metadata_and_certificate_expiry_are_recorded_not_enforced():
    # Both the metadata validUntil and the certificate end in 2030.
    result = normalize(metadata(), now=NOW.replace(year=2031))
    assert result.status == STATUS_COMPLETE
    assert result.identity.valid_until == "2030-01-01T00:00:00Z"
    assert result.identity.entity_id == ISSUER


@pytest.mark.parametrize(
    "options",
    [{"encryption_mode": "Required"}, {"valid_until": NOW.replace(year=2025)}],
)
def test_encrypted_or_expired_provider_is_withheld(options):
    result = normalize(metadata(), **options)
    assert (result.status, result.identity) == (STATUS_WITHHELD, None)


def test_candidates_come_only_from_statements_naming_the_saml_action():
    role = Role.model_validate(
        role_row(
            A,
            "Mixed",
            {"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"},
            grant(
                A,
                Principal={"Federated": [PROVIDER, provider_arn(A, "Other")]},
                Condition={"StringEquals": {"SAML:aud": [ACS, SECOND_ACS]}},
            ),
            grant(A, Condition=None),
            grant(A),
        )
    )
    rows = list(role_candidates(role))
    assert len(rows) == 5
    assert {(r["provider_arn"], r["acs_url"]) for r in rows[:4]} == {
        (p, a) for p in (PROVIDER, provider_arn(A, "Other")) for a in (ACS, SECOND_ACS)
    }
    assert rows[4]["acs_url"] is None
    plain = Role.model_validate(
        role_row(A, "Plain", {"Effect": "Allow", "Action": "sts:AssumeRole"})
    )
    assert list(role_candidates(plain)) == []


def verdict(*roles, providers=None, management=None):
    """Run the verdict SQL over role trust documents and return the targets."""
    con = duckdb.connect()
    con.execute("CREATE SCHEMA aws")
    con.execute(transforms._read_sql("10_policy_macros.sql", "aws"))
    con.execute("CREATE TABLE aws.roles (arn VARCHAR, document JSON)")
    for row in roles:
        stored = Role.model_validate(row).model_dump(by_alias=True, mode="json")
        con.execute(
            "INSERT INTO aws.roles VALUES (?, ?)",
            [row["Arn"], json.dumps(stored["AssumeRolePolicyDocument"])],
        )
    con.execute(
        """CREATE TABLE aws.resource_policy_statements AS
        SELECT 'role_trust' AS policy_eval_type, roles.arn AS policy_resource_arn,
               s.statement_json, s.effect, s.principal_json, s.condition,
               s.has_action, s.has_not_action
        FROM aws.roles roles, LATERAL unnest_policy_statements(roles.document) s"""
    )
    con.execute(
        "CREATE TABLE aws.saml_providers AS SELECT ?::VARCHAR AS arn, "
        "?::VARCHAR AS normalization_status, ?::VARCHAR AS issuer_entity_id",
        [PROVIDER, *(providers or (STATUS_COMPLETE, ISSUER))],
    )
    con.execute(
        "CREATE TABLE aws.account_organization_context AS SELECT ?::VARCHAR "
        "AS account_id, ?::VARCHAR AS management_account_id",
        [A, management],
    )
    con.execute(transforms._read_sql("97_saml_role_targets.sql", "aws"))
    return con.execute(
        "SELECT role_arn, provider_arn, acs_url, issuer_entity_id, "
        "management_account_id FROM aws.saml_role_targets ORDER BY acs_url"
    ).fetchall()


def test_exact_grant_gives_one_target_with_issuer_and_management_account():
    assert verdict(role_row(A, "Reader", grant(A)), management="999999999999") == [
        (role_arn(A), PROVIDER, ACS, ISSUER, "999999999999")
    ]


@pytest.mark.parametrize(
    "change",
    [
        {"Condition": None},
        {"Condition": {"StringLike": {"SAML:aud": "https://*.amazon.com/saml"}}},
        {"Condition": {"StringEquals": {"SAML:aud": ACS, "SAML:sub": "Alice"}}},
        {"Condition": {"StringEquals": {"SAML:aud": "https://attacker.test/saml"}}},
        {"Condition": {"StringEquals": {"SAML:aud": [ACS, "https://attacker.test"]}}},
        {"Action": "sts:*"},
        {"Action": "sts:AssumeRole"},
        {"Principal": {"Federated": "*"}},
        {"Principal": {"Federated": provider_arn(account(1))}},
        {"NotPrincipal": {"Federated": PROVIDER}},
        {"NotAction": "sts:AssumeRoleWithSAML"},
        {"Effect": "Deny"},
    ],
)
def test_unsupported_grants_give_no_target(change):
    assert verdict(role_row(A, "Reader", grant(A, **change))) == []


@pytest.mark.parametrize(
    "provider", [("withheld", ISSUER), (STATUS_COMPLETE, None), (None, None)]
)
def test_provider_without_complete_metadata_gives_no_target(provider):
    assert verdict(role_row(A, "Reader", grant(A)), providers=provider) == []


def test_any_deny_suppresses_a_supported_allow():
    deny = {"Effect": "Deny", "Action": "sts:*", "Principal": "*"}
    assert verdict(role_row(A, "Reader", grant(A), deny)) == []


def test_independent_supported_allow_survives_an_unsupported_allow():
    unsupported = grant(A, Condition={"StringLike": {"SAML:aud": "*"}})
    row = role_row(A, "Reader", grant(A), unsupported)
    assert [t[2] for t in verdict(row)] == [ACS]


def test_each_audience_of_a_grant_is_its_own_target():
    condition = {"StringEquals": {"SAML:aud": [ACS, SECOND_ACS]}}
    row = role_row(A, "Reader", grant(A, Condition=condition))
    assert {t[2] for t in verdict(row)} == {ACS, SECOND_ACS}


class Lookup:
    """Stand-in for the preprocessing verdict of one role/provider/ACS."""

    def __init__(self, row):
        self.row = row

    def saml_role_target(self, *key):
        return self.row


ASSETS = (
    SAMLServiceProvider,
    SAMLIssuer,
    SAMLAssertionConsumerService,
    SAMLAccountResolutionField,
    SAMLAccountResolutionRule,
)


def assets(row):
    candidate = {
        "account_id": A,
        "role_arn": role_arn(A),
        "provider_arn": PROVIDER,
        "acs_url": ACS,
        "name_format": "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
    }
    for cls in ASSETS:
        asset = cls.model_validate(candidate)
        asset._lookup = Lookup(row)
        yield asset


def test_candidate_that_preprocessing_rejected_writes_no_node_and_no_edge():
    for asset in assets(None):
        assert asset.as_node is None, type(asset)
        assert list(asset.edges) == [], type(asset)


def test_accepted_candidate_writes_nodes_in_the_account_and_edges_by_id():
    produced = list(assets((ISSUER, "999999999999")))
    nodes = [asset.as_node for asset in produced]
    edges = {e.kind: e for asset in produced for e in asset.edges}
    assert {n.properties.environmentid for n in nodes} == {f"arn:aws:iam::{A}:root"}
    assert edges["SAML_Implements"].start.value == PROVIDER
    assert edges["SAML_HasAccount"].end.value == role_arn(A)
    route = edges["SAML_HasAssertionConsumerService"]
    assert route.properties.acs_owner_environmentid == "arn:aws:iam::999999999999:root"
