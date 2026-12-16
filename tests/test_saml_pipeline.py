"""Collect, preprocess and convert SAML data for several accounts of one run."""

import json
from pathlib import Path
from types import SimpleNamespace

import dlt
from openhound.core.collect import Collector
from openhound.core.progress import Progress
from openhound_saml_producer.testing.conformance import assert_conformant
from saml_fixtures import (
    ACS,
    account,
    grant,
    metadata,
    provider_arn,
    role_arn,
    role_row,
)

from openhound_aws.main import app
from openhound_aws.models import Account, Role
from openhound_aws.models.saml import PRODUCER
from openhound_aws.resources.iam import saml_providers
from openhound_aws.resources.saml import all_resources

SECOND_ACS = "https://us-east-2.signin.aws.amazon.com/saml"
ACCOUNTS = [account(i) for i in range(4)]


class FakeIAM:
    """One account's IAM, with the documents that its providers return."""

    def __init__(self, documents):
        self.documents = documents

    def list_saml_providers(self):
        return {"SAMLProviderList": [{"Arn": arn} for arn in self.documents]}

    def get_saml_provider(self, SAMLProviderArn):
        return {"SAMLMetadataDocument": self.documents[SAMLProviderArn]}


def collect(tmp_path, monkeypatch) -> Path:
    """Collect four accounts. The fourth has an unreadable provider document."""
    documents = {a: metadata() for a in ACCOUNTS[:3]} | {ACCOUNTS[3]: "<broken>"}
    auth = {
        a: SimpleNamespace(
            account_id=a,
            endpoint_url=None,
            session=SimpleNamespace(
                client=lambda *args, doc=doc, a=a, **kw: FakeIAM({provider_arn(a): doc})
            ),
        )
        for a, doc in documents.items()
    }
    deny = {"Effect": "Deny", "Action": "sts:*", "Principal": "*"}
    both = {"StringEquals": {"SAML:aud": [ACS, SECOND_ACS]}}
    roles = [role_row(a, "Reader", grant(a)) for a in ACCOUNTS]
    roles.append(role_row(ACCOUNTS[2], "Admin", grant(ACCOUNTS[2], Condition=both)))
    roles.append(role_row(ACCOUNTS[2], "Denied", grant(ACCOUNTS[2]), deny))
    accounts = dlt.resource([Account(AccountId=a) for a in ACCOUNTS], name="accounts")
    roles_resource = dlt.resource(roles, name="roles", columns=Role)
    source = dlt.source(
        lambda: (
            accounts,
            roles_resource,
            *all_resources(roles_resource),
            accounts | saml_providers(auth),
        ),
        name="aws",
        max_table_nesting=0,
    )()
    monkeypatch.setenv("DLT_DATA_DIR", str(tmp_path / "dlt"))
    monkeypatch.setenv("SCHEMA__NAMING", "snake_case")
    monkeypatch.setenv("DATA_WRITER__DISABLE_COMPRESSION", "false")
    result = Collector("aws", tmp_path / "collected", progress=Progress.log).run(source)
    assert not result.has_failed_jobs
    return tmp_path / "collected" / "aws"


def convert(raw: Path, tmp_path, monkeypatch) -> tuple[list[dict], list[dict]]:
    config = tmp_path / "aws-config"
    config.write_text("[default]\n")
    monkeypatch.setenv("SOURCES__AWS__CREDENTIALS__AWS_CONFIG_FILE", str(config))
    lookup = tmp_path / "lookup.duckdb"
    app.preprocessor(input_path=raw, output_file=lookup, progress=Progress.log)
    app.converter(
        input_path=raw,
        output_path=tmp_path / "graph",
        lookup_file=lookup,
        progress=Progress.log,
    )
    graphs = [
        json.loads(path.read_text())["graph"]
        for path in (tmp_path / "graph").glob("*.json")
    ]
    return (
        [node for graph in graphs for node in graph.get("nodes", [])],
        [edge for graph in graphs for edge in graph.get("edges", [])],
    )


def test_every_account_with_a_provider_and_a_trusting_role_gets_service_providers(
    tmp_path, monkeypatch
):
    nodes, edges = convert(collect(tmp_path, monkeypatch), tmp_path, monkeypatch)

    providers = [n for n in nodes if n["kinds"][0] == "SAML_ServiceProvider"]
    expected = [role_arn(a) for a in ACCOUNTS[:3]] + [
        role_arn(ACCOUNTS[2], "Admin")
    ] * 2
    assert sorted(
        n["properties"]["name"].split(" via ")[0] for n in providers
    ) == sorted(expected)
    assert {n["properties"]["environmentid"] for n in providers} == {
        f"arn:aws:iam::{a}:root" for a in ACCOUNTS[:3]
    }
    # The Deny role and the account with an unreadable provider write no SAML node.
    saml = json.dumps([n for n in nodes if n["kinds"][0].startswith("SAML_")])
    assert "Denied" not in saml and ACCOUNTS[3] not in saml
    # Collection continued: the unreadable provider is a withheld native node.
    status = {
        n["properties"]["account_id"]: n["properties"]["normalization_status"]
        for n in nodes
        if n["kinds"][0] == "AWS_SAMLProvider"
    }
    assert status[ACCOUNTS[0]] == "complete"
    assert status[ACCOUNTS[3]].startswith("withheld")
    implements = {e["start"]["value"] for e in edges if e["kind"] == "SAML_Implements"}
    assert implements == {provider_arn(a) for a in ACCOUNTS[:3]}
    assert_conformant({"graph": {"nodes": nodes, "edges": edges}}, producer=PRODUCER)
