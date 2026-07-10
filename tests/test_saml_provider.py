from datetime import UTC, datetime

from openhound_aws.kinds import nodes as nk
from openhound_aws.models.saml_provider import SAMLProvider


def test_saml_provider_node_uses_enumerated_metadata() -> None:
    create_date = datetime(2025, 1, 2, 3, 4, 5, tzinfo=UTC)
    valid_until = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
    provider = SAMLProvider(
        Arn="arn:aws:iam::123456789012:saml-provider/CorpSSO",
        AccountId="123456789012",
        CreateDate=create_date,
        ValidUntil=valid_until,
        Tags=[{"Key": "Owner", "Value": "IAM"}],
    )

    node = provider.as_node

    assert node.kinds == [nk.SAML_PROVIDER]
    assert node.properties.name == "123456789012:CorpSSO"
    assert node.properties.displayname == "CorpSSO"
    assert node.properties.arn == "arn:aws:iam::123456789012:saml-provider/CorpSSO"
    assert node.properties.aws_account_id == "123456789012"
    assert node.properties.aws_region == "global"
    assert node.properties.provider_name == "CorpSSO"
    assert node.properties.collected is True
    assert node.properties.created_at == "2025-01-02T03:04:05+00:00"
    assert node.properties.valid_until == "2026-01-02T03:04:05+00:00"
    assert node.properties.tags == [{"Key": "Owner", "Value": "IAM"}]


def test_saml_provider_node_supports_uncollected_references() -> None:
    provider = SAMLProvider(
        Arn="arn:aws:iam::123456789012:saml-provider/DeletedProvider",
        AccountId="123456789012",
        Collected=False,
    )

    node = provider.as_node

    assert node.properties.name == "123456789012:DeletedProvider"
    assert node.properties.provider_name == "DeletedProvider"
    assert node.properties.collected is False
    assert node.properties.created_at is None
    assert node.properties.valid_until is None
    assert node.properties.tags is None
