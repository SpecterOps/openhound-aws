"""Synthetic SAML metadata and role trust policies. No credentials, no AWS."""

import base64
from datetime import UTC, datetime

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

ACS = "https://signin.aws.amazon.com/saml"
ISSUER = "https://sts.windows.net/11111111-2222-3333-4444-555555555555/"
NOW = datetime(2026, 10, 22, tzinfo=UTC)


def account(index: int) -> str:
    return f"{111111111111 + index}"


def provider_arn(account_id: str, name: str = "Entra") -> str:
    return f"arn:aws:iam::{account_id}:saml-provider/{name}"


def role_arn(account_id: str, name: str = "Reader") -> str:
    return f"arn:aws:iam::{account_id}:role/{name}"


def metadata(issuer: str = ISSUER) -> str:
    """Return IdP metadata with one self-signed signing certificate ending in 2030."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SAML test")])
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(datetime(2026, 1, 1, tzinfo=UTC))
        .not_valid_after(datetime(2030, 1, 1, tzinfo=UTC))
        .sign(key, hashes.SHA256())
    )
    body = base64.b64encode(certificate.public_bytes(serialization.Encoding.DER))
    return f"""<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata"
        xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="{issuer}"
        validUntil="2030-01-01T00:00:00Z">
        <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
          <KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data>
            <ds:X509Certificate>{body.decode()}</ds:X509Certificate>
          </ds:X509Data></ds:KeyInfo></KeyDescriptor>
        </IDPSSODescriptor></EntityDescriptor>"""


def grant(account_id: str, **changes: object) -> dict[str, object]:
    """Return one supported trust statement, as the collected role row stores it."""
    statement: dict[str, object] = {
        "Effect": "Allow",
        "Principal": {"Federated": provider_arn(account_id)},
        "Action": "sts:AssumeRoleWithSAML",
        "Condition": {"StringEquals": {"SAML:aud": ACS}},
    }
    return {**statement, **changes}


def role_row(account_id: str, name: str, *statements: dict[str, object]) -> dict:
    return {
        "Arn": role_arn(account_id, name),
        "AccountId": account_id,
        "RoleName": name,
        "RoleId": "AROA" + name.upper().ljust(17, "X"),
        "Path": "/",
        "AssumeRolePolicyDocument": {
            "Version": "2012-10-17",
            "Statement": list(statements),
        },
    }
