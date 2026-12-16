"""Normalize the metadata document of an IAM SAML provider.

The functions here read one provider row and do no I/O, so every outcome is
decided from the row alone. Collection calls `normalize_provider_metadata`
once for each provider and stores the result in the `saml_providers` row.
"""

import hashlib
from dataclasses import dataclass
from datetime import datetime
from typing import Final

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from defusedxml.ElementTree import fromstring

MD: Final = "{urn:oasis:names:tc:SAML:2.0:metadata}"
DS: Final = "{http://www.w3.org/2000/09/xmldsig#}"
SAML_PROTOCOL: Final = "urn:oasis:names:tc:SAML:2.0:protocol"

STATUS_COMPLETE: Final = "complete"
STATUS_WITHHELD: Final = "withheld_invalid_or_unsupported_metadata"


@dataclass(frozen=True)
class MetadataIdentity:
    """The issuer and signing keys of one IdP metadata document.

    Attributes:
        entity_id: Source-exact metadata entityID.
        fingerprints: Sorted SHA256 fingerprints of the signing certificates.
        valid_until: The metadata `validUntil` text, recorded and not enforced.
        certificate_not_after: Latest certificate end date, recorded and not enforced.
    """

    entity_id: str
    fingerprints: list[str]
    valid_until: str | None
    certificate_not_after: str


@dataclass(frozen=True)
class ProviderNormalization:
    """The normalized columns of one `saml_providers` row.

    Attributes:
        status: `complete` or `withheld_invalid_or_unsupported_metadata`. Only a
            complete provider can start a SAML service provider.
        metadata_sha256: Fingerprint of the collected public XML document.
        identity: The validated issuer and keys, absent when the status is withheld.
        withheld_reason: Why the status is withheld, for a log line. Never stored.
    """

    status: str
    metadata_sha256: str | None = None
    identity: MetadataIdentity | None = None
    withheld_reason: str | None = None


def metadata_identity(document: str) -> MetadataIdentity:
    """Require one SAML2 IdP and at least one signing certificate.

    Expiry never withholds a provider. The IAM User Guide, "Create a SAML
    identity provider in IAM"
    (https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_create_saml.html),
    says: "IAM does not evaluate or take action on the expiration of the SAML
    metadata document or X.509 certificates in SAML metadata documents during
    SAML authentication." The IAM-set provider `ValidUntil` is a separate field.

    XML and certificate errors propagate to the caller's collection boundary.
    This inspects trusted IAM metadata, not an XML-signature verification.
    """
    root = fromstring(document)
    entity_id = root.get("entityID", "").strip()
    # The shared issuer ID is one line of text, so a newline cannot name a node.
    if root.tag != f"{MD}EntityDescriptor" or not entity_id or "\n" in entity_id:
        raise ValueError(
            "expected one metadata EntityDescriptor with a one-line entityID"
        )
    descriptors = root.findall(f"{MD}IDPSSODescriptor")
    if (
        len(descriptors) != 1
        or SAML_PROTOCOL
        not in descriptors[0].get("protocolSupportEnumeration", "").split()
    ):
        raise ValueError("expected one SAML2 IdP descriptor")
    fingerprints = []
    not_after = []
    for key in descriptors[0].findall(f"{MD}KeyDescriptor"):
        if key.get("use") not in (None, "signing"):
            continue
        for element in key.findall(f".//{DS}X509Certificate"):
            body = "".join((element.text or "").split())
            certificate = x509.load_pem_x509_certificate(
                f"-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----\n".encode()
            )
            fingerprints.append(certificate.fingerprint(hashes.SHA256()).hex())
            not_after.append(certificate.not_valid_after_utc)
    if not fingerprints:
        raise ValueError("no signing certificate")
    return MetadataIdentity(
        entity_id=root.attrib["entityID"],
        fingerprints=sorted(set(fingerprints)),
        valid_until=root.get("validUntil"),
        certificate_not_after=max(not_after).isoformat(),
    )


def normalize_provider_metadata(
    document: str,
    *,
    valid_until: datetime | None,
    encryption_mode: str | None,
    now: datetime,
) -> ProviderNormalization:
    """Decide whether one IAM provider supports a normalized SAML route.

    A provider past its IAM `ValidUntil`, or one that requires encrypted
    assertions, is withheld without an error: the initial scope covers
    unencrypted commercial AWS console routes. A document that cannot be read
    raises, as `metadata_identity` does.
    """
    sha256 = hashlib.sha256(document.encode()).hexdigest()
    if valid_until is not None and valid_until <= now:
        return ProviderNormalization(
            STATUS_WITHHELD, sha256, withheld_reason="expired IAM provider metadata"
        )
    if encryption_mode == "Required":
        return ProviderNormalization(
            STATUS_WITHHELD,
            sha256,
            withheld_reason="encrypted SAML routes are outside initial scope",
        )
    return ProviderNormalization(
        STATUS_COMPLETE, sha256, identity=metadata_identity(document)
    )
