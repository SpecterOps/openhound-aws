"""Project SAML role trust candidates from the collected roles.

These resources read no new AWS data. Each role row already holds its trust
policy, so a transformer only lists the statements that name
`sts:AssumeRoleWithSAML`. A candidate decides nothing: preprocessing holds the
one fail-closed verdict (`sql/97_saml_role_targets.sql`), and conversion keeps
only the candidates that it accepts.
"""

from collections.abc import Iterator
from typing import Any

from dlt.extract import DltResource

from ..main import app
from ..models import Role
from ..models.saml import (
    NAME_FORMATS,
    SAMLAccountResolutionField,
    SAMLAccountResolutionRule,
    SAMLAssertionConsumerService,
    SAMLIssuer,
    SAMLRoleCandidate,
    SAMLServiceProvider,
    role_candidates,
)


@app.transformer(name="saml_service_providers", columns=SAMLServiceProvider)
def saml_service_providers(role: Role) -> Iterator[dict[str, Any]]:
    """DLT transformer, projects the SAML trust candidates of one role locally."""
    yield from role_candidates(role)


@app.transformer(name="saml_issuers", columns=SAMLIssuer)
def saml_issuers(candidate: SAMLRoleCandidate) -> Iterator[dict[str, Any]]:
    """DLT transformer, one issuer row for each candidate."""
    yield candidate.model_dump()


@app.transformer(
    name="saml_assertion_consumer_services", columns=SAMLAssertionConsumerService
)
def saml_assertion_consumer_services(
    candidate: SAMLRoleCandidate,
) -> Iterator[dict[str, Any]]:
    """DLT transformer, one ACS row for each candidate."""
    yield candidate.model_dump()


@app.transformer(
    name="saml_account_resolution_rules", columns=SAMLAccountResolutionRule
)
def saml_account_resolution_rules(
    candidate: SAMLRoleCandidate,
) -> Iterator[dict[str, Any]]:
    """DLT transformer, one rule row for each candidate and standard NameFormat."""
    row = candidate.model_dump()
    yield from ({**row, "name_format": name_format} for name_format in NAME_FORMATS)


@app.transformer(
    name="saml_account_resolution_fields", columns=SAMLAccountResolutionField
)
def saml_account_resolution_fields(
    candidate: SAMLRoleCandidate,
) -> Iterator[dict[str, Any]]:
    """DLT transformer, one Role attribute field row for each candidate."""
    yield candidate.model_dump()


def all_resources(roles_resource: DltResource) -> tuple[DltResource, ...]:
    """Chain the SAML row transformers behind the roles resource."""
    providers = roles_resource | saml_service_providers()
    return (
        providers,
        providers | saml_issuers(),
        providers | saml_assertion_consumer_services(),
        providers | saml_account_resolution_rules(),
        providers | saml_account_resolution_fields(),
    )
