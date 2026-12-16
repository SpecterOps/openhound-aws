"""SAML service provider assets for IAM roles that trust a SAML provider.

Collection writes one candidate row for each statement that names
`sts:AssumeRoleWithSAML` (see `resources/saml.py`). A candidate decides
nothing. Preprocessing holds the one fail-closed verdict in the lookup table
`saml_role_targets` (`sql/97_saml_role_targets.sql`), and every asset here
writes a node or an edge only for a candidate that the verdict contains.

The shared `openhound-saml-producer` library builds every `SAML_*` node and
edge. The `AWS_SAMLProvider` node starts `SAML_Implements`, and the
`AWS_Account` node that contains it is the platform root.
"""

import json
import logging
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import Any, ClassVar, Final

from dlt.common.libs.pydantic import DltConfig

# OpenHound ships without py.typed; exempt only these imports.
from openhound.core.asset import BaseAsset  # type: ignore[import-untyped]
from openhound.core.models.entries_dataclass import (  # type: ignore[import-untyped]
    Edge,
    EdgePath,
)
from openhound_saml_producer import (
    NODE_DEFS,
    AccountFact,
    FactError,
    IssuerFact,
    Producer,
    RouteFact,
    SamlNode,
    ServiceProviderFact,
    edge_defs,
    log_build_warning,
    log_omitted_fact,
)
from openhound_saml_producer.assertion_requirements import (
    AWS_ROLE_SESSION_NAME_PROFILE_ID,
)
from openhound_saml_producer.contract import NodeKind
from openhound_saml_producer.facts import (
    AccountFieldFact,
    AccountResolutionCondition,
    AccountResolutionRuleFact,
)
from openhound_saml_producer.shared import acs_node, issuer_node
from openhound_saml_producer.sp import (
    account_resolution_field_node,
    account_resolution_rule_node,
    service_provider_edges,
    service_provider_node,
)
from pydantic import BaseModel

from openhound_aws.graph import account_node_id
from openhound_aws.kinds import nodes as nk
from openhound_aws.main import app
from openhound_aws.models.role import Role

LOGGER = logging.getLogger(__name__)

# AWS IAM User Guide, "Configure SAML assertions for the authentication
# response" (https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_create_saml_assertions.html):
# the Role attribute Name is case-sensitive, and each value is a comma-delimited
# pair of the role ARN and the SAML provider ARN.
ROLE_ATTRIBUTE: Final = "https://aws.amazon.com/SAML/Attributes/Role"
# AWS documents no NameFormat for the Role attribute, so every standard value
# can carry it. Account resolution rules are alternatives, one for each.
NAME_FORMATS: Final = (
    "urn:oasis:names:tc:SAML:2.0:attrname-format:unspecified",
    "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
    "urn:oasis:names:tc:SAML:2.0:attrname-format:basic",
)
SP_ENTITY_ID: Final = "urn:amazon:webservices"
OMITTED_TARGET: Final = "aws_saml_target_withheld"

PRODUCER = Producer(
    name="aws",
    extension="openhound-aws",
    prefix="aws_",
    technology="aws",
    source_kind="SAML",
)


@dataclass(frozen=True)
class SAMLTarget:
    """The preprocessing verdict for one role/provider/ACS tuple.

    Attributes:
        issuer_entity_id: Source-exact entityID of the provider metadata.
        management_account_id: Management account of the role's organization, the
            owner of the shared console ACS. None when the organization is unknown.
    """

    issuer_entity_id: str
    management_account_id: str | None


class SAMLRoleCandidate(BaseModel):
    """One collected role trust statement that names `sts:AssumeRoleWithSAML`.

    Attributes:
        account_id: Account of the role.
        role_arn: ARN of the role whose trust policy holds the statement.
        provider_arn: A Federated principal of the statement, when it names one.
        acs_url: A `saml:aud` value of the statement, when it names one.
    """

    # Child transformers read these rows as models, so their account context is known.
    dlt_config: ClassVar[DltConfig] = {"return_validated_models": True}

    account_id: str
    role_arn: str
    provider_arn: str | None = None
    acs_url: str | None = None


SAML_ACTION = "sts:assumerolewithsaml"
AUDIENCE_KEY = "saml:aud"


def role_candidates(role: Role) -> Iterator[dict[str, Any]]:
    """Yield one candidate for each provider and audience of each SAML statement.

    A statement without a Federated principal or a `saml:aud` value still yields
    one candidate with that part empty, so conversion can log the role as
    withheld. A role with no statement that names the action yields nothing. A
    candidate repeated in several statements counts once.
    """
    seen: set[tuple[str | None, str | None]] = set()
    for statement in role.assume_role_policy_document.statements:
        if SAML_ACTION not in {action.lower() for action in statement.actions}:
            continue
        audiences = [
            str(value)
            for operator in (statement.condition or {}).values()
            for key, values in operator.items()
            if key.lower() == AUDIENCE_KEY
            for value in (values if isinstance(values, list) else [values])
        ]
        providers: list[str | None] = [*statement.federated_principals] or [None]
        routes: list[str | None] = [*audiences] or [None]
        for provider_arn in providers:
            for acs_url in routes:
                if (provider_arn, acs_url) in seen:
                    continue
                seen.add((provider_arn, acs_url))
                yield {
                    "account_id": role.account_id,
                    "role_arn": role.arn,
                    "provider_arn": provider_arn,
                    "acs_url": acs_url,
                }


def role_rule(name_format: str) -> AccountResolutionRuleFact:
    """Match the asserted Role attribute to the role/provider pair field."""
    return AccountResolutionRuleFact(
        conditions=[
            AccountResolutionCondition(
                template="attribute_to_account_field",
                attribute_name=ROLE_ATTRIBUTE,
                name_format=name_format,
                account_name=ROLE_ATTRIBUTE,
            )
        ]
    )


class SAMLRoleTargetAsset(SAMLRoleCandidate, BaseAsset):
    """Shared facts of the assets that describe one SAML role target."""

    @property
    def target(self) -> SAMLTarget | None:
        """Return the verdict, or None when preprocessing rejected the candidate."""
        if self.provider_arn is None or self.acs_url is None:
            return None
        row = self._lookup.saml_role_target(
            self.role_arn, self.provider_arn, self.acs_url
        )
        return None if row is None else SAMLTarget(*row)

    @property
    def environment_id(self) -> str:
        return account_node_id(self.account_id)

    def route(self, target: SAMLTarget) -> RouteFact:
        # Accounts of one organization share the console ACS. Name the management
        # account as its owner; with no account, the correlator keeps the written
        # environment.
        owner = target.management_account_id
        return RouteFact(
            acs_url=str(self.acs_url),
            sp_entity_id=SP_ENTITY_ID,
            acs_owner_environment_id=account_node_id(owner) if owner else None,
        )

    def service_provider(self) -> ServiceProviderFact:
        # Route-local SPs preserve the atomic issuer/ACS association and avoid
        # multiplying routes across unrelated grants or providers.
        return ServiceProviderFact(
            environment_id=self.environment_id,
            native_key=json.dumps([self.role_arn, self.provider_arn, self.acs_url]),
            native_kind=nk.SAML_PROVIDER,
            native_object_id=self.provider_arn or "",
            name=f"{self.role_arn} via {self.provider_arn}",
            enabled=True,
            entity_id=SP_ENTITY_ID,
            rules=[role_rule(name_format) for name_format in NAME_FORMATS],
            assertion_requirements=[AWS_ROLE_SESSION_NAME_PROFILE_ID],
        )

    def build_node(self, build: Callable[[SAMLTarget], SamlNode]) -> SamlNode | None:
        """Build the node of an accepted target. A bad value skips this node only."""
        target = self.target
        if target is None:
            return None
        try:
            return build(target)
        except FactError:
            return None

    @property
    def edges(self) -> Iterator[Edge]:
        """The service provider writes every edge of the target."""
        return iter(())

    def omit(self, detail: str) -> None:
        """Log one candidate that the collector skips. It never stops conversion."""
        log_omitted_fact(
            LOGGER,
            reason=OMITTED_TARGET,
            object_kind=nk.ROLE,
            object_id=self.role_arn,
            detail=detail,
        )


@app.asset(
    node=NODE_DEFS[NodeKind.SERVICE_PROVIDER],
    edges=[
        *edge_defs(
            NodeKind.SERVICE_PROVIDER,
            native_kind=nk.SAML_PROVIDER,
            account_kinds=[nk.ROLE],
        ),
        *edge_defs(NodeKind.ACCOUNT_RESOLUTION_RULE, native_kind=nk.SAML_PROVIDER),
    ],
)
class SAMLServiceProvider(SAMLRoleTargetAsset):
    """The service provider of one role, provider and ACS.

    This asset writes every edge of the service provider. The other assets of
    the target write nodes only.
    """

    @property
    def as_node(self) -> SamlNode | None:
        if self.target is None:
            self.omit(f"provider={self.provider_arn} acs={self.acs_url}")
        return self.build_node(
            lambda _: service_provider_node(PRODUCER, self.service_provider())
        )

    @property
    def edges(self) -> Iterator[Edge]:
        target = self.target
        if target is None:
            return
        fact = self.service_provider()
        # The pair is matched as source-exact text in either order, as carried over
        # from openhound-aws-saml.
        pair = [
            f"{self.role_arn},{self.provider_arn}",
            f"{self.provider_arn},{self.role_arn}",
        ]
        try:
            edges, warnings = service_provider_edges(
                PRODUCER,
                fact,
                # The AWS_SAMLProvider node ID is the provider ARN, and its
                # AWS_Contains edge from the AWS_Account gives the platform root.
                native=EdgePath(match_by="id", value=str(self.provider_arn)),
                trusted_issuer=IssuerFact(entity_id=target.issuer_entity_id),
                routes=[self.route(target)],
                accounts=[
                    AccountFact(
                        # The AWS_Role node ID is the role ARN.
                        account=EdgePath(match_by="id", value=self.role_arn),
                        account_state="enabled",
                        fields=[
                            AccountFieldFact(
                                name=ROLE_ATTRIBUTE,
                                match_values=pair,
                                canonical_match_values=pair,
                            )
                        ],
                    )
                ],
            )
        except FactError as error:
            self.omit(str(error))
            return
        for warning in warnings:
            log_build_warning(LOGGER, warning)
        yield from edges


@app.asset(node=NODE_DEFS[NodeKind.ISSUER])
class SAMLIssuer(SAMLRoleTargetAsset):
    """The issuer that the provider metadata names. The node is shared."""

    @property
    def as_node(self) -> SamlNode | None:
        return self.build_node(
            lambda target: issuer_node(
                PRODUCER,
                self.environment_id,
                IssuerFact(entity_id=target.issuer_entity_id),
            )
        )


@app.asset(node=NODE_DEFS[NodeKind.ASSERTION_CONSUMER_SERVICE])
class SAMLAssertionConsumerService(SAMLRoleTargetAsset):
    """The console ACS of the target. The node is shared."""

    @property
    def as_node(self) -> SamlNode | None:
        return self.build_node(
            lambda target: acs_node(PRODUCER, self.environment_id, self.route(target))
        )


@app.asset(node=NODE_DEFS[NodeKind.ACCOUNT_RESOLUTION_RULE])
class SAMLAccountResolutionRule(SAMLRoleTargetAsset):
    """One account resolution rule of the target, for one NameFormat."""

    name_format: str

    @property
    def as_node(self) -> SamlNode | None:
        return self.build_node(
            lambda _: account_resolution_rule_node(
                PRODUCER, self.service_provider(), role_rule(self.name_format)
            )
        )


@app.asset(node=NODE_DEFS[NodeKind.ACCOUNT_RESOLUTION_FIELD])
class SAMLAccountResolutionField(SAMLRoleTargetAsset):
    """The Role attribute field that every rule of the target reads."""

    @property
    def as_node(self) -> SamlNode | None:
        return self.build_node(
            lambda _: account_resolution_field_node(
                PRODUCER, self.service_provider(), ROLE_ATTRIBUTE
            )
        )
