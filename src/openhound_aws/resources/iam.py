from openhound_aws.collection_execution import (
    collection_client,
    collection_iter,
    collection_unit,
    resource_identifier,
    validate_collection_model,
)

"""Collect IAM inventories and provider details.

Users, groups, roles, policies, inline policies, boundaries and attachments
project GAAD records locally without making further AWS reads.
"""

import logging
from datetime import UTC, datetime
from typing import Any

from dlt.extract import DltResource

from ..auth import AWSAuth, SourceContext
from ..main import app
from ..models import (
    AADPolicy,
    Account,
    AccountAuthorizationDetails,
    Group,
    InlinePolicy,
    OIDCProvider,
    Policy,
    PolicyAttachment,
    PrincipalPermissionsBoundary,
    Role,
    SAMLProvider,
    User,
)
from ..models.gaad import AADGroup, AADRole, AADUser
from ..saml_metadata import STATUS_WITHHELD, normalize_provider_metadata
from .common import ReadErrors, _account_id, resource_identity, safe_defer
from .saml import all_resources as saml_resources

logger = logging.getLogger(__name__)


def _policy_document(policy: AADPolicy):
    if policy.policy_document is not None:
        return policy.policy_document

    for version in policy.policy_version_list:
        if (
            version.is_default_version
            or version.version_id == policy.default_version_id
        ):
            return version.document or {}

    return {}


def _policy_account_id(policy_arn: str, ctx: SourceContext) -> str:
    parts = policy_arn.split(":")
    account_id = parts[4] if len(parts) > 4 else ""
    return account_id or ctx.account_id


def _with_account(record: dict, ctx: SourceContext) -> dict:
    record["AccountId"] = ctx.account_id
    return record


def _saml_normalization(provider: dict[str, Any]) -> dict[str, Any]:
    """Return the derived SAML columns for one provider row, without an AWS read.

    A missing, unreadable or unsupported metadata document withholds the provider
    and never stops collection: the failure is logged and skipped for this
    provider alone.
    """
    columns: dict[str, Any] = {"NormalizationStatus": STATUS_WITHHELD}
    document = provider.get("SAMLMetadataDocument")
    if not document:
        return columns
    arn = provider["Arn"]
    with collection_unit(resource=arn, item=False, operation="NormalizeSAMLMetadata"):
        result = normalize_provider_metadata(
            document,
            valid_until=provider.get("ValidUntil"),
            encryption_mode=provider.get("AssertionEncryptionMode"),
            now=datetime.now(UTC),
        )
        columns = {
            "NormalizationStatus": result.status,
            "MetadataSha256": result.metadata_sha256,
        }
        if result.withheld_reason:
            logger.warning(
                "Withholding normalized provider %s: %s", arn, result.withheld_reason
            )
        if result.identity:
            columns.update(
                IssuerEntityId=result.identity.entity_id,
                SigningCertificateFingerprints=result.identity.fingerprints,
                MetadataValidUntil=result.identity.valid_until,
                SigningCertificateNotAfter=result.identity.certificate_not_after,
            )
    return columns


def _oidc_url_from_arn(arn: str) -> str | None:
    if ":oidc-provider/" not in arn:
        return None
    return arn.split(":oidc-provider/", 1)[-1]


def _unique_aws_managed_policies():
    seen_arns: set[str] = set()

    def keep(policy: dict) -> bool:
        with collection_unit(resource=resource_identifier(policy)):
            if not policy["IsAWSManaged"]:
                return True
            if policy["Arn"] in seen_arns:
                return False
            seen_arns.add(policy["Arn"])
            return True
        return False

    return keep


@app.transformer(name="gaad", parallelized=True, columns=AccountAuthorizationDetails)
def gaad(account: Account, auth: AWSAuth):
    """DLT resource, fetches IAM GetAccountAuthorizationDetails.

    GAAD is collected once per account and then exploded into the existing
    OpenHound IAM tables by downstream transformers.
    """
    ctx = auth[_account_id(account)]
    iam = collection_client(ctx, "iam", endpoint_url=ctx.endpoint_url)
    # GAAD is the identity inventory; failure cannot identify unseen principals/policies.
    paginator = iam.get_paginator("get_account_authorization_details")
    for page in collection_iter(lambda paginator=paginator: paginator.paginate()):
        with collection_unit(resource=resource_identifier(page)):
            # Validate each independent principal before the composite page reaches
            # DLT; one malformed record must not discard its healthy siblings.
            validated_page = {**page}
            for field, model in (
                ("UserDetailList", AADUser),
                ("GroupDetailList", AADGroup),
                ("RoleDetailList", AADRole),
                ("Policies", AADPolicy),
            ):
                records = []
                with collection_unit():
                    for record in collection_iter(
                        lambda field=field, page=page: page.get(field, [])
                    ):
                        with collection_unit(resource=resource_identifier(record)):
                            records.append(
                                validate_collection_model(model, record)[0].model_dump(
                                    by_alias=True
                                )
                            )
                validated_page[field] = records
            yield _with_account(validated_page, ctx)


@app.transformer(name="users", columns=User)
def users(gaad_row: AccountAuthorizationDetails, auth: AWSAuth):
    """DLT transformer, emits IAM users from GAAD."""
    ctx = auth[gaad_row.account_id]
    for user in collection_iter(lambda gaad_row=gaad_row: gaad_row.user_detail_list):
        with collection_unit(resource=resource_identifier(user)):
            yield _with_account(user.model_dump(by_alias=True), ctx)


@app.transformer(name="groups", columns=Group)
def groups(gaad_row: AccountAuthorizationDetails, auth: AWSAuth):
    """DLT transformer, emits IAM groups from GAAD."""
    ctx = auth[gaad_row.account_id]
    for group in collection_iter(lambda gaad_row=gaad_row: gaad_row.group_detail_list):
        with collection_unit(resource=resource_identifier(group)):
            yield _with_account(group.model_dump(by_alias=True), ctx)


@app.transformer(name="roles", columns=Role)
def roles(gaad_row: AccountAuthorizationDetails, auth: AWSAuth):
    """DLT transformer, emits IAM roles from GAAD."""
    ctx = auth[gaad_row.account_id]
    for role in collection_iter(lambda gaad_row=gaad_row: gaad_row.role_detail_list):
        with collection_unit(resource=resource_identifier(role)):
            yield _with_account(role.model_dump(by_alias=True), ctx)


@app.transformer(name="policies", columns=Policy)
def policies(gaad_row: AccountAuthorizationDetails, auth: AWSAuth):
    """DLT transformer, emits managed IAM policies from GAAD."""
    ctx = auth[gaad_row.account_id]
    for policy in collection_iter(lambda gaad_row=gaad_row: gaad_row.policies):
        with collection_unit(resource=resource_identifier(policy)):
            record = policy.model_dump(by_alias=True)
            record["AccountId"] = _policy_account_id(policy.arn, ctx)
            record["IsAWSManaged"] = policy.arn.startswith("arn:aws:iam::aws:policy/")
            record["PolicyDocument"] = _policy_document(policy)
            yield record


@app.transformer(name="inline_policies", columns=InlinePolicy)
def inline_policies(gaad_row: AccountAuthorizationDetails, auth: AWSAuth):
    """DLT transformer, emits user, group, and role inline policies from GAAD."""
    ctx = auth[gaad_row.account_id]
    for user in collection_iter(lambda gaad_row=gaad_row: gaad_row.user_detail_list):
        with collection_unit(resource=resource_identifier(user)):
            for policy in collection_iter(lambda user=user: user.user_policy_list):
                with collection_unit(resource=resource_identifier(policy)):
                    yield {
                        "EntityType": "User",
                        "EntityName": user.user_name,
                        "EntityId": user.user_id,
                        "EntityArn": user.arn,
                        "PolicyName": policy.policy_name,
                        "PolicyDocument": policy.policy_document,
                        "AccountId": ctx.account_id,
                    }

    for group in collection_iter(lambda gaad_row=gaad_row: gaad_row.group_detail_list):
        with collection_unit(resource=resource_identifier(group)):
            for policy in collection_iter(lambda group=group: group.group_policy_list):
                with collection_unit(resource=resource_identifier(policy)):
                    yield {
                        "EntityType": "Group",
                        "EntityName": group.group_name,
                        "EntityId": group.group_id,
                        "EntityArn": group.arn,
                        "PolicyName": policy.policy_name,
                        "PolicyDocument": policy.policy_document,
                        "AccountId": ctx.account_id,
                    }

    for role in collection_iter(lambda gaad_row=gaad_row: gaad_row.role_detail_list):
        with collection_unit(resource=resource_identifier(role)):
            for policy in collection_iter(lambda role=role: role.role_policy_list):
                with collection_unit(resource=resource_identifier(policy)):
                    yield {
                        "EntityType": "Role",
                        "EntityName": role.role_name,
                        "EntityId": role.role_id,
                        "EntityArn": role.arn,
                        "PolicyName": policy.policy_name,
                        "PolicyDocument": policy.policy_document,
                        "AccountId": ctx.account_id,
                    }


@app.transformer(
    name="permission_boundaries",
    columns=PrincipalPermissionsBoundary,
)
def permission_boundaries(gaad_row: AccountAuthorizationDetails, auth: AWSAuth):
    """Project collected data locally without AWS reads."""
    ctx = auth[gaad_row.account_id]
    for user in collection_iter(lambda gaad_row=gaad_row: gaad_row.user_detail_list):
        with collection_unit(resource=resource_identifier(user)):
            if user.permissions_boundary is not None:
                yield {
                    "PrincipalType": "User",
                    "PrincipalName": user.user_name,
                    "PrincipalArn": user.arn,
                    "BoundaryPolicyArn": user.permissions_boundary.permissions_boundary_arn,
                    "BoundaryPolicyType": user.permissions_boundary.permissions_boundary_type,
                    "AccountId": ctx.account_id,
                }

    for role in collection_iter(lambda gaad_row=gaad_row: gaad_row.role_detail_list):
        with collection_unit(resource=resource_identifier(role)):
            if role.permissions_boundary is not None:
                yield {
                    "PrincipalType": "Role",
                    "PrincipalName": role.role_name,
                    "PrincipalArn": role.arn,
                    "BoundaryPolicyArn": role.permissions_boundary.permissions_boundary_arn,
                    "BoundaryPolicyType": role.permissions_boundary.permissions_boundary_type,
                    "AccountId": ctx.account_id,
                }


@app.transformer(name="policy_attachments", columns=PolicyAttachment)
def policy_attachments(gaad_row: AccountAuthorizationDetails, auth: AWSAuth):
    """DLT transformer, emits managed policy attachments from GAAD.

    This table remains as policy-evaluation/preproc input. Direct attachment
    graph edges are emitted by the User, Group, and Role models.
    """
    ctx = auth[gaad_row.account_id]
    for user in collection_iter(lambda gaad_row=gaad_row: gaad_row.user_detail_list):
        with collection_unit(resource=resource_identifier(user)):
            for policy in collection_iter(
                lambda user=user: user.attached_managed_policies
            ):
                with collection_unit(resource=resource_identifier(policy)):
                    yield {
                        "PolicyArn": policy.policy_arn,
                        "EntityType": "User",
                        "EntityName": user.user_name,
                        "EntityId": user.user_id,
                        "EntityArn": user.arn,
                        "AccountId": ctx.account_id,
                        "PolicyName": policy.policy_name,
                        # "PolicyDocument": policies_by_arn.get(policy.policy_arn) or {},
                    }

    for group in collection_iter(lambda gaad_row=gaad_row: gaad_row.group_detail_list):
        with collection_unit(resource=resource_identifier(group)):
            for policy in collection_iter(
                lambda group=group: group.attached_managed_policies
            ):
                with collection_unit(resource=resource_identifier(policy)):
                    yield {
                        "PolicyArn": policy.policy_arn,
                        "EntityType": "Group",
                        "EntityName": group.group_name,
                        "EntityId": group.group_id,
                        "EntityArn": group.arn,
                        "AccountId": ctx.account_id,
                        "PolicyName": policy.policy_name,
                        # "PolicyDocument": policies_by_arn.get(policy.policy_arn) or {},
                    }

    for role in collection_iter(lambda gaad_row=gaad_row: gaad_row.role_detail_list):
        with collection_unit(resource=resource_identifier(role)):
            for policy in collection_iter(
                lambda role=role: role.attached_managed_policies
            ):
                with collection_unit(resource=resource_identifier(policy)):
                    yield {
                        "PolicyArn": policy.policy_arn,
                        "EntityType": "Role",
                        "EntityName": role.role_name,
                        "EntityId": role.role_id,
                        "EntityArn": role.arn,
                        "AccountId": ctx.account_id,
                        "PolicyName": policy.policy_name,
                        # "PolicyDocument": policies_by_arn.get(policy.policy_arn) or {},
                    }


@app.transformer(name="saml_providers", parallelized=True, columns=SAMLProvider)
def saml_providers(account: Account, auth: AWSAuth):
    """DLT resource, fetches IAM SAML identity providers."""
    ctx = auth[account.account_id]
    iam = collection_client(ctx, "iam", endpoint_url=ctx.endpoint_url)
    # Discovery must fail visibly: no provider identities are known until this list succeeds.
    providers = iam.list_saml_providers().get("SAMLProviderList", [])

    @safe_defer
    def _get_provider_details(provider_content: dict):
        errors = ReadErrors(provider_content["Arn"], "iam")
        record = dict(provider_content)
        with errors.capture("provider_details", operation="GetSAMLProvider"):
            detail = iam.get_saml_provider(SAMLProviderArn=provider_content["Arn"])
            record.update(
                SAMLProviderUUID=detail.get("SAMLProviderUUID"),
                SAMLMetadataDocument=detail.get("SAMLMetadataDocument"),
                AssertionEncryptionMode=detail.get("AssertionEncryptionMode"),
                Tags=detail.get("Tags"),
            )
        # Normalize outside the read boundary: a bad document must not be
        # reported as a failed read of the provider details.
        return {**record, **_saml_normalization(record), **errors.fields}

    for entry in collection_iter(lambda providers=providers: providers):
        with collection_unit(resource=resource_identifier(entry)):
            arn = entry.get("Arn")
            record = {
                "AccountId": ctx.account_id,
                "Arn": arn,
                "Name": arn.rsplit("/", 1)[-1],
                "CreateDate": entry.get("CreateDate"),
                "ValidUntil": entry.get("ValidUntil"),
            }

            yield _get_provider_details(record)


@app.transformer(name="oidc_providers", parallelized=True, columns=OIDCProvider)
def oidc_providers(account: Account, auth: AWSAuth):
    ctx = auth[account.account_id]
    """DLT resource, fetches IAM OIDC identity providers."""
    iam = collection_client(ctx, "iam", endpoint_url=ctx.endpoint_url)
    # Discovery must fail visibly: no provider identities are known until this list succeeds.
    providers = iam.list_open_id_connect_providers().get(
        "OpenIDConnectProviderList", []
    )

    @safe_defer
    def _get_provider_details(provider_content: dict):
        errors = ReadErrors(provider_content["Arn"], "iam")
        with errors.capture("provider_details", operation="GetOpenIDConnectProvider"):
            detail = iam.get_open_id_connect_provider(
                OpenIDConnectProviderArn=provider_content["Arn"]
            )
            return {
                **provider_content,
                "ClientIDList": detail.get("ClientIDList"),
                "ThumbprintList": detail.get("ThumbprintList"),
                "CreateDate": detail.get("CreateDate"),
                "Tags": detail.get("Tags"),
            }
        return {**provider_content, **errors.fields}

    for entry in collection_iter(lambda providers=providers: providers):
        with collection_unit(resource=resource_identifier(entry)):
            arn = entry.get("Arn")
            record = {
                "AccountId": ctx.account_id,
                "Arn": arn,
                "Url": _oidc_url_from_arn(arn),
            }

            yield _get_provider_details(record)


def all_resources(accounts_resource: DltResource, auth: AWSAuth):
    gaad_resource = accounts_resource | gaad(auth)
    users_resource = gaad_resource | users(auth)
    groups_resource = gaad_resource | groups(auth)
    roles_resource = gaad_resource | roles(auth)

    policies_resource = gaad_resource | policies(auth)
    policies_resource.add_filter(_unique_aws_managed_policies())

    saml_providers_resource = accounts_resource | saml_providers(auth)
    oidc_providers_resource = accounts_resource | oidc_providers(auth)

    return (
        *saml_resources(roles_resource),
        saml_providers_resource,
        oidc_providers_resource,
        users_resource,
        groups_resource,
        roles_resource,
        policies_resource,
        gaad_resource | policy_attachments(auth),
        gaad_resource | inline_policies(auth),
        gaad_resource | permission_boundaries(auth),
        groups_resource | resource_identity(resource_type=Group.resource_type),
        users_resource | resource_identity(resource_type=User.resource_type),
        roles_resource | resource_identity(resource_type=Role.resource_type),
        policies_resource | resource_identity(resource_type=Policy.resource_type),
        oidc_providers_resource
        | resource_identity(resource_type=OIDCProvider.resource_type),
        saml_providers_resource
        | resource_identity(resource_type=SAMLProvider.resource_type),
    )
