from dlt.common.json import json

from openhound_aws.collection_execution import (
    collection_client,
    collection_iter,
    collection_unit,
    resource_identifier,
)

from ..auth import AWSAuth
from ..main import app
from ..models import (
    Organization,
    OrganizationRelationship,
    ResourceControlPolicy,
    ServiceControlPolicy,
)
from .common import ReadErrors, safe_defer

ORGANIZATION_ABSENT_CODES = ("AWSOrganizationsNotInUseException",)


@app.resource(name="organizations", parallelized=True, columns=Organization)
def organizations(auth: AWSAuth):
    """Fetch organization metadata and independently read its roots."""
    ctx = auth.organization_ctx
    if ctx is None:
        return
    client = collection_client(ctx, "organizations", endpoint_url=ctx.endpoint_url)
    inventory = ReadErrors(f"arn:aws:iam::{ctx.account_id}:root", "organizations")
    organization = inventory.read(
        "organization_inventory",
        lambda: client.describe_organization().get("Organization"),
        operation="DescribeOrganization",
        absence_codes=ORGANIZATION_ABSENT_CODES,
    )
    if not organization or not organization.get("Arn"):
        return
    errors = ReadErrors(organization["Arn"], "organizations")
    roots = errors.read(
        "roots",
        lambda: client.list_roots().get("Roots", []),
        operation="ListRoots",
        default=[],
    )
    yield {
        "AccountId": ctx.account_id,
        "Organization": organization,
        "Roots": roots,
        **errors.fields,
    }


def _organization_relationship_rows(organization: Organization, organizations_client):
    account_names: dict[str, str] = {}
    errors = ReadErrors(organization.organization.arn, "organizations")
    with errors.capture("child_name", operation="ListAccounts"):
        account_paginator = organizations_client.get_paginator("list_accounts")
        for page in collection_iter(
            lambda account_paginator=account_paginator: account_paginator.paginate()
        ):
            with errors.capture("child_name", operation="ListAccounts"):
                for account in collection_iter(
                    lambda page=page: page.get("Accounts", [])
                ):
                    with errors.capture(
                        "child_name",
                        operation="ListAccounts",
                        resource=resource_identifier(account),
                    ):
                        account_id = account.get("Id")
                        account_name = account.get("Name")
                        if account_id and account_name:
                            account_names[account_id] = account_name

    pending_parents = []
    for root in collection_iter(lambda: organization.roots):
        with collection_unit(resource_identifier(root)):
            pending_parents.append((root["Id"], "ROOT"))
    while pending_parents:
        parent_id, parent_type = pending_parents.pop()
        for child_type in ("ORGANIZATIONAL_UNIT", "ACCOUNT"):
            subtree = f"{organization.organization.arn}/{parent_id}/{child_type}"
            # Paginator creation is scoped to this independent parent/type too.
            with collection_unit(subtree, operation="ListChildren"):
                paginator = organizations_client.get_paginator("list_children")
                for page in collection_iter(
                    lambda child_type=child_type, paginator=paginator, parent_id=parent_id: (
                        paginator.paginate(ParentId=parent_id, ChildType=child_type)
                    )
                ):
                    with collection_unit(subtree, operation="ListChildren"):
                        for child in collection_iter(
                            lambda page=page: page.get("Children", [])
                        ):
                            with collection_unit(resource_identifier(child)):
                                yield {
                                    "OrganizationId": organization.organization.organization_id,
                                    "ParentId": parent_id,
                                    "ParentType": parent_type,
                                    "ChildId": child["Id"],
                                    "ChildType": child["Type"],
                                    "ChildName": account_names.get(child["Id"]),
                                    **errors.fields,
                                }
                                if child["Type"] == "ORGANIZATIONAL_UNIT":
                                    pending_parents.append((child["Id"], child["Type"]))


@app.transformer(
    name="organization_relationships",
    parallelized=True,
    columns=OrganizationRelationship,
)
def organization_relationships(organization: Organization, auth: AWSAuth):
    """Fetch independent immediate parent-child organization links."""
    ctx = auth.organization_ctx
    if ctx is None:
        return
    client = collection_client(ctx, "organizations", endpoint_url=ctx.endpoint_url)
    errors = ReadErrors(organization.organization.arn, "organizations")
    with errors.capture(
        "organization_inventory",
        operation="ListChildren",
        absence_codes=ORGANIZATION_ABSENT_CODES,
    ):
        yield from _organization_relationship_rows(organization, client)


def _organization_policies(auth: AWSAuth, policy_type: str):
    ctx = auth.organization_ctx
    if ctx is None:
        return
    client = collection_client(ctx, "organizations", endpoint_url=ctx.endpoint_url)

    @safe_defer
    def _hydrate_policy(policy: dict):
        policy_id = policy["Id"]
        errors = ReadErrors(
            policy.get("Arn")
            or f"arn:aws:organizations::{ctx.account_id}:policy/{policy_id}",
            "organizations",
        )
        policy = {**policy, "AccountId": ctx.account_id, "Targets": []}
        with errors.capture("content", operation="DescribePolicy"):
            content = client.describe_policy(PolicyId=policy_id)["Policy"].get(
                "Content"
            )
            if content:
                policy["Content"] = json.loads(content)
        with errors.capture("targets", operation="ListTargetsForPolicy"):
            paginator = client.get_paginator("list_targets_for_policy")
            for page in collection_iter(
                lambda paginator=paginator, policy_id=policy_id: paginator.paginate(
                    PolicyId=policy_id
                )
            ):
                with errors.capture("targets", operation="ListTargetsForPolicy"):
                    policy["Targets"].extend(page.get("Targets", []))
        return {**policy, **errors.fields}

    errors = ReadErrors(f"arn:aws:iam::{ctx.account_id}:root", "organizations")
    with errors.capture(
        "organization_inventory",
        operation="ListPolicies",
        absence_codes=ORGANIZATION_ABSENT_CODES,
    ):
        paginator = client.get_paginator("list_policies")
        for page in collection_iter(
            lambda paginator=paginator, policy_type=policy_type: paginator.paginate(
                Filter=policy_type
            )
        ):
            with collection_unit(resource_identifier(page)):
                for policy in collection_iter(
                    lambda page=page: page.get("Policies", [])
                ):
                    with collection_unit(resource_identifier(policy)):
                        yield _hydrate_policy(policy)


@app.resource(
    name="service_control_policies", parallelized=True, columns=ServiceControlPolicy
)
def service_control_policies(auth: AWSAuth):
    yield from _organization_policies(auth, "SERVICE_CONTROL_POLICY")


@app.resource(
    name="resource_control_policies", parallelized=True, columns=ResourceControlPolicy
)
def resource_control_policies(auth: AWSAuth):
    yield from _organization_policies(auth, "RESOURCE_CONTROL_POLICY")


def all_resources(auth: AWSAuth):
    organizations_resource = organizations(auth)
    return (
        organizations_resource,
        organizations_resource | organization_relationships(auth),
        service_control_policies(auth),
        resource_control_policies(auth),
    )
