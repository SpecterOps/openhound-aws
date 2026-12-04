import logging

from dlt.common.json import json

from openhound_aws.collection_errors import record_failure
from openhound_aws.collection_execution import (
    collection_client,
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

logger = logging.getLogger(__name__)


@app.resource(name="organizations", parallelized=True, columns=Organization)
def organizations(auth: AWSAuth):
    """DLT resource, fetches AWS Organizations metadata and roots."""
    ctx = auth.organization_ctx
    if ctx is None:
        return

    organizations_client = collection_client(
        ctx, "organizations", endpoint_url=ctx.endpoint_url
    )
    # Discovery has no identity on failure; report denials and propagate other errors.
    try:
        organization = organizations_client.describe_organization().get("Organization")
        if not organization or not organization.get("Arn"):
            return

        errors = ReadErrors(organization["Arn"], "organizations")
        try:
            roots = organizations_client.list_roots().get("Roots", [])
        except Exception as error:  # noqa: BLE001 - isolate ordinary collection failures
            errors.handle(error, "roots", (), operation="ListRoots")
            roots = []
        yield {
            "AccountId": ctx.account_id,
            "Organization": organization,
            "Roots": roots,
            **errors.fields,
        }

    except Exception as error:  # noqa: BLE001 - isolate ordinary collection failures
        errors = ReadErrors(f"arn:aws:iam::{ctx.account_id}:root", "organizations")
        errors.handle(
            error,
            "organization_inventory",
            ("AWSOrganizationsNotInUseException",),
            operation="DescribeOrganization",
        )
        return


def _organization_relationship_rows(
    organization: Organization,
    organizations_client,
):
    account_names: dict[str, str] = {}
    errors = ReadErrors(organization.organization.arn, "organizations")
    try:
        account_paginator = organizations_client.get_paginator("list_accounts")
        for page in account_paginator.paginate():
            with collection_unit(resource=resource_identifier(page)):
                for account in page.get("Accounts", []):
                    with collection_unit(resource=resource_identifier(account)):
                        account_id = account.get("Id")
                        account_name = account.get("Name")
                        if account_id and account_name:
                            account_names[account_id] = account_name
    except Exception as error:  # noqa: BLE001 - isolate ordinary collection failures
        errors.handle(error, "child_name", (), operation="ListAccounts")

    # Skip only the denied parent/type inventory, retaining other subtrees.
    children_paginator = organizations_client.get_paginator("list_children")
    pending_parents = [(root["Id"], "ROOT") for root in organization.roots]

    while pending_parents:
        parent_id, parent_type = pending_parents.pop()
        for child_type in ("ORGANIZATIONAL_UNIT", "ACCOUNT"):
            with collection_unit(resource=resource_identifier(child_type)):
                try:
                    for page in children_paginator.paginate(
                        ParentId=parent_id,
                        ChildType=child_type,
                    ):
                        with collection_unit(resource=resource_identifier(page)):
                            for child in page.get("Children", []):
                                with collection_unit(
                                    resource=resource_identifier(child)
                                ):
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
                                        pending_parents.append(
                                            (child["Id"], child["Type"])
                                        )
                except Exception as error:  # noqa: BLE001 - isolate ordinary collection failures
                    record_failure(
                        error,
                        resource=f"{organization.organization.arn}/{parent_id}/{child_type}",
                    )


@app.transformer(
    name="organization_relationships",
    parallelized=True,
    columns=OrganizationRelationship,
)
def organization_relationships(organization: Organization, auth: AWSAuth):
    """DLT transformer, fetches immediate parent-child organization links."""
    ctx = auth.organization_ctx
    if ctx is None:
        return

    organizations_client = collection_client(
        ctx, "organizations", endpoint_url=ctx.endpoint_url
    )

    try:
        yield from _organization_relationship_rows(organization, organizations_client)
    except Exception as error:  # noqa: BLE001 - isolate ordinary collection failures
        errors = ReadErrors(f"arn:aws:iam::{ctx.account_id}:root", "organizations")
        errors.handle(
            error,
            "organization_inventory",
            ("AWSOrganizationsNotInUseException",),
            operation="ListChildren",
        )
        return


def _organization_policies(auth: AWSAuth, policy_type: str):
    ctx = auth.organization_ctx
    if ctx is None:
        return

    organizations_client = collection_client(
        ctx, "organizations", endpoint_url=ctx.endpoint_url
    )

    @safe_defer
    def _hydrate_policy(policy: dict):
        policy_id = policy["Id"]
        errors = ReadErrors(
            policy.get("Arn")
            or f"arn:aws:organizations::{ctx.account_id}:policy/{policy_id}",
            "organizations",
        )
        policy = {**policy, "AccountId": ctx.account_id, "Targets": []}

        try:
            policy_content = organizations_client.describe_policy(PolicyId=policy_id)
            policy_body = policy_content["Policy"].get("Content")
            if policy_body:
                policy["Content"] = json.loads(policy_body)
        except Exception as error:  # noqa: BLE001 - isolate ordinary collection failures
            errors.handle(error, "content", (), operation="DescribePolicy")

        try:
            targets_paginator = organizations_client.get_paginator(
                "list_targets_for_policy"
            )
            for target_page in targets_paginator.paginate(PolicyId=policy_id):
                with collection_unit(resource=resource_identifier(target_page)):
                    policy["Targets"].extend(target_page.get("Targets", []))
        except Exception as error:  # noqa: BLE001 - isolate ordinary collection failures
            errors.handle(error, "targets", (), operation="ListTargetsForPolicy")
            policy["Targets"] = []

        return {**policy, **errors.fields}

    # Policy discovery cannot invent identities; skip denials and propagate other errors.
    try:
        policy_paginator = organizations_client.get_paginator("list_policies")

        for policy_page in policy_paginator.paginate(Filter=policy_type):
            with collection_unit(resource=resource_identifier(policy_page)):
                for policy in policy_page.get("Policies", []):
                    with collection_unit(resource=resource_identifier(policy)):
                        yield _hydrate_policy(policy)
    except Exception as error:  # noqa: BLE001 - isolate ordinary collection failures
        errors = ReadErrors(f"arn:aws:iam::{ctx.account_id}:root", "organizations")
        errors.handle(
            error,
            "organization_inventory",
            ("AWSOrganizationsNotInUseException",),
            operation="ListPolicies",
        )
        return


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
