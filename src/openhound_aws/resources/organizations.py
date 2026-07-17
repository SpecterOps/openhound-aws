import dlt
from dlt.common.json import json
from dlt.extract import DltResource

from ..auth import SourceContext
from ..main import app
from ..models import (
    Organization,
    OrganizationRelationship,
    ResourceControlPolicy,
    ServiceControlPolicy,
)


@app.resource(name="organizations", parallelized=True, columns=Organization)
def organizations(ctx: SourceContext):
    """DLT resource, fetches AWS Organizations metadata and roots."""
    organizations_client = ctx.session.client(
        "organizations", endpoint_url=ctx.endpoint_url
    )
    try:
        organization = organizations_client.describe_organization().get("Organization")
        if not organization or not organization.get("Arn"):
            return

        roots = organizations_client.list_roots().get("Roots", [])
        yield {
            "AccountId": ctx.account_id,
            "Organization": organization,
            "Roots": roots,
        }

    except (
        organizations_client.exceptions.AWSOrganizationsNotInUseException,
        organizations_client.exceptions.AccessDeniedException,
    ):
        return


def _organization_relationship_rows(
    organization: Organization,
    organizations_client,
):
    children_paginator = organizations_client.get_paginator("list_children")
    pending_parents = [(root["Id"], "ROOT") for root in organization.roots]

    while pending_parents:
        parent_id, parent_type = pending_parents.pop()
        for child_type in ("ORGANIZATIONAL_UNIT", "ACCOUNT"):
            for page in children_paginator.paginate(
                ParentId=parent_id,
                ChildType=child_type,
            ):
                for child in page.get("Children", []):
                    yield {
                        "OrganizationId": organization.organization.organization_id,
                        "ParentId": parent_id,
                        "ParentType": parent_type,
                        "ChildId": child["Id"],
                        "ChildType": child["Type"],
                    }
                    if child["Type"] == "ORGANIZATIONAL_UNIT":
                        pending_parents.append((child["Id"], child["Type"]))


@app.transformer(
    name="organization_relationships",
    parallelized=True,
    columns=OrganizationRelationship,
)
def organization_relationships(organization: Organization, ctx: SourceContext):
    """DLT transformer, fetches immediate parent-child organization links."""
    organizations_client = ctx.session.client(
        "organizations", endpoint_url=ctx.endpoint_url
    )

    try:
        yield from _organization_relationship_rows(organization, organizations_client)
    except (
        organizations_client.exceptions.AWSOrganizationsNotInUseException,
        organizations_client.exceptions.AccessDeniedException,
    ):
        return


def _organization_policies(ctx: SourceContext, policy_type: str):
    organizations_client = ctx.session.client(
        "organizations", endpoint_url=ctx.endpoint_url
    )

    @app.defer
    def _hydrate_policy(policy: dict):
        policy_id = policy["Id"]
        policy = {**policy, "AccountId": ctx.account_id}

        policy_content = organizations_client.describe_policy(PolicyId=policy_id)
        policy_body = policy_content["Policy"].get("Content")
        if policy_body:
            policy["Content"] = json.loads(policy_body)

        targets_paginator = organizations_client.get_paginator(
            "list_targets_for_policy"
        )
        targets = []
        for target_page in targets_paginator.paginate(PolicyId=policy_id):
            targets.extend(target_page.get("Targets", []))

        policy["Targets"] = targets
        return policy

    try:
        policy_paginator = organizations_client.get_paginator("list_policies")

        for policy_page in policy_paginator.paginate(Filter=policy_type):
            for policy in policy_page.get("Policies", []):
                yield _hydrate_policy(policy)
    except (
        organizations_client.exceptions.AWSOrganizationsNotInUseException,
        organizations_client.exceptions.AccessDeniedException,
    ):
        return


@app.resource(
    name="service_control_policies", parallelized=True, columns=ServiceControlPolicy
)
def service_control_policies(ctx: SourceContext):
    yield from _organization_policies(ctx, "SERVICE_CONTROL_POLICY")


@app.resource(
    name="resource_control_policies", parallelized=True, columns=ResourceControlPolicy
)
def resource_control_policies(ctx: SourceContext):
    yield from _organization_policies(ctx, "RESOURCE_CONTROL_POLICY")


def all_resources(ctx: SourceContext):
    organizations_resource = organizations(ctx)
    return (
        organizations_resource,
        organizations_resource | organization_relationships(ctx),
        service_control_policies(ctx),
        resource_control_policies(ctx),
    )
