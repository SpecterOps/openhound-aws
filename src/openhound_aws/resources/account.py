from dlt.extract import DltResource

from ..auth import AWSAuth
from ..main import app
from ..models import Account, AWSRegion
from .common import _account_id


@app.resource(
    name="accounts", parallelized=True, columns=Account, primary_key="AccountId"
)
def accounts(auth: AWSAuth):
    """DLT resource, emits AWS account contexts."""

    organization_credentials = auth.organization_credentials
    if organization_credentials is None:
        for context in auth.iter_seed_contexts():
            yield {"AccountId": context.account_id}
        return

    if organization_credentials.collect_management_account:
        yield {
            "AccountId": auth.management_ctx.account_id,
        }

    organizations_client = auth.management_ctx.session.client(
        "organizations", endpoint_url=auth.management_ctx.endpoint_url
    )
    paginator = organizations_client.get_paginator("list_accounts")
    for page in paginator.paginate():
        for account in page.get("Accounts", []):
            account_id = account.get("Id")
            status = account.get("Status") or account.get("State")
            if status != "ACTIVE" or account_id == auth.management_ctx.account_id:
                continue
            if auth.context_for_account(account_id) is None:
                continue
            yield {"AccountId": account_id, "Arn": account.get("Arn")}


@app.transformer(name="regions", parallelized=True, columns=AWSRegion)
def regions(account: Account, auth: AWSAuth):
    """DLT resource, fetches AWS regions used to seed regional collection."""
    ctx = auth[_account_id(account)]
    default_region = ctx.session.region_name or "us-east-1"
    if ctx.region_name:
        yield {"AccountId": ctx.account_id, "RegionName": ctx.region_name}
        return

    ec2 = ctx.session.client(
        "ec2", region_name=default_region, endpoint_url=ctx.endpoint_url
    )
    response = ec2.describe_regions(
        Filters=[
            {
                "Name": "opt-in-status",
                "Values": ["opt-in-not-required", "opted-in"],
            }
        ]
    )
    region_records = response.get("Regions", [])
    if not region_records:
        yield {"AccountId": ctx.account_id, "RegionName": default_region}
        return

    for region in region_records:
        region["AccountId"] = ctx.account_id
        yield region


def all_resources(auth: AWSAuth):
    accounts_resource = accounts(auth)
    regions_resource = accounts_resource | regions(auth)
    return (
        accounts_resource,
        regions_resource,
    )
