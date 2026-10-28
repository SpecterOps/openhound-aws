import logging

from botocore.exceptions import BotoCoreError, ClientError

from ..auth import DEFAULT_REGION, AWSAuth
from ..main import app
from ..models import Account, AWSRegion
from .common import _account_id

logger = logging.getLogger(__name__)


@app.resource(
    name="accounts", parallelized=True, columns=Account, primary_key="AccountId"
)
def accounts(auth: AWSAuth):
    """DLT resource, emits one row per collected AWS account.

    Accounts come from the ``bloodhound_collect`` profiles of the AWS config.
    Names and ARNs come from AWS Organizations when a management profile is
    configured.
    """
    organization_accounts = _organization_accounts(auth)
    for context in auth.iter_contexts():
        row: dict[str, str] = {"AccountId": context.account_id}
        account = organization_accounts.get(context.account_id, {})
        if account.get("Arn"):
            row["Arn"] = account["Arn"]
        if account.get("Name"):
            row["Name"] = account["Name"]
        yield row


def _organization_accounts(auth: AWSAuth) -> dict[str, dict]:
    ctx = auth.management_ctx
    if ctx is None:
        return {}
    client = ctx.session.client("organizations", endpoint_url=ctx.endpoint_url)
    accounts: dict[str, dict] = {}
    try:
        for page in client.get_paginator("list_accounts").paginate():
            for account in page.get("Accounts", []):
                if account.get("Id"):
                    accounts[account["Id"]] = account
    except (BotoCoreError, ClientError) as error:
        logger.warning(
            "Collecting accounts without names: organizations:ListAccounts failed (%s)",
            error,
        )
    return accounts


@app.transformer(name="regions", parallelized=True, columns=AWSRegion)
def regions(account: Account, auth: AWSAuth):
    """DLT resource, fetches the enabled AWS regions used to seed regional collection."""
    ctx = auth[_account_id(account)]
    default_region = ctx.session.region_name or DEFAULT_REGION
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
