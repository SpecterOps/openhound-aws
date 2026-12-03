import logging
from typing import Any

from botocore.exceptions import ClientError, ConnectionError, HTTPClientError

from ..auth import DEFAULT_REGION, AWSAuth
from ..main import app
from ..models import Account, AWSRegion
from .common import ReadErrors, _account_id

logger = logging.getLogger(__name__)

ORGANIZATION_ABSENT_CODES = ("AWSOrganizationsNotInUseException",)


@app.resource(
    name="accounts", parallelized=True, columns=Account, primary_key="AccountId"
)
def accounts(auth: AWSAuth):
    """DLT resource, emits one row per collected AWS account.

    Accounts come from the ``bloodhound_collect`` profiles of the AWS config.
    Names and ARNs come from AWS Organizations when a management profile is
    configured.
    """
    errors = ReadErrors(
        "arn:aws:iam::"
        + (auth.management_ctx.account_id if auth.management_ctx else "unknown")
        + ":root",
        "organizations",
    )
    organization_accounts = _organization_accounts(auth, errors)
    for context in auth.contexts:
        row: dict[str, str] = {"AccountId": context.account_id}
        account = organization_accounts.get(context.account_id, {})
        if account.get("Arn"):
            row["Arn"] = account["Arn"]
        if account.get("Name"):
            row["Name"] = account["Name"]
        yield {**row, **errors.fields}


def _organization_accounts(
    auth: AWSAuth, errors: ReadErrors | None = None
) -> dict[str, dict[str, Any]]:
    ctx = auth.management_ctx
    if ctx is None:
        return {}

    accounts: dict[str, dict[str, Any]] = {}
    try:
        client = ctx.session.client("organizations", endpoint_url=ctx.endpoint_url)
        for page in client.get_paginator("list_accounts").paginate():
            for account in page.get("Accounts", []):
                if account.get("Id"):
                    accounts[account["Id"]] = account
    except (ClientError, ConnectionError, HTTPClientError) as error:
        if errors is None:
            errors = ReadErrors(f"arn:aws:iam::{ctx.account_id}:root", "organizations")
        errors.handle(
            error,
            "organization_account_name",
            ORGANIZATION_ABSENT_CODES,
            operation="ListAccounts",
        )
        return {}

    return accounts


@app.transformer(name="regions", parallelized=True, columns=AWSRegion)
def regions(account: Account, auth: AWSAuth):
    """DLT resource, fetches the enabled AWS regions used to seed regional collection."""
    ctx = auth[_account_id(account)]
    default_region = ctx.session.region_name or DEFAULT_REGION
    ec2 = ctx.session.client(
        "ec2", region_name=default_region, endpoint_url=ctx.endpoint_url
    )
    # Region discovery seeds inventory; failure provides no enabled region identities.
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
