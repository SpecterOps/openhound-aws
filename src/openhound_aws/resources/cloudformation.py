from botocore.exceptions import ClientError
from dlt.extract import DltResource

from ..auth import AWSAuth
from ..main import app
from ..models import (
    AWSRegion,
    CloudFormationStack,
    CloudFormationStackResource,
    CloudFormationStackSet,
)
from .common import resource_identity


@app.transformer(
    name="cloudformation_stacks",
    parallelized=True,
    columns=CloudFormationStack,
)
def cloudformation_stacks(region: AWSRegion, auth: AWSAuth):
    """DLT transformer, fetches CloudFormation stacks for a region."""
    ctx = auth[region.account_id]
    region_name = region.region_name
    cloudformation = ctx.session.client(
        "cloudformation", region_name=region_name, endpoint_url=ctx.endpoint_url
    )
    paginator = cloudformation.get_paginator("describe_stacks")
    for page in paginator.paginate():
        for stack in page.get("Stacks", []):
            yield {
                "AccountId": ctx.account_id,
                "Region": region_name,
                "Stack": stack,
            }


@app.transformer(
    name="cloudformation_stack_resources",
    parallelized=True,
    columns=CloudFormationStackResource,
)
def cloudformation_stack_resources(stack: CloudFormationStack, auth: AWSAuth):
    """DLT transformer, fetches CloudFormation stack resource summaries."""
    ctx = auth[stack.account_id]
    cloudformation = ctx.session.client(
        "cloudformation", region_name=stack.region, endpoint_url=ctx.endpoint_url
    )
    paginator = cloudformation.get_paginator("list_stack_resources")
    for page in paginator.paginate(
        StackName=stack.stack.stack_id or stack.stack.stack_name
    ):
        for resource in page.get("StackResourceSummaries", []):
            yield {
                "AccountId": stack.account_id,
                "Region": stack.region,
                "StackId": stack.stack.stack_id,
                "StackName": stack.stack.stack_name,
                "StackArn": stack.stack.stack_id,
                "Resource": resource,
            }


def _expected_stack_set_client_error(error: ClientError) -> bool:
    code = error.response.get("Error", {}).get("Code")
    return code in {
        "AccessDenied",
        "AccessDeniedException",
        "StackSetNotFoundException",
    }


@app.transformer(
    name="cloudformation_stack_sets", parallelized=True, columns=CloudFormationStackSet
)
def cloudformation_stack_sets(region: AWSRegion, auth: AWSAuth):
    """DLT transformer, fetches CloudFormation StackSets for a region."""
    region_name = region.region_name
    ctx = auth[region.account_id]
    cloudformation = ctx.session.client(
        "cloudformation",
        region_name=region_name,
        endpoint_url=ctx.endpoint_url,
    )
    paginator = cloudformation.get_paginator("list_stack_sets")
    try:
        for page in paginator.paginate(Status="ACTIVE"):
            for summary in page.get("Summaries", []):
                stack_set_name = summary.get("StackSetName")
                if not stack_set_name:
                    continue

                try:
                    detail = cloudformation.describe_stack_set(
                        StackSetName=stack_set_name
                    ).get("StackSet", {})
                except ClientError as error:
                    if _expected_stack_set_client_error(error):
                        continue
                    raise

                if not detail.get("StackSetARN"):
                    continue

                yield {
                    "AccountId": ctx.account_id,
                    "Region": region_name,
                    "StackSet": detail,
                }

    except ClientError as e:
        error_code = e.response["Error"]["Code"]
        if error_code in {
            "AccessDenied",
            "AccessDeniedException",
            "StackSetNotFoundException",
        }:
            return

        raise

    except ClientError as error:
        if _expected_stack_set_client_error(error):
            return
        raise


def all_resources(regions_resource: DltResource, auth: AWSAuth):
    stacks_resource = regions_resource | cloudformation_stacks(auth)
    stack_sets_resource = regions_resource | cloudformation_stack_sets(auth)
    return (
        stacks_resource,
        stacks_resource | cloudformation_stack_resources(auth),
        stack_sets_resource,
        stacks_resource
        | resource_identity(resource_type=CloudFormationStack.resource_type),
        stack_sets_resource
        | resource_identity(resource_type=CloudFormationStackSet.resource_type),
    )
