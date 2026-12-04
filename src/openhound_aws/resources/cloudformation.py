from dlt.extract import DltResource

from openhound_aws.collection_execution import (
    collection_client,
    collection_iter,
    collection_unit,
    resource_identifier,
)

from ..auth import AWSAuth
from ..main import app
from ..models import (
    AWSRegion,
    CloudFormationStack,
    CloudFormationStackResource,
    CloudFormationStackSet,
)
from .common import ReadErrors, resource_identity


@app.transformer(
    name="cloudformation_stacks",
    parallelized=True,
    columns=CloudFormationStack,
)
def cloudformation_stacks(region: AWSRegion, auth: AWSAuth):
    """DLT transformer, fetches CloudFormation stacks for a region."""
    ctx = auth[region.account_id]
    region_name = region.region_name
    cloudformation = collection_client(
        ctx, "cloudformation", region_name=region_name, endpoint_url=ctx.endpoint_url
    )
    # This is stack inventory itself; failed pages cannot identify unseen stacks.
    paginator = cloudformation.get_paginator("describe_stacks")
    for page in collection_iter(lambda paginator=paginator: paginator.paginate()):
        with collection_unit(resource=resource_identifier(page)):
            for stack in collection_iter(lambda page=page: page.get("Stacks", [])):
                with collection_unit(resource=resource_identifier(stack)):
                    if not stack or not stack.get("StackId"):
                        continue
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
    cloudformation = collection_client(
        ctx, "cloudformation", region_name=stack.region, endpoint_url=ctx.endpoint_url
    )
    # Failure is scoped to this stack; its node remains in the parent table.
    # Child identities are unavailable; the wrapper reports and skips denials.
    paginator = cloudformation.get_paginator("list_stack_resources")
    for page in collection_iter(
        lambda paginator=paginator, stack=stack: paginator.paginate(
            StackName=stack.stack.stack_id
        )
    ):
        with collection_unit(resource=resource_identifier(page)):
            for resource in collection_iter(
                lambda page=page: page.get("StackResourceSummaries", [])
            ):
                with collection_unit(resource=resource_identifier(resource)):
                    yield {
                        "AccountId": stack.account_id,
                        "Region": stack.region,
                        "StackId": stack.stack.stack_id,
                        "StackName": stack.stack.stack_name,
                        "StackArn": stack.stack.stack_id,
                        "Resource": resource,
                    }


@app.transformer(
    name="cloudformation_stack_sets", parallelized=True, columns=CloudFormationStackSet
)
def cloudformation_stack_sets(region: AWSRegion, auth: AWSAuth):
    """DLT transformer, fetches CloudFormation StackSets for a region."""
    region_name = region.region_name
    ctx = auth[region.account_id]
    cloudformation = collection_client(
        ctx,
        "cloudformation",
        region_name=region_name,
        endpoint_url=ctx.endpoint_url,
    )
    # List failure cannot identify unseen StackSets; report denials and continue.
    paginator = cloudformation.get_paginator("list_stack_sets")
    inventory_errors = ReadErrors(
        f"arn:aws:cloudformation:{region_name}:{ctx.account_id}:stackset/*",
        "cloudformation",
    )
    with inventory_errors.capture("stack_set_inventory", operation="ListStackSets"):
        for page in collection_iter(
            lambda paginator=paginator: paginator.paginate(Status="ACTIVE")
        ):
            with collection_unit(resource=resource_identifier(page)):
                for summary in collection_iter(
                    lambda page=page: page.get("Summaries", [])
                ):
                    with collection_unit(resource=resource_identifier(summary)):
                        stack_set_name = summary.get("StackSetName")
                        if not stack_set_name:
                            continue
                        arn = summary.get("StackSetARN") or (
                            f"arn:aws:cloudformation:{region_name}:{ctx.account_id}:stackset/"
                            f"{summary.get('StackSetId') or stack_set_name + ':*'}"
                        )
                        errors = ReadErrors(arn, "cloudformation")
                        with errors.capture(
                            "stack_set_details", operation="DescribeStackSet"
                        ) as outcome:
                            detail = cloudformation.describe_stack_set(
                                StackSetName=stack_set_name
                            ).get("StackSet", {})
                            detail_arn = detail.get("StackSetARN")
                        if outcome.failed:
                            detail = {**summary, "StackSetARN": arn}
                            detail_arn = arn
                        if not detail_arn:
                            continue
                        yield {
                            "AccountId": ctx.account_id,
                            "Region": region_name,
                            "StackSet": detail,
                            **errors.fields,
                        }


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
