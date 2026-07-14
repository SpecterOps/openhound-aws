import dlt
from botocore.exceptions import ClientError
from dlt.extract import DltResource

from ..auth import AWSAuth
from ..main import app
from ..models import AWSRegion, LambdaFunction, ResourcePolicyAsset
from .common import resource_identity


@app.transformer(name="lambda_functions", parallelized=True, columns=LambdaFunction)
def lambda_functions(region: AWSRegion, auth: AWSAuth):
    """DLT transformer, fetches Lambda functions for a region.

    Yields:
        (LambdaFunction): Lambda function records with optional policy and URL data.
    """
    ctx = auth[region.account_id]
    region_name = region.region_name
    lambda_client = ctx.session.client(
        "lambda", region_name=region_name, endpoint_url=ctx.endpoint_url
    )
    paginator = lambda_client.get_paginator("list_functions")

    @dlt.defer
    def _get_function_url(function: dict):
        function_arn = function.get("FunctionArn")
        try:
            url_config = lambda_client.get_function_url_config(
                FunctionName=function_arn
            )
        except ClientError:
            url_config = None

        function_with_config = {**function, "FunctionUrlConfig": url_config}
        return function_with_config

    @dlt.defer
    def _get_policy(function: dict):
        function_arn = function.get("FunctionArn")
        try:
            policy = lambda_client.get_policy(FunctionName=function_arn)
            function_with_policy = {**function, "Policy": policy.get("Policy")}
        except ClientError:
            function_with_policy = {**function, "Policy": None}

        yield _get_function_url(function_with_policy)

    for page in paginator.paginate():
        for function in page.get("Functions", []):
            function = dict(function)
            function_arn = function.get("FunctionArn")
            if not function_arn:
                continue

            yield _get_policy(
                {
                    "AccountId": ctx.account_id,
                    "Region": region_name,
                    "FunctionArn": function_arn,
                    "Function": function,
                }
            )


@app.transformer(
    name="lambda_resource_policy",
    table_name="resource_policies",
    columns=ResourcePolicyAsset,
)
def lambda_resource_policies(resource: LambdaFunction):
    if resource.policy:
        yield {
            "resource_arn": resource.arn,
            "resource_type": "lambda_function",
            "policy": resource.policy.model_dump(by_alias=True),
        }


def all_resources(regions_resource: DltResource, auth: AWSAuth):
    functions_resource = regions_resource | lambda_functions(auth)
    return (
        functions_resource,
        functions_resource | lambda_resource_policies,
        functions_resource
        | resource_identity(resource_type=LambdaFunction.resource_type),
    )
