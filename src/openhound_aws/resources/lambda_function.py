from dlt.extract import DltResource

from openhound_aws.collection_execution import (
    collection_client,
    collection_unit,
    resource_identifier,
)

from ..auth import AWSAuth
from ..main import app
from ..models import AWSRegion, LambdaFunction, ResourcePolicyAsset
from .common import ReadErrors, resource_identity, safe_defer


@app.transformer(name="lambda_functions", parallelized=True, columns=LambdaFunction)
def lambda_functions(region: AWSRegion, auth: AWSAuth):
    """DLT transformer, fetches Lambda functions for a region.

    Yields:
        (LambdaFunction): Lambda function records with policy, URL, and tag data.
    """
    ctx = auth[region.account_id]
    region_name = region.region_name
    lambda_client = collection_client(
        ctx, "lambda", region_name=region_name, endpoint_url=ctx.endpoint_url
    )
    # ListFunctions discovers identities; failed pages cannot yield unseen functions.
    paginator = lambda_client.get_paginator("list_functions")

    def _get_function_url(function_arn: str, errors: ReadErrors):
        try:
            return lambda_client.get_function_url_config(FunctionName=function_arn)
        except Exception as error:  # noqa: BLE001 - isolate ordinary collection failures
            errors.handle(
                error,
                "function_url_config",
                ("ResourceNotFoundException",),
                operation="GetFunctionUrlConfig",
            )
            return None

    def _get_policy(function_arn: str, errors: ReadErrors):
        try:
            policy = lambda_client.get_policy(FunctionName=function_arn)
            return policy.get("Policy")
        except Exception as error:  # noqa: BLE001 - isolate ordinary collection failures
            errors.handle(
                error,
                "resource_policy",
                ("ResourceNotFoundException",),
                operation="GetPolicy",
            )
            return None

    def _get_tags(function_arn: str, errors: ReadErrors):
        try:
            response = lambda_client.list_tags(Resource=function_arn)
            return response.get("Tags", {})
        except Exception as error:  # noqa: BLE001 - isolate ordinary collection failures
            errors.handle(error, "tags", (), operation="ListTags")
            return {}

    @safe_defer
    def _get_details(function: dict):
        function_arn = function["FunctionArn"]
        errors = ReadErrors(function_arn, "lambda")
        details = {
            **function,
            "Policy": _get_policy(function_arn, errors),
            "FunctionUrlConfig": _get_function_url(function_arn, errors),
            "Tags": _get_tags(function_arn, errors),
        }
        return {**details, **errors.fields}

    for page in paginator.paginate():
        with collection_unit(resource=resource_identifier(page)):
            for function in page.get("Functions", []):
                with collection_unit(resource=resource_identifier(function)):
                    function = dict(function)
                    function_arn = function.get("FunctionArn")
                    if not function_arn:
                        continue

                    yield _get_details(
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
    """Project collected data locally without AWS reads."""
    if resource.policy:
        yield {
            "resource_arn": resource.arn,
            "resource_type": resource.resource_type,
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
