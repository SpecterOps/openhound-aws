from dlt.extract import DltResource

from openhound_aws.collection_execution import (
    collection_client,
    collection_iter,
    collection_unit,
    resource_identifier,
)

from ..auth import AWSAuth
from ..main import app
from ..models import AWSRegion, SSMManagedInstance, SSMParameter
from .common import ReadErrors, resource_identity, safe_defer


@app.transformer(name="ssm_parameters", parallelized=True, columns=SSMParameter)
def ssm_parameters(region: AWSRegion, auth: AWSAuth):
    """DLT transformer, fetches SSM Parameter Store metadata for a region.

    Yields:
        (SSMParameter): SSM parameter metadata and tag records.
    """
    ctx = auth[region.account_id]
    region_name = region.region_name
    ssm = collection_client(
        ctx, "ssm", region_name=region_name, endpoint_url=ctx.endpoint_url
    )
    # Inventory provides identities directly; failed pages cannot yield unseen parameters.
    paginator = ssm.get_paginator("describe_parameters")

    def _get_tags(parameter_name: str, errors: ReadErrors):
        with errors.capture("tags", operation="ListTagsForResource") as _outcome:
            response = ssm.list_tags_for_resource(
                ResourceType="Parameter",
                ResourceId=parameter_name,
            )
            return response.get("TagList", [])
        if _outcome.failed:
            return []

    @safe_defer
    def _get_details(parameter: dict):
        parameter_name = parameter["Parameter"]["Name"]
        errors = ReadErrors(
            f"arn:aws:ssm:{region_name}:{ctx.account_id}:parameter/{parameter_name.lstrip('/')}",
            "ssm",
        )
        tags = _get_tags(parameter_name, errors)
        return {**parameter, "Tags": tags, **errors.fields}

    for page in collection_iter(lambda paginator=paginator: paginator.paginate()):
        with collection_unit(resource=resource_identifier(page)):
            for parameter in collection_iter(
                lambda page=page: page.get("Parameters", [])
            ):
                with collection_unit(resource=resource_identifier(parameter)):
                    if not parameter.get("Name"):
                        continue
                    yield _get_details(
                        {
                            "AccountId": ctx.account_id,
                            "Region": region_name,
                            "Parameter": parameter,
                        }
                    )


@app.transformer(
    name="ssm_managed_instances", parallelized=True, columns=SSMManagedInstance
)
def ssm_managed_instances(region: AWSRegion, auth: AWSAuth):
    """DLT transformer, fetches SSM managed instance metadata for a region.

    Yields:
        (SSMManagedInstance): SSM managed instance support records.
    """
    ctx = auth[region.account_id]
    region_name = region.region_name
    ssm = collection_client(
        ctx, "ssm", region_name=region_name, endpoint_url=ctx.endpoint_url
    )
    # This is instance inventory itself; no per-instance identities exist on failure.
    paginator = ssm.get_paginator("describe_instance_information")
    for page in collection_iter(lambda paginator=paginator: paginator.paginate()):
        with collection_unit(resource=resource_identifier(page)):
            for instance in collection_iter(
                lambda page=page: page.get("InstanceInformationList", [])
            ):
                with collection_unit(resource=resource_identifier(instance)):
                    yield {
                        "AccountId": ctx.account_id,
                        "Region": region_name,
                        "InstanceInformation": instance,
                    }


def all_resources(regions_resource: DltResource, auth: AWSAuth):
    parameters_resource = regions_resource | ssm_parameters(auth)
    return (
        parameters_resource,
        regions_resource | ssm_managed_instances(auth),
        parameters_resource
        | resource_identity(resource_type=SSMParameter.resource_type),
    )
