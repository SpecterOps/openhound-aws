from dlt.extract import DltResource

from openhound_aws.collection_execution import (
    collection_client,
    collection_iter,
    collection_unit,
    resource_identifier,
)

from ..auth import AWSAuth
from ..main import app
from ..models import AWSRegion, EC2Instance
from .common import resource_identity


@app.transformer(
    name="ec2_instances", parallelized=True, columns=EC2Instance, primary_key="Arn"
)
def ec2_instances(region: AWSRegion, auth: AWSAuth):
    """DLT transformer, fetches EC2 instances for a region.

    Yields:
        (EC2Instance): EC2 instance records enriched with account, region, and ARN.
    """
    ctx = auth[region.account_id]
    region_name = region.region_name
    ec2 = collection_client(
        ctx, "ec2", region_name=region_name, endpoint_url=ctx.endpoint_url
    )
    # DescribeInstances supplies inventory directly; failure has no per-instance identity.
    paginator = ec2.get_paginator("describe_instances")
    for page in collection_iter(lambda paginator=paginator: paginator.paginate()):
        with collection_unit(resource=resource_identifier(page)):
            for reservation in collection_iter(
                lambda page=page: page.get("Reservations", [])
            ):
                with collection_unit(resource=resource_identifier(reservation)):
                    for instance in collection_iter(
                        lambda reservation=reservation: reservation.get("Instances", [])
                    ):
                        with collection_unit(resource=resource_identifier(instance)):
                            instance_id = instance.get("InstanceId")
                            if not instance_id:
                                continue
                            yield {
                                "AccountId": ctx.account_id,
                                "Region": region_name,
                                "Arn": (
                                    f"arn:aws:ec2:{region_name}:{ctx.account_id}:"
                                    f"instance/{instance_id}"
                                ),
                                "Instance": instance,
                            }


def all_resources(regions_resource: DltResource, auth: AWSAuth):
    instances_resource = regions_resource | ec2_instances(auth)
    return (
        instances_resource,
        instances_resource | resource_identity(resource_type=EC2Instance.resource_type),
    )
