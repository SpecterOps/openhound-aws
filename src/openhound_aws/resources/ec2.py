from ..auth import AWSAuth
from ..main import app
from ..models import AWSRegion, EC2Instance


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
    ec2 = ctx.session.client(
        "ec2", region_name=region_name, endpoint_url=ctx.endpoint_url
    )
    paginator = ec2.get_paginator("describe_instances")
    for page in paginator.paginate():
        for reservation in page.get("Reservations", []):
            for instance in reservation.get("Instances", []):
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
