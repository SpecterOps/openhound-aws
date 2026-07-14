from ..auth import AWSAuth
from ..main import app
from ..models import AWSRegion, SSMManagedInstance, SSMParameter


@app.transformer(name="ssm_parameters", parallelized=True, columns=SSMParameter)
def ssm_parameters(region: AWSRegion, auth: AWSAuth):
    """DLT transformer, fetches SSM Parameter Store metadata for a region.

    Yields:
        (SSMParameter): SSM parameter metadata records.
    """
    ctx = auth[region.account_id]
    region_name = region.region_name
    ssm = ctx.session.client(
        "ssm", region_name=region_name, endpoint_url=ctx.endpoint_url
    )
    paginator = ssm.get_paginator("describe_parameters")
    for page in paginator.paginate():
        for parameter in page.get("Parameters", []):
            if not parameter.get("Name"):
                continue
            yield {
                "AccountId": ctx.account_id,
                "Region": region_name,
                "Parameter": parameter,
            }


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
    ssm = ctx.session.client(
        "ssm", region_name=region_name, endpoint_url=ctx.endpoint_url
    )
    paginator = ssm.get_paginator("describe_instance_information")
    for page in paginator.paginate():
        for instance in page.get("InstanceInformationList", []):
            yield {
                "AccountId": ctx.account_id,
                "Region": region_name,
                "InstanceInformation": instance,
            }
