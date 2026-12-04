from openhound_aws.collection_execution import (
    collection_client,
    collection_iter,
    collection_unit,
    resource_identifier,
)

from ..auth import AWSAuth
from ..main import app
from ..models import Account, Resource
from .common import _account_id


@app.transformer(name="resources", parallelized=True, columns=Resource)
def resources(account: Account, auth: AWSAuth):
    """DLT resource, fetches AWS resources via Resource Explorer 2 search.

    Yields:
        (Resource): Resource Explorer records.
    """
    ctx = auth[_account_id(account)]
    re = collection_client(ctx, "resource-explorer-2")
    # View discovery and search are inventory prerequisites, not resource hydration.
    # Neither call supplies unseen identities; the wrapper skips denied inventory.
    views = re.list_views()
    if views["Views"]:
        view_arn = views["Views"][0]

        paginator = re.get_paginator("search")
        for page in collection_iter(
            lambda paginator=paginator, view_arn=view_arn: paginator.paginate(
                ViewArn=view_arn,
                QueryString="arn",
                MaxResults=1000,
            )
        ):
            with collection_unit(resource=resource_identifier(page)):
                for item in collection_iter(
                    lambda page=page: page.get("Resources", [])
                ):
                    with collection_unit(resource=resource_identifier(item)):
                        yield item
