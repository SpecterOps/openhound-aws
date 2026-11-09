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
    re = ctx.session.client("resource-explorer-2")
    # View discovery and search are inventory prerequisites, not resource hydration.
    # Propagate failure: neither call supplies identities for unseen resources.
    views = re.list_views()
    if views["Views"]:
        view_arn = views["Views"][0]

        paginator = re.get_paginator("search")
        for page in paginator.paginate(
            ViewArn=view_arn,
            QueryString="arn",
            MaxResults=1000,
        ):
            for resource in page.get("Resources", []):
                yield resource
