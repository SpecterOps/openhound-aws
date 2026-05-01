from dataclasses import dataclass
from .models.account import Account
from .models.group import Group
from .models.membership import UserGroupMembership
from .models.role import Role

# from .models.eks import (
#     EKSCluster,
#     EKSAccesssEntry,
# )

# from .models.pod_identity import EKSPodIdentity
from .models.user import User
from .models.policy import Policy
from .models.policy_attachments import PolicyAttachment
from .models.inline_policy import InlinePolicy
from .models.ec2_instance import EC2Instance
from .models.resource import Resource
from .main import app
import boto3
import aioboto3
import dlt


@dataclass
class SourceContext:
    account_id: str
    endpoint_url: str
    region_name: str
    session: aioboto3.session.Session  # type: ignore


def _with_account(record: dict, ctx: SourceContext) -> dict:
    record["AccountId"] = ctx.account_id
    return record


@app.resource(name="accounts", columns=Account, primary_key="AccountId")
async def accounts(ctx: SourceContext):
    """DLT resource, emits the current AWS account as the graph environment."""
    yield {"AccountId": ctx.account_id}


@app.resource(name="users", columns=User, primary_key="UserId")
async def users(ctx: SourceContext):
    """DLT resource, fetches AWS IAM users via ListUsers.

    Yields:
        (User): IAM user records with account ID attached.
    """
    async with ctx.session.client("iam", endpoint_url=ctx.endpoint_url) as iam:
        paginator = iam.get_paginator("list_users")
        async for page in paginator.paginate():
            for user in page.get("Users", []):
                yield _with_account(user, ctx)


@app.resource(name="groups", columns=Group, primary_key="GroupId")
async def groups(ctx: SourceContext):
    """DLT resource, fetches AWS IAM groups via ListGroups.

    Yields:
        (Group): IAM group records with account ID attached.
    """
    async with ctx.session.client("iam", endpoint_url=ctx.endpoint_url) as iam:
        paginator = iam.get_paginator("list_groups")
        async for page in paginator.paginate():
            for group in page.get("Groups", []):
                yield _with_account(group, ctx)


@app.resource(name="roles", columns=Role, primary_key="RoleId")
async def roles(ctx: SourceContext):
    """DLT resource, fetches AWS IAM roles via ListRoles.

    Yields:
        (Role): IAM role records with account ID attached.
    """
    async with ctx.session.client("iam", endpoint_url=ctx.endpoint_url) as iam:
        paginator = iam.get_paginator("list_roles")
        async for page in paginator.paginate():
            for role in page.get("Roles", []):
                yield _with_account(role, ctx)


@app.transformer(
    name="user_inline_policies", columns=InlinePolicy, table_name="inline_policies"
)
async def user_inline_policies(user: dict, ctx: SourceContext):
    """DLT transformer, fetches inline policies attached to IAM users.

    Args:
        user (dict): IAM user record from the users resource.
    Yields:
        (InlinePolicy): User inline policy documents.
    """

    @dlt.defer
    async def _get_user_policy(user_name, policy, user_id, user_arn):
        async with ctx.session.client("iam", endpoint_url=ctx.endpoint_url) as iam:
            document = await iam.get_user_policy(UserName=user_name, PolicyName=policy)
            return {
                "EntityType": "User",
                "EntityName": user_name,
                "EntityId": user_id,
                "EntityArn": user_arn,
                "PolicyName": policy,
                "PolicyDocument": document.get("PolicyDocument"),
                "AccountId": ctx.account_id,
            }

    async with ctx.session.client("iam", endpoint_url=ctx.endpoint_url) as iam:
        paginator = iam.get_paginator("list_user_policies")
        user_name = user["UserName"]
        async for page in paginator.paginate(UserName=user_name):
            for policy in page.get("PolicyNames", []):
                yield _get_user_policy(user_name, policy, user["UserId"], user["Arn"])


@app.transformer(
    name="group_inline_policies", columns=InlinePolicy, table_name="inline_policies"
)
async def group_inline_policies(group: dict, ctx: SourceContext):
    """DLT transformer, fetches inline policies attached to IAM groups.

    Args:
        group (dict): IAM group record from the groups resource.
    Yields:
        (InlinePolicy): Group inline policy documents.
    """

    @dlt.defer
    async def _get_group_policy(group_name, policy, group_id, group_arn):
        async with ctx.session.client("iam", endpoint_url=ctx.endpoint_url) as iam:
            document = await iam.get_group_policy(
                GroupName=group_name, PolicyName=policy
            )
            return {
                "EntityType": "Group",
                "EntityName": group_name,
                "EntityId": group_id,
                "EntityArn": group_arn,
                "PolicyName": policy,
                "PolicyDocument": document.get("PolicyDocument"),
                "AccountId": ctx.account_id,
            }

    async with ctx.session.client("iam", endpoint_url=ctx.endpoint_url) as iam:
        paginator = iam.get_paginator("list_group_policies")
        group_name = group["GroupName"]
        async for page in paginator.paginate(GroupName=group_name):
            for policy in page.get("PolicyNames", []):
                yield _get_group_policy(
                    group_name, policy, group["GroupId"], group["Arn"]
                )


@app.transformer(
    name="role_inline_policies", columns=InlinePolicy, table_name="inline_policies"
)
async def role_inline_policies(role: dict, ctx: SourceContext):
    """DLT transformer, fetches inline policies attached to IAM roles.

    Args:
        role (dict): IAM role record from the roles resource.
    Yields:
        (InlinePolicy): Role inline policy documents.
    """

    @dlt.defer
    async def _get_role_policy(role_name, policy, role_id, role_arn):
        async with ctx.session.client("iam", endpoint_url=ctx.endpoint_url) as iam:
            document = await iam.get_role_policy(RoleName=role_name, PolicyName=policy)
            return {
                "EntityType": "Role",
                "EntityName": role_name,
                "EntityId": role_id,
                "EntityArn": role_arn,
                "PolicyName": policy,
                "PolicyDocument": document.get("PolicyDocument"),
                "AccountId": ctx.account_id,
            }

    async with ctx.session.client("iam", endpoint_url=ctx.endpoint_url) as iam:
        paginator = iam.get_paginator("list_role_policies")
        role_name = role["RoleName"]
        async for page in paginator.paginate(RoleName=role_name):
            for policy in page.get("PolicyNames", []):
                yield _get_role_policy(role_name, policy, role["RoleId"], role["Arn"])


@app.transformer(name="user_group_memberships", columns=UserGroupMembership)
async def user_group_memberships(user: dict, ctx: SourceContext):
    """DLT transformer, fetches IAM user group memberships.

    Args:
        user (dict): IAM user record from the users resource.
    Yields:
        (UserGroupMembership): Group membership records for the user.
    """
    async with ctx.session.client("iam", endpoint_url=ctx.endpoint_url) as iam:
        username = user["UserName"]
        groups_response = await iam.list_groups_for_user(UserName=username)
        for group in groups_response.get("Groups", []):
            yield {
                "UserName": username,
                "UserArn": user["Arn"],
                "GroupName": group["GroupName"],
                "GroupId": group["GroupId"],
                "GroupArn": group["Arn"],
                "AccountId": ctx.account_id,
            }


@app.resource(name="policies", columns=Policy)
async def policies(ctx: SourceContext):
    """DLT resource, fetches IAM managed policies and resolves policy documents.

    Yields:
        (Policy): Policy records with resolved PolicyDocument.
    """

    @dlt.defer
    async def _get_policy_version(policy_data):
        async with ctx.session.client("iam", endpoint_url=ctx.endpoint_url) as iam:
            version = await iam.get_policy_version(
                PolicyArn=policy_data["Arn"],
                VersionId=policy_data["DefaultVersionId"],
            )
            policy_account_id = policy_data.get("Arn", "").split(":")[4]
            policy_data["AccountId"] = (
                policy_account_id if policy_account_id != "aws" else ctx.account_id
            ) or ctx.account_id
            policy_data["IsAWSManaged"] = policy_data["Arn"].startswith(
                "arn:aws:iam::aws:policy/"
            )
            policy_data["PolicyDocument"] = version["PolicyVersion"]["Document"]
            return policy_data

    async with ctx.session.client("iam", endpoint_url=ctx.endpoint_url) as iam:
        paginator = iam.get_paginator("list_policies")
        async for page in paginator.paginate(
            Scope="All", OnlyAttached=True, PaginationConfig={"PageSize": 1000}
        ):
            for policy in page.get("Policies", []):
                yield _get_policy_version(policy)


@app.resource(name="resources", columns=Resource)
async def resources(ctx: SourceContext):
    """DLT resource, fetches AWS resources via Resource Explorer 2 search.

    Yields:
        (Resource): Resource Explorer records.
    """
    async with ctx.session.client(
        "resource-explorer-2", region_name=ctx.region_name
    ) as re:
        views = await re.list_views()
        if views["Views"]:
            view_arn = views["Views"][0]

            paginator = re.get_paginator("search")
            async for page in paginator.paginate(
                ViewArn=view_arn,
                QueryString="arn",
                MaxResults=1000,
            ):
                for resource in page.get("Resources", []):
                    yield resource


# @app.resource(name="eks", columns=EKSCluster)
# async def eks(ctx: SourceContext):
#     """DLT resource, fetches EKS clusters via ListClusters/DescribeCluster.

#     Yields:
#         (EKSCluster): EKS cluster records enriched with account and region.
#     """

#     @dlt.defer
#     async def _get_cluster(cluster_name):
#         async with ctx.session.client("eks", region_name=ctx.region_name) as eks_client:
#             cluster = (await eks_client.describe_cluster(name=cluster_name))["cluster"]
#             cluster["accountId"] = cluster["arn"].split(":")[4]
#             cluster["region"] = cluster["arn"].split(":")[3]
#             return cluster

#     async with ctx.session.client("eks", region_name=ctx.region_name) as eks_client:
#         paginator = eks_client.get_paginator("list_clusters")
#         async for page in paginator.paginate():
#             for cluster_name in page.get("clusters", []):
#                 yield _get_cluster(cluster_name)


# @app.transformer(name="eks_cluster_access_entries", columns=EKSAccesssEntry)
# async def eks_cluster_access_entries(cluster: dict, ctx: SourceContext):
#     """DLT transformer, fetches EKS access entries for a cluster.

#     Args:
#         cluster (dict): EKS cluster record from the eks resource.
#     Yields:
#         (EKSAccesssEntry): Access entries and associated policies.
#     """
#     if cluster["accessConfig"]["authenticationMode"] == "CONFIG_MAP":
#         return

#     @dlt.defer
#     async def _describe_access_entry(cluster_data, principal):
#         async with ctx.session.client("eks", region_name=ctx.region_name) as eks_client:
#             detail = await eks_client.describe_access_entry(
#                 clusterName=cluster_data["name"],
#                 principalArn=principal,
#             )
#             associated = await eks_client.list_associated_access_policies(
#                 clusterName=cluster_data["name"],
#                 principalArn=principal,
#             )
#             return {
#                 **detail["accessEntry"],
#                 "accountId": cluster_data["accountId"],
#                 "region": cluster_data["region"],
#                 "policies": associated["associatedAccessPolicies"],
#             }

#     async with ctx.session.client("eks", region_name=ctx.region_name) as eks_client:
#         access_entries = await eks_client.list_access_entries(
#             clusterName=cluster["name"]
#         )
#         for principal in access_entries["accessEntries"]:
#             yield _describe_access_entry(cluster, principal)


# @app.transformer(name="eks_pod_identity_associations", columns=EKSPodIdentity)
# async def eks_pod_identity_associations(cluster: dict, ctx: SourceContext):
#     """DLT transformer, fetches EKS pod identity associations for a cluster.

#     Args:
#         cluster (dict): EKS cluster record from the eks resource.
#     Yields:
#         (EKSPodIdentity): Pod identity association records.
#     """

#     @dlt.defer
#     async def _describe_pod_assoc(cluster_data, assoc):
#         async with ctx.session.client("eks", region_name=ctx.region_name) as eks_client:
#             detail = await eks_client.describe_pod_identity_association(
#                 clusterName=cluster_data["name"],
#                 associationId=assoc["associationId"],
#             )
#             return detail["association"]

#     async with ctx.session.client("eks", region_name=ctx.region_name) as eks_client:
#         pod_associations = await eks_client.list_pod_identity_associations(
#             clusterName=cluster["name"]
#         )
#         for assoc in pod_associations["associations"]:
#             yield _describe_pod_assoc(cluster, assoc)


# @app.transformer(name="ec2_instances", columns=EC2Instance)
# async def ec2_instances(resource: dict, ctx: SourceContext):
#     """DLT transformer, expands EC2 instance records from Resource Explorer hits.

#     Args:
#         resource (dict): Resource Explorer record for an EC2 instance.
#     Yields:
#         (EC2Instance): EC2 instance details from DescribeInstances.
#     """
#     if resource["ResourceType"] == "ec2:instance":
#         async with ctx.session.client("ec2", region_name=ctx.region_name) as ec2:
#             instance_id = resource["Arn"].split("/")[-1]
#             instance_details = await ec2.describe_instances(InstanceIds=[instance_id])

#             for reservation in instance_details.get("Reservations", []):
#                 for instance in reservation.get("Instances", []):
#                     yield instance


@app.transformer(name="policy_attachments", columns=PolicyAttachment)
async def policy_attachments(policy: dict, ctx: SourceContext):
    """DLT transformer, fetches IAM entities attached to a policy.

    Args:
        policy (dict): Policy record from the policies resource.
    Yields:
        (PolicyAttachment): Policy attachment records for users, groups, and roles.
    """
    async with ctx.session.client("iam", endpoint_url=ctx.endpoint_url) as iam:
        arn = policy["Arn"]
        account = policy.get("AccountId") or ctx.account_id
        entities = await iam.list_entities_for_policy(PolicyArn=arn)

        policy_attachments_map = {
            "PolicyUsers": {
                "EntityId": "UserId",
                "EntityType": "User",
                "EntityName": "UserName",
            },
            "PolicyGroups": {
                "EntityId": "GroupId",
                "EntityType": "Group",
                "EntityName": "GroupName",
            },
            "PolicyRoles": {
                "EntityId": "RoleId",
                "EntityType": "Role",
                "EntityName": "RoleName",
            },
        }

        for target, fields in policy_attachments_map.items():
            for entity in entities.get(target, []):
                yield {
                    "PolicyArn": arn,
                    "EntityType": fields["EntityType"],
                    "EntityName": entity.get(fields["EntityName"]),
                    "EntityId": entity.get(fields["EntityId"]),
                    "EntityArn": entity.get("Arn"),
                    "AccountId": account,
                    "PolicyDocument": policy["PolicyDocument"],
                }


@app.source(name="aws")
def source(
    *,
    profile_name: str | None = None,
    region_name: str | None = None,
    endpoint_url: str | None = None,
):
    """DLT source, defines AWS collection resources and transformers.

    Args:
        profile_name (str | None): AWS profile name to use for credentials.
        region_name (str | None): AWS region name for service calls.
        endpoint_url (str | None): Optional endpoint URL override for AWS APIs.

    Returns:
        (tuple[resources, users, user_inline_policies, user_group_memberships, groups, group_inline_policies, roles, role_inline_policies, policies, policy_attachments, ec2_instances, eks, eks_cluster_access_entries, eks_pod_identity_associations]): A tuple of DLT resources/transformers registered for AWS.
    """
    session = aioboto3.session.Session(  # type: ignore
        profile_name=profile_name, region_name=region_name
    )

    sync_session = boto3.session.Session(  # type: ignore
        profile_name=profile_name, region_name=region_name
    )
    sts = sync_session.client("sts", endpoint_url=endpoint_url)
    account_id = sts.get_caller_identity()["Account"]

    ctx = SourceContext(
        account_id=account_id,
        session=session,
        endpoint_url=endpoint_url,
        region_name=region_name,
    )

    users_resource = users(ctx)
    accounts_resource = accounts(ctx)
    groups_resource = groups(ctx)
    roles_resource = roles(ctx)
    policies_resource = policies(ctx)
    generic_resource = resources(ctx)
    # eks_resource = eks(ctx)

    return (
        accounts_resource,
        generic_resource,
        # generic_resource | ec2_instances(ctx),
        users_resource,
        users_resource | user_inline_policies(ctx),
        users_resource | user_group_memberships(ctx),
        groups_resource,
        groups_resource | group_inline_policies(ctx),
        roles_resource,
        roles_resource | role_inline_policies(ctx),
        policies_resource,
        policies_resource | policy_attachments(ctx),
        # eks_resource,
        # eks_resource | eks_cluster_access_entries(ctx),
        # eks_resource | eks_pod_identity_associations(ctx),
    )
