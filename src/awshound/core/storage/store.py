"""DuckDB-backed store with ingest helpers for collected AWS data.

The store wraps a single :class:`duckdb.DuckDBPyConnection` and exposes one
``ingest_*`` method per service. Each method accepts the dict shape that the
existing collectors already produce (see :mod:`awshound.core.models.types`) and
denormalises it into the tables declared in :mod:`awshound.core.storage.schema`.

The store is intentionally additive in this PR — the legacy in-memory
:class:`~awshound.core.models.account_data.AccountDataStore` continues to function
unchanged. Subsequent refactor steps wire the query layer on top of the store.
"""

from __future__ import annotations

import json
from pathlib import Path
from types import TracebackType
from typing import Any, cast

import duckdb
import pandas as pd

# We import pandas eagerly for two reasons:
# 1. Bulk inserts go through ``DuckDBPyConnection.register`` with a
#    ``pandas.DataFrame``; DuckDB consumes the DataFrame's columnar
#    buffers directly, which is ~600× faster than per-value parameter
#    binding via ``executemany`` on real GAAD payloads.
# 2. DuckDB's parameter-binding fast path itself runs
#    ``PyImport_ImportModule("pandas")`` on every value bound, so any
#    fallback that still uses parameters benefits from pandas being
#    cached in ``sys.modules`` (O(1) dict hit instead of a failed-import
#    walk through the meta-path finders).
from awshound.core.models.types import (
    AuthDetailsData,
    CloudFormationData,
    EC2Data,
    EKSData,
    KMSData,
    LambdaData,
    OrganizationsData,
    S3Data,
    SSMData,
)
from awshound.core.storage._row_helpers import (
    _collect_attached,
    _collect_boundary,
    _collect_inline,
    _dump,
    _extract_account_id,
    _is_aws_managed,
)
from awshound.core.storage.schema import apply_schema


class Store:
    """DuckDB-backed container for collector output.

    Use :func:`open_store` to obtain an instance. The class supports the
    context-manager protocol; exiting the ``with`` block closes the
    underlying DuckDB connection.
    """

    def __init__(self, con: duckdb.DuckDBPyConnection, path: Path) -> None:
        """Wrap an open DuckDB connection; callers should prefer ``open_store``."""
        self._con = con
        self._path = path

    # -------------------------------------------------------------------------
    # Lifecycle
    # -------------------------------------------------------------------------

    @property
    def path(self) -> Path:
        """Filesystem path to the backing DuckDB file."""
        return self._path

    @property
    def connection(self) -> duckdb.DuckDBPyConnection:
        """Underlying DuckDB connection (escape hatch for ad-hoc queries)."""
        return self._con

    def close(self) -> None:
        """Close the underlying DuckDB connection. Idempotent."""
        try:
            self._con.close()
        except Exception:
            pass

    def __enter__(self) -> Store:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    # -------------------------------------------------------------------------
    # Internal helpers
    # -------------------------------------------------------------------------

    def _mark_collected(self, account_id: str, service: str) -> None:
        """Stamp ``collection_status`` for an (account, service) pair."""
        self._con.execute(
            "INSERT OR REPLACE INTO collection_status(account_id, service, completed_at) "
            "VALUES (?, ?, current_timestamp)",
            [account_id, service],
        )

    # -------------------------------------------------------------------------
    # IAM
    # -------------------------------------------------------------------------

    def ingest_iam(self, account_id: str | None, gaad_data: AuthDetailsData) -> str:
        """Ingest GAAD data for an account.

        If *account_id* is ``None`` it is inferred from the data's ARNs.
        Returns the account ID that was used.

        Implementation note: each table receives a single ``_bulk_upsert``
        per call. The helper hands DuckDB a ``pandas.DataFrame`` and
        appends it, avoiding the per-value parameter-binding cost that
        makes ``executemany`` unusable on multi-thousand-row GAADs.
        """
        if account_id is None:
            account_id = _extract_account_id(gaad_data)

        users = cast(list[dict[str, Any]], gaad_data.get("UserDetailList", []))
        groups = cast(list[dict[str, Any]], gaad_data.get("GroupDetailList", []))
        roles = cast(list[dict[str, Any]], gaad_data.get("RoleDetailList", []))
        policies = cast(list[dict[str, Any]], gaad_data.get("Policies", []))

        group_name_to_arn: dict[str, str] = {
            (g.get("GroupName") or ""): (g.get("Arn") or "")
            for g in groups
            if g.get("GroupName") and g.get("Arn")
        }

        principal_rows: list[list[Any]] = []
        group_member_rows: list[list[Any]] = []
        boundary_rows: list[list[Any]] = []
        inline_rows: list[list[Any]] = []
        attached_rows: list[list[Any]] = []
        role_trust_rows: list[list[Any]] = []
        instance_profile_rows: list[list[Any]] = []
        policy_rows: list[list[Any]] = []

        for user in users:
            arn = user.get("Arn") or ""
            if not arn:
                continue
            principal_rows.append([arn, account_id, "user", user.get("UserName"), _dump(user)])
            for group_name in user.get("GroupList", []):
                group_arn = group_name_to_arn.get(str(group_name))
                if group_arn:
                    group_member_rows.append([arn, group_arn])
            _collect_boundary(user, arn, boundary_rows)
            _collect_inline(arn, user.get("UserPolicyList", []), inline_rows)
            _collect_attached(arn, user.get("AttachedManagedPolicies", []), attached_rows)

        for group in groups:
            arn = group.get("Arn") or ""
            if not arn:
                continue
            principal_rows.append([arn, account_id, "group", group.get("GroupName"), _dump(group)])
            _collect_inline(arn, group.get("GroupPolicyList", []), inline_rows)
            _collect_attached(arn, group.get("AttachedManagedPolicies", []), attached_rows)

        for role in roles:
            arn = role.get("Arn") or ""
            if not arn:
                continue
            principal_rows.append([arn, account_id, "role", role.get("RoleName"), _dump(role)])
            trust = role.get("AssumeRolePolicyDocument")
            if trust is not None:
                role_trust_rows.append([arn, _dump(trust)])
            _collect_boundary(role, arn, boundary_rows)
            _collect_inline(arn, role.get("RolePolicyList", []), inline_rows)
            _collect_attached(arn, role.get("AttachedManagedPolicies", []), attached_rows)
            for profile in role.get("InstanceProfileList", []):
                profile_arn = profile.get("Arn") or ""
                if profile_arn:
                    instance_profile_rows.append([
                        profile_arn,
                        account_id,
                        arn,
                        profile.get("InstanceProfileName"),
                        _dump(profile),
                    ])

        for policy in policies:
            arn = policy.get("Arn") or ""
            if not arn:
                continue
            is_aws = _is_aws_managed(arn)
            policy_rows.append([
                arn,
                None if is_aws else account_id,
                policy.get("PolicyName"),
                is_aws,
                policy.get("DefaultVersionId"),
                _dump(policy),
            ])

        self._bulk_upsert(
            "principal",
            ["arn", "account_id", "entity_type", "name", "blob"],
            principal_rows,
            key="arn",
        )
        self._bulk_upsert(
            "principal_group",
            ["user_arn", "group_arn"],
            group_member_rows,
            key=("user_arn", "group_arn"),
        )
        self._bulk_upsert(
            "permissions_boundary",
            ["principal_arn", "policy_arn"],
            boundary_rows,
            key="principal_arn",
        )
        self._bulk_upsert(
            "inline_policy",
            ["principal_arn", "name", "blob"],
            inline_rows,
            key=("principal_arn", "name"),
        )
        self._bulk_upsert(
            "principal_managed_policy",
            ["principal_arn", "policy_arn"],
            attached_rows,
            key=("principal_arn", "policy_arn"),
        )
        self._bulk_upsert("role_trust", ["role_arn", "blob"], role_trust_rows, key="role_arn")
        self._bulk_upsert(
            "instance_profile",
            ["arn", "account_id", "role_arn", "name", "blob"],
            instance_profile_rows,
            key="arn",
        )
        # AWS-managed policies live under account_id=NULL and are shared
        # across customer accounts; the per-account wipe doesn't touch them,
        # so re-ingest would conflict on ARN. Upsert keeps both customer and
        # AWS-managed rows correct.
        self._bulk_upsert(
            "policy",
            ["arn", "account_id", "name", "is_aws_managed", "default_version_id", "blob"],
            policy_rows,
            key="arn",
        )

        self._mark_collected(account_id, "iam")
        return account_id

    def _bulk_upsert(
        self,
        table: str,
        columns: list[str],
        rows: list[list[Any]],
        *,
        key: str | tuple[str, ...],
    ) -> None:
        """Insert *rows* into *table*, replacing any existing rows with the
        same primary key.

        Rows are wrapped in a ``pandas.DataFrame`` (columnar buffers) and
        appended via ``con.append``, which is ~600× faster than per-value
        ``executemany`` on realistic payloads and preserves DataFrame row
        order on read-back. Pre-existing rows under the same *key* are
        deleted first so re-ingesting the same data is idempotent.

        *columns* must list the target columns in the order each row's
        values appear. *key* is either the single-column PK name or a tuple
        of column names for a compound PK. No-op when *rows* is empty.
        """
        if not rows:
            return
        df = pd.DataFrame(rows, columns=columns)
        key_cols = [key] if isinstance(key, str) else list(key)
        # Intra-batch dedupe: last row wins, matching INSERT OR REPLACE semantics.
        # Collectors can legitimately surface the same PK twice (e.g. a CloudFormation
        # resource appearing in nested stack listings); without this, con.append
        # raises a PK constraint error on the duplicate.
        df = df.drop_duplicates(subset=key_cols, keep="last").reset_index(drop=True)
        if isinstance(key, str):
            self._con.execute(
                f"DELETE FROM {table} WHERE {key} = ANY(?)",
                [df[key].tolist()],
            )
        else:
            self._con.register("__bulk_keys", df[key_cols])
            try:
                conds = " AND ".join(f"{table}.{c} = __bulk_keys.{c}" for c in key_cols)
                self._con.execute(f"DELETE FROM {table} USING __bulk_keys WHERE {conds}")
            finally:
                self._con.unregister("__bulk_keys")
        self._con.append(table, df)

    # -------------------------------------------------------------------------
    # Organizations
    # -------------------------------------------------------------------------

    def ingest_organizations(self, org_data: OrganizationsData) -> str | None:
        """Ingest AWS Organizations data (org + SCPs + RCPs).

        Returns the organization ID (or ``None`` if not present).
        """
        organization = cast(dict[str, Any], org_data.get("Organization") or {})
        org_id = organization.get("Id")
        if org_id:
            self._con.execute(
                "INSERT OR REPLACE INTO organization(id, blob) VALUES (?, ?)",
                [org_id, _dump(organization)],
            )

        scp_policies = cast(list[dict[str, Any]], org_data.get("SCPPolicies", []))
        rcp_policies = cast(list[dict[str, Any]], org_data.get("RCPPolicies", []))

        # Discover account IDs from policy attachments (no other authoritative list here).
        account_ids: set[str] = set()
        for policy in scp_policies + rcp_policies:
            for aid in policy.get("AccountIds", []):
                if aid:
                    account_ids.add(str(aid))
        self._bulk_upsert(
            "account",
            ["id", "org_id", "blob"],
            [[aid, org_id, None] for aid in account_ids],
            key="id",
        )

        self._ingest_org_policies(scp_policies, kind="scp")
        self._ingest_org_policies(rcp_policies, kind="rcp")

        # collection_status uses 'organizations' service tag keyed off the org_id
        # (no per-account principal data here yet — that comes from IAM).
        if org_id:
            self._mark_collected(str(org_id), "organizations")
        return str(org_id) if org_id else None

    def _ingest_org_policies(
        self,
        policies: list[dict[str, Any]],
        *,
        kind: str,
    ) -> None:
        if kind == "scp":
            policy_table = "scp_policy"
            attachment_table = "scp_attachment"
            attachment_col = "scp_arn"
        elif kind == "rcp":
            policy_table = "rcp_policy"
            attachment_table = "rcp_attachment"
            attachment_col = "rcp_arn"
        else:
            raise ValueError(f"Unknown org-policy kind: {kind}")

        policy_rows: list[list[Any]] = []
        attachment_rows: list[list[Any]] = []
        for policy in policies:
            arn = policy.get("Arn") or ""
            if not arn:
                continue
            content = policy.get("Content")
            policy_rows.append([
                arn,
                policy.get("Name"),
                bool(policy.get("AwsManaged", False)),
                content if isinstance(content, str) else _dump(content),
                _dump(policy),
            ])
            for aid in policy.get("AccountIds", []):
                if aid:
                    attachment_rows.append([str(aid), arn])

        self._bulk_upsert(
            policy_table,
            ["arn", "name", "aws_managed", "content", "blob"],
            policy_rows,
            key="arn",
        )
        self._bulk_upsert(
            attachment_table,
            ["account_id", attachment_col],
            attachment_rows,
            key=("account_id", attachment_col),
        )

    # -------------------------------------------------------------------------
    # EC2
    # -------------------------------------------------------------------------

    def ingest_ec2(self, ec2_data: EC2Data) -> str:
        """Ingest EC2 instance data for one account."""
        account_id = ec2_data.get("AccountId") or ""
        if not account_id:
            raise ValueError("EC2 data missing required 'AccountId' field")

        instance_rows: list[list[Any]] = []
        volume_rows: list[list[Any]] = []
        for instance in ec2_data.get("Instances", []):
            instance_id = instance.get("InstanceId") or ""
            if not instance_id:
                continue
            region = instance.get("Region") or "us-east-1"
            arn = f"arn:aws:ec2:{region}:{account_id}:instance/{instance_id}"
            instance_rows.append([arn, account_id, instance_id, region, _dump(instance)])
            for bdm in instance.get("BlockDeviceMappings", []):
                ebs = bdm.get("Ebs") or {}
                volume_id = ebs.get("VolumeId") if isinstance(ebs, dict) else None
                if not volume_id:
                    continue
                volume_arn = f"arn:aws:ec2:{region}:{account_id}:volume/{volume_id}"
                volume_rows.append([arn, volume_arn])

        self._bulk_upsert(
            "ec2_instance",
            ["arn", "account_id", "instance_id", "region", "blob"],
            instance_rows,
            key="arn",
        )
        self._bulk_upsert(
            "ec2_instance_volume",
            ["instance_arn", "volume_arn"],
            volume_rows,
            key=("instance_arn", "volume_arn"),
        )

        self._mark_collected(account_id, "ec2")
        return account_id

    # -------------------------------------------------------------------------
    # S3
    # -------------------------------------------------------------------------

    def ingest_s3(self, s3_data: S3Data) -> str:
        """Ingest S3 bucket data (plus objects and account-level BPA)."""
        account_id = s3_data.get("AccountId") or ""
        if not account_id:
            raise ValueError("S3 data missing required 'AccountId' field")

        bucket_rows: list[list[Any]] = []
        object_rows: list[list[Any]] = []
        for bucket in s3_data.get("Buckets", []):
            arn = bucket.get("Arn") or ""
            name = bucket.get("Name") or ""
            if not arn or not name:
                continue
            bucket_rows.append([
                arn,
                account_id,
                name,
                bucket.get("Region"),
                str(bucket["CreationDate"]) if bucket.get("CreationDate") is not None else None,
                _dump(bucket.get("BucketPolicy")),
                _dump(bucket.get("Acl")),
                _dump(bucket.get("PublicAccessBlock")),
                _dump(bucket.get("OwnershipControls")),
                _dump(bucket.get("Tags")),
            ])
            for obj in bucket.get("Objects", []):
                key = obj.get("Key") or ""
                if key:
                    object_rows.append([arn, key, _dump(obj)])

        self._bulk_upsert(
            "s3_bucket",
            [
                "arn", "account_id", "name", "region", "creation_date",
                "policy_blob", "acl_blob", "bpa_blob", "ownership_blob", "tags_blob",
            ],
            bucket_rows,
            key="arn",
        )
        self._bulk_upsert(
            "s3_object", ["bucket_arn", "key", "blob"], object_rows, key=("bucket_arn", "key")
        )

        bpa = s3_data.get("AccountPublicAccessBlock")
        if bpa is not None:
            self._con.execute(
                "INSERT OR REPLACE INTO account_public_access_block(account_id, bpa_blob) VALUES (?, ?)",
                [account_id, _dump(bpa)],
            )

        self._mark_collected(account_id, "s3")
        return account_id

    # -------------------------------------------------------------------------
    # KMS
    # -------------------------------------------------------------------------

    def ingest_kms(self, kms_data: KMSData) -> str:
        """Ingest KMS keys for one account."""
        account_id = kms_data.get("AccountId") or ""
        if not account_id:
            raise ValueError("KMS data missing required 'AccountId' field")

        key_rows: list[list[Any]] = []
        for key in kms_data.get("Keys", []):
            arn = key.get("Arn") or ""
            if not arn:
                continue
            key_rows.append([
                arn,
                account_id,
                key.get("KeyId"),
                _dump(key),
                _dump(key.get("KeyPolicy")),
            ])
        self._bulk_upsert(
            "kms_key",
            ["arn", "account_id", "key_id", "blob", "policy_blob"],
            key_rows,
            key="arn",
        )

        self._mark_collected(account_id, "kms")
        return account_id

    # -------------------------------------------------------------------------
    # SSM
    # -------------------------------------------------------------------------

    def ingest_ssm(self, ssm_data: SSMData) -> str:
        """Ingest SSM parameters and managed instances for one account."""
        account_id = ssm_data.get("AccountId") or ""
        if not account_id:
            raise ValueError("SSM data missing required 'AccountId' field")

        parameter_rows = [
            [arn, account_id, param.get("Name"), _dump(param)]
            for param in ssm_data.get("Parameters", [])
            if (arn := param.get("ARN") or "")
        ]
        managed_instance_rows = [
            [account_id, instance_id, _dump(instance)]
            for instance in ssm_data.get("ManagedInstances", [])
            if (instance_id := instance.get("InstanceId") or "")
        ]

        self._bulk_upsert(
            "ssm_parameter",
            ["arn", "account_id", "name", "blob"],
            parameter_rows,
            key="arn",
        )
        self._bulk_upsert(
            "ssm_managed_instance",
            ["account_id", "instance_id", "blob"],
            managed_instance_rows,
            key=("account_id", "instance_id"),
        )

        self._mark_collected(account_id, "ssm")
        return account_id

    # -------------------------------------------------------------------------
    # Lambda
    # -------------------------------------------------------------------------

    def ingest_lambda(self, lambda_data: LambdaData) -> str:
        """Ingest Lambda functions for one account."""
        account_id = lambda_data.get("AccountId") or ""
        if not account_id:
            raise ValueError("Lambda data missing required 'AccountId' field")

        function_rows: list[list[Any]] = []
        for func in lambda_data.get("Functions", []):
            arn = func.get("FunctionArn") or ""
            if not arn:
                continue
            policy = func.get("Policy")
            if isinstance(policy, str):
                try:
                    policy = json.loads(policy)
                except (json.JSONDecodeError, TypeError):
                    policy = None
            function_rows.append([
                arn,
                account_id,
                func.get("FunctionName"),
                _dump(func),
                _dump(policy),
                _dump(func.get("FunctionUrlConfig")),
            ])
        self._bulk_upsert(
            "lambda_function",
            ["arn", "account_id", "name", "blob", "resource_policy_blob", "url_config_blob"],
            function_rows,
            key="arn",
        )

        self._mark_collected(account_id, "lambda")
        return account_id

    # -------------------------------------------------------------------------
    # CloudFormation
    # -------------------------------------------------------------------------

    def ingest_cloudformation(self, cf_data: CloudFormationData) -> str:
        """Ingest CloudFormation stacks (and stack resources) for one account."""
        account_id = cf_data.get("AccountId") or ""
        if not account_id:
            raise ValueError("CloudFormation data missing required 'AccountId' field")
        region = cf_data.get("Region")

        stack_rows: list[list[Any]] = []
        resource_rows: list[list[Any]] = []
        for stack in cf_data.get("Stacks", []):
            arn = stack.get("StackId") or ""
            if not arn:
                continue
            stack_rows.append([arn, account_id, region, stack.get("StackName"), _dump(stack)])
            for resource in stack.get("Resources", []):
                physical_id = resource.get("PhysicalResourceId") or ""
                if not physical_id:
                    continue
                resource_rows.append([
                    arn,
                    physical_id,
                    resource.get("LogicalResourceId"),
                    resource.get("ResourceType"),
                    _dump(resource),
                ])

        self._bulk_upsert(
            "cloudformation_stack",
            ["arn", "account_id", "region", "name", "blob"],
            stack_rows,
            key="arn",
        )
        self._bulk_upsert(
            "cloudformation_resource",
            ["stack_arn", "physical_id", "logical_id", "resource_type", "blob"],
            resource_rows,
            key=("stack_arn", "physical_id"),
        )

        self._mark_collected(account_id, "cloudformation")
        return account_id

    # -------------------------------------------------------------------------
    # EKS
    # -------------------------------------------------------------------------

    def ingest_eks(self, eks_data: EKSData) -> str:
        """Ingest EKS clusters, node groups, access entries and pod identities."""
        account_id = eks_data.get("AccountId") or ""
        if not account_id:
            raise ValueError("EKS data missing required 'AccountId' field")

        # Track cluster name -> ARN so node groups / pod identity associations
        # (which reference cluster by name) can be denormalised to ARN.
        cluster_name_to_arn: dict[str, str] = {}
        cluster_rows: list[list[Any]] = []
        for cluster in eks_data.get("Clusters", []):
            arn = cluster.get("arn") or ""
            name = cluster.get("name") or ""
            if not arn or not name:
                continue
            cluster_name_to_arn[name] = arn
            oidc_issuer = ((cluster.get("identity") or {}).get("oidc") or {}).get("issuer", "")
            cluster_rows.append([arn, account_id, name, oidc_issuer or None, _dump(cluster)])

        node_group_rows: list[list[Any]] = []
        for ng in eks_data.get("NodeGroups", []):
            ng_arn = ng.get("nodegroupArn") or ""
            if not ng_arn:
                continue
            cluster_name = ng.get("clusterName") or ""
            cluster_arn = cluster_name_to_arn.get(cluster_name) if cluster_name else None
            node_group_rows.append([
                ng_arn,
                cluster_arn,
                ng.get("nodeRole") or None,
                cluster_name,
                ng.get("nodegroupName"),
                _dump(ng),
            ])

        access_entry_rows: list[list[Any]] = []
        for entry in eks_data.get("AccessEntries", []):
            cluster_name = entry.get("clusterName") or ""
            principal_arn = entry.get("principalArn") or ""
            if not cluster_name or not principal_arn:
                continue
            cluster_arn = cluster_name_to_arn.get(cluster_name)
            if not cluster_arn:
                continue
            access_entry_rows.append([cluster_arn, principal_arn, _dump(entry)])

        pod_identity_rows: list[list[Any]] = []
        for assoc in eks_data.get("PodIdentityAssociations", []):
            cluster_name = assoc.get("clusterName") or ""
            role_arn = assoc.get("roleArn") or ""
            if not cluster_name or not role_arn:
                continue
            cluster_arn = cluster_name_to_arn.get(cluster_name)
            if not cluster_arn:
                continue
            pod_identity_rows.append([
                cluster_arn,
                role_arn,
                assoc.get("namespace") or "",
                assoc.get("serviceAccount") or "",
                _dump(assoc),
            ])

        self._bulk_upsert(
            "eks_cluster",
            ["arn", "account_id", "name", "oidc_issuer", "blob"],
            cluster_rows,
            key="arn",
        )
        self._bulk_upsert(
            "eks_node_group",
            ["arn", "cluster_arn", "role_arn", "cluster_name", "name", "blob"],
            node_group_rows,
            key="arn",
        )
        self._bulk_upsert(
            "eks_access_entry",
            ["cluster_arn", "principal_arn", "blob"],
            access_entry_rows,
            key=("cluster_arn", "principal_arn"),
        )
        self._bulk_upsert(
            "eks_pod_identity_association",
            ["cluster_arn", "role_arn", "namespace", "service_account", "blob"],
            pod_identity_rows,
            key=("cluster_arn", "role_arn", "namespace", "service_account"),
        )

        self._mark_collected(account_id, "eks")
        return account_id


def open_store(path: str | Path, *, read_only: bool = False) -> Store:
    """Open (or create) a DuckDB-backed :class:`Store` at *path*.

    With ``read_only=False`` (default): parent directories are created as
    needed and the schema is applied so the returned store is immediately
    usable for ingest.

    With ``read_only=True``: opens an existing DuckDB file in read-only
    mode. The schema is *not* re-applied (DDL would fail on a read-only
    connection, and the schema is already present from the prior writer).
    This is the worker-process path — multiple read-only connections to
    the same file from different processes are supported by DuckDB.
    """
    target = Path(path)
    if not read_only and str(target) != ":memory:":
        target.parent.mkdir(parents=True, exist_ok=True)
    con = duckdb.connect(str(target), read_only=read_only)
    if not read_only:
        apply_schema(con)
    return Store(con, target)
