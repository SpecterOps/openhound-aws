"""Preprocessing engine: runs the vendored awshound graph engine.

The preprocess phase loads the raw collected JSONL tables into the lookup
DuckDB, then this module:

1. Rebuilds the per-account service payloads (GAAD, S3, KMS, Lambda, SSM,
   EC2, EKS, CloudFormation, Organizations) in the exact shapes the
   awshound ``AccountDataStore`` ingests.
2. Feeds them into a fresh ``AccountDataStore`` and runs the awshound
   ``GraphBuilder`` — node parsers, the IAM policy-evaluation library, all
   edge processors, and meta-edge consolidation.
3. Writes the resulting nodes/edges back into the collection directory as
   the synthetic raw tables ``graph_nodes`` / ``graph_edges`` (consumed by
   convert) and mirrors them into the lookup DuckDB for inspection.

Node ids and edge endpoints are colon-encoded for BloodHound at write time;
everything inside the engine works on raw ARNs.
"""

from __future__ import annotations

import gzip
import json
import logging
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import duckdb

logger = logging.getLogger(__name__)

#: Source-kind label the awshound MemoryGraph appends to every node's kinds
#: on insert. The OpenHound egress carries ``metadata.source_kind`` instead,
#: so the label is stripped from the per-node kind lists at write time.
_ENGINE_SOURCE_KIND = "awshound"

GRAPH_NODES_TABLE = "graph_nodes"
GRAPH_EDGES_TABLE = "graph_edges"


@dataclass
class EngineSettings:
    """Paths handed from the preproc CLI invocation to the transformer.

    The OpenHound preproc transformer hook only receives a DuckDB
    connection; the surrounding ``@app.preproc`` function stashes the
    invocation paths here before the pipeline runs.
    """

    raw_dir: Path | None = None
    lookup_file: Path | None = None

    def configure(self, raw_dir: Path | str, lookup_file: Path | str) -> None:
        self.raw_dir = Path(raw_dir)
        self.lookup_file = Path(lookup_file)


settings = EngineSettings()


# --------------------------------------------------------------------------
# DuckDB row access
# --------------------------------------------------------------------------


def _table_exists(con: duckdb.DuckDBPyConnection, schema: str, table: str) -> bool:
    row = con.execute(
        """
        SELECT 1 FROM information_schema.tables
        WHERE table_schema = ? AND table_name = ?
        """,
        [schema, table],
    ).fetchone()
    return row is not None


def _rows(
    con: duckdb.DuckDBPyConnection, schema: str, table: str
) -> list[dict[str, Any]]:
    """Fetch all rows of a raw table as dicts with decoded JSON columns.

    Missing tables (service not collected / no data) yield an empty list.
    JSON-typed columns are parsed back into Python structures; everything
    else is passed through as DuckDB returned it.
    """
    if not _table_exists(con, schema, table):
        logger.info("engine: table %s.%s not collected, skipping", schema, table)
        return []

    described = con.execute(f'DESCRIBE "{schema}"."{table}"').fetchall()
    json_columns = {name for name, col_type, *_ in described if col_type == "JSON"}

    cursor = con.execute(f'SELECT * FROM "{schema}"."{table}"')
    column_names = [d[0] for d in cursor.description]

    rows: list[dict[str, Any]] = []
    for values in cursor.fetchall():
        row = dict(zip(column_names, values))
        for column in json_columns:
            value = row.get(column)
            if isinstance(value, str):
                row[column] = json.loads(value)
        rows.append(row)
    return rows


def _latest_per_key(rows: list[dict], key_fn) -> dict[Any, dict]:
    """Collapse duplicate rows (re-collections) keeping the newest load."""
    out: dict[Any, dict] = {}
    for row in sorted(rows, key=lambda r: str(r.get("_dlt_load_id", ""))):
        out[key_fn(row)] = row
    return out


# --------------------------------------------------------------------------
# Service payload rebuilders — DuckDB rows -> awshound collector shapes
# --------------------------------------------------------------------------


def _iam_payloads(con, schema) -> dict[str, dict]:
    payloads: dict[str, dict] = {}
    for account_id, row in _latest_per_key(
        _rows(con, schema, "gaad"), lambda r: r.get("account_id")
    ).items():
        if not account_id:
            continue
        payloads[account_id] = {
            "UserDetailList": row.get("user_detail_list") or [],
            "GroupDetailList": row.get("group_detail_list") or [],
            "RoleDetailList": row.get("role_detail_list") or [],
            "Policies": row.get("policies") or [],
        }
    return payloads


def _s3_payloads(con, schema) -> dict[str, dict]:
    buckets = _latest_per_key(
        _rows(con, schema, "s3_buckets"),
        lambda r: (r.get("account_id"), r.get("arn")),
    )

    def aux(table: str, value_column: str) -> dict[tuple, Any]:
        return {
            (r.get("account_id"), r.get("bucket_arn")): r.get(value_column)
            for r in _rows(con, schema, table)
        }

    policies = aux("s3_bucket_policies", "policy")
    acls = aux("s3_bucket_acls", "acl")
    pabs = aux("s3_bucket_public_access_blocks", "public_access_block_configuration")
    ownerships = aux("s3_bucket_ownership_controls", "ownership_controls")
    tags = aux("s3_bucket_tags", "tag_set")

    objects: dict[tuple, list] = {}
    for r in _rows(con, schema, "s3_objects"):
        obj = r.get("object") or {}
        objects.setdefault((r.get("account_id"), r.get("bucket_arn")), []).append(
            {
                "Key": obj.get("Key", ""),
                "Size": obj.get("Size", 0),
                "LastModified": str(obj.get("LastModified", "")),
                "StorageClass": obj.get("StorageClass", "STANDARD"),
                "ETag": obj.get("ETag", ""),
            }
        )

    account_pabs = {
        r.get("account_id"): r.get("public_access_block_configuration") or {}
        for r in _rows(con, schema, "s3_account_public_access_blocks")
    }

    payloads: dict[str, dict] = {}
    for (account_id, bucket_arn), row in buckets.items():
        if not account_id or not bucket_arn:
            continue
        bucket = row.get("bucket") or {}
        key = (account_id, bucket_arn)

        ownership = ownerships.get(key)
        if isinstance(ownership, dict):
            rules = ownership.get("Rules", [])
            ownership = rules[0].get("ObjectOwnership") if rules else None

        payloads.setdefault(
            account_id,
            {"AccountId": account_id, "Buckets": [], "AccountPublicAccessBlock": {}},
        )["Buckets"].append(
            {
                "Name": bucket.get("Name", ""),
                "Arn": bucket_arn,
                "CreationDate": str(bucket.get("CreationDate", "")),
                "Region": row.get("region") or "us-east-1",
                "BucketPolicy": policies.get(key),
                "Acl": acls.get(key),
                "PublicAccessBlock": pabs.get(key),
                "OwnershipControls": ownership,
                "Tags": tags.get(key) or [],
                "Objects": objects.get(key, []),
            }
        )

    for account_id, pab in account_pabs.items():
        if account_id in payloads:
            payloads[account_id]["AccountPublicAccessBlock"] = pab
        elif account_id:
            payloads[account_id] = {
                "AccountId": account_id,
                "Buckets": [],
                "AccountPublicAccessBlock": pab,
            }
    return payloads


def _kms_payloads(con, schema) -> dict[str, dict]:
    keys = _latest_per_key(
        _rows(con, schema, "kms_keys"),
        lambda r: (r.get("account_id"), r.get("arn")),
    )

    def aux_single(table: str, value_column: str) -> dict[tuple, Any]:
        return {
            (r.get("account_id"), r.get("key_arn")): r.get(value_column)
            for r in _rows(con, schema, table)
        }

    policy_responses = aux_single("kms_key_policies", "key_policy")
    rotation_responses = aux_single("kms_key_rotation_status", "key_rotation_status")

    grants: dict[tuple, list] = {}
    for r in _rows(con, schema, "kms_key_grants"):
        grant = r.get("grant") or {}
        grants.setdefault((r.get("account_id"), r.get("key_arn")), []).append(
            {
                "GrantId": grant.get("GrantId", ""),
                "GranteePrincipal": grant.get("GranteePrincipal", ""),
                "RetiringPrincipal": grant.get("RetiringPrincipal", ""),
                "Operations": grant.get("Operations", []),
                "Constraints": grant.get("Constraints", {}),
                "IssuingAccount": grant.get("IssuingAccount", ""),
                "CreationDate": str(grant.get("CreationDate", "")),
            }
        )

    key_tags: dict[tuple, list] = {}
    for r in _rows(con, schema, "kms_key_tags"):
        tag = r.get("tag") or {}
        key_tags.setdefault((r.get("account_id"), r.get("key_arn")), []).append(tag)

    payloads: dict[str, dict] = {}
    for (account_id, key_arn), row in keys.items():
        if not account_id or not key_arn:
            continue
        metadata = row.get("key_metadata") or {}
        key = (account_id, key_arn)

        key_data = {
            "KeyId": metadata.get("KeyId", ""),
            "Arn": metadata.get("Arn", key_arn),
            "Region": row.get("region") or "us-east-1",
            "KeyState": metadata.get("KeyState", ""),
            "KeyManager": metadata.get("KeyManager", ""),
            "KeySpec": metadata.get("KeySpec", ""),
            "KeyUsage": metadata.get("KeyUsage", ""),
            "Origin": metadata.get("Origin", ""),
            "Description": metadata.get("Description", ""),
            "CreationDate": str(metadata.get("CreationDate", "")),
            "Enabled": metadata.get("Enabled", False),
            "MultiRegion": metadata.get("MultiRegion", False),
            "Aliases": row.get("aliases") or [],
        }

        if key_data["KeyManager"] == "CUSTOMER":
            policy_response = policy_responses.get(key) or {}
            policy_str = (
                policy_response.get("Policy")
                if isinstance(policy_response, dict)
                else None
            )
            key_data["KeyPolicy"] = json.loads(policy_str) if policy_str else None
            key_data["Grants"] = grants.get(key, [])
            key_data["Tags"] = key_tags.get(key, [])
            rotation_response = rotation_responses.get(key) or {}
            key_data["KeyRotationEnabled"] = (
                rotation_response.get("KeyRotationEnabled")
                if isinstance(rotation_response, dict)
                else None
            )
        else:
            key_data["KeyPolicy"] = None
            key_data["Grants"] = []
            key_data["Tags"] = []
            key_data["KeyRotationEnabled"] = None

        payloads.setdefault(account_id, {"AccountId": account_id, "Keys": []})[
            "Keys"
        ].append(key_data)
    return payloads


def _lambda_payloads(con, schema) -> dict[str, dict]:
    functions = _latest_per_key(
        _rows(con, schema, "lambda_functions"),
        lambda r: (r.get("account_id"), r.get("function_arn")),
    )

    payloads: dict[str, dict] = {}
    for (account_id, function_arn), row in functions.items():
        if not account_id or not function_arn:
            continue
        func = dict(row.get("function") or {})
        func["Region"] = row.get("region") or "us-east-1"
        if "LastModified" in func:
            func["LastModified"] = str(func["LastModified"])

        # The collect transformer stores the get_policy / get_function_url_config
        # responses as row-level siblings of the function blob.
        func.pop("Policy", None)
        policy_response = row.get("policy")
        if isinstance(policy_response, dict) and policy_response.get("Policy"):
            func["Policy"] = policy_response["Policy"]

        func.pop("FunctionUrlConfig", None)
        url_config = row.get("function_url_config")
        if isinstance(url_config, dict):
            url_config = dict(url_config)
            url_config.pop("ResponseMetadata", None)
            func["FunctionUrlConfig"] = url_config

        payloads.setdefault(account_id, {"AccountId": account_id, "Functions": []})[
            "Functions"
        ].append(func)
    return payloads


def _ssm_payloads(con, schema) -> dict[str, dict]:
    payloads: dict[str, dict] = {}

    def entry(account_id: str) -> dict:
        return payloads.setdefault(
            account_id,
            {"AccountId": account_id, "Parameters": [], "ManagedInstances": []},
        )

    for r in _rows(con, schema, "ssm_parameters"):
        account_id = r.get("account_id")
        param = dict(r.get("parameter") or {})
        if not account_id or not param.get("Name"):
            continue
        param["Region"] = r.get("region") or "us-east-1"
        if "LastModifiedDate" in param:
            param["LastModifiedDate"] = str(param["LastModifiedDate"])
        entry(account_id)["Parameters"].append(param)

    for r in _rows(con, schema, "ssm_managed_instances"):
        account_id = r.get("account_id")
        info = r.get("instance_information") or {}
        if not account_id:
            continue
        entry(account_id)["ManagedInstances"].append(
            {
                "InstanceId": info.get("InstanceId", ""),
                "PlatformType": info.get("PlatformType", ""),
                "PingStatus": info.get("PingStatus", ""),
                "Region": r.get("region") or "us-east-1",
            }
        )
    return payloads


def _ec2_payloads(con, schema) -> dict[str, dict]:
    instances = _latest_per_key(
        _rows(con, schema, "ec2_instances"),
        lambda r: (r.get("account_id"), r.get("arn")),
    )

    payloads: dict[str, dict] = {}
    for (account_id, _arn), row in instances.items():
        if not account_id:
            continue
        instance = dict(row.get("instance") or {})
        instance["Region"] = row.get("region") or "us-east-1"
        payloads.setdefault(account_id, {"AccountId": account_id, "Instances": []})[
            "Instances"
        ].append(instance)
    return payloads


def _eks_payloads(con, schema) -> dict[str, dict]:
    payloads: dict[str, dict] = {}

    def entry(account_id: str) -> dict:
        return payloads.setdefault(
            account_id,
            {
                "AccountId": account_id,
                "Clusters": [],
                "NodeGroups": [],
                "AccessEntries": [],
                "PodIdentityAssociations": [],
            },
        )

    for row in _latest_per_key(
        _rows(con, schema, "eks"), lambda r: (r.get("account_id"), r.get("arn"))
    ).values():
        account_id = row.get("account_id")
        cluster = dict(row.get("cluster") or {})
        if not account_id or not cluster:
            continue
        cluster["Region"] = row.get("region") or "us-east-1"
        if "createdAt" in cluster:
            cluster["createdAt"] = str(cluster["createdAt"])
        entry(account_id)["Clusters"].append(cluster)

    for row in _latest_per_key(
        _rows(con, schema, "eks_node_groups"),
        lambda r: (r.get("account_id"), r.get("arn")),
    ).values():
        account_id = row.get("account_id")
        node_group = dict(row.get("node_group") or {})
        if not account_id or not node_group:
            continue
        node_group["Region"] = row.get("region") or "us-east-1"
        for date_field in ("createdAt", "modifiedAt"):
            if date_field in node_group:
                node_group[date_field] = str(node_group[date_field])
        entry(account_id)["NodeGroups"].append(node_group)

    for r in _rows(con, schema, "eks_cluster_access_entries"):
        account_id = r.get("account_id")
        access_entry = dict(r.get("access_entry") or {})
        if not account_id or not access_entry:
            continue
        for date_field in ("createdAt", "modifiedAt"):
            if date_field in access_entry:
                access_entry[date_field] = str(access_entry[date_field])
        access_entry["accessPolicies"] = r.get("access_policies") or []
        entry(account_id)["AccessEntries"].append(access_entry)

    for r in _rows(con, schema, "eks_pod_identity_associations"):
        account_id = r.get("account_id")
        association = dict(r.get("association") or {})
        if not account_id or not association:
            continue
        for date_field in ("createdAt", "modifiedAt"):
            if date_field in association:
                association[date_field] = str(association[date_field])
        entry(account_id)["PodIdentityAssociations"].append(association)
    return payloads


def _cloudformation_payloads(con, schema) -> dict[str, dict]:
    stacks = _latest_per_key(
        _rows(con, schema, "cloudformation_stacks"),
        lambda r: (r.get("account_id"), (r.get("stack") or {}).get("StackId")),
    )

    resources: dict[tuple, list] = {}
    for r in _rows(con, schema, "cloudformation_stack_resources"):
        resource = r.get("resource") or {}
        resources.setdefault((r.get("account_id"), r.get("stack_id")), []).append(
            {
                "LogicalResourceId": resource.get("LogicalResourceId", ""),
                "PhysicalResourceId": resource.get("PhysicalResourceId", ""),
                "ResourceType": resource.get("ResourceType", ""),
                "ResourceStatus": resource.get("ResourceStatus", ""),
            }
        )

    payloads: dict[str, dict] = {}
    for (account_id, stack_id), row in stacks.items():
        if not account_id or not stack_id:
            continue
        stack = dict(row.get("stack") or {})
        stack["Region"] = row.get("region") or "us-east-1"
        for date_field in ("CreationTime", "LastUpdatedTime", "DeletionTime"):
            if date_field in stack:
                stack[date_field] = str(stack[date_field])
        stack["Resources"] = resources.get((account_id, stack_id), [])

        payloads.setdefault(
            account_id,
            {"AccountId": account_id, "Region": "us-east-1", "Stacks": []},
        )["Stacks"].append(stack)
    return payloads


def _organizations_payloads(con, schema) -> list[dict]:
    payloads = []
    for row in _latest_per_key(
        _rows(con, schema, "organizations"),
        lambda r: (r.get("organization") or {}).get("Id"),
    ).values():
        organization = row.get("organization") or {}
        if not organization:
            continue
        payloads.append(
            {
                "Organization": organization,
                "SCPPolicies": row.get("scp_policies") or [],
                "RCPPolicies": row.get("rcp_policies") or [],
                "AccountOrgPaths": row.get("account_org_paths") or {},
            }
        )
    return payloads


# --------------------------------------------------------------------------
# Engine run
# --------------------------------------------------------------------------


def _write_jsonl_gz(directory: Path, name: str, items) -> int:
    """Write *items* (dicts) as one gzip-compressed JSONL file. Returns count."""
    if directory.exists():
        shutil.rmtree(directory)
    directory.mkdir(parents=True)
    count = 0
    with gzip.open(directory / name, "wt", encoding="utf-8") as fh:
        for item in items:
            fh.write(json.dumps(item, default=str))
            fh.write("\n")
            count += 1
    return count


def _mirror_graph_tables(con, schema: str, raw_dir: Path) -> None:
    """Mirror the synthetic graph tables into the lookup DuckDB."""
    for table in (GRAPH_NODES_TABLE, GRAPH_EDGES_TABLE):
        source_glob = str(raw_dir / table / "*.jsonl.gz")
        try:
            con.execute(
                f'CREATE OR REPLACE TABLE "{schema}"."{table}" AS '
                "SELECT * FROM read_json_auto(?, format='newline_delimited', "
                "union_by_name=true, maximum_object_size=104857600)",
                [source_glob],
            )
        except duckdb.Error as err:
            logger.warning("engine: could not mirror %s into DuckDB: %s", table, err)


def run_engine(con: duckdb.DuckDBPyConnection, schema: str = "aws") -> None:
    """Rebuild service payloads, run the awshound engine, write graph tables."""
    if settings.raw_dir is None:
        raise RuntimeError(
            "engine settings not configured: preprocess must be invoked through "
            "the openhound CLI (the @app.preproc hook sets the collection paths)"
        )
    raw_dir = settings.raw_dir

    from awshound.core.models.account_data import AccountDataStore
    from awshound.runtime.builder import GraphBuilder
    from awshound.runtime.id_encoding import encode_edge_dict, encode_node_dict

    iam = _iam_payloads(con, schema)
    if not iam:
        raise RuntimeError(
            f"engine: no IAM GAAD rows found in {schema}.gaad — "
            "run collect before preprocess"
        )

    s3 = _s3_payloads(con, schema)
    kms = _kms_payloads(con, schema)
    lambdas = _lambda_payloads(con, schema)
    ssm = _ssm_payloads(con, schema)
    ec2 = _ec2_payloads(con, schema)
    eks = _eks_payloads(con, schema)
    cloudformation = _cloudformation_payloads(con, schema)
    organizations = _organizations_payloads(con, schema)

    workdir = raw_dir / ".awshound"
    if workdir.exists():
        shutil.rmtree(workdir)
    workdir.mkdir(parents=True)

    store = AccountDataStore(db_path=workdir / "store.duckdb")
    try:
        for account_id, payload in iam.items():
            store.add(account_id, payload)
            logger.info(
                "engine: ingested IAM for %s (%d users, %d groups, %d roles, %d policies)",
                account_id,
                len(payload["UserDetailList"]),
                len(payload["GroupDetailList"]),
                len(payload["RoleDetailList"]),
                len(payload["Policies"]),
            )

        for account_id, payload in s3.items():
            store.add_s3_data(payload)
        for account_id, payload in kms.items():
            store.add_kms_data(payload)
        for account_id, payload in lambdas.items():
            store.add_lambda_data(payload)
        for account_id, payload in ssm.items():
            store.add_ssm_data(payload)
        for account_id, payload in ec2.items():
            store.add_ec2_data(payload)
        for account_id, payload in eks.items():
            store.add_eks_data(payload)
        for account_id, payload in cloudformation.items():
            store.add_cloudformation_data(payload)
        for payload in organizations:
            store.add_organization_data(payload)

        builder = GraphBuilder(store)
        builder.register_defaults()
        builder.build(workdir=workdir / "build")

        graph = builder._graph
        nodes = []
        for node in graph.nodes.values():
            node_dict = encode_node_dict(node.to_dict())
            node_dict["kinds"] = [
                k for k in node_dict.get("kinds", []) if k != _ENGINE_SOURCE_KIND
            ]
            # The OpenHound egress contract requires name / displayname /
            # environmentid on every node; the engine guarantees only `name`
            # on most kinds. Environment is the owning account's root node.
            properties = node_dict.setdefault("properties", {})
            name = properties.get("name") or node_dict["id"]
            properties["name"] = name
            properties.setdefault("displayname", name)
            account_id = properties.get("account_id")
            properties.setdefault(
                "environmentid",
                f"arn_aws_iam__{account_id}_root" if account_id else node_dict["id"],
            )
            nodes.append(node_dict)

        edges = []
        for edge in graph.edges.values():
            edge_dict = encode_edge_dict(edge.to_dict())
            edge_dict.setdefault("properties", {})
            edges.append(edge_dict)
    finally:
        close = getattr(store, "close", None)
        if callable(close):
            close()

    node_count = _write_jsonl_gz(raw_dir / GRAPH_NODES_TABLE, "engine.jsonl.gz", nodes)
    edge_count = _write_jsonl_gz(raw_dir / GRAPH_EDGES_TABLE, "engine.jsonl.gz", edges)
    logger.info(
        "engine: wrote %d nodes and %d edges to %s",
        node_count,
        edge_count,
        raw_dir,
    )

    _mirror_graph_tables(con, schema, raw_dir)
