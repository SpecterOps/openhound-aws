"""Bounded production permission consumers and the graph-file handoff."""

from collections.abc import Iterator

import pytest

from openhound_aws.permissions import dispatcher
from openhound_aws.permissions.types import AccountPermissionRows

ACCOUNT = "123456789012"


def row(user: int, target: int, action: str, resource_type: str) -> tuple:
    return (
        f"arn:aws:iam::{ACCOUNT}:user/u{user:05d}",
        ACCOUNT,
        action,
        f"arn:aws:{resource_type.split(':')[0]}:us-east-1:{ACCOUNT}:resource/r{target:05d}",
        ACCOUNT,
        resource_type,
        False,
        "[]",
    )


@pytest.mark.parametrize(
    "family,action,kind",
    [
        ("role", "sts:AssumeRole", "iam:role"),
        ("lambda", "lambda:InvokeFunction", "lambda:function"),
        ("kms", "kms:Decrypt", "kms:key"),
        ("ec2", "ssm:SendCommand", "ec2:instance"),
        ("ssm", "ssm:GetParameter", "ssm:parameter"),
    ],
)
def test_projection_releases_each_endpoint(
    family: str, action: str, kind: str, monkeypatch
) -> None:
    consumed = 0
    decoded = 0
    from openhound_aws.permissions.types import EvaluatedPermission

    decode = EvaluatedPermission.from_finalized_lookup_row

    def counted(value):
        nonlocal decoded
        decoded += 1
        return decode(value)

    monkeypatch.setattr(EvaluatedPermission, "from_finalized_lookup_row", counted)

    def rows() -> Iterator[tuple]:
        nonlocal consumed
        for target in range(3):
            for user in range(5000):
                consumed += 1
                yield row(user, target, action, kind)

    class Lookup:
        def iter_kms_evaluation_contexts_for_account(self, account):
            for target in range(3):
                yield row(0, target, action, kind)[3], None, "CUSTOMER", "[]", "Enabled"

        def iter_resource_permission_contexts_for_account(self, account, **kwargs):
            for target in range(3):
                yield (
                    row(0, target, action, kind)[3],
                    kind,
                    "us-east-1",
                    '{"Type":"String"}',
                    True,
                )

    context = dispatcher.AccountProjectionContext(ACCOUNT, Lookup())
    context.kms_context = dispatcher.AccountKMSContext({}, {})
    handler = getattr(dispatcher, f"account_{family}_permission_edges")
    edges = handler(context, rows())
    first = next(edges)
    assert (decoded if family == "kms" else consumed) <= 2, (
        "projection retained more than one principal/target"
    )
    assert first.start.value.endswith("u00000")
    assert 1 + sum(1 for _ in edges) == 15000


def test_account_dispatch_preserves_shared_replayable_results(monkeypatch) -> None:
    shared = AccountPermissionRows(*(() for _ in range(9)))

    class Lookup:
        def account_permission_rows(self, account):
            return shared

    seen = []
    for projection, route in dispatcher.PROJECTION_ROUTES.items():

        def handler(context, rows, field=route.row_field):
            assert rows is getattr(shared, field)
            seen.append(field)
            yield from ()

        monkeypatch.setitem(
            dispatcher.PROJECTION_ROUTES,
            projection,
            dispatcher.ProjectionRoute(route.row_field, handler),
        )
    assert list(dispatcher.account_permission_edges(ACCOUNT, Lookup())) == []
    assert len(seen) == len(dispatcher.PROJECTION_ROUTES)


def test_resource_tag_cache_evicts_old_objects(monkeypatch) -> None:
    import duckdb

    from openhound_aws.lookup import AWSLookup

    with duckdb.connect() as con:
        lookup = AWSLookup(con)
        reads = 0

        def read(*args):
            nonlocal reads
            reads += 1
            return "[]"

        monkeypatch.setattr(lookup, "_find_single_object", read)
        assert lookup.resource_condition_tags("old") == "[]"
        for index in range(5000):
            lookup.resource_condition_tags(str(index))
        assert lookup.resource_condition_tags("old") == "[]"
        assert reads == 5002


def test_graph_file_handoff_bounds_nested_edge_batches(tmp_path, monkeypatch) -> None:
    import gzip
    import json

    from openhound.core.asset import BaseAsset
    from openhound.core.convert import Converter
    from openhound.core.progress import Progress
    from openhound.sources.opengraph.source import GraphResource, opengraph

    from openhound_aws import runtime
    from openhound_aws.graph import Edge, EdgePath

    class Asset(BaseAsset):
        @property
        def as_node(self):
            return None

        @property
        def edges(self):
            for index in range(2001):
                yield Edge(
                    "AWS_Test",
                    EdgePath(value=str(index), match_by="id"),
                    EdgePath(value="target", match_by="id"),
                )

    monkeypatch.setenv("DLT_DATA_DIR", str(tmp_path / "dlt"))
    monkeypatch.setattr(
        "openhound_aws.preproc_compat._available_resources", lambda: (4_000_000_000, 2)
    )
    configure = getattr(runtime, "configure_conversion_memory", lambda: None)
    configure()
    folder = tmp_path / "input" / "assets"
    folder.mkdir(parents=True)
    with gzip.open(folder / "data.jsonl.gz", "wt") as stream:
        stream.write("{}\n")
    converter = Converter(
        "memory_smoke",
        tmp_path / "input",
        None,
        tmp_path / "output",
        progress=Progress.log,
    )
    converter.output_path.mkdir()
    converter.pipeline.run(
        opengraph(
            [GraphResource("assets", Asset)], str(tmp_path / "input"), lookup=None
        )
    )
    emitted = []
    for path in converter.output_path.glob("*.json"):
        content = json.loads(path.read_text())["graph"]["edges"]
        assert len(content) <= 1000
        emitted.extend(edge["start"]["value"] for edge in content)
    assert sorted(emitted, key=int) == [str(i) for i in range(2001)]


@pytest.mark.memory_pressure
def test_kms_metadata_spills_instead_of_retaining_alias_inventory() -> None:
    import json
    import tracemalloc

    peaks = []
    for keys in (500, 1000):

        class Lookup:
            def __init__(self, count):
                self.count = count

            def iter_kms_evaluation_contexts_for_account(self, account):
                for key in range(self.count):
                    arn = f"arn:aws:kms:us-east-1:{ACCOUNT}:key/{key}"
                    aliases = json.dumps(
                        [{"AliasName": f"alias/{key}-{j}"} for j in range(50)]
                    )
                    yield arn, str(key), "CUSTOMER", aliases, "Enabled"

        tracemalloc.start()
        try:
            context = dispatcher.build_account_kms_context(ACCOUNT, Lookup(keys), ())
            _, peak = tracemalloc.get_traced_memory()
            assert peak < 3 * 1024**2
            assert len(context.evaluators_by_arn) == keys
            assert len(context.evaluators_by_identifier) == keys * 51
            assert (
                context.evaluators_by_identifier[
                    f"arn:aws:kms:us-east-1:{ACCOUNT}:alias/{keys - 1}-49"
                ].key_manager
                == "CUSTOMER"
            )
            peaks.append(peak)
            del context
        finally:
            tracemalloc.stop()
    assert peaks[1] < peaks[0] * 1.6


def _conversion_child(
    root, family: str, users: int, targets: int, limit: str = "200MB"
) -> None:
    """Preprocess real files, then pressure the allowed-fact consumer boundary."""
    import json
    import resource
    import time

    import duckdb
    from test_preprocessing_memory import _run_child

    from openhound_aws import preproc_compat
    from openhound_aws.lookup import AWSLookup
    from openhound_aws.permissions.native_evaluation import (
        _account_rows,
        _AccountResultStore,
    )

    preproc_compat._available_resources = lambda: (4_000_000_000, 2)
    _run_child(root, 4, limit)
    if family == "s3_objects":
        from test_preprocessing_memory import _run_s3_direct_child

        _run_s3_direct_child(
            root / "direct", users, limit, objects=targets, statements=1
        )
        print(
            json.dumps(
                {
                    "family": family,
                    "users": users,
                    "targets": targets,
                    "edges": users * targets,
                    "peak_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                }
            ),
            flush=True,
        )
        return
    con = duckdb.connect(str(root / "lookup.duckdb"))
    lookup = AWSLookup(con)
    actions = {
        "principal": ("iam:PassRole", "iam:role", f"arn:aws:iam::{ACCOUNT}:role/r"),
        "eks": (
            "eks:CreateAccessEntry",
            "eks:cluster",
            f"arn:aws:eks:us-east-1:{ACCOUNT}:cluster/r",
        ),
        "role": ("sts:AssumeRole", "iam:role", f"arn:aws:iam::{ACCOUNT}:role/r"),
        "lambda": (
            "lambda:InvokeFunction",
            "lambda:function",
            f"arn:aws:lambda:us-east-1:{ACCOUNT}:function:r",
        ),
        "kms": ("kms:Decrypt", "kms:key", f"arn:aws:kms:us-east-1:{ACCOUNT}:key/r"),
        "ec2": (
            "ssm:SendCommand",
            "ec2:instance",
            f"arn:aws:ec2:us-east-1:{ACCOUNT}:instance/r",
        ),
        "ssm_secure": (
            "ssm:GetParameter",
            "ssm:parameter",
            f"arn:aws:ssm:us-east-1:{ACCOUNT}:parameter/r",
        ),
        "s3": ("s3:ListBucket", "s3:bucket", "arn:aws:s3:::bucket-r"),
        "ssm": (
            "ssm:GetParameter",
            "ssm:parameter",
            f"arn:aws:ssm:us-east-1:{ACCOUNT}:parameter/r",
        ),
        "standard": ("iam:DeleteGroup", "iam:group", f"arn:aws:iam::{ACCOUNT}:group/r"),
        "graph_output": (
            "iam:DeleteGroup",
            "iam:group",
            f"arn:aws:iam::{ACCOUNT}:group/r",
        ),
    }
    action, kind, prefix = actions[family]
    from openhound_aws.permissions.catalog import ACTION_TO_PROJECTION

    regions = [
        "us-east-1",
        "us-east-2",
        "us-west-1",
        "us-west-2",
        "ca-central-1",
        "ca-west-1",
        "eu-west-1",
        "eu-west-2",
        "eu-west-3",
        "eu-central-1",
        "eu-central-2",
        "eu-north-1",
        "eu-south-1",
        "eu-south-2",
        "ap-south-1",
        "ap-south-2",
        "ap-northeast-1",
        "ap-northeast-2",
        "ap-southeast-1",
        "ap-southeast-2",
    ]
    resource_sql = "? || lpad(r::VARCHAR,5,'0')"
    resource_args = [prefix]
    if family == "eks":
        # Generate regional ARNs before insertion: a whole-table UPDATE itself
        # creates an unrelated ten-million-row transaction in the fixture.
        resource_sql = "replace(? || lpad(r::VARCHAR,5,'0'), ':us-east-1:', ':' || list_extract(?, r // 100 + 1) || ':')"
        resource_args = [prefix, regions]
    store = _AccountResultStore(con)
    store.con.execute(
        f"""INSERT INTO {store.table}
        SELECT 'arn:aws:iam::' || ? || ':user/u' || lpad(u::VARCHAR,5,'0'), ?, ?,
               {resource_sql}, ?, ?, false, '[]',
               {resource_sql}, 'primary', ?, u * ? + r
        FROM range(?) users(u) CROSS JOIN range(?) resources(r)""",
        [
            ACCOUNT,
            ACCOUNT,
            action,
            *resource_args,
            ACCOUNT,
            kind,
            *resource_args,
            ACTION_TO_PROJECTION[action].value,
            targets,
            users,
            targets,
        ],
    )
    shared = _account_rows(ACCOUNT, store)
    # Preserve actual stored views through the real account dispatcher.
    lookup.account_permission_rows = lambda account: shared
    con.execute("DELETE FROM aws.conversion_resource_contexts")
    con.execute(
        f"""INSERT INTO aws.conversion_resource_contexts
        (resource_arn, resource_type, account_id, region, resource_context, state_flag)
        SELECT {resource_sql}, ?, ?, 'us-east-1',
               '{{"Type":"String"}}', true FROM range(?) t(r)""",
        [*resource_args, kind, ACCOUNT, targets],
    )
    if family == "kms":
        con.execute("DROP TABLE aws.kms_keys")
        con.execute(
            """CREATE TABLE aws.kms_keys AS SELECT ? AS account_id,
            json_object('Arn', ? || lpad(r::VARCHAR,5,'0'), 'KeyManager', 'CUSTOMER',
                        'KeyState','Enabled') AS key_metadata, '[]'::JSON AS aliases
            FROM range(?) t(r)""",
            [ACCOUNT, prefix, targets],
        )
    if family == "principal":
        store.con.execute(f"UPDATE {store.table} SET consumer='principal'")
        store.con.execute(
            f"""INSERT INTO {store.table}
            SELECT principal_arn,principal_account_id,'lambda:CreateFunction',
                   ?,output_account_id,'lambda:function',false,'[]',?,
                   'principal','standard',ordinal + ?
            FROM {store.table} WHERE output_arn = ?""",
            [
                f"arn:aws:lambda:us-east-1:{ACCOUNT}:function:*",
                f"arn:aws:lambda:us-east-1:{ACCOUNT}:function:*",
                users * targets,
                prefix + "00000",
            ],
        )
        con.execute("DELETE FROM aws.role_trusted_services")
        con.execute(
            """INSERT INTO aws.role_trusted_services (account_id,role_arn,trusted_service)
            SELECT ?, ? || lpad(r::VARCHAR,5,'0'), 'lambda.amazonaws.com' FROM range(?) t(r)""",
            [ACCOUNT, prefix, targets],
        )
    if family == "eks":
        store.con.execute(
            f"""INSERT INTO {store.table}
            SELECT principal_arn,principal_account_id,'eks:AssociateAccessPolicy',
                   output_arn,output_account_id,output_resource_type,false,'[]',evaluation_arn,
                   'primary',projection,ordinal + ? FROM {store.table}""",
            [users * targets],
        )
    if family == "s3":
        con.execute("DELETE FROM aws.conversion_s3_partitions")
        con.execute(
            """INSERT INTO aws.conversion_s3_partitions
            (account_id,bucket_arn,partition_id,object_ownership,ignore_public_acls,
             restrict_public_buckets,resource_tags,resource_tags_known,policy_is_public,statements,object_arns)
            SELECT ?, ? || lpad(r::VARCHAR,5,'0'), 0, 'BucketOwnerEnforced', false,
                   false, '{}', true, false, NULL, [] FROM range(?) t(r)""",
            [ACCOUNT, prefix, targets],
        )
    if family == "ssm_secure":
        # Each parameter uses the same qualified alias of its corresponding key.
        key_prefix = f"arn:aws:kms:us-east-1:{ACCOUNT}:key/r"
        alias_prefix = f"arn:aws:kms:us-east-1:{ACCOUNT}:alias/r"
        store.con.execute(
            f"""INSERT INTO {store.table}
            SELECT principal_arn,principal_account_id,'kms:Decrypt',
                   replace(output_arn, ?, ?),output_account_id,'kms:key',false,'[]',
                   replace(output_arn, ?, ?),'primary','kms',ordinal + ?
            FROM {store.table} WHERE output_resource_type='ssm:parameter'""",
            [prefix, key_prefix, prefix, key_prefix, users * targets],
        )
        con.execute("DROP TABLE aws.kms_keys")
        con.execute(
            """CREATE TABLE aws.kms_keys AS SELECT ? AS account_id,
            json_object('Arn', ? || lpad(r::VARCHAR,5,'0'), 'KeyManager', 'CUSTOMER', 'KeyState','Enabled') AS key_metadata,
            json_array(json_object('AliasName', 'alias/r' || lpad(r::VARCHAR,5,'0'))) AS aliases
            FROM range(?) t(r)""",
            [ACCOUNT, key_prefix, targets],
        )
        con.execute(
            """UPDATE aws.conversion_resource_contexts SET resource_context =
            json_object('Type','SecureString','KeyId',replace(resource_arn, ?, ?))""",
            [prefix, alias_prefix],
        )
        shared = _account_rows(ACCOUNT, store)
        lookup.ssm_kms_permission_rows = lambda account: shared.kms
    started = time.monotonic()
    if family == "graph_output":
        _graph_output(root, lookup, users, targets)
        count = users * targets
    else:
        count = 0
        previous = None
        for edge in dispatcher.account_permission_edges(ACCOUNT, lookup):
            if family == "ssm_secure" and edge.kind == "AWS_CanDecryptKMSKey":
                continue
            key = (
                (edge.end.value, edge.start.value)
                if family not in {"standard", "principal", "eks"}
                else (edge.start.value, edge.end.value)
            )
            if family == "principal":
                key = (*key, edge.kind)
            assert previous is None or key > previous
            previous = key
            count += 1
        assert count == users * targets * (2 if family == "principal" else 1), (
            family,
            count,
        )
    print(
        json.dumps(
            {
                "family": family,
                "users": users,
                "targets": targets,
                "edges": count,
                "peak_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                "seconds": time.monotonic() - started,
            }
        ),
        flush=True,
    )


def _graph_output(root, lookup, users: int, targets: int) -> None:
    import gzip
    import json

    import ijson
    from openhound.core.convert import Converter
    from openhound.core.progress import Progress
    from openhound.sources.opengraph.source import GraphResource, opengraph

    from openhound_aws.models.account import Account
    from openhound_aws.runtime import configure_conversion_memory

    configure_conversion_memory()
    folder = root / "graph_input" / "accounts"
    folder.mkdir(parents=True)
    with gzip.open(folder / "data.jsonl.gz", "wt") as stream:
        stream.write(json.dumps({"account_id": ACCOUNT}) + "\n")
    converter = Converter(
        "memory_output",
        root / "graph_input",
        lookup,
        root / "graph_output",
        progress=Progress.log,
    )
    converter.output_path.mkdir()
    converter.pipeline.run(
        opengraph(
            [GraphResource("accounts", Account)],
            str(root / "graph_input"),
            lookup=lookup,
        )
    )
    expected = users * targets
    seen = bytearray((expected + 7) // 8)
    nodes = count = 0
    for path in converter.output_path.glob("*.json"):
        with path.open("rb") as stream:
            for edge in ijson.items(stream, "graph.edges.item"):
                assert edge["kind"] == "AWS_CanDeleteGroup"
                user = int(edge["start"]["value"].rsplit("/u", 1)[1])
                target = int(edge["end"]["value"].rsplit("/r", 1)[1])
                assert 0 <= user < users and 0 <= target < targets
                offset = user * targets + target
                byte, bit = divmod(offset, 8)
                assert not seen[byte] & (1 << bit), "duplicate serialized edge"
                seen[byte] |= 1 << bit
                count += 1
        with path.open("rb") as stream:
            nodes += sum(1 for _ in ijson.items(stream, "graph.nodes.item"))
        path.unlink()
    assert count == expected
    assert nodes == 1


@pytest.mark.memory_pressure
@pytest.mark.parametrize(
    "family",
    [
        "standard",
        "principal",
        "eks",
        "role",
        "lambda",
        "kms",
        "ec2",
        "ssm",
        "ssm_secure",
        "s3",
        "s3_objects",
        "graph_output",
    ],
)
def test_production_conversion_memory(tmp_path, family: str) -> None:
    peaks = []
    for users, targets in ((200, 80), (400, 160)):
        result = _bounded_child(
            tmp_path / str(users), "_conversion_child", family, users, targets
        )
        assert result["edges"] == users * targets * (2 if family == "principal" else 1)
        peaks.append(result["peak_kib"])
    assert peaks[1] < peaks[0] * 1.6


def _kms_collected_child(root, grants: int) -> None:
    import json
    import resource

    import duckdb
    from test_preprocessing_memory import _run_child

    from openhound_aws import preproc_compat
    from openhound_aws.lookup import AWSLookup

    preproc_compat._available_resources = lambda: (4_000_000_000, 2)
    _run_child(root, 4, "200MB", "kms_quota", scale=grants / 50000)
    con = duckdb.connect(str(root / "lookup.duckdb"))
    count = 0
    for edge in dispatcher.account_permission_edges(ACCOUNT, AWSLookup(con)):
        if edge.kind not in {"AWS_CanDecryptKMSKey", "AWS_CanEncryptKMSKey"}:
            continue
        evidence = json.loads(edge.properties.conditions)
        alternatives = [
            alt
            for path in evidence["any_of"]
            for scope in path["all_of"]
            for alt in scope["alternatives"]
        ]
        assert len(alternatives) == grants
        assert len({alt["statement_id"] for alt in alternatives}) == grants
        assert {
            alt["condition"]["EncryptionContextEquals"]["tenant"]
            for alt in alternatives
        } == {str(i) for i in range(grants)}
        count += 1
    assert count == 2
    print(
        json.dumps(
            {
                "edges": count,
                "grants": grants,
                "peak_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
            }
        ),
        flush=True,
    )


@pytest.mark.memory_pressure
def test_kms_quota_collected_files_to_complete_edges(tmp_path) -> None:
    results = [
        _bounded_child(tmp_path / str(grants), "_kms_collected_child", grants)
        for grants in (2500, 5000)
    ]
    assert results[1]["peak_kib"] < results[0]["peak_kib"] * 1.6


@pytest.mark.parametrize(
    "family,action,kind",
    [
        ("ec2", "ssm:SendCommand", "ec2:instance"),
        ("ssm", "ssm:GetParameter", "ssm:parameter"),
    ],
)
def test_metadata_cursor_has_backpressure(family, action, kind) -> None:
    seen = 0

    class Lookup:
        def iter_resource_permission_contexts_for_account(self, account, **kwargs):
            nonlocal seen
            for target in range(2000):
                seen += 1
                yield (
                    row(0, target, action, kind)[3],
                    kind,
                    "us-east-1",
                    '{"Type":"String"}',
                    True,
                )

    context = dispatcher.AccountProjectionContext(ACCOUNT, Lookup())
    context.kms_context = dispatcher.AccountKMSContext({}, {})
    edges = getattr(dispatcher, f"account_{family}_permission_edges")(
        context, (row(0, target, action, kind) for target in range(2000))
    )
    assert next(edges).start.value.endswith("u00000")
    assert seen <= 2
    assert 1 + sum(1 for _ in edges) == 2000


@pytest.mark.parametrize(
    "method,reader",
    [
        ("principal_condition_values", "_find_single_row"),
        ("principal_resource_tags", "_find_single_object"),
        ("iam_principal_exists", "_find_single_row"),
        ("permission_boundary", "_find_single_object"),
    ],
)
def test_iam_lookup_caches_evict_across_accounts(monkeypatch, method, reader) -> None:
    import duckdb

    from openhound_aws.lookup import AWSLookup

    with duckdb.connect() as con:
        lookup = AWSLookup(con)
        reads = 0

        def read(*args):
            nonlocal reads
            reads += 1

        monkeypatch.setattr(lookup, reader, read)
        fetch = getattr(lookup, method)
        original = "arn:aws:iam::000000000000:user/u0"
        fetch(original)
        for index in range(18000):
            fetch(f"arn:aws:iam::{index // 5000:012d}:user/u{index}")
        before = reads
        fetch(original)
        assert reads == before + 1


def test_collected_file_reader_does_not_prefetch_nested_account_inventory(
    tmp_path, monkeypatch
) -> None:
    import gzip
    import json

    from dlt.common import json as dlt_json

    from openhound_aws import preproc_compat

    folder = tmp_path / "keys"
    folder.mkdir()
    with gzip.open(folder / "keys.jsonl.gz", "wt") as stream:
        for key in range(1001):
            stream.write(
                json.dumps(
                    {
                        "arn": f"key-{key}",
                        "grants": [{"GrantId": str(j)} for j in range(10)],
                    }
                )
                + "\n"
            )
    decoded = 0
    load = dlt_json.loadb

    def measured(data, *args, **kwargs):
        nonlocal decoded
        result = load(data, *args, **kwargs)
        if isinstance(result, dict) and str(result.get("arn", "")).startswith("key-"):
            decoded += 1
        return result

    monkeypatch.setattr(dlt_json, "loadb", measured)
    monkeypatch.setattr(
        preproc_compat, "_available_resources", lambda: (4_000_000_000, 2)
    )
    source = preproc_compat._resource_files_with_schemas(
        tmp_path, {"keys": "keys"}, {"keys": {"arn": {"data_type": "text"}}}
    )
    records = (
        item
        for item in source.resources["keys"]
        if isinstance(item, dict) and "arn" in item
    )
    assert next(records)["arn"] == "key-0"
    assert decoded == 1, (
        "reader decoded an entire page of potentially quota-sized nested records"
    )
    assert 1 + sum(1 for _ in records) == 1001


@pytest.mark.parametrize("family", ["external", "organization", "irsa"])
def test_relationship_metadata_replays_without_account_lists(family) -> None:
    import tracemalloc

    import duckdb

    from openhound_aws.lookup import AWSLookup

    with duckdb.connect(config={"memory_limit": "512MB", "threads": 1}) as con:
        con.execute("CREATE SCHEMA aws")
        if family == "external":
            con.execute(
                "CREATE TABLE aws.external_role_trust_accounts AS SELECT ? AS source_account_id, lpad(i::VARCHAR,12,'0') AS trusted_account_id FROM range(10000) t(i)",
                [ACCOUNT],
            )
            read = lambda lookup: lookup.external_role_trust_accounts(ACCOUNT)
            count = 10000
        elif family == "organization":
            con.execute(
                "CREATE TABLE aws.organization_policy_account_edges AS SELECT 'scp' AS policy_eval_type, 'p' AS policy_id, lpad(i::VARCHAR,12,'0') AS target_account_id FROM range(10000) t(i)"
            )
            read = lambda lookup: lookup.organization_policy_accounts("scp", "p")
            count = 10000
        else:
            con.execute(
                "CREATE TABLE aws.eks_irsa_role_edges AS SELECT 'cluster' AS cluster_arn, 'role' || i::VARCHAR AS role_arn, 'issuer' AS oidc_issuer, repeat('x',20000) AS conditions FROM range(1000) t(i)"
            )
            read = lambda lookup: lookup.eks_irsa_roles("cluster")
            count = 1000
        tracemalloc.start()
        try:
            rows = read(AWSLookup(con))
            iterator = iter(rows)
            assert next(iterator)
            _, peak = tracemalloc.get_traced_memory()
            assert peak < (2 * 1024**2 if family == "irsa" else 256 * 1024)
            assert 1 + sum(1 for _ in iterator) == count
            assert sum(1 for _ in rows) == count
        finally:
            tracemalloc.stop()


def test_pass_role_retains_only_services_in_its_static_path_catalog() -> None:
    import tracemalloc

    import duckdb

    from openhound_aws.lookup import AWSLookup
    from openhound_aws.permissions.pass_role import PassRoleCompositions
    from openhound_aws.permissions.principal_index import PrincipalPermissionIndex
    from openhound_aws.permissions.types import ProvisionalPermission

    with duckdb.connect(config={"memory_limit": "512MB", "threads": 1}) as con:
        con.execute("CREATE SCHEMA aws")
        con.execute(
            """CREATE TABLE aws.role_trusted_services AS
            SELECT ? AS account_id, ? || '/r' || lpad(r::VARCHAR,5,'0') AS role_arn,
                   CASE WHEN s=0 THEN 'lambda.amazonaws.com' ELSE 'other-' || s::VARCHAR || '.amazonaws.com' END AS trusted_service
            FROM range(2000) roles(r) CROSS JOIN range(51) services(s)""",
            [ACCOUNT, f"arn:aws:iam::{ACCOUNT}:role"],
        )
        index = PrincipalPermissionIndex.build(
            tuple(
                ProvisionalPermission.from_lookup_row(value)
                for value in (
                    (
                        f"arn:aws:iam::{ACCOUNT}:user/u",
                        ACCOUNT,
                        "iam:PassRole",
                        f"arn:aws:iam::{ACCOUNT}:role/r00000",
                        ACCOUNT,
                        "iam:role",
                        False,
                        "[]",
                    ),
                    (
                        f"arn:aws:iam::{ACCOUNT}:user/u",
                        ACCOUNT,
                        "lambda:CreateFunction",
                        f"arn:aws:lambda:us-east-1:{ACCOUNT}:function:*",
                        ACCOUNT,
                        "lambda:function",
                        False,
                        "[]",
                    ),
                )
            )
        )
        tracemalloc.start()
        try:
            candidates = list(
                PassRoleCompositions(
                    AWSLookup(con), index.permissions[0].principal_arn, index
                ).permission_candidates
            )
            _, peak = tracemalloc.get_traced_memory()
            assert {candidate.kind for candidate in candidates} == {
                "AWS_CanPassRoleToService",
                "AWS_CanPassRoleViaLambda",
            }
            assert peak < 2 * 1024**2
        finally:
            tracemalloc.stop()


def _iam_relationship_peak(accounts: int) -> int:
    import resource
    import tracemalloc

    import duckdb

    from openhound_aws.lookup import AWSLookup

    with duckdb.connect(config={"memory_limit": "200MB", "threads": 1}) as con:
        con.execute("CREATE SCHEMA aws")
        con.execute(f"""CREATE TABLE aws.policy_attachments AS
            SELECT lpad(a::VARCHAR,12,'0') AS account_id,
                   'arn:aws:iam::' || lpad(a::VARCHAR,12,'0') || ':policy/p' || p::VARCHAR AS policy_arn,
                   'arn:aws:iam::' || lpad(a::VARCHAR,12,'0') || CASE WHEN i<500 THEN ':user/u' ELSE ':role/r' END || i::VARCHAR AS entity_arn,
                   CASE WHEN i<500 THEN 'User' ELSE 'Role' END AS entity_type
            FROM range({accounts}) accounts(a) CROSS JOIN range(1500) principals(i) CROSS JOIN range(20) policies(p)""")
        con.execute(
            "CREATE TABLE aws.permission_boundaries (principal_arn VARCHAR,boundary_policy_arn VARCHAR)"
        )
        lookup = AWSLookup(con)
        tracemalloc.start()
        try:
            for number in range(accounts):
                account = f"{number:012d}"
                principal = f"arn:aws:iam::{account}:user/u0"
                rows = tuple(
                    (
                        principal,
                        account,
                        "iam:CreatePolicyVersion",
                        f"arn:aws:iam::{account}:policy/p{p}",
                        account,
                        "iam:policy",
                        False,
                        "[]",
                    )
                    for p in range(20)
                )
                edges = list(
                    dispatcher.account_principal_permission_edges(
                        dispatcher.AccountProjectionContext(account, lookup), rows
                    )
                )
                assert [edge.kind for edge in edges] == ["AWS_CanUpdateSelfPolicy"]
                assert (
                    len(
                        __import__("json").loads(
                            edges[0].properties.composite_components
                        )
                    )
                    == 20
                )
            _, peak = tracemalloc.get_traced_memory()
            assert peak < 512 * 1024**2
            print(
                "quota_iam_python_peak_bytes",
                peak,
                "peak_kib",
                resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                flush=True,
            )
            return peak
        finally:
            tracemalloc.stop()


@pytest.mark.memory_pressure
def test_quota_iam_relationships_remain_account_scoped() -> None:
    peaks = [_iam_relationship_peak(accounts) for accounts in (2, 4)]
    assert peaks[1] < peaks[0] * 1.6


def _secure_evidence_child(root, grants: int = 5000, statements: int = 80) -> None:
    import gzip
    import json
    import resource
    from dataclasses import replace

    import duckdb
    from openhound.core.convert import Converter
    from openhound.core.progress import Progress
    from openhound.sources.opengraph.source import GraphResource, opengraph
    from test_preprocessing_memory import _run_child

    from openhound_aws import preproc_compat
    from openhound_aws.lookup import AWSLookup
    from openhound_aws.models.account import Account
    from openhound_aws.permissions.evidence import ConditionEvidence
    from openhound_aws.permissions.native_evaluation import _empty_account_rows
    from openhound_aws.runtime import configure_conversion_memory

    preproc_compat._available_resources = lambda: (4_000_000_000, 2)
    _run_child(root, 4, "200MB")
    con = duckdb.connect(str(root / "lookup.duckdb"))
    lookup = AWSLookup(con)
    key = f"arn:aws:kms:us-east-1:{ACCOUNT}:key/quota"
    parameter = f"arn:aws:ssm:us-east-1:{ACCOUNT}:parameter/quota"
    principal = f"arn:aws:iam::{ACCOUNT}:user/u0"

    def evidence(kind, scope, prefix, count, condition_key):
        return ConditionEvidence(
            any_of=tuple(
                ConditionEvidence.from_scope(
                    evaluation_type=kind,
                    evaluation_scope=(
                        f"policy-{index // 40}" if kind == "identity" else scope
                    ),
                    policy_identifier=(
                        f"policy-{index // 40}" if kind == "identity" else None
                    ),
                    statement_id=f"{prefix}{index}",
                    condition={"StringEquals": {condition_key: str(index)}},
                ).any_of[0]
                for index in range(count)
            )
        ).to_json()

    kms = (
        (
            principal,
            ACCOUNT,
            "kms:Decrypt",
            key,
            ACCOUNT,
            "kms:key",
            True,
            evidence("kms_grant", key, "G", grants, "kms:EncryptionContext:tenant"),
        ),
    )
    ssm = (
        (
            principal,
            ACCOUNT,
            "ssm:GetParameter",
            parameter,
            ACCOUNT,
            "ssm:parameter",
            False,
            evidence("identity", principal, "I", statements, "aws:SourceVpce"),
        ),
    )
    shared = replace(_empty_account_rows(), kms=kms, ssm=ssm)
    lookup.account_permission_rows = lambda account: shared
    lookup.ssm_kms_permission_rows = lambda account: kms
    con.execute("DROP TABLE aws.kms_keys")
    con.execute(
        "CREATE TABLE aws.kms_keys AS SELECT ? AS account_id, json_object('Arn',?,'KeyManager','CUSTOMER','KeyState','Enabled') AS key_metadata, '[]'::JSON AS aliases",
        [ACCOUNT, key],
    )
    con.execute("DELETE FROM aws.conversion_resource_contexts")
    con.execute(
        "INSERT INTO aws.conversion_resource_contexts (account_id,resource_arn,resource_type,region,resource_context,state_flag) VALUES (?,?,'ssm:parameter','us-east-1',json_object('Type','SecureString','KeyId',?),false)",
        [ACCOUNT, parameter, key],
    )
    configure_conversion_memory()
    folder = root / "graph-input" / "accounts"
    folder.mkdir(parents=True)
    with gzip.open(folder / "input.jsonl.gz", "wt") as stream:
        stream.write(json.dumps({"account_id": ACCOUNT}) + "\n")
    converter = Converter(
        "secure_evidence",
        root / "graph-input",
        lookup,
        root / "output",
        progress=Progress.log,
    )
    converter.output_path.mkdir()
    converter.pipeline.run(
        opengraph(
            [GraphResource("accounts", Account)],
            str(root / "graph-input"),
            lookup=lookup,
        )
    )
    found = False
    for path in converter.output_path.glob("*.json"):
        for edge in json.loads(path.read_text())["graph"]["edges"]:
            if edge["end"]["value"] != parameter:
                continue
            value = json.loads(edge["properties"]["conditions"])
            statement_ids = {
                alt["statement_id"]
                for path in value["any_of"]
                for scope in path["all_of"]
                for alt in scope["alternatives"]
            }
            assert statement_ids == {f"G{i}" for i in range(grants)} | {
                f"I{i}" for i in range(statements)
            }
            # Both layers are still required; they must not become OR alternatives.
            resolved = ConditionEvidence.from_json(edge["properties"]["conditions"])
            assert all(
                {scope.evaluation_type for scope in path.all_of}
                == {"identity", "kms_grant"}
                for path in resolved.any_of
            )
            found = True
    assert found
    print(
        json.dumps(
            {
                "secure_quota_output": True,
                "peak_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
            }
        ),
        flush=True,
    )


def _bounded_child(tmp_path, entrypoint: str, *arguments):
    import json
    import os
    import subprocess
    import sys
    import time
    from pathlib import Path

    import psutil

    tmp_path.mkdir(parents=True, exist_ok=True)
    command = [
        sys.executable,
        "-c",
        f"from pathlib import Path; import sys, json; from test_conversion_memory import {entrypoint}; {entrypoint}(Path(sys.argv[1]), *json.loads(sys.argv[2]))",
        str(tmp_path),
        json.dumps(arguments),
    ]
    with (tmp_path / "secure.log").open("w+") as log:
        child = subprocess.Popen(
            command,
            env=dict(os.environ, PYTHONPATH=str(Path(__file__).parent)),
            stdout=log,
            stderr=log,
        )
        peak = 0
        deadline = time.monotonic() + 25
        try:
            while child.poll() is None:
                try:
                    process = psutil.Process(child.pid)
                    rss = process.memory_info().rss + sum(
                        p.memory_info().rss for p in process.children(recursive=True)
                    )
                    peak = max(peak, rss)
                    assert peak < 4 * 1024**3, f"{entrypoint} exceeds 4 GiB: {peak}"
                except psutil.NoSuchProcess:
                    pass
                assert time.monotonic() < deadline
                time.sleep(0.1)
        finally:
            if child.poll() is None:
                child.kill()
            child.wait()
        log.seek(0)
        output = log.read()
    assert child.returncode == 0, output[-5000:]
    result = json.loads(output.splitlines()[-1])
    print(entrypoint, arguments, result, "sampled_peak_bytes", peak, flush=True)
    return result


@pytest.mark.memory_pressure
def test_secure_parameter_quota_evidence_reaches_graph_output(tmp_path) -> None:
    results = [
        _bounded_child(
            tmp_path / str(grants), "_secure_evidence_child", grants, statements
        )
        for grants, statements in ((2500, 40), (5000, 80))
    ]
    assert results[1]["peak_kib"] < results[0]["peak_kib"] * 1.6


def _native_evidence_cache_child(root, targets: int = 32) -> None:
    import json
    import resource

    import duckdb
    from test_preprocessing_memory import _run_child

    from openhound_aws import preproc_compat
    from openhound_aws.lookup import AWSLookup
    from openhound_aws.permissions.native_evaluation import (
        evaluate_native_account_batches,
    )

    preproc_compat._available_resources = lambda: (4_000_000_000, 2)
    _run_child(root, 4, "200MB")
    con = duckdb.connect(str(root / "lookup.duckdb"))
    seed = next(AWSLookup(con).iter_native_conversion_batches_for_account(ACCOUNT))
    principals = [json.loads(value) for value in seed[2]][:2]
    assert len(principals) == 2
    statement = principals[0]["identity"][0]
    # Sixteen shared managed policies. Each policy
    # has 32 compact statements and fits the managed-policy document budget.
    statements = [
        dict(
            statement,
            statement_id=f"P{i // 32}:S{i % 32}",
            evaluation_scope=f"policy-{i // 32}",
            policy_identifier=f"policy-{i // 32}",
            statement={
                "Sid": f"S{i % 32}",
                "Effect": "Allow",
                "Action": "lambda:InvokeFunction",
                "Resource": "*",
                "Condition": {
                    "StringEquals": {"aws:SourceVpce": "vpce-0123456789abcdef0"}
                },
            },
        )
        for i in range(512)
    ]
    for principal in principals:
        principal["identity"] = statements
    resource_template = json.loads(seed[4][0])
    resources = [
        dict(
            resource_template,
            arn=f"arn:aws:lambda:us-east-1:{ACCOUNT}:function:f{i:05d}",
            resource_policies=[],
        )
        for i in range(targets)
    ]
    template = next(request for request in seed[5] if request["consumer"] == "primary")
    requests = [
        dict(
            template,
            principal_id=principal,
            resource_id=target,
            output_arn=resources[target]["arn"],
            output_account_id=ACCOUNT,
        )
        for principal in range(2)
        for target in range(targets)
    ]
    import weakref

    from openhound_aws.permissions import native_evaluation

    construct = native_evaluation._native_condition_evidence
    live = []

    def measured(*args, **kwargs):
        value = construct(*args, **kwargs)
        live.append(weakref.ref(value))
        retained = sum(reference() is not None for reference in live)
        if retained > 32:
            print(
                json.dumps(
                    {
                        "retained_evidence": retained,
                        "peak_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                    }
                ),
                flush=True,
            )
        assert retained <= 32, (
            "quota-sized evidence retained for every distinct resource"
        )
        return value

    native_evaluation._native_condition_evidence = measured
    rows = evaluate_native_account_batches(
        ACCOUNT,
        [
            (
                ACCOUNT,
                0,
                [json.dumps(p) for p in principals],
                [],
                [json.dumps(r) for r in resources],
                requests,
            )
        ],
        connection=con,
    )
    assert len(rows.all) == 2 * targets
    for value in (rows.all[0], rows.all[-1]):
        evidence = json.loads(value[7])
        ids = {
            alt["statement_id"]
            for path in evidence["any_of"]
            for scope in path["all_of"]
            for alt in scope["alternatives"]
        }
        assert ids == {f"P{i // 32}:S{i % 32}" for i in range(512)}
    print(
        json.dumps(
            {
                "native_cache_routes": 2 * targets,
                "peak_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
            }
        ),
        flush=True,
    )


@pytest.mark.memory_pressure
def test_native_condition_cache_is_bounded_for_quota_programs(tmp_path) -> None:
    results = [
        _bounded_child(tmp_path / str(targets), "_native_evidence_cache_child", targets)
        for targets in (20, 40)
    ]
    assert results[1]["peak_kib"] < results[0]["peak_kib"] * 1.6


def test_graph_file_reader_has_backpressure_for_nested_inventory(
    tmp_path, monkeypatch
) -> None:
    import gzip
    import json

    from dlt.common import json as dlt_json
    from openhound.core.asset import BaseAsset
    from openhound.sources.opengraph.source import GraphResource, opengraph

    from openhound_aws import preproc_compat, runtime
    from openhound_aws.graph import Edge, EdgePath

    class Asset(BaseAsset):
        arn: str
        grants: list[dict[str, str]]

        @property
        def as_node(self):
            return None

        @property
        def edges(self):
            yield Edge(
                "AWS_Test",
                EdgePath(value=self.arn, match_by="id"),
                EdgePath(value="target", match_by="id"),
            )

    folder = tmp_path / "assets"
    folder.mkdir()
    with gzip.open(folder / "input.jsonl.gz", "wt") as stream:
        for index in range(1001):
            stream.write(
                json.dumps(
                    {
                        "arn": f"key-{index}",
                        "grants": [{"GrantId": str(i)} for i in range(10)],
                    }
                )
                + "\n"
            )
    decoded = 0
    load = dlt_json.loadb

    def measured(data, *args, **kwargs):
        nonlocal decoded
        value = load(data, *args, **kwargs)
        if isinstance(value, dict) and str(value.get("arn", "")).startswith("key-"):
            decoded += 1
        return value

    monkeypatch.setattr(dlt_json, "loadb", measured)
    monkeypatch.setattr(
        preproc_compat, "_available_resources", lambda: (4_000_000_000, 2)
    )
    runtime.configure_conversion_memory()
    source = opengraph([GraphResource("assets", Asset)], str(tmp_path), lookup=None)
    rows = iter(source.resources["asset_fs"])
    assert next(rows)["graph"]["content"][0]["start"]["value"] == "key-0"
    # The framework keeps one reader page ahead of the page being projected.
    assert decoded <= 2
    assert 1 + sum(1 for _ in rows) == 1001


def _kms_inventory_graph_child(root, keys: int = 10, grant_count: int = 5000) -> None:
    import gzip
    import json
    import os
    import resource

    import duckdb
    from openhound.core.convert import Converter
    from openhound.core.progress import Progress
    from openhound.sources.opengraph.source import GraphResource, opengraph

    from openhound_aws import preproc_compat
    from openhound_aws.lookup import AWSLookup
    from openhound_aws.models.kms import KMSKey
    from openhound_aws.runtime import configure_conversion_memory

    os.environ["DLT_DATA_DIR"] = str(root / "dlt")
    preproc_compat._available_resources = lambda: (4_000_000_000, 2)
    root.mkdir(parents=True, exist_ok=True)
    folder = root / "input" / "kms_keys"
    folder.mkdir(parents=True)
    # Construct the serialized fixture once; the measured product reader must
    # independently decode each row, just as it does with collected files.
    grants = json.dumps(
        [
            {
                "GrantId": f"{index:064d}",
                "GranteePrincipal": f"arn:aws:iam::{ACCOUNT}:user/u",
                "Operations": ["Decrypt", "Encrypt"],
                "Constraints": {"EncryptionContextEquals": {"tenant": str(index)}},
            }
            for index in range(grant_count)
        ]
    )
    with gzip.open(folder / "keys.jsonl.gz", "wt") as stream:
        for key in range(keys):
            key_id = f"{key:08x}-0000-4000-8000-000000000000"
            value = {
                "account_id": ACCOUNT,
                "region": "us-east-1",
                "key_metadata": {
                    "KeyId": key_id,
                    "Arn": f"arn:aws:kms:us-east-1:{ACCOUNT}:key/{key_id}",
                    "KeyManager": "CUSTOMER",
                    "KeyState": "Enabled",
                },
                "aliases": [{"AliasName": f"alias/k{key}-{i}"} for i in range(50)],
                "tags": [{"TagKey": str(i), "TagValue": "v" * 256} for i in range(50)],
            }
            prefix = json.dumps(value)
            stream.write(prefix[:-1] + ',"grants":' + grants + "}\n")
    del grants
    configure_conversion_memory()
    con = duckdb.connect(
        str(root / "lookup.duckdb"), config={"memory_limit": "200MB", "threads": 2}
    )
    converter = Converter(
        "kms_inventory",
        root / "input",
        AWSLookup(con),
        root / "output",
        progress=Progress.log,
    )
    converter.output_path.mkdir()
    result = converter.pipeline.run(
        opengraph(
            [GraphResource("kms_keys", KMSKey)],
            str(root / "input"),
            lookup=converter.lookup,
        )
    )
    assert not result.has_failed_jobs
    nodes = set()
    edges = set()
    for path in converter.output_path.glob("*.json"):
        graph = json.loads(path.read_text())["graph"]
        for node in graph["nodes"]:
            assert node["id"] not in nodes
            nodes.add(node["id"])
            values = json.loads(node["properties"]["grants"])
            assert len(values) == grant_count
            assert {grant["GrantId"] for grant in values} == {
                f"{i:064d}" for i in range(grant_count)
            }
            assert len(json.loads(node["properties"]["aliases"])) == 50
            assert len(node["properties"]["tags"]) == 50
        for edge in graph["edges"]:
            assert edge["kind"] == "AWS_Contains"
            assert edge["end"]["value"] not in edges
            edges.add(edge["end"]["value"])
        path.unlink()
    assert len(nodes) == keys and edges == nodes
    print(
        json.dumps(
            {
                "kms_inventory_nodes": keys,
                "grants_per_key": grant_count,
                "peak_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
            }
        ),
        flush=True,
    )


@pytest.mark.memory_pressure
def test_quota_kms_inventory_reaches_graph_output(tmp_path) -> None:
    results = [
        _bounded_child(tmp_path / str(keys), "_kms_inventory_graph_child", keys, 5000)
        for keys in (5, 10)
    ]
    assert results[1]["peak_kib"] < results[0]["peak_kib"] * 1.6


def test_principal_compositions_stream_foreign_role_targets_without_retaining_them() -> (
    None
):
    import tracemalloc

    principal = f"arn:aws:iam::{ACCOUNT}:user/local"
    foreign = "000000000001"
    foreign_role = f"arn:aws:iam::{foreign}:role/r00000"

    def rows():
        for index in range(100000):
            account = f"{index // 10000 + 1:012d}"
            yield (
                principal,
                ACCOUNT,
                "sts:AssumeRole",
                f"arn:aws:iam::{account}:role/r{index % 10000:05d}",
                account,
                "iam:role",
                True,
                "[]",
            )
        yield (
            principal,
            ACCOUNT,
            "sts:GetSessionToken",
            principal,
            ACCOUNT,
            "iam:user",
            False,
            "[]",
        )

    class Lookup:
        def principal_policy_relationships(self, account):
            return ()

    tracemalloc.start()
    try:
        edges = list(
            dispatcher.account_principal_permission_edges(
                dispatcher.AccountProjectionContext(ACCOUNT, Lookup()), rows()
            )
        )
        _, peak = tracemalloc.get_traced_memory()
        # The local token permission is evidence about this principal, not a
        # relationship to another node. Foreign rows must still stream away.
        assert edges == []
        assert peak < 16 * 1024**2, (
            "foreign IAM targets accumulated in a principal composition index"
        )
    finally:
        tracemalloc.stop()
    # The authorized primary route still projects in the target account. Only
    # the identity-only composition copy is irrelevant to these local IAM APIs.
    primary = (
        principal,
        ACCOUNT,
        "sts:AssumeRole",
        foreign_role,
        foreign,
        "iam:role",
        True,
        "[]",
    )
    edges = list(
        dispatcher.account_role_permission_edges(
            dispatcher.AccountProjectionContext(foreign, object()), (primary,)
        )
    )
    assert len(edges) == 1 and edges[0].end.value == foreign_role


@pytest.mark.parametrize(
    "method,args,kwargs",
    [
        ("account_organization", (ACCOUNT,), {}),
        ("policy_document", ("arn:aws:iam::123456789012:policy/p",), {}),
        ("principal_policy_relationships", (ACCOUNT,), {}),
        (
            "iter_resource_permission_contexts_for_account",
            (ACCOUNT,),
            {"resource_types": ("ec2:instance",)},
        ),
        ("iter_native_conversion_batches_for_account", (ACCOUNT,), {}),
        ("iter_s3_conversion_partitions_for_account", (ACCOUNT,), {}),
    ],
)
def test_lookup_out_of_memory_never_becomes_missing_permission_data(
    method, args, kwargs
) -> None:
    import duckdb

    from openhound_aws.lookup import AWSLookup

    class Client:
        def cursor(self):
            return self

        def execute(self, *args, **kwargs):
            raise duckdb.OutOfMemoryException("forced lookup OOM")

        def close(self):
            pass

    lookup = AWSLookup(Client())
    with pytest.raises(duckdb.OutOfMemoryException, match="forced lookup OOM"):
        value = getattr(lookup, method)(*args, **kwargs)
        if method.startswith("iter_"):
            list(value)


def test_conversion_load_files_hold_full_ingest_requests(tmp_path, monkeypatch) -> None:
    """BED-10507: DLT hands a custom destination one line of a load file per call,
    so a conversion load file written one envelope per line makes every BloodHound
    ingest request carry a single envelope. The conversion writer must buffer
    enough envelopes per line for a full ingest request."""
    import gzip
    import json

    import dlt
    from openhound.core.asset import BaseAsset
    from openhound.core.convert import Converter
    from openhound.core.progress import Progress
    from openhound.sources.opengraph.source import GraphResource, opengraph

    from openhound_aws import runtime
    from openhound_aws.graph import Edge, EdgePath

    class Asset(BaseAsset):
        @property
        def as_node(self):
            return None

        @property
        def edges(self):
            for index in range(3000):
                yield Edge(
                    "AWS_Test",
                    EdgePath(value=str(index), match_by="id"),
                    EdgePath(value="target", match_by="id"),
                )

    monkeypatch.setenv("DLT_DATA_DIR", str(tmp_path / "dlt"))
    monkeypatch.setattr(
        "openhound_aws.preproc_compat._available_resources", lambda: (4_000_000_000, 2)
    )
    # Small request target so 3,000 edges span several full lines.
    monkeypatch.setattr(runtime, "INGEST_EDGES_PER_REQUEST", 500, raising=False)
    runtime.configure_conversion_memory()
    envelope_edges = dlt.config["sources.opengraph.batch_size"]
    expected_per_line = max(1, 500 // envelope_edges)
    assert dlt.config["data_writer.buffer_max_items"] == expected_per_line

    folder = tmp_path / "input" / "assets"
    folder.mkdir(parents=True)
    with gzip.open(folder / "data.jsonl.gz", "wt") as stream:
        stream.write("{}\n")
    converter = Converter(
        "bed_10507",
        tmp_path / "input",
        None,
        tmp_path / "output",
        progress=Progress.log,
    )
    converter.output_path.mkdir()
    converter.pipeline.run(
        opengraph(
            [GraphResource("assets", Asset)], str(tmp_path / "input"), lookup=None
        )
    )

    # The load files are what DLT reads line by line when ingesting to BloodHound.
    load_files = [
        path
        for path in (tmp_path / "dlt" / "pipelines").rglob("*.typed-jsonl")
        if not path.name.startswith("_dlt")
    ]
    assert load_files, "converter wrote no load files"
    items_per_line = []
    for path in load_files:
        with path.open() as stream:
            for line in stream:
                decoded = json.loads(line)
                items_per_line.append(len(decoded) if isinstance(decoded, list) else 1)
    assert max(items_per_line) == expected_per_line, (
        f"expected lines of {expected_per_line} envelopes; "
        f"line sizes seen: {sorted(set(items_per_line))}"
    )
