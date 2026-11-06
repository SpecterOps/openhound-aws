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

    class Lookup:
        def iter_kms_evaluation_contexts_for_account(self, account):
            for key in range(10000):
                arn = f"arn:aws:kms:us-east-1:{ACCOUNT}:key/{key}"
                aliases = json.dumps(
                    [{"AliasName": f"alias/{key}-{j}"} for j in range(50)]
                )
                yield arn, str(key), "CUSTOMER", aliases, "Enabled"

    tracemalloc.start()
    try:
        context = dispatcher.build_account_kms_context(ACCOUNT, Lookup(), ())
        _, peak = tracemalloc.get_traced_memory()
        assert peak < 12 * 1024**2
        assert len(context.evaluators_by_arn) == 10000
        assert len(context.evaluators_by_identifier) == 510000
        assert (
            context.evaluators_by_identifier[
                f"arn:aws:kms:us-east-1:{ACCOUNT}:alias/9999-49"
            ].key_manager
            == "CUSTOMER"
        )
    finally:
        tracemalloc.stop()


def _conversion_child(root, family: str, users: int, targets: int) -> None:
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
    _run_child(root, 4, "2GB")
    if family == "s3_objects":
        from test_preprocessing_memory import _run_s3_direct_child

        _run_s3_direct_child(
            root / "direct", users, "2GB", objects=targets, statements=1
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

    store = _AccountResultStore(con)
    store.con.execute(
        f"""INSERT INTO {store.table}
        SELECT 'arn:aws:iam::' || ? || ':user/u' || lpad(u::VARCHAR,5,'0'), ?, ?,
               ? || lpad(r::VARCHAR,5,'0'), ?, ?, false, '[]',
               ? || lpad(r::VARCHAR,5,'0'), 'primary', ?, u * ? + r
        FROM range(?) users(u) CROSS JOIN range(?) resources(r)""",
        [
            ACCOUNT,
            ACCOUNT,
            action,
            prefix,
            ACCOUNT,
            kind,
            prefix,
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
        """INSERT INTO aws.conversion_resource_contexts
        (resource_arn, resource_type, account_id, region, resource_context, state_flag)
        SELECT ? || lpad(r::VARCHAR,5,'0'), ?, ?, 'us-east-1',
               '{"Type":"String"}', true FROM range(?) t(r)""",
        [prefix, kind, ACCOUNT, targets],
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
    import json
    import subprocess
    import sys
    import time

    import psutil

    command = [
        sys.executable,
        "-c",
        (
            "import sys; from pathlib import Path; from test_conversion_memory import _conversion_child; "
            "_conversion_child(Path(sys.argv[1]), sys.argv[2], int(sys.argv[3]), int(sys.argv[4]))"
        ),
        str(tmp_path),
        family,
        "5000",
        "2000",
    ]
    import os

    environment = dict(
        os.environ, PYTHONPATH=str(__import__("pathlib").Path(__file__).parent)
    )
    with (tmp_path / "consumer.log").open("w+") as log:
        child = subprocess.Popen(command, env=environment, stdout=log, stderr=log)
        peak = 0
        deadline = time.monotonic() + 3600
        try:
            while child.poll() is None:
                try:
                    process = psutil.Process(child.pid)
                    rss = process.memory_info().rss + sum(
                        p.memory_info().rss for p in process.children(recursive=True)
                    )
                    peak = max(peak, rss)
                    assert peak < 4 * 1024**3, f"{family} exceeds 4 GiB: {peak}"
                except psutil.NoSuchProcess:
                    pass
                assert time.monotonic() < deadline, f"{family} timed out"
                time.sleep(0.1)
        finally:
            if child.poll() is None:
                child.kill()
            child.wait()
        log.seek(0)
        output = log.read()
    assert child.returncode == 0, output[-10000:]
    result = json.loads(output.splitlines()[-1])
    assert result["edges"] == (20_000_000 if family == "principal" else 10_000_000)
    print(result, "sampled_tree_peak_bytes", peak, flush=True)


@pytest.mark.memory_pressure
def test_kms_quota_collected_files_to_complete_edges(tmp_path) -> None:
    import os
    import subprocess
    import sys
    from pathlib import Path

    command = """
import json, resource, sys
from pathlib import Path
from test_preprocessing_memory import _run_child
from openhound_aws import preproc_compat
preproc_compat._available_resources = lambda: (4_000_000_000, 2)
root = Path(sys.argv[1])
_run_child(root, 4, '2GB', 'kms_quota')
import duckdb
from openhound_aws.lookup import AWSLookup
from openhound_aws.permissions.dispatcher import account_permission_edges
con = duckdb.connect(str(root / 'lookup.duckdb'))
count = 0
for edge in account_permission_edges('123456789012', AWSLookup(con)):
    if edge.kind in {'AWS_CanDecryptKMSKey', 'AWS_CanEncryptKMSKey'}:
        evidence = json.loads(edge.properties.conditions)
        alternatives = [alternative for path in evidence['any_of'] for scope in path['all_of'] for alternative in scope['alternatives']]
        assert len(alternatives) == 50000
        assert len({alternative['statement_id'] for alternative in alternatives}) == 50000
        assert {alternative['condition']['EncryptionContextEquals']['tenant'] for alternative in alternatives} == {str(i) for i in range(50000)}
        count += 1
assert count == 2, count
peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
assert peak < 4 * 1024**2, peak
print('quota_complete_edges', count, 'peak_kib', peak, flush=True)
"""
    run = subprocess.run(
        [sys.executable, "-c", command, str(tmp_path)],
        env=dict(os.environ, PYTHONPATH=str(Path(__file__).parent)),
        capture_output=True,
        text=True,
        check=False,
        timeout=3600,
    )
    assert run.returncode == 0, run.stdout[-5000:] + run.stderr[-5000:]
    print(run.stdout.splitlines()[-1], flush=True)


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


@pytest.mark.memory_pressure
def test_quota_iam_relationships_remain_account_scoped() -> None:
    import resource
    import tracemalloc

    import duckdb

    from openhound_aws.lookup import AWSLookup

    with duckdb.connect(config={"memory_limit": "2GB", "threads": 1}) as con:
        con.execute("CREATE SCHEMA aws")
        con.execute("""CREATE TABLE aws.policy_attachments AS
            SELECT lpad(a::VARCHAR,12,'0') AS account_id,
                   'arn:aws:iam::' || lpad(a::VARCHAR,12,'0') || ':policy/p' || p::VARCHAR AS policy_arn,
                   'arn:aws:iam::' || lpad(a::VARCHAR,12,'0') || CASE WHEN i<5000 THEN ':user/u' ELSE ':role/r' END || i::VARCHAR AS entity_arn,
                   CASE WHEN i<5000 THEN 'User' ELSE 'Role' END AS entity_type
            FROM range(3) accounts(a) CROSS JOIN range(15000) principals(i) CROSS JOIN range(20) policies(p)""")
        con.execute(
            "CREATE TABLE aws.permission_boundaries (principal_arn VARCHAR,boundary_policy_arn VARCHAR)"
        )
        lookup = AWSLookup(con)
        tracemalloc.start()
        try:
            for account in ("000000000000", "000000000001", "000000000002"):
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
        finally:
            tracemalloc.stop()


def _secure_evidence_child(root) -> None:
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
    _run_child(root, 4, "2GB")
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
            evidence("kms_grant", key, "G", 50000, "kms:EncryptionContext:tenant"),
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
            evidence("identity", principal, "I", 800, "aws:SourceVpce"),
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
            statements = {
                alt["statement_id"]
                for path in value["any_of"]
                for scope in path["all_of"]
                for alt in scope["alternatives"]
            }
            assert statements == {f"G{i}" for i in range(50000)} | {
                f"I{i}" for i in range(800)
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


@pytest.mark.memory_pressure
def test_secure_parameter_quota_evidence_reaches_graph_output(tmp_path) -> None:
    import os
    import subprocess
    import sys
    import time
    from pathlib import Path

    import psutil

    command = [
        sys.executable,
        "-c",
        "from pathlib import Path; import sys; from test_conversion_memory import _secure_evidence_child; _secure_evidence_child(Path(sys.argv[1]))",
        str(tmp_path),
    ]
    with (tmp_path / "secure.log").open("w+") as log:
        child = subprocess.Popen(
            command,
            env=dict(os.environ, PYTHONPATH=str(Path(__file__).parent)),
            stdout=log,
            stderr=log,
        )
        peak = 0
        try:
            while child.poll() is None:
                try:
                    peak = max(peak, psutil.Process(child.pid).memory_info().rss)
                    assert peak < 4 * 1024**3, f"quota evidence exceeds 4 GiB: {peak}"
                except psutil.NoSuchProcess:
                    pass
                time.sleep(0.1)
        finally:
            if child.poll() is None:
                child.kill()
            child.wait()
        log.seek(0)
        output = log.read()
    assert child.returncode == 0, output[-5000:]
    print(output.splitlines()[-1], "sampled_peak_bytes", peak, flush=True)
