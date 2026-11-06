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
        _graph_output(root, lookup, users * targets)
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


def _graph_output(root, lookup, expected: int) -> None:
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
    nodes = count = 0
    for path in converter.output_path.glob("*.json"):
        with path.open("rb") as stream:
            for edge in ijson.items(stream, "graph.edges.item"):
                assert edge["kind"] == "AWS_CanDeleteGroup"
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
        assert len(evidence['any_of']) == 50000, len(evidence['any_of'])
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
