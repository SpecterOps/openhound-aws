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
