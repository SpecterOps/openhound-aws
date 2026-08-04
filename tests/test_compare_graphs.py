import importlib.util
import json
import sys
from pathlib import Path

import duckdb


SCRIPT_PATH = Path(__file__).parents[1] / "scripts" / "compare_graphs.py"
SPEC = importlib.util.spec_from_file_location("compare_graphs", SCRIPT_PATH)
assert SPEC is not None and SPEC.loader is not None
COMPARE_GRAPHS = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = COMPARE_GRAPHS
SPEC.loader.exec_module(COMPARE_GRAPHS)


def _write_graph(
    path: Path,
    edges: list[dict],
    nodes: list[dict] | None = None,
) -> None:
    path.write_text(
        json.dumps({"graph": {"nodes": nodes or [], "edges": edges}}),
        encoding="utf-8",
    )


def _edge(
    kind: str,
    *,
    start: str = "principal",
    end: str = "bucket",
    properties: dict | None = None,
) -> dict:
    edge = {
        "kind": kind,
        "start": {"value": start, "match_by": "id"},
        "end": {"value": end, "match_by": "id"},
    }
    if properties is not None:
        edge["properties"] = properties
    return edge


def test_effective_edges_expand_meta_and_deduplicate_primitives(
    tmp_path: Path,
) -> None:
    graph = tmp_path / "graph.json"
    _write_graph(
        graph,
        [
            _edge("AWS_S3BucketRead"),
            _edge("AWS_CanListBucket"),
            _edge("AWS_CanPutBucketPolicy"),
        ],
    )

    rows, pairs = COMPARE_GRAPHS.collect_effective_edge_counts(graph)

    assert "AWS_S3BucketRead" not in rows
    assert rows == {
        "AWS_CanListBucket": 1,
        "AWS_CanGetBucketACL": 1,
        "AWS_CanGetBucketPolicy": 1,
        "AWS_CanPutBucketPolicy": 1,
    }
    assert all(len(kind_pairs) == 1 for kind_pairs in pairs.values())


def test_effective_edges_expand_multi_action_capabilities(
    tmp_path: Path,
) -> None:
    graph = tmp_path / "graph.json"
    _write_graph(
        graph,
        [
            _edge("AWS_EC2CanVolumeSwap"),
            _edge("AWS_CanExecuteCloudFormationChangeSet"),
        ],
    )

    rows, _ = COMPARE_GRAPHS.collect_effective_edge_counts(graph)

    assert {
        "AWS_CanAttachVolume",
        "AWS_CanDetachVolume",
        "AWS_CanStartInstance",
        "AWS_CanStopInstance",
        "AWS_CanCreateCloudFormationChangeSet",
        "AWS_CanExecuteExistingCloudFormationChangeSet",
    }.issubset(rows)
    assert "AWS_EC2CanVolumeSwap" not in rows
    assert "AWS_CanExecuteCloudFormationChangeSet" not in rows


def test_effective_edges_retain_single_constituent_semantic_edges(
    tmp_path: Path,
) -> None:
    graph = tmp_path / "graph.json"
    _write_graph(graph, [_edge("AWS_CanSelfGrantKMSOps")])

    rows, _ = COMPARE_GRAPHS.collect_effective_edge_counts(graph)

    assert rows == {"AWS_CanSelfGrantKMSOps": 1}


def test_awshound_kms_all_expands_self_grant_without_changing_raw_counts(
    tmp_path: Path,
) -> None:
    graph = tmp_path / "graph.json"
    _write_graph(graph, [_edge("AWS_KMSKeyAll")])

    raw_rows, _ = COMPARE_GRAPHS.collect_edge_counts(graph)
    awshound_rows, awshound_pairs = COMPARE_GRAPHS.collect_effective_edge_counts(
        graph,
        COMPARE_GRAPHS.AWSHOUND_META_EDGE_CONSTITUENTS,
    )
    openhound_rows, openhound_pairs = COMPARE_GRAPHS.collect_effective_edge_counts(
        graph,
        COMPARE_GRAPHS.OPENHOUND_META_EDGE_CONSTITUENTS,
    )

    assert raw_rows == {"AWS_KMSKeyAll": 1}
    assert awshound_rows["AWS_CanSelfGrantKMSOps"] == 1
    assert awshound_pairs["AWS_CanSelfGrantKMSOps"] == {
        (
            '{"match_by":"id","value":"principal"}',
            '{"match_by":"id","value":"bucket"}',
        )
    }
    assert "AWS_CanSelfGrantKMSOps" not in openhound_rows
    assert "AWS_CanSelfGrantKMSOps" not in openhound_pairs


def test_canonical_effective_edges_resolve_node_ids_to_arns(
    tmp_path: Path,
) -> None:
    graph = tmp_path / "graph.json"
    _write_graph(
        graph,
        [_edge("AWS_S3BucketRead")],
        nodes=[
            {
                "id": "principal",
                "kinds": ["AWS_User"],
                "properties": {"arn": "arn:aws:iam::123456789012:user/alice"},
            },
            {
                "id": "bucket",
                "kinds": ["AWS_S3Bucket"],
                "properties": {"arn": "arn:aws:s3:::example"},
            },
        ],
    )

    rows, pairs = COMPARE_GRAPHS.collect_canonical_effective_edge_counts(graph)

    assert rows["AWS_CanListBucket"] == 1
    assert pairs["AWS_CanListBucket"] == {
        (
            "arn:aws:iam::123456789012:user/alice",
            "arn:aws:s3:::example",
        )
    }


def test_s3_capability_baseline_separates_endpoint_shape_from_coverage() -> None:
    principal = "arn:aws:iam::123456789012:user/alice"
    bucket = "arn:aws:s3:::example"
    object_one = f"{bucket}/one"
    object_two = f"{bucket}/two"
    awshound = {
        "AWS_CanGetObject": {
            (principal, object_one),
            (principal, object_two),
        },
        "AWS_CanPutObject": {(principal, bucket)},
        "AWS_Contains": {(bucket, object_one)},
    }
    openhound = {
        "AWS_CanGetObject": {(principal, bucket)},
        "AWS_CanPutObject": {(principal, bucket)},
        "AWS_Contains": {(bucket, object_one)},
    }

    aws_baseline = COMPARE_GRAPHS.collect_s3_object_capability_baseline(awshound)
    open_baseline = COMPARE_GRAPHS.collect_s3_object_capability_baseline(openhound)

    assert aws_baseline["AWS_CanGetObject"]["bucket_endpoints"] == set()
    assert aws_baseline["AWS_CanGetObject"]["object_endpoints"] == {
        (principal, object_one),
        (principal, object_two),
    }
    assert open_baseline["AWS_CanGetObject"]["bucket_endpoints"] == {
        (principal, bucket)
    }
    assert (
        aws_baseline["AWS_CanGetObject"]["bucket_capabilities"]
        == open_baseline["AWS_CanGetObject"]["bucket_capabilities"]
        == {(principal, bucket)}
    )
    assert COMPARE_GRAPHS.s3_object_contains_pairs(awshound) == {(bucket, object_one)}


def test_s3_parent_bucket_normalization_supports_partitions_not_access_points() -> None:
    assert (
        COMPARE_GRAPHS.s3_parent_bucket_arn("arn:aws-us-gov:s3:::example/object")
        == "arn:aws-us-gov:s3:::example"
    )
    assert (
        COMPARE_GRAPHS.s3_parent_bucket_arn(
            "arn:aws:s3:us-east-1:123456789012:accesspoint/example/object/key"
        )
        is None
    )


def test_s3_capability_baseline_exposes_lost_parent_bucket_capability() -> None:
    principal = "arn:aws:iam::123456789012:user/alice"
    bucket = "arn:aws:s3:::example"
    awshound = {
        "AWS_CanDeleteObject": {(principal, f"{bucket}/object")},
    }

    aws_baseline = COMPARE_GRAPHS.collect_s3_object_capability_baseline(awshound)
    open_baseline = COMPARE_GRAPHS.collect_s3_object_capability_baseline({})
    aws_capabilities = aws_baseline["AWS_CanDeleteObject"]["bucket_capabilities"]
    open_capabilities = open_baseline["AWS_CanDeleteObject"]["bucket_capabilities"]

    assert aws_capabilities - open_capabilities == {(principal, bucket)}


def test_conditional_only_requires_every_edge_alternative_to_be_conditional(
    tmp_path: Path,
) -> None:
    graph = tmp_path / "graph.json"
    _write_graph(
        graph,
        [
            _edge(
                "AWS_CanDisableKMSKey",
                end="conditional-key",
                properties={
                    "conditions": '[{"operator":"StringEquals"}]',
                    "has_conditions": True,
                },
            ),
            _edge(
                "AWS_CanDisableKMSKey",
                end="mixed-key",
                properties={
                    "conditions": '[{"operator":"StringEquals"}]',
                    "has_conditions": True,
                },
            ),
            _edge(
                "AWS_CanDisableKMSKey",
                end="mixed-key",
                properties={"conditions": "", "has_conditions": False},
            ),
        ],
    )

    rows, pairs, conditional_only = COMPARE_GRAPHS.collect_canonical_effective_edges(
        graph,
        COMPARE_GRAPHS.OPENHOUND_META_EDGE_CONSTITUENTS,
    )

    assert rows == {"AWS_CanDisableKMSKey": 2}
    assert pairs["AWS_CanDisableKMSKey"] == {
        ("principal", "conditional-key"),
        ("principal", "mixed-key"),
    }
    assert conditional_only == {
        "AWS_CanDisableKMSKey": {("principal", "conditional-key")}
    }


def test_s3_graph_snapshot_normalizes_condition_evidence(tmp_path: Path) -> None:
    graph = tmp_path / "graph.json"
    object_arn = "arn:aws:s3:::example/secret.txt"
    _write_graph(
        graph,
        [
            _edge("AWS_Contains", start="bucket", end="object"),
            _edge(
                "AWS_CanGetObject",
                start="principal",
                end="object",
                properties={
                    "conditions": '{"b":2,"a":1}',
                    "has_conditions": True,
                },
            ),
        ],
        nodes=[
            {
                "id": "bucket",
                "kinds": ["AWS_S3Bucket"],
                "properties": {"arn": "arn:aws:s3:::example"},
            },
            {
                "id": "object",
                "kinds": ["AWS_S3Object"],
                "properties": {"arn": object_arn},
            },
        ],
    )

    snapshot = COMPARE_GRAPHS.collect_s3_graph_snapshot(graph)

    assert snapshot.object_nodes == {object_arn}
    assert snapshot.containment_edges == {
        ("arn:aws:s3:::example", object_arn)
    }
    assert snapshot.permission_edges == {
        (
            "AWS_CanGetObject",
            "principal",
            object_arn,
            '{"conditions":{"a":1,"b":2},"has_conditions":true}',
        )
    }


def test_account_root_policy_classification_finds_lambda_and_s3_patterns(
    tmp_path: Path,
) -> None:
    database = tmp_path / "lookup.duckdb"
    connection = duckdb.connect(str(database))
    connection.execute(
        """
        CREATE SCHEMA aws;
        CREATE TABLE aws.resource_policy_statements (
            statement_id VARCHAR,
            effect VARCHAR,
            policy_resource_arn VARCHAR,
            resource_type VARCHAR,
            statement_json JSON
        );
        INSERT INTO aws.resource_policy_statements VALUES
            ('lambda:0', 'Allow',
             'arn:aws:lambda:us-east-1:123456789012:function:example',
             'lambda:function',
             '{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::123456789012:root"},"Action":"lambda:InvokeFunction","Resource":"*"}'),
            ('s3:0', 'Allow', 'arn:aws:s3:::example', 's3:bucket',
             '{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::123456789012:root"},"Action":"s3:PutObject","Resource":"arn:aws:s3:::example/*"}');
        """
    )
    connection.close()
    grants = COMPARE_GRAPHS.load_root_policy_grants(database)
    user = "arn:aws:iam::123456789012:user/alice"
    other_user = "arn:aws:iam::210987654321:user/bob"
    function = "arn:aws:lambda:us-east-1:123456789012:function:example"
    bucket = "arn:aws:s3:::example"
    awshound = {
        "AWS_CanInvokeLambdaFunction": {(user, function), (other_user, function)},
        "AWS_CanPutObject": {(user, bucket)},
    }

    explained = COMPARE_GRAPHS.classify_account_root_policy_pairs(
        awshound,
        {},
        grants,
    )

    assert explained == {
        "AWS_CanInvokeLambdaFunction": {(user, function)},
        "AWS_CanPutObject": {(user, bucket)},
    }
