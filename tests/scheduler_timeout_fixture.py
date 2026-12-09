"""Spawn-safe local fixtures for test_scheduler_timeouts; never imported by production.

The scheduler's spawn context imports this file in each actual child. Installation
below configures only test seams: transport, resource selection, output root and
log observers. Service, dataflow, callbacks, DLT and exception formatters are real.
"""

import gzip
import hashlib
import importlib.metadata
import ipaddress
import json
import logging
import os
import platform
import socket
import sys
import threading
import time
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

ROOT = Path(os.environ["OHAWS_REPRO_ROOT"])
CASE = os.environ["OHAWS_REPRO_CASE"]
ACCOUNTS = ("111111111111", "222222222222")
REGION = "me-south-1"
SUMMARY = threading.Event()
KMS_STARTED = threading.Event()
KMS_LOGGED = threading.Event()
YIELDED = threading.Event()
LOCK = threading.Lock()


def event(kind: str, **fields: Any) -> None:
    """Append one atomic, credential-free sideband observation per process."""
    row = {"time_ns": time.monotonic_ns(), "pid": os.getpid(), "kind": kind, **fields}
    with LOCK, (ROOT / f"events-{os.getpid()}.jsonl").open("a") as stream:
        stream.write(json.dumps(row) + "\n")


def wait_for(signal: threading.Event, name: str) -> None:
    if not signal.wait(15):
        raise RuntimeError(f"Fixture watchdog expired waiting for {name}")


def guard_network() -> None:
    """Reject non-loopback socket connections, even from unexpected libraries."""
    connect = socket.socket.connect
    connect_ex = socket.socket.connect_ex

    def check(address: Any) -> None:
        if isinstance(address, tuple):
            try:
                local = ipaddress.ip_address(address[0]).is_loopback
            except ValueError:
                local = address[0] == "localhost"
            if not local:
                event("network_rejected", host=address[0])
                raise RuntimeError("Fixture forbids non-loopback traffic")

    def guarded_connect(sock: socket.socket, address: Any) -> None:
        check(address)
        return connect(sock, address)

    def guarded_connect_ex(sock: socket.socket, address: Any) -> int:
        check(address)
        return connect_ex(sock, address)

    socket.socket.connect = guarded_connect
    socket.socket.connect_ex = guarded_connect_ex


def install_logs() -> None:
    from openhound.core.logging import (
        OpenHoundJSONFormatter,
        OpenHoundTextFormatter,
        logger_override,
    )

    class Observer(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            message = record.getMessage()
            event("log", logger=record.name, level=record.levelname, message=message)
            if message == "AWS failed collection calls:":
                SUMMARY.set()
            if (
                record.levelno == logging.WARNING
                and "operation=kms:ListAliases" in message
                and "ConnectTimeoutError" in message
            ):
                KMS_LOGGED.set()

    handlers: list[logging.Handler] = []
    for suffix, formatter in (
        ("jsonl", OpenHoundJSONFormatter()),
        ("log", OpenHoundTextFormatter()),
    ):
        handler = logging.FileHandler(ROOT / f"process-{os.getpid()}.{suffix}")
        handler.setFormatter(formatter)
        handlers.append(handler)
    handlers.append(Observer())
    for name in ("", "dlt"):
        logger = logging.getLogger(name)
        logger.handlers = handlers.copy()
        logger.setLevel(logging.INFO)
        if name:
            logger.propagate = False
    set_handler = logger_override.set_handler

    def observe_extension(name: str) -> None:
        set_handler(name)
        logging.getLogger("dlt").handlers = handlers.copy()

    logger_override.set_handler = observe_extension


def xml_response(operation: str, body: str) -> bytes:
    return (
        f'<{operation}Response xmlns="http://fixture.local/">'
        f"<{operation}Result>{body}</{operation}Result>"
        "<ResponseMetadata><RequestId>fixture-request</RequestId></ResponseMetadata>"
        f"</{operation}Response>"
    ).encode()


def install_transport() -> None:
    from botocore.awsrequest import AWSResponse
    from botocore.exceptions import ConnectTimeoutError, ReadTimeoutError
    from botocore.httpsession import URLLib3Session

    serial_probe = os.environ.get("OHAWS_REPRO_SERIAL_PROBE") == "1"
    probe_lock = threading.Lock()
    probe_peer = threading.Event()
    probe_scope: tuple[str, str] | None = None
    probe_open = False

    def observe_regional_call(account: str, region: str, operation: str) -> None:
        nonlocal probe_scope, probe_open
        if not serial_probe or operation not in ("ListStackSets", "DescribeInstances"):
            return
        scope = (account, region)
        with probe_lock:
            first = probe_scope is None
            if first:
                probe_scope = scope
                probe_open = True
            elif probe_open and scope != probe_scope:
                event(
                    "regional_overlap",
                    blocked=probe_scope,
                    concurrent=scope,
                    operation=operation,
                )
                probe_peer.set()
        if first:
            event("regional_probe_started", scope=scope, operation=operation)
            probe_peer.wait(1.5)
            with probe_lock:
                probe_open = False
            event("regional_probe_finished", scope=scope)

    class Raw:
        def __init__(self, body: bytes):
            self.body = body

        def stream(self, **kwargs: Any) -> Iterator[bytes]:
            yield self.body

    def send(session: Any, request: Any) -> AWSResponse:
        # Signing still runs; only synthetic profile keys are used. Never log headers.
        auth = request.headers.get("Authorization", b"")
        if isinstance(auth, bytes):
            auth = auth.decode()
        credential = auth.split("Credential=")[1].split("/")
        account, region, service = credential[0], credential[2], credential[3]
        body = request.body or b""
        if isinstance(body, bytes):
            body = body.decode()
        params = parse_qs(body)
        target = request.headers.get("X-Amz-Target", b"")
        if isinstance(target, bytes):
            target = target.decode()
        operation = target.rsplit(".", 1)[-1] if target else params["Action"][0]
        payload = json.loads(body) if target else {}
        page = str(payload.get("NextToken", params.get("NextToken", [""])[0]))
        invocation = request.headers.get("amz-sdk-invocation-id", b"")
        retry = request.headers.get("amz-sdk-request", b"")
        if isinstance(invocation, bytes):
            invocation = invocation.decode()
        if isinstance(retry, bytes):
            retry = retry.decode()
        attempt = next(
            int(part.split("=", 1)[1])
            for part in retry.split(";")
            if part.strip().startswith("attempt=")
        )
        event(
            "request",
            account=account,
            region=region,
            service=service,
            operation=operation,
            page=page,
            invocation=invocation,
            attempt=attempt,
        )
        observe_regional_call(account, region, operation)
        active_case = CASE if not (ROOT / "followup").exists() else "healthy"
        if active_case == "unavailable" and operation == "GetCallerIdentity":
            event(
                "fault",
                account=account,
                region=region,
                operation=operation,
                page="before-records",
                invocation=invocation,
                attempt=attempt,
                error="RuntimeError",
            )
            raise RuntimeError("synthetic-secret-provider-response")
        if (
            active_case == "delayed"
            and operation == "ListAliases"
            and account == ACCOUNTS[0]
        ):
            event("delayed_read_started", account=account, region=region)
            time.sleep(0.15)
            event("delayed_read_finished", account=account, region=region)
            raise ConnectTimeoutError(endpoint_url=request.url)
        fatal = (
            account == ACCOUNTS[0]
            and page == "page-2"
            and (
                (
                    active_case in ("cloudformation", "shutdown")
                    and operation == "ListStackSets"
                )
                or (active_case == "ec2" and operation == "DescribeInstances")
            )
        )
        if fatal:
            wait_for(YIELDED, "inventory yield")
            if active_case == "shutdown":
                wait_for(KMS_STARTED, "independent KMS extraction")
            error_type = (
                ConnectTimeoutError if active_case == "ec2" else ReadTimeoutError
            )
            event(
                "fault",
                account=account,
                region=region,
                operation=operation,
                page=page,
                invocation=invocation,
                attempt=attempt,
                error=error_type.__name__,
            )
            raise error_type(endpoint_url=request.url)
        if (
            operation == "ListAliases"
            and active_case == "shutdown"
            and account == ACCOUNTS[0]
        ):
            event("kms_blocked", account=account, region=region)
            KMS_STARTED.set()
            wait_for(SUMMARY, "collection summary")
            event("kms_released_after_summary", attempt=attempt)
            raise ConnectTimeoutError(endpoint_url=request.url)
        status = 200
        headers: dict[str, str] = {}
        if operation == "GetCallerIdentity":
            data = xml_response(
                operation,
                f"<Account>{account}</Account><Arn>arn:aws:iam::{account}:root</Arn><UserId>fixture</UserId>",
            )
        elif operation == "DescribeRegions":
            enabled = (REGION,)
            if os.environ.get("OHAWS_REPRO_MULTI_REGION") == "1":
                enabled = (
                    (REGION, "us-east-1")
                    if account == ACCOUNTS[0]
                    else ("us-east-1", "eu-west-1")
                )
            items = "".join(
                f"<item><regionName>{name}</regionName></item>" for name in enabled
            )
            data = f"<DescribeRegionsResponse><regionInfo>{items}</regionInfo></DescribeRegionsResponse>".encode()
        elif operation == "ListStackSets":
            if not page:
                data = xml_response(
                    operation,
                    "<Summaries><member><StackSetName>fixture-stackset</StackSetName><StackSetId>fixture-id</StackSetId></member></Summaries><NextToken>page-2</NextToken>",
                )
            else:
                data = xml_response(operation, "<Summaries/>")
        elif operation == "DescribeStackSet":
            data = xml_response(
                operation,
                f"<StackSet><StackSetName>fixture-stackset</StackSetName><StackSetARN>arn:aws:cloudformation:{region}:{account}:stackset/fixture-id</StackSetARN></StackSet>",
            )
        elif operation == "DescribeInstances":
            instance = f"i-{account[:8]}"
            data = (
                (
                    "<DescribeInstancesResponse><reservationSet><item><instancesSet><item>"
                    f"<instanceId>{instance}</instanceId><instanceType>t3.micro</instanceType>"
                    "</item></instancesSet></item></reservationSet>"
                    + ("<nextToken>page-2</nextToken>" if not page else "")
                    + "</DescribeInstancesResponse>"
                ).encode()
                if not page
                else b"<DescribeInstancesResponse><reservationSet/></DescribeInstancesResponse>"
            )
        elif operation == "ListAliases":
            data = b'{"Aliases": []}'
        elif operation == "ListKeys":
            data = json.dumps(
                {
                    "Keys": [
                        {
                            "KeyId": "fixture-key",
                            "KeyArn": f"arn:aws:kms:{region}:{account}:key/fixture-key",
                        }
                    ]
                }
            ).encode()
        elif operation == "DescribeKey":
            data = json.dumps(
                {
                    "KeyMetadata": {
                        "KeyId": "fixture-key",
                        "Arn": f"arn:aws:kms:{region}:{account}:key/fixture-key",
                    }
                }
            ).encode()
        elif operation == "ListResourceTags":
            data = b'{"Tags": []}'
        elif operation == "GetKeyPolicy":
            data = b"{}"
        elif operation == "ListGrants":
            data = b'{"Grants": []}'
        elif operation == "GetKeyRotationStatus":
            data = b'{"KeyRotationEnabled": false}'
        else:
            raise AssertionError(f"Unexpected fixture API: {service}:{operation}")
        return AWSResponse(request.url, status, headers, Raw(data))

    URLLib3Session.send = send


def install_resources() -> None:
    from openhound.scheduler import dataflow

    from openhound_aws import source
    from openhound_aws.resources.cloudformation import cloudformation_stack_sets
    from openhound_aws.resources.ec2 import ec2_instances
    from openhound_aws.resources.kms import kms_keys

    def yielded(row: Any) -> Any:
        if hasattr(row, "model_dump"):
            record = row.model_dump(by_alias=True)
        else:
            record = row
        arn = (
            getattr(row, "arn", None)
            or record.get("Arn")
            or record.get("StackSet", {}).get("StackSetARN")
        )
        event("yield", record=record, arn=arn)
        inventory = "Instance" if CASE == "ec2" else "StackSet"
        if record.get("AccountId") == ACCOUNTS[0] and inventory in record:
            YIELDED.set()
        return row

    def cf_group(regions: Any, auth: Any) -> tuple[Any, ...]:
        return ((regions | cloudformation_stack_sets(auth)).add_map(yielded),)

    def ec2_group(regions: Any, auth: Any) -> tuple[Any, ...]:
        return ((regions | ec2_instances(auth)).add_map(yielded),)

    def kms_group(regions: Any, auth: Any) -> tuple[Any, ...]:
        return (
            ((regions | kms_keys(auth)).add_map(yielded),)
            if CASE in ("shutdown", "delayed")
            else ()
        )

    source.cloudformation_resources = cf_group
    source.ec2_resources = ec2_group
    source.kms_resources = kms_group
    for group in (
        "lambda_resources",
        "ssm_resources",
        "s3_resources",
        "iam_resources",
        "eks_resources",
        "organization_resources",
    ):
        setattr(source, group, lambda *args, **kwargs: ())

    # Remap the framework's fixed /tmp/openhound output without replacing dataflow.
    def fixture_path(value: str) -> Path:
        return ROOT / "output" if value == "/tmp/openhound" else Path(value)

    dataflow.Path = fixture_path

    if CASE == "shutdown":
        collect = dataflow.collect

        def collect_with_late_observation(extension: Any) -> list[str]:
            try:
                return collect(extension)
            finally:
                # Keep the fixture child alive long enough to observe the released worker.
                # The collector's exception still reaches the real scheduler unchanged.
                if KMS_STARTED.is_set() and SUMMARY.is_set():
                    wait_for(KMS_LOGGED, "late KMS failure")

        dataflow.collect = collect_with_late_observation


def install() -> None:
    guard_network()
    install_logs()
    install_transport()
    install_resources()
    versions = {
        dist.metadata["Name"]: dist.version
        for dist in importlib.metadata.distributions()
    }
    expected = {
        "openhound": "0.5.1",
        "openhound-aws": os.environ["OHAWS_REPRO_COLLECTOR_VERSION"],
        "dlt": "1.26.0",
        "botocore": "1.43.127",
        "boto3": "1.43.127",
        "click": "8.3.3",
        "typer": "0.25.1",
    }
    assert all(versions.get(name) == version for name, version in expected.items()), (
        versions
    )
    import dlt
    import openhound

    import openhound_aws

    event(
        "runtime",
        python=sys.version,
        platform=platform.platform(),
        versions=versions,
        imports={m.__name__: m.__file__ for m in (dlt, openhound, openhound_aws)},
    )


# ProcessPoolExecutor uses spawn (max_tasks_per_child=1); child setup runs here.
install()


def job(job_id: int) -> dict[str, Any]:
    date = "2026-01-01T00:00:00Z"
    return {
        "id": job_id,
        "client_id": "fixture",
        "client_name": "fixture",
        "event_id": None,
        "execution_time": date,
        "status": 0,
        "status_message": "fixture",
        "session_collection": False,
        "local_group_collection": False,
        "ad_structure_collection": False,
        "cert_services_collection": False,
        "ca_registry_collection": False,
        "dc_registry_collection": False,
        "all_trusted_domains": False,
        "domain_controller": None,
        "start_time": date,
        "end_time": date,
        "created_at": date,
        "updated_at": date,
        "deleted_at": date,
        "log_path": None,
        "event_title": "fixture",
        "last_ingest": date,
    }


def main() -> None:
    if os.environ.get("OHAWS_REPRO_CLI") == "1":
        from openhound.main import app

        sys.argv = [
            "openhound",
            "collect",
            "aws",
            str(ROOT / "output"),
            "--progress",
            "log",
        ]
        app()
        return
    from openhound.scheduler.service import Service

    outcomes: list[dict[str, Any]] = []
    ids = [73001] if CASE == "healthy" else [73001, 73002]
    current = job(ids[0])
    service: Service

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:
            pass

        def handle_request(self) -> None:
            nonlocal current
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length)
            event("bhe_request", method=self.command, path=self.path, bytes=length)
            if self.path.endswith("/available"):
                response = (
                    {"data": [job(ids.pop(0))] if ids else []}
                    if "/jobs/" in self.path
                    else {"data": []}
                )
            elif self.path.endswith("/start"):
                current = job(json.loads(body)["id"])
                response = {"data": current}
            elif self.path.endswith("/current"):
                response = {"data": current}
            elif self.path.endswith("/end"):
                outcome = {"job_id": current["id"], **json.loads(body)}
                output = ROOT / "output"
                collect = ROOT / "dlt" / "pipelines" / "aws_collect"
                event(
                    "job_end",
                    **outcome,
                    output_files=sorted(
                        str(p.relative_to(ROOT))
                        for p in output.rglob("*")
                        if p.is_file()
                    ),
                    extract_files=sorted(
                        str(p.relative_to(ROOT)) for p in collect.rglob("*.jsonl.gz")
                    ),
                )
                outcomes.append(outcome)
                if current["id"] == 73001 and CASE != "healthy":
                    (ROOT / "followup").touch()
                else:
                    service.exit = True
                response = {"data": current}
            elif self.path == "/api/v2/ingest":
                content = (
                    gzip.decompress(body)
                    if self.headers.get("Content-Encoding") == "gzip"
                    else body
                )
                with (ROOT / "uploads.jsonl").open("ab") as stream:
                    stream.write(content + b"\n")
                graph = json.loads(content)["graph"]
                event(
                    "upload_accepted",
                    job_id=current["id"],
                    bytes=len(content),
                    sha256=hashlib.sha256(content).hexdigest(),
                    node_ids=[node["id"] for node in graph["nodes"]],
                )
                response = {}
            elif self.path == "/api/v2/clients/update":
                response = {}
            else:
                event("unexpected_bhe_path", path=self.path)
                self.send_error(404)
                return
            data = json.dumps(response).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        do_GET = handle_request
        do_POST = handle_request
        do_PUT = handle_request

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()
    url = f"http://127.0.0.1:{server.server_port}"
    os.environ["DESTINATION__BLOODHOUNDENTERPRISE__URL"] = url
    os.environ["DESTINATION__BLOODHOUNDENTERPRISE__TOKEN_ID"] = "fixture"
    os.environ["DESTINATION__BLOODHOUNDENTERPRISE__TOKEN_KEY"] = "fixture"
    service = Service(url, "fixture", "fixture", "aws", log_base_path=ROOT)
    service.interval = 0.05
    watchdog = threading.Timer(70, lambda: setattr(service, "exit", True))
    watchdog.start()
    try:
        service.start()
    finally:
        watchdog.cancel()
        server.shutdown()
        server.server_close()
        server_thread.join(2)
        event("cleanup", server_alive=server_thread.is_alive())
    (ROOT / "outcomes.json").write_text(json.dumps(outcomes, indent=2))
    assert len(outcomes) == (1 if CASE == "healthy" else 2), outcomes


if __name__ == "__main__":
    main()
