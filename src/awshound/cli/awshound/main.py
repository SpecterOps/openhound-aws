"""CLI entry point for awshound."""

from __future__ import annotations

import argparse
import logging
import os
import shutil
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

import boto3
import botocore.exceptions

from awshound.cli.awshound._parser import build_parser
from awshound.core.graph.edges import ALL_EDGE_PROCESSORS
from awshound.core.ingestion import (
    COLLECTOR_REGISTRY,
    get_available_collector_names,
    resolve_collectors,
)
from awshound.core.ingestion.awslambda import LambdaCollector
from awshound.core.ingestion.cloudformation import CloudFormationCollector
from awshound.core.ingestion.ec2 import EC2Collector
from awshound.core.ingestion.eks import EKSCollector
from awshound.core.ingestion.iam import IAMCollector
from awshound.core.ingestion.input_dir import ingest_directory
from awshound.core.ingestion.kms import KMSCollector
from awshound.core.ingestion.organizations import OrganizationsCollector
from awshound.core.ingestion.s3 import S3Collector
from awshound.core.ingestion.ssm import SSMCollector
from awshound.core.models.account_data import AccountDataStore
from awshound.core.models.edge_categories import (
    EDGE_CATEGORIES,
    get_categories_for_edge_kinds,
    resolve_edge_selection,
)
from awshound.core.models.s3_filter import S3FilterConfig
from awshound.runtime.builder import GraphBuilder
from awshound.runtime.metrics import NoopMetrics, PipelineMetrics
from awshound.runtime.pipeline import (
    PHASE_COLLECTION,
    PHASE_WRAP,
    PipelineRunner,
    StateSchemaMismatch,
)

logger = logging.getLogger(__name__)


def _get_edge_processor_info() -> dict[str, list[dict[str, str]]]:
    """Discover edge processors from the codebase.

    Returns:
        Dict mapping category names to lists of edge info dicts with keys:
        - edge_kind: The EdgeKind value
        - processor: The processor class name
    """
    # Map edge processors to their source categories based on module path
    category_map = {
        "structural": [],
        "iam_manipulation": [],
        "credential": [],
        "role_trust_and_federation": [],
        "s3": [],
        "kms": [],
        "ssm": [],
        "lambda": [],
        "ec2": [],
        "cloudformation": [],
        "eks": [],
    }

    for processor_cls in ALL_EDGE_PROCESSORS:
        # Get the module path to determine category
        module = processor_cls.__module__
        edge_kind = processor_cls().edge_kind

        info = {
            "edge_kind": edge_kind,
            "processor": processor_cls.__name__,
        }

        # Categorize based on module path
        if "structural" in module:
            category_map["structural"].append(info)
        elif "iam_manipulation" in module:
            category_map["iam_manipulation"].append(info)
        elif "credential" in module:
            category_map["credential"].append(info)
        elif "role_trust_and_federation" in module:
            category_map["role_trust_and_federation"].append(info)
        elif ".s3." in module:
            category_map["s3"].append(info)
        elif ".kms." in module:
            category_map["kms"].append(info)
        elif ".ssm." in module:
            category_map["ssm"].append(info)
        elif ".awslambda." in module:
            category_map["lambda"].append(info)
        elif "graph.edges.ec2." in module:
            category_map["ec2"].append(info)
        elif ".cloudformation." in module:
            category_map["cloudformation"].append(info)
        elif ".eks." in module:
            category_map["eks"].append(info)

    return category_map


def _print_edges() -> None:
    """Print available edge categories and processors discovered from codebase."""
    edge_info = _get_edge_processor_info()

    total_processors = sum(len(edges) for edges in edge_info.values())

    print("=" * 70)
    print("EDGE PROCESSORS (discovered from codebase)")
    print("=" * 70)
    print(f"Total: {total_processors} processors")
    print()

    for category, edges in edge_info.items():
        print(f"\n{category}/ ({len(edges)} processors)")
        print("-" * 50)

        for edge in sorted(edges, key=lambda x: x["edge_kind"]):
            print(f"  {edge['edge_kind']}")
            print(f"        -> {edge['processor']}")

    print()
    print("=" * 70)
    print("EDGE CATEGORIES (for --edges/--exclude-edges)")
    print("=" * 70)

    for name, kinds in EDGE_CATEGORIES.items():
        print(f"  {name} ({len(kinds)} edges)")


def _print_collectors() -> None:
    """Print available collectors and their supported edge categories."""
    print("=" * 70)
    print("AVAILABLE COLLECTORS")
    print("=" * 70)
    print()

    for name in get_available_collector_names():
        cls = COLLECTOR_REGISTRY[name]
        categories = cls().supported_edge_categories
        print(f"  {name}")
        print(f"    edge categories: {', '.join(categories)}")

    print()


def _build_session_kwargs(args: argparse.Namespace) -> dict:
    """Build ``boto3.Session`` constructor kwargs from CLI args.

    Returns a dict suitable for ``boto3.Session(**kwargs)``.  Uses the first
    ``--profile`` if given, otherwise falls back to explicit keys.
    """
    if args.profiles:
        return {"profile_name": args.profiles[0]}
    kwargs: dict = {
        "aws_access_key_id": args.access_key_id,
        "aws_secret_access_key": args.secret_access_key,
    }
    if args.session_token:
        kwargs["aws_session_token"] = args.session_token
    return kwargs


def _discover_org_accounts(
    session_kwargs: dict,
) -> tuple[str, list[str]]:
    """Return ``(management_account_id, [child_account_ids])``.

    Uses the caller's identity to determine the management account, then
    ``organizations:ListAccounts`` to enumerate active child accounts.
    """
    session = boto3.Session(**session_kwargs)
    sts = session.client("sts")
    caller = sts.get_caller_identity()
    mgmt_account_id = caller["Account"]

    org_client = session.client("organizations")
    child_ids: list[str] = []
    paginator = org_client.get_paginator("list_accounts")
    for page in paginator.paginate():
        for account in page["Accounts"]:
            if account["Status"] == "ACTIVE" and account["Id"] != mgmt_account_id:
                child_ids.append(account["Id"])

    return mgmt_account_id, child_ids


def _assume_role_credentials(
    session_kwargs: dict,
    account_id: str,
    role_name: str,
) -> dict | None:
    """Assume *role_name* in *account_id* and return temporary credential kwargs.

    Returns a dict with ``access_key_id``, ``secret_access_key``, and
    ``session_token`` keys suitable for passing to ``collector.fetch()``, or
    ``None`` if the assume-role call fails.
    """

    session = boto3.Session(**session_kwargs)
    sts = session.client("sts")
    role_arn = f"arn:aws:iam::{account_id}:role/{role_name}"
    try:
        response = sts.assume_role(
            RoleArn=role_arn,
            RoleSessionName="awshound-org-collection",
        )
    except (botocore.exceptions.ClientError, botocore.exceptions.BotoCoreError):
        logger.warning("Failed to assume role %s — skipping account %s", role_arn, account_id)
        return None

    creds = response["Credentials"]
    return {
        "access_key_id": creds["AccessKeyId"],
        "secret_access_key": creds["SecretAccessKey"],
        "session_token": creds["SessionToken"],
    }


def _run_collectors(
    collectors: dict,
    store: AccountDataStore,
    credential_kwargs: dict,
    save_raw: Path | None,
    label: str,
    *,
    max_objects_per_bucket: int = 1000,
    s3_filter: S3FilterConfig | None = None,
    max_workers: int = 1,
    metrics: PipelineMetrics | NoopMetrics | None = None,
    runner: PipelineRunner | None = None,
    expected_account_id: str | None = None,
) -> None:
    """Run *collectors* with the given credentials and add results to *store*.

    Uses a scatter-gather pattern: fetch all collectors in parallel,
    then add results to the store sequentially on the calling thread.

    Parameters
    ----------
    collectors:
        Mapping of ``service_name → collector_instance``.
    store:
        The shared :class:`AccountDataStore`.
    credential_kwargs:
        Keyword arguments forwarded to each collector's ``fetch()`` method
        (e.g. ``profile_name`` or explicit key/secret/token).
    save_raw:
        Optional directory for writing raw responses.
    label:
        Human-readable label for log messages (e.g. ``"profile=prod"``
        or ``"account=123456789012"``).
    max_objects_per_bucket:
        Maximum number of objects to list per S3 bucket. Forwarded to
        ``S3Collector.fetch()``.
    max_workers:
        Number of parallel threads for fetching. Set to 1 for sequential.
    runner:
        Optional :class:`PipelineRunner`. When supplied, any
        ``(expected_account_id, service)`` pair that DuckDB's
        ``collection_status`` table already records as complete is
        skipped. The state-file is *not* mirrored for collection — the
        DuckDB row is the authoritative resume signal.
    expected_account_id:
        Hint used together with *runner* to skip already-collected
        services. Only meaningful for org-role and other flows where the
        target account is known up-front.
    """
    # Mapping from collector type to AccountDataStore method name.
    # IAMCollector and OrganizationsCollector are handled as special cases below.
    _collector_store_methods: dict[type, str] = {
        EC2Collector: "add_ec2_data",
        S3Collector: "add_s3_data",
        KMSCollector: "add_kms_data",
        SSMCollector: "add_ssm_data",
        LambdaCollector: "add_lambda_data",
        CloudFormationCollector: "add_cloudformation_data",
        EKSCollector: "add_eks_data",
    }

    # --- Resume: skip collectors whose (account, service) row already exists. ---
    active_collectors: dict[str, object] = {}
    if runner is not None and expected_account_id is not None:
        for name, collector in collectors.items():
            if isinstance(collector, OrganizationsCollector):
                # Organizations is keyed off the org_id and is cheap to redo;
                # always run when requested. The runner has no per-service
                # signal for it yet.
                active_collectors[name] = collector
                continue
            if runner.needs_collection(store._store, expected_account_id, name):
                active_collectors[name] = collector
            else:
                logger.info(
                    "Skipping collector %s for %s (already collected)", name, label
                )
    else:
        active_collectors = dict(collectors)

    if not active_collectors:
        return

    def _fetch_one(name: str, collector: object) -> tuple[str, object, object, float]:
        """Fetch data from a single collector. Returns (name, collector, data, elapsed)."""
        fetch_kwargs = dict(credential_kwargs)
        if isinstance(collector, S3Collector):
            fetch_kwargs["max_objects_per_bucket"] = max_objects_per_bucket
            if s3_filter is not None:
                fetch_kwargs["s3_filter"] = s3_filter
        t0 = time.monotonic()
        data = collector.fetch(**fetch_kwargs)
        elapsed = time.monotonic() - t0
        return name, collector, data, elapsed

    # --- Scatter: fetch all collectors in parallel ---
    results: list[tuple[str, object, object, float]] = []
    if max_workers <= 1 or len(active_collectors) <= 1:
        for name, collector in active_collectors.items():
            try:
                results.append(_fetch_one(name, collector))
            except (botocore.exceptions.ClientError, botocore.exceptions.BotoCoreError):
                logger.warning("Collector %s failed for %s — skipping", name, label)
    else:
        with ThreadPoolExecutor(max_workers=min(max_workers, len(active_collectors))) as executor:
            futures = {
                executor.submit(_fetch_one, name, collector): name
                for name, collector in active_collectors.items()
            }
            for future in as_completed(futures):
                name = futures[future]
                try:
                    results.append(future.result())
                except (botocore.exceptions.ClientError, botocore.exceptions.BotoCoreError):
                    logger.warning("Collector %s failed for %s — skipping", name, label)

    for name, _, _, elapsed in results:
        logger.info("Collector %s completed in %.2fs", name, elapsed)
        if metrics is not None:
            metrics.record_child(name, elapsed)

    # --- Gather: add results to store sequentially ---
    for name, collector, data, _ in results:
        if isinstance(collector, IAMCollector):
            acct_id = store.add_from_auth_details(data)
            if save_raw:
                collector.save_to_file(data, save_raw / f"{acct_id}_{name}.json")
            if runner is not None:
                runner.mark_collection_done(acct_id, name)
        elif isinstance(collector, OrganizationsCollector):
            store.add_organization_data(data)
            if save_raw:
                collector.save_to_file(data, save_raw / "organizations.json")
        else:
            method_name = _collector_store_methods.get(type(collector))
            if method_name:
                store_kwargs: dict = {}
                if isinstance(collector, S3Collector):
                    store_kwargs["s3_filter"] = s3_filter
                getattr(store, method_name)(data, **store_kwargs)
                if save_raw:
                    acct_id = data.get("AccountId", "unknown")
                    collector.save_to_file(data, save_raw / f"{acct_id}_{name}.json")
                if runner is not None:
                    acct_id = data.get("AccountId", "unknown")
                    runner.mark_collection_done(acct_id, name)




def _configure_logging(args: argparse.Namespace) -> None:
    """Set the root log level from ``-v`` / ``-vv``."""
    level = {0: logging.WARNING, 1: logging.INFO}.get(args.verbose, logging.DEBUG)
    logging.basicConfig(level=level, format="%(levelname)s: %(message)s")


def _make_metrics(args: argparse.Namespace) -> PipelineMetrics | NoopMetrics:
    """Return a recording metrics collector when ``--metrics-file`` is set, else a no-op."""
    return PipelineMetrics() if args.metrics_file is not None else NoopMetrics()


def _validate_args(args: argparse.Namespace, parser: argparse.ArgumentParser) -> bool:
    """Validate the parsed args and return whether the user wants an upload.

    Calls ``parser.error`` (which ``sys.exit``s) on any failure; otherwise
    returns ``True`` iff ``--upload`` or ``--upload-icons`` was passed.
    """
    has_explicit_keys = args.access_key_id is not None or args.secret_access_key is not None
    has_any_file_input = args.org_data_file is not None or any(
        getattr(args, attr, None)
        for attr in (
            "ec2_data_files", "s3_data_files", "kms_data_files", "ssm_data_files",
            "lambda_data_files", "cloudformation_data_files", "eks_data_files",
        )
    )
    if not (args.input_files or args.input_dir or args.profiles
            or has_explicit_keys or has_any_file_input):
        parser.error(
            "At least one of --gaad, --input-dir, --org-data, --profile, or "
            "--access-key-id/--secret-access-key is required."
        )

    if args.access_key_id and not args.secret_access_key:
        parser.error("--secret-access-key is required when --access-key-id is provided.")
    if args.secret_access_key and not args.access_key_id:
        parser.error("--access-key-id is required when --secret-access-key is provided.")
    if args.session_token and not args.access_key_id:
        parser.error("--session-token requires --access-key-id and --secret-access-key.")

    if args.org_role is not None and not args.profiles and not has_explicit_keys:
        parser.error("--org-role requires --profile or --access-key-id/--secret-access-key.")

    if args.keep_workdir and args.workdir is None:
        parser.error("--keep-workdir requires --workdir.")
    if args.skip_ingest and args.workdir is None:
        parser.error(
            "--skip-ingest requires --workdir (the DuckDB store with "
            "previously-ingested data)."
        )
    if args.save_raw is not None and args.workdir is not None:
        logger.warning(
            "--save-raw is redundant when --workdir is supplied; the DuckDB "
            "store in %s is the durable record. The flag is honored for "
            "back-compat but will be removed in a future release.",
            args.workdir,
        )

    wants_upload = bool(args.upload or args.upload_icons_file)
    if wants_upload:
        if not args.bloodhound_url:
            parser.error("--bloodhound-url is required with --upload or --upload-icons.")
        if not args.token_id:
            parser.error("--token-id is required with --upload or --upload-icons.")
        if not args.token_key:
            parser.error("--token-key is required with --upload or --upload-icons.")
    if args.bloodhound_url and not wants_upload:
        parser.error("--bloodhound-url requires --upload or --upload-icons.")

    return wants_upload


def _resolve_runtime_config(
    args: argparse.Namespace, parser: argparse.ArgumentParser
) -> tuple[set, S3FilterConfig, int, dict]:
    """Resolve edge selection, S3 filter, worker count, and active collectors."""
    try:
        edge_kinds = resolve_edge_selection(args.edges, args.exclude_edges)
    except ValueError as exc:
        parser.error(str(exc))
    logger.debug("Resolved %d edge kinds", len(edge_kinds))

    try:
        s3_filter = S3FilterConfig.from_file(args.s3_filter_file)
        logger.info("Loaded S3 filter config from %s", args.s3_filter_file)
    except (ValueError, OSError) as exc:
        parser.error(f"Invalid --s3-filter file: {exc}")

    max_workers = args.workers if args.workers is not None else min(os.cpu_count() or 4, 8)
    logger.debug("Using %d worker(s)", max_workers)

    edge_categories_needed = get_categories_for_edge_kinds(edge_kinds)
    try:
        collector_classes = resolve_collectors(args.collectors, edge_categories_needed)
    except ValueError as exc:
        parser.error(str(exc))
    collectors: dict = {}
    for cls in collector_classes:
        instance = cls()
        collectors[instance.service_name] = instance
    logger.debug("Active collectors: %s", ", ".join(sorted(collectors.keys())))

    return edge_kinds, s3_filter, max_workers, collectors


def _open_runner(
    args: argparse.Namespace, parser: argparse.ArgumentParser
) -> PipelineRunner | None:
    """Open the workdir-backed resume runner when ``--workdir`` is set."""
    if args.workdir is None:
        return None
    try:
        runner = PipelineRunner(workdir=args.workdir, keep_workdir=args.keep_workdir)
    except StateSchemaMismatch as exc:
        parser.error(str(exc))
    logger.info(
        "Workdir %s%s", runner.workdir, " (keep-workdir)" if runner.keep_workdir else ""
    )
    if runner.phase_complete(PHASE_WRAP):
        logger.info(
            "Phase '%s' already complete in %s — output.json already wrapped",
            PHASE_WRAP, runner.workdir,
        )
    return runner


def _open_store(runner: PipelineRunner | None) -> AccountDataStore:
    """Open the in-memory query layer, optionally backed by the runner's DuckDB."""
    if runner is not None:
        return AccountDataStore(store=runner.open_store())
    return AccountDataStore()


def _ingest_from_files(
    args: argparse.Namespace,
    store: AccountDataStore,
    collectors: dict,
    s3_filter: S3FilterConfig,
    max_workers: int,
) -> None:
    """Load every pre-fetched data file the user passed on the CLI.

    Covers ``--gaad`` (explicit GAAD files), ``--input-dir`` (content-routed
    directory walk), ``--org-data`` (Organizations JSON), and the per-service
    ``--<service>-data`` flags.

    Honors ``--skip-ingest`` by short-circuiting before any file is opened —
    the caller has asserted the workdir's DuckDB store is already populated.
    """
    if args.skip_ingest:
        logger.info("--skip-ingest set: bypassing ingestion (using existing workdir data)")
        return
    if args.input_files:
        if "iam" in collectors:
            iam_collector = collectors["iam"]
        else:
            iam_collector = IAMCollector()
            logger.info("Auto-enabled IAM collector for file loading")
        store.add_many(iam_collector.load_many(args.input_files))

    if args.input_dir:
        ingest_directory(args.input_dir, store, s3_filter, max_workers=max_workers)

    if args.org_data_file:
        org_collector = collectors.get("organizations", OrganizationsCollector())
        store.add_organization_data(org_collector.load_from_file(args.org_data_file))

    _file_loaders: list[tuple[str, str, type, str]] = [
        ("ec2_data_files", "ec2", EC2Collector, "add_ec2_data"),
        ("s3_data_files", "s3", S3Collector, "add_s3_data"),
        ("kms_data_files", "kms", KMSCollector, "add_kms_data"),
        ("ssm_data_files", "ssm", SSMCollector, "add_ssm_data"),
        ("lambda_data_files", "lambda", LambdaCollector, "add_lambda_data"),
        ("cloudformation_data_files", "cloudformation", CloudFormationCollector, "add_cloudformation_data"),
        ("eks_data_files", "eks", EKSCollector, "add_eks_data"),
    ]
    for attr_name, service_name, collector_cls, store_method in _file_loaders:
        files = getattr(args, attr_name, None)
        if not files:
            continue
        collector = collectors.get(service_name, collector_cls())
        for f in files:
            data = collector.load_from_file(f)
            store_kwargs: dict = {}
            if collector_cls is S3Collector:
                store_kwargs["s3_filter"] = s3_filter
            getattr(store, store_method)(data, **store_kwargs)


def _run_org_role_collection(
    args: argparse.Namespace,
    store: AccountDataStore,
    collectors: dict,
    s3_filter: S3FilterConfig,
    max_workers: int,
    metrics: PipelineMetrics | NoopMetrics,
    runner: PipelineRunner | None,
) -> None:
    """Drive the ``--org-role`` cross-account fetch: discover org accounts,
    collect the management account, then assume the role into each child."""
    session_kwargs = _build_session_kwargs(args)
    logger.info("Discovering organization accounts …")
    mgmt_id, child_ids = _discover_org_accounts(session_kwargs)
    logger.info("Management account %s with %d child account(s)", mgmt_id, len(child_ids))

    if args.profiles:
        mgmt_cred_kwargs: dict = {"profile_name": args.profiles[0]}
    else:
        mgmt_cred_kwargs = {
            "access_key_id": args.access_key_id,
            "secret_access_key": args.secret_access_key,
            "session_token": args.session_token,
        }

    logger.info("Collecting from management account %s", mgmt_id)
    _run_collectors(
        collectors, store, mgmt_cred_kwargs, args.save_raw, f"account={mgmt_id}",
        max_objects_per_bucket=args.max_objects_per_bucket,
        s3_filter=s3_filter, max_workers=max_workers,
        metrics=metrics, runner=runner, expected_account_id=mgmt_id,
    )

    child_collectors = {
        name: inst for name, inst in collectors.items()
        if not isinstance(inst, OrganizationsCollector)
    }
    for child_id in child_ids:
        # Skip the assume-role round-trip when DuckDB already records every
        # collector for this child as complete.
        if runner is not None and all(
            not runner.needs_collection(store._store, child_id, svc)
            for svc in child_collectors
        ):
            logger.info("Skipping assume-role for account %s (all collectors complete)", child_id)
            continue
        creds = _assume_role_credentials(session_kwargs, child_id, args.org_role)
        if creds is None:
            continue
        logger.info("Collecting from child account %s", child_id)
        _run_collectors(
            child_collectors, store, creds, args.save_raw, f"account={child_id}",
            max_objects_per_bucket=args.max_objects_per_bucket,
            s3_filter=s3_filter, max_workers=max_workers,
            metrics=metrics, runner=runner, expected_account_id=child_id,
        )


def _run_live_collection(
    args: argparse.Namespace,
    store: AccountDataStore,
    collectors: dict,
    s3_filter: S3FilterConfig,
    max_workers: int,
    metrics: PipelineMetrics | NoopMetrics,
    runner: PipelineRunner | None,
) -> None:
    """Run live AWS collection: ``--org-role`` if set, otherwise per-profile
    and/or explicit-keys collectors."""
    if runner is not None and runner.phase_complete(PHASE_COLLECTION):
        logger.info("Phase '%s' already complete — skipping live fetch", PHASE_COLLECTION)
        return

    if runner is not None:
        runner.enter_phase(PHASE_COLLECTION)

    with metrics.phase("collection"):
        if args.org_role is not None:
            _run_org_role_collection(
                args, store, collectors, s3_filter, max_workers, metrics, runner,
            )
        else:
            for profile in args.profiles:
                _run_collectors(
                    collectors, store, {"profile_name": profile},
                    args.save_raw, f"profile={profile}",
                    max_objects_per_bucket=args.max_objects_per_bucket,
                    s3_filter=s3_filter, max_workers=max_workers,
                    metrics=metrics, runner=runner,
                )
            if args.access_key_id:
                _run_collectors(
                    collectors, store,
                    {
                        "access_key_id": args.access_key_id,
                        "secret_access_key": args.secret_access_key,
                        "session_token": args.session_token,
                    },
                    args.save_raw, "explicit-keys",
                    max_objects_per_bucket=args.max_objects_per_bucket,
                    s3_filter=s3_filter, max_workers=max_workers,
                    metrics=metrics, runner=runner,
                )

    if runner is not None:
        runner.mark_phase_complete(PHASE_COLLECTION)


def _summarize_accounts(store: AccountDataStore) -> None:
    """Log per-account principal counts after all ingest is done."""
    logger.info("Loaded %d account(s)", len(store))
    for acct_id, acct in store.items():
        logger.info(
            "Account %s: %d users, %d groups, %d roles, %d policies",
            acct_id,
            len(acct.get("UserDetailList", [])),
            len(acct.get("GroupDetailList", [])),
            len(acct.get("RoleDetailList", [])),
            len(acct.get("Policies", [])),
        )


def _build_graph(
    store: AccountDataStore,
    edge_kinds: set,
    max_workers: int,
    metrics: PipelineMetrics | NoopMetrics,
    runner: PipelineRunner | None,
    metrics_dump_path: Path | None = None,
) -> GraphBuilder:
    """Construct the OpenGraph via ``GraphBuilder`` and snapshot post-build RSS."""
    logger.info("▸ Building graph from %d account(s)", len(store))
    builder = GraphBuilder(store)
    builder.register_defaults()
    with metrics.phase("graph_build"):
        builder.build(
            edge_kinds=edge_kinds, max_workers=max_workers,
            metrics=metrics, runner=runner,
            metrics_dump_path=metrics_dump_path,
            # CLI never reads ``builder._graph`` after build; ``export()``
            # streams from the workdir. Skipping rehydration is what keeps
            # the no-``--workdir`` path from doubling peak RSS at the end
            # of the build (and OOMing on large account sets).
            rehydrate_in_memory=False,
        )
    metrics.snapshot_rss("post_build")
    return builder


def _record_graph_metrics(
    metrics: PipelineMetrics | NoopMetrics,
    store: AccountDataStore,
    builder: GraphBuilder,
    runner: PipelineRunner | None,
) -> None:
    """Record account / node / edge counts. The CLI no longer rehydrates
    the in-memory graph on the runner=None path, so counts always come
    from shard line-counts on disk (the builder's ``_workdir``)."""
    metrics.set("accounts", len(store))
    workdir = runner.workdir if runner is not None else builder._workdir
    if workdir is not None:
        nodes_dir = workdir / "nodes"
        consolidated = workdir / "edges.consolidated.ndjson"
        node_count = 0
        for shard in nodes_dir.glob("*.ndjson"):
            with shard.open() as f:
                node_count += sum(1 for ln in f if ln.strip())
        edge_count = 0
        if consolidated.is_file():
            with consolidated.open() as f:
                edge_count = sum(1 for ln in f if ln.strip())
        metrics.set("nodes", node_count)
        metrics.set("edges", edge_count)
    else:
        # Fallback for the (now unreachable from the CLI) path where
        # ``build()`` was bypassed and the caller hand-populated _graph.
        metrics.set("nodes", len(builder._graph.nodes))
        metrics.set("edges", len(builder._graph.edges))


def _export_graph(
    args: argparse.Namespace,
    builder: GraphBuilder,
    runner: PipelineRunner | None,
    metrics: PipelineMetrics | NoopMetrics,
    wants_upload: bool,
) -> tuple[Path | None, tempfile._TemporaryFileWrapper | None]:
    """Write the graph to its final destination. Returns ``(path, temp_file)``;
    *temp_file* is non-None only when we staged to a tempfile for upload-only.

    Under a runner, the graph is written to the workdir first so a crash mid-
    export doesn't leave a half-written file at the user's ``-o`` location.
    """
    output_path = args.output
    temp_file = None

    if output_path is None and not wants_upload:
        # Default to a streamed zip — the OpenGraph JSON routinely runs to many
        # GB (tens of GB on large estates). Pass an explicit ``-o name.json`` to
        # get uncompressed output, or ``-o name.json.gz`` for gzip.
        output_path = Path("output.json.zip")

    if output_path is not None:
        if runner is not None:
            # Stage under the workdir with the SAME suffix so the compression
            # format is preserved when we copy to the final location.
            staged = runner.workdir / output_path.name
            with metrics.phase("export"):
                builder.export(staged, runner=runner)
            output_path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(staged, output_path)
        else:
            with metrics.phase("export"):
                builder.export(output_path)
        logger.info("Done. Output written to %s", output_path)
    elif args.upload:
        if runner is not None:
            output_path = runner.workdir / "output.json"
            with metrics.phase("export"):
                builder.export(output_path, runner=runner)
        else:
            # We need a stable path for builder.export to write to; the
            # NamedTemporaryFile context-manager protocol would unlink on
            # exit, defeating the purpose of delete=False.
            temp_file = tempfile.NamedTemporaryFile(  # noqa: SIM115
                suffix=".json", delete=False,
            )
            temp_file.close()
            output_path = Path(temp_file.name)
            with metrics.phase("export"):
                builder.export(output_path)

    return output_path, temp_file


def _upload_to_bloodhound(
    args: argparse.Namespace,
    output_path: Path | None,
    temp_file: tempfile._TemporaryFileWrapper | None,
    metrics: PipelineMetrics | NoopMetrics,
) -> None:
    """Push the graph and/or icons file to BloodHound and clean up any tempfile."""
    from awshound.runtime.bloodhound_client import BloodHoundClient

    client = BloodHoundClient(args.bloodhound_url, args.token_id, args.token_key)
    with metrics.phase("upload"):
        if args.upload:
            job_id = client.upload_graph_from_file(str(output_path))
            logger.info("Uploaded graph to BloodHound, job ID: %d", job_id)
        if args.upload_icons_file:
            results = client.upload_icons_from_file(str(args.upload_icons_file))
            logger.info("Uploaded %d icon(s) to BloodHound", len(results))

    if temp_file is not None:
        Path(temp_file.name).unlink(missing_ok=True)


def _emit_final_metrics(
    metrics: PipelineMetrics | NoopMetrics, args: argparse.Namespace
) -> None:
    """Final peak-RSS read + print + optional JSON dump."""
    if not isinstance(metrics, PipelineMetrics):
        return
    metrics.record_peak_rss()
    metrics.print_report()
    if args.metrics_file:
        metrics.write_json(Path(args.metrics_file))
        logger.info("Metrics written to %s", args.metrics_file)


def main(argv: list[str] | None = None) -> None:
    """Entry point. Orchestrates parse → validate → ingest → build → export → upload."""
    parser = build_parser()
    args = parser.parse_args(argv)

    _configure_logging(args)
    metrics = _make_metrics(args)

    if args.list_edges:
        _print_edges()
        sys.exit(0)
    if args.list_collectors:
        _print_collectors()
        sys.exit(0)

    wants_upload = _validate_args(args, parser)
    edge_kinds, s3_filter, max_workers, collectors = _resolve_runtime_config(args, parser)
    runner = _open_runner(args, parser)
    store = _open_store(runner)
    metrics.set_meta("workers", max_workers)
    metrics.set_meta("collectors", sorted(collectors.keys()))
    metrics.set_meta("workdir", str(args.workdir) if args.workdir is not None else None)

    _ingest_from_files(args, store, collectors, s3_filter, max_workers)
    if not args.skip_ingest:
        _run_live_collection(args, store, collectors, s3_filter, max_workers, metrics, runner)
    else:
        logger.info("--skip-ingest: skipping live AWS collection")
    _summarize_accounts(store)

    builder = _build_graph(
        store, edge_kinds, max_workers, metrics, runner,
        metrics_dump_path=Path(args.metrics_file) if args.metrics_file else None,
    )
    try:
        _record_graph_metrics(metrics, store, builder, runner)

        output_path, temp_file = _export_graph(args, builder, runner, metrics, wants_upload)
        if wants_upload:
            _upload_to_bloodhound(args, output_path, temp_file, metrics)

        _emit_final_metrics(metrics, args)
    finally:
        # Releases the tempdir ``build()`` allocated for the runner=None
        # path. No-op when ``--workdir`` is set (runner-owned) or when
        # the caller provided a workdir explicitly.
        builder.close()

    if runner is not None:
        runner.cleanup()
        if runner.keep_workdir:
            logger.info("Workdir preserved at %s", runner.workdir)


if __name__ == "__main__":
    main()
