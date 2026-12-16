from concurrent.futures import CancelledError
from functools import wraps
from importlib import import_module
from typing import Any

import dlt
import typer
from dlt.common.pipeline import LoadInfo
from dlt.extract.source import DltSource

# OpenHound ships without py.typed; exempt only these imports.
from openhound.core.collect import CollectContext  # type: ignore[import-untyped]
from openhound.core.convert import ConvertContext  # type: ignore[import-untyped]
from openhound.core.preproc import PreProcContext  # type: ignore[import-untyped]

from openhound_aws.asset import AWSOpenHound
from openhound_aws.errors import report_failure
from openhound_aws.lookup import AWSLookup
from openhound_aws.preproc_compat import (
    configure_preprocessing_memory,
    materialize_empty_resource_schemas,
)
from openhound_aws.runtime import (
    configure_conversion_memory,
    enterprise_settings,
    log_startup,
)
from openhound_aws.transforms import transforms

app = AWSOpenHound("aws", help="OpenGraph collector for AWS")

PREPROC_RESOURCES = {
    "accounts": "accounts",
    "users": "users",
    "groups": "groups",
    "roles": "roles",
    "saml_providers": "saml_providers",
    "policies": "policies",
    "ec2_instances": "ec2_instances",
    "eks_clusters": "eks",
    "s3_buckets": "s3_buckets",
    "s3_objects": "s3_objects",
    "s3_account_public_access_blocks": "s3_account_public_access_blocks",
    "ssm_parameters": "ssm_parameters",
    "ssm_managed_instances": "ssm_managed_instances",
    "lambda_functions": "lambda_functions",
    "kms_keys": "kms_keys",
    "cloudformation_stacks": "cloudformation_stacks",
    "resources_with_identities": "resources_with_identities",
    "resource_policies": "resource_policies",
    "inline_policies": "inline_policies",
    "policy_attachments": "policy_attachments",
    "permission_boundaries": "permission_boundaries",
    "organizations": "organizations",
    "organization_relationships": "organization_relationships",
    "service_control_policies": "service_control_policies",
    "resource_control_policies": "resource_control_policies",
}


@app.collect()
def collect(ctx: CollectContext):
    """Register a Typer CLI command that collects AWS resources and stores them (filtered) on disk.

    Args:
        ctx (CollectContext): Returns DLT pipeline context.
    """
    log_startup("collect")

    from openhound_aws.auth import AWSAuth
    from openhound_aws.collection_errors import (
        CollectionScope,
        bind_scope,
        record_failure,
        run_failures,
    )
    from openhound_aws.collection_execution import preserve_control_flow
    from openhound_aws.errors import OperationalError
    from openhound_aws.source import source as aws_source
    from openhound_aws.survey import SurveyOnly

    authenticated: list[AWSAuth] = []
    try:
        collection = aws_source(survey=True, on_authenticated=authenticated.append)
    except SurveyOnly as done:
        typer.echo(str(done))
        raise typer.Exit(code=0) from None
    except BaseException:
        for auth in authenticated:
            try:
                auth.log_summary(completed=False)
            except Exception as error:  # noqa: BLE001 - preserve the primary failure
                preserve_control_flow(error)
                report_failure("collection summary", error)
        raise

    # The framework runs the returned source after this callback exits. Wrap
    # only this command's runner to report completion and preserve LoadInfo for
    # the managed scheduler, resource selection and normal framework handling.
    # With synchronous resource/deferred execution, FIFO drains every child of
    # an account-region before requesting the next seed. No pool can outlive it.
    dlt.config["extract.next_item_mode"] = "fifo"
    run = ctx.pipeline.run

    @wraps(run)
    def run_with_summary(source_object: DltSource, **kwargs: Any) -> LoadInfo:
        completed = False
        failures = (
            authenticated[0].failures
            if authenticated and hasattr(authenticated[0], "failures")
            else None
        )
        token = run_failures.set(failures)
        try:
            result = run(source_object, **kwargs)
            if failures is not None and failures.calls:
                usable = any(
                    not job.job_file_info.table_name.startswith("_dlt")
                    for package in result.load_packages
                    for job in package.jobs["completed_jobs"]
                )
                if not usable:
                    raise OperationalError(
                        "Unable to collect usable AWS data; no output will be processed or uploaded."
                    )
            completed = True
            return result
        except Exception as error:
            preserve_control_flow(error)
            with bind_scope(
                CollectionScope(failures=failures, service="dlt", region="global")
            ):
                record_failure(error, operation="Extract")
            raise
        finally:
            run_failures.reset(token)
            for auth in authenticated:
                try:
                    auth.log_summary(completed=completed)
                except CancelledError:
                    raise
                except Exception as error:  # noqa: BLE001 - summary must preserve primary failures
                    # Inventory reporting must never replace a run failure or
                    # turn successfully written output into a failed collection.
                    report_failure("collection summary", error)

    ctx.pipeline.run = run_with_summary
    return collection


@app.preproc(transformer=transforms)
def preproc(ctx: PreProcContext):
    """Register a Typer CLI command that preprocesses AWS resources and builds lookup data.

    Args:
        ctx (PreProcContext): Returns DLT pipeline context.
    """
    log_startup("preprocess")

    # We'll patch the preprocessor to deal with empty rows
    # i.e. resources with no results
    import_module("openhound_aws.source")

    # Override the preprocessor with our own implementation, which creates
    # tables even if resources were not collected
    materialize_empty_resource_schemas(ctx.pipeline, app.dlt_resources)

    return PREPROC_RESOURCES


@app.convert(lookup=AWSLookup)
def convert(ctx: ConvertContext):
    """Register a Typer CLI command that converts AWS resources into OpenGraph nodes and edges.

    Args:
        ctx (ConvertContext): Returns DLT pipeline context.
    """
    log_startup("convert")
    from openhound.core.convert import Method

    if ctx.pipeline.method == Method.ingest:
        enterprise_settings()
    configure_conversion_memory()
    if isinstance(ctx.lookup, AWSLookup):
        configure_preprocessing_memory(ctx.lookup.client)

    from openhound_aws.source import source as aws_source

    extras: dict[str, object] = {}

    return aws_source(), extras
