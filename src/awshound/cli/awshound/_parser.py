"""argparse setup for the awshound CLI.

Extracted from :mod:`awshound.cli.awshound.main` so the entry-point
module stays under the project's 500-line ceiling. The parser is
the single source of truth for every flag the CLI accepts.
"""

from __future__ import annotations

import argparse
from pathlib import Path


def build_parser() -> argparse.ArgumentParser:
    """Build the argument parser."""
    parser = argparse.ArgumentParser(
        prog="awshound",
        description="Ingest AWS IAM data and produce BloodHound CE OpenGraph JSON.",
    )

    # Input sources
    parser.add_argument(
        "--gaad",
        dest="input_files",
        action="append",
        type=Path,
        default=[],
        help="Path to a GAAD JSON file (repeatable).",
    )
    parser.add_argument(
        "--input-dir",
        dest="input_dir",
        type=Path,
        default=None,
        help=(
            "Directory containing AWS data JSON files. Walked recursively; "
            "each *.json file is classified by its top-level keys (GAAD, "
            "organizations, ec2, s3, kms, ssm, lambda, cloudformation, eks) "
            "and routed to the matching store ingest. Filenames are ignored."
        ),
    )
    parser.add_argument(
        "--org-data",
        dest="org_data_file",
        type=Path,
        default=None,
        help="Path to an Organizations data JSON file.",
    )
    parser.add_argument(
        "--ec2-data",
        dest="ec2_data_files",
        action="append",
        type=Path,
        default=[],
        help="Path to an EC2 data JSON file (repeatable).",
    )
    parser.add_argument(
        "--s3-data",
        dest="s3_data_files",
        action="append",
        type=Path,
        default=[],
        help="Path to an S3 data JSON file (repeatable).",
    )
    parser.add_argument(
        "--kms-data",
        dest="kms_data_files",
        action="append",
        type=Path,
        default=[],
        help="Path to a KMS data JSON file (repeatable).",
    )
    parser.add_argument(
        "--ssm-data",
        dest="ssm_data_files",
        action="append",
        type=Path,
        default=[],
        help="Path to an SSM data JSON file (repeatable).",
    )
    parser.add_argument(
        "--lambda-data",
        dest="lambda_data_files",
        action="append",
        type=Path,
        default=[],
        help="Path to a Lambda data JSON file (repeatable).",
    )
    parser.add_argument(
        "--cloudformation-data",
        dest="cloudformation_data_files",
        action="append",
        type=Path,
        default=[],
        help="Path to a CloudFormation data JSON file (repeatable).",
    )
    parser.add_argument(
        "--eks-data",
        dest="eks_data_files",
        action="append",
        type=Path,
        default=[],
        help="Path to an EKS data JSON file (repeatable).",
    )
    parser.add_argument(
        "--profile",
        dest="profiles",
        action="append",
        default=[],
        help="AWS CLI profile name to fetch live (repeatable).",
    )

    # Explicit AWS credentials
    parser.add_argument(
        "--access-key-id",
        dest="access_key_id",
        default=None,
        help="AWS access key ID for explicit credential authentication.",
    )
    parser.add_argument(
        "--secret-access-key",
        dest="secret_access_key",
        default=None,
        help="AWS secret access key (required with --access-key-id).",
    )
    parser.add_argument(
        "--session-token",
        dest="session_token",
        default=None,
        help="AWS session token for temporary credentials (requires --access-key-id).",
    )

    # Organization-wide collection
    parser.add_argument(
        "--org-role",
        dest="org_role",
        nargs="?",
        const="OrganizationAccountAccessRole",
        default=None,
        help=(
            "Assume this role into each child account in the AWS Organization "
            "and run all enabled collectors. Defaults to OrganizationAccountAccessRole."
        ),
    )

    # Output
    parser.add_argument(
        "-o",
        "--output",
        dest="output",
        type=Path,
        default=None,
        help=(
            "Output path for the OpenGraph JSON (default: output.json.zip). The "
            "graph is streamed to disk; a .zip or .gz suffix writes a compressed "
            "file on the fly (the JSON can run to tens of GB uncompressed). Use a "
            "plain .json suffix for uncompressed output."
        ),
    )
    parser.add_argument(
        "--save-raw",
        dest="save_raw",
        type=Path,
        default=None,
        help="Directory to save raw auth details JSON fetched from AWS.",
    )

    # Edge selection
    parser.add_argument(
        "--edges",
        nargs="*",
        default=None,
        help="Edge categories or EdgeKind values to include (omit for all).",
    )
    parser.add_argument(
        "--exclude-edges",
        nargs="*",
        default=[],
        help="Edge categories or EdgeKind values to exclude.",
    )
    parser.add_argument(
        "--list-edges",
        action="store_true",
        default=False,
        help="Print available edge names and categories, then exit.",
    )

    # S3 options
    parser.add_argument(
        "--max-objects-per-bucket",
        dest="max_objects_per_bucket",
        type=int,
        default=1000,
        help="Maximum number of objects to list per S3 bucket (0 to disable). Default: 1000.",
    )
    parser.add_argument(
        "--s3-filter",
        dest="s3_filter_file",
        type=Path,
        required=True,
        help=(
            "Path to an S3 filter config JSON file controlling which buckets/objects "
            "are included. Required — there is no implicit default. "
            "configs/s3-filter.default.json is a ready-to-use starter that excludes "
            "high-noise buckets (CloudTrail, logging, etc.); "
            "configs/s3-filter.template.json shows every match operator."
        ),
    )

    # Collector selection
    parser.add_argument(
        "--collectors",
        nargs="*",
        default=None,
        help="Collectors to enable (omit for all). Use --list-collectors to see options.",
    )
    parser.add_argument(
        "--list-collectors",
        action="store_true",
        default=False,
        help="Print available collectors and exit.",
    )

    # BloodHound upload
    parser.add_argument(
        "--upload",
        action="store_true",
        default=False,
        help="Upload the OpenGraph JSON to a BloodHound CE instance.",
    )
    parser.add_argument(
        "--upload-icons",
        dest="upload_icons_file",
        type=Path,
        default=None,
        help="Path to an icons JSON file to upload to BloodHound CE.",
    )
    parser.add_argument(
        "--bloodhound-url",
        dest="bloodhound_url",
        default=None,
        help="BloodHound CE base URL (required with --upload or --upload-icons).",
    )
    parser.add_argument(
        "--token-id",
        dest="token_id",
        default=None,
        help="BloodHound API token ID (required with --upload or --upload-icons).",
    )
    parser.add_argument(
        "--token-key",
        dest="token_key",
        default=None,
        help="BloodHound API token key (required with --upload or --upload-icons).",
    )

    # Verbosity
    parser.add_argument(
        "-v",
        "--verbose",
        action="count",
        default=0,
        help="Increase verbosity (-v info, -vv debug).",
    )

    # Parallelism
    parser.add_argument(
        "--workers",
        dest="workers",
        type=int,
        default=None,
        help=(
            "Number of parallel workers for collection and graph building. "
            "Defaults to min(cpu_count, 8). Set to 1 to disable parallelism."
        ),
    )

    # Metrics
    parser.add_argument(
        "--metrics",
        dest="metrics_file",
        nargs="?",
        const="",
        default=None,
        help=(
            "Print pipeline performance metrics to stderr. "
            "Optionally provide a file path to also write metrics as JSON "
            "(e.g. --metrics metrics.json)."
        ),
    )

    # Workdir / resume
    parser.add_argument(
        "--workdir",
        dest="workdir",
        type=Path,
        default=None,
        help=(
            "Persistent working directory for the DuckDB store, NDJSON "
            "shards, and the state.json checkpoint. Pointing this at an "
            "existing populated directory enables automatic resume."
        ),
    )
    parser.add_argument(
        "--keep-workdir",
        dest="keep_workdir",
        action="store_true",
        default=False,
        help=(
            "Preserve --workdir on successful exit. Requires --workdir; "
            "without --workdir the legacy temp-dir lifecycle still applies."
        ),
    )
    parser.add_argument(
        "--skip-ingest",
        dest="skip_ingest",
        action="store_true",
        default=False,
        help=(
            "Skip the entire ingestion phase. Requires --workdir pointing at "
            "a populated DuckDB store. Useful for iterating on graph-build "
            "code without paying the JSON-parse cost of --input-dir on every "
            "run. You still need to pass the original input flag (e.g. "
            "--input-dir) to satisfy argument validation; it is ignored when "
            "--skip-ingest is set."
        ),
    )

    return parser
