"""AWS Organizations data collection via boto3 or local JSON files."""

from __future__ import annotations

import logging
from collections import defaultdict
from typing import Any

from awshound.core.ingestion.base import BaseCollector
from awshound.core.models.types import OrganizationsData

logger = logging.getLogger(__name__)


def _build_account_paths(
    org_id: str,
    parent_of: dict[str, str],
    direct_accounts: dict[str, list[str]],
) -> dict[str, str]:
    """Build per-account OU path strings in aws:PrincipalOrgPaths format.

    Walks from each account up its parent chain to the root, then
    reverses to produce ``o-org/r-root/ou-.../`` with a trailing slash.
    """
    account_ids: set[str] = set()
    for accounts in direct_accounts.values():
        account_ids.update(accounts)

    paths: dict[str, str] = {}
    for account_id in account_ids:
        chain: list[str] = []
        cursor: str | None = parent_of.get(account_id)
        while cursor is not None:
            chain.append(cursor)
            cursor = parent_of.get(cursor)
        # chain is leaf-to-root; reverse for root-down order.
        chain.reverse()
        components = [org_id, *chain]
        paths[account_id] = "/".join(components) + "/"
    return paths


class OrganizationsCollector(BaseCollector):
    """Fetch or load AWS Organizations data (SCPs, RCPs, OU hierarchy)."""

    _service_name = "organizations"
    _supported_edge_categories = ["structural"]

    def fetch(
        self,
        profile_name: str | None = None,
        *,
        access_key_id: str | None = None,
        secret_access_key: str | None = None,
        session_token: str | None = None,
        **kwargs: Any,
    ) -> OrganizationsData:
        """Fetch Organizations data from AWS using boto3.

        Collects the organization description, SCP and RCP policies with
        their targets, and resolves the OU hierarchy to determine which
        accounts each policy applies to.

        Args:
            profile_name: Optional AWS CLI profile name.
            access_key_id: Explicit AWS access key ID.
            secret_access_key: Explicit AWS secret access key.
            session_token: Optional session token for temporary credentials.
            **kwargs: Reserved for future use.

        Returns:
            OrganizationsData with organization metadata and resolved policies.
        """
        session = self._build_session(
            profile=profile_name,
            access_key_id=access_key_id,
            secret_access_key=secret_access_key,
            session_token=session_token,
        )
        org_client = session.client("organizations")

        logger.info(
            "Fetching Organizations data%s",
            f" (profile={profile_name})" if profile_name else "",
        )

        # 1. Describe the organization
        org_response = org_client.describe_organization()
        organization = org_response.get("Organization", {})

        # 2. Build the OU hierarchy (root -> OUs -> accounts) and the
        # per-account OU path used for aws:PrincipalOrgPaths /
        # aws:ResourceOrgPaths condition keys.
        hierarchy, account_paths = self._build_hierarchy(
            org_client, organization.get("Id", ""),
        )

        # 3. Collect SCP policies
        scp_policies = self._collect_policies(
            org_client, "SERVICE_CONTROL_POLICY", hierarchy
        )

        # 4. Collect RCP policies
        rcp_policies = self._collect_policies(
            org_client, "RESOURCE_CONTROL_POLICY", hierarchy
        )

        logger.info(
            "Fetched org %s: %d SCPs, %d RCPs",
            organization.get("Id", "unknown"),
            len(scp_policies),
            len(rcp_policies),
        )

        return OrganizationsData(
            Organization=organization,
            SCPPolicies=scp_policies,
            RCPPolicies=rcp_policies,
            AccountOrgPaths=account_paths,
        )

    @staticmethod
    def _build_hierarchy(
        org_client: Any, org_id: str,
    ) -> tuple[dict[str, set[str]], dict[str, str]]:
        """Build the OU hierarchy and per-account OU path string.

        Args:
            org_client: boto3 Organizations client.
            org_id: The Organization ID (``o-...``) used to prefix the
                ``aws:PrincipalOrgPaths`` / ``aws:ResourceOrgPaths``
                style path strings.

        Returns:
            ``(hierarchy, account_paths)``.
            ``hierarchy`` maps each OU/root ID to the set of descendant
            account IDs.
            ``account_paths`` maps each account ID to its OU path string
            in AWS ``aws:PrincipalOrgPaths`` format:
            ``o-org/r-root/ou-.../`` with a trailing slash.
        """
        # parent_id -> set of child account IDs (recursively resolved)
        children: dict[str, set[str]] = {}
        # parent_id -> list of child OU IDs
        ou_children: dict[str, list[str]] = defaultdict(list)
        # parent_id -> list of direct account IDs
        direct_accounts: dict[str, list[str]] = defaultdict(list)
        # child_id -> parent_id, populated for both OUs and accounts.
        # Used to reconstruct each account's OU path top-down.
        parent_of: dict[str, str] = {}

        # Get roots
        roots_response = org_client.list_roots()
        root_ids = [r["Id"] for r in roots_response.get("Roots", [])]

        # BFS to discover all OUs and accounts
        queue = list(root_ids)
        while queue:
            parent_id = queue.pop(0)

            # List child OUs
            paginator = org_client.get_paginator(
                "list_organizational_units_for_parent"
            )
            for page in paginator.paginate(ParentId=parent_id):
                for ou in page.get("OrganizationalUnits", []):
                    ou_id = ou["Id"]
                    ou_children[parent_id].append(ou_id)
                    parent_of[ou_id] = parent_id
                    queue.append(ou_id)

            # List direct accounts
            acct_paginator = org_client.get_paginator("list_accounts_for_parent")
            for page in acct_paginator.paginate(ParentId=parent_id):
                for account in page.get("Accounts", []):
                    account_id = account["Id"]
                    direct_accounts[parent_id].append(account_id)
                    parent_of[account_id] = parent_id

        # Resolve: for each parent, collect all descendant accounts
        def _resolve(parent_id: str) -> set[str]:
            if parent_id in children:
                return children[parent_id]
            result: set[str] = set()
            # Direct accounts
            result.update(direct_accounts.get(parent_id, []))
            # Recurse into child OUs
            for child_ou in ou_children.get(parent_id, []):
                result.update(_resolve(child_ou))
            children[parent_id] = result
            return result

        for root_id in root_ids:
            _resolve(root_id)

        # Also resolve each OU
        for parent_id in list(ou_children.keys()):
            _resolve(parent_id)

        account_paths = _build_account_paths(
            org_id, parent_of, direct_accounts,
        )
        return children, account_paths

    @staticmethod
    def _collect_policies(
        org_client: Any,
        policy_filter: str,
        hierarchy: dict[str, set[str]],
    ) -> list[dict[str, Any]]:
        """Collect policies of a given type and resolve their target accounts.

        Args:
            org_client: boto3 Organizations client.
            policy_filter: Policy type filter (e.g. ``SERVICE_CONTROL_POLICY``).
            hierarchy: OU hierarchy mapping from ``_build_hierarchy``.

        Returns:
            List of policy dicts with resolved ``AccountIds``.
        """
        policies: list[dict[str, Any]] = []

        try:
            paginator = org_client.get_paginator("list_policies")
            policy_summaries: list[dict[str, Any]] = []
            for page in paginator.paginate(Filter=policy_filter):
                policy_summaries.extend(page.get("Policies", []))
        except org_client.exceptions.AWSOrganizationsNotInUseException:
            logger.warning("Organizations not in use, skipping %s collection", policy_filter)
            return []

        for summary in policy_summaries:
            policy_id = summary["Id"]

            # Get the full policy document
            detail = org_client.describe_policy(PolicyId=policy_id)
            policy_detail = detail.get("Policy", {})
            policy_summary = policy_detail.get("PolicySummary", {})
            content = policy_detail.get("Content", "{}")

            # Get targets for this policy
            target_paginator = org_client.get_paginator("list_targets_for_policy")
            targets: list[dict[str, Any]] = []
            for page in target_paginator.paginate(PolicyId=policy_id):
                targets.extend(page.get("Targets", []))

            # Resolve target account IDs
            account_ids: set[str] = set()
            for target in targets:
                target_id = target["TargetId"]
                target_type = target.get("Type", "")
                if target_type == "ACCOUNT":
                    account_ids.add(target_id)
                elif target_type in ("ROOT", "ORGANIZATIONAL_UNIT"):
                    account_ids.update(hierarchy.get(target_id, set()))

            policies.append(
                {
                    "Id": policy_id,
                    "Arn": policy_summary.get("Arn", summary.get("Arn", "")),
                    "Name": policy_summary.get("Name", summary.get("Name", "")),
                    "Content": content,
                    "AwsManaged": policy_summary.get("AwsManaged", False),
                    "AccountIds": sorted(account_ids),
                    # Raw attach targets (root / OU / account), preserved so the
                    # per-level SCP hierarchy can be reconstructed downstream.
                    # AccountIds above is the flattened resolution of these.
                    # FullAWSAccess detachment from an OU shows up as that OU's
                    # absence from FullAWSAccess's targets.
                    "Targets": [
                        {"TargetId": t["TargetId"], "Type": t.get("Type", "")}
                        for t in targets
                    ],
                }
            )

        return policies
