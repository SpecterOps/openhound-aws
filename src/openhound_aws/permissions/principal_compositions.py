from collections import defaultdict
from collections.abc import Iterator
from fnmatch import fnmatchcase
from typing import TYPE_CHECKING

from openhound.core.asset import EdgeDef

from openhound_aws.graph import account_node_id
from openhound_aws.kinds import edges as ek
from openhound_aws.kinds import nodes as nk
from openhound_aws.permissions.edges import composite_permission_candidate
from openhound_aws.permissions.evidence import condition_evidence_allows
from openhound_aws.permissions.pass_role import PassRoleCompositions
from openhound_aws.permissions.principal_index import PrincipalPermissionIndex
from openhound_aws.permissions.types import (
    PermissionEdgeCandidate,
    ProvisionalPermission,
)
from openhound_aws.statements import EvaluationContext

if TYPE_CHECKING:
    from openhound_aws.lookup import AWSLookup


SELF_POLICY_ACTIONS = frozenset(
    {
        "iam:AttachRolePolicy",
        "iam:AttachUserPolicy",
        "iam:PutRolePolicy",
        "iam:PutUserPolicy",
    }
)
ROLE_CONTROL_ACTIONS = frozenset({"sts:AssumeRole"})
ROLE_REPERMISSION_ACTIONS = frozenset({"iam:AttachRolePolicy", "iam:PutRolePolicy"})
USER_CONTROL_ACTIONS = frozenset(
    {
        "iam:CreateAccessKey",
        "iam:CreateLoginProfile",
        "iam:UpdateLoginProfile",
    }
)
USER_REPERMISSION_ACTIONS = frozenset({"iam:AttachUserPolicy", "iam:PutUserPolicy"})
ADMIN_ROLE_SERVICE_ACTIONS = {
    "cloudformation.amazonaws.com": frozenset({"cloudformation:CreateStack"}),
    "ec2.amazonaws.com": frozenset({"ec2:RunInstances", "eks:CreateNodegroup"}),
    "lambda.amazonaws.com": frozenset({"lambda:CreateFunction"}),
}

PRINCIPAL_COMPOSITE_EDGE_TARGETS = (
    (nk.ACCOUNT, ek.CAN_ATTACH_ROLE_POLICY_WILDCARD),
    (nk.ACCOUNT, ek.CAN_PUT_ROLE_POLICY_WILDCARD),
    (nk.ACCOUNT, ek.CAN_CREATE_AND_ACCESS_ADMIN_USER),
    (nk.ACCOUNT, ek.CAN_CREATE_AND_ASSUME_ADMIN_ROLE),
    (nk.ACCOUNT, ek.CAN_CREATE_AND_PASS_ADMIN_ROLE),
    (nk.ACCOUNT, ek.CAN_UPDATE_SELF_POLICY),
    (nk.ACCOUNT, ek.CAN_UPDATE_OTHER_POLICY),
    (nk.ROLE, ek.CAN_CREATE_OIDC_PROVIDER_AND_ASSUME_ROLE),
    (nk.ROLE, ek.CAN_CREATE_SAML_PROVIDER_AND_ASSUME_ROLE),
    (nk.ROLE, ek.CAN_UPDATE_ASSUME_ROLE_POLICY_AND_ASSUME),
    (nk.ROLE, ek.CAN_PASS_ROLE_TO_SERVICE),
)


def principal_composite_edge_definitions(
    principal_kind: str,
) -> tuple[EdgeDef, ...]:
    """Declare cross-resource composite edges owned by an IAM principal."""
    return tuple(
        EdgeDef(
            start=principal_kind,
            end=end_kind,
            kind=edge_kind,
            description=f"AWS principal has {edge_kind} capability",
        )
        for end_kind, edge_kind in PRINCIPAL_COMPOSITE_EDGE_TARGETS
    )


class PrincipalCompositions:
    """Derive cross-action capabilities from one principal's permission rows."""

    def __init__(
        self,
        lookup: "AWSLookup",
        principal_arn: str,
        permissions: tuple[ProvisionalPermission, ...],
    ) -> None:
        self.lookup = lookup
        self.principal_arn = principal_arn
        self.index = PrincipalPermissionIndex.build(permissions)

    @staticmethod
    def _permissions_by_action(
        permissions: tuple[ProvisionalPermission, ...],
    ) -> dict[str, ProvisionalPermission]:
        """Select the preferred alternative for each action on one target."""
        actions = {permission.action for permission in permissions}
        return {
            action: selected
            for action in actions
            if (
                selected := PrincipalPermissionIndex.preferred(
                    permission
                    for permission in permissions
                    if permission.action == action
                )
            )
            is not None
        }

    def _wildcard_targets(
        self,
        suffix: str,
    ) -> Iterator[tuple[str, dict[str, ProvisionalPermission]]]:
        """Yield wildcard IAM principal targets and their selected actions."""
        for (
            resource_arn,
            permissions,
        ) in self.index.wildcard_principal_resources.items():
            if resource_arn.endswith(suffix):
                yield resource_arn, self._permissions_by_action(permissions)

    @property
    def wildcard_policy_candidates(self) -> Iterator[PermissionEdgeCandidate]:
        """Derive wildcard role-policy attachment and inline-policy capabilities."""
        for _, permissions_by_action in self._wildcard_targets(":role/*"):
            sample = next(iter(permissions_by_action.values()), None)
            if sample is None or sample.resource_account_id is None:
                continue
            account_arn = account_node_id(sample.resource_account_id)
            for action, edge_kind in (
                ("iam:AttachRolePolicy", ek.CAN_ATTACH_ROLE_POLICY_WILDCARD),
                ("iam:PutRolePolicy", ek.CAN_PUT_ROLE_POLICY_WILDCARD),
            ):
                permission = permissions_by_action.get(action)
                if permission is not None:
                    yield composite_permission_candidate(
                        self.principal_arn,
                        account_arn,
                        "aws:account",
                        edge_kind,
                        (permission,),
                        traversable=False,
                    )

    @property
    def admin_role_candidates(self) -> Iterator[PermissionEdgeCandidate]:
        """Derive administrator-role creation through assume or PassRole paths."""
        for _, permissions_by_action in self._wildcard_targets(":role/*"):
            sample = next(iter(permissions_by_action.values()), None)
            if sample is None or sample.resource_account_id is None:
                continue
            account_id = sample.resource_account_id
            account_arn = account_node_id(account_id)
            create_role = permissions_by_action.get("iam:CreateRole")
            grant_policy = permissions_by_action.get(
                "iam:AttachRolePolicy"
            ) or permissions_by_action.get("iam:PutRolePolicy")
            assume_role = permissions_by_action.get("sts:AssumeRole")
            if (
                create_role is not None
                and grant_policy is not None
                and assume_role is not None
            ):
                yield composite_permission_candidate(
                    self.principal_arn,
                    account_arn,
                    "aws:account",
                    ek.CAN_CREATE_AND_ASSUME_ADMIN_ROLE,
                    (create_role, grant_policy, assume_role),
                )

            pass_role = permissions_by_action.get("iam:PassRole")
            if create_role is None or grant_policy is None or pass_role is None:
                continue
            service_permissions: list[ProvisionalPermission] = []
            for service, actions in ADMIN_ROLE_SERVICE_ACTIONS.items():
                if not condition_evidence_allows(
                    pass_role.conditions,
                    EvaluationContext(passed_to_service=service),
                ):
                    continue
                service_permission = self.index.preferred(
                    permission
                    for action in actions
                    for permission in self.index.by_action.get(action, ())
                    if permission.resource_account_id == account_id
                )
                if service_permission is not None:
                    service_permissions.append(service_permission)
            if service_permissions:
                yield composite_permission_candidate(
                    self.principal_arn,
                    account_arn,
                    "aws:account",
                    ek.CAN_CREATE_AND_PASS_ADMIN_ROLE,
                    (create_role, grant_policy, pass_role, *service_permissions),
                )

    @property
    def admin_user_candidates(self) -> Iterator[PermissionEdgeCandidate]:
        """Derive administrator-user creation with usable credentials."""
        for _, permissions_by_action in self._wildcard_targets(":user/*"):
            sample = next(iter(permissions_by_action.values()), None)
            if sample is None or sample.resource_account_id is None:
                continue
            create_user = permissions_by_action.get("iam:CreateUser")
            grant_policy = permissions_by_action.get(
                "iam:AttachUserPolicy"
            ) or permissions_by_action.get("iam:PutUserPolicy")
            credentials = permissions_by_action.get(
                "iam:CreateAccessKey"
            ) or permissions_by_action.get("iam:CreateLoginProfile")
            if (
                create_user is not None
                and grant_policy is not None
                and credentials is not None
            ):
                yield composite_permission_candidate(
                    self.principal_arn,
                    account_node_id(sample.resource_account_id),
                    "aws:account",
                    ek.CAN_CREATE_AND_ACCESS_ADMIN_USER,
                    (create_user, grant_policy, credentials),
                )

    @property
    def provider_escalation_candidates(self) -> Iterator[PermissionEdgeCandidate]:
        """Combine provider creation with permission to rewrite role trust."""
        account_id = self.index.account_id
        if account_id is None:
            return
        update_trust = tuple(
            permission
            for permission in self.index.by_action.get("iam:UpdateAssumeRolePolicy", ())
            if permission.resource_type == "iam:role"
            and not permission.resource_arn.endswith("/*")
            and permission.resource_account_id == account_id
        )
        for create_action, edge_kind in (
            (
                "iam:CreateOpenIDConnectProvider",
                ek.CAN_CREATE_OIDC_PROVIDER_AND_ASSUME_ROLE,
            ),
            (
                "iam:CreateSAMLProvider",
                ek.CAN_CREATE_SAML_PROVIDER_AND_ASSUME_ROLE,
            ),
        ):
            create_provider = self.index.preferred(
                permission
                for permission in self.index.by_action.get(create_action, ())
                if permission.resource_type == "aws:account"
                and permission.resource_account_id == account_id
            )
            if create_provider is None:
                continue
            for update_permission in update_trust:
                yield composite_permission_candidate(
                    self.principal_arn,
                    update_permission.resource_arn,
                    "iam:role",
                    edge_kind,
                    (create_provider, update_permission),
                )

    @property
    def trust_update_candidates(self) -> Iterator[PermissionEdgeCandidate]:
        """Combine role-trust modification with an applicable AssumeRole grant."""
        wildcard_assume = self.index.wildcard_by_action.get("sts:AssumeRole", ())
        for update_permission in self.index.by_action.get(
            "iam:UpdateAssumeRolePolicy", ()
        ):
            if update_permission.resource_arn.endswith("/*"):
                continue
            assume_permission = self.index.preferred(
                permission
                for permission in (
                    *self.index.by_resource.get(update_permission.resource_arn, ()),
                    *wildcard_assume,
                )
                if permission.action == "sts:AssumeRole"
                if fnmatchcase(
                    update_permission.resource_arn,
                    permission.resource_arn,
                )
            )
            if assume_permission is not None:
                yield composite_permission_candidate(
                    self.principal_arn,
                    update_permission.resource_arn,
                    "iam:role",
                    ek.CAN_UPDATE_ASSUME_ROLE_POLICY_AND_ASSUME,
                    (update_permission, assume_permission),
                )

    @property
    def pass_role_candidates(self) -> Iterator[PermissionEdgeCandidate]:
        """Delegate service-specific PassRole paths to their owning evaluator."""
        yield from PassRoleCompositions(
            self.lookup,
            self.principal_arn,
            self.index,
        ).permission_candidates

    @property
    def self_policy_candidates(self) -> Iterator[PermissionEdgeCandidate]:
        """Derive the ability to modify the caller's own effective permissions."""
        account_id = self.index.account_id
        if account_id is None or self.lookup.permission_boundary(self.principal_arn):
            return
        create_policy_versions = self.index.by_action.get("iam:CreatePolicyVersion", ())
        evidence = [
            permission
            for permission in self.index.by_resource.get(self.principal_arn, ())
            if permission.action in SELF_POLICY_ACTIONS
        ]
        evidence.extend(
            permission
            for permission in create_policy_versions
            if self.principal_arn
            in self.lookup.managed_policy_principals(permission.resource_arn)
        )
        if evidence:
            yield composite_permission_candidate(
                self.principal_arn,
                account_node_id(account_id),
                "aws:account",
                ek.CAN_UPDATE_SELF_POLICY,
                evidence,
            )

    @property
    def other_policy_candidates(self) -> Iterator[PermissionEdgeCandidate]:
        """Derive control plus repermission over another unbounded principal."""
        account_id = self.index.account_id
        if account_id is None:
            return
        control: dict[str, list[ProvisionalPermission]] = defaultdict(list)
        repermission: dict[str, list[ProvisionalPermission]] = defaultdict(list)
        for permission in self.index.permissions:
            target_arn = permission.resource_arn
            if (
                target_arn == self.principal_arn
                or permission.resource_account_id != account_id
                or target_arn.endswith("/*")
            ):
                continue
            if permission.resource_type == "iam:role":
                if permission.action in ROLE_CONTROL_ACTIONS:
                    control[target_arn].append(permission)
                if permission.action in ROLE_REPERMISSION_ACTIONS:
                    repermission[target_arn].append(permission)
            elif permission.resource_type == "iam:user":
                if permission.action in USER_CONTROL_ACTIONS:
                    control[target_arn].append(permission)
                if permission.action in USER_REPERMISSION_ACTIONS:
                    repermission[target_arn].append(permission)

        for permission in self.index.by_action.get("iam:CreatePolicyVersion", ()):
            for target_arn in self.lookup.managed_policy_principals(
                permission.resource_arn
            ):
                if target_arn != self.principal_arn:
                    repermission[target_arn].append(permission)

        evidence: list[ProvisionalPermission] = []
        for target_arn in control.keys() & repermission.keys():
            if self.lookup.permission_boundary(target_arn) is None:
                evidence.extend(control[target_arn])
                evidence.extend(repermission[target_arn])
        if evidence:
            yield composite_permission_candidate(
                self.principal_arn,
                account_node_id(account_id),
                "aws:account",
                ek.CAN_UPDATE_OTHER_POLICY,
                evidence,
            )

    @property
    def permission_candidates(self) -> Iterator[PermissionEdgeCandidate]:
        """Return all supported cross-resource capabilities for this principal."""
        yield from self.wildcard_policy_candidates
        yield from self.admin_role_candidates
        yield from self.admin_user_candidates
        yield from self.provider_escalation_candidates
        yield from self.trust_update_candidates
        yield from self.pass_role_candidates
        yield from self.self_policy_candidates
        yield from self.other_policy_candidates
