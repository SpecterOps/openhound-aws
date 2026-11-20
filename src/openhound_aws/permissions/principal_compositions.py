import json
from collections import defaultdict
from collections.abc import Iterator
from fnmatch import fnmatchcase
from functools import cached_property
from typing import TYPE_CHECKING

# OpenHound ships without py.typed; exempt only these imports.
from openhound.core.asset import EdgeDef  # type: ignore[import-untyped]

from openhound_aws.graph import account_node_id
from openhound_aws.kinds import edges as ek
from openhound_aws.kinds import nodes as nk
from openhound_aws.permissions.constraints import (
    evaluate_direct_grant_constraints,
    evaluate_policy_document,
)
from openhound_aws.permissions.edges import composite_permission_candidate
from openhound_aws.permissions.pass_role import (
    ASSUME_ROLE_ACTION,
    PASS_ROLE_ACTION,
    PASS_ROLE_PATH_EDGE_KINDS,
    UPDATE_ASSUME_ROLE_POLICY_ACTION,
    PassRoleCompositions,
)
from openhound_aws.permissions.principal_index import PrincipalPermissionIndex
from openhound_aws.permissions.types import (
    BoundaryMode,
    PermissionEdgeCandidate,
    PermissionRequest,
    ProvisionalPermission,
)
from openhound_aws.statements import EvaluationContext

if TYPE_CHECKING:
    from openhound_aws.lookup import AWSLookup


ATTACH_ROLE_POLICY_ACTION = "iam:AttachRolePolicy"
ATTACH_USER_POLICY_ACTION = "iam:AttachUserPolicy"
CREATE_ACCESS_KEY_ACTION = "iam:CreateAccessKey"
CREATE_LOGIN_PROFILE_ACTION = "iam:CreateLoginProfile"
CREATE_OIDC_PROVIDER_ACTION = "iam:CreateOpenIDConnectProvider"
CREATE_POLICY_VERSION_ACTION = "iam:CreatePolicyVersion"
CREATE_ROLE_ACTION = "iam:CreateRole"
CREATE_SAML_PROVIDER_ACTION = "iam:CreateSAMLProvider"
CREATE_USER_ACTION = "iam:CreateUser"
PUT_ROLE_POLICY_ACTION = "iam:PutRolePolicy"
PUT_USER_POLICY_ACTION = "iam:PutUserPolicy"
UPDATE_LOGIN_PROFILE_ACTION = "iam:UpdateLoginProfile"

SELF_POLICY_ACTIONS = frozenset(
    {
        ATTACH_ROLE_POLICY_ACTION,
        ATTACH_USER_POLICY_ACTION,
        PUT_ROLE_POLICY_ACTION,
        PUT_USER_POLICY_ACTION,
    }
)
ROLE_CONTROL_ACTIONS = frozenset({ASSUME_ROLE_ACTION})
ROLE_REPERMISSION_ACTIONS = frozenset(
    {ATTACH_ROLE_POLICY_ACTION, PUT_ROLE_POLICY_ACTION}
)
USER_CONTROL_ACTIONS = frozenset(
    {
        CREATE_ACCESS_KEY_ACTION,
        CREATE_LOGIN_PROFILE_ACTION,
        UPDATE_LOGIN_PROFILE_ACTION,
    }
)
USER_REPERMISSION_ACTIONS = frozenset(
    {ATTACH_USER_POLICY_ACTION, PUT_USER_POLICY_ACTION}
)
ADMIN_ROLE_SERVICE_ACTIONS = {
    "cloudformation.amazonaws.com": frozenset({"cloudformation:CreateStack"}),
    "ec2.amazonaws.com": frozenset({"ec2:RunInstances", "eks:CreateNodegroup"}),
    "lambda.amazonaws.com": frozenset({"lambda:CreateFunction"}),
}
ADMIN_BOUNDARY_PROBES = (
    (
        ("iam:CreateRole", "role"),
        ("iam:PutRolePolicy", "role"),
        (ASSUME_ROLE_ACTION, "role"),
    ),
    (
        ("iam:CreateUser", "user"),
        ("iam:PutUserPolicy", "user"),
        (CREATE_ACCESS_KEY_ACTION, "user"),
    ),
    (
        ("iam:CreateUser", "user"),
        ("iam:AttachUserPolicy", "user"),
        (CREATE_ACCESS_KEY_ACTION, "user"),
    ),
)
WILDCARD_POLICY_EDGE_KINDS = (
    (ATTACH_ROLE_POLICY_ACTION, ek.CAN_ATTACH_ROLE_POLICY_WILDCARD),
    (PUT_ROLE_POLICY_ACTION, ek.CAN_PUT_ROLE_POLICY_WILDCARD),
)
PROVIDER_CREATION_EDGE_KINDS = (
    (CREATE_OIDC_PROVIDER_ACTION, ek.CAN_CREATE_OIDC_PROVIDER_AND_ASSUME_ROLE),
    (CREATE_SAML_PROVIDER_ACTION, ek.CAN_CREATE_SAML_PROVIDER_AND_ASSUME_ROLE),
)
PRINCIPAL_COMPOSITION_ACTIONS = frozenset().union(
    SELF_POLICY_ACTIONS,
    ROLE_CONTROL_ACTIONS,
    ROLE_REPERMISSION_ACTIONS,
    USER_CONTROL_ACTIONS,
    USER_REPERMISSION_ACTIONS,
    {
        CREATE_OIDC_PROVIDER_ACTION,
        CREATE_POLICY_VERSION_ACTION,
        CREATE_ROLE_ACTION,
        CREATE_SAML_PROVIDER_ACTION,
        CREATE_USER_ACTION,
        PASS_ROLE_ACTION,
        UPDATE_ASSUME_ROLE_POLICY_ACTION,
    },
    *ADMIN_ROLE_SERVICE_ACTIONS.values(),
)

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
    *((nk.ROLE, kind) for kind in PASS_ROLE_PATH_EDGE_KINDS),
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

    @cached_property
    def _policy_relationships(
        self,
    ) -> tuple[dict[str, frozenset[str]], frozenset[str]]:
        """Index the account-batched policy relationships used by composites."""
        account_id = self.index.account_id
        if account_id is None:
            return {}, frozenset()

        attachments: dict[str, set[str]] = defaultdict(set)
        boundaries: set[str] = set()
        for (
            relationship_type,
            policy_arn,
            principal_arn,
        ) in self.lookup.principal_policy_relationships(account_id):
            if relationship_type == "attachment":
                attachments[policy_arn].add(principal_arn)
            elif relationship_type == "boundary":
                boundaries.add(principal_arn)

        return (
            {
                policy_arn: frozenset(principals)
                for policy_arn, principals in attachments.items()
            },
            frozenset(boundaries),
        )

    def _managed_policy_principals(self, policy_arn: str) -> frozenset[str]:
        """Return principals attached to a managed policy in this account."""
        return self._policy_relationships[0].get(policy_arn, frozenset())

    def _has_permission_boundary(self, principal_arn: str) -> bool:
        """Return whether the account snapshot contains a boundary."""
        return principal_arn in self._policy_relationships[1]

    def _boundary_allows_admin_probe(
        self,
        policy_arn: str,
        principal_arn: str,
    ) -> bool:
        """Check whether a boundary leaves an IAM account-control route open."""
        document_loader = getattr(self.lookup, "policy_document", None)
        policy_document = document_loader(policy_arn) if document_loader else None
        account_id = self.index.account_id
        if policy_document is None or account_id is None:
            return False

        context = EvaluationContext.from_principal(
            self.lookup,
            principal_arn,
        ).with_resource_account(self.lookup, account_id)
        for probe in ADMIN_BOUNDARY_PROBES:
            if all(
                evaluate_policy_document(
                    policy_document,
                    policy_arn,
                    PermissionRequest(
                        principal_arn=principal_arn,
                        principal_account_id=account_id,
                        action=action,
                        resource_arn=(
                            f"arn:aws:iam::{account_id}:{resource_type}/"
                            "openhound-admin-probe"
                        ),
                        resource_account_id=account_id,
                    ),
                    context,
                ).allowed
                for action, resource_type in probe
            ):
                return True
        return False

    def _target_boundary_allows_admin(self, principal_arn: str) -> bool:
        boundary_lookup = getattr(self.lookup, "permission_boundary", None)
        if boundary_lookup is None:
            return not self._has_permission_boundary(principal_arn)
        policy_arn = boundary_lookup(principal_arn)
        return policy_arn is None or self._boundary_allows_admin_probe(
            policy_arn,
            principal_arn,
        )

    def _create_role_boundary_allows_admin(
        self,
        permission: ProvisionalPermission,
    ) -> bool:
        """Reject only when every CreateRole path requires a capping boundary."""
        boundary_paths: list[set[str]] = []
        for path in permission.condition_evidence.any_of:
            path_boundaries: set[str] = set()
            for scope in path.all_of:
                for alternative in scope.alternatives:
                    condition = alternative.condition
                    if isinstance(condition, str):
                        try:
                            condition = json.loads(condition)
                        except json.JSONDecodeError:
                            continue
                    if not isinstance(condition, dict):
                        continue
                    for operator_values in condition.values():
                        if not isinstance(operator_values, dict):
                            continue
                        for key, values in operator_values.items():
                            if key.casefold() != "iam:permissionsboundary":
                                continue
                            if isinstance(values, str):
                                path_boundaries.add(values)
                            elif isinstance(values, list):
                                path_boundaries.update(
                                    value for value in values if isinstance(value, str)
                                )
            boundary_paths.append(path_boundaries)

        # An unbounded alternative is enough to create a role without a ceiling.
        if not boundary_paths or any(not path for path in boundary_paths):
            return True
        account_id = self.index.account_id
        if account_id is None:
            return False
        hypothetical_role = f"arn:aws:iam::{account_id}:role/openhound-admin-probe"
        return any(
            self._boundary_allows_admin_probe(policy_arn, hypothetical_role)
            for path in boundary_paths
            for policy_arn in path
        )

    def _can_assume_new_role(self) -> bool:
        """Evaluate direct same-account trust against caller policy ceilings."""
        account_id = self.index.account_id
        if account_id is None:
            return False
        if not hasattr(self.lookup, "principal_constraint_statements"):
            # Lightweight composition test doubles model only collected grants.
            return True
        request = PermissionRequest(
            principal_arn=self.principal_arn,
            principal_account_id=account_id,
            action=ASSUME_ROLE_ACTION,
            resource_arn=(f"arn:aws:iam::{account_id}:role/openhound-admin-probe"),
            resource_account_id=account_id,
        )
        context = EvaluationContext.from_principal(
            self.lookup,
            self.principal_arn,
        ).with_resource_account(self.lookup, account_id)
        boundary_mode = (
            BoundaryMode.DENY_ONLY
            if ":user/" in self.principal_arn
            else BoundaryMode.REQUIRE_ALLOW
        )
        return evaluate_direct_grant_constraints(
            self.lookup,
            request,
            boundary_mode,
            context=context,
        ).allowed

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
            for action, edge_kind in WILDCARD_POLICY_EDGE_KINDS:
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
            create_role = permissions_by_action.get(CREATE_ROLE_ACTION)
            grant_policy = permissions_by_action.get(
                ATTACH_ROLE_POLICY_ACTION
            ) or permissions_by_action.get(PUT_ROLE_POLICY_ACTION)
            if (
                create_role is not None
                and grant_policy is not None
                and self._can_assume_new_role()
                and self._create_role_boundary_allows_admin(create_role)
            ):
                yield composite_permission_candidate(
                    self.principal_arn,
                    account_arn,
                    "aws:account",
                    ek.CAN_CREATE_AND_ASSUME_ADMIN_ROLE,
                    (create_role, grant_policy),
                )

            pass_role = permissions_by_action.get(PASS_ROLE_ACTION)
            if create_role is None or grant_policy is None or pass_role is None:
                continue
            service_permissions: list[ProvisionalPermission] = []
            for service, actions in ADMIN_ROLE_SERVICE_ACTIONS.items():
                if not pass_role.condition_evidence.allows(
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
            create_user = permissions_by_action.get(CREATE_USER_ACTION)
            grant_policy = permissions_by_action.get(
                ATTACH_USER_POLICY_ACTION
            ) or permissions_by_action.get(PUT_USER_POLICY_ACTION)
            credentials = permissions_by_action.get(
                CREATE_ACCESS_KEY_ACTION
            ) or permissions_by_action.get(CREATE_LOGIN_PROFILE_ACTION)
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
            for permission in self.index.by_action.get(
                UPDATE_ASSUME_ROLE_POLICY_ACTION, ()
            )
            if permission.resource_type == "iam:role"
            and permission.resource_arn != self.principal_arn
            and not permission.resource_arn.endswith("/*")
            and permission.resource_account_id == account_id
        )
        for create_action, edge_kind in PROVIDER_CREATION_EDGE_KINDS:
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
        wildcard_assume = self.index.wildcard_by_action.get(ASSUME_ROLE_ACTION, ())
        for update_permission in self.index.by_action.get(
            UPDATE_ASSUME_ROLE_POLICY_ACTION, ()
        ):
            if (
                update_permission.resource_arn == self.principal_arn
                or update_permission.resource_arn.endswith("/*")
            ):
                continue
            assume_permission = self.index.preferred(
                permission
                for permission in (
                    *self.index.by_resource.get(update_permission.resource_arn, ()),
                    *wildcard_assume,
                )
                if permission.action == ASSUME_ROLE_ACTION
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
        if account_id is None or not self._target_boundary_allows_admin(
            self.principal_arn
        ):
            return
        create_policy_versions = self.index.by_action.get(
            CREATE_POLICY_VERSION_ACTION, ()
        )
        evidence = [
            permission
            for permission in self.index.by_resource.get(self.principal_arn, ())
            if permission.action in SELF_POLICY_ACTIONS
        ]
        evidence.extend(
            permission
            for permission in create_policy_versions
            if self.principal_arn
            in self._managed_policy_principals(permission.resource_arn)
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

        for permission in self.index.by_action.get(CREATE_POLICY_VERSION_ACTION, ()):
            for target_arn in self._managed_policy_principals(permission.resource_arn):
                if target_arn != self.principal_arn:
                    repermission[target_arn].append(permission)

        evidence: list[ProvisionalPermission] = []
        for target_arn in control.keys() & repermission.keys():
            if self._target_boundary_allows_admin(target_arn):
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
