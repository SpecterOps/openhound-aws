from collections import defaultdict
from collections.abc import Iterator
from dataclasses import dataclass, replace
from functools import cached_property
from typing import TYPE_CHECKING

from openhound_aws.kinds import edges as ek
from openhound_aws.permissions.edges import composite_permission_candidate
from openhound_aws.permissions.evidence import alternative_condition_evidence
from openhound_aws.permissions.principal_index import PrincipalPermissionIndex
from openhound_aws.permissions.types import (
    PermissionEdgeCandidate,
    ProvisionalPermission,
)
from openhound_aws.statements import EvaluationContext

if TYPE_CHECKING:
    from openhound_aws.lookup import AWSLookup


ASSUME_ROLE_ACTION = "sts:AssumeRole"
PASS_ROLE_ACTION = "iam:PassRole"
UPDATE_ASSUME_ROLE_POLICY_ACTION = "iam:UpdateAssumeRolePolicy"


@dataclass(frozen=True, slots=True)
class PassRolePath:
    """One service operation through which a principal can pass a role."""

    service: str
    service_principal: str
    required_actions: tuple[str, ...]
    allow_trust_rewrite: bool = False


type _PathPermissions = tuple[
    PassRolePath,
    tuple[ProvisionalPermission, ...],
]
type _MatchedPath = tuple[
    PassRolePath,
    tuple[ProvisionalPermission, ...],
    ProvisionalPermission | None,
]


@dataclass(frozen=True, slots=True)
class _ServicePathOptions:
    """Preselected native and trust-rewrite paths for one service principal."""

    service: str
    service_principal: str
    native: _PathPermissions
    rewrite: _PathPermissions | None


PASS_ROLE_PATHS = (
    PassRolePath(
        "cloudformation",
        "cloudformation.amazonaws.com",
        ("cloudformation:CreateStack",),
    ),
    PassRolePath(
        "cloudformation",
        "cloudformation.amazonaws.com",
        ("cloudformation:CreateStackSet", "cloudformation:CreateStackInstances"),
    ),
    PassRolePath(
        "cloudformation",
        "cloudformation.amazonaws.com",
        ("cloudformation:UpdateStack",),
        allow_trust_rewrite=True,
    ),
    PassRolePath(
        "cloudformation",
        "cloudformation.amazonaws.com",
        ("cloudformation:UpdateStackSet",),
    ),
    PassRolePath("ec2", "ec2.amazonaws.com", ("ec2:RunInstances",)),
    PassRolePath("ec2", "ec2.amazonaws.com", ("ec2:RequestSpotInstances",)),
    PassRolePath(
        "ec2",
        "ec2.amazonaws.com",
        ("ec2:AssociateIamInstanceProfile",),
        allow_trust_rewrite=True,
    ),
    PassRolePath(
        "ec2",
        "ec2.amazonaws.com",
        ("ec2:ReplaceIamInstanceProfileAssociation",),
        allow_trust_rewrite=True,
    ),
    PassRolePath("eks", "ec2.amazonaws.com", ("eks:CreateNodegroup",)),
    PassRolePath("lambda", "lambda.amazonaws.com", ("lambda:CreateFunction",)),
    PassRolePath(
        "lambda",
        "lambda.amazonaws.com",
        ("lambda:UpdateFunctionConfiguration",),
        allow_trust_rewrite=True,
    ),
    PassRolePath(
        "ssm",
        "ssm.amazonaws.com",
        ("ssm:CreateDocument", "ssm:CreateAssociation"),
        allow_trust_rewrite=True,
    ),
    PassRolePath(
        "ssm",
        "ssm.amazonaws.com",
        ("ssm:CreateAssociation", "ec2:AssociateIamInstanceProfile"),
        allow_trust_rewrite=True,
    ),
    PassRolePath(
        "ssm",
        "ssm.amazonaws.com",
        ("ssm:CreateAssociation", "ec2:ModifyInstanceAttribute"),
        allow_trust_rewrite=True,
    ),
    PassRolePath(
        "ssm",
        "ssm.amazonaws.com",
        ("ssm:CreateAssociation", "ec2:ReplaceIamInstanceProfileAssociation"),
        allow_trust_rewrite=True,
    ),
    PassRolePath(
        "ssm",
        "ssm.amazonaws.com",
        ("ssm:CreateAssociation", "ssm:SendCommand"),
        allow_trust_rewrite=True,
    ),
    PassRolePath(
        "ssm",
        "ssm.amazonaws.com",
        ("ssm:CreateAssociation", "ssm:StartSession"),
        allow_trust_rewrite=True,
    ),
    PassRolePath(
        "ssm",
        "ssm.amazonaws.com",
        ("ssm:CreateDocument", "ssm:StartAutomationExecution"),
        allow_trust_rewrite=True,
    ),
)

PASS_ROLE_EVALUATION_ACTIONS = frozenset(
    {
        PASS_ROLE_ACTION,
        UPDATE_ASSUME_ROLE_POLICY_ACTION,
        *(action for path in PASS_ROLE_PATHS for action in path.required_actions),
    }
)


class PassRoleCompositions:
    """Evaluate cross-resource capabilities that pass an IAM role to a service."""

    def __init__(
        self,
        lookup: "AWSLookup",
        principal_arn: str,
        index: PrincipalPermissionIndex,
    ) -> None:
        self.lookup = lookup
        self.principal_arn = principal_arn
        self.index = index

    @cached_property
    def _trusted_services_by_role(self) -> dict[str, frozenset[str]]:
        """Group the account-batched raw trust lookup by target role."""
        account_id = self.index.account_id
        if account_id is None:
            return {}

        services_by_role: dict[str, set[str]] = defaultdict(set)
        for role_arn, trusted_service in self.lookup.role_trusted_services(
            account_id
        ):
            services_by_role[role_arn].add(trusted_service)
        return {
            role_arn: frozenset(services)
            for role_arn, services in services_by_role.items()
        }

    def _role_trusted_services(self, role_arn: str) -> frozenset[str]:
        """Return preprocessed service trust for one concrete target role."""
        return self._trusted_services_by_role.get(role_arn, frozenset())

    @cached_property
    def _required_permissions_by_path(
        self,
    ) -> dict[PassRolePath, tuple[ProvisionalPermission, ...]]:
        """Select service-path prerequisites once for this principal."""
        account_id = self.index.account_id
        if account_id is None:
            return {}

        permissions_by_path = {}
        for path in PASS_ROLE_PATHS:
            selected: list[ProvisionalPermission] = []
            for action in path.required_actions:
                permission = self.index.preferred(
                    candidate
                    for candidate in self.index.by_action.get(action, ())
                    if candidate.resource_account_id == account_id
                )
                if permission is None:
                    break
                selected.append(permission)
            else:
                permissions_by_path[path] = tuple(selected)
        return permissions_by_path

    @staticmethod
    def _path_preference(
        path_permissions: _PathPermissions,
    ) -> tuple[int, int, tuple[str, ...]]:
        """Rank a complete path using the existing path-selection rules."""
        path, permissions = path_permissions
        return (
            sum(bool(permission.condition_evidence) for permission in permissions),
            len(path.required_actions),
            path.required_actions,
        )

    @cached_property
    def _service_path_options(self) -> tuple[_ServicePathOptions, ...]:
        """Preselect the best native and rewrite path per service principal."""
        paths_by_service_principal = defaultdict(list)
        for path, permissions in self._required_permissions_by_path.items():
            paths_by_service_principal[
                (path.service, path.service_principal)
            ].append((path, permissions))

        options = []
        for (service, service_principal), paths in (
            paths_by_service_principal.items()
        ):
            options.append(
                _ServicePathOptions(
                    service=service,
                    service_principal=service_principal,
                    native=min(paths, key=self._path_preference),
                    rewrite=min(
                        (
                            path_permissions
                            for path_permissions in paths
                            if path_permissions[0].allow_trust_rewrite
                        ),
                        key=self._path_preference,
                        default=None,
                    ),
                )
            )
        return tuple(options)

    def _matched_paths(
        self,
        role_arn: str,
        pass_role: ProvisionalPermission,
    ) -> tuple[_MatchedPath, ...]:
        """Return service paths allowed by PassRole, prerequisites, and trust."""
        if pass_role.resource_account_id is None:
            return ()

        trusted_services = self._role_trusted_services(role_arn)
        update_trust: ProvisionalPermission | None = None
        update_trust_checked = False
        service_principal_allowed: dict[str, bool] = {}
        matched_by_service: dict[str, _MatchedPath] = {}
        for options in self._service_path_options:
            if options.service_principal in trusted_services:
                path, action_permissions = options.native
                trust_rewrite = None
            else:
                if options.rewrite is None:
                    continue
                if not update_trust_checked:
                    update_trust = self.index.preferred(
                        permission
                        for permission in self.index.by_resource.get(role_arn, ())
                        if permission.action == UPDATE_ASSUME_ROLE_POLICY_ACTION
                    )
                    update_trust_checked = True
                if update_trust is None:
                    continue
                path, action_permissions = options.rewrite
                trust_rewrite = update_trust

            allowed = service_principal_allowed.get(options.service_principal)
            if allowed is None:
                allowed = pass_role.condition_evidence.allows(
                    EvaluationContext(
                        passed_to_service=options.service_principal,
                    ),
                )
                service_principal_allowed[options.service_principal] = allowed
            if not allowed:
                continue

            match = (path, action_permissions, trust_rewrite)
            current = matched_by_service.get(options.service)
            if current is None or (
                trust_rewrite is not None,
                *self._path_preference((path, action_permissions)),
            ) < (
                current[2] is not None,
                *self._path_preference((current[0], current[1])),
            ):
                matched_by_service[options.service] = match
        return tuple(matched_by_service.values())

    @staticmethod
    def _consolidate_candidates(
        candidates: tuple[PermissionEdgeCandidate, ...],
    ) -> PermissionEdgeCandidate:
        """Merge complete alternative service paths for one target role."""
        native_services = {
            candidate.services for candidate in candidates if candidate.services
        }
        rewrite_services = {
            candidate.services_via_trust_rewrite
            for candidate in candidates
            if candidate.services_via_trust_rewrite
        }
        rewrite_services.difference_update(native_services)

        return replace(
            candidates[0],
            condition_evidence=alternative_condition_evidence(
                candidate.condition_evidence for candidate in candidates
            ),
            composed=all(candidate.composed for candidate in candidates),
            traversable=any(candidate.traversable for candidate in candidates),
            services=", ".join(sorted(native_services)),
            services_via_trust_rewrite=", ".join(sorted(rewrite_services)),
            has_trust_rewrite_path=bool(rewrite_services),
        )

    @property
    def permission_candidates(self) -> Iterator[PermissionEdgeCandidate]:
        """Emit one PassRole capability per concrete role with a valid path."""
        pass_role_permissions: dict[str, list[ProvisionalPermission]] = defaultdict(
            list
        )
        for permission in self.index.by_action.get(PASS_ROLE_ACTION, ()):
            if (
                permission.resource_type == "iam:role"
                and not permission.resource_arn.endswith("/*")
                and permission.resource_arn != self.principal_arn
                and permission.resource_account_id == permission.principal_account_id
            ):
                pass_role_permissions[permission.resource_arn].append(permission)

        for role_arn, alternatives in pass_role_permissions.items():
            pass_role = self.index.preferred(alternatives)
            if pass_role is None:
                continue
            selected_paths = self._matched_paths(role_arn, pass_role)
            if not selected_paths:
                continue

            candidates = []
            for path, selected_permissions, trust_rewrite in selected_paths:
                evidence = [pass_role, *selected_permissions]
                if trust_rewrite is not None:
                    evidence.append(trust_rewrite)
                candidates.append(
                    composite_permission_candidate(
                        self.principal_arn,
                        role_arn,
                        "iam:role",
                        ek.CAN_PASS_ROLE_TO_SERVICE,
                        evidence,
                        services=path.service if trust_rewrite is None else "",
                        services_via_trust_rewrite=(
                            path.service if trust_rewrite is not None else ""
                        ),
                        has_trust_rewrite_path=trust_rewrite is not None,
                    )
                )

            yield self._consolidate_candidates(tuple(candidates))
