import json
from collections import defaultdict
from collections.abc import Iterator
from dataclasses import dataclass, replace
from functools import cached_property
from typing import TYPE_CHECKING

from openhound_aws.kinds import edges as ek
from openhound_aws.permissions.edges import composite_permission_candidate
from openhound_aws.permissions.evidence import (
    alternative_condition_evidence,
    require_condition_evidence,
)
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
    edge_kind: str
    allow_trust_rewrite: bool = False


type _MatchedPath = tuple[
    PassRolePath,
    tuple[ProvisionalPermission, ...],
    ProvisionalPermission | None,
]


PASS_ROLE_PATHS = (
    PassRolePath(
        "cloudformation",
        "cloudformation.amazonaws.com",
        ("cloudformation:CreateStack",),
        ek.CAN_PASS_ROLE_VIA_CLOUDFORMATION,
    ),
    PassRolePath(
        "cloudformation",
        "cloudformation.amazonaws.com",
        ("cloudformation:CreateStackSet", "cloudformation:CreateStackInstances"),
        ek.CAN_PASS_ROLE_VIA_CLOUDFORMATION_STACK_SET,
    ),
    PassRolePath(
        "cloudformation",
        "cloudformation.amazonaws.com",
        ("cloudformation:UpdateStack",),
        ek.CAN_PASS_ROLE_VIA_CLOUDFORMATION_UPDATE,
        allow_trust_rewrite=True,
    ),
    PassRolePath(
        "cloudformation",
        "cloudformation.amazonaws.com",
        ("cloudformation:UpdateStackSet",),
        ek.CAN_PASS_ROLE_VIA_CLOUDFORMATION_STACK_SET_UPDATE,
    ),
    PassRolePath(
        "ec2", "ec2.amazonaws.com", ("ec2:RunInstances",), ek.CAN_PASS_ROLE_VIA_EC2
    ),
    PassRolePath(
        "ec2",
        "ec2.amazonaws.com",
        ("ec2:RequestSpotInstances",),
        ek.CAN_PASS_ROLE_VIA_EC2_SPOT_INSTANCES,
    ),
    PassRolePath(
        "ec2",
        "ec2.amazonaws.com",
        ("ec2:AssociateIamInstanceProfile",),
        ek.CAN_PASS_ROLE_VIA_EC2_ASSOCIATION,
        allow_trust_rewrite=True,
    ),
    PassRolePath(
        "ec2",
        "ec2.amazonaws.com",
        ("ec2:ReplaceIamInstanceProfileAssociation",),
        ek.CAN_PASS_ROLE_VIA_EC2_ASSOCIATION,
        allow_trust_rewrite=True,
    ),
    PassRolePath(
        "eks",
        "ec2.amazonaws.com",
        ("eks:CreateNodegroup",),
        ek.CAN_PASS_ROLE_VIA_EKS_NODE_GROUP,
    ),
    PassRolePath(
        "lambda",
        "lambda.amazonaws.com",
        ("lambda:CreateFunction",),
        ek.CAN_PASS_ROLE_VIA_LAMBDA,
    ),
    PassRolePath(
        "lambda",
        "lambda.amazonaws.com",
        ("lambda:UpdateFunctionConfiguration",),
        ek.CAN_PASS_ROLE_VIA_LAMBDA_UPDATE,
        allow_trust_rewrite=True,
    ),
    PassRolePath(
        "ssm",
        "ssm.amazonaws.com",
        ("ssm:CreateDocument", "ssm:CreateAssociation"),
        ek.CAN_PASS_ROLE_VIA_SSM_ASSOCIATION,
        allow_trust_rewrite=True,
    ),
    PassRolePath(
        "ssm",
        "ssm.amazonaws.com",
        ("ssm:CreateAssociation", "ec2:AssociateIamInstanceProfile"),
        ek.CAN_PASS_ROLE_VIA_SSM_ASSOCIATION_EXISTING,
        allow_trust_rewrite=True,
    ),
    PassRolePath(
        "ssm",
        "ssm.amazonaws.com",
        ("ssm:CreateAssociation", "ec2:ModifyInstanceAttribute"),
        ek.CAN_PASS_ROLE_VIA_SSM_ASSOCIATION_EXISTING,
        allow_trust_rewrite=True,
    ),
    PassRolePath(
        "ssm",
        "ssm.amazonaws.com",
        ("ssm:CreateAssociation", "ec2:ReplaceIamInstanceProfileAssociation"),
        ek.CAN_PASS_ROLE_VIA_SSM_ASSOCIATION_EXISTING,
        allow_trust_rewrite=True,
    ),
    PassRolePath(
        "ssm",
        "ssm.amazonaws.com",
        ("ssm:CreateAssociation", "ssm:SendCommand"),
        ek.CAN_PASS_ROLE_VIA_SSM_ASSOCIATION_EXISTING,
        allow_trust_rewrite=True,
    ),
    PassRolePath(
        "ssm",
        "ssm.amazonaws.com",
        ("ssm:CreateAssociation", "ssm:StartSession"),
        ek.CAN_PASS_ROLE_VIA_SSM_ASSOCIATION_EXISTING,
        allow_trust_rewrite=True,
    ),
    PassRolePath(
        "ssm",
        "ssm.amazonaws.com",
        ("ssm:CreateDocument", "ssm:StartAutomationExecution"),
        ek.CAN_PASS_ROLE_VIA_SSM_AUTOMATION,
        allow_trust_rewrite=True,
    ),
)

PASS_ROLE_PATH_EDGE_KINDS = tuple(
    dict.fromkeys(path.edge_kind for path in PASS_ROLE_PATHS)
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

        relevant_services = {path.service_principal for path in PASS_ROLE_PATHS} | {"*"}
        services_by_role: dict[str, set[str]] = defaultdict(set)
        for role_arn, trusted_service in self.lookup.role_trusted_services(account_id):
            if trusted_service in relevant_services:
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
        matched_paths = []
        for path, action_permissions in self._required_permissions_by_path.items():
            if path.service_principal in trusted_services:
                trust_rewrite = None
            else:
                if not path.allow_trust_rewrite:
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
                trust_rewrite = update_trust

            allowed = service_principal_allowed.get(path.service_principal)
            if allowed is None:
                allowed = pass_role.condition_evidence.allows(
                    EvaluationContext(
                        passed_to_service=path.service_principal,
                    ),
                )
                service_principal_allowed[path.service_principal] = allowed
            if not allowed:
                continue

            matched_paths.append((path, action_permissions, trust_rewrite))
        return tuple(matched_paths)

    @staticmethod
    def _method(
        path: PassRolePath,
        pass_role: ProvisionalPermission,
        action_permissions: tuple[ProvisionalPermission, ...],
        trust_rewrite: ProvisionalPermission | None,
    ) -> dict[str, object]:
        """Describe one viable API route for passing a role to a service."""
        evidence = (pass_role, *action_permissions)
        if trust_rewrite is not None:
            evidence += (trust_rewrite,)
        return {
            "edge_kind": path.edge_kind,
            "service": path.service,
            "required_actions": list(path.required_actions),
            "allow_sources": list(
                dict.fromkeys(
                    source
                    for permission in evidence
                    for source in permission.allow_sources
                )
            ),
            "pass_role_conditions": pass_role.condition_evidence.to_json(),
            "service_action_conditions": require_condition_evidence(
                permission.condition_evidence for permission in action_permissions
            ).to_json(),
            "requires_trust_update": trust_rewrite is not None,
        }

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
        methods = [
            method
            for candidate in candidates
            for method in json.loads(candidate.methods or "[]")
        ]
        components = [
            component
            for candidate in candidates
            for component in json.loads(candidate.composite_components or "[]")
        ]
        unique_components = list(
            {
                json.dumps(component, sort_keys=True): component
                for component in components
            }.values()
        )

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
            methods=json.dumps(methods, sort_keys=True),
            allow_sources=tuple(
                dict.fromkeys(
                    source
                    for candidate in candidates
                    for source in candidate.allow_sources
                )
            ),
            composite_components=json.dumps(unique_components, sort_keys=True),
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
            route_candidates: dict[str, list[PermissionEdgeCandidate]] = defaultdict(
                list
            )
            for path, selected_permissions, trust_rewrite in selected_paths:
                evidence = [pass_role, *selected_permissions]
                if trust_rewrite is not None:
                    evidence.append(trust_rewrite)
                candidate = replace(
                    composite_permission_candidate(
                        self.principal_arn,
                        role_arn,
                        "iam:role",
                        path.edge_kind,
                        evidence,
                        traversable=False,
                        services=path.service if trust_rewrite is None else "",
                        services_via_trust_rewrite=(
                            path.service if trust_rewrite is not None else ""
                        ),
                        has_trust_rewrite_path=trust_rewrite is not None,
                    ),
                    methods=json.dumps(
                        [
                            self._method(
                                path,
                                pass_role,
                                selected_permissions,
                                trust_rewrite,
                            )
                        ],
                        sort_keys=True,
                    ),
                )
                candidates.append(candidate)
                route_candidates[path.edge_kind].append(candidate)

            yield replace(
                self._consolidate_candidates(tuple(candidates)),
                kind=ek.CAN_PASS_ROLE_TO_SERVICE,
                traversable=True,
            )
            for route_kind, route_alternatives in route_candidates.items():
                yield replace(
                    self._consolidate_candidates(tuple(route_alternatives)),
                    kind=route_kind,
                    traversable=False,
                )
