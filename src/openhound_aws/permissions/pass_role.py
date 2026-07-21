from collections import defaultdict
from collections.abc import Iterator
from dataclasses import dataclass
from functools import lru_cache
from typing import TYPE_CHECKING

from pydantic import ValidationError

from openhound_aws.kinds import edges as ek
from openhound_aws.permissions.edges import composite_permission_candidate
from openhound_aws.permissions.evidence import condition_evidence_allows
from openhound_aws.permissions.principal_index import PrincipalPermissionIndex
from openhound_aws.permissions.types import (
    PermissionEdgeCandidate,
    ProvisionalPermission,
    ResourcePolicyStatementRow,
)
from openhound_aws.statements import EvaluationContext, Statement

if TYPE_CHECKING:
    from openhound_aws.lookup import AWSLookup


@dataclass(frozen=True, slots=True)
class PassRolePath:
    """One service operation through which a principal can pass a role."""

    service: str
    service_principal: str
    required_actions: tuple[str, ...]
    allow_trust_rewrite: bool = False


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


@lru_cache(maxsize=None)
def _trusted_services(
    statements: tuple[ResourcePolicyStatementRow, ...],
) -> frozenset[str]:
    """Return services allowed to assume a role by its trust policy."""
    services: set[str] = set()
    for row in statements:
        if row.policy_eval_type != "role_trust":
            continue
        try:
            statement = Statement.model_validate_json(row.statement_json)
        except ValidationError:
            continue
        if statement.is_allow and statement.matches_action("sts:AssumeRole"):
            services.update(statement.service_principals)
    return frozenset(services)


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

    def _role_trusted_services(self, role_arn: str) -> frozenset[str]:
        """Load and normalize the target role's trust-policy statements."""
        statements = tuple(
            row
            if isinstance(row, ResourcePolicyStatementRow)
            else ResourcePolicyStatementRow(*row)
            for row in self.lookup.resource_policy_statements(role_arn)
        )
        return _trusted_services(statements)

    def _required_action_permissions(
        self,
        path: PassRolePath,
        account_id: str,
    ) -> tuple[ProvisionalPermission, ...] | None:
        """Select one effective permission for every service-path prerequisite."""
        selected: list[ProvisionalPermission] = []
        for action in path.required_actions:
            permission = self.index.preferred(
                candidate
                for candidate in self.index.by_action.get(action, ())
                if candidate.resource_account_id == account_id
            )
            if permission is None:
                return None
            selected.append(permission)
        return tuple(selected)

    def _matched_paths(
        self,
        role_arn: str,
        pass_role: ProvisionalPermission,
    ) -> tuple[
        tuple[
            PassRolePath,
            tuple[ProvisionalPermission, ...],
            ProvisionalPermission | None,
        ],
        ...,
    ]:
        """Return service paths allowed by PassRole, prerequisites, and trust."""
        if pass_role.resource_account_id is None:
            return ()

        trusted_services = self._role_trusted_services(role_arn)
        update_trust = self.index.preferred(
            permission
            for permission in self.index.by_resource.get(role_arn, ())
            if permission.action == "iam:UpdateAssumeRolePolicy"
        )
        matched = []
        for path in PASS_ROLE_PATHS:
            if not condition_evidence_allows(
                pass_role.conditions,
                EvaluationContext(passed_to_service=path.service_principal),
            ):
                continue
            action_permissions = self._required_action_permissions(
                path,
                pass_role.resource_account_id,
            )
            if action_permissions is None:
                continue
            native_trust = path.service_principal in trusted_services
            trust_rewrite = (
                update_trust if not native_trust and path.allow_trust_rewrite else None
            )
            if native_trust or trust_rewrite is not None:
                matched.append((path, action_permissions, trust_rewrite))
        return tuple(matched)

    @staticmethod
    def _preferred_service_paths(
        paths: tuple[
            tuple[
                PassRolePath,
                tuple[ProvisionalPermission, ...],
                ProvisionalPermission | None,
            ],
            ...,
        ],
    ) -> tuple[
        tuple[
            PassRolePath,
            tuple[ProvisionalPermission, ...],
            ProvisionalPermission | None,
        ],
        ...,
    ]:
        """Keep the least conditional path for each supported AWS service."""
        by_service = defaultdict(list)
        for path in paths:
            by_service[path[0].service].append(path)
        return tuple(
            min(
                service_paths,
                key=lambda match: (
                    match[2] is not None,
                    sum(bool(permission.conditions) for permission in match[1]),
                    len(match[0].required_actions),
                    match[0].required_actions,
                ),
            )
            for service_paths in by_service.values()
        )

    @property
    def permission_candidates(self) -> Iterator[PermissionEdgeCandidate]:
        """Emit one PassRole capability per concrete role with a valid path."""
        pass_role_permissions: dict[str, list[ProvisionalPermission]] = defaultdict(
            list
        )
        for permission in self.index.by_action.get("iam:PassRole", ()):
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
            selected_paths = self._preferred_service_paths(
                self._matched_paths(role_arn, pass_role)
            )
            if not selected_paths:
                continue

            native_services = sorted(
                path.service
                for path, _, trust_rewrite in selected_paths
                if trust_rewrite is None
            )
            rewrite_services = sorted(
                path.service
                for path, _, trust_rewrite in selected_paths
                if trust_rewrite is not None
            )
            evidence = [pass_role]
            for _, selected_permissions, trust_rewrite in selected_paths:
                evidence.extend(selected_permissions)
                if trust_rewrite is not None:
                    evidence.append(trust_rewrite)

            yield composite_permission_candidate(
                self.principal_arn,
                role_arn,
                "iam:role",
                ek.CAN_PASS_ROLE_TO_SERVICE,
                evidence,
                services=", ".join(native_services),
                services_via_trust_rewrite=", ".join(rewrite_services),
                has_trust_rewrite_path=bool(rewrite_services),
            )
