from collections.abc import Collection, Iterable, Iterator
from dataclasses import dataclass
from functools import cached_property
from heapq import merge
from itertools import groupby
from typing import TYPE_CHECKING

from openhound_aws.permissions.base import ResourcePolicyPermissions
from openhound_aws.permissions.catalog import (
    ACTION_TO_EDGE_KIND,
    actions_for_resource_type,
)
from openhound_aws.permissions.constraints import (
    PreparedConstraintStatement,
    PreparedPrincipalConstraints,
    evaluate_identity_request_constraints_batch,
    prepare_constraint_statements,
    prepare_principal_constraints,
)
from openhound_aws.permissions.evidence import ConditionEvidence
from openhound_aws.permissions.types import (
    BoundaryMode,
    EvaluatedPermission,
    PermissionEdgeCandidate,
    PermissionRequest,
    PrincipalConstraintInput,
    ProvisionalPermission,
    ResourcePolicyStatementRow,
    S3ObjectPermissionRequestRow,
    S3PermissionCandidateRow,
)
from openhound_aws.statements import ConditionResult, EvaluationContext

if TYPE_CHECKING:
    from openhound_aws.lookup import AWSLookup

S3_OBJECT_PERMISSION_ACTIONS = actions_for_resource_type("s3:object")
S3_OBJECT_PERMISSION_EDGE_KINDS = frozenset(
    ACTION_TO_EDGE_KIND[action] for action in S3_OBJECT_PERMISSION_ACTIONS
)
S3_BUCKET_PERMISSION_ACTIONS = (
    actions_for_resource_type("s3:bucket") | S3_OBJECT_PERMISSION_ACTIONS
)
S3_ACL_PERMISSION_ACTIONS = {
    "READ": frozenset({"s3:ListBucket"}),
    "WRITE": frozenset({"s3:PutObject"}),
    "READ_ACP": frozenset({"s3:GetBucketAcl"}),
    "WRITE_ACP": frozenset({"s3:PutBucketAcl"}),
    "FULL_CONTROL": frozenset(
        {
            "s3:ListBucket",
            "s3:PutObject",
            "s3:GetBucketAcl",
            "s3:PutBucketAcl",
        }
    ),
}


def has_modeled_public_acl(acl: dict | None) -> bool:
    """Return whether a collected ACL can produce one of the modeled grants."""
    if not isinstance(acl, dict):
        return False

    for grant in acl.get("Grants", ()):
        grantee = grant.get("Grantee", {})
        if grantee.get("Type") != "Group":
            continue
        if grantee.get("URI", "").rsplit("/", 1)[-1] not in {
            "AllUsers",
            "AuthenticatedUsers",
        }:
            continue
        if grant.get("Permission") in S3_ACL_PERMISSION_ACTIONS:
            return True
    return False


@dataclass(frozen=True, slots=True)
class S3AuthorizationContext:
    object_ownership: str | None = None
    ignore_public_acls: bool = False
    restrict_public_buckets: bool = False
    resource_tags: str = "[]"
    resource_tags_known: bool = False


@dataclass(frozen=True, slots=True)
class S3PermissionTarget:
    action: str
    evaluation_arn: str
    edge_arn: str
    account_id: str
    resource_type: str

    def request(
        self,
        principal_arn: str,
        principal_account_id: str,
    ) -> PermissionRequest:
        """Build the S3 authorization request against the policy-matching ARN."""
        return PermissionRequest(
            principal_arn=principal_arn,
            principal_account_id=principal_account_id,
            action=self.action,
            resource_arn=self.evaluation_arn,
            resource_account_id=self.account_id,
        )

    def permission(
        self,
        principal_arn: str,
        principal_account_id: str,
        condition_evidence: ConditionEvidence | None = None,
        allow_sources: tuple[str, ...] = (),
    ) -> EvaluatedPermission:
        """Project an accepted S3 request to its collected bucket or object ARN."""
        return EvaluatedPermission(
            principal_arn=principal_arn,
            principal_account_id=principal_account_id,
            action=self.action,
            resource_arn=self.edge_arn,
            resource_account_id=self.account_id,
            resource_type=self.resource_type,
            condition_evidence=condition_evidence or ConditionEvidence(),
            allow_sources=allow_sources,
        )


@dataclass(frozen=True, slots=True)
class S3ObjectPolicyRoute:
    """Bucket-policy statements and principals applicable to one object target."""

    target: S3PermissionTarget
    statements: tuple[ResourcePolicyStatementRow, ...]
    exact_principals: frozenset[str]
    wildcard_statements: tuple[ResourcePolicyStatementRow, ...]
    selectors_preselected: bool


class S3Permissions(ResourcePolicyPermissions):
    def __init__(
        self,
        resource_arn: str,
        resource_account_id: str,
        resource_type: str,
        lookup: "AWSLookup",
        *,
        policy_is_public: bool | None = None,
        candidate_rows: Iterable[S3PermissionCandidateRow | tuple] | None = None,
        statement_rows: Iterable[ResourcePolicyStatementRow | tuple] | None = None,
        authorization_context: S3AuthorizationContext | None = None,
        object_request_rows: Iterable[
            S3ObjectPermissionRequestRow | tuple
        ] | None = None,
        iam_principals: Iterable[tuple[str, str, str]] | None = None,
    ) -> None:
        """Bind S3 policy and ACL evaluation to one bucket or object."""
        super().__init__(
            resource_arn,
            resource_account_id,
            resource_type,
            lookup,
            statement_rows=statement_rows,
        )
        self.policy_is_public = policy_is_public
        self._provided_candidate_rows = (
            tuple(
                S3PermissionCandidateRow.from_lookup_row(row)
                for row in candidate_rows
            )
            if candidate_rows is not None
            else None
        )
        self._provided_authorization_context = authorization_context
        self._provided_object_request_rows = (
            tuple(
                S3ObjectPermissionRequestRow.from_lookup_row(row)
                for row in object_request_rows
            )
            if object_request_rows is not None
            else None
        )
        self._provided_iam_principals = (
            tuple(iam_principals) if iam_principals is not None else None
        )
        self._target_statement_rows: dict[
            tuple[str, str],
            tuple[ResourcePolicyStatementRow, ...],
        ] = {}
        self._wildcard_statement_rows: dict[
            tuple[str, str],
            tuple[ResourcePolicyStatementRow, ...],
        ] = {}
        self._object_request_contexts: dict[str, EvaluationContext] = {}
        self._object_constraint_programs: dict[
            tuple[str, str],
            PreparedPrincipalConstraints,
        ] = {}

    @property
    def candidate_rows(self) -> Iterator[S3PermissionCandidateRow]:
        """Stream request-grain S3 authorization sources expanded by DuckDB."""
        if self._provided_candidate_rows is not None:
            yield from self._provided_candidate_rows
            return
        iterator = getattr(self.lookup, "iter_s3_permission_candidates", None)
        rows = (
            iterator(self.resource_arn)
            if callable(iterator)
            else self.lookup.s3_permission_candidates(self.resource_arn)
        )
        for row in rows:
            yield S3PermissionCandidateRow.from_lookup_row(row)

    @property
    def _bucket_arn(self) -> str:
        """Return the bucket ARN that owns policy for this S3 target."""
        return self.resource_arn.split("/", 1)[0]

    @property
    def statement_resource_arn(self) -> str:
        """Read object authorization statements from the parent bucket policy."""
        return self._bucket_arn

    @cached_property
    def auth_context(self) -> S3AuthorizationContext:
        """Return effective ownership and public-access controls for the bucket."""
        if self._provided_authorization_context is not None:
            return self._provided_authorization_context
        values = self.lookup.s3_bucket_authorization_context(
            self._bucket_arn,
            self.resource_account_id,
        )
        return (
            S3AuthorizationContext(*values)
            if values is not None
            else S3AuthorizationContext()
        )

    @cached_property
    def is_public(self) -> bool:
        """Return AWS policy-public status, with a conservative statement fallback."""
        if self.policy_is_public is not None:
            return self.policy_is_public

        # Preserve the previous conservative behavior when policy status could not
        # be collected. AWS's policy status remains authoritative when available.
        for row in self.statements:
            statement = self._parsed_statement(row)
            if (
                statement is not None
                and statement.is_allow
                and "*" in statement.aws_principals
            ):
                return True
        return False

    def _evaluation_context(
        self,
        request: PermissionRequest,
    ) -> EvaluationContext:
        """Add collected bucket tags to S3 policy condition context."""
        context = super()._evaluation_context(request)
        if not self.auth_context.resource_tags_known:
            return context
        return context.model_copy(
            update={
                "resource_tags": EvaluationContext._parse_tags(
                    self.auth_context.resource_tags
                )
            }
        )

    def target(self, action: str) -> S3PermissionTarget | None:
        """Resolve the S3 policy ARN and graph ARN governed by an action."""

        # If the resource type is a bucket:
        if self.resource_type == "s3:bucket":
            if action not in S3_BUCKET_PERMISSION_ACTIONS:
                return None

            evaluation_arn = (
                f"{self.resource_arn}/*"
                if action in S3_OBJECT_PERMISSION_ACTIONS
                else self.resource_arn
            )

        # If the resource type is a bucket object
        elif self.resource_type == "s3:object":
            if action not in S3_OBJECT_PERMISSION_ACTIONS:
                return None
            evaluation_arn = self.resource_arn

        else:
            return None

        return S3PermissionTarget(
            action=action,
            evaluation_arn=evaluation_arn,
            edge_arn=self.resource_arn,
            account_id=self.resource_account_id,
            resource_type=self.resource_type,
        )

    def _statements_for_target(
        self,
        target: S3PermissionTarget,
    ) -> tuple[ResourcePolicyStatementRow, ...]:
        """Select action/resource statements once for this S3 evaluator."""
        key = target.action, target.evaluation_arn
        cached = self._target_statement_rows.get(key)
        if cached is not None:
            return cached

        selected: list[ResourcePolicyStatementRow] = []
        for row in self.statements:
            statement = self._parsed_statement(row)
            if statement is None:
                continue
            if not statement.matches_action(target.action):
                continue
            if statement.has_resource_policy_variables or statement.matches_resource(
                target.evaluation_arn
            ):
                selected.append(row)
        result = tuple(selected)
        self._target_statement_rows[key] = result
        return result

    def _wildcard_statements_for_target(
        self,
        target: S3PermissionTarget,
    ) -> tuple[ResourcePolicyStatementRow, ...]:
        key = target.action, target.evaluation_arn
        cached = self._wildcard_statement_rows.get(key)
        if cached is not None:
            return cached

        selected: list[ResourcePolicyStatementRow] = []
        for row in self._statements_for_target(target):
            statement = self._parsed_statement(row)
            if statement is None:
                continue
            if statement.is_deny or (
                statement.is_allow
                and (
                    "*" in statement.aws_principals
                    or statement.not_principal is not None
                )
            ):
                selected.append(row)
        result = tuple(selected)
        self._wildcard_statement_rows[key] = result
        return result

    def identity_permission(
        self,
        permission: ProvisionalPermission,
        target: S3PermissionTarget,
        *,
        context: EvaluationContext | None = None,
    ) -> EvaluatedPermission | None:
        """Evaluate an IAM-approved S3 request against applicable bucket policy.

        A same-account request with no bucket policy needs no additional Allow or
        Deny evaluation. Cross-account requests always require a bucket-policy
        Allow, while same-account requests with a policy still evaluate its
        explicit Denies.
        """
        same_account = permission.principal_account_id == target.account_id
        if not permission.resource_has_policy:
            if not same_account:
                return None
            return target.permission(
                permission.principal_arn,
                permission.principal_account_id,
                permission.condition_evidence,
                permission.allow_sources,
            )

        if (
            not same_account
            and self.auth_context.restrict_public_buckets
            and self.is_public
        ):
            return None

        decision = self.evaluate_resource_policy(
            target.request(
                permission.principal_arn,
                permission.principal_account_id,
            ),
            require_allow=not same_account,
            context=context,
            statements=self._statements_for_target(target),
        )
        if not decision.allowed:
            return None

        return target.permission(
            permission.principal_arn,
            permission.principal_account_id,
            permission.condition_evidence.require(
                decision.condition_evidence,
            ),
            tuple(dict.fromkeys((*permission.allow_sources, *decision.allow_sources))),
        )

    def independent_source_permission(
        self,
        target: S3PermissionTarget,
        principal_arn: str,
        principal_account_id: str,
        *,
        boundary_mode: BoundaryMode,
        require_policy_allow: bool,
        statements: Iterable[ResourcePolicyStatementRow] | None = None,
        statements_match_action_resource: bool = False,
        context: EvaluationContext | None = None,
        prepared_constraints: PreparedPrincipalConstraints | None = None,
    ) -> EvaluatedPermission | None:
        """Apply generic AWS ceilings to an S3 policy or ACL grant."""
        decision = self.evaluate_direct_grant(
            target.request(principal_arn, principal_account_id),
            boundary_mode,
            require_policy_allow=require_policy_allow,
            statements=statements,
            statements_match_action_resource=statements_match_action_resource,
            context=context,
            prepared_constraints=prepared_constraints,
        )
        if not decision.allowed:
            return None
        return target.permission(
            principal_arn,
            principal_account_id,
            decision.condition_evidence,
            decision.allow_sources,
        )

    @staticmethod
    def _candidate_target(row: S3PermissionCandidateRow) -> S3PermissionTarget:
        """Build the policy and graph target materialized for an S3 candidate."""
        return S3PermissionTarget(
            action=row.action,
            evaluation_arn=row.evaluation_arn,
            edge_arn=row.resource_arn,
            account_id=row.resource_account_id,
            resource_type=row.resource_type,
        )

    @staticmethod
    def _is_bucket_object_namespace(target: S3PermissionTarget) -> bool:
        """Return whether a bucket edge represents its synthetic object namespace."""
        return (
            target.resource_type == "s3:bucket"
            and target.action in S3_OBJECT_PERMISSION_ACTIONS
            and target.evaluation_arn == f"{target.edge_arn}/*"
        )

    @staticmethod
    def _supported_namespace_evidence(
        evidence: ConditionEvidence,
    ) -> ConditionEvidence | None:
        """Remove unresolved positive selectors that cannot establish a namespace."""
        if not evidence:
            return evidence

        surviving_paths = []
        for path in evidence.any_of:
            surviving_scopes = []
            for scope in path.all_of:
                alternatives = tuple(
                    alternative
                    for alternative in scope.alternatives
                    if not (
                        alternative.effect == "Allow"
                        and alternative.resource is not None
                    )
                )
                if not alternatives:
                    break
                surviving_scopes.append(
                    scope.model_copy(update={"alternatives": alternatives})
                )
            else:
                surviving_paths.append(
                    path.model_copy(update={"all_of": tuple(surviving_scopes)})
                )

        if not surviving_paths:
            return None
        return evidence.model_copy(update={"any_of": tuple(surviving_paths)})

    def _evaluate_candidate(
        self,
        row: S3PermissionCandidateRow,
    ) -> EvaluatedPermission | None:
        """Apply the existing authorization path for one materialized source."""
        target = self._candidate_target(row)
        condition_evidence = ConditionEvidence.from_json(row.conditions)
        if row.requires_condition_evaluation:
            request = target.request(
                row.principal_arn,
                row.principal_account_id,
            )
            resolved_evidence = condition_evidence.resolve(
                self._evaluation_context(request),
                request.resource_arn,
            )
            if resolved_evidence is None:
                return None
            condition_evidence = resolved_evidence
            if self._is_bucket_object_namespace(target):
                supported_evidence = self._supported_namespace_evidence(
                    condition_evidence
                )
                if supported_evidence is None:
                    return None
                condition_evidence = supported_evidence

        if row.evaluation_complete:
            if (
                row.authorization_source == "s3_acl"
                and row.principal_account_id != row.resource_account_id
                and self.auth_context.restrict_public_buckets
                and self.is_public
            ):
                return None
            return target.permission(
                row.principal_arn,
                row.principal_account_id,
                condition_evidence,
            )

        if row.authorization_source == "identity":
            return self.identity_permission(
                ProvisionalPermission(
                    principal_arn=row.principal_arn,
                    principal_account_id=row.principal_account_id,
                    action=row.action,
                    resource_arn=row.resource_arn,
                    resource_account_id=row.resource_account_id,
                    resource_type=row.resource_type,
                    resource_has_policy=row.resource_has_policy,
                    condition_evidence=condition_evidence,
                ),
                target,
            )

        if row.authorization_source == "s3_acl":
            if (
                row.principal_account_id != row.resource_account_id
                and self.auth_context.restrict_public_buckets
                and self.is_public
            ):
                return None
            return self.independent_source_permission(
                target,
                row.principal_arn,
                row.principal_account_id,
                boundary_mode=BoundaryMode.DENY_ONLY,
                require_policy_allow=False,
            )

        if row.authorization_source == "resource_policy_exact":
            statements = self._statements_for_target(target)
        elif row.authorization_source == "resource_policy_wildcard":
            statements = self._wildcard_statements_for_target(target)
        else:
            return None

        if row.boundary_mode is None:
            return None
        return self.independent_source_permission(
            target,
            row.principal_arn,
            row.principal_account_id,
            boundary_mode=BoundaryMode(row.boundary_mode),
            require_policy_allow=True,
            statements=statements,
        )

    def _object_target(
        self,
        action: str,
        object_arn: str,
    ) -> S3PermissionTarget | None:
        """Build one concrete object target owned by this bucket evaluator."""
        if action not in S3_OBJECT_PERMISSION_ACTIONS:
            return None
        return S3PermissionTarget(
            action=action,
            evaluation_arn=object_arn,
            edge_arn=object_arn,
            account_id=self.resource_account_id,
            resource_type="s3:object",
        )

    def _object_context(
        self,
        target: S3PermissionTarget,
        principal_arn: str,
        principal_account_id: str,
    ) -> EvaluationContext:
        """Reuse principal and bucket context across every object in the batch."""
        context = self._object_request_contexts.get(principal_arn)
        if context is None:
            context = self._evaluation_context(
                target.request(principal_arn, principal_account_id)
            )
            self._object_request_contexts[principal_arn] = context
        return context

    def _principal_constraint_inputs(
        self,
        principal_arns: tuple[str, ...],
    ) -> tuple[PrincipalConstraintInput, ...]:
        """Load one bucket batch, with a fallback for lightweight test lookups."""
        batch_loader = getattr(self.lookup, "principal_constraint_inputs", None)
        if callable(batch_loader):
            return batch_loader(principal_arns)
        return tuple(
            PrincipalConstraintInput(
                principal_arn=principal_arn,
                condition_values=self.lookup.principal_condition_values(
                    principal_arn
                ),
                has_boundary=(
                    self.lookup.permission_boundary(principal_arn) is not None
                ),
                statements=self.lookup.principal_constraint_statements(
                    principal_arn
                ),
            )
            for principal_arn in principal_arns
        )

    def _prepare_object_constraint_programs(
        self,
        request_rows: tuple[S3ObjectPermissionRequestRow, ...],
    ) -> None:
        """Prepare all principal/action constraints needed by one bucket batch."""
        request_rows = tuple(
            row
            for row in request_rows
            if (row.principal_arn, row.action) not in self._object_constraint_programs
        )
        if not request_rows:
            return

        principal_arns = tuple(
            sorted({row.principal_arn for row in request_rows})
        )
        inputs = {
            constraint_input.principal_arn: constraint_input
            for constraint_input in self._principal_constraint_inputs(
                principal_arns
            )
        }
        prepared_principal_rows = {
            principal_arn: prepare_constraint_statements(
                constraint_input.statements
            )
            for principal_arn, constraint_input in inputs.items()
        }
        prepared_organization_rows: dict[
            tuple[str, str],
            tuple[PreparedConstraintStatement, ...],
        ] = {}
        organization_scopes: dict[tuple[str, str], tuple[str, ...]] = {}

        def organization_constraints(
            evaluation_type: str,
            account_id: str,
        ) -> tuple[
            tuple[PreparedConstraintStatement, ...],
            tuple[str, ...],
        ]:
            key = evaluation_type, account_id
            if key not in prepared_organization_rows:
                prepared_organization_rows[key] = prepare_constraint_statements(
                    self.lookup.organization_constraint_statements(
                        evaluation_type,
                        account_id,
                    )
                )
                organization_scopes[key] = self.lookup.organization_policy_scopes(
                    evaluation_type,
                    account_id,
                )
            return prepared_organization_rows[key], organization_scopes[key]

        for row in request_rows:
            key = row.principal_arn, row.action
            if key in self._object_constraint_programs:
                continue
            constraint_input = inputs[row.principal_arn]
            if ":role/aws-service-role/" in row.principal_arn:
                scp_rows: tuple[PreparedConstraintStatement, ...] = ()
                scp_scopes: tuple[str, ...] = ()
                principal_rcp_rows: tuple[PreparedConstraintStatement, ...] = ()
                principal_rcp_scopes: tuple[str, ...] = ()
            else:
                scp_rows, scp_scopes = organization_constraints(
                    "scp",
                    row.principal_account_id,
                )
                (
                    principal_rcp_rows,
                    principal_rcp_scopes,
                ) = organization_constraints(
                    "rcp",
                    self.resource_account_id,
                )
            self._object_constraint_programs[key] = (
                prepare_principal_constraints(
                    row.action,
                    prepared_principal_rows[row.principal_arn],
                    has_boundary=constraint_input.has_boundary,
                    scp_statements=scp_rows,
                    scp_scopes=scp_scopes,
                    rcp_statements=principal_rcp_rows,
                    rcp_scopes=principal_rcp_scopes,
                )
            )
            self._object_request_contexts[row.principal_arn] = (
                EvaluationContext.from_principal_values(
                    row.principal_arn,
                    constraint_input.condition_values,
                ).with_resource_account(
                    self.lookup,
                    self.resource_account_id,
                )
            )
            if self.auth_context.resource_tags_known:
                self._object_request_contexts[row.principal_arn] = (
                    self._object_request_contexts[
                        row.principal_arn
                    ].model_copy(
                        update={
                            "resource_tags": EvaluationContext._parse_tags(
                                self.auth_context.resource_tags
                            )
                        }
                    )
                )

    def _object_policy_routes(
        self,
        action: str,
        object_arns: tuple[str, ...],
    ) -> tuple[S3ObjectPolicyRoute, ...]:
        """Prepare one action's bucket-policy routes over bounded objects."""
        action_rows = []
        for row in self.statements:
            statement = self._parsed_statement(row)
            if statement is not None and statement.matches_action(action):
                action_rows.append((row, statement))
        if not action_rows:
            return ()

        routes = []
        for object_arn in object_arns:
            target = self._object_target(action, object_arn)
            if target is None:
                continue

            selected_rows = []
            exact_principals: set[str] = set()
            wildcard_rows = []
            has_wildcard_allow = False
            has_variable_selector = False
            for row, statement in action_rows:
                if statement.has_resource_policy_variables:
                    has_variable_selector = True
                elif not statement.matches_resource(target.evaluation_arn):
                    continue
                selected_rows.append(row)

                if statement.is_deny:
                    wildcard_rows.append(row)
                    continue
                if not statement.is_allow:
                    continue
                for principal_arn in statement.aws_principals:
                    if "*" not in principal_arn and (
                        ":user/" in principal_arn or ":role/" in principal_arn
                    ):
                        exact_principals.add(principal_arn)
                if (
                    "*" in statement.aws_principals
                    or statement.not_principal is not None
                ):
                    has_wildcard_allow = True
                    wildcard_rows.append(row)

            if not selected_rows:
                continue
            routes.append(
                S3ObjectPolicyRoute(
                    target=target,
                    statements=tuple(selected_rows),
                    exact_principals=frozenset(exact_principals),
                    wildcard_statements=(
                        tuple(wildcard_rows) if has_wildcard_allow else ()
                    ),
                    selectors_preselected=not has_variable_selector,
                )
            )
        return tuple(routes)

    def _object_identity_permissions(
        self,
        object_arns: tuple[str, ...],
        covered_namespace_capabilities: Collection[tuple[str, str]],
    ) -> Iterator[EvaluatedPermission]:
        """Evaluate each compact request across one bucket's bounded inventory."""
        request_rows = tuple(
            sorted(
                dict.fromkeys(
                    self._provided_object_request_rows
                    if self._provided_object_request_rows is not None
                    else (
                        S3ObjectPermissionRequestRow.from_lookup_row(raw_row)
                        for raw_row in self.lookup.s3_object_permission_requests(
                            self._bucket_arn
                        )
                    )
                ),
                key=lambda row: (row.principal_arn, row.action),
            )
        )
        request_rows = tuple(
            row
            for row in request_rows
            if (
                row.principal_arn,
                ACTION_TO_EDGE_KIND[row.action],
            )
            not in covered_namespace_capabilities
        )
        self._prepare_object_constraint_programs(request_rows)
        resource_has_policy = bool(self.statements)
        targets_by_action = {
            action: tuple(
                target
                for object_arn in object_arns
                if (target := self._object_target(action, object_arn)) is not None
            )
            for action in {row.action for row in request_rows}
        }
        target_arns_by_action = {
            action: tuple(target.evaluation_arn for target in targets)
            for action, targets in targets_by_action.items()
        }
        static_selector_cache: dict[
            tuple[str | None, str],
            tuple[ConditionResult, ...],
        ] = {}

        for row in request_rows:
            targets = targets_by_action[row.action]
            if not targets:
                continue
            context = self._object_context(
                targets[0],
                row.principal_arn,
                row.principal_account_id,
            )
            decisions = evaluate_identity_request_constraints_batch(
                self.lookup,
                targets[0].request(
                    row.principal_arn,
                    row.principal_account_id,
                ),
                target_arns_by_action[row.action],
                context=context,
                prepared=self._object_constraint_programs[
                    (row.principal_arn, row.action)
                ],
                static_selector_cache=static_selector_cache,
            )
            for target, decision in zip(targets, decisions, strict=True):
                if not decision.allowed:
                    continue
                permission = self.identity_permission(
                    ProvisionalPermission(
                        principal_arn=row.principal_arn,
                        principal_account_id=row.principal_account_id,
                        action=row.action,
                        resource_arn=target.edge_arn,
                        resource_account_id=self.resource_account_id,
                        resource_type="s3:object",
                        resource_has_policy=resource_has_policy,
                        condition_evidence=decision.condition_evidence,
                        allow_sources=decision.allow_sources,
                    ),
                    target,
                    context=context,
                )
                if permission is not None:
                    yield permission

    def _object_direct_policy_permissions(
        self,
        object_arns: tuple[str, ...],
        covered_namespace_capabilities: Collection[tuple[str, str]],
    ) -> Iterator[EvaluatedPermission]:
        """Evaluate bucket-policy grants across one bounded object inventory."""
        if not self.statements:
            return

        routes_by_action = {
            action: routes
            for action in S3_OBJECT_PERMISSION_ACTIONS
            if (routes := self._object_policy_routes(action, object_arns))
        }

        exact_principal_accounts = {
            principal_arn: self.principal_account_id(principal_arn)
            for principal_arn in {
                principal_arn
                for routes in routes_by_action.values()
                for route in routes
                for principal_arn in route.exact_principals
            }
        }
        principal_inventory = (
            self._provided_iam_principals
            if self._provided_iam_principals is not None
            else self.lookup.iam_principals()
        )
        wildcard_principals = (
            tuple(
                (principal_arn, principal_account_id)
                for principal_arn, principal_account_id, _ in dict.fromkeys(
                    principal_inventory
                )
                if principal_account_id == self.resource_account_id
            )
            if any(
                route.wildcard_statements
                for routes in routes_by_action.values()
                for route in routes
            )
            else ()
        )
        wildcard_principal_arns = frozenset(
            principal_arn for principal_arn, _ in wildcard_principals
        )

        actions_by_principal: dict[str, set[str]] = {}
        principal_accounts: dict[str, str] = {}
        for action, routes in routes_by_action.items():
            edge_kind = ACTION_TO_EDGE_KIND[action]
            for principal_arn, principal_account_id in exact_principal_accounts.items():
                if principal_account_id != self.resource_account_id:
                    continue
                if (principal_arn, edge_kind) in covered_namespace_capabilities:
                    continue
                if any(principal_arn in route.exact_principals for route in routes):
                    principal_accounts[principal_arn] = self.resource_account_id
                    actions_by_principal.setdefault(principal_arn, set()).add(action)
            if any(route.wildcard_statements for route in routes):
                for principal_arn, principal_account_id in wildcard_principals:
                    if (principal_arn, edge_kind) in covered_namespace_capabilities:
                        continue
                    principal_accounts[principal_arn] = principal_account_id
                    actions_by_principal.setdefault(principal_arn, set()).add(action)

        direct_requests = tuple(
            S3ObjectPermissionRequestRow(
                principal_arn=principal_arn,
                principal_account_id=principal_accounts[principal_arn],
                action=action,
            )
            for principal_arn in sorted(actions_by_principal)
            for action in sorted(actions_by_principal[principal_arn])
        )
        self._prepare_object_constraint_programs(direct_requests)

        for principal_arn in sorted(actions_by_principal):
            principal_account_id = principal_accounts[principal_arn]
            for action in sorted(actions_by_principal[principal_arn]):
                routes = routes_by_action[action]
                for route in routes:
                    if principal_arn in route.exact_principals:
                        context = self._object_context(
                            route.target,
                            principal_arn,
                            principal_account_id,
                        )
                        permission = self.independent_source_permission(
                            route.target,
                            principal_arn,
                            principal_account_id,
                            boundary_mode=(
                                BoundaryMode.REQUIRE_ALLOW
                                if ":role/" in principal_arn
                                else BoundaryMode.DENY_ONLY
                            ),
                            require_policy_allow=True,
                            statements=route.statements,
                            statements_match_action_resource=(
                                route.selectors_preselected
                            ),
                            context=context,
                            prepared_constraints=self._object_constraint_programs[
                                (principal_arn, action)
                            ],
                        )
                        if permission is not None:
                            yield permission

                    if (
                        not route.wildcard_statements
                        or principal_arn not in wildcard_principal_arns
                    ):
                        continue
                    context = self._object_context(
                        route.target,
                        principal_arn,
                        principal_account_id,
                    )
                    permission = self.independent_source_permission(
                        route.target,
                        principal_arn,
                        principal_account_id,
                        boundary_mode=BoundaryMode.DENY_ONLY,
                        require_policy_allow=True,
                        statements=route.wildcard_statements,
                        statements_match_action_resource=route.selectors_preselected,
                        context=context,
                        prepared_constraints=self._object_constraint_programs[
                            (principal_arn, action)
                        ],
                    )
                    if permission is not None:
                        yield permission

    def _evaluate_object_permissions(
        self,
        object_arns: tuple[str, ...],
        covered_namespace_capabilities: Collection[tuple[str, str]] = (),
    ) -> Iterator[EvaluatedPermission]:
        """Evaluate exact-object authorization with one bucket-scoped cache set."""
        identity_permissions = self._object_identity_permissions(
            object_arns,
            covered_namespace_capabilities,
        )
        direct_permissions = self._object_direct_policy_permissions(
            object_arns,
            covered_namespace_capabilities,
        )
        yield from merge(
            identity_permissions,
            direct_permissions,
            key=lambda permission: permission.principal_arn,
        )

    def object_permission_candidates(
        self,
        object_arns: Iterable[str],
        *,
        covered_namespace_capabilities: Collection[tuple[str, str]] = (),
    ) -> Iterator[PermissionEdgeCandidate]:
        """Project exact-object permissions for one bounded bucket inventory."""
        bounded_object_arns = tuple(dict.fromkeys(object_arns))
        if not bounded_object_arns:
            return
        permissions = self._evaluate_object_permissions(
            bounded_object_arns,
            covered_namespace_capabilities,
        )
        for _, principal_permissions in groupby(
            permissions,
            key=lambda permission: permission.principal_arn,
        ):
            yield from self.project(principal_permissions)

    def _evaluate_permissions(self) -> Iterator[EvaluatedPermission]:
        """Finalize compact identity requests and consume SQL-final direct grants."""
        if self.resource_type == "s3:object":
            yield from self._evaluate_object_permissions((self.resource_arn,))
            return

        for row in self.candidate_rows:
            permission = self._evaluate_candidate(row)
            if permission is not None:
                yield permission
