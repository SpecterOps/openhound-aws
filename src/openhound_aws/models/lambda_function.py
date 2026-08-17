import json
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import Any, ClassVar

from dlt.common.libs.pydantic import DltConfig
from openhound.core.asset import BaseAsset, EdgeDef, NodeDef
from pydantic import BaseModel, ConfigDict, Field

from openhound_aws.graph import (
    AWSNode,
    Edge,
    EdgePath,
    NodeProperties,
    account_contains,
    account_node_id,
)
from openhound_aws.kinds import edges as ek
from openhound_aws.kinds import nodes as nk
from openhound_aws.main import app
from openhound_aws.models.iam import ResourcePolicy
from openhound_aws.permissions.edges import (
    finalized_permission_edges,
    permission_edge,
    permission_edge_definitions,
)
from openhound_aws.permissions.lambda_permissions import (
    LAMBDA_PERMISSION_ACTIONS,
    LambdaPermissions,
)


class LambdaFunctionConfiguration(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    function_name: str = Field(alias="FunctionName")
    function_arn: str = Field(alias="FunctionArn")
    runtime: str | None = Field(alias="Runtime", default=None)
    handler: str | None = Field(alias="Handler", default=None)
    role_arn: str | None = Field(alias="Role", default=None)
    code_size: int | None = Field(alias="CodeSize", default=None)
    memory_size: int | None = Field(alias="MemorySize", default=None)
    timeout: int | None = Field(alias="Timeout", default=None)
    last_modified: str | None = Field(alias="LastModified", default=None)
    description: str | None = Field(alias="Description", default=None)
    kms_key_arn: str | None = Field(alias="KMSKeyArn", default=None)
    layers: list[dict[str, Any]] | None = Field(alias="Layers", default=None)


@dataclass
class LambdaFunctionProperties(NodeProperties):
    """Properties for the Lambda function node.

    Attributes:
        runtime: Lambda runtime identifier.
        handler: Function handler.
        role_arn: IAM execution role ARN.
        code_size: Deployment package size in bytes.
        memory_size: Configured memory size in MB.
        timeout: Function timeout in seconds.
        last_modified: Last modified timestamp from Lambda.
        description: Function description.
        has_function_url: Whether a function URL configuration exists.
        is_publicly_accessible: Whether the function URL uses no auth.
        function_url: Function URL, when configured.
        function_url_auth_type: Function URL auth type, when configured.
        kms_key_arn: KMS key ARN used by the function, when configured.
        layers: Lambda layer metadata.
        resource_policy: Resource-based Lambda policy, when available.
        tags: Lambda function tags formatted as `key=value` strings.
    """

    runtime: str | None = None
    handler: str | None = None
    role_arn: str | None = None
    code_size: int | None = None
    memory_size: int | None = None
    timeout: int | None = None
    last_modified: str | None = None
    description: str | None = None
    has_function_url: bool = False
    is_publicly_accessible: bool = False
    function_url: str | None = None
    function_url_auth_type: str | None = None
    kms_key_arn: str | None = None
    layers: str | None = None
    resource_policy: str | None = None
    tags: list[str] | None = None


@app.asset(
    description="AWS Lambda function asset, returns a node representing a Lambda function.",
    node=NodeDef(
        kind=nk.LAMBDA_FUNCTION,
        properties=LambdaFunctionProperties,
        description="AWS Lambda function node",
        icon="bolt",
        color="#F59E0B",
    ),
    edges=[
        EdgeDef(
            start=nk.ACCOUNT,
            end=nk.LAMBDA_FUNCTION,
            kind=ek.CONTAINS,
            description="AWS account contains Lambda function",
        ),
        EdgeDef(
            start=nk.LAMBDA_FUNCTION,
            end=nk.ROLE,
            kind=ek.RUNS_AS,
            description="Lambda function runs as IAM role",
        ),
        EdgeDef(
            start=nk.LAMBDA_FUNCTION,
            end=nk.KMS_KEY,
            kind=ek.USES_KEY,
            description="Lambda function uses KMS key",
        ),
        *permission_edge_definitions(
            "lambda:function",
            LAMBDA_PERMISSION_ACTIONS,
        ),
    ],
)
class LambdaFunction(BaseAsset):
    model_config = ConfigDict(populate_by_name=True)
    dlt_config: ClassVar[DltConfig] = {"return_validated_models": True}
    service: ClassVar[str] = "lambda"
    resource_type: ClassVar[str] = "lambda:function"

    account_id: str = Field(alias="AccountId")
    region: str = Field(alias="Region")
    arn: str | None = Field(alias="FunctionArn", default=None)
    function: LambdaFunctionConfiguration = Field(alias="Function")
    policy: ResourcePolicy | None = Field(alias="Policy", default=None)
    function_url_config: dict[str, Any] | None = Field(
        alias="FunctionUrlConfig", default=None
    )
    tags: dict[str, str] | None = Field(alias="Tags", default=None)

    @property
    def tags_flat(self) -> list[str] | None:
        if self.tags is None:
            return None
        return [f"{key}={value}" for key, value in self.tags.items()]

    @property
    def function_arn(self) -> str:
        return self.function.function_arn or self.record_function_arn or ""

    @property
    def function_url(self) -> str | None:
        if self.function_url_config:
            return self.function_url_config.get("FunctionUrl")
        return None

    @property
    def function_url_auth_type(self) -> str | None:
        if self.function_url_config:
            return self.function_url_config.get("AuthType")
        return None

    @property
    def as_node(self) -> AWSNode:
        properties = LambdaFunctionProperties(
            name=f"{self.account_id}:{self.function.function_name}",
            displayname=self.function.function_name,
            account_id=self.account_id,
            region=self.region,
            arn=self.function_arn,
            environmentid=account_node_id(self.account_id),
            runtime=self.function.runtime,
            handler=self.function.handler,
            role_arn=self.function.role_arn,
            code_size=self.function.code_size,
            memory_size=self.function.memory_size,
            timeout=self.function.timeout,
            last_modified=self.function.last_modified,
            description=self.function.description,
            has_function_url=self.function_url_config is not None,
            is_publicly_accessible=self.function_url_auth_type == "NONE",
            function_url=self.function_url,
            function_url_auth_type=self.function_url_auth_type,
            kms_key_arn=self.function.kms_key_arn,
            layers=(json.dumps(self.function.layers) if self.function.layers else None),
            resource_policy=(
                self.policy.model_dump_json(by_alias=True, exclude_none=True)
                if self.policy is not None
                else None
            ),
            tags=self.tags_flat,
        )
        return AWSNode(kinds=[nk.LAMBDA_FUNCTION], properties=properties)

    @property
    def _containment_edges(self) -> Iterator[Edge]:
        yield account_contains(self.as_node)

    @property
    def _runs_as_edges(self) -> Iterator[Edge]:
        if self.function.role_arn:
            yield Edge(
                kind=ek.RUNS_AS,
                start=EdgePath(value=self.as_node.id, match_by="id"),
                end=EdgePath(value=self.function.role_arn, match_by="id"),
            )

    @property
    def _kms_edges(self) -> Iterator[Edge]:
        if self.function.kms_key_arn:
            yield Edge(
                kind=ek.USES_KEY,
                start=EdgePath(value=self.as_node.id, match_by="id"),
                end=EdgePath(value=self.function.kms_key_arn, match_by="id"),
            )

    @classmethod
    def identity_final_permission_edges(
        cls,
        rows: Iterable[tuple],
    ) -> Iterator[Edge]:
        """Project finalized management permissions targeting a Lambda function."""
        yield from finalized_permission_edges(rows, cls.resource_type)

    @property
    def _permission_edges(self) -> Iterator[Edge]:
        permissions = LambdaPermissions(
            self.function_arn,
            self.account_id,
            self.resource_type,
            self._lookup,
        )
        for candidate in permissions.permission_candidates:
            yield permission_edge(candidate)

    @property
    def edges(self) -> Iterator[Edge]:
        yield from self._containment_edges
        yield from self._runs_as_edges
        # yield from self._kms_edges
        account_dispatch = getattr(
            self._lookup,
            "account_permission_dispatch_available",
            None,
        )
        if not callable(account_dispatch) or not account_dispatch():
            yield from self._permission_edges
