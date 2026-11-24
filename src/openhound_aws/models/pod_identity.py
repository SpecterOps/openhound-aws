from collections.abc import Iterator
from typing import ClassVar

from dlt.common.libs.pydantic import DltConfig

# OpenHound ships without py.typed; exempt only these imports.
from openhound.core.asset import BaseAsset, EdgeDef  # type: ignore[import-untyped]
from openhound.core.models.entries_dataclass import (  # type: ignore[import-untyped]
    ConditionalEdgePath,
    PropertyMatch,
)
from pydantic import ConfigDict, Field

from openhound_aws.graph import (
    Edge,
    EdgePath,
    EdgeProperties,
)
from openhound_aws.kinds import edges as ek
from openhound_aws.kinds import nodes as nk
from openhound_aws.main import app
from openhound_aws.models.collection import ReadStatus


@app.asset(
    description="EKS Pod Identity asset, returns edges representing the relationship between EKS pods and the AWS IAM roles they assume for permissions.",
    edges=[
        EdgeDef(
            start=nk.ROLE,
            end=nk.K8S_SERVICE_ACCOUNT,
            kind=ek.KUBE_RUNS_AS,
            description="AWS IAM role runs as Kubernetes service account",
        ),
        EdgeDef(
            start=nk.EKS_CLUSTER,
            end=nk.ROLE,
            kind=ek.CAN_ASSUME_ROLE_VIA_POD_IDENTITY,
            description="EKS cluster workloads can assume an associated IAM role",
        ),
    ],
)
class EKSPodIdentity(ReadStatus, BaseAsset):
    model_config = ConfigDict(populate_by_name=True)
    dlt_config: ClassVar[DltConfig] = {"return_validated_models": True}

    cluster_name: str = Field(alias="clusterName")
    cluster_arn: str | None = Field(alias="clusterArn", default=None)
    association_arn: str | None = Field(alias="associationArn", default=None)
    owner_arn: str | None = Field(alias="ownerArn", default=None)
    role_arn: str | None = Field(alias="roleArn", default=None)
    service_account: str | None = Field(alias="serviceAccount", default=None)
    association_id: str = Field(alias="associationId")
    namespace: str | None = None
    account_id: str | None = Field(alias="accountId", default=None)
    region: str | None = None

    @property
    def as_node(self) -> None:
        return None

    @property
    def _service_account_path(self) -> ConditionalEdgePath | None:
        if self.service_account is None or self.namespace is None:
            return None
        return ConditionalEdgePath(
            kind=nk.K8S_SERVICE_ACCOUNT,
            property_matchers=[
                PropertyMatch(key="name", value=self.service_account.upper()),
                PropertyMatch(key="namespace", value=self.namespace),
                PropertyMatch(key="cluster", value=self.cluster_name),
            ],
        )

    @property
    def _role_path(self) -> EdgePath | None:
        if self.role_arn is None:
            return None
        return EdgePath(value=self.role_arn, match_by="id")

    @property
    def _aws_to_kube(self):
        if self._role_path is None or self._service_account_path is None:
            return None
        return Edge(
            kind=ek.KUBE_RUNS_AS, start=self._role_path, end=self._service_account_path
        )

    @property
    def _kube_to_aws(self):
        if (
            self.cluster_arn is None
            or self.role_arn is None
            or self.cluster_arn == self.role_arn
        ):
            return None

        return Edge(
            kind=ek.CAN_ASSUME_ROLE_VIA_POD_IDENTITY,
            start=EdgePath(value=self.cluster_arn, match_by="id"),
            end=self._role_path,
            properties=EdgeProperties(is_traversable=True),
        )

    @property
    def edges(self) -> Iterator[Edge]:
        # yield self._aws_to_kube
        if edge := self._kube_to_aws:
            yield edge
