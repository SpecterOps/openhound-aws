from collections.abc import Iterator

from openhound.core.asset import BaseAsset, EdgeDef
from pydantic import ConfigDict, Field

from openhound_aws.graph import (
    ConditionalEdgePath,
    Edge,
    PropertyMatch,
)
from openhound_aws.kinds import edges as ek
from openhound_aws.kinds import nodes as nk
from openhound_aws.main import app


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
            start=nk.K8S_SERVICE_ACCOUNT,
            end=nk.ROLE,
            kind=ek.ALLOWS_ASSUME,
            description="Kube SA allowed to assume AWS IAM role",
        ),
    ],
)
class EKSPodIdentity(BaseAsset):
    model_config = ConfigDict(populate_by_name=True)

    cluster_name: str = Field(alias="clusterName")
    association_arn: str = Field(alias="associationArn")
    owner_arn: str | None = Field(alias="ownerArn", default=None)
    role_arn: str = Field(alias="roleArn")
    service_account: str = Field(alias="serviceAccount")
    association_id: str = Field(alias="associationId")
    namespace: str

    @property
    def as_node(self) -> None:
        return None

    @property
    def _service_account_path(self) -> ConditionalEdgePath:
        return ConditionalEdgePath(
            kind=nk.K8S_SERVICE_ACCOUNT,
            property_matchers=[
                PropertyMatch(key="name", value=self.service_account.upper()),
                PropertyMatch(key="namespace", value=self.namespace),
                PropertyMatch(key="cluster", value=self.cluster_name),
            ],
        )

    @property
    def _role_path(self) -> ConditionalEdgePath:
        return ConditionalEdgePath(
            kind=nk.ROLE,
            property_matchers=[PropertyMatch(key="arn", value=self.role_arn)],
        )

    @property
    def _aws_to_kube(self):
        return Edge(
            kind=ek.KUBE_RUNS_AS, start=self._role_path, end=self._service_account_path
        )

    @property
    def _kube_to_aws(self):
        return Edge(
            kind=ek.ALLOWS_ASSUME, start=self._service_account_path, end=self._role_path
        )

    @property
    def edges(self) -> Iterator[Edge]:
        yield self._aws_to_kube
        yield self._kube_to_aws
