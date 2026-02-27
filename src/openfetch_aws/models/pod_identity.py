from collections.abc import Iterator

from pydantic import ConfigDict, Field, PrivateAttr
from openfetch_aws.graph import Node, Edge, NodeTypes
from openfetch.sources.kubernetes.graph import NodeTypes as KubeNodeTypes
from openfetch.core.models.entries import EdgePath
from openfetch.core.asset import EdgeDef, BaseAsset
from openfetch_aws.main import app


@app.asset(
    description="EKS Pod Identity asset, returns edges representing the relationship between EKS pods and the AWS IAM roles they assume for permissions.",
    edges=[
        EdgeDef(
            start=KubeNodeTypes.KubePod,
            end="AWSUser",
            kind="KubeRunsAs",
            description="Pod runs as AWS user edge",
        ),
        EdgeDef(
            start=KubeNodeTypes.KubeServiceAccount,
            end=NodeTypes.AWSRole,
            kind="AWSAllowsAssume",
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
    def _aws_to_kube(self):
        start_account_id = self.role_arn.split(":")[4]
        start_guid = Node.guid(
            self.role_arn, NodeTypes.AWSRole, start_account_id, scope="eu-east-1"
        )
        start_path = EdgePath(value=start_guid, match_by="id")

        end_id = Node.guid(
            self.service_account,
            KubeNodeTypes.KubeServiceAccount,
            self.cluster_name,
            self.namespace,
        )
        end_path = EdgePath(value=end_id, match_by="id")
        return Edge(kind="KubeRunsAs", start=start_path, end=end_path)

    @property
    def _kube_to_aws(self):
        start_id = Node.guid(
            self.service_account,
            KubeNodeTypes.KubeServiceAccount,
            self.cluster_name,
            self.namespace,
        )
        start_path = EdgePath(value=start_id, match_by="id")

        end_account_id = self.role_arn.split(":")[4]
        end_guid = Node.guid(
            self.role_arn, NodeTypes.AWSRole, end_account_id, scope="us-east-1"
        )
        end_path = EdgePath(value=end_guid, match_by="id")

        return Edge(kind="AWSAllowsAssume", start=start_path, end=end_path)

    @property
    def edges(self) -> Iterator[Edge]:
        yield self._aws_to_kube
        yield self._kube_to_aws
