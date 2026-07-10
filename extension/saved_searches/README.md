# Saved Searches

Pre-built Cypher queries for surfacing security-relevant AWS identity and authorization findings in BloodHound. Each query is stored as an individual JSON file with `name`, `query`, and `description` fields, designed to be imported into BloodHound's saved searches feature.

## Privilege Escalation to Administrator

| File | Name | Description |
|------|------|-------------|
| `iam-create-and-assume-admin.json` | AWS: Principals That Can Become Admin | Composite escalation edges where a principal can create-and-assume or create-and-pass an admin role, or rewrite a policy/trust to assume admin. These are guaranteed admin-equivalent capabilities. |
| `iam-shortest-path-to-admin.json` | AWS: Shortest Path From Any User to an Admin Role | Shortest attack path from each IAM user to any role holding AdministratorAccess. Surfaces the cheapest privilege-escalation route to administrative control. |
| `iam-privesc-policy-manipulation.json` | AWS: IAM Privilege Escalation via Policy Manipulation | Principals that can attach or inline IAM policies, or set a managed policy's default version, on another principal. Any of these is a direct path to AdministratorAccess. |
| `admin-policy-attachments.json` | AWS: AdministratorAccess Attachments | Every principal (user, role, or group) with the AWS-managed AdministratorAccess policy attached. Baseline for least-privilege review. |
| `passrole-to-service.json` | AWS: PassRole to Service | Principals that can pass a role to an AWS service (EC2, Lambda, CloudFormation, SSM, EKS, ...). Combined with the ability to run that service, PassRole is a primary escalation primitive. |

## Role Assumption & Lateral Movement

| File | Name | Description |
|------|------|-------------|
| `assume-role-paths.json` | AWS: Role Assumption Paths | All principals that can assume a role via sts:AssumeRole (resolved through identity policy and the role's trust policy). |
| `cross-account-role-assumption.json` | AWS: Cross-Account Role Assumption | Role assumption edges that cross an account boundary — the lateral-movement paths between accounts in the graph. |
| `federated-role-assumption.json` | AWS: Federated Role Assumption (SAML / OIDC) | Roles assumable through SAML or OIDC web-identity federation. Review that each federated trust is intentional and tightly scoped. |
| `eks-role-assumption.json` | AWS: EKS IRSA / Pod Identity Role Assumption | Kubernetes workloads that can assume AWS IAM roles through IRSA (OIDC) or EKS Pod Identity — the bridge from in-cluster compromise to AWS credentials. |

## IAM Tampering & Persistence

| File | Name | Description |
|------|------|-------------|
| `iam-trust-policy-modification.json` | AWS: Role Trust Policy Modification | Principals that can rewrite a role's assume-role (trust) policy, letting an attacker grant themselves or anyone the ability to assume the role. |
| `identity-provider-tampering.json` | AWS: Identity Provider Tampering | Principals that can modify a SAML provider or an OIDC provider thumbprint — control of federation trust roots enables assuming any role that trusts the provider. |
| `iam-access-key-creation-on-others.json` | AWS: Access Key Creation on Other Users | Principals that can create access keys for a different IAM user — a persistence and impersonation primitive. |
| `iam-login-profile-takeover.json` | AWS: Console Login Profile Takeover | Principals that can create or overwrite another user's console login profile (password), enabling account takeover. |
| `iam-mfa-tampering.json` | AWS: MFA Device Tampering | Principals that can deactivate or delete MFA devices, weakening accounts protected by MFA conditions. |

## Compute & Service Takeover

| File | Name | Description |
|------|------|-------------|
| `ec2-instance-takeover.json` | AWS: EC2 Instance Takeover Primitives | Principals that can modify instance attributes (e.g. user data), swap volumes, or read Windows password data — paths to controlling an instance and its role credentials. |
| `ec2-instance-profile-abuse.json` | AWS: EC2 Instance Profile Association Abuse | Principals that can associate or replace an instance's IAM instance profile — attaching a more privileged role to an instance they control. |
| `ssm-command-execution.json` | AWS: SSM Command / Session Execution on Instances | Principals that can run commands or open sessions on SSM-managed EC2 instances — code execution as the instance role. |
| `lambda-code-injection.json` | AWS: Lambda Code Injection | Principals that can overwrite a Lambda function's code or configuration. Combined with the function's execution role, this is code execution as that role. |
| `lambda-invocation.json` | AWS: Lambda Invocation Access | Principals that can invoke Lambda functions (via IAM or the function resource policy), including cross-account and public-URL invocation surfaces. |
| `cloudformation-stack-abuse.json` | AWS: CloudFormation Stack Create / Update Abuse | Principals that can create or update CloudFormation stacks. With a passed service role, the stack can provision arbitrary privileged resources. |
| `eks-access-entry-abuse.json` | AWS: EKS Access Entry / Pod Identity Provisioning | Principals that can create EKS access entries or pod identity associations, granting themselves or a workload Kubernetes/AWS access on a cluster. |
| `eks-cluster-node-roles.json` | AWS: EKS Cluster Node Group Roles | Cluster to node-group to node-role chains. Node group roles are assumable by workloads scheduled on the cluster and are common pivot points. |

## Data Access (S3 & KMS)

| File | Name | Description |
|------|------|-------------|
| `s3-object-read-access.json` | AWS: S3 Object Read Access | Principals that can read S3 objects (GetObject / object-read meta edges). Use to locate who can exfiltrate data from sensitive buckets. |
| `s3-bucket-policy-tampering.json` | AWS: S3 Bucket Policy / Public-Access Tampering | Principals that can rewrite or delete a bucket policy or relax public-access-block settings, enabling data exposure. |
| `s3-cross-account-bucket-access.json` | AWS: Cross-Account S3 Bucket Access | Bucket-level access edges that cross an account boundary — principals reaching buckets owned by a different account via bucket policy or IAM. |
| `kms-decrypt-access.json` | AWS: KMS Decrypt Access | Principals that can decrypt with a KMS key (directly or via key-read meta edges). Pair with encrypted resources to find who can unwrap protected data. |
| `kms-key-policy-abuse.json` | AWS: KMS Key Policy / Grant Abuse | Principals that can modify a KMS key policy, create grants, or self-grant operations — escalation to use a key they were not directly granted. |

## Inventory & Governance

| File | Name | Description |
|------|------|-------------|
| `account-resource-inventory.json` | AWS: Account Resource Inventory | Direct containment edges from each account to the principals and resources it owns. Useful for scoping and visualization. |
| `user-group-memberships.json` | AWS: User Group Memberships | User-to-group membership relationships for access review. |
| `scp-coverage.json` | AWS: Service Control Policy Coverage | Which accounts have which SCPs applied. Gaps in SCP coverage indicate accounts running without organizational guardrails. |
