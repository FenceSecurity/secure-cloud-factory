# Primary sources

Consulted during the initial build on **2026-11-27**. Versions and vendor behavior can change. These links ground the design; they do not imply that this lab has been deployed or certified.

## AWS and Terraform

- [AWS Free Tier plans](https://docs.aws.amazon.com/awsaccountbilling/latest/aboutv2/free-tier-plans.html) — account-plan eligibility and duration; verify the actual account.
- [AWS budget behavior](https://docs.aws.amazon.com/cost-management/latest/userguide/bcm-lite-use-budget.html) — notifications can lag costs and are not a spending cap.
- [S3 security best practices](https://docs.aws.amazon.com/AmazonS3/latest/userguide/security-best-practices.html) — private access and TLS controls.
- [S3 condition-key examples](https://docs.aws.amazon.com/AmazonS3/latest/userguide/amazon-s3-policy-keys.html) — service-principal exclusion for network-related deny conditions.
- [CloudTrail bucket policy](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/create-s3-bucket-policy-for-cloudtrail.html) — required service permissions and `aws:SourceArn` scoping.
- [CloudTrail integrity validation](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-validation-enabling.html) — digest generation; validation must still be performed.
- [Terraform S3 backend](https://developer.hashicorp.com/terraform/language/backend/s3) — native `use_lockfile` and state/lock IAM permissions.
- [AWS S3 Public Access Block resource](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/s3_bucket_public_access_block) — explicit flags and resource semantics.
- [AWS IAM OIDC provider resource](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/iam_openid_connect_provider) — provider setup and optional thumbprint handling.
- [Terraform releases](https://releases.hashicorp.com/terraform/) — selected Terraform 1.17.2; official distribution checksums checked.
- [AWS provider releases](https://registry.terraform.io/providers/hashicorp/aws/latest) — selected AWS provider 6.69.0; Terraform verified HashiCorp signing during initialization.

## GitHub and CI

- [GitHub OIDC reference](https://docs.github.com/en/actions/reference/security/oidc) — immutable default subjects include owner/repository IDs for new repositories after July 15, 2026.
- [GitHub OIDC with AWS](https://docs.github.com/en/actions/how-tos/secure-your-work/security-harden-deployments/oidc-in-aws) — exact subject/audience conditions and environment protection.
- [GitHub secure use reference](https://docs.github.com/en/actions/reference/security/secure-use) — pinning Actions, minimal token permissions, untrusted input risks.
- [Checkov Terraform policy index](https://www.checkov.io/5.Policy%20Index/terraform.html) — selected policy identifiers.
- [Checkov CLI](https://www.checkov.io/2.Basics/CLI%20Command%20Reference.html) — explicit check selection and configuration.
- [Checkov releases](https://github.com/bridgecrewio/checkov/releases) — selected tool version 3.4.11.
- [python-ecdsa upstream security advisory](https://github.com/tlsfuzzer/python-ecdsa/security/advisories/GHSA-wj6h-64fc-37mp) — CVE-2024-23342; affected operations, unaffected verification, and no planned fix.
- [Checkov 3.4.11 verification code](https://github.com/bridgecrewio/checkov/blob/3.4.11/checkov/common/external_checks/verification/verifier.py) and [public-key loading](https://github.com/bridgecrewio/checkov/blob/3.4.11/checkov/common/external_checks/verification/keys.py) — tagged upstream files matched the installed package during dependency review.

## Threat modeling

- [MITRE T1195.002](https://attack.mitre.org/techniques/T1195/002/) — compromise software supply chain.
- [MITRE T1552.001](https://attack.mitre.org/techniques/T1552/001/) — credentials in files.
- [MITRE T1078.004](https://attack.mitre.org/techniques/T1078/004/) — cloud accounts.
- [MITRE T1530](https://attack.mitre.org/techniques/T1530/) — data from cloud storage.
- [MITRE T1685.002](https://attack.mitre.org/techniques/T1685/002/) — disable or modify cloud log.
- [MITRE April 2026 updates](https://attack.mitre.org/resources/updates/updates-april-2026/) — revocation/replacement of historical cloud-log and event-log techniques.

## GRC and GitOps

- [AICPA Trust Services Criteria](https://www.aicpa-cima.com/resources/download/2017-trust-services-criteria-with-revised-points-of-focus-2022) — framework source; candidate mappings require control-owner/auditor review.
- [Vanta GitHub integration guide](https://help.vanta.com/en/articles/14845240-github-integration-guide) — GitHub organization prerequisite.
- [Vanta AWS account connection](https://help.vanta.com/en/articles/11345630-connecting-vanta-aws-accounts) — tenant-generated connection/trust flow.
- [Vanta AWS organization connection](https://help.vanta.com/en/articles/11345628-connecting-vanta-to-an-aws-organization) — organization integration scope.
- [Argo CD declarative setup](https://argo-cd.readthedocs.io/en/stable/operator-manual/declarative-setup/) — AppProject and Application configuration.
- [Argo CD projects](https://argo-cd.readthedocs.io/en/stable/user-guide/projects/) — source, destination, and resource restrictions.
- [kind configuration](https://kind.sigs.k8s.io/docs/user/configuration/) — local cluster configuration and optional custom CNI.
- [Kubernetes NetworkPolicy](https://kubernetes.io/docs/concepts/services-networking/network-policies/) — enforcement requires a compatible network plugin.
