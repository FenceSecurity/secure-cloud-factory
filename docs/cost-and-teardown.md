# Cost boundaries and teardown

## Cost model

The design keeps the default AWS footprint small, but it does not promise a zero bill. AWS describes the current eligible new-account Free plan as lasting up to six months or until credits are exhausted. Account eligibility, plan restrictions, existing resources, and service usage affect the result. Check the actual account's billing page before deployment. Sources: [AWS Free Tier](https://aws.amazon.com/free/) and [plan terms](https://docs.aws.amazon.com/awsaccountbilling/latest/aboutv2/free-tier-plans.html).

| Component | Default | Main cost exposure |
|---|---|---|
| VPC, private subnets, route table, default group | Created | The design avoids provisioned internet/NAT gateways and compute; review any later additions |
| Private artifact bucket | Created | Storage, requests, object versions, and any data transfer |
| Terraform state bucket | Bootstrap | State versions and requests; remains after lab destruction |
| GitHub OIDC provider/plan role | Bootstrap | No long-lived keys; AWS service usage under a role can still incur charges |
| Additional CloudTrail | Off | Optional trail delivery/storage; duplicate management-event copies and other logging choices can incur charges |
| S3 data events, VPC flow logs, GuardDuty, Config, Security Hub | Not configured | Separate design and cost decision; no monitoring coverage is claimed for them |
| Local kind/Argo CD | Optional | Local CPU/RAM and container downloads; no managed AWS Kubernetes |
| Vanta | Optional | Commercial subscription/contract; evidence tooling works without it |
| GitHub Actions | CI | Minutes, storage, retention, and security features depend on account/repository plan |

Use cost/credit notifications and an AWS budget with early actual and forecast thresholds. A $5–$10 learning budget is an example to adjust to your preferences, not an estimate of guaranteed spend. [AWS notes](https://docs.aws.amazon.com/cost-management/latest/userguide/bcm-lite-use-budget.html) that charges can exceed a notification threshold before or after an alert; a budget alert is not a hard cap.

The plan policy refuses resource types outside the reviewed baseline, including NAT gateways, compute, load balancers, and access keys. This protects the reviewed workflow only. It does not stop an administrator using the console, another repository, or another role from creating resources.

## Before teardown

Confirm the AWS account and Terraform backend. Save any synthetic evidence you want to retain. Identify artifact and optional audit buckets from `terraform output`. State and audit logs may need different retention decisions; do not assume every bucket can be emptied.

The lab buckets use `force_destroy = false`. A destroy fails safely when a bucket still contains objects or versions. A simple `aws s3 rm --recursive` does not remove all versions from a versioned bucket. If deletion is intended, use the S3 console's explicit empty action on the **verified lab bucket only**, after deciding what to retain. Never automate a wildcard bucket purge.

If CloudTrail is enabled, stop/retire that lab trail as part of the reviewed teardown before removing its log destination. Do not touch an organization trail or a trail owned by another team. AWS warns that a misconfigured destination can cause continued delivery attempts; leaving a broken trail behind is not a cleanup strategy.

## Destroy the lab

```bash
aws sts get-caller-identity
terraform -chdir=infra/lab plan -destroy -out=destroy.tfplan
terraform -chdir=infra/lab show destroy.tfplan
```

Inspect the full resource list and account. An empty final-state destroy plan is intentionally refused by the create/update policy checker; this is a separate human-reviewed lifecycle operation.

After accepting that deletion:

```bash
terraform -chdir=infra/lab apply destroy.tfplan
```

If a bucket is nonempty, Terraform will report the failure and retain it. Empty only the verified bucket after the retention decision, then review and retry a fresh destroy plan. Do not switch `force_destroy` on merely to suppress the error.

## Bootstrap cleanup is separate

The state bucket has `prevent_destroy = true` and remains by design. The bootstrap also retains the OIDC identity and plan role. Keep these if you will continue the lab.

For permanent retirement: disable `AWS_PLAN_ENABLED`, revoke the plan role/trust through a reviewed bootstrap change, preserve final state evidence, and verify that no other repository uses the OIDC provider. Only then consider removing the bucket's deletion guard in code, emptying that exact versioned bucket, and applying a separately reviewed bootstrap destroy. An existing reused provider is not owned by this Terraform root and must not be removed as part of the lab.

Check AWS Billing/Cost Explorer after resource removal. Logging retention and object versions can outlive compute or network resources. For the optional local cluster, run `kind delete cluster --name fence-security` after confirming that cluster contains only this disposable lab.

