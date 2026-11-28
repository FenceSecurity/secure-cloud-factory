# AWS lab setup

This guide is a manual rollout for a dedicated account containing only synthetic data. The CI jobs can be reviewed and exercised before creating any AWS resources. Examples assume a Bash shell, Terraform 1.17.2, Python 3.12+, and AWS CLI v2; use WSL on Windows or translate shell commands for PowerShell.

## 1. Prepare the account and temporary credentials

Create or choose a dedicated lab account, secure its root identity with MFA, and enable AWS billing/credit notifications. Create a small cost budget appropriate to the account. Notifications are not hard spending caps. Use IAM Identity Center or another approved short-lived role to run Terraform; do not create access keys for GitHub.

```bash
aws sso login --profile security-lab
export AWS_PROFILE=security-lab
aws sts get-caller-identity
```

Write down the returned account ID locally. Both Terraform roots require `expected_account_id`, and the provider refuses to operate in another account. The initial human session needs permission to create the listed S3, IAM, and VPC resources. Use a dedicated provisioning role, review its scope, and remove unneeded permissions after setup. This repository deliberately does not create an administrator role that could grant itself more privilege.

Keep bootstrap state on encrypted storage. On Unix-like systems run `umask 077` before Terraform. State and plan files can contain sensitive information even when outputs are not marked sensitive.

## 2. Configure the GitHub plan boundary

In the repository, create an environment named **`aws-plan`**. Restrict it to the protected `main` branch and require a reviewer where your GitHub plan supports that protection. Protect `main` with pull requests and the CI checks described in [security CI](security-ci.md). Reviewers should inspect changes to workflows, Terraform, and policy tests together.

Environment protection availability depends on repository visibility and GitHub plan. An environment name by itself is not a review gate. If required protection is unavailable, keep `AWS_PLAN_ENABLED` unset and run AWS planning locally.

Run **Actions → Inspect OIDC identity → Run workflow**, selecting `main`. It requests an OIDC token solely to display non-secret claims; it does not contact AWS. Copy the exact `sub` string from the job output.

New GitHub repositories created after July 15, 2026 normally include immutable owner and repository IDs in `sub`, for example:

```text
repo:FenceSecurity@OWNER_ID/secure-cloud-factory@REPO_ID:environment:aws-plan
```

Older repositories may use the earlier name-only form. Organization customization, renames, or transfers can change the format. **Use the observed claim**, not a guessed string. The trust policy uses `StringEquals` for this exact subject and `sts.amazonaws.com` audience. It accepts no subject wildcard. Re-run inspection and review trust after a rename, transfer, or environment change.

## 3. Bootstrap state and the plan identity locally

```bash
cp infra/bootstrap/terraform.tfvars.example infra/bootstrap/terraform.tfvars
```

Edit the copied file with the lab account ID, region, project prefix, and observed OIDC subject. The example is intentionally incomplete. The `project` and region must match in both roots.

Check whether the account already has an OIDC provider for `https://token.actions.githubusercontent.com`. If it does, set `create_github_oidc_provider = false` and supply that provider's ARN. Never delete a shared provider to make this lab work.

```bash
terraform -chdir=infra/bootstrap init
terraform -chdir=infra/bootstrap validate
terraform -chdir=infra/bootstrap plan -out=bootstrap.tfplan
terraform -chdir=infra/bootstrap show bootstrap.tfplan
terraform -chdir=infra/bootstrap apply bootstrap.tfplan
terraform -chdir=infra/bootstrap output
```

The explicit `apply` is the first infrastructure write. Inspect the saved plan before running it. It creates a private versioned state bucket with deletion protection and a GitHub role that can read lab configuration. The role cannot write the lab state, create resources, mutate IAM, or read application objects. It can write/delete the `.tflock` object needed for native S3 backend locking.

Bootstrap initially uses **local state**; this avoids the circular dependency of needing a backend before it exists. Keep that state encrypted and backed up outside Git. A future separate migration may move it to another protected backend; do not point it at the lab's state key.

## 4. Configure and review the lab plan

```bash
cp infra/lab/terraform.tfvars.example infra/lab/terraform.tfvars
cp infra/lab/backend.hcl.example infra/lab/backend.hcl
```

Edit both files. Use the actual `state_bucket` output, account, region, and the same project prefix. Keep the key `secure-cloud-factory/lab.tfstate`, encryption, and lockfile settings as shown because the plan role's permissions are scoped to them.

Leave `enable_cloudtrail = false` until you have checked whether an organization or account trail already provides the desired management logging. Turning it on creates an additional multi-region trail and a separate private bucket; it does not collect S3 object data events.

```bash
terraform -chdir=infra/lab init -backend-config=backend.hcl
terraform -chdir=infra/lab validate
terraform -chdir=infra/lab plan -out=lab.tfplan
terraform -chdir=infra/lab show -json lab.tfplan > plan.json
python scripts/check_plan.py plan.json --output reports/plan-policy.json
terraform -chdir=infra/lab show lab.tfplan
```

Review both the policy result and the full plan. The policy is intentionally narrow; it is not a replacement for human review, IAM analysis, or cost estimation. It will block safety properties that remain unknown. Resolve those values in the configuration instead of bypassing the gate.

Only after that review:

```bash
terraform -chdir=infra/lab apply lab.tfplan
```

The saved plan corresponds to the reviewed change; do not substitute an unreviewed fresh apply. Remove `plan.json` and the saved plan when they are no longer needed. Verify the actual bucket controls, network routes, IAM permissions, and any enabled trail in AWS. A successful apply does not prove alert delivery or effective access control.

## 5. Enable the optional GitHub plan workflow

Create the following repository/environment variables. None are static AWS credentials.

| Variable | Value |
|---|---|
| `AWS_ACCOUNT_ID` | The dedicated lab account ID |
| `AWS_REGION` | Same region as both Terraform roots |
| `AWS_PROJECT_PREFIX` | Same project value as both Terraform roots |
| `TF_STATE_BUCKET` | Bootstrap state bucket output |
| `AWS_PLAN_ROLE_ARN` | Bootstrap plan role ARN output |
| `AWS_ENABLE_CLOUDTRAIL` | `false` or `true`, matching the lab configuration |
| `AWS_PLAN_ENABLED` | `true` only after branch/environment controls and trust are reviewed |

Run **Reviewed AWS plan** from `main`. The job exchanges OIDC for a short-lived session, reads configuration, locks state while planning, and runs the scoped policy. It neither applies nor uploads raw plans. Sensitive plan diagnostics are kept on the ephemeral runner; reproduce a failure locally to inspect them privately.

The first live plan can reveal missing read permissions or account-specific policies. Add only the specific required read action, validate its resource scope, and record the change. Do not attach AdministratorAccess to get the job running.

## 6. Prove the controls and retain evidence

Check an authorized and unauthorized access case in the lab, verify bucket version recovery, confirm only the expected OIDC subject can assume the role, and validate trail delivery if enabled. Store sanitized reports separately from the synthetic fixtures. Build an `observed` evidence bundle only from actual observed results; the bundler rejects reports already marked synthetic.

Keep production identifiers, real state, raw plans, or credentials out of public evidence. Follow [cost and teardown](cost-and-teardown.md) when the lab is no longer needed.

