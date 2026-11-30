# Security CI and policy coverage

## CI trust model

Pull requests run on GitHub-hosted runners with `contents: read`, checkout credentials disabled, and no cloud credentials or OIDC token permission. Workflows pin third-party Actions to complete commit SHAs. Dependabot proposes updates; a reviewer should check the associated upstream release and workflow diff before merging.

Avoid `pull_request_target` for untrusted code. Do not run unreviewed PRs on self-hosted enterprise runners. Do not interpolate issue/PR titles or branch names directly into shell scripts. Secret scanning and dependency scanning complement the infrastructure policy; no single scanner makes a security claim for the entire environment.

## Gates in this repository

| Gate | Scope and expected behavior |
|---|---|
| Python regression suite | Positive security baseline, malicious configuration variants, report integrity, path traversal, and provenance |
| Terraform `fmt` | Syntax formatting and parser acceptance |
| Terraform `init -backend=false` / `validate` | Signed, locked provider installation and provider schema validation; no AWS backend |
| Terraform mock-provider tests | Configuration-level assertions for private networking, optional trail, trust claims, and state permissions; no live AWS calls |
| Checkov | Explicitly selected AWS controls listed in `.checkov.yml`; failures block the job |
| IaC scanner comparison | Behavioral fixtures compare the selected Checkov controls with Trivy; successful assessment is distinct from replacement readiness |
| Gitleaks | Secret detection in the repository history/content according to its workflow configuration |
| Trivy | Dependency/security scan according to `security-scans.yml` |
| Optional CodeQL | Static code analysis when the repository/account supports it |
| Reviewed AWS plan | Manual main-only OIDC job; enabled only after owner configuration; no apply |

GitHub workflows do not automatically block merges merely by existing. In repository rulesets, require the relevant jobs from the first successful CI run, require pull requests, dismiss stale approvals after new commits, restrict bypass permissions, and require code-owner review if supported. Keep maintainers able to recover the repository through a documented administrative process.

The initial resolved tool-dependency scan reports HIGH CVE-2024-23342 in `ecdsa` 0.19.2, directly required by Checkov. The dependency job remains fail-closed; there is no unfixed-finding bypass. See the [open dependency review](dependency-risk-review.md) before interpreting the separate passing Checkov configuration checks as overall security approval.

## Checkov is a scoped baseline

The direct tool dependency is in `tools/requirements.in`; `tools/requirements.txt` resolves and hashes its complete dependency set for installation and scanner discovery. CI selects checks for S3 encryption configuration, versioning, public access controls, public ACLs, subnet public addressing, CloudTrail log validation, and Lambda X-Ray tracing. No selected check is soft-failed or blanket-skipped.

The November 30, 2026 comparison identified an incorrect comment in the original configuration: `CKV_AWS_50` checks Lambda X-Ray tracing in pinned Checkov 3.4.11; multi-region CloudTrail is `CKV_AWS_67`, which is not selected. The current lab has no Lambda resources, so selecting check 50 does not add a live lab evaluation. The separate plan-policy rule SCF-030 and Terraform tests assess the lab's trail settings. The selected Checkov IDs have been preserved for the comparison, and the comment has been corrected. This is a coverage finding to review before changing the baseline.

The same pinned Checkov version permits an absent S3 encryption block for `CKV_AWS_19`, reflecting its current default-encryption handling. The comparison's invalid-algorithm case probes the scanner's explicit configuration behavior; it is not a claim that omitting the block creates an unencrypted AWS bucket. See the [scanner comparison and evidence](iac-scanner-comparison.md) for the fixtures, observed gaps, and migration criteria.

This scope is intentional. Production controls such as customer-managed KMS keys, replication, VPC flow logs, access-log destinations, centralized alerts, recovery testing, and retention requirements need a reviewed design and budget. A pass for the selected checks does not imply a pass for all Checkov policies or any compliance framework. A disabled optional resource can also be absent from a particular scan result.

To review the broader findings locally without the selected-control configuration, use an empty configuration file outside the repository:

```bash
python -m pip install --require-hashes -r tools/requirements.txt
printf '{}\n' > /tmp/scf-full-scan.yml
checkov --config-file /tmp/scf-full-scan.yml --framework terraform --directory infra --download-external-modules false
```

Review that output as additional findings. Add a control to the required baseline only after you implement its expected behavior and add regression coverage. Do not add a global soft-fail to hide new findings.

## Plan policy contract

`scripts/check_plan.py` expects Terraform `show -json` plan format 1.x. It walks `planned_values.root_module`, including every child module, and assesses final managed resources. `resource_changes` alone would miss an unchanged insecure resource, so it is not the policy's source of truth. Destroy plans containing no managed resources are refused; teardown requires its own explicit review.

| Rule group | What is enforced |
|---|---|
| SCF-001 | Only the resource types reviewed for this lab are allowed |
| SCF-010–016 | Known bucket name; no force deletion; all four public blocks; disabled ACLs; versioning; encryption; complete non-TLS denial |
| SCF-017 | Companion S3 resources must attach to a bucket present in the reviewed final plan; external/orphan bucket edits are rejected |
| SCF-020–022 | No automatic public IP; default group deny-all; no managed nonlocal routes |
| SCF-030 | A present trail must log, cover regions/global events, and create integrity digests |
| SCF-040 | A present IAM role must use GitHub OIDC with exact repository/environment subject and STS audience |
| SCF-041 | Explicit metadata-read action sets and lab ARN shapes; exact state read and prefix list; only the known lock object may be written; wildcard actions and ambiguous allow constructs rejected |

Unknown or missing required values cause failure. The IAM checks are **not a complete IAM policy interpreter**: account ownership, permission boundaries, SCPs, resource policies, inherited role grants, and all condition semantics need separate review. Only the documented action/resource shapes are accepted. The code deliberately constrains the lab architecture; extending it requires new tests and human review. The [policy review case study](case-study-policy-review.md) records two actual weaknesses found and corrected during implementation.

## Privileged workflow separation

`inspect-oidc.yml` prints only identity claims needed for setup. Decoding a JWT is not signature verification and is never used as the trust decision. AWS STS performs actual OIDC validation.

`aws-plan.yml` runs only via manual dispatch, on `main`, with `AWS_PLAN_ENABLED=true`. The role cannot apply. Real plans and private diagnostics remain on the ephemeral runner, and no plan artifact is uploaded. Review/apply is performed locally with a separate temporary role. This prevents a green CI run from becoming an accidental infrastructure deployment.

