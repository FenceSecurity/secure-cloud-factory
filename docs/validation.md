# Validation status

Initial build and hosted quality verification recorded on **2026-11-27**. This file distinguishes local checks, hosted CI results, and live deployment work so the portfolio remains auditable.

## Verified hosted quality result

[Quality and policy run 46103159075, attempt 1](https://github.com/FenceSecurity/secure-cloud-factory/actions/runs/46103159075/attempts/1) completed **successfully** for [commit 5b00678ed4deb387555a8b3ef6933698101b2e1a](https://github.com/FenceSecurity/secure-cloud-factory/commit/5b00678ed4deb387555a8b3ef6933698101b2e1a). The run metadata, job steps, and Terraform/Python logs were inspected.

| Hosted job | Verified result |
|---|---|
| `terraform (lab)` | Provider validation succeeded; `isolated_baseline` and `audited_baseline` passed — **2 mock runs passed, 0 failed** |
| `terraform (bootstrap)` | Provider validation succeeded; `scoped_oidc_role` and `wildcard_subject_rejected` passed — **2 mock runs passed, 0 failed** |
| `policy-and-evidence` | **46 Python tests passed**; allowed/rejected plan demonstrations, evidence creation/verification, and artifact upload succeeded |
| `checkov-baseline` | Hash-verified dependency installation and the selected IaC baseline succeeded |

The four Terraform mock test runs and both provider validations executed successfully; they were not skipped. The AWS provider was mocked for those tests, and backend initialization was disabled. This quality run did not perform an AWS plan/apply, assume a live AWS role, or validate deployment behavior. It also does not resolve the separate open dependency finding below.

## Verification inventory

| Check | Observed result | Scope / remaining limitation |
|---|---|---|
| Python regression suite | **46 passed locally and in hosted CI** | Standard-library policy and evidence behavior against synthetic inputs |
| Secure synthetic plan | **Passed** | Explicit safety properties and supported resource types |
| Unsafe synthetic plan | **Rejected** | Public bucket setting, public subnet assignment, and static-key resource |
| Independent review reproductions | **4 original incorrect passes corrected to rejections** | Actual before/after local reports in `examples/policy-review-evidence.json` |
| Evidence round trip | **Passed** | Bundle creation/verification; test suite covers tampering, provenance, unsafe paths and overwrite refusal |
| Terraform CLI | **1.17.2 verified** | Downloaded official distribution and matched SHA-256 checksum |
| Terraform formatting | **Passed** | `terraform fmt -check -recursive infra` |
| Provider initialization, both roots | **Passed** | AWS provider 6.69.0 installed with HashiCorp signature verification; real lockfiles committed |
| Checkov selected baseline | **26 passed, 0 failed, 0 skipped** | Only `.checkov.yml` selected controls; not an all-controls scan |
| Trivy resolved tool-dependency scan | **Blocked: 1 HIGH finding** | CVE-2024-23342 in `ecdsa` 0.19.2, a direct Checkov dependency; no fixed version reported; owner decision pending |
| Focused Checkov crypto call observation | **No private-key method calls observed** | One configured local scan; module imported, verification-oriented source inspected; does not remediate or suppress the advisory |
| Terraform provider validation | **Passed in hosted CI for both roots** | Initial local execution was blocked by the provider's required Unix RPC socket |
| Terraform mock-provider tests | **4 passed in hosted CI, 0 failed** | Two lab and two bootstrap runs; no live AWS API operations |
| Actual AWS plan/apply | **Not performed** | Requires the operator's lab account, IAM identity, backend and configuration |
| GitHub OIDC assumption | **Not performed** | Requires repository setup, actual subject and AWS role |
| Argo CD reconciliation / NetworkPolicy enforcement | **Not performed** | Requires local Kubernetes, controller and enforcing CNI |
| Vanta sync / control evidence submission | **Not performed** | Requires an appropriate organization, licensed tenant and approved integration |

The initial local provider-validation error was `listen unix ...: socket: operation not permitted`. That historical result remains an execution-environment limitation, not a local pass. The hosted run linked above subsequently completed both provider validations and all four mock test runs successfully, resolving that verification gap. Live deployment acceptance remains separate.

Passing Python tests and selected Checkov controls does not mean all security gates pass. The dependency gate currently reports the unresolved HIGH issue described in [dependency risk review](dependency-risk-review.md) and stays fail-closed. Actual finding and reachability-review evidence are retained in `examples/dependency-findings.json` and `examples/checkov-crypto-observation.json`.

## Re-run the local gates

```bash
python -m unittest discover -s tests -v
terraform fmt -check -recursive infra
terraform -chdir=infra/bootstrap init -backend=false -input=false -lockfile=readonly
terraform -chdir=infra/bootstrap validate
terraform -chdir=infra/bootstrap test
terraform -chdir=infra/lab init -backend=false -input=false -lockfile=readonly
terraform -chdir=infra/lab validate
terraform -chdir=infra/lab test
python -m pip install --require-hashes -r tools/requirements.txt
checkov --config-file .checkov.yml --directory infra
```

CI scanner results are tied to the checked-out commit, scanner versions, selected checks and vulnerability database at run time. Record failures and fixes rather than replacing historical evidence with a claimed green run. A live lab acceptance record should include actual configuration, positive and negative access tests, recoverability, logging coverage and teardown results.

