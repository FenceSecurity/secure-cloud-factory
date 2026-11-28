# Validation status

Initial build verification recorded on **2026-11-27**. This file distinguishes local results from deployment work so the portfolio remains auditable.

| Check | Observed result | Scope / remaining limitation |
|---|---|---|
| Python regression suite | **46 passed** | Standard-library policy and evidence behavior against synthetic inputs |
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
| Terraform provider validation | **Blocked locally** | Execution environment prohibits the Unix RPC socket required by the provider |
| Terraform mock-provider tests | **Not completed locally** | Provider schemas require the same blocked socket; CI includes these tests |
| Actual AWS plan/apply | **Not performed** | Requires the operator's lab account, IAM identity, backend and configuration |
| GitHub OIDC assumption | **Not performed** | Requires repository setup, actual subject and AWS role |
| Argo CD reconciliation / NetworkPolicy enforcement | **Not performed** | Requires local Kubernetes, controller and enforcing CNI |
| Vanta sync / control evidence submission | **Not performed** | Requires an appropriate organization, licensed tenant and approved integration |

The provider-validation error was `listen unix ...: socket: operation not permitted`; it is an execution-environment limitation, not a successful provider validation. The checked-in `quality.yml` runs provider validation and the mock tests on a GitHub-hosted runner. Their first actual result must be reviewed before deploying.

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

