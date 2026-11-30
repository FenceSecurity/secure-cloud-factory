# IaC scanner comparison for dependency remediation

## Why this exists

The required dependency scan reports **CVE-2024-23342** in Checkov's `ecdsa` dependency. Replacing the scanner is one possible treatment. A replacement decision needs evidence that the infrastructure controls still work, together with a review of the replacement's own dependencies and operating requirements.

This comparison exercises the **11 Checkov IDs actually selected in `.checkov.yml`** against small, local Terraform fixtures. It compares their behavior with pinned Trivy misconfiguration checks. The inputs are synthetic configuration probes. They create no AWS resources and include no remote Terraform modules.

**This is a completed-assessment check, not permission to migrate.** A valid comparison can report coverage gaps. The existing Checkov baseline and the HIGH/CRITICAL dependency gate remain in place; the dependency finding remains open. There is no ignore rule, risk acceptance, or claim that Trivy covers every Checkov policy.

## The comparison boundary

### Hosted result: November 30, 2026

The [hosted comparison run](https://github.com/FenceSecurity/secure-cloud-factory/actions/runs/46465343299) completed all **26 cases** for source commit [`76205f4`](https://github.com/FenceSecurity/secure-cloud-factory/commit/76205f4652c1464f0010c481f608358c16ddc0a9). It recorded **10 exact expected negative observations, 12 cases with candidate target attribution unproven, and 4 explicit gaps**. It recorded **zero exact positive observations** for the candidate and therefore `replacement_ready: false`.

The [preserved reports and artifact provenance](../examples/iac-scanner-comparison/README.md) contain the case-level results, versions, source/input hashes, and raw-output references. All 26 Checkov expectations matched. The separate [quality workflow](https://github.com/FenceSecurity/secure-cloud-factory/actions/runs/46465343365) passed 80 Python tests and its Terraform/Checkov jobs; the separate dependency gate still flags the open `ecdsa` issue.

### Data flow

```mermaid
flowchart TD
    Baseline["Selected control IDs"] --> Cases["Secure and unsafe fixtures"]
    Cases --> Checkov["Pinned Checkov"]
    Cases --> Trivy["Pinned Trivy"]
    Checkov --> Evidence["Exact resource and control results"]
    Trivy --> Evidence
    Evidence --> Complete{"Valid complete assessment?"}
    Complete -->|"No"| Error["Tool or evidence failure"]
    Complete -->|"Yes"| Review{"Coverage sufficient?"}
    Review -->|"Gap"| Keep["Retain baseline and record gap"]
    Review -->|"Supported candidate"| Decision["Separate migration review"]
```

The harness checks individual expected findings and actual evaluated resources. Scanner finding totals and a matching policy title do not prove equivalent behavior. It rejects invalid input, incompatible scanner versions, malformed reports, and failures of the existing baseline expectation. Candidate coverage gaps remain explicit in the report and prevent replacement readiness.

## Reproduce

Use Python 3.12 and the repository's hash-pinned Checkov requirements. Install Trivy from the checksum-pinned definition in [security-tools.json](../.github/security-tools.json); the included installer targets Linux x64 CI. Other platforms need a separately verified native binary of the same version.

```bash
python -m pip install --require-hashes -r tools/requirements.txt
python -m unittest discover -s tests -p 'test_iac_scanner_comparison.py' -v
python scripts/compare_iac_scanners.py \
  --manifest tests/fixtures/iac-scanner-comparison/manifest.json \
  --checkov /absolute/path/to/checkov \
  --trivy /absolute/path/to/trivy \
  --output reports/iac-scanner-comparison \
  --revision "$(git rev-parse HEAD)"
```

Choose a new output directory for each run. The comparison refuses to overwrite an existing evidence directory. A run records its source revision, scanner versions, input hashes, raw scanner results, and JSON/Markdown summaries. Those records support review; a supplied revision string or hash does not independently attest to the execution environment.

| Exit code | Meaning |
|---|---|
| `0` | The assessment completed with valid baseline evidence; inspect candidate gaps and replacement readiness |
| `1` | `--require-parity` was requested and candidate coverage did not satisfy it |
| `2` | Invalid input, tool execution failure, unexpected report, or failed baseline expectation |

`--require-parity` is intended for a later migration gate. The current comparison workflow uses assessment mode, so it can preserve an honest gap report. It does not replace or override the separate failing dependency workflow.

## Findings about the existing baseline

The November 30, 2026 inspection of pinned Checkov 3.4.11 found two important scope details:

1. **`CKV_AWS_50` checks Lambda X-Ray tracing.** The original YAML comment incorrectly called it multi-region CloudTrail. The comment has been corrected while preserving the selected IDs for the comparison. The actual multi-region CloudTrail check is `CKV_AWS_67`, which is not in this baseline. No Lambda resource exists in the current lab; its presence in the selected list therefore does not establish an evaluated lab control. The separate custom plan policy SCF-030 and Terraform tests assess the lab's CloudTrail configuration.
2. **`CKV_AWS_19` permits an absent S3 encryption block in this version.** Its negative fixture probes an explicitly invalid algorithm. That fixture is a parseable static-analysis probe, not a provider-valid deployment example or proof that an AWS bucket can be made unencrypted by omitting configuration. The custom plan policy separately requires an explicit reviewed encryption setting.

Behavioral results and the exact mapping are preserved in the fixture manifest and the generated reports. An unimplemented equivalent check is a coverage gap, not an assumed pass.

## CI and evidence

Independent review of the comparison implementation found two input-validation defects before publication: an HCL comment could separate the `module` keyword from its label and bypass the module-free fixture check, and a malformed enum value could raise an unexpected Python type error. Both paths were corrected and added to the [comparison regression tests](../tests/test_iac_scanner_comparison.py). The tests also cover wrong-resource findings, missing/aggregate results, invalid baseline evidence, version mismatches, timeouts, inherited scanner overrides, and protected evidence output.

The [IaC scanner comparison workflow](../.github/workflows/iac-scanner-comparison.yml) runs the comparison tests, installs pinned tools, evaluates the fixtures, and retains raw results and summaries for 30 days. It has read-only repository permission and no cloud credentials. Check updates are disabled for the Trivy comparison so its embedded checks come from the pinned binary; fixture scans use an isolated cache.

The existing [Quality and policy](../.github/workflows/quality.yml) and [Security scans](../.github/workflows/security-scans.yml) workflows continue to report their own results. Before a scanner migration, review candidate behavior on the actual Terraform roots, additional controls outside this fixture scope, tool dependency inventory, unknown-value handling, module evaluation, maintenance, and recovery.

## Sources and related records

- [Selected Checkov baseline](../.checkov.yml)
- [Fixture manifest](../tests/fixtures/iac-scanner-comparison/manifest.json)
- [Comparison implementation](../scripts/compare_iac_scanners.py)
- [Dependency risk review](dependency-risk-review.md)
- [Open dependency issue](https://github.com/FenceSecurity/secure-cloud-factory/issues/3)
- [Maintainer advisory for CVE-2024-23342](https://github.com/tlsfuzzer/python-ecdsa/security/advisories/GHSA-wj6h-64fc-37mp)
- [Checkov 3.4.11 Lambda X-Ray check, CKV_AWS_50](https://github.com/bridgecrewio/checkov/blob/3.4.11/checkov/terraform/checks/resource/aws/LambdaXrayEnabled.py)
- [Checkov 3.4.11 multi-region CloudTrail check, CKV_AWS_67](https://github.com/bridgecrewio/checkov/blob/3.4.11/checkov/terraform/checks/resource/aws/CloudtrailMultiRegion.py)
- [Checkov 3.4.11 S3 encryption graph check, CKV_AWS_19](https://github.com/bridgecrewio/checkov/blob/3.4.11/checkov/terraform/checks/graph_checks/aws/S3BucketEncryption.yaml)
- [Trivy Terraform scanning](https://trivy.dev/docs/latest/tutorials/misconfiguration/terraform/)
- [Trivy misconfiguration scanner](https://trivy.dev/docs/latest/scanner/misconfiguration/)

Source review date: **2026-11-30**. Version-specific behavior should be rechecked whenever a tool pin changes.
