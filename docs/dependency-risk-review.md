# Open dependency review: CVE-2024-23342

**Disposition: OPEN — pending repository-owner decision.** The dependency security gate remains fail-closed. No ignore rule, VEX suppression, `ignore-unfixed`, or accepted-risk status has been applied.

The local Python quality tests and the selected Checkov configuration checks pass, while Trivy reports **one HIGH finding** in the scanner's own dependency set. These results answer different questions and must be reported separately.

## Actual finding

| Field | Observed value |
|---|---|
| Finding | CVE-2024-23342 / GHSA-wj6h-64fc-37mp |
| Package | `ecdsa` 0.19.2 |
| Manifest | `tools/requirements.txt` |
| Severity | HIGH; GHSA CVSS v3.1 score 7.4 |
| Fixed version in scan | None reported |
| Dependency chain | `checkov==3.4.11` → `ecdsa>=0.19.0,<1.0.0` → locked `ecdsa==0.19.2` |
| Observed scan date | 2026-11-27 |
| Current gate behavior | Trivy exits nonzero for HIGH/CRITICAL findings, including this one |

[dependency-findings.json](../examples/dependency-findings.json) preserves the actual finding excerpt, original report timestamp and report hash. The excerpt is drawn from a real local Trivy run, not a synthetic vulnerability example. The full Trivy JSON is also retained by the GitHub security workflow when that workflow runs.

## What upstream says

The [python-ecdsa maintainer advisory](https://github.com/tlsfuzzer/python-ecdsa/security/advisories/GHSA-wj6h-64fc-37mp) describes timing leakage in scalar multiplication affecting ECDSA signing, key generation, and ECDH. It states that signature verification is unaffected and that no fix is planned for this issue. Its affected-version range is all versions. The scanner's description also mentions the originally tested older versions; that wording is not grounds for treating the locked 0.19.2 as fixed.

The relevant failure mode requires secret-dependent cryptographic operations and sufficient observations to recover information through timing. Installing the package is not itself proof that this application executes the affected operations. Conversely, limited reachability evidence does not remove the package from the inventory or authorize a suppression.

## Dependency and source inspection

The installed Checkov 3.4.11 distribution metadata declares `ecdsa<1.0.0,>=0.19.0` directly. `uv pip tree --invert --package ecdsa` confirms there is no intervening package in this dependency path. The repository's resolved lock contains 0.19.2 and distribution hashes.

Inspection of Checkov's installed Python package found its ECDSA API references in the external-check verification code:

- [`verification/keys.py`](https://github.com/bridgecrewio/checkov/blob/3.4.11/checkov/common/external_checks/verification/keys.py) loads public verification keys using `VerifyingKey.from_pem`.
- [`verification/verifier.py`](https://github.com/bridgecrewio/checkov/blob/3.4.11/checkov/common/external_checks/verification/verifier.py) verifies signatures using `public_key.verify`.
- [`main.py`](https://github.com/bridgecrewio/checkov/blob/3.4.11/checkov/main.py), `get_external_checks_dir`, invokes the external verification path when both an external-check directory and public-key paths are configured.

The two verification source files from upstream tag `3.4.11` were downloaded and compared byte-for-byte with the installed distribution; both matched. Their hashes are included in the finding record. No Checkov references to ECDSA private-key signing, generation, or ECDH APIs were found in that package inspection.

## Reachability in this repository's configured scan

CI invokes:

```bash
checkov --config-file .checkov.yml --directory infra
```

The configuration selects Terraform checks, disables external module downloads, skips remote platform policy downloads, and supplies no external-check directory or signature-verification public keys. The job is a static check on an ephemeral GitHub-hosted runner with read-only repository permission and no AWS OIDC permission or configured private signing key. The custom policy/evidence utilities use the Python standard library and do not depend on Checkov or `ecdsa` at runtime.

A focused local observation ran the same scan with JSON output formatting while profiling Python function calls in the initiating process and its Python threads. The scan completed with **26 checks passed**. The `ecdsa` module was imported, but **zero calls to `SigningKey`, private-key, or ECDH class methods** were observed. The observation and full recorded ECDSA call names are in [checkov-crypto-observation.json](../examples/checkov-crypto-observation.json).

**Assessment:** the inspected Checkov usage is public-key verification, which upstream excludes from this advisory, and the configured scan did not execute observed private-key operations. This is evidence of reduced reachability for this particular use. It is not a whole-program proof, a claim that every optional Checkov path is safe, or a declaration that the dependency is fixed. The profile does not cover arbitrary future inputs, subprocess execution, versions, external plugins, or changed integration settings.

## Decision required and practical options

The owner can review these options:

1. **Replace the affected scanner dependency.** Evaluate a scanner configuration without this dependency and compare control coverage before changing the required gate. The existing custom policy and tests remain useful, but they are not automatically equivalent to all selected Checkov checks.
2. **Adopt a verified upstream change.** If Checkov removes/replaces this dependency or offers an appropriate optional installation, review that change, regenerate the lock, repeat the relevant tests and run the full dependency gate. A version bump alone is insufficient while this advisory remains unresolved.
3. **Consider a narrowly scoped temporary exception after review.** If an owner explicitly accepts the demonstrated usage, any exception should identify this CVE, `ecdsa==0.19.2`, `tools/requirements.txt`, Checkov 3.4.11, the exact configured scan, compensating boundaries, reviewer and expiry. A new dependency version, invocation, external plugin, key-handling feature, or workflow privilege should invalidate it. No such exception is active or pre-approved here.

Until a decision and its implementation are reviewed, keep the finding open and the HIGH/CRITICAL gate blocking. Do not delete the package from the lock while leaving the installed dependency present, move it to an unscanned path, or suppress all unfixed findings to manufacture a green result.

## November 30 comparison work

The [IaC scanner comparison](iac-scanner-comparison.md) adds behavioral fixtures for the 11 selected Checkov controls and compares their observed results with pinned Trivy checks. It preserves the existing baseline and the unresolved dependency gate. A successful assessment means the evidence is complete; it does not imply that replacement coverage is sufficient or that this CVE is remediated.

The comparison also identified an incorrect baseline comment: `CKV_AWS_50` evaluates Lambda X-Ray tracing rather than multi-region CloudTrail. The comment and coverage description have been corrected without changing the selected check IDs. `CKV_AWS_19` also permits missing explicit encryption configuration in the pinned version; its static negative fixture tests an invalid algorithm instead. These details are recorded so the remediation decision uses actual behavior.

## Reproduce the evidence

The dependency lock can be installed in an isolated environment with:

```bash
python -m pip install --require-hashes -r tools/requirements.txt
uv pip tree --invert --package ecdsa
checkov --config-file .checkov.yml --directory infra
```

Run the repository's security scanner workflow against the same commit to retain the current complete Trivy report. Results can change with scanner/advisory database updates; preserve the original finding and document any changed classification rather than overwriting history.

