# Hosted scanner comparison evidence

These two reports are byte-for-byte copies from the successful [IaC scanner comparison run 46465343299](https://github.com/FenceSecurity/secure-cloud-factory/actions/runs/46465343299), testing commit [`76205f4`](https://github.com/FenceSecurity/secure-cloud-factory/commit/76205f4652c1464f0010c481f608358c16ddc0a9) on November 30, 2026.

- [Readable comparison](report.md)
- [Machine-readable report and evidence hashes](report.json)
- [Original full artifact, including raw output](https://github.com/FenceSecurity/secure-cloud-factory/actions/runs/46465343299/artifacts/15400787711)
- [Implementation and interpretation](../../docs/iac-scanner-comparison.md)

| Observation | Result |
|---|---:|
| Selected Checkov controls | 11 |
| Completed fixture cases | 26 of 26 |
| Checkov exact expectations satisfied | 26 |
| Candidate exact expected failure observations | 10 |
| Candidate cases with target attribution unproven | 12 |
| Candidate explicit coverage gaps | 4 |
| Candidate exact positive observations | 0 |
| Assessment errors | 0 |
| Replacement ready | **false** |
| Migration approved | **false** |

The assessment passed because all required comparisons executed and their evidence was valid. It did not establish replacement parity. Read the individual cases before interpreting a control or candidate policy.

The fixture input hashes and harness hash were checked against the published source, and all **108 raw stdout/stderr hashes** were checked against the downloaded artifact. The reports preserve their original GitHub-runner paths and source revision. The copied reports remain in Git; raw outputs are retained in the original CI artifact for **30 days**, subject to earlier deletion. Download them before expiry if longer retention is required. A later rerun produces a new observation and must not be substituted for this historical result.

```text
Downloaded artifact ZIP SHA-256:
0706b8c5f6738c1212167ca0347c587b1b5c20e6a28b244c5c23acab1944be7b

report.json SHA-256:
af316d9e933f441d73744c9e324864f390ba4928ede409a237fbcd428bf83d1f
```

The [separate quality workflow](https://github.com/FenceSecurity/secure-cloud-factory/actions/runs/46465343365) passed, including 80 Python tests and the Terraform and Checkov jobs. The [security workflow](https://github.com/FenceSecurity/secure-cloud-factory/actions/runs/46465343333) still reports the existing HIGH `ecdsa` finding tracked in [issue #3](https://github.com/FenceSecurity/secure-cloud-factory/issues/3). No dependency remediation or exception is claimed by this evidence.
