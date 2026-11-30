# Selected-control scanner comparison fixtures

These are synthetic, static Terraform scanner inputs. **Do not initialize, plan,
or apply these directories.** No AWS connection, remote module, provider plugin,
function archive, or deployment is needed or supplied. `secure` and `unsafe`
describe the expected outcome of the named Checkov control, not the security of
an entire AWS deployment or every policy shipped by either scanner.

## Manifest and evaluation contract

`manifest.json` version 1 names the exact 11 control IDs selected by the
repository's `.checkov.yml`. Each case has its own directory and `main.tf`, an
exact Checkov resource address, and an expected `PASS` or `FAIL`. The optional
`trivy_resource` field records the native companion resource when the scanners
attach the same candidate behavior to different Terraform resources. Source
filenames are exact; a check on another file or resource cannot satisfy a case.

There are 26 cases: one secure/unsafe pair per selected control, plus four
observational probes. Those probes cover omitted S3 encryption configuration,
Lambda `PassThrough` tracing, and public read/write ACLs with the public-access
blocks explicitly disabled. Each directory is self-contained and has no policy
suppression. Cases with other scanner findings are retained rather than made
artificially clean: for example, AES256 can satisfy the selected Checkov policy
while failing Trivy's separate customer-managed-key policy.

For Checkov, compare the named `check_id`, `resource`, source file, and explicit
`PASSED`/`FAILED` result. Do not use `--quiet`: it removes the successful records
needed for this comparison. Reject parse failures and treat a skipped, absent,
or duplicate target evaluation as insufficient evidence. Scanner exit status
alone does not identify the selected control's result.

For Trivy, require explicit evaluation of the selected candidate ID on the
declared target and source file. `AWS-xxxx` in the observed JSON and
`AVD-AWS-xxxx` in the Aqua catalog are the corresponding identifier forms.
Do not match unrelated check names, infer success from an absent failure, or use
one bucket's result for another bucket. An aggregate `PASS` without the target
identity is a coverage gap under this contract.

`mapping_status` describes the current evidence, not a promise of equivalent
security coverage. `candidate` means that the vendor check corresponds to a
behavior worth comparing; `unsupported` means the selected execution mode has
no demonstrated active equivalent. No mapping is marked `verified` here because
the real Trivy results do not supply the required target-bound positive proof.

## Candidate mapping and observed boundaries

| Selected Checkov ID | Actual behavior | Trivy candidate | Observed limitation |
|---|---|---|---|
| `CKV_AWS_19` | Explicit S3 encryption algorithm policy; omission is accepted | `AVD-AWS-0088` | Deprecated check absent in the chosen execution mode; `AVD-AWS-0132` requires a customer-managed key and is a different policy. |
| `CKV_AWS_20` | Public read ACL | `AVD-AWS-0092` | Checkov rejects the declared public ACL even with `ignore_public_acls = true`; Trivy detects the additional explicitly unblocked variant. |
| `CKV_AWS_21` | Bucket versioning | `AVD-AWS-0090` | Trivy's failure attaches to `aws_s3_bucket_versioning.subject`, while Checkov attaches to `aws_s3_bucket.subject`. |
| `CKV_AWS_36` | CloudTrail log file validation | `AVD-AWS-0016` | Exact negative detected; target-bound positive evidence is unavailable in the observed Trivy JSON. |
| `CKV_AWS_50` | Lambda X-Ray tracing | `AVD-AWS-0066` | Checkov accepts `PassThrough`; Trivy flags it. This ID is not the multi-region CloudTrail control. |
| `CKV_AWS_53` | Block public ACLs | `AVD-AWS-0086` | Exact negative detected; target-bound positive evidence is unavailable. |
| `CKV_AWS_54` | Block public bucket policies | `AVD-AWS-0087` | Exact negative detected; target-bound positive evidence is unavailable. |
| `CKV_AWS_55` | Ignore public ACLs | `AVD-AWS-0091` | Exact negative detected; target-bound positive evidence is unavailable. |
| `CKV_AWS_56` | Restrict public buckets | `AVD-AWS-0093` | Exact negative detected; target-bound positive evidence is unavailable. |
| `CKV_AWS_57` | Public write ACL | `AVD-AWS-0092` | Many-to-one mapping with the read control; protected and explicitly unblocked ACL contexts produce different results. |
| `CKV_AWS_130` | Automatic public IPv4 assignment on subnets | `AVD-AWS-0164` | Exact negative detected; target-bound positive evidence is unavailable. |

### Encryption is a static behavior probe

The installed Checkov 3.4.11 graph accepts `AES256`, `aws:kms`, and a bucket with
no explicit encryption configuration. The omitted-encryption fixture therefore
expects Checkov to pass. It does **not** demonstrate a way to provision a modern
unencrypted S3 bucket. The negative uses `sse_algorithm = "NONE"` solely to
exercise the explicit algorithm check: this is parseable HCL, not provider-valid
deployable configuration. No runtime AWS security conclusion follows from it.

### Selected IDs can differ from an intended control

Checkov 3.4.11 implements `CKV_AWS_50` in `LambdaXrayEnabled.py` and implements
multi-region CloudTrail in `CloudtrailMultiRegion.py` as `CKV_AWS_67`. The latter
is outside the selected 11. Testing Lambda 50 accurately does not add CloudTrail
67 to the baseline. The manifest follows the selected IDs rather than a comment
or a similarly named control.

### Aggregate passes cannot prove target coverage

During calibration, Trivy's `--include-non-failures` output placed successful
checks under `Target: "."`, with provider/service metadata but no resource
address or source file. A single S3 fixture produced such successes for other
services not represented by a fixture resource. These are not sufficiently
specific positive observations. Failures carried exact source and resource
metadata. Retaining this asymmetry prevents an empty or inapplicable policy
result from becoming a passing comparison.

## Calibration record

Observed on **2026-11-30** using Checkov **3.4.11** installed from the repository's
hash-locked tool requirements and Trivy **0.76.2** installed from the repository's
checksum-pinned archive. Every one of the 26 expected Checkov target/file
evaluations matched and the reports recorded zero parsing errors.

Trivy ran with a fresh isolated cache, `--skip-check-update`,
`--include-non-failures`, and `--misconfig-scanners terraform`, using its embedded
checks. Deprecated checks were not enabled. This deliberately avoids a mutable
downloaded checks bundle. The startup message about falling back to embedded
checks is recorded as execution context, not mistaken for evidence that the
selected checks all ran or passed.

These observations support a comparison with visible gaps. They do not justify
replacing Checkov, bypassing the dependency finding, changing the selected
baseline, or treating all vendor policies as equivalent. Re-run the comparison
when the scanner, policy bundle, fixture, or evaluation contract changes.

## Source provenance

Each control lists primary source URLs in the manifest. Checkov graph rules ship
as JSON in the installed wheel but originate as YAML at the upstream tag; the
encryption, public-read, public-write, and versioning YAML were compared with the
installed graphs during calibration. The Lambda and CloudTrail source files at
tag `3.4.11` were byte-for-byte equal to the installed files.

- [Checkov Lambda tracing implementation](https://github.com/bridgecrewio/checkov/blob/3.4.11/checkov/terraform/checks/resource/aws/LambdaXrayEnabled.py)
- [Checkov multi-region CloudTrail implementation](https://github.com/bridgecrewio/checkov/blob/3.4.11/checkov/terraform/checks/resource/aws/CloudtrailMultiRegion.py)
- [Checkov S3 encryption graph](https://github.com/bridgecrewio/checkov/blob/3.4.11/checkov/terraform/checks/graph_checks/aws/S3BucketEncryption.yaml)
- [Aqua deprecated S3 encryption check](https://avd.aquasec.com/misconfig/aws/s3/avd-aws-0088/)
- [Aqua Lambda tracing check](https://avd.aquasec.com/misconfig/aws/lambda/avd-aws-0066/)
- [AWS S3 default encryption](https://docs.aws.amazon.com/AmazonS3/latest/userguide/default-bucket-encryption.html)
