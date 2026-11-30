# Observed IaC scanner comparison

Assessment: **complete**
Source revision: `76205f4652c1464f0010c481f608358c16ddc0a9`
Replacement ready: **false**

This comparison is not migration approval. It uses synthetic static fixtures; it does not deploy infrastructure, remove Checkov, or suppress the open dependency finding.

Resource-less aggregate PASS records do not prove that a particular resource passed. An exact negative finding remains useful evidence even when positive attribution is unproven.

## Control summary

| Checkov control | Candidate Trivy ID | Exact positive cases | Exact negative cases | Result |
|---|---|---:|---:|---|
| CKV_AWS_19 | AVD-AWS-0088 | 0 | 0 | gap_or_unproven |
| CKV_AWS_20 | AVD-AWS-0092 | 0 | 1 | gap_or_unproven |
| CKV_AWS_21 | AVD-AWS-0090 | 0 | 1 | gap_or_unproven |
| CKV_AWS_36 | AVD-AWS-0016 | 0 | 1 | gap_or_unproven |
| CKV_AWS_50 | AVD-AWS-0066 | 0 | 1 | gap_or_unproven |
| CKV_AWS_53 | AVD-AWS-0086 | 0 | 1 | gap_or_unproven |
| CKV_AWS_54 | AVD-AWS-0087 | 0 | 1 | gap_or_unproven |
| CKV_AWS_55 | AVD-AWS-0091 | 0 | 1 | gap_or_unproven |
| CKV_AWS_56 | AVD-AWS-0093 | 0 | 1 | gap_or_unproven |
| CKV_AWS_57 | AVD-AWS-0092 | 0 | 1 | gap_or_unproven |
| CKV_AWS_130 | AVD-AWS-0164 | 0 | 1 | gap_or_unproven |

## Individual cases

| Case | Expected | Checkov exact | Trivy exact | Trivy aggregate | Coverage |
|---|---|---|---|---|---|
| s3-encryption-secure | PASS | PASS | absent | absent | coverage_gap |
| s3-encryption-unsafe | FAIL | FAIL | absent | absent | coverage_gap |
| s3-public-read-acl-secure | PASS | PASS | absent | PASS | coverage_unproven |
| s3-public-read-acl-unsafe | FAIL | FAIL | absent | PASS | coverage_unproven |
| s3-versioning-secure | PASS | PASS | absent | PASS | coverage_unproven |
| s3-versioning-unsafe | FAIL | FAIL | FAIL | absent | exact_observation |
| cloudtrail-log-validation-secure | PASS | PASS | absent | PASS | coverage_unproven |
| cloudtrail-log-validation-unsafe | FAIL | FAIL | FAIL | absent | exact_observation |
| lambda-xray-tracing-secure | PASS | PASS | absent | PASS | coverage_unproven |
| lambda-xray-tracing-unsafe | FAIL | FAIL | FAIL | absent | exact_observation |
| s3-block-public-acls-secure | PASS | PASS | absent | PASS | coverage_unproven |
| s3-block-public-acls-unsafe | FAIL | FAIL | FAIL | absent | exact_observation |
| s3-block-public-policy-secure | PASS | PASS | absent | PASS | coverage_unproven |
| s3-block-public-policy-unsafe | FAIL | FAIL | FAIL | absent | exact_observation |
| s3-ignore-public-acls-secure | PASS | PASS | absent | PASS | coverage_unproven |
| s3-ignore-public-acls-unsafe | FAIL | FAIL | FAIL | absent | exact_observation |
| s3-restrict-public-buckets-secure | PASS | PASS | absent | PASS | coverage_unproven |
| s3-restrict-public-buckets-unsafe | FAIL | FAIL | FAIL | absent | exact_observation |
| s3-public-write-acl-secure | PASS | PASS | absent | PASS | coverage_unproven |
| s3-public-write-acl-unsafe | FAIL | FAIL | absent | PASS | coverage_unproven |
| subnet-public-ip-secure | PASS | PASS | absent | PASS | coverage_unproven |
| subnet-public-ip-unsafe | FAIL | FAIL | FAIL | absent | exact_observation |
| s3-encryption-default-accepted | PASS | PASS | absent | absent | coverage_gap |
| lambda-xray-passthrough-accepted | PASS | PASS | FAIL | absent | coverage_gap |
| s3-public-read-acl-unblocked-unsafe | FAIL | FAIL | FAIL | absent | exact_observation |
| s3-public-write-acl-unblocked-unsafe | FAIL | FAIL | FAIL | absent | exact_observation |

## Mapping limits

- **CKV_AWS_19**: The pinned Checkov graph accepts absent encryption configuration, consistent with current S3 default encryption. The negative uses explicit NONE: parseable HCL but not a provider-valid deployment. AVD-AWS-0088 is deprecated; a missing Trivy evaluation is a coverage gap, never PASS. AVD-AWS-0132 requires a customer-managed key and is not equivalent to this AES256 policy. Observed with Trivy 0.76.2 embedded nondeprecated checks: AWS-0088 is absent on AES256, NONE, and omitted-encryption fixtures. No active equivalent is demonstrated. Trivy 0.76.2 PASS records in this mode lack exact resource/file identity; they are not sufficient positive evidence for this contract. Candidate correspondence is not replacement parity.
- **CKV_AWS_20**: Trivy AVD-AWS-0092 covers public ACL access and is also the candidate for CKV_AWS_57. Each behavior has its own fixture pair; matching names or totals does not establish broader equivalence. Public-access-block settings remain true, so this probes declared ACL policy, not demonstrated public reachability. Observed: with public ACLs ignored, Checkov rejects public-read while Trivy emits only an unscoped AWS-0092 PASS; the additional unblocked ACL variant produces AWS-0092 FAIL on aws_s3_bucket_acl.subject. These policies differ in context. Trivy 0.76.2 PASS records in this mode lack exact resource/file identity; they are not sufficient positive evidence for this contract. Candidate correspondence is not replacement parity.
- **CKV_AWS_21**: Fixtures use a separate aws_s3_bucket_versioning resource linked to the exact target bucket. Versioning policy is evaluated independently from unrelated bucket findings. Observed Trivy failure attaches to aws_s3_bucket_versioning.subject rather than the bucket, so cases name both exact native resource addresses. Trivy 0.76.2 PASS records in this mode lack exact resource/file identity; they are not sufficient positive evidence for this contract. Candidate correspondence is not replacement parity.
- **CKV_AWS_36**: Only the enable_log_file_validation declaration is changed. This is static configuration evidence, not a delivered-log integrity verification. Trivy 0.76.2 PASS records in this mode lack exact resource/file identity; they are not sufficient positive evidence for this contract. Candidate correspondence is not replacement parity.
- **CKV_AWS_50**: CKV_AWS_50 is Lambda X-Ray tracing, not multi-region CloudTrail (that is CKV_AWS_67 and is outside the selected 11). Pinned Checkov accepts Active and PassThrough; the additional PassThrough fixture probes semantic differences instead of inferring equivalence from the Active/missing pair. No Lambda archive is supplied. Observed: the omitted-tracing case fails both selected checks, but PassThrough passes Checkov and fails Trivy. A passing Active pair alone would hide this difference. Trivy 0.76.2 PASS records in this mode lack exact resource/file identity; they are not sufficient positive evidence for this contract. Candidate correspondence is not replacement parity.
- **CKV_AWS_53**: Only block_public_acls is changed; both scanners must evaluate the exact declared public-access control, even if their native resource attachment differs. Trivy 0.76.2 PASS records in this mode lack exact resource/file identity; they are not sufficient positive evidence for this contract. Candidate correspondence is not replacement parity.
- **CKV_AWS_54**: Only block_public_policy is changed. Failure is a policy-configuration result, not proof that an anonymous request can reach the fictional bucket. Trivy 0.76.2 PASS records in this mode lack exact resource/file identity; they are not sufficient positive evidence for this contract. Candidate correspondence is not replacement parity.
- **CKV_AWS_55**: Only ignore_public_acls is changed; this behavior differs from rejecting new public ACL assignments and has its own negative fixture. Trivy 0.76.2 PASS records in this mode lack exact resource/file identity; they are not sufficient positive evidence for this contract. Candidate correspondence is not replacement parity.
- **CKV_AWS_56**: Only restrict_public_buckets is changed. The fixture does not include a public bucket policy or make a live exposure claim. Trivy 0.76.2 PASS records in this mode lack exact resource/file identity; they are not sufficient positive evidence for this contract. Candidate correspondence is not replacement parity.
- **CKV_AWS_57**: Trivy combines public read and write ACL access in AVD-AWS-0092, so two Checkov controls map to one Trivy ID. The canned public-read-write variant necessarily includes read; it is isolated from other variants and tests the selected write control explicitly. This is not a claim that all custom grants are equivalent. Observed: with public ACLs ignored, Checkov rejects public-read-write while Trivy emits only an unscoped AWS-0092 PASS; explicitly disabling the blocks produces AWS-0092 FAIL on aws_s3_bucket_acl.subject. Trivy 0.76.2 PASS records in this mode lack exact resource/file identity; they are not sufficient positive evidence for this contract. Candidate correspondence is not replacement parity.
- **CKV_AWS_130**: Only the subnet automatic-public-IPv4 flag is changed; actual routing and runtime reachability remain outside static scanner scope. Trivy 0.76.2 PASS records in this mode lack exact resource/file identity; they are not sufficient positive evidence for this contract. Candidate correspondence is not replacement parity.

## Assessment errors

None.

## Evidence

`report.json` records input hashes, executable hashes, versions, exact commands, raw-report hashes, and per-case observations. `raw/` retains scanner output and diagnostics.

The revision label is supplied by the caller; input hashes identify the exact material evaluated. A local-uncommitted run is not evidence from a published commit. Fixture parity is limited to these cases and is not proof of general scanner equivalence.
