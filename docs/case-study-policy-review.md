# Case study: finding and fixing security policy bypasses

**Work performed:** AI-assisted code review, local reproduction, implementation fixes, and deterministic regression verification. **Date:** 2026-11-27. **Target:** this repository's newly written Terraform plan checker. All inputs were synthetic; there was no live AWS access or deployment.

## The security objective

The checker is intended to reject plans outside a narrow AWS lab baseline and ensure that the GitHub plan role stays read-only except for the state lock. That claim must be tested against plausible bypasses, not only valid examples.

## Finding 1: incomplete IAM action filtering

The initial SCF-041 check rejected the exact wildcard action `*`, `NotAction`, and IAM actions. It did not reject other service wildcard or write actions. A policy allowing `s3:*`, `ec2:RunInstances`, or `s3:DeleteBucket` therefore passed.

The impact was an incorrect policy verdict: a reviewer relying on the gate could believe an inline role policy was limited to planning when it actually permitted writes. Other safeguards, including manual review and the separate apply path, still existed. No unauthorized operation was attempted.

**Fix:** replaced the negative action filter with explicit supported metadata-read sets. Supported reads must use the lab's ARN naming shapes; network metadata reads require a region condition. State reads and bucket listing are limited to the documented key/prefix shapes. Only `GetObject`, `PutObject`, and `DeleteObject` on the exact `.tflock` path are accepted for lock management. Wildcard actions, wildcard non-network resources, `NotAction`, `NotResource`, and other ambiguous allow constructs are rejected.

## Finding 2: orphan S3 companion resources

The original bucket controls were evaluated while visiting an `aws_s3_bucket`. A plan containing only `aws_s3_bucket_public_access_block` against an existing bucket—with all protective flags false—had no bucket object to trigger the checks and passed.

**Fix:** added SCF-017. Every managed S3 companion resource must reference a bucket present in the final reviewed plan. Changes to an externally managed bucket are intentionally unsupported and fail closed, even if the companion's individual settings look safe. The supported full-bucket path still checks all security properties.

## Captured results

The implementation agent ran the old code against all four inputs before editing it. Actual reports and the old checker file's SHA-256 were saved in [policy-review-evidence.json](../examples/policy-review-evidence.json). After remediation, the same inputs were re-run against the corrected code and appended to that record.

| Synthetic case | Original result | Corrected result |
|---|---|---|
| `s3:*` inline role policy | Incorrectly passed | Rejected: SCF-041 |
| `ec2:RunInstances` inline role policy | Incorrectly passed | Rejected: SCF-041 |
| `s3:DeleteBucket` inline role policy | Incorrectly passed | Rejected: SCF-041 |
| Standalone public-access block with false flags | Incorrectly passed | Rejected: SCF-017 |

The regression suite also covers related failure modes: writing actual state instead of a lock, wildcard lock resources, application object reads, unconstrained state listing, `NotResource`, absent network-region scope, and safe-looking orphan companions. A positive test confirms that the supported read/lock policy still passes.

```mermaid
flowchart TD
    Review["Independent AI-assisted review"] --> Findings["Two candidate policy gaps"]
    Findings --> Reproduce["Run four synthetic reproductions"]
    Reproduce --> Confirm["Capture incorrect passes"]
    Confirm --> Patch["Narrow policy shapes and reject orphans"]
    Patch --> Regression["Re-run identical inputs and related tests"]
    Regression --> Evidence["Record before and after results"]
    Evidence --> Human["Maintainer reviews the code and evidence"]
```

## Reproduce the fixed behavior

```bash
python -m unittest discover -s tests -v
```

`test_independent_review_reproductions_are_now_blocked` loads the captured inputs and requires each one to fail for the expected control. Other tests verify both safe and unsafe behavior. The current suite has 46 tests across policy and evidence handling.

## What this evidence does and does not establish

It establishes that the original code accepted these synthetic unsafe plans and the corrected code rejects them. It does not establish effective AWS IAM permissions, a deployed role's actual behavior, complete coverage of Terraform/IAM semantics, or independent audit assurance. The checker intentionally accepts only a limited set of structures, and ARN shape recognition does not prove account ownership. Inherited policies, SCPs, resource policies, and live cloud behavior still require review.

This is a practical example of AI identifying a real coding weakness, another implementation pass making the change, and deterministic tests checking the result. It is not a claim that an autonomous agent patched production or that a live model API was used by this repository.

