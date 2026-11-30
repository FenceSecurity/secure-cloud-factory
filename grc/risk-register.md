# Risk register

This is a working lab risk register, not an enterprise approval. Owner: repository maintainer. Status is explicit; no live deployment or acceptance is inferred from code being present.

| ID | Risk | Initial judgment | Treatment / remaining work | Status |
|---|---|---|---|---|
| R-01 | Wrong AWS account or excessive operator privileges | High impact, plausible | Provider allowed account ID; dedicated account; temporary human role; review provisioning scope | Code implemented; live validation pending |
| R-02 | Workflow or dependency compromise exposes plan-role state access | High impact, plausible | Pinned Actions, no PR cloud credentials, manual main-only workflow, limited plan role; review transitive tool lock | Code implemented; GitHub protections pending |
| R-03 | Bucket grants expose synthetic data or future real data | High impact if scope changes | Public blocks, ownership, TLS policy, versioning, encryption, plan regressions; independently review IAM | Local policy checks pass; AWS access tests pending |
| R-04 | Default lab lacks a new persistent CloudTrail destination and alerts | Medium impact for lab | Verify existing coverage or enable reviewed trail; separately build alert delivery; do not claim full monitoring | Documented lab tradeoff; operator decision pending |
| R-05 | Object/API usage, duplicate logs or future resources generate charges | Medium impact | No paid compute/NAT defaults; resource allowlist; account budget/credits; reviewed teardown | Code implemented; account budget pending |
| R-06 | Synthetic evidence is mistaken for observed compliance | High assurance impact | Explicit mode/source, raw-plan rejection, hash manifest, no-overwrite behavior, control-owner review | Local tests pass; independent review pending |
| R-07 | Hash manifest replaced together with evidence | Medium assurance impact | Controlled storage, restricted writers and version history; add signing/trusted timestamp if required | Residual risk accepted only for demonstration |
| R-08 | Terraform schema/runtime bug escapes static checks | Medium impact | Provider validate + mock tests in CI; review fresh results before deployment | Hosted provider validation and four mock test runs passed; live AWS validation remains pending |
| R-09 | Local NetworkPolicy exists without enforcement | Medium impact | Use enforcing CNI and positive/negative connectivity tests before claiming packet isolation | Demonstration manifest only |
| R-10 | Scoped plan checker misses a semantics edge case | High impact if treated as sole control | Constrain supported shapes; negative tests; independent review; human full-plan review and live IAM tests | Two initial gaps fixed; wider semantics remain out of scope |
| R-11 | Vanta integration lacks appropriate organization/licensing or permissions | Medium project risk | Use official tenant flow, narrow access, verify actual collected evidence | No integration claimed |
| R-12 | Checkov directly depends on `ecdsa` 0.19.2 with HIGH CVE-2024-23342 and no reported fix | HIGH upstream severity; configured private-key operation reachability not observed | Preserve finding; verification-only usage review and [behavioral scanner comparison](../docs/iac-scanner-comparison.md); review actual coverage before any replacement decision | **OPEN — dependency gate remains blocking; comparison does not authorize migration or risk acceptance** |

## Exception record format

Record the control/threat, affected resources, business reason, compensating control, owner, reviewer, expiry date, and evidence for any accepted exception. Expired exceptions must return to review. Do not change a failing scanner to global soft-fail as an exception mechanism.

