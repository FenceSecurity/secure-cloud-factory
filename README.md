# Secure Cloud Factory

**Terraform infrastructure, tested security policy, and traceable GRC evidence for a small AWS lab.**

[![Quality and policy](https://github.com/FenceSecurity/secure-cloud-factory/actions/workflows/quality.yml/badge.svg)](https://github.com/FenceSecurity/secure-cloud-factory/actions/workflows/quality.yml)
[![Security scans](https://github.com/FenceSecurity/secure-cloud-factory/actions/workflows/security-scans.yml/badge.svg)](https://github.com/FenceSecurity/secure-cloud-factory/actions/workflows/security-scans.yml)

This project demonstrates how a security engineer can make infrastructure changes reviewable, block unsafe configurations, and retain evidence of the checks. The default lab creates private storage and an isolated VPC. A separate bootstrap creates protected Terraform state and a narrowly scoped GitHub OIDC **plan role**. Every apply remains a deliberate local operation.

**Status:** implemented portfolio lab with a successful hosted quality run. [Quality and policy run 46103159075, attempt 1](https://github.com/FenceSecurity/secure-cloud-factory/actions/runs/46103159075/attempts/1) passed for [commit 5b00678ed4deb387555a8b3ef6933698101b2e1a](https://github.com/FenceSecurity/secure-cloud-factory/commit/5b00678ed4deb387555a8b3ef6933698101b2e1a): **46 Python tests**, **4 Terraform mock test runs**, provider validation for both Terraform roots, and the selected Checkov baseline succeeded. GitHub-hosted execution resolved the prior local provider-socket limitation. Live AWS/OIDC operations, Argo CD reconciliation, and Vanta synchronization remain unperformed; see [validation status](docs/validation.md). Nothing here claims a deployed production environment or a completed audit.

**Open dependency finding:** Trivy flags **HIGH CVE-2024-23342** in Checkov's `ecdsa` 0.19.2 dependency. The local and hosted quality checks pass; the separate dependency security gate remains blocking. The [dependency risk review](docs/dependency-risk-review.md) records the actual finding, upstream advisory, dependency path, verification-only usage evidence, and the pending owner decision. No suppression or risk acceptance is applied.

## What this demonstrates

| Capability | Implementation | Evidence |
|---|---|---|
| Secure infrastructure as code | Private S3; explicit encryption/versioning; blocked ACLs; isolated subnets; closed default security group | Terraform, provider checksum lockfiles, mock-provider tests |
| Cloud identity | Exact OIDC repository/environment subject; STS audience; read-only lab configuration permissions | Separate bootstrap root and trust assertions |
| Security gates | Terraform formatting/validation; Checkov baseline; policy regressions; secret/dependency scanning | GitHub Actions and reproducible local commands |
| Policy as code | Fail-closed checks over final planned values, including child modules and unchanged resources | 35 policy regression tests, positive and negative fixtures |
| GRC evidence | Explicit synthetic/observed provenance; SHA-256 manifest; tamper and path traversal checks | 11 evidence regression tests and portable JSON bundles |
| Threat modeling | STRIDE analysis tied to concrete controls and current MITRE ATT&CK techniques | [Threat model](docs/threat-model.md) and [risk register](grc/risk-register.md) |
| GitOps | Optional Argo CD project limited to one local namespace and four resource kinds | [Local GitOps lab](docs/local-gitops.md) |
| Continuous compliance preparation | Internal control catalog and candidate SOC 2 mappings; Vanta prerequisites and evidence handoff | [GRC and Vanta](docs/grc-vanta.md) |

## Architecture and trust boundaries

```mermaid
flowchart TD
    subgraph Untrusted["Untrusted change boundary"]
        PR["Pull request"]
        CI["Static checks and local tests"]
        PR --> CI
    end
    subgraph GitHub["Trusted GitHub boundary"]
        Review["Reviewed main branch"]
        Gate["Manual aws-plan environment"]
        Evidence["Synthetic evidence artifact"]
        CI --> Evidence
        CI --> Review
        Review --> Gate
    end
    subgraph AWS["Dedicated AWS lab account"]
        Role["OIDC plan role"]
        State["Versioned private state bucket"]
        Lab["Private S3 and isolated VPC"]
        Audit["Optional CloudTrail"]
        Role -->|"Read state and lock only"| State
        Role -->|"Read configuration"| Lab
        Lab --> Audit
    end
    Gate -->|"Exact subject and audience"| Role
    Operator["Human using temporary AWS credentials"] -->|"Review and apply saved plan"| Lab
    Evidence --> GRC["Control review and optional Vanta handoff"]
```

The VPC is isolated from the internet. The S3 service is accessed through AWS APIs and protected with IAM and bucket policies; it is **not placed inside the VPC**. This first version provisions no compute that could use a VPC endpoint.

## Run the demonstration without AWS

Requirements: Python 3.12 or later and Git. The policy/evidence code has no third-party Python dependencies.

```bash
git clone https://github.com/FenceSecurity/secure-cloud-factory.git
cd secure-cloud-factory
python -m unittest discover -s tests -v
python scripts/check_plan.py tests/fixtures/secure-plan.json --output reports/policy.json
python scripts/check_plan.py tests/fixtures/insecure-plan.json --output reports/rejected-plan.json
```

The last command is expected to return **exit code 1**. It demonstrates the policy rejecting a public bucket setting, public subnet assignment, and an unreviewed IAM access-key resource. Exit code **2** means invalid input or a tool error, which must not be treated as a successful security rejection.

Build a separate, clearly labeled evidence bundle:

```bash
python scripts/evidence.py create --mode synthetic --input policy=reports/policy.json --input denied=reports/rejected-plan.json --output evidence-bundle
python scripts/evidence.py verify evidence-bundle
```

Reusing an existing output directory is intentionally rejected. Choose a new directory for the next run so prior evidence is preserved. A hash manifest detects changed files relative to that manifest; it is not a digital signature or independent proof that the evidence is true.

## Deploy the lab when ready

Follow [the AWS setup guide](docs/aws-setup.md). It covers temporary credentials, a dedicated account, budgets, the OIDC subject inspection workflow, the backend bootstrap, a reviewed saved plan, and cleanup.

The default infrastructure has **no NAT gateway, EKS cluster, EC2 instance, public IPv4 address, load balancer, or managed database**. Storage, requests, optional logging, CI usage, and commercial services may still cost money. AWS Free Tier eligibility depends on the account and plan; see [cost and teardown](docs/cost-and-teardown.md).

## Repository guide

| Path | Purpose |
|---|---|
| `infra/bootstrap/` | State bucket and GitHub plan identity; run locally first |
| `infra/lab/` | Private lab infrastructure and opt-in CloudTrail |
| `infra/modules/private-bucket/` | Reusable secure bucket configuration |
| `scripts/check_plan.py` | Scoped policy gate for Terraform JSON plans |
| `scripts/evidence.py` | Create and verify sanitized JSON evidence bundles |
| `tests/` | Security regressions and synthetic plan fixtures |
| `.github/workflows/` | Secret-free CI; opt-in manual OIDC and AWS plan workflows |
| `gitops/` | Optional local Argo CD security baseline |
| `grc/` | Control catalog and risk register |
| `docs/` | Threat model, operator guides, architecture decisions, validation |

## Design decisions worth reviewing

1. **Plan credentials cannot apply infrastructure.** They can read selected configuration and one state object, and only write/delete its lock file. A compromised plan job still has access to that state, so state remains sensitive.
2. **Unknown safety settings fail the policy.** The gate assesses explicit final values and does not treat missing configuration as secure.
3. **Audit logging is a visible opt-in.** An additional CloudTrail can duplicate an existing organization trail or add charges. Its default is off; the risk register records the resulting visibility gap.
4. **SSE-S3 is the initial encryption choice.** Customer-managed KMS keys, cross-region replication, Object Lock, and centralized logging are production extensions with additional cost and operational requirements.
5. **Vanta is optional.** The repo produces useful control evidence independently. Vanta's GitHub integration requires an organization; this personal repository alone does not establish that integration.

See [security CI](docs/security-ci.md), [architecture decisions](docs/architecture-decisions.md), [sources](SOURCES.md), and [contribution guidance](CONTRIBUTING.md).

## AI-assisted review case study

An independent review of the initial policy found two real gaps: broad non-IAM write permissions could pass, and a standalone S3 companion resource could evade the bucket checks. Four synthetic reproductions confirmed the weaknesses. The policy was corrected, and all four cases now fail as intended. The [case study](docs/case-study-policy-review.md) includes the captured before/after evidence and the remaining limits of the checker.

## Scanner remediation comparison

The [IaC scanner comparison](docs/iac-scanner-comparison.md) tests the **11 selected Checkov control IDs against 26 synthetic Terraform cases** and compares their observed behavior with pinned Trivy checks. It includes **34 comparison regression tests**, exact-resource matching, version and input hashes, raw reports, and a dedicated [comparison workflow](https://github.com/FenceSecurity/secure-cloud-factory/actions/workflows/iac-scanner-comparison.yml).

The comparison identified an incorrect original comment: `CKV_AWS_50` is Lambda X-Ray tracing, not multi-region CloudTrail. It also documents Checkov's default-encryption handling, differences in ACL and tracing policies, and the limits of Trivy's resource-less aggregate PASS output. Successful assessment is separate from replacement readiness. The existing Checkov gate and the open dependency finding remain in place while those results are reviewed.

The [November 30 hosted result](examples/iac-scanner-comparison/README.md) completed all 26 cases: **10 exact expected negative observations, 12 unproven cases, and 4 gaps**. Candidate replacement readiness is **false**. The separate quality run passed **80 Python tests** plus the Terraform and Checkov jobs.

## 2027 development roadmap

Follow the [project-specific 2027 roadmap](docs/roadmap-2027.md) for the planned milestones and selected daily tasks. The [central portfolio plan](https://github.com/FenceSecurity/FenceSecurity/tree/main/roadmap/2027) holds the complete calendar and evidence-linked progress tracker. Planned work is separate from the implementation and validation results above.
