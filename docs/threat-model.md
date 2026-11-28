# Threat model

## Scope, assets, and assumptions

**System:** a GitHub repository that defines an AWS lab, checks proposed changes, optionally plans with OIDC, and exports security evidence. The optional Argo CD example applies namespace security configuration to local Kubernetes.

**Assets:** repository integrity; workflow definitions; temporary AWS sessions; Terraform state; synthetic S3 objects; audit records; evidence provenance; and the operator's budget.

**Assumptions:** the AWS account is dedicated to the lab; no employer data is present; human operators use temporary credentials and MFA; upstream GitHub/AWS identity services are trusted; GitHub branch and environment controls are configured before the AWS workflow is enabled. These are deployment prerequisites, not controls that the Terraform code silently provisions.

**Boundaries:** public contributor to CI runner, reviewed main branch to OIDC issuer, OIDC issuer to AWS STS, plan role to state/configuration, human provisioning role to AWS control plane, and generated reports to an auditor/GRC service.

## Data-flow diagram

```mermaid
flowchart TD
    Attacker["Untrusted contributor"] --> PR["Proposed source and workflow changes"]
    PR --> Tests["Secret-free static CI"]
    Tests --> Evidence["Synthetic evidence bundle"]
    PR --> Human["Maintainer review"]
    Human --> Main["Protected main"]
    Main --> Env["Manual aws-plan environment"]
    Env --> STS["AWS STS validates exact claims"]
    STS --> Plan["Temporary plan role"]
    Plan --> State[("Private state and lock object")]
    Plan --> Config["Read lab configuration"]
    Human --> Provision["Separate temporary provisioning role"]
    Provision --> Config
    Provision --> Storage[("Private lab objects")]
    Config --> Logs[("Optional management trail")]
    Evidence --> Reviewer["Control owner reviews evidence"]
```

The diagram separates code review from infrastructure authorization. A green PR check does not grant AWS access. The protected plan workflow is manually invoked on `main`; an untrusted PR receives no `id-token: write` permission.

## STRIDE register and ATT&CK mapping

Likelihood and impact are qualitative planning judgments for this lab. ATT&CK labels describe relevant adversary behavior; they are not proof that every procedure for a technique is detected.

| ID | Threat and STRIDE category | ATT&CK mapping | Controls and concrete evidence | Residual risk |
|---|---|---|---|---|
| TM-01 | A contributor changes workflows or dependencies to exfiltrate credentials; tampering/elevation | [T1195.002](https://attack.mitre.org/techniques/T1195/002/), software supply-chain compromise | Full Action commit pins; read-only PR token; no OIDC on PR; CODEOWNERS and required checks configured by owner | Maintainer compromise or malicious approved dependency can defeat review; runtime dependency downloads still require trust |
| TM-02 | A token from another repository or environment assumes the AWS role; spoofing/elevation | [T1078.004](https://attack.mitre.org/techniques/T1078/004/), cloud account abuse | Exact `sub` and `aud`; immutable IDs where present; main-only workflow; bootstrap trust assertions; policy rejects wildcard subject | Environment controls must be enabled; a compromised trusted repository can still obtain an authorized session |
| TM-03 | State or a plan is committed or uploaded; information disclosure | [T1552.001](https://attack.mitre.org/techniques/T1552/001/), credentials in files | Git ignore rules; Gitleaks; private versioned backend; raw-plan upload absent; evidence tool refuses obvious raw plan/state payloads | `.gitignore` is not an access control; state may contain secrets and metadata; a permitted plan job can read it |
| TM-04 | Bucket controls permit anonymous access; information disclosure | [T1530](https://attack.mitre.org/techniques/T1530/), data from cloud storage | Four Public Access Block flags; ownership enforced; known encryption/versioning; explicit TLS denial; negative policy fixtures | Encryption does not prevent an authorized principal from reading data; full IAM and cross-account analysis remain necessary |
| TM-05 | Audit logging is disabled or narrowed; repudiation/defense impairment | [T1685.002](https://attack.mitre.org/techniques/T1685/002/), disable or modify cloud log | Opt-in trail requires multi-region, global events, logging and integrity digest settings; plan role lacks modification permissions | Default lab has no additional persistent trail; management events do not cover all object access; no SIEM alert is created here |
| TM-06 | A change introduces public networking or costly resources; information disclosure/denial of service | Architecture misuse; no forced ATT&CK equivalence | Closed default group, no managed routes, no public subnet assignment; resource allowlist blocks NAT/compute/access-key additions | Policy coverage is intentionally limited; another console/API user can create untracked resources; budgets notify after usage |
| TM-07 | An evidence file is modified or synthetic results are presented as live; tampering/repudiation | Evidence integrity concern; no forced ATT&CK equivalence | Per-file hash/size manifest, no-overwrite output, synthetic/observed labels, tamper/path traversal tests | A malicious author can replace both file and unsigned manifest; independent observation and trusted artifact storage are still required |
| TM-08 | Argo CD applies cluster-wide or unintended resources; elevation | Application/controller compromise; context dependent | Exact repository; single namespace; explicit four-kind resource allowlist; no automated sync or cluster-resource permission | Argo administration remains privileged; default kind networking does not enforce NetworkPolicy |

## ATT&CK-informed attack paths and controls

```mermaid
flowchart TD
    Supply["T1195.002: Alter delivered software"] --> Cred["T1552.001: Obtain exposed credentials"]
    Cred --> Account["T1078.004: Use cloud account access"]
    Account --> Collect["T1530: Collect cloud objects"]
    Account --> Hide["T1685.002: Disable cloud logging"]
    Review["Review, immutable pins, PR isolation"] -.-> Supply
    Secret["No static CI keys; private state"] -.-> Cred
    Trust["Exact OIDC claims and scoped role"] -.-> Account
    Storage["Bucket and IAM access controls"] -.-> Collect
    Audit["Trail configuration and separate monitoring"] -.-> Hide
```

Current MITRE pages were checked on **2026-11-27**. Cloud logging tampering is mapped to **T1685.002**; older material often uses **T1562.008**, which MITRE revoked in its April 2026 update. Historical identifiers should be retained only when explaining an older detection's provenance.

## Abuse cases to demonstrate

1. Set a fixture bucket's `block_public_policy` to false: policy returns SCF-012 and exit 1.
2. Delete its encryption companion: policy returns SCF-015 instead of interpreting the omission as safe.
3. Restrict the HTTP deny to only one source IP: policy rejects the narrowed deny.
4. Put an unsafe resource in a child module or leave it unchanged: final-value evaluation still finds it.
5. Add a NAT gateway or access-key resource: resource allowlist rejects it before an apply.
6. Replace exact OIDC subject with a wildcard: trust validation rejects it.
7. Alter an evidence report after bundling: integrity verification fails.
8. Attempt to label the synthetic plan result as observed evidence: bundle creation fails.

These local tests validate code behavior. The corresponding live exercises—role assumption denial, actual bucket access denial, effective network rules, and successful log delivery—are acceptance work for the lab operator. Record the result and any exception in the risk register.

## Review triggers

Review this model whenever a new AWS resource type, identity provider, network route, public workload, third-party Action, external evidence destination, Argo resource permission, or repository visibility setting is introduced. Review again after a GitHub rename/transfer or upstream ATT&CK taxonomy change.

