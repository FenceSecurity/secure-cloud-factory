# Architecture decisions

| Decision | Reason | Tradeoff / revisit trigger |
|---|---|---|
| Separate bootstrap and lab roots | A backend and trust identity must exist before a workflow can use them; limits state and lifecycle coupling | Bootstrap local state requires protected storage and separate retention |
| GitHub gets a plan role only | CI validation does not require resource creation; limits consequences of a workflow compromise | Human applies locally with separately controlled temporary credentials |
| Exact OIDC subject supplied from observed claims | Current GitHub subject formats include immutable IDs for new repositories; guessing trust can either break access or widen it | Revalidate after renames/transfers/custom claim changes |
| Native S3 lock file | Avoids adding a DynamoDB table just for Terraform locking; supported by the selected Terraform baseline | Role needs narrow lock-object write/delete permission even though state is read-only |
| SSE-S3 for lab storage | Explicit encryption without customer-managed KMS key lifecycle/cost in a small lab | Add KMS with reviewed key policy, recovery, rotation and cost if the data/control scope needs it |
| All ACLs disabled and public blocks enabled | Makes private ownership the clear default | Some service integrations require careful policy compatibility review |
| No internet gateway, NAT, or compute | Limits cost and reachable attack surface for the initial IaC exercise | A real app needs its own identity/network/data-flow design |
| Opt-in persistent management trail | Avoids duplicating organization trails and adding unexpected logging charges | Default is a documented visibility gap; validate existing coverage before calling an account monitored |
| No automatic apply or destroy | Keeps infrastructure writes aligned with the operator's reviewed plan | More manual work; future deployment automation needs a separately approved role and saved-plan validation |
| Explicit resource/action policy allowlists | Fail closed for this narrow lab and make coverage reviewable | A new resource or read permission requires policy changes and tests; not a general AWS policy engine |
| Hashes plus explicit evidence provenance | Detects altered bundle contents and prevents accidental mixing of known synthetic results with observed evidence | No cryptographic origin authentication; controlled storage/signing may be needed for formal evidence |
| Local namespace-only GitOps example | Demonstrates Argo policy boundaries without managed Kubernetes spend | No public app; cluster runtime/CNI behavior remains an operator validation step |

## Minimum requirements before production adaptation

A production design needs an account/organization boundary, resource ownership, recovery objectives, IAM access review, security telemetry and alert delivery, data classification/retention, dependency lifecycle management, and a tested incident/restore process. The templates here make those decisions visible; they do not substitute for them.

