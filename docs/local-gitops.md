# Optional local Argo CD security baseline

The earlier project idea's “Arko” is interpreted here as **Argo CD**. This optional example demonstrates GitOps change review and drift detection for namespace security configuration. It does not run a public application or create an AWS Kubernetes cluster.

## What is provided

`gitops/kind.yaml` creates one local node with the Kubernetes API bound to loopback. The bootstrap namespace uses the restricted Pod Security admission labels. The Argo project permits only this GitHub repository, the `security-demo` namespace, and ConfigMap, ResourceQuota, LimitRange, and NetworkPolicy objects. It grants no cluster-resource permission.

The baseline contains a small evidence ConfigMap, bounded resource requests/limits, zero LoadBalancer/NodePort quotas, and a default-deny network policy. **A NetworkPolicy object only enforces traffic rules with a CNI that implements NetworkPolicy.** Default kind networking is insufficient for claiming that control; install and test an appropriate CNI before using this example to demonstrate packet denial. See the [Kubernetes NetworkPolicy prerequisites](https://kubernetes.io/docs/concepts/services-networking/network-policies/) and [kind custom CNI guidance](https://kind.sigs.k8s.io/docs/user/configuration/#disable-default-cni).

## Run locally

Install Docker or an equivalent supported runtime, kind, kubectl, and Argo CD from their official guides. Choose and verify release versions instead of applying an unreviewed moving installation URL. This repository does not silently install a privileged cluster controller.

```bash
kind create cluster --config gitops/kind.yaml
kubectl config current-context
```

Confirm the context is `kind-fence-security`. Install Argo CD in `argocd` according to the [official getting-started guide](https://argo-cd.readthedocs.io/en/stable/getting_started/), using a reviewed release. Keep access local, change the initial administrator password, and use a loopback port forward rather than a public ingress.

```bash
kubectl apply -f gitops/bootstrap/namespace.yaml
kubectl apply -f gitops/bootstrap/project.yaml
kubectl apply -f gitops/bootstrap/application.yaml
```

If the GitHub repository is private, configure a repository-scoped read credential through Argo CD's supported secret mechanism. Do not add it to Git. If the repository is renamed or moved, review both the source allowlist and Application URL.

Inspect the first diff and sync manually in Argo CD. There is no automated sync, pruning, or self-heal in this initial Application. Verify:

```bash
kubectl -n security-demo get configmap,resourcequota,limitrange,networkpolicy
kubectl get namespace security-demo --show-labels
```

## Demonstrate drift and review

Make a harmless ConfigMap change on a branch, review its diff, merge, and inspect the proposed Argo sync. For a drift exercise, change only the disposable lab ConfigMap in the cluster and observe OutOfSync. Decide whether to retain the change in Git or restore the approved version through a manual sync. Record the before/after evidence.

The restricted project is part of the security story: a proposed cluster-scoped resource or a destination outside `security-demo` must be rejected. Test those cases in the disposable cluster before claiming enforcement. No packet-level isolation, live controller reconciliation, or cluster RBAC exercise was performed during this repository's initial build.

```mermaid
flowchart TD
    PR["Reviewed Git change"] --> Source["Allowed repository and path"]
    Source --> Project["Argo project boundary"]
    Project --> Scope{"Allowed namespace and kind?"}
    Scope -->|"No"| Reject["Sync denied"]
    Scope -->|"Yes"| Diff["Human reviews diff"]
    Diff --> Sync["Manual namespace sync"]
    Cluster["Observed cluster configuration"] --> Drift["Drift comparison"]
    Source --> Drift
    Drift --> Diff
```

When finished, delete only this disposable cluster with `kind delete cluster --name fence-security`.

