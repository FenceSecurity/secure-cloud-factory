# Secure Cloud Factory: 2027 roadmap

[Open the portfolio roadmap](https://github.com/FenceSecurity/FenceSecurity/tree/main/roadmap/2027) · [View recorded progress](https://github.com/FenceSecurity/FenceSecurity/blob/main/roadmap/2027/PROGRESS.md)

The reviewed 2027 plan assigns **54 daily contributions** to this repository. Its primary build month is **February**, followed by shared CI and release work in **October**. The goal is a bounded Terraform lab with understandable identity and state boundaries, meaningful rejection cases, recovery procedures, and evidence another engineer can reproduce.

**Status:** these are planned contributions. Publishing the calendar does not mark any of them complete. Dates are planning slots; completion requires an actual result and supporting evidence in the central progress record.

## Starting point

The [existing README](../README.md) describes the current implementation. The [November 2026 publication record](https://github.com/FenceSecurity/FenceSecurity/blob/main/PUBLICATION.md) records hosted policy, provider-validation, and mocked-provider results, alongside the open scanner dependency finding and unimplemented live integrations. January begins by refreshing that historical baseline. A quality-workflow pass does not resolve a separate dependency failure or prove a live AWS control.

## Work by month

| Month | Contributions | Planned focus |
|---|---:|---|
| [January](https://github.com/FenceSecurity/FenceSecurity/blob/main/roadmap/2027/months/01-january.md) | 10 | Scanner-risk decision, workflow trust, evidence handling, coverage, and cost assumptions. |
| [February](https://github.com/FenceSecurity/FenceSecurity/blob/main/roadmap/2027/months/02-february.md) | 27 | Storage and policy boundaries, backend recovery, OIDC claims, plan-role permissions, telemetry, optional pilot, drift, and cleanup. |
| [October](https://github.com/FenceSecurity/FenceSecurity/blob/main/roadmap/2027/months/10-october.md) | 15 | Cross-project workflow trust, release inventory, provenance verification, and CI readiness. |
| [December](https://github.com/FenceSecurity/FenceSecurity/blob/main/roadmap/2027/months/12-december.md) | 2 | Reproducible cloud capstone segment and rejection of an unexpected release input. |

## Useful review entry points

- [January 4: refresh the dependency finding](https://github.com/FenceSecurity/FenceSecurity/blob/main/roadmap/2027/months/01-january.md#2027-01-04) before choosing a supported remediation or recording a still-open decision.
- [February 6: rehearse state recovery](https://github.com/FenceSecurity/FenceSecurity/blob/main/roadmap/2027/months/02-february.md#2027-02-06) using disposable data and protected backend boundaries.
- [February 9: exercise OIDC trust failures](https://github.com/FenceSecurity/FenceSecurity/blob/main/roadmap/2027/months/02-february.md#2027-02-09) while preserving the plan-only role.
- [February 20: execute the bounded pilot or offline rehearsal](https://github.com/FenceSecurity/FenceSecurity/blob/main/roadmap/2027/months/02-february.md#2027-02-20), recording the actual execution mode.
- [October 21: verify provenance against an expected identity](https://github.com/FenceSecurity/FenceSecurity/blob/main/roadmap/2027/months/10-october.md#2027-10-21), with rejection cases for substituted inputs.
- [December 13: reject an unexpected release input](https://github.com/FenceSecurity/FenceSecurity/blob/main/roadmap/2027/months/12-december.md#2027-12-13) in the integrated capstone.

The planned November evidence ledger will consume the cloud evidence contract. That work belongs to the future `security-evidence-ledger` project and is not included in this repository's 54-entry count. The core cloud milestone has an offline path; live account access, spending, role assumption, and deployment remain separately evidenced choices.

## Maintain the plan

The editable source is [plan.json](https://github.com/FenceSecurity/FenceSecurity/blob/main/roadmap/2027/plan.json) in the profile repository. Record actual status and evidence in [progress.json](https://github.com/FenceSecurity/FenceSecurity/blob/main/roadmap/2027/progress.json). From that repository's root, run:

```bash
python scripts/roadmap.py validate
python scripts/roadmap.py render
python scripts/roadmap.py render --check
```

Review the generated monthly pages and progress summary before committing. Edit the central records rather than only changing a generated checkbox. Keep this landing page aligned if repository assignments or milestone dates change; project implementation and its operational evidence remain in this repository.
