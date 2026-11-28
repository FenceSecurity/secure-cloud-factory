# GRC evidence and optional Vanta integration

## Control evidence is a product of the engineering work

This repository provides an internal control catalog, a risk register, security checks, and evidence packaging. Candidate SOC 2 references are planning aids; an auditor/control owner must decide scope, wording, sample periods, and whether a control's design and operation meet the engagement requirements. A green pipeline is not a SOC 2 report or a certification.

The [control catalog](../grc/controls.json) separates **implemented code**, **local verification**, and **deployment-dependent evidence**. The [risk register](../grc/risk-register.md) records the accepted lab tradeoffs and the conditions required for production use. Framework references use AICPA's [Trust Services Criteria](https://www.aicpa-cima.com/resources/download/2017-trust-services-criteria-with-revised-points-of-focus-2022) as a starting point and require revalidation for the actual engagement.

| Internal control | Objective | Candidate SOC 2 reference | Useful evidence |
|---|---|---|---|
| SCF-GRC-01 | Review and validate infrastructure changes | CC8.1 | PR approval, required checks, reviewed plan, commit |
| SCF-GRC-02 | Limit cloud access to authorized identities | CC6.1, CC6.3 | Role policy/trust, access review, denied wrong-subject test |
| SCF-GRC-03 | Protect storage configuration | CC6.1, CC6.6 | Policy report plus actual bucket configuration/access tests |
| SCF-GRC-04 | Monitor relevant cloud actions | CC7.2 | Trail coverage/health, received event, alert test and reviewer |
| SCF-GRC-05 | Track weaknesses and remediation | CC7.1 | Scanner findings, issue/patch, regression test, exception review |
| SCF-GRC-06 | Preserve reliable evidence provenance | CC2.3, CC8.1 | Hash manifest, source commit, observed/synthetic label, reviewer |

## Generate an evidence package

```bash
python scripts/check_plan.py tests/fixtures/secure-plan.json --output reports/policy.json
python scripts/evidence.py create --mode synthetic --input policy=reports/policy.json --output evidence-demo-001
python scripts/evidence.py verify evidence-demo-001
```

For a real verification later, supply sanitized observed report JSON and `--mode observed`. Supply `--revision` with the exact 40-character commit hash if available. The tool refuses raw Terraform plan/state top-level payloads, oversized inputs, symlink inputs, unsafe labels, and overwriting an existing bundle. It also refuses an observed label for a report already marked synthetic.

The tool is not a general secret sanitizer. Review report content before selecting it. Never bundle raw cloud logs, account identifiers, customer data, credentials, or Terraform state for a public portfolio. The manifest is unsigned: it proves consistency relative to the recorded hashes, not authenticity against an attacker who can replace the whole bundle. Store important observed evidence in a controlled system with retention, access review, and version history.

## Connect Vanta only when the prerequisites exist

**GitHub:** Vanta's current guide supports a GitHub organization. A personal repository owned directly by FenceSecurity is useful for the portfolio but does not, by itself, satisfy that connection requirement. If an organization is created later, install Vanta through its official organization flow, grant access only to selected repositories, and review the requested permissions. See [Vanta GitHub integration guide](https://help.vanta.com/en/articles/14845240-github-integration-guide).

**AWS:** use Vanta's connection flow for the correct account or organization. It generates the account identifiers, role relationship, external ID, and product-specific permissions needed for your Vanta tenant. Follow the current [account integration guide](https://help.vanta.com/en/articles/11345630-connecting-vanta-aws-accounts) or [organization guide](https://help.vanta.com/en/articles/11345628-connecting-vanta-to-an-aws-organization). Review the generated IAM before applying. Do not copy a stranger's external ID or invent a Vanta account principal.

The GitHub plan role in this repository is **not a Vanta role**. No Vanta API key, tenant-specific trust policy, Vanta subscription, or upload integration is fabricated here. The integration is a manual operator step requiring the actual licensed tenant and accounts.

## Operating cadence

For each change, record the source commit, automated results, reviewer, and any exception. For each observed control exercise, record who ran it, the lab environment, expected/observed outcome, evidence location, and corrective action. Review cloud access and open exceptions on a defined cadence that fits the operating environment; review after significant changes even if the calendar review is not due.

When Vanta is connected, verify what it actually collected and what each test assesses. Map additional evidence to the control owner and reporting period. Do not assume it tests this custom policy or receives a JSON bundle automatically. Upload or link sanitized evidence through the tenant's supported workflow, then verify the control record and scope in Vanta.

