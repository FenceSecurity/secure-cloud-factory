# Security pipeline and merge controls

The Security scans workflow runs on pull requests, pushes to main, and manual dispatch. Repository-specific tests run in a separate workflow.

| Check | What it checks | Failure behavior |
|---|---|---|
| Gitleaks | Git history and current files using the default secret rules | Nonzero exit on a detected secret |
| Trivy | Dependencies recognized in committed manifests and lockfiles | Nonzero exit for HIGH or CRITICAL findings |
| CodeQL | Python source with the security-extended query suite | Uploads findings to code scanning; findings need a code-scanning merge rule to block merges |
| Project tests | Deterministic lab and policy assertions | Nonzero exit when expected behavior fails |

Checks do not become mandatory merely because YAML files exist. After the first successful runs, configure a GitHub branch ruleset for main that requires pull requests and the actual check names shown on the Actions page. Require review from another maintainer where your team has one; a solo author cannot approve their own pull request. Configure code-scanning merge protection separately if your GitHub plan supports it.

## Supply chain and permissions

Actions are pinned to full commit SHAs. Scanner binaries are pinned to versions and SHA256 digests in .github/security-tools.json, obtained from official GitHub releases. Integrity verification runs before a downloaded binary executes. Keep Dependabot updates enabled and review the scanner manifest when updating its versions.

The default token has read-only contents access. CodeQL receives security-events write only in its own job. Checkouts disable persistent Git credentials. Workflows use pull_request, not pull_request_target, and do not receive AWS or SIEM credentials. Scanner failures are not ignored.

CodeQL runs by default for public repositories. For a private repository with the required security entitlement, set ENABLE_PRIVATE_CODEQL=true as a repository variable. That job is otherwise explicitly skipped; Gitleaks, dependency, and project-test jobs still run.

## Scope of the evidence

A clean scan means the configured checks found no findings in the inspected input at that time. It does not prove the entire application or environment is secure. Trivy depends on supported manifest formats and its current advisory database. Inspect both findings and detected dependency files; a report with no detected dependency input is not a dependency assurance result.

Scanners use network access to download verified tools and current advisory data. Default local demos do not require AWS, Rapid7, Vanta, or an LLM account.

## Sources

Reviewed November 27, 2026:

- [GitHub Actions secure use](https://docs.github.com/en/actions/reference/security/secure-use)
- [Gitleaks releases](https://github.com/gitleaks/gitleaks/releases)
- [Trivy filesystem scanning](https://aquasecurity.github.io/trivy/latest/docs/target/filesystem/)
- [CodeQL advanced setup](https://docs.github.com/en/code-security/code-scanning/creating-an-advanced-setup-for-code-scanning)
- [GitHub repository rulesets](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/about-rulesets)
