# Contributing

Keep changes small enough to connect the threat, the implementation, and the evidence. This project accepts only synthetic examples and explicitly scoped security controls.

1. Open a branch and describe the problem and resulting behavior.
2. Add a meaningful regression for a security behavior that changes. Preserve both positive and negative cases.
3. Run the applicable checks in [validation](docs/validation.md).
4. Update the threat model, control catalog, cost discussion, and risk register when the architecture changes.
5. Review workflow/Action permissions and dependencies; pin reviewed versions and keep provider lockfiles.
6. Submit the PR with the test result and any unverified deployment step clearly stated.

Do not commit Terraform state, real plans, credentials, tool binaries, `.terraform/`, virtual environments, or enterprise identifiers. Do not broaden the GitHub plan role to fix an apply error: it is intentionally a planning identity.

The tool dependency manifest is `tools/requirements.in`; its fully resolved hash lock is `tools/requirements.txt`. Regenerate the lock with `uv pip compile tools/requirements.in --generate-hashes --output-file tools/requirements.txt`, review changes, scan the lock, and run the selected Checkov baseline before merging.

