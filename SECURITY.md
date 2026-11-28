# Security policy

This repository is an educational security-engineering lab using synthetic data. Test only systems you own or have explicit authorization to assess. Never place real credentials, employer data, actual decoy locations, live state, or customer records in issues or pull requests.

For a vulnerability in this code, use GitHub's private vulnerability reporting if enabled for this repository. If that option is unavailable, open an issue that requests a private reporting channel without including exploit details or sensitive data. The maintainer will arrange an appropriate channel; no unverified private reporting address is published here.

Include affected files/commit, expected versus observed behavior, a synthetic reproduction, and the security impact. Changes to IAM, workflows, policy checks, evidence provenance, or resource scope should include relevant negative regression tests and threat-model updates.

Terraform state and plan JSON are sensitive. Ignoring them in Git is not an access control. Use encrypted storage and a private versioned backend, and review any evidence before publishing. If a real credential is exposed, revoke/rotate it at the provider and investigate use; deleting the file or rewriting Git history does not invalidate the credential.

