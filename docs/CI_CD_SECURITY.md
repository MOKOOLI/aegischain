# CI/CD and Secret-Exposure Security

## Implemented local checks

- Detect workflow-wide `permissions: write-all`.
- Flag `pull_request_target` for explicit privilege review.
- Flag checkout steps that persist Git credentials.
- Flag GitHub Actions references not pinned to a full 40-character commit SHA.
- Escalate a detected combination of `pull_request_target` and pull-request-controlled checkout ref.
- Detect selected credential-shaped patterns (AWS access-key identifiers, GitHub token-like values, Slack token-like values, and PEM private-key markers).
- Never include matched secret values or complete source lines in findings.

## Severity and verification

These are static heuristic signals. Results remain unverified and require human review. A detected token-shaped value should be treated as potentially exposed until investigated; a false positive is possible. The scanner does not revoke or rotate credentials.

## Explicit non-capabilities

No workflow execution, GitHub API access, OIDC trust-policy review, YAML semantic evaluation, action behavior analysis, secret-store integration, history rewrite, or automated remediation is performed. YAML anchors, aliases, generated files, and equivalent syntax may evade line-based checks. An empty result is not proof of a secure pipeline or absence of secrets.

## Recommended operational controls

1. Set least-privilege workflow and job permissions.
2. Prefer `pull_request` with read-only permissions for untrusted contributions.
3. Pin actions to reviewed full commit SHAs.
4. Disable persisted checkout credentials unless required by a narrowly scoped step.
5. Use short-lived OIDC credentials with constrained trust conditions where supported.
6. Separate build/test from release and signing jobs; protect environments and require approvals.
7. Generate SBOMs and provenance in a controlled build; verify signatures and attestations before release.
8. Rotate any confirmed exposed credential and investigate its use.
