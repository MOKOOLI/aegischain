# Native provenance and positive sandbox validation

## Automated native provenance snapshot

The downloaded `native-provenance-evidence` artifact can be checked locally with `python scripts/validate_evidence_bundle.py ./native-provenance`. The verifier rejects missing, altered, duplicate, unlisted, traversal, and symlink entries; it does not authenticate the artifact publisher or prove the underlying scan is complete.

The `Native OS and Foundry provenance inventory` job in `.github/workflows/security-ci.yml` records, for the exact CI commit:

- Ubuntu image identity and OS release metadata.
- Kernel, runner architecture, and installed dpkg package names, versions, and architectures.
- Foundry, Cast, and configured Solidity compiler versions.
- Foundry configuration, remappings, dependency tree, recursive Git submodule revisions, and a scoped CycloneDX 1.6 inventory for the Foundry toolchain and exact submodule commits. A separate `vendored-dependencies.cdx.json` hashes the configured Foundry library roots and resolves exact package identities from supported workspace-root or nested `package-lock.json`, `npm-shrinkwrap.json`, `Cargo.lock`, and `foundry.lock` files. A separate `solidity-import-inventory.json` hashes every Solidity source file in the configured Foundry roots and records parsed imports, local/remapped resolution, and unresolved external references.
- Trivy version, OS-only rootfs report, summary counts by severity, report digest, and SHA-256 checksums for every retained file.

The dpkg snapshot is a host package inventory, **not** a CycloneDX SBOM. The separate `foundry-dependencies.cdx.json` inventory records Foundry Forge/Cast/solc versions and exact Git submodule revisions. The current repository has no declared Git submodules; the inventory also hashes the `forge tree` Solidity source-unit list. Its CycloneDX composition is deliberately marked `incomplete`: it does not resolve imported package identities/versions, discover vendored libraries that are not submodules, or scan for vulnerabilities. The separate Solidity import inventory now hashes every source file in the configured Foundry roots and parses import references; it complements, but does not complete, the package SBOM. A pinned Trivy rootfs scan now records OS-package vulnerability results for the ephemeral Ubuntu CI runner in the same checksummed artifact. The scan is informational: findings require triage and do not automatically fail the workflow. It covers the GitHub-hosted CI image only, not AegisChain's runtime or a user's deployment OS. GitHub manages the hosted runner image; these results are an observation of that runner snapshot, not a claim that the application itself contains those CVEs. The scan does not cover Solidity/Foundry dependencies or prove those ecosystems clean. The vendored dependency inventory is bounded to the configured Foundry library roots and supported lockfile formats; declaration-only manifests do not establish exact versions, unsupported lockfiles remain explicit, and its composition is intentionally incomplete. The Solidity import inventory is source/reference evidence only: it does not resolve package versions or query advisory databases, and explicitly records `advisory_status: not_scanned`. The vendored CycloneDX also records `advisory-status: not_scanned`; no Solidity/Foundry advisory scan is claimed. Unresolved external imports are not considered clean. The Python CycloneDX SBOM and PyPI advisory gate remain separate.

## Positive Bubblewrap proof

For operator-managed runner preparation, isolation boundaries, registration, and manual workflow execution, follow [Dedicated Bubblewrap runner setup](SELF_HOSTED_BUBBLEWRAP_RUNNER.md).

A green hosted GitHub Actions integration job can represent the expected fail-closed behavior when the hosted runner denies user namespaces. It does not prove successful namespace isolation.

The manual `sandbox-host-validation` workflow is deliberately restricted to an operator-managed runner carrying all labels:

```text
self-hosted, linux, x64, aegischain-bwrap
```

Before registering that runner:

1. Use a dedicated, disposable Linux VM or host with user namespaces enabled and Bubblewrap installed.
2. Do not use a workstation containing credentials, production datasets, wallets, SSH agents, or other sensitive state.
3. Restrict runner access to trusted maintainers; never route pull-request code or unreviewed branches to it.
4. Prefer an ephemeral runner that is destroyed after one job. Keep its runner service and host patched.
5. Confirm the kernel and user-namespace configuration permits unprivileged Bubblewrap execution.

The workflow checks out `main` only, runs `aegis sandbox-doctor`, and **requires** the doctor to report `available`, network isolation, and a read-only workspace before it runs the specialist integration suite. It preserves host capability context, doctor output, test logs, and SHA-256 checksums.

A successful run is evidence for the recorded host and commit only. It is not a VM, kernel-integrity, or hostile-code escape guarantee. Do not weaken the fail-closed behavior to make an unsupported runner pass.

## Operator invocation

After a dedicated runner with the labels above is online, run the `sandbox-host-validation` workflow manually from the Actions tab. The workflow has no user-supplied shell inputs and does not scan third-party systems or connect to public chains.
