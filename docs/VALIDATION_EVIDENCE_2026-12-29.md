# Validation Evidence — 2026-12-29 (exact main snapshot)

## Source under test

- Repository: `MOKOOLI/aegischain`
- Branch: `main`
- Commit: `41f4a5cb8edabd09e9ce0d70998bb76a4e9e447c`
- Security CI: [run 52454982898](https://github.com/MOKOOLI/aegischain/actions/runs/52454982898) — **7/7 jobs successful**.
- Python distribution validation: [run 52454982837](https://github.com/MOKOOLI/aegischain/actions/runs/52454982837) — successful on the same exact commit.
- This record supersedes earlier snapshots in this file; it does not imply a public release.

## Exact-commit job results

| Job | Result | Evidence |
|---|---|---|
| Python finding and policy tests | Success | **429 passed** in 3.26 seconds |
| Foundry tests | Success | **19 passed, 0 failed, 0 skipped** across 3 suites; `forge fmt --check` passed |
| Repository hygiene | Success | whitespace, immutable Actions references, and secret-like-file checks passed |
| Slither static analysis | Success | 14 contracts, 102 detectors, 17 raw results; this is analysis completion, not a clean scan |
| Python SBOM and dependency advisory gate | Success | CycloneDX runtime and CI SBOMs generated; pip-audit 2.10.1 reported **No known vulnerabilities found** (exit 0) |
| Native OS and Foundry provenance inventory | Success | 1,212 dpkg package records; Foundry CycloneDX 1.6 generated and explicitly incomplete; Trivy runner-rootfs scan retained |
| Bubblewrap adapter integration | Success | 5 tests passed; hosted runner denied namespace creation and the tests confirmed fail-closed behavior only |
| Build and smoke-test Python distributions | Success | wheel and sdist built, metadata validated, clean-environment install and CLI smoke test passed |

## Dependency remediation evidence

The optional signatures extra resolved `cryptography 51.0.1` in the runtime environment. The current pip-audit run reported no known vulnerabilities for its audited Python environment. The checksummed supply-chain artifact includes both CycloneDX SBOMs, pip-audit JSON/metadata/exit code, and build provenance.

## Retained exact-commit artifacts

| Evidence | Artifact | Link |
|---|---:|---|
| Native OS, Foundry, Solidity import inventory and Trivy report | `18116423034` | [Download artifact](https://github.com/MOKOOLI/aegischain/actions/runs/52454982898/artifacts/18116423034) |
| Python SBOM and pip-audit evidence | `18116807119` | [Download artifact](https://github.com/MOKOOLI/aegischain/actions/runs/52454982898/artifacts/18116807119) |
| Slither raw and normalized evidence | `18116548874` | [Download artifact](https://github.com/MOKOOLI/aegischain/actions/runs/52454982898/artifacts/18116548874) |
| Python wheel, source distribution and build provenance | `18116692258` | [Download artifact](https://github.com/MOKOOLI/aegischain/actions/runs/52454982837/artifacts/18116692258) |

The internal evidence manifests were generated and validated in CI. The native artifact contains 13 manifest-verified evidence files plus the checksum manifest; the supply-chain artifact contains 6 manifest-verified evidence files plus its checksum manifest; the distribution artifact contains the wheel, source distribution, provenance and checksum manifest.

## Trivy interpretation

The Trivy report scans the ephemeral Ubuntu GitHub Actions runner root filesystem for OS-package vulnerabilities. The recorded summary contains 37,519 vulnerability records, 4,735 unique vulnerability identifiers, 414 affected package names and 1,212 package records. This is a broad CI-image inventory, not a finding count for AegisChain, not a deployment-OS scan, and not a claim that the application contains those vulnerabilities. Results require target-specific triage before operational conclusions.

## Solidity import inventory boundary

The source-level inventory hashes Solidity files in configured Foundry roots and parses import references. In the current repository snapshot it reports 15 source files and 12 locally resolved import references, with no unresolved local imports. It is not a complete package SBOM, does not resolve vendored libraries or package versions, and does not query Solidity/Foundry advisory databases. The Foundry CycloneDX composition remains explicitly incomplete and the Solidity inventory records `advisory_status: not_scanned`.

## Sandbox interpretation

Hosted CI successfully exercised the fail-closed path because the runner denied user-namespace creation. It did **not** demonstrate successful Bubblewrap namespace isolation. Positive isolation evidence still requires the manual `sandbox-host-validation` workflow on a dedicated, disposable Linux runner labelled `aegischain-bwrap`, with the exact source SHA and checksummed evidence retained.

## Release boundary

This exact-main CI result validates Python tests, Foundry tests, static-analysis execution, evidence generation, the audited Python environment and Python distribution packaging. It does not establish production readiness, a complete Solidity/native dependency advisory assessment, positive sandbox isolation, supported deployment-OS security, a desktop installer, or a public release. No GitHub Release, version tag or PyPI publication is claimed.

## Remaining release evidence

1. Demonstrate positive Bubblewrap execution on a dedicated supported Linux runner.
2. Resolve Solidity imports and vendored dependency identities/versions; add ecosystem-appropriate advisory coverage.
3. Triage the CI runner Trivy report separately from supported deployment OS targets.
4. Complete the Tauri desktop shell, installers, signing and clean-machine validation.
5. Complete the release checklist and independent security review before creating a public release/tag.
