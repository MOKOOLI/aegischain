# Validation Evidence — 2026-12-29

## Source under test

- Repository: `MOKOOLI/aegischain`
- Branch: `main`
- Commit: `6abf609ac58e25aab4b7f4ebe8b68ed99b7e6ac3`
- Workflow: `security-ci`
- Run: [52436968122](https://github.com/MOKOOLI/aegischain/actions/runs/52436968122)
- Overall conclusion: **success**
- Required jobs: **7/7 successful**

## Job results

| Job | Result | Recorded evidence |
|---|---|---|
| Python finding and policy tests | Success | 364 passed |
| Foundry tests | Success | 3 suites; 19 passed, 0 failed, 0 skipped |
| Bubblewrap adapter integration | Success | 5 passed; hosted runner exercised fail-closed behavior |
| Repository hygiene | Success | whitespace, immutable Actions references, and secret-like-file checks passed |
| Slither static analysis | Success | 14 contracts, 102 detectors, 17 raw results |
| Python SBOM and dependency advisory gate | Success | CycloneDX 1.7; 12 runtime and 64 CI components; pip-audit checked 63 dependencies, 0 known findings |
| Native OS and Foundry provenance inventory | Success | 1,213 installed dpkg package records; Foundry/Cast 1.11.0; solc 0.8.24; no Git submodules or Foundry remappings |

## Retained artifacts

All artifact ZIP digests below were checked against the GitHub artifact metadata; the internal SHA-256 manifests in the downloaded native and Python supply-chain archives were independently verified.

| Artifact | ID | SHA-256 |
|---|---:|---|
| native-provenance-evidence | 18109846818 | `5b6949757678990950b6403a1b651f9e82df3c7c46210a23d65b98d8deaaa5c2` |
| supply-chain-evidence | 18108837910 | `918f76f0391dd03d1bbc04c84c4eb5451d74b5f7bf4d4927e040a79b80e372f7` |
| slither-evidence | 18107864832 | `ab45c90cc8c7adfad28c89a3e5c81eea158b47cfc70f5ea9d214cf72d9b8602c` |

## Sandbox interpretation

The five sandbox integration tests passed. The hosted runner denied namespace creation in the specialist execution checks, so the tests validated expected fail-closed behavior. They do **not** demonstrate a successful Bubblewrap namespace execution. The manual positive-host workflow requires a dedicated runner labelled `aegischain-bwrap`; no such positive-host evidence is claimed yet.

## Slither interpretation

The Slither step runs with `--fail-none`; workflow success means analysis and evidence normalization completed, not that no findings exist. The 17 raw results are not automatically confirmed vulnerabilities. A first-pass source-level disposition is recorded in [Slither triage](SLITHER_TRIAGE_2026-12-29.md); re-review is required when source changes, and any external-target candidate needs independent reproduction.

## Python dependency audit interpretation

The pip-audit 2.10.1 run queried the PyPI advisory service at 2026-12-29 02:57:21–02:57:23 UTC and returned exit code 0 for 63 dependencies. This is a point-in-time result for the audited Python environment, not a statement about Solidity, Foundry, Ubuntu packages, malicious packages, or unknown vulnerabilities.

## Release-artifact validation

PR #50's release-artifact workflow completed successfully on the PR merge ref. It built and smoke-tested the wheel and source distribution and verified the internal checksums. Its provenance identifies synthetic PR merge commit `51846ed63f40c3a465133732fe39546354b5cf5c` (`refs/pull/50/merge`), not the main commit above. The workflow is now configured to run on main pushes so a subsequent main commit receives its own exact-source package artifact.

## Boundary of this evidence

This evidence does not prove:
- positive Bubblewrap isolation on a supported host;
- VM isolation, kernel integrity, or resistance to kernel compromise;
- vulnerability-free Solidity/Foundry or native OS dependencies;
- production readiness of identity, approval, RAG, or model services;
- correctness or exploitability of every analyzer result;
- security of any external system or public blockchain.

## Next evidence required

1. Run the manual positive Bubblewrap workflow on a dedicated supported Linux host and retain the exact-commit evidence.
2. Implement and review Solidity/Foundry and native OS advisory coverage; unavailable advisory sources must be reported as unavailable, never as clean.
3. Build and verify Python distributions from the exact main release-candidate SHA.
4. Complete the remaining release-readiness checklist and security review.
5. Publish a GitHub Release/tag only after all applicable gates pass.
