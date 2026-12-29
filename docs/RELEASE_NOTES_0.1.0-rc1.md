# AegisChain 0.1.0-rc1 — Release Candidate Notes

**Status:** Candidate documentation only; this is not a published release or a production-readiness declaration.  
**Candidate source commit:** `a4cbe464a46f5c1f8b8dac4e723681d38fb8ef85`  
**Validation date:** 2026-12-29

## What is included

- Local Solidity / EVM security fixtures with Foundry regression tests.
- Read-only chain snapshot and event intelligence primitives, including bounded inputs and explicit provider-trust limitations.
- Local AppSec, API, CI workflow, container, SBOM-inventory, and cryptographic-agility analysis foundations.
- AI/agent tool-policy controls, action-bound short-lived approvals, replay resistance, and an adversarial scenario corpus.
- Evidence manifests, digest verification, detached Ed25519 signature support, trusted signer registry controls, and parent-owned execution provenance.
- Local data/ML profiling, model evaluation and robustness, graph and temporal graph analysis, and conservative cross-domain correlation.
- Opt-in Bubblewrap execution for supported built-in specialists, strict worker protocol validation, and fail-closed behavior when isolation prerequisites are unavailable.
- Unified assessment and report interfaces, CLI examples, threat model, operator documentation, and release-readiness checklist.

## Validation snapshot

The candidate commit completed the repository's required GitHub Actions workflow successfully:

- Python test suite: **364 passed**.
- Foundry: **19 passed, 0 failed, 0 skipped** across 3 suites.
- Bubblewrap adapter integration: **5 passed**. The hosted runner denied namespace creation in all four specialist execution checks; those checks verified the expected fail-closed behavior, not a successful isolated execution.
- Repository hygiene: passed, including immutable action-reference and secret-like-file checks.
- Slither: analyzed **14 contracts with 102 detectors** and reported **17 result(s)**. These are analyzer results, not 17 confirmed vulnerabilities; all 17 have a documented first-pass source-level disposition, and any external-target candidate still requires independent verification. The CI artifact is retained as `slither-evidence` (artifact ID `18107450382`).

Full workflow evidence: [GitHub Actions run 52430775908](https://github.com/MOKOOLI/aegischain/actions/runs/52430775908).

## Known limitations and release blockers

- A successful Bubblewrap execution on a separately supported Linux host has not yet been independently demonstrated in the retained release evidence. The latest hosted CI runner denied namespace creation, and the integration tests confirmed fail-closed behavior only. CI integration passing does not establish a VM or kernel-integrity guarantee.
- In-process adapters remain trusted code and are not isolated by the orchestrator.
- A source-level first-pass triage of all 17 raw results is recorded in [Slither triage](SLITHER_TRIAGE_2026-12-29.md). This is not a formal audit or independent exploitability verification.
- No production identity provider, production approval service, production RAG provider, or hosted model integration is bundled.
- Chain intelligence uses injected/local sources; provider authenticity and network consensus are not independently established.
- ML, graph, and AI outputs are advisory signals. Human review and independent reproduction remain mandatory.
- No wallet custody, private-key or seed-phrase handling, transaction signing, transaction submission, public-chain deployment, or automatic remediation is included.
- A reviewed SBOM, dependency-advisory review, and release-artifact checksums still need to be generated and retained for a formal release.
- No GitHub Release or version tag has been published.

## Intended audience

Security engineers, smart-contract developers, AI/agent security researchers, and data/ML practitioners evaluating an early-stage local research workbench. This candidate should not be represented as a comprehensive scanner, a production security boundary, or a guarantee that a target is secure.

## Before a formal 0.1.0 release

Complete every applicable item in [Release Readiness](RELEASE_READINESS.md), record the evidence against one immutable release commit, review Slither findings, and obtain a successful supported-host isolation demonstration.
