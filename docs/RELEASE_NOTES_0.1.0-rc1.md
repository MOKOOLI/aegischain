# AegisChain 0.1.0-rc1 — Release Candidate Notes

**Status:** Release-candidate documentation only. No GitHub Release or version tag has been published. This is not a production-readiness declaration.

**Latest validated main baseline:** `6abf609ac58e25aab4b7f4ebe8b68ed99b7e6ac3`  
**Security CI:** [run 52436968122](https://github.com/MOKOOLI/aegischain/actions/runs/52436968122) — completed successfully, all 7 jobs passed.

## Included capabilities

- Local Solidity/EVM security fixtures with Foundry regression and fuzz tests.
- Read-only local chain-intelligence core with event provenance, reorg/finality handling, and deterministic signals.
- Local OpenAPI/Swagger configuration analysis and repository/workflow hygiene checks.
- AI/agent tool authorization, action-bound approval policy, and RAG retrieval-boundary primitives.
- Evidence manifests, SHA-256 integrity verification, detached Ed25519 signature support, and trusted signer registry checks.
- Local data profiling, ML evaluation/robustness, graph and temporal graph analysis, and conservative cross-domain correlation.
- Opt-in Bubblewrap execution for built-in specialists, strict worker protocol validation, and fail-closed behavior when isolation prerequisites are unavailable.
- Python CLI wheel and source distribution with clean-environment installation and smoke-test validation.

## Latest main CI evidence

- Python: **364 passed**.
- Foundry: **19 passed, 0 failed, 0 skipped** across 3 suites.
- Bubblewrap integration: **5 passed**. The hosted runner denied namespace creation in the specialist execution checks; these tests establish fail-closed behavior, not positive sandbox isolation.
- Repository hygiene: passed.
- Slither: 14 contracts, 102 detectors, 17 raw results. These are analyzer results, not 17 confirmed vulnerabilities; see the first-pass triage document.
- Native provenance: Ubuntu runner package inventory, kernel/architecture, Foundry/Cast/solc versions, configuration, remappings, and dependency tree retained with checksums.
- Python SBOM: CycloneDX 1.7, 12 runtime components and 64 CI-environment components.
- Python dependency audit: pip-audit 2.10.1 checked 63 dependencies against PyPI; 0 known vulnerabilities were returned at the scan time.

The native package snapshot is not a CycloneDX SBOM and does not scan OS package vulnerabilities. Python audit results do not cover Solidity/Foundry or native OS advisories.

## Known limitations and release blockers

- Positive Bubblewrap namespace execution on a supported dedicated Linux host has not yet been demonstrated. Hosted CI only confirms the fail-closed path.
- Solidity/Foundry and native OS advisory scanning remains incomplete.
- The native OS package inventory is provenance evidence, not an SBOM or vulnerability scan.
- No production identity provider, signed approval service, production RAG provider, or hosted model integration is bundled.
- Chain intelligence uses local/injected data; provider authenticity and network consensus are not independently established.
- ML, graph, chain, and AI outputs remain advisory. Human review and independent reproduction are mandatory.
- The Tauri desktop UI and Windows/Linux installers are architecture plans, not existing deliverables.
- No wallet custody, private-key/seed-phrase handling, transaction signing, transaction submission, public-chain deployment, or automatic remediation is included.
- No GitHub Release or version tag has been published.

## Before a formal 0.1.0 release

Complete the [release readiness checklist](RELEASE_READINESS.md) against one immutable candidate commit, retain exact-commit CI and SBOM evidence, complete the outstanding sandbox and native advisory gates, review all analyzer results, and publish checksums and release notes only after the security review is recorded.
