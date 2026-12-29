# AegisChain 0.1.0-rc1 — Release Candidate Notes

**Status:** Release-candidate documentation only. No GitHub Release or version tag has been published. This is not a production-readiness declaration.

**Latest validated main commit:** `6654ec45f383e7c59631b54f7b9a7e51ffccf7aa`

- **Security CI:** [run 52439928273](https://github.com/MOKOOLI/aegischain/actions/runs/52439928273) — all 7 jobs passed on the exact main commit.
- **Python distribution validation:** [run 52439928454](https://github.com/MOKOOLI/aegischain/actions/runs/52439928454) — wheel and source distribution built, metadata checked, clean-environment installation and CLI smoke tests passed.

## Included capabilities

- Local Solidity/EVM security fixtures with Foundry regression and fuzz tests.
- Read-only local chain-intelligence core with event provenance, reorg/finality handling, and deterministic signals.
- Local OpenAPI/Swagger configuration analysis and repository/workflow hygiene checks.
- AI/agent tool authorization, action-bound approval policy, and RAG retrieval-boundary primitives.
- Evidence manifests, SHA-256 integrity verification, detached Ed25519 signature support, and trusted signer registry checks.
- Local data profiling, ML evaluation/robustness, graph and temporal graph analysis, and conservative cross-domain correlation.
- Opt-in Bubblewrap execution for built-in specialists, strict worker protocol validation, and fail-closed behavior when isolation prerequisites are unavailable.
- Python CLI wheel and source distribution with clean-environment installation and smoke-test validation.
- CycloneDX 1.7 Python runtime/CI SBOMs and a scoped CycloneDX 1.6 Foundry toolchain/submodule inventory.

## Latest exact-main validation evidence

- Python: **368 passed**.
- Foundry: **19 passed, 0 failed, 0 skipped** across 3 suites.
- Bubblewrap integration: **5 passed**. All four specialist execution checks followed the expected fail-closed path because the hosted runner denied user-namespace creation; the doctor reported isolation unavailable. This is not positive sandbox proof.
- Repository hygiene: passed; external GitHub Actions references remain pinned to full commit SHAs.
- Slither: 14 contracts, 102 detectors, 17 raw results. These are analyzer results, not 17 confirmed vulnerabilities.
- Python SBOM: CycloneDX 1.7, 12 runtime components and 64 CI-environment components.
- Python dependency audit: pip-audit 2.10.1 checked 63 dependencies against PyPI; **0 known vulnerabilities** were returned at scan time.
- Foundry inventory: CycloneDX 1.6 records Foundry Forge 1.11.0, Cast 1.11.0, solc 0.8.24, and a digest for 15 Solidity source units. No Git submodules are declared at this commit. Its composition is intentionally **incomplete**: it does not resolve all Solidity imports or vendored dependencies and is not a vulnerability scan.
- Native runner scan: pinned Trivy 0.77.0 scanned the ephemeral Ubuntu GitHub Actions runner root filesystem for OS-package findings. The report contains 37,519 raw matches, 4,735 unique vulnerability IDs, 894 unique Critical/High IDs, and 414 affected package names. These are runner-image matches, not confirmed AegisChain application vulnerabilities; they require triage and do not establish the security of any deployment OS.

## Exact-main evidence artifacts

- [Validated Python distributions](https://github.com/MOKOOLI/aegischain/actions/runs/52439928454/artifacts/18111271200)
- [Native provenance, Foundry CycloneDX, and Trivy evidence](https://github.com/MOKOOLI/aegischain/actions/runs/52439928273/artifacts/18111115771)
- [Python SBOM and PyPI audit evidence](https://github.com/MOKOOLI/aegischain/actions/runs/52439928273/artifacts/18109643853)
- [Slither evidence](https://github.com/MOKOOLI/aegischain/actions/runs/52439928273/artifacts/18111211564)

The distribution archive and native/SBOM artifacts were downloaded and their internal SHA-256 manifests independently verified. These are CI artifacts, not a public GitHub Release or PyPI publication.

## Known limitations and release blockers

- Positive Bubblewrap namespace execution on a supported dedicated Linux host has not yet been demonstrated. Hosted CI confirms fail-closed behavior only. See [dedicated runner setup](SELF_HOSTED_BUBBLEWRAP_RUNNER.md).
- Solidity/Foundry/solc vulnerability advisory coverage is incomplete. The Foundry inventory is scoped and explicitly marked incomplete.
- The Trivy scan covers the ephemeral CI runner image only. Findings need triage, and supported deployment OS targets still need separate scanning.
- No production identity provider, signed approval service, production RAG provider, or hosted model integration is bundled.
- Chain intelligence uses local/injected data; provider authenticity and network consensus are not independently established.
- ML, graph, chain, and AI outputs remain advisory. Human review and independent reproduction are mandatory.
- The Tauri desktop UI and Windows/Linux installers are architecture plans, not existing deliverables.
- No wallet custody, private-key/seed-phrase handling, transaction signing, transaction submission, public-chain deployment, or automatic remediation is included.
- No GitHub Release or version tag has been published.

## Before a formal 0.1.0 release

Complete the [release readiness checklist](RELEASE_READINESS.md) against one immutable candidate commit, retain exact-commit CI and SBOM evidence, complete the outstanding sandbox and native advisory gates, review all analyzer results, and publish checksums and release notes only after the security review is recorded.
