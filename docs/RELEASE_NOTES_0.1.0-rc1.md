# AegisChain 0.1.0-rc1 — Release Candidate Notes

**Status:** Release-candidate documentation only. No public GitHub Release, version tag, or PyPI publication is included. This is not a production-readiness declaration.

**Exact validated main commit:** `41f4a5cb8edabd09e9ce0d70998bb76a4e9e447c`

- **Security CI:** [run 52454982898](https://github.com/MOKOOLI/aegischain/actions/runs/52454982898) — all 7 jobs passed on this exact main commit.
- **Python distribution validation:** [run 52454982837](https://github.com/MOKOOLI/aegischain/actions/runs/52454982837) — wheel and source distribution built, metadata validated, clean-environment installation and CLI smoke tests passed.
- **Python regression suite:** 429 passed.
- **Foundry:** 19 passed, 0 failed, 0 skipped.
- **Bubblewrap integration:** 5 passed; hosted runner behavior remains fail-closed where user namespaces are denied. This is not positive isolation proof.

## Current implemented scope

- Local Solidity/EVM security fixtures with Foundry regression and fuzz tests.
- Read-only local chain-intelligence core with event provenance, reorg/finality handling, and deterministic signals.
- Local OpenAPI/Swagger configuration analysis, local AppSec configuration checks, CI workflow/secret heuristics, and unified CLI orchestration gated by explicit manifest modules.
- AI/agent tool authorization, action-bound approval policy, RAG retrieval-boundary primitives, and 15 executable deterministic adversarial scenarios.
- Additional agent hardening decision primitives for memory poisoning, inter-agent message verification boundaries, strict tool-output validation, tool/skill supply-chain integrity, and resource budgets.
- Evidence manifests, SHA-256 integrity verification, detached Ed25519 signature support, and trusted signer registry checks.
- Local data profiling, ML evaluation/robustness, graph and temporal graph analysis, and conservative cross-domain correlation.
- Opt-in Bubblewrap execution for built-in specialists, strict worker protocol validation, and fail-closed behavior when isolation prerequisites are unavailable.
- Python CLI wheel and source distribution with clean-environment installation and smoke-test validation.
- CycloneDX 1.7 Python runtime/CI SBOMs; a scoped CycloneDX 1.6 Foundry toolchain/submodule inventory.
- Local cryptographic inventory signals for public-key algorithms/key agreement, protocols, cryptographic libraries/providers, and symmetric/hash/KDF primitives.

## Exact-main validation evidence

- Python regression suite: **429 passed**.
- Foundry: **19 passed, 0 failed, 0 skipped** across 3 suites.
- Bubblewrap integration: **5 passed**. The hosted runner denied user-namespace creation in the specialist execution checks; these tests establish fail-closed behavior, not successful sandbox isolation.
- Repository hygiene: passed; external GitHub Actions references remain pinned to full commit SHAs.
- Slither static analysis: passed; see the retained evidence artifact. Analyzer output is not a formal audit or a list of confirmed vulnerabilities.
- Python SBOM and dependency advisory gate: passed.
- Native OS/Foundry provenance inventory: passed; includes a scoped Foundry CycloneDX inventory and a Trivy scan of the ephemeral CI runner image.
- Release artifact validation: passed for the exact main commit; the wheel and source distribution were installed and smoke-tested in a clean environment.

## Latest exact-main evidence artifacts

- [Validated Python distributions](https://github.com/MOKOOLI/aegischain/actions/runs/52454982837/artifacts/18116692258)
- [Python SBOM and dependency advisory evidence](https://github.com/MOKOOLI/aegischain/actions/runs/52454982898/artifacts/18116807119)
- [Slither evidence](https://github.com/MOKOOLI/aegischain/actions/runs/52454982898/artifacts/18116548874)
- [Native provenance, Foundry inventory, and Trivy evidence](https://github.com/MOKOOLI/aegischain/actions/runs/52454982898/artifacts/18116423034)


- [Validated Python distributions](https://github.com/MOKOOLI/aegischain/actions/runs/52442646194/artifacts/18111552300)
- [Python SBOM and dependency advisory evidence](https://github.com/MOKOOLI/aegischain/actions/runs/52442646251/artifacts/18112665170)
- [Slither evidence](https://github.com/MOKOOLI/aegischain/actions/runs/52442646251/artifacts/18111803093)
- [Native provenance, Foundry inventory, and Trivy evidence](https://github.com/MOKOOLI/aegischain/actions/runs/52442646251/artifacts/18110604406)

These are CI artifacts, not a public GitHub Release or PyPI publication.

## Known limitations and release blockers

- Positive Bubblewrap namespace execution on a supported dedicated Linux host has not yet been demonstrated. Hosted CI confirms fail-closed behavior only. Follow [dedicated runner setup](SELF_HOSTED_BUBBLEWRAP_RUNNER.md).
- Solidity/Foundry/solc vulnerability advisory coverage remains incomplete. The Foundry inventory is scoped and explicitly marked incomplete; it does not resolve every Solidity import or vendored dependency and is not a vulnerability scan.
- The Trivy report covers the ephemeral CI runner image only. Its findings require triage and do not establish the security of a deployment OS.
- No production identity provider, signed approval service, production RAG provider, memory manager, or hosted model integration is bundled.
- Chain intelligence uses local/injected data; provider authenticity and network consensus are not independently established.
- ML, graph, chain, and AI outputs remain advisory. Human review and independent reproduction are mandatory.
- The Tauri desktop UI and Windows/Linux installers are architecture plans, not existing deliverables.
- No wallet custody, private-key/seed-phrase handling, transaction signing, transaction submission, public-chain deployment, or automatic remediation is included.
- No public GitHub Release, version tag, or PyPI publication has been made.

## Before a formal 0.1.0 release

Complete the [release readiness checklist](RELEASE_READINESS.md) against one immutable candidate commit, demonstrate positive Bubblewrap execution, close the Solidity/native advisory and deployment-OS review gates, triage analyzer output, retain exact-commit CI/SBOM evidence, and publish checksums and release notes only after the security review is recorded.
