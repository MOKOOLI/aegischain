# AegisChain

**Unified AI, Cybersecurity, Data & Quantum Intelligence Platform**

*Detect. Verify. Explain. Secure.*

AegisChain is an open-source, evidence-first security engineering platform. Its initial focus is reproducible smart-contract security analysis in isolated local environments. The architecture connects Web3 threat intelligence, AI/LLM and agent security, machine learning, data science, application/cloud security, and post-quantum cryptographic agility.

> **Current status:** Foundation / early development. Features are implemented only when code, tests, and reproducible evidence exist. No production-readiness claim is made.

## Security domains

| Domain | Planned capabilities | Status |
|---|---|---|
| Smart contract security | Solidity analysis, local exploit fixtures, remediation regression tests | Local EVM lab and Foundry tests |
| Blockchain intelligence | Read-only event ingestion, header continuity, reorg signals, confirmation-depth audit | Local injected-source and snapshot checks; provider trust and consensus remain unverified |
| DeFi and cross-chain | Oracle assumptions, proxy/storage risks, signature replay fixtures | Local EVM fixtures; no live bridge or public-chain deployment |
| AI and LLM security | Tool authorization, approval policy, retrieval and prompt-injection test foundations | Initial policy and corpus primitives; no production LLM integration |
| Application and cloud security | API configuration, container posture, CI/CD and SBOM inventory | CLI-orchestrated local API/configuration and CI/secret heuristics; no DAST or cloud API scanning |
| Cryptographic agility | Source-level algorithm inventory and post-quantum migration readiness | CLI-orchestrated local lexical inventory; no runtime cryptographic verification |
| Data science and ML | Dataset profiling, drift, Isolation Forest, classifier evaluation, paired score robustness | Local profiling and model-evaluation adapters; all three ML specialists support opt-in Bubblewrap execution |
| Graph intelligence | PageRank, connectivity, structural anomaly scoring, UTC temporal bursts | Local static and temporal edge-list adapters; opt-in Bubblewrap execution |
| Cross-domain correlation | Shared-source hypotheses across security domains, commit-aware grouping | Deterministic, low-confidence correlation hints; no severity escalation |

## Engineering principles

- **Evidence before severity:** every finding should include location, tool/version, reproducible steps, and validation status.
- **Human-reviewed AI:** AI-generated hypotheses are never automatically treated as confirmed vulnerabilities.
- **Safe by default:** local-only vulnerable fixtures; no unauthorized scanning, exploitation, or transaction submission.
- **Reproducibility:** record commit SHA, tool versions, test command, and artifacts.
- **No secrets:** never commit private keys, seed phrases, tokens, credentials, or production data.
- **Modular architecture:** domain-specific analyzers share a common finding and evidence model.
- **Privacy-aware analytics:** local datasets are bounded and read-only; raw cell values are never copied into findings.
- **Model humility:** ML scores are unverified signals, not proof of fraud, compromise, or causation.

## Read-only chain intelligence core

The initial chain-intelligence core accepts normalized block/event batches through an injected read-only provider contract. It enforces explicit chain and contract allowlists, bounded block ranges, event provenance, duplicate protection, known-parent reorg rollback, configurable finality depth, stale-observation flags, and deterministic event-linked risk signals. No RPC provider is bundled yet; no wallet, signing, or transaction-submission capability exists. See [Chain Intelligence](docs/CHAIN_INTELLIGENCE.md).

## AI and agent security corpus

A deterministic, no-paid-API adversarial corpus now has 15 executable scenarios covering tool allowlisting, action-bound approvals, RAG boundaries, memory-poisoning controls, inter-agent message verification boundaries, strict tool-output validation, tool/skill integrity, and resource budgets. The additional hardening module exposes decision primitives only; no production identity provider, signature service, memory store, component installer, or runtime enforcement service is bundled. See [AI and Agent Security](docs/AI_AGENT_SECURITY.md) and [the scenario corpus](examples/ai-agent-security-corpus.json).

## Initial smart-contract lab

The repository currently includes:
- A deliberately vulnerable vault fixture for local testing only.
- A corrected vault using checks-effects-interactions.
- A Foundry regression test demonstrating the reentrancy failure and secure behavior.
- CI that runs the tests and repository hygiene checks.

**Never deploy the vulnerable fixture to a public or production network.**

## Productization and release evidence

- [Local desktop architecture](docs/LOCAL_DESKTOP_ARCHITECTURE.md) — proposed Tauri shell and Python sidecar, local IPC, data boundaries, and installer exit criteria. This is a design, not an existing desktop installer.
- [SBOM and dependency release gate](docs/SBOM_RELEASE_GATE.md) — Python CycloneDX inventories and PyPI advisory scanning are complemented by a checksummed Ubuntu/Foundry native provenance snapshot. The native snapshot is not an SBOM or vulnerability scan; Solidity/native advisory coverage remains open.
- [Native provenance and positive sandbox validation](docs/NATIVE_SANDBOX_VALIDATION.md) — host inventory evidence and the dedicated-runner workflow required to prove successful Bubblewrap isolation.
- [Dependency advisory triage](docs/DEPENDENCY_ADVISORY_TRIAGE_2026-12-29.md) — records the initial cryptography advisories and the exact-main remediation verification. [Latest validation evidence](docs/VALIDATION_EVIDENCE_2026-12-29.md) records the current CI snapshot and retained artifacts.

## Repository layout

```text
contracts/          # vulnerable and corrected local Solidity fixtures
src/aegischain/     # Python finding, policy, evidence, adapter and CLI modules
python_tests/       # Python unit, policy and integration tests
test/               # Foundry Solidity tests
docs/               # architecture, threat model, operator and release guides
examples/           # synthetic local-only assessment manifests and data
.github/workflows/  # pinned, least-privilege CI workflows
```

A Python finding model, Slither JSON normalizer, SARIF exporter, and fail-closed agent tool-policy primitive are included. Imported analyzer findings remain **unverified** until independently reproduced. Additional analyzers and services will be introduced only when their interfaces, threat models, and tests are ready.

## Quick start

Requirements: Foundry (Forge/Anvil) and Git.

```bash
git clone https://github.com/MOKOOLI/aegischain.git
cd aegischain
forge install
forge test -vvv
```

Python finding normalizer (Python 3.11+):

```bash
python -m pip install -e ".[dev]"
# Optional Ed25519 evidence signing and verification
python -m pip install -e ".[signatures]"
python -m pytest
python -m aegischain.slither_json path/to/slither.json

# Run the enabled local API, CI/secret, and cryptographic inventory specialists
# (edit the explicit manifest modules and target paths before using on another workspace)
aegis run-assessment --manifest examples/local-static-security-assessment.json --workspace-root . --output-dir build/aegis-report

# Check that this host can enforce the Bubblewrap isolation boundary
aegis sandbox-doctor --sandbox-python /absolute/path/to/python --sandbox-runtime-root /absolute/path/to/python/runtime

# Run all four built-in specialists through Bubblewrap in one batch:
aegis run-assessment --manifest assessment.json --workspace-root . --output-dir build/aegis-report \\
  --sandbox-all --sandbox-python /absolute/path/to/python \\
  --sandbox-package-root /absolute/path/to/site-packages \\
  --sandbox-runtime-root /absolute/path/to/python/runtime \\
  --sandbox-runtime-root /usr

# Validate an explicitly authorized, local-only assessment manifest
aegis validate-manifest --manifest examples/local-assessment.json

# Run the available local data/ML adapter and write one unified report
aegis run-assessment --manifest examples/local-data-assessment.json --workspace-root . --output-dir build/data-report

# Run local graph analytics over the synthetic edge-list example
aegis run-assessment --manifest examples/local-graph-assessment.json --workspace-root . --output-dir build/graph-report

# Run temporal graph activity analysis
aegis run-assessment --manifest examples/local-temporal-graph-assessment.json --workspace-root . --output-dir build/temporal-graph-report

# Render one report from normalized findings (no scanners are launched)
aegis render-report --manifest examples/local-assessment.json --findings findings.json --output-dir build/aegis-report
aegis verify-evidence --manifest build/aegis-report/evidence-manifest.json --workspace-root .
# Optional: sign and verify the manifest using an independently trusted Ed25519 key
# aegis sign-evidence --manifest build/aegis-report/evidence-manifest.json --private-key /secure/private.pem --signature-output build/aegis-report/evidence-signature.json --workspace-root .
# aegis verify-evidence-signature --manifest build/aegis-report/evidence-manifest.json --signature build/aegis-report/evidence-signature.json --public-key /trusted/public.pem --workspace-root .
# aegis verify-evidence-trusted --manifest build/aegis-report/evidence-manifest.json --signature build/aegis-report/evidence-signature.json --public-key /trusted/public.pem --trusted-keys /trusted/evidence-keys.json --minimum-registry-version 7 --workspace-root .

# Audit a synthetic local block-header snapshot (no RPC or network access)
aegis audit-chain-snapshot --input examples/local-chain-snapshot.json
```

AegisChain is designed around one coordinated assessment and one evidence-linked report across EVM/blockchain, AI/agents, AppSec/API, cloud/container, supply chain, cryptography, data science/ML, data governance, and operational resilience. See [Data Intelligence](docs/DATA_INTELLIGENCE.md), [Graph Intelligence](docs/GRAPH_INTELLIGENCE.md), [Model Evaluation](docs/MODEL_EVALUATION.md), [Model Card Template](docs/MODEL_CARD_TEMPLATE.md), and [Career Portfolio Guide](docs/CAREER_PORTFOLIO.md) for the analytics engines and portfolio walkthrough. See [the Unified Assessment Model](docs/UNIFIED_ASSESSMENT_MODEL.md), [architecture](docs/ARCHITECTURE.md), [threat model](docs/THREAT_MODEL.md), [evidence provenance and linked integrity verification](docs/EVIDENCE_PROVENANCE.md), [detached Ed25519 evidence signatures and trusted signer registry](docs/EVIDENCE_SIGNATURES.md), [trusted signer registry and revocation policy](docs/EVIDENCE_TRUST_REGISTRY.md), [cross-domain correlation](docs/CROSS_DOMAIN_CORRELATION.md), [local chain integrity audit](docs/CHAIN_INTEGRITY.md), [chain audit validation](docs/CHAIN_INTEGRITY_VALIDATION.md), [sandboxed model robustness](docs/SANDBOXED_MODEL_ROBUSTNESS.md), [sandboxed model evaluation](docs/SANDBOXED_MODEL_EVALUATION.md), [sandboxed data and graph intelligence](docs/SANDBOXED_DATA_GRAPH_INTELLIGENCE.md), [sandbox host preflight](docs/SANDBOX_PREFLIGHT.md), [strict adapter sandbox and worker protocol](docs/ADAPTER_SANDBOX.md), [execution provenance and isolation ledger](docs/EXECUTION_PROVENANCE.md), [AI/agent security](docs/AI_AGENT_SECURITY.md), and [security policy](SECURITY.md), and [first-pass Slither triage](docs/SLITHER_TRIAGE_2026-12-29.md).

## Responsible use

Use the lab only on systems and contracts you own or are explicitly authorized to assess. Read [SECURITY.md](SECURITY.md) before reporting a vulnerability.

## Roadmap

See [docs/ROADMAP.md](docs/ROADMAP.md). Roadmap items are intentions, not claims of existing functionality. For the current candidate, see the [0.1.0-rc1 release notes](docs/RELEASE_NOTES_0.1.0-rc1.md) and [recorded CI validation evidence](docs/VALIDATION_EVIDENCE_2026-12-29.md). Before tagging or publishing a release, follow the evidence-based [release readiness checklist](docs/RELEASE_READINESS.md).

## License

Apache-2.0. See [LICENSE](LICENSE).
