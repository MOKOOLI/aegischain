# AegisChain

**AI-Native Cybersecurity & Blockchain Intelligence Platform**

*Detect. Verify. Explain. Secure.*

AegisChain is an open-source, evidence-first security engineering platform. Its initial focus is reproducible smart-contract security analysis in isolated local environments. The architecture is designed to grow into Web3 threat intelligence, AI/LLM security, application and cloud security, and cryptographic agility.

> **Current status:** Foundation / early development. Features are implemented only when code, tests, and reproducible evidence exist. No production-readiness claim is made.

## Security domains

| Domain | Planned capabilities | Status |
|---|---|---|
| Smart contract security | Solidity analysis, exploit reproduction, remediation regression tests | Initial lab |
| Blockchain intelligence | Read-only event ledger, reorg/finality handling, allowlisted contracts, deterministic privileged-change signals | Local core; RPC provider planned |
| DeFi and cross-chain | Oracle assumptions, bridge message validation, replay and validator risks | Planned |
| AI and LLM security | Action-bound tool approval, RAG tenant/freshness gates, mapped adversarial corpus | Local deterministic controls; broader agent controls planned |
| Application and cloud security | API, container, Kubernetes, CI/CD and supply-chain checks | Planned |
| Cryptographic agility | Algorithm inventory and post-quantum migration readiness | Research/planned |

## Engineering principles

- **Evidence before severity:** every finding should include location, tool/version, reproducible steps, and validation status.
- **Human-reviewed AI:** AI-generated hypotheses are never automatically treated as confirmed vulnerabilities.
- **Safe by default:** local-only vulnerable fixtures; no unauthorized scanning, exploitation, or transaction submission.
- **Reproducibility:** record commit SHA, tool versions, test command, and artifacts.
- **No secrets:** never commit private keys, seed phrases, tokens, credentials, or production data.
- **Modular architecture:** domain-specific analyzers share a common finding and evidence model.

## Read-only chain intelligence core

The initial chain-intelligence core accepts normalized block/event batches through an injected read-only provider contract. It enforces explicit chain and contract allowlists, bounded block ranges, event provenance, duplicate protection, known-parent reorg rollback, configurable finality depth, stale-observation flags, and deterministic event-linked risk signals. No RPC provider is bundled yet; no wallet, signing, or transaction-submission capability exists. See [Chain Intelligence](docs/CHAIN_INTELLIGENCE.md).

## AI and agent security corpus

A deterministic, no-paid-API adversarial corpus now covers tool allowlisting, action-bound destructive approvals, approval replay resistance, and RAG tenant/source/freshness/citation gates. Scenario status distinguishes executable tests from planned coverage. No model is trusted to authorize its own tools, and no production identity provider, cryptographic approval service, or sandbox is bundled. See [AI and Agent Security](docs/AI_AGENT_SECURITY.md) and [the scenario corpus](examples/ai-agent-security-corpus.json).

## Initial smart-contract lab

The first milestone will include:
- A deliberately vulnerable vault fixture for local testing only.
- A corrected vault using checks-effects-interactions.
- A Foundry regression test demonstrating the reentrancy failure and secure behavior.
- CI that runs the tests and repository hygiene checks.

**Never deploy the vulnerable fixture to a public or production network.**

## Repository layout

```text
contracts/
  vulnerable/
  secure/
test/
docs/
.github/workflows/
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
python -m pytest
python -m aegischain.slither_json path/to/slither.json

# Validate an explicitly authorized, local-only assessment manifest
aegis validate-manifest --manifest examples/local-assessment.json

# Render one report from normalized findings (no scanners are launched)
aegis render-report --manifest examples/local-assessment.json --findings findings.json --output-dir build/aegis-report
```

AegisChain is designed around one coordinated assessment and one evidence-linked report across EVM/blockchain, AI/agents, AppSec/API, cloud/container, supply chain, cryptography, data governance, and operational resilience. See [the Unified Assessment Model](docs/UNIFIED_ASSESSMENT_MODEL.md), [architecture](docs/ARCHITECTURE.md), [threat model](docs/THREAT_MODEL.md), [AI/agent security](docs/AI_AGENT_SECURITY.md), and [security policy](SECURITY.md).

## Responsible use

Use the lab only on systems and contracts you own or are explicitly authorized to assess. Read [SECURITY.md](SECURITY.md) before reporting a vulnerability.

## Roadmap

See [docs/ROADMAP.md](docs/ROADMAP.md). Roadmap items are intentions, not claims of existing functionality.

## License

Apache-2.0. See [LICENSE](LICENSE).
