# AegisChain — Career Portfolio Guide

## Project positioning

**AegisChain is a local-first, evidence-driven security intelligence workbench connecting cybersecurity, blockchain analysis, machine learning, data science, and post-quantum cryptographic readiness.**

The project is intended to demonstrate engineering judgment: safe scope handling, deterministic analysis, normalized evidence, reproducible tests, explicit coverage gaps, and careful interpretation of automated findings.

It is an early-stage portfolio project, not a production security product, penetration-test certification, or proof of professional experience in every listed domain.

## Roles this project can support

| Role family | Relevant project evidence |
|---|---|
| Security Data Analyst / Engineer | CSV profiling, anomaly scoring, PSI drift signals, privacy-aware findings |
| Application Security Engineer | API configuration analysis, Docker/Kubernetes posture checks, CI/CD security rules |
| AI / LLM Security Research Assistant | Agent authorization policy, tool approval boundaries, retrieval-security foundations |
| Blockchain Security Research Assistant | Foundry fixtures for reentrancy, access control, proxies, signature replay, and event monitoring |
| ML Security / Applied ML Engineer | Isolation Forest, robust MAD baseline, drift monitoring, deterministic evaluation fixtures, precision/recall/F1, balanced accuracy, tie-aware ROC AUC, Brier score, paired score-shift and prediction-flip robustness analysis |
| Graph Data / Blockchain Analytics Research Assistant | PageRank, degree analysis, weak components, structural anomaly detection, UTC temporal burst baselines, pseudonymized graph evidence |
| Cryptographic Agility / PQC Analyst | Algorithm inventory, migration-readiness documentation, NIST PQC references |

A role should be targeted only when its required depth matches the candidate's demonstrated evidence. This repository does not establish production cloud operations, live-chain incident response, advanced exploit development, or production ML deployment.

## Portfolio walkthrough

### Five-minute demonstration

1. Show the architecture and explicit local-only scope.
2. Run the example dataset assessment:
   \`\`\`bash
   python -m pip install -e ".[dev,ml]"
   aegis validate-manifest --manifest examples/local-data-assessment.json
   aegis run-assessment --manifest examples/local-data-assessment.json --workspace-root . --output-dir build/data-report
   \`\`\`
3. Open \`assessment.json\`, \`assessment.md\`, and \`assessment.sarif\`.
4. Explain why model anomalies remain unverified and why severity, confidence, and verification are separate.

### Deeper technical walkthrough

- Explain the common adapter contract and multi-adapter orchestrator.
- Show a deterministic local Foundry test for a vulnerable and corrected contract.
- Demonstrate chain event ingestion and reorg handling using injected fixtures.
- Explain the agent action approval boundary and why a test verifier is not production authentication.
- Review API, CI/CD, container, SBOM, and cryptographic inventory limitations.
- Show the CI evidence and explain any remaining gaps honestly.

## Resume-ready project description

Use only after checking that the linked PRs and CI runs are still accessible and match the current branch heads.

**AegisChain — AI, Cybersecurity, Data & Quantum Intelligence Platform**
- Designed a modular Python/Solidity security assessment architecture with a shared finding schema, deterministic fingerprints, explicit authorization scope, and JSON/Markdown/SARIF reporting.
- Implemented local EVM security fixtures and regression tests covering reentrancy, access control, proxy initialization/storage collision, and signature replay.
- Built a bounded data-intelligence adapter using robust anomaly scoring, optional scikit-learn Isolation Forest, and Population Stability Index drift signals.
- Implemented directed graph analytics with PageRank, weakly connected components, degree outlier scoring, and pseudonymized node evidence.
- Added local static analysis foundations for API, container, CI/CD, software supply chain, and cryptographic inventory.
- Integrated CI checks for Python tests, Foundry tests, repository hygiene, and Slither evidence artifacts.

Avoid claiming that AegisChain has detected real-world attacks, protected production assets, completed a penetration test, or delivered a production ML model unless separate evidence exists.

## Evidence checklist before interviews

- [ ] Link each portfolio claim to a source file, PR, test, or CI run.
- [ ] Re-run the complete CI suite on the exact commit shown to the recruiter.
- [ ] Prepare one architecture diagram and one threat-model walkthrough.
- [ ] Prepare a short demo using synthetic data only.
- [ ] Explain false positives, false negatives, dataset drift, and model limitations.
- [ ] Explain the difference between static signals, reproduced findings, and human-confirmed vulnerabilities.
- [ ] Be ready to describe what is intentionally not implemented.
