# Roadmap

Status labels describe implementation state, not ambition.

## Milestone 0 — Repository foundation
- [x] Define product scope and safety principles.
- [x] Establish architecture and threat model.
- [x] Verify first CI run on the foundation and API-security branches.

## Milestone 1 — Smart-contract security lab
- [x] Vulnerable and corrected vault fixtures.
- [x] Reentrancy test scenario.
- [x] Execute Foundry tests in CI and review actual output.
- [x] Add Slither integration with normalized JSON output and retained CI evidence.
- [ ] Add fuzz and invariant tests for vault accounting.

## Milestone 2 — Evidence and finding engine
- [x] Versioned finding schema.
- [x] Stable fingerprints and deduplication.
- [ ] Add explicit severity rationale metadata, while keeping severity and confidence as separate fields.
- [ ] Commit and tool provenance.
- [x] SARIF 2.1.0 export primitive.

## Milestone 3 — Blockchain intelligence
- [ ] Read-only event ingestion for explicitly selected test networks.
- [ ] Privileged-role and ownership-change signals.
- [ ] Oracle, bridge, replay, and validator-risk research fixtures.
- [ ] No signing or transaction submission.

## Milestone 4 — AI security
- [x] Initial deterministic tool authorization and approval-policy tests.
- [ ] Adversarial prompt-injection corpus and retrieval-boundary tests.
- [ ] RAG retrieval and data-isolation tests.
- [ ] Agent authorization and action-policy tests.
- [ ] Evidence-grounded explanations; human verification remains mandatory.

## Milestone 5 — AppSec and cloud
- [x] Initial local OpenAPI/Swagger JSON and API configuration analysis.\n- [ ] Dependency and package advisory analysis.
- [ ] Expand container and Kubernetes posture checks beyond the initial baseline.
- [ ] CI/CD and software supply-chain checks.
- [ ] Optional local-first API and console.

## Milestone 6 — Cryptographic agility
- [ ] Cryptographic dependency inventory.
- [ ] NIST PQC algorithm and protocol migration checklist.
- [ ] Interoperability and performance test harnesses.
- [ ] No custom cryptographic primitive implementation.

## Milestone 7 — Data science and machine learning
- [x] Bounded local CSV profiling and data-quality signals.
- [x] Robust MAD anomaly baseline and optional pinned Isolation Forest.
- [x] Population Stability Index drift signal.
- [x] Keep raw values out of findings and mark model outputs unverified.
- [ ] Add temporal validation, graph features, and model evaluation metrics.
- [ ] Add adversarial ML fixtures for poisoning, evasion, and leakage.
- [ ] Add explainability and calibration evaluation for supervised models.

## Milestone 7 — Graph intelligence
- [x] Bounded local directed edge-list ingestion.
- [x] PageRank and weakly connected components.
- [x] Robust degree outlier and optional Isolation Forest signals.\n- [x] UTC hourly temporal burst baseline for timestamped edge lists.
- [x] Pseudonymized node identifiers in findings.
- [ ] Temporal graphs, community detection, and graph neural network research.
- [ ] Cross-domain joins for chain, dependency, service, and agent graphs.

## Milestone 8 — Graph intelligence
- [x] Bounded local directed edge-list ingestion.
- [x] PageRank and weakly connected components.
- [x] Robust degree outlier and optional Isolation Forest signals.\n- [x] UTC hourly temporal burst baseline for timestamped edge lists.
- [x] Pseudonymized node identifiers in findings.
- [ ] Temporal graphs, community detection, and graph neural network research.
- [ ] Cross-domain joins for chain, dependency, service, and agent graphs.

## Release gate

A milestone is complete only when code exists, tests run, evidence is retained, limitations are documented, and the security review is recorded.
