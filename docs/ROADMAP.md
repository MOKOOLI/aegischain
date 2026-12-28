# Roadmap

Status labels describe implementation state, not ambition.

## Milestone 0 — Repository foundation
- [x] Define product scope and safety principles.
- [x] Establish architecture and threat model.
- [ ] Verify first CI run.

## Milestone 1 — Smart-contract security lab
- [x] Vulnerable and corrected vault fixtures.
- [x] Reentrancy test scenario.
- [ ] Execute Foundry tests in CI and review actual output.
- [x] Add Slither integration with normalized JSON output and retained CI evidence.
- [ ] Add fuzz and invariant tests for vault accounting.

## Milestone 2 — Evidence and finding engine
- [x] Versioned finding schema.
- [x] Stable fingerprints and deduplication.
- [ ] Severity rationale separated from confidence.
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
- [ ] API and dependency analysis.
- [ ] Container and Kubernetes posture checks.
- [ ] CI/CD and software supply-chain checks.
- [ ] Optional local-first API and console.

## Milestone 6 — Data science and machine learning\n- [x] Bounded local CSV profiling and data-quality signals.\n- [x] Robust MAD anomaly baseline and optional pinned Isolation Forest.\n- [x] Population Stability Index drift signal.\n- [x] Keep raw values out of findings and mark model outputs unverified.\n- [ ] Add temporal validation, graph features, and model evaluation metrics.\n- [ ] Add adversarial ML fixtures for poisoning, evasion, and leakage.\n- [ ] Add explainability and calibration evaluation for supervised models.\n\n## Milestone 7 — Cryptographic agility
- [ ] Cryptographic dependency inventory.
- [ ] NIST PQC algorithm and protocol migration checklist.
- [ ] Interoperability and performance test harnesses.
- [ ] No custom cryptographic primitive implementation.

## Milestone 8 — Cryptographic agility

A milestone is complete only when code exists, tests run, evidence is retained, limitations are documented, and the security review is recorded.
