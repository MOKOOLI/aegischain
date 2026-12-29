# AegisChain Roadmap

Status is evidence-based. A checkbox is complete only when the implementation, tests, and documented limitations exist on the default branch.

## 1. Core security engineering foundation
- [x] Evidence-first finding model, stable fingerprints, deduplication, and severity/confidence separation.
- [x] Unified local assessment manifest and report generation.
- [x] JSON, Markdown, and SARIF 2.1.0 reporting.
- [x] Source/tool provenance, artifact hashing, and linked evidence-manifest verification.
- [x] Detached Ed25519 evidence signatures and trusted-key registry checks.
- [x] Strict local file handling, bounded inputs, and fail-closed validation.

## 2. Smart-contract and EVM security lab
- [x] Vulnerable and corrected vault fixtures with reentrancy regression coverage.
- [x] Oracle/stale-price fixtures and validation checks.
- [x] Access-control, proxy initialization/storage-layout, and signature-replay fixtures.
- [x] Foundry regression and fuzz coverage; current main validation reports 19 passing tests.
- [x] Slither analysis, normalized findings, retained evidence, and first-pass source triage.
- [ ] Expand invariant testing and add independent review of all high-impact analyzer candidates.
- [ ] Add more protocol-specific local fixtures with secure counterparts and regression properties.

All vulnerable fixtures are local educational material. They must never be deployed to public networks or used against third-party systems.

## 3. Blockchain intelligence
- [x] Local read-only normalized block/event ingestion interface.
- [x] Explicit chain and contract allowlists, bounded ranges, and event provenance.
- [x] Duplicate protection, known-parent reorg rollback, finality depth, and stale/future observation handling.
- [x] Deterministic ownership/role, proxy, and pause-change signals.
- [ ] Production read-only RPC/provider adapter and endpoint trust model.
- [ ] Persistent event storage, restart recovery, and real-provider reorg/finality validation.
- [ ] Operational alert delivery and monitoring.

The current chain-intelligence core uses injected/local synthetic data. It does not establish live provider authenticity or network consensus.

## 4. AI, LLM, and agent security
- [x] Deterministic tool allowlisting and fail-closed argument validation.
- [x] Canonical action digest binding for destructive-action approval receipts.
- [x] Expiry, replay, and verifier-failure checks through an injected verifier interface.
- [x] Local RAG metadata gate for tenant isolation, source trust flags, freshness, content digest format, and citations.
- [x] Ten executable scenarios in the deterministic, no-paid-model-API corpus.
- [ ] Implement the five planned scenarios: memory poisoning, inter-agent spoofing, unsafe output handling, tool/skill supply-chain compromise, and resource exhaustion.
- [ ] Add production identity, cryptographic approval verification, atomic nonce storage, authenticated tenant context, and action-digest revalidation at execution.
- [ ] Add a production retrieval store and independently verify source signatures/content digests.

The local tests use a fake approval verifier. No production identity provider, signed approval service, RAG platform, or inter-agent authentication framework is bundled.

## 5. Application and cloud security
- [x] Initial local OpenAPI/Swagger JSON configuration analysis.
- [x] Repository hygiene checks, immutable workflow action references, and secret-like file rejection.
- [x] Python SBOM and PyPI advisory gate.
- [x] Native Ubuntu/Foundry provenance inventory with checksummed evidence.
- [x] Generate a scoped CycloneDX 1.6 inventory for Foundry Forge/Cast/solc and exact Git submodule revisions; mark its composition incomplete and test its parser.\n- [ ] Resolve all Solidity imports/vendored dependencies and add advisory coverage; scan supported deployment OS targets.
- [ ] Expand API checks beyond static specification/configuration review.
- [ ] Add container, Kubernetes, cloud posture, and infrastructure-as-code analyzers.
- [ ] Add authorized-target DAST only behind explicit scope and operator approval.

No live cloud scanning, unauthorized DAST, or credential collection is enabled.

## 6. Cryptographic agility
- [x] Initial source-level lexical cryptographic inventory.
- [ ] Build machine-readable algorithm/protocol/library findings with evidence references.
- [ ] Map migration readiness to NIST PQC standards and identify compatibility blockers.
- [ ] Add interoperability and performance harnesses using established cryptographic libraries.
- [ ] Do not implement custom cryptographic primitives.

## 7. Data science and machine learning
- [x] Bounded local CSV profiling and data-quality signals.
- [x] Robust MAD anomaly baseline and optional pinned Isolation Forest.
- [x] Population Stability Index drift signal.
- [x] Local classifier evaluation and paired-score robustness analysis.
- [x] Keep raw dataset values out of findings and mark model outputs unverified.
- [ ] Add adversarial ML fixtures for poisoning, evasion, and leakage.
- [ ] Add explainability, calibration, and temporal-validation metrics.

## 8. Graph intelligence
- [x] Bounded local directed edge-list ingestion.
- [x] PageRank, weakly connected components, and robust degree-outlier signals.
- [x] UTC hourly temporal-burst analysis and pseudonymized node identifiers.
- [ ] Add community detection and carefully scoped temporal graph analysis.
- [ ] Evaluate graph neural-network research only with reproducible local fixtures.
- [ ] Add cross-domain joins across chain, dependency, service, and agent graphs.

## 9. Packaging, desktop product, and publication
- [x] Python CLI wheel and source distribution build.
- [x] Distribution metadata validation and clean-environment CLI smoke tests.
- [x] CycloneDX 1.7 Python runtime and CI-environment inventories.
- [x] PyPI advisory scan with timestamped metadata and checksummed reports.
- [x] Native Ubuntu package/Foundry provenance snapshot with checksums.\n- [x] Scoped Foundry CycloneDX inventory for toolchain and Git submodules; explicitly incomplete, not an advisory scan.
- [x] Release-artifact validation workflow now runs on pull requests, main-branch pushes, manual dispatch, and version tags.
- [x] Capture an informational Trivy OS-package vulnerability report for the ephemeral Ubuntu CI runner rootfs with pinned scanner/action and checksummed evidence.
- [ ] Triage the runner-image report and define supported deployment OS targets for separate scanning.
- [ ] Complete Solidity/Foundry/solc advisory coverage and resolve all vendored/imported dependency sources.
- [ ] Demonstrate positive Bubblewrap execution on a dedicated supported Linux runner; hosted fail-closed tests are not positive isolation proof.
- [ ] Stabilize the versioned Python sidecar protocol.
- [ ] Implement the Tauri v2 + React/TypeScript desktop shell, local SQLite metadata, installers, and clean-machine tests.
- [ ] Verify installer signing, backup/restore, update/uninstall, and platform-specific isolation behavior.
- [ ] Publish a reviewed GitHub release/tag only after all applicable release gates pass.

## Current release posture

AegisChain has a validated Python CLI distribution and substantial local security-analysis foundations. It is **not** yet a published GitHub release or a finished desktop application. Positive Bubblewrap execution, Solidity/Foundry advisory coverage, supported deployment OS scanning, and triage of CI runner findings remain release blockers. ML, graph, chain, and AI findings remain advisory until independently reproduced and reviewed.
