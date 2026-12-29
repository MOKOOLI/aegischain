# Architecture

## Product shape

AegisChain is a modular security workbench. Domain-specific collectors and analyzers feed a shared evidence and finding pipeline. The platform should remain useful without an AI model or paid external service.

## Logical layers

1. **Targets and adapters** — local Solidity projects first; later authorized repositories, chain data sources, APIs, containers, and AI systems.
2. **Collectors** — retrieve source, metadata, tool output, and test results. Collectors are read-only by default.
3. **Analyzers** — deterministic rules and established security tools. Each analyzer declares its version and supported target types.
4. **Evidence normalization** — common finding schema with source location, fingerprint, confidence, severity, and provenance.
5. **Verification** — reproduce suspected behavior in isolated tests; distinguish confirmed, suspected, and rejected findings.
6. **Remediation and regression** — proposed fix, human review, regression test, and retest result.
7. **Reporting and audit trail** — machine-readable output plus a human-readable report tied to a commit SHA.

## Initial implementation boundary

The first milestone is intentionally narrow:
- Foundry local EVM test environment.
- Vulnerable and corrected Solidity vault fixtures.
- Reentrancy demonstration and regression test.
- CI execution and documented safe-use boundary.

No RPC provider, wallet, signing key, external scanning, or transaction submission is required.

## Future module boundaries

- `modules/evm`: Solidity/EVM static and dynamic analysis.
- `modules/chain-intel`: authorized, read-only event and transaction intelligence plus local block-header continuity and reorganization auditing.
- `modules/ai-security`: LLM, RAG, and agent threat testing.
- `modules/appsec`: API, dependency, container, and cloud posture checks.
- `modules/crypto-agility`: cryptographic inventory and post-quantum migration assessment.
- `modules/data-intelligence`: bounded dataset profiling, anomaly scoring, and drift analysis with optional local ML dependencies.
- `modules/graph-intelligence`: bounded directed graph features, PageRank, connectivity analysis, structural anomaly scoring, and UTC hourly activity-burst baselines.
- `modules/model-evaluation`: deterministic threshold and ranking metrics for binary classifiers plus paired clean/perturbed score sensitivity analysis, with explicit single-class semantics.
- `services/api`: optional FastAPI interface.
- `apps/console`: optional web console.

These are architectural directions unless a corresponding implementation, tests, and CI evidence are linked. The local CSV data-intelligence and directed graph-intelligence adapters, including optional UTC temporal burst analysis, are implemented in `src/aegischain/data_intelligence.py` and `src/aegischain/graph_intelligence.py`. Both can now be explicitly selected for the opt-in Bubblewrap JSON worker; graph CSV ingestion uses descriptor-relative no-follow workspace reads.

## Finding schema and Slither adapter

The initial Python package under `src/aegischain/` defines a versioned finding object, evidence locations, and deterministic fingerprints. `slither_json` imports Slither detector output as untrusted input, applies size and field bounds, and marks every imported result `unverified`. It does not execute contracts or independently validate a detector claim. Unit tests cover normalization, stable identity, malformed input, and the rule that a confirmed finding must include evidence.

## Data and ML analysis boundary

The optional `data_science_ml` domain currently supports bounded local CSV profiling, missingness/duplicate/constant-feature signals, population-stability drift signals, robust MAD anomaly scoring, and optional scikit-learn Isolation Forest. Inputs are read-only and bounded; raw cell values are not copied into findings. Model output remains unverified and is not a fraud or attack determination. See [DATA_INTELLIGENCE.md](DATA_INTELLIGENCE.md) and [GRAPH_INTELLIGENCE.md](GRAPH_INTELLIGENCE.md).

## Finding lifecycle

`collected -> normalized -> triaged -> reproduced -> confirmed | rejected -> remediated -> regression-verified`

AI may assist triage and explanation, but it cannot promote a finding to confirmed without reproducible evidence and human review.

## Shared adapter execution contract

Specialist analyzers implement the common interface in `src/aegischain/adapter.py`. A validated `AdapterContext` resolves target paths against the workspace root, while `SecurityAdapter` checks module enablement and supported target kinds before invoking analysis. Each run returns an explicit status, normalized findings, evidence artifact references, execution metadata, and limitations. This is an execution contract only; it does not add scanner capability or grant authority to access external targets. See [ADAPTER_CONTRACT.md](ADAPTER_CONTRACT.md) for status semantics and safety requirements.


## Cross-domain correlation

The unified assessment report can include bounded cross-domain correlation
hypotheses when findings from different adapter domains reference the same
workspace-relative source file. Each group records the domains, finding
fingerprints, severity/confidence/verification distributions, and whether a
full target commit was available.

This is deliberately conservative:
- Correlation status is always `hypothesis` with low confidence.
- No root cause, exploitability, causal relationship, or risk escalation is inferred.
- Original findings retain their own severity and verification state.
- Absolute paths, traversal paths, ambiguous analyzer-to-domain mappings, and
  same-domain-only groups are excluded.
- Unbound correlations are clearly labeled because source revisions cannot be
  established from the available metadata.
- Output is bounded to 100 groups and 50 fingerprints per group.

See [CROSS_DOMAIN_CORRELATION.md](CROSS_DOMAIN_CORRELATION.md).


## Local blockchain snapshot integrity

The local chain snapshot auditor validates header ordering, parent-hash links,
overlap against a previous snapshot, and an operator-configured confirmation
depth. It can identify structural breaks, gaps, and possible reorganization
boundaries in supplied snapshots. It does not contact RPC providers, verify
provider identity, establish consensus, prove canonical-chain status, or claim
protocol-level finality. See [CHAIN_INTEGRITY.md](CHAIN_INTEGRITY.md).


## Specialist isolation status

Four built-in specialists can be selected independently for opt-in Bubblewrap
execution: data intelligence, graph intelligence, model evaluation, and model
robustness. The worker revalidates the manifest and target scope and allowlists
only those named implementations. The parent validates bounded normalized
responses and keeps all child findings unverified. Any unselected specialist
continues to execute in-process as trusted code; the full orchestrator is not
sandboxed. See [ADAPTER_SANDBOX.md](ADAPTER_SANDBOX.md) and
[SANDBOXED_DATA_GRAPH_INTELLIGENCE.md](SANDBOXED_DATA_GRAPH_INTELLIGENCE.md).


## Evidence authenticity

Evidence manifests use a deterministic SHA-256 linked chain for artifact
integrity. An optional Ed25519 detached signature authenticates the manifest
digest to a caller-trusted public key. An optional offline registry can pin
active evidence-signing key fingerprints and reject revoked or unknown keys;
the registry itself must be provisioned independently. There is no PKI,
trusted timestamp, remote revocation service, or transparency log. The signing
key is not reused for approval HMAC tokens. See [EVIDENCE_SIGNATURES.md](EVIDENCE_SIGNATURES.md)
and [EVIDENCE_TRUST_REGISTRY.md](EVIDENCE_TRUST_REGISTRY.md).


## Execution provenance and isolation reporting

The orchestrator attaches parent-owned execution-boundary metadata to each attempted adapter. Reports distinguish trusted in-process execution, successfully established Bubblewrap execution, and a requested sandbox that failed closed. A deterministic invocation digest binds the assessment and normalized target scope to the adapter identity; Bubblewrap runs additionally record a digest of the declared runtime configuration. These hashes are reproducibility identifiers, not signatures or proof of binary integrity. Unselected or unsupported adapters are not represented as isolated executions. See [Execution Provenance](EXECUTION_PROVENANCE.md) for field semantics and audit guidance.
