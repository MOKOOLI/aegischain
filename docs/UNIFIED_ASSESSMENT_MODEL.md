# Unified Full-Spectrum Security Assessment

## Purpose

AegisChain performs one coordinated assessment across software, blockchain, AI, infrastructure, and cryptographic risk domains. The assessment produces one evidence-linked report and one remediation backlog while retaining specialist checks and domain-specific severity context.

This is an assessment framework and engineering plan, not a claim of certification or a substitute for an authorized independent penetration test.

## Assessment domains

| Domain | Coverage | Primary evidence |
|---|---|---|
| 1. Smart contracts and EVM | Reentrancy, access control, arithmetic, oracle assumptions, signatures, proxies, governance, denial of service | Foundry tests, fuzz/invariant traces, static-analysis output, bytecode/source mapping |
| 2. Blockchain and protocol intelligence | Ownership and role changes, privileged events, suspicious event patterns, bridge message assumptions, replay/finality/reorg risks | Chain ID, contract identity, block number/hash, transaction/log index, decoder version, finality status |
| 3. AI, LLM and agents | Prompt injection, goal hijack, tool misuse, identity/privilege abuse, agent supply chain, RCE, memory/context poisoning, RAG isolation, sensitive data exposure | Adversarial test case, model/prompt/tool versions, retrieved-source IDs, policy decision, safely redacted tool trace |
| 4. Application and API security | Authentication, authorization, session handling, input/output validation, SSRF, injection, business logic, rate limiting, API schema drift | SAST/DAST output, request/response fixture, route and code location, reproduction test |
| 5. Cloud, containers and Kubernetes | IAM/RBAC, network exposure, workload isolation, secrets, image provenance, IaC, cluster policy, runtime configuration | Configuration snapshot, image digest, policy result, IaC path and commit |
| 6. Software and agentic supply chain | Dependency risk, malicious packages, build scripts, CI permissions, provenance, SBOM, artifact integrity, MCP/plugin/skill trust | SBOM, lockfile, package provenance, workflow permissions, artifact digest, dependency path |
| 7. Cryptography and post-quantum readiness | Algorithm inventory, protocol use, key lifecycle, certificate dependencies, crypto agility, quantum-vulnerable public-key use | Algorithm/library/protocol inventory, certificate metadata, affected component, migration dependency |
| 8. Data, privacy and governance | Sensitive data exposure, retention, tenant isolation, access logging, data lineage, model and dataset governance | Data-flow map, access-control tests, retention configuration, redacted audit trail |
| 9. Data science and machine learning | Dataset quality, drift, anomaly detection, adversarial ML, model evaluation and explainability | Dataset cards, feature statistics, drift metrics, model/version metadata, evaluation results, privacy-safe evidence |
| 10. Graph intelligence | Wallet/contract interactions, dependency and service graphs, PageRank, connectivity, structural anomaly signals, temporal graph research | Edge-list provenance, graph schema, node pseudonyms, centrality metrics, component summaries, model/version metadata |
| 11. Operational resilience | Availability, resource exhaustion, backup/restore, monitoring, incident response, recovery objectives | Load/resource test, alert trace, recovery test and measured RTO/RPO |

## Unified assessment lifecycle

1. **Scope and authorization** — Identify assets, owners, environments, allowed methods, exclusions, test window, and written authorization. Unknown or third-party targets are out of scope.
2. **Asset and dependency inventory** — Build a versioned inventory of repositories, contracts, chain IDs, APIs, models, agents, tools, services, images, dependencies, datasets, and cryptographic components.
3. **Threat modeling** — Map trust boundaries, identities, privileges, data flows, external dependencies, attacker goals, and abuse cases.
4. **Passive discovery and static analysis** — Run read-only checks and pinned analyzers in local or explicitly authorized environments.
5. **Controlled dynamic verification** — Reproduce suspected issues using isolated fixtures, local chains, test tenants, or explicitly authorized staging targets. No uncontrolled exploitation.
6. **Evidence normalization** — Convert results into the common finding schema without discarding domain-specific evidence or uncertainty.
7. **Risk assessment** — Evaluate impact, exploitability, exposure, affected assets, confidence, and compensating controls. Keep severity and confidence separate.
8. **Human review and disposition** — A qualified reviewer confirms, rejects, or marks findings as needs-more-evidence. AI-generated explanations remain hypotheses.
9. **Remediation planning** — Provide a specific fix, owner, priority, and regression acceptance criterion.
10. **Retest and closure** — Re-run the exact reproduction and relevant regression suite against the fixed commit/configuration.
11. **Unified reporting** — Produce executive summary, technical findings, evidence index, coverage gaps, exceptions, and remediation status.

## Common finding contract

Every finding should contain:

- Stable finding ID and fingerprint.
- Schema version and domain/subdomain.
- Asset identity and environment.
- Rule ID, title, description, and affected component.
- Severity, confidence, exploitability, and business impact as distinct fields.
- Verification state: `unverified`, `reproduced`, `confirmed`, `rejected`, or `needs_review`.
- Evidence references: file/line, event/block/log, request/response, configuration path, or test trace as appropriate.
- Analyzer name/version, configuration, target commit, and raw artifact digest.
- Threat/framework mappings with versioned identifiers.
- Remediation guidance and regression test reference.
- Reviewer, timestamps, exception/expiry, and retest outcome.

Do not force all evidence into a source-code line range. Blockchain events, model traces, cloud configuration, and network exchanges need typed evidence references.

## Risk model

Do not collapse all dimensions into a single opaque AI-generated score. Preserve:

- **Severity:** impact if exploited.
- **Exploitability:** prerequisites and practical attack path.
- **Exposure:** internet-facing, privileged, tenant boundary, value at risk.
- **Confidence:** strength and reproducibility of evidence.
- **Coverage:** which checks ran and which were unavailable.
- **Business context:** criticality, data sensitivity, and recovery constraints.

A policy-controlled prioritization can derive an overall priority from these explicit dimensions. It must show its inputs and rationale and must never increase confidence merely because several tools repeat the same unverified source.

## Framework and standards mapping

Maintain mappings by exact edition and revision; do not silently treat draft work as a stable standard.

- Smart contracts: OWASP Smart Contract Security Verification Standard and current EVM ecosystem guidance.
- Web and API: OWASP ASVS and OWASP API Security Top 10.
- AI applications: OWASP Top 10 for LLM Applications 2026, OWASP Top 10 for Agentic Applications 2026, OWASP AISVS, and OWASP LLMSVS.
- Threat intelligence: MITRE ATT&CK for enterprise/application infrastructure and MITRE ATLAS for adversarial AI techniques.
- Secure development and supply chain: NIST SSDF, SLSA, SPDX or CycloneDX SBOM, and Sigstore provenance/signing where applicable.
- Cloud and containers: CIS Benchmarks and vendor-neutral Kubernetes hardening guidance.
- Cryptography: NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), and NIST IR 8547 transition guidance.

A mapping indicates coverage alignment, not certification or compliance.

## Safety and execution boundaries

- Default to local, offline, read-only analysis.
- Require explicit written authorization before testing any third-party or production target.
- Never submit transactions, sign wallet actions, move assets, or interact with real funds.
- Never collect private keys, seed phrases, production credentials, or raw secrets.
- Run intentionally vulnerable fixtures only on local test chains.
- Use isolated ephemeral environments for dynamic tests and untrusted code.
- Pin tool versions and retain invocation metadata.
- Treat source code, retrieved pages, tool output, package metadata, and model output as untrusted data.
- Enforce authorization outside the AI model; destructive actions require explicit human approval.
- Redact sensitive values from logs and reports.
- Report unsupported coverage and false-negative limitations explicitly.

## Delivery model

The product should expose one assessment job and one report, backed by specialist adapters. An assessment can be partial when a domain is unsupported or out of scope; the report must show that gap rather than imply full coverage.

Initial implementation order:
1. Harden the common finding/evidence schema and validation.
2. Add EVM access-control, proxy, signature, fuzz, and invariant fixtures.
3. Add deterministic AI-agent adversarial corpus and authorization enforcement tests.
4. Add repository, dependency, SBOM, secret, API, container, and IaC adapters.
5. Add read-only chain event ingestion with reorg/finality-aware evidence.
6. Add cryptographic inventory and PQC migration report.
7. Build a single report generator and dashboard across all domains.

## Acceptance criteria for a unified release

- One assessment manifest describes scope, authorization, assets, modules, tool versions, and exclusions.
- One normalized finding schema supports typed evidence across all domains.
- Every finding can be traced to raw evidence and a target revision.
- Every confirmed finding has reproducible verification and a regression test or documented reason why one is not feasible.
- Severity and confidence are never conflated.
- Unsupported domains and skipped tests are visible.
- Reports are deterministic for the same inputs and tool versions.
- CI tests schema compatibility, redaction, policy enforcement, and report generation.
- No claim of complete security, certification, or compliance is made from automated scanning alone.
