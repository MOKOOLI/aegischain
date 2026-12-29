# AegisChain — Consolidated Engineering and Security Review

**Review date:** 2026-12-28  
**Scope:** PRs #1 and #7–#13, common finding/manifest/adapter/report contracts, CI workflow, API configuration analysis, EVM fixtures, chain event ingestion, AI tool policy/retrieval, AppSec/SBOM, cryptographic inventory, and CI secret/workflow heuristics.

This is an engineering review of the current repository changes, not a penetration-test certificate, compliance attestation, or claim that AegisChain itself is secure.

## Executive result

- All eight reviewed pull-request heads had a completed successful `security-ci` run at review time.
- All eight PRs were still open and unmerged. PR #13 was a draft.
- The specialist implementations are useful local-first foundations, but most are bounded static signals or test primitives, not production-grade scanners.
- The primary integration gap was the absence of a common execution orchestrator. PR #14 introduces deterministic multi-adapter orchestration and explicit per-domain coverage.
- Two correctness issues were corrected on their respective feature branches during this review: malformed API JSON no longer disappears as a clean result, and repeated EVM block batches can contribute newly received logs without replaying prior logs.

## Findings and disposition

| ID | Priority | Observation | Disposition |
|---|---|---|---|
| AEGIS-REV-001 | High | The common adapter contract had no multi-adapter assessment runner. Multiple specialist adapters can legitimately share one manifest domain (for example API schema and container configuration checks). | Implemented in PR #14. Multiple adapters per domain are supported; missing implementations are explicitly `unsupported`. |
| AEGIS-REV-002 | High | The CI workflow used mutable action version tags, while the CI security analyzer treats non-SHA action references as a supply-chain risk. | Updated in PR #14: external actions are pinned to full commit SHAs and CI now enforces this rule. |
| AEGIS-REV-003 | High | Malformed, duplicate-key, or over-limit API JSON could be treated like an empty result, overstating coverage. | Corrected in PR #13 branch: parser failures and traversal limits produce a partial adapter result. |
| AEGIS-REV-004 | High | Re-ingesting an already-known EVM block hash returned early and discarded newly received logs from a later page/batch. | Corrected in PR #8 branch: idempotency is now applied per log identity. |
| AEGIS-REV-005 | High | Finding dataclasses relied on type hints rather than enforcing the normalized contract at object construction. | Implemented in PR #14: severity, confidence, verification, evidence, and typed locations are validated. |
| AEGIS-REV-006 | Medium | Manifest JSON accepted duplicate keys and had no explicit input-size bound. | Implemented in PR #14: duplicate keys are rejected and manifest size is capped at 1 MB. |
| AEGIS-REV-007 | Medium | Resolved target paths can still be subject to filesystem time-of-check/time-of-use races if a workspace is concurrently modified after validation. | Open: scanners remain local and bounded, but race-resistant descriptor-based traversal and workspace immutability are future hardening work. |
| AEGIS-REV-008 | Medium | Adapter execution occurs in-process. The orchestrator cannot enforce CPU, memory, wall-clock, filesystem, or network isolation against a malicious or defective adapter. | Explicitly documented in PR #14. Only reviewed adapter code should be injected until a separate sandbox runner exists. |
| AEGIS-REV-009 | Medium | AI action approval has a verifier interface and deterministic fake tests, but no production cryptographic verifier or durable atomic nonce store is supplied. | Open and documented by the AI policy module. Do not treat the test verifier as production authentication. |
| AEGIS-REV-010 | Medium | Chain intelligence consumes caller-supplied block/event batches through an injected read-only source. It does not independently establish provider trust, consensus finality, or cryptographic proof validity. | Open and documented. Provider integration and trust policy require a separately authorized design. |
| AEGIS-REV-011 | Medium | Docker/Kubernetes checks are conservative text heuristics; SBOM parsing is inventory-only. | Open by design. No YAML semantic parser, runtime inspection, CVE matching, provenance verification, or license certification is claimed. |
| AEGIS-REV-012 | Low | Cryptographic inventory uses lexical source matching and cannot establish runtime algorithm use or actual cryptographic strength. | Open by design. Findings remain informational, low-confidence, and unverified. |

## Specialist coverage assessment

### EVM and smart contracts
The local fixtures cover reentrancy, access control, proxy initialization/storage collision, and signature replay. Foundry tests and fuzz cases are valuable regression evidence. The educational proxy fixture is not a production proxy framework; comprehensive upgrade governance, rollback, storage-layout validation, and operational controls remain outside its scope.

### Blockchain intelligence
The monitor has explicit chain IDs, contract allowlists, event provenance fields, bounded range ingestion, reorg rollback, and finality-depth semantics. It is not a live monitoring service and does not verify consensus proofs. A block provider must be treated as an external trust boundary.

### AI and agent security
Action-bound approvals, allowlisted tools, exact argument digests, expiry checks, and retrieval tenant/source/citation filters form a good testable policy boundary. The production verifier, authenticated principal source, durable replay protection, and execution isolation remain mandatory before real tools can rely on this as an authorization system.

### AppSec, API, and supply chain
The Docker/Kubernetes checks, API JSON checks, workflow heuristics, secret-pattern detection, and CycloneDX/SPDX inventory are local-only. They must be presented as signals with limitations, not as DAST, CVE assessment, secret discovery completeness, or provenance verification.

### Cryptography and PQC
The current module is an inventory lead generator. It does not parse certificates/private keys, inspect binaries, resolve dependencies, measure TLS negotiation, or prescribe drop-in algorithm replacements.

## Integration and release gates

Before a first integrated release:

1. Rebase stacked PRs only in dependency order; PR #1 must land before dependent PRs are retargeted to `main`.
2. Re-run CI on every final head SHA after rebasing.
3. Build an explicit adapter registry/composition layer; do not dynamically import code from assessed repositories.
4. Add process isolation, time/resource budgets, and race-resistant workspace handling before executing untrusted or third-party adapter code.
5. Implement a real approval verifier and durable one-time nonce consumption before any consequential tool action.
6. Define provider trust, reorg/finality policy, and evidence provenance before live chain monitoring.
7. Add pinned dependency lockfiles and verified advisory data before making dependency vulnerability claims.
8. Keep all external testing explicitly authorized; preserve local-only vulnerable fixtures and no-wallet/no-transaction boundaries.

## Review conclusion

AegisChain now has a stronger shared execution and evidence foundation, but it remains an experimental local-first security engineering platform. The most important next step is not to add a large number of superficial checks: it is to harden the execution boundary, preserve evidence provenance, validate findings consistently, and make every coverage gap visible.
