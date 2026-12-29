# Cross-domain finding correlation

AegisChain emits `cross_domain_correlations` in the unified assessment JSON and summarizes them in the Markdown report.
The first correlation rule is intentionally narrow: findings from at least two
distinct adapter domains must reference the same normalized, workspace-relative
source file.

## Output semantics

Each correlation includes:
- A deterministic SHA-256 correlation ID.
- The shared source file and optional target commit binding.
- The contributing domains and finding fingerprints.
- Severity, confidence, and verification distributions.
- A `hypothesis` status and `low` confidence label.
- Explicit limitations and a truncation indicator.

## Safety and interpretation

A shared file path is an association hint, not proof of a shared root cause,
attack path, exploitability, causation, or increased severity. The engine does
not merge findings, change their severity, promote verification, or trigger
remediation. Original findings remain the authoritative per-analyzer records.

Absolute paths, traversal paths, control characters, and analyzer identities
that map ambiguously to multiple domains are excluded. Correlations without a
full target commit are marked `unbound`; they may span different source
revisions. Output is bounded to 100 groups and 50 finding fingerprints per
group.

The feature is deterministic and local. It does not query public chains,
external APIs, cloud accounts, or third-party targets.
