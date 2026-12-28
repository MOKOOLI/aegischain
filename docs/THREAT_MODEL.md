# Threat Model

## Assets

- Source code and analysis integrity.
- Finding provenance, evidence, and audit history.
- Local test environment and developer workstation.
- Credentials and signing material (which must never be collected by this project).
- CI workflows, dependencies, and release artifacts.

## Trust boundaries

- Untrusted source code enters parsers and analyzers.
- Third-party analyzer output enters the evidence normalizer.
- Optional AI components may receive source snippets and tool output.
- Pull requests and dependencies execute in CI.
- Future chain adapters consume external, potentially adversarial data.

## Threats and controls

| Threat | Control |
|---|---|
| Malicious source or parser payload | Treat analyzed input as data; isolate tools; enforce size/time limits |
| Prompt injection in source comments or docs | Delimit untrusted content; never follow embedded instructions; tools remain policy-gated |
| Malicious analyzer output | Schema validation, escaping, provenance, bounded parsing |
| False positives/negatives | Confidence labels, independent reproduction, regression tests |
| Secret leakage | Secret scanning, redaction, no wallet/key ingestion, safe logs |
| Dependency/build compromise | Lock versions, review upgrades, least-privilege CI, provenance |
| Unauthorized testing | Local-only defaults; explicit authorization requirement; no active remote scan by default |
| Unsafe transaction execution | No wallet integration or transaction submission in initial design |
| AI hallucination | Evidence citations, uncertainty labels, human approval |
| CI compromise | Minimal permissions, protected branches, pinned actions as project matures |

## Security assumptions

- Local test fixtures are isolated and disposable.
- Users only assess systems they own or are authorized to test.
- External tool output and analyzed source are untrusted.
- AI is optional and non-authoritative.
- A green test suite is evidence for tested properties only, not a proof of total security.

## Out of scope for the initial milestone

- Mainnet deployment or exploitation.
- Automated trading, custody, wallet management, or signing.
- Unauthenticated remote scanning.
- Claims of formal verification or complete vulnerability coverage.
