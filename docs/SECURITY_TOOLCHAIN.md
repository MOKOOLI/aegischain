# Security Toolchain and Verification Strategy

## Solidity / EVM

| Layer | Tool | Purpose | Evidence retained |
|---|---|---|---|
| Unit and regression tests | Foundry | Reproduce behavior and verify fixes | Test output, commit SHA |
| Fuzz and invariant tests | Foundry invariant testing | Explore sequences and state properties | Seed, counterexample, invariant |
| Static analysis | Slither | Pattern-based Solidity analysis | JSON output, tool version |
| AST analysis | Aderyn or maintained alternative | Independent static-analysis signal | Machine-readable report |
| Symbolic execution | Mythril / Halmos | Explore paths and constraints | Trace, solver assumptions |
| Property testing | Echidna | Stateful property campaigns | Corpus and minimized counterexample |

Tool selection must be reviewed before integration. Maintenance state, license, compiler compatibility, and reproducibility matter more than novelty. No single analyzer is considered complete.

## AI / LLM / agents

- OWASP Top 10 for LLM Applications.
- OWASP Top 10 for Agentic Applications.
- OWASP AISVS.
- MITRE ATLAS for adversarial ML threat mapping.
- Deterministic policy tests for tool authorization and approval boundaries.

## Application and cloud security

Planned tool families:
- SAST and custom Semgrep rules.
- Dependency and SBOM analysis.
- Container image and IaC scanning.
- Secret scanning.
- DAST only against explicitly authorized local or test targets.
- Kubernetes configuration and admission-policy checks.

## Cryptographic agility

Use standardized libraries and NIST-approved algorithms. The project will inventory cryptographic dependencies and identify migration needs; it will not implement custom cryptographic primitives.

## Evidence contract

Every analyzer adapter must record:
- Tool name and exact version.
- Invocation configuration and target commit.
- Input artifact hash where practical.
- Raw report hash and normalized finding fingerprints.
- Exit status and execution environment.
- Verification status and human reviewer decision.

A scanner finding is a lead. Reproduction, impact analysis, and regression testing establish stronger evidence.
