# Security Policy

## Scope and safe harbor

AegisChain is an experimental security research and education project. The intentionally vulnerable contracts under `contracts/vulnerable/` are fixtures for isolated local tests only. Do not deploy them to public networks or use this repository to test systems without explicit authorization.

## Reporting a vulnerability

Please do not publish exploitable details in a public issue. Use GitHub's private vulnerability reporting feature if enabled for this repository. Otherwise contact the maintainers through a private channel listed on the repository profile.

Include:
- A concise impact statement and affected commit.
- Exact reproduction steps in a local or authorized environment.
- Relevant tool versions, logs, and sanitized artifacts.
- A suggested mitigation, if known.

Do not include real credentials, private keys, seed phrases, personal data, or third-party secrets.

## Project security rules

- No unauthorized scanning, exploitation, persistence, evasion, or denial-of-service testing.
- No transaction signing or submission by the initial platform.
- No secrets in source, issues, logs, CI artifacts, or test fixtures.
- AI output is a hypothesis until independently verified.
- Findings must be traceable to evidence and a reproducible test.
- Dependencies and CI actions must be reviewed and updated deliberately.

## Disclosure

Coordinate remediation and disclosure with the affected maintainers. Avoid public disclosure before a reasonable remediation window.
