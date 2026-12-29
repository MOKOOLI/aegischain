# Validation Evidence — 2026-12-29

## Source under test

- Repository: `MOKOOLI/aegischain`
- Branch: `main`
- Commit: `a4cbe464a46f5c1f8b8dac4e723681d38fb8ef85`
- Workflow: `security-ci`
- Run: [52430775908](https://github.com/MOKOOLI/aegischain/actions/runs/52430233386)
- Overall conclusion: **success**
- Required jobs: **5/5 successful**

## Job results

| Job | Result | Recorded evidence |
|---|---|---|
| Python finding and policy tests | Success | 364 passed |
| Foundry tests | Success | 3 suites; 19 passed, 0 failed, 0 skipped |
| Bubblewrap adapter integration | Success | 5 passed |
| Repository hygiene | Success | whitespace, immutable Actions references, secret-like file checks passed |
| Slither static analysis | Success | 14 contracts, 102 detectors, 17 raw results |

## Sandbox interpretation

The five sandbox integration tests passed, but the hosted runner denied namespace creation for all four specialist execution checks. They exercised the fail-closed path; they do **not** demonstrate a successful Bubblewrap execution. A separate supported Linux host run remains a release blocker.

## Slither interpretation

The Slither step runs with `--fail-none`; workflow success means analysis and evidence normalization completed, not that no findings exist. A source-level first-pass disposition of all 17 results is recorded in [Slither triage](SLITHER_TRIAGE_2026-12-29.md). These are not automatically confirmed vulnerabilities; dispositions must be revisited when source changes and independently reproduced for any external target.

- Artifact: `slither-evidence`
- Artifact ID: `18107450382`
- Artifact SHA-256: `2bf770d6e4a3df824f23efdb4aba8274a2eb4ad9a36f4483b1dbf70c97346a51`
- Report command: `slither . --fail-none --json slither-report.json`
- Normalization command: `python -m aegischain.slither_json slither-report.json > aegischain-findings.json`

## Boundary of this evidence

This is CI evidence for the exact source commit above. It does not prove:
- successful Bubblewrap namespace execution on every supported host;
- VM isolation, kernel integrity, or resistance to kernel compromise;
- production readiness of identity, approval, RAG, or model services;
- correctness or exploitability of every analyzer result;
- security of any external system or public blockchain.

## Next evidence required

1. Run the sandbox preflight and a positive Bubblewrap execution on a supported Linux host; retain logs and runtime versions.
2. Generate and review a release SBOM and dependency-advisory report.
3. Re-run the complete workflow on the final immutable release candidate commit.
4. Build or select the exact release artifact, calculate SHA-256 checksums, and verify it from a clean workspace.
5. Publish checksums and release notes only after the release gate is satisfied.
