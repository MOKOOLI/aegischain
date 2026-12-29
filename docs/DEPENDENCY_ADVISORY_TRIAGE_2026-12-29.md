# Python dependency advisory triage — 2026-12-29

## Detection record

- Source: AegisChain PR #47 supply-chain CI run 52432483521.
- Audited environment: Python 3.12 CI validation environment.
- Package/version: `cryptography 46.0.7`.
- pip-audit result: 7 vulnerability records attached to one installed package. The report contains four distinct advisory identifiers after deduplication.
- Evidence artifact: [supply-chain-evidence, artifact 18108196165](https://github.com/MOKOOLI/aegischain/actions/runs/52432483521/artifacts/18108196165).
- The first SBOM job correctly failed after uploading both CycloneDX inventories, the audit JSON, provenance, and checksums.

## Distinct advisory identifiers

| Identifier | Reported issue | Upstream fixed version |
|---|---|---|
| CVE-2026-69248 / GHSA-m2h6-j472-rp4c | X.509 DNS name-constraint handling may accept an over-broad wildcard SAN | 49.0.0 |
| CVE-2026-69247 / GHSA-g6cj-pr64-35w5 | PKCS#7 EnvelopedData decryption can expose distinguishable failure behavior/timing | 50.0.0 |
| CVE-2026-69249 / GHSA-jwv3-5hgf-82ww | Duplicate self-signed certificates can amplify X.509 chain-validation work | 49.0.0 |
| GHSA-537c-gmf6-5ccf | OpenSSL bundled in upstream cryptography wheels before the fixed release is affected by an OpenSSL security issue | 48.0.1 |

The audit tool returned duplicate advisory records for some identifiers; the count of seven is not seven distinct CVEs.

## Reachability assessment

AegisChain's current direct use of `cryptography` is for Ed25519 key loading, serialization, signing, and verification in the evidence-signature and trusted-key-registry modules. The reviewed source does not call the affected PKCS#7 decryption functions or implement X.509 certificate-chain verification. This reduces the apparent reachability of those specific API-level issues, but does not justify keeping a known-vulnerable cryptography wheel: the bundled OpenSSL advisory and indirect library behavior make the outdated dependency an unnecessary risk.

This is a source-level reachability review, not a proof of non-exploitability or a vendor security assessment.

## Remediation

- Raised the optional `signatures` extra from `cryptography>=44,<47` to `cryptography>=51.0.1,<52`.
- The selected 51.0.1 release is newer than every fixed version listed by the audit output and is the current upstream release observed during remediation.
- Existing Ed25519 API usage is intentionally unchanged.
- The next CI run must prove the updated dependency resolves, all cryptographic tests pass, and pip-audit returns zero known findings before the remediation is considered complete.

## Verification criteria

- [ ] Fresh CI run installs cryptography 51.0.1 or a later allowed 51.x patch.
- [ ] Evidence signature and trusted-key registry tests pass.
- [ ] Full Python suite passes.
- [ ] pip-audit exits 0 and the artifact records the new scan.
- [ ] CycloneDX runtime and CI environment SBOMs include the patched package version.
- [ ] The uploaded checksums match the exact artifact contents.

## References

- [PyCA cryptography 51.0.1 on PyPI](https://pypi.org/project/cryptography/51.0.1/)
- [PyCA cryptography changelog](https://cryptography.io/en/stable/changelog/)
- [pip-audit JSON evidence from CI run 52432483521](https://github.com/MOKOOLI/aegischain/actions/runs/52432483521/artifacts/18108196165)
