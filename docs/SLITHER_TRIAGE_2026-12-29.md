# First-Pass Slither Triage — 2026-12-29

## Scope and method

This document records a source-level first-pass review of the 17 Slither results from CI run [52430775908](https://github.com/MOKOOLI/aegischain/actions/runs/52430775908), source commit `a4cbe464a46f5c1f8b8dac4e723681d38fb8ef85`.

The JSON artifact was inspected and findings were matched to the Solidity source. This is not a formal audit, exploitability assessment, or substitute for independent reproduction. The repository deliberately contains vulnerable local fixtures; those findings are expected demonstrations and must never be deployed.

## Result inventory

| # | Slither impact / detector | Location | First-pass disposition |
|---:|---|---|---|
| 1 | High / `reentrancy-eth` | `contracts/vulnerable/VulnerableVault.sol:14-23` | **Expected vulnerable fixture.** External call precedes balance reset; retained to demonstrate reentrancy against the secure checks-effects-interactions example. |
| 2 | Medium / `locked-ether` | `contracts/vulnerable/StorageCollisionProxy.sol:5-26` | **Expected vulnerable fixture.** Payable fallback/receive with no withdrawal path is intentional for the storage-collision lab. |
| 3 | Medium / `unused-return` | `contracts/vulnerable/VulnerablePriceConsumer.sol:25-29` | **Expected vulnerable fixture.** Oracle round metadata is intentionally ignored; secure counterpart validates positivity, freshness and round completeness. |
| 4 | Low / `missing-zero-check` | `contracts/vulnerable/ReplayableSignatureLedger.sol:9-10` | **Expected vulnerable fixture.** Constructor intentionally accepts a zero owner as part of the unsafe signature-ledger example. |
| 5 | Low / `missing-zero-check` | `contracts/vulnerable/UnrestrictedTreasury.sol:8-9` | **Expected vulnerable fixture.** No access control or zero-address validation is intentional in this local-only fixture. |
| 6 | Low / `timestamp` | `contracts/secure/EIP712NonceLedger.sol:44-62` | **Reviewed design signal.** Timestamp is used only to enforce the signed deadline; boundary behavior is covered by tests. Not treated as a vulnerability solely from this detector. |
| 7 | Low / `timestamp` | `contracts/secure/ValidatedPriceConsumer.sol:29-45` | **Reviewed design signal.** Timestamp comparisons enforce valid and fresh oracle observations; not treated as a vulnerability solely from this detector. |
| 8 | Informational / `assembly` | `contracts/secure/EIP1967Proxy.sol:15-27` | **Expected low-level implementation detail.** EIP-1967 slot writes are implemented in assembly. |
| 9 | Informational / `assembly` | `contracts/secure/EIP1967Proxy.sol:41-51` | **Expected low-level implementation detail.** EIP-1967 slot read/write during admin-gated upgrade. |
| 10 | Informational / `assembly` | `contracts/vulnerable/StorageCollisionProxy.sol:13-23` | **Expected vulnerable fixture.** Assembly delegatecall path is intentionally retained for proxy/storage-collision exercises. |
| 11 | Informational / `assembly` | `contracts/secure/EIP1967Proxy.sol:29-33` | **Expected low-level implementation detail.** EIP-1967 implementation slot read. |
| 12 | Informational / `assembly` | `contracts/secure/EIP1967Proxy.sol:35-39` | **Expected low-level implementation detail.** EIP-1967 admin slot read. |
| 13 | Informational / `assembly` | `contracts/secure/EIP1967Proxy.sol:61-71` | **Expected low-level implementation detail.** Proxy delegate routine. |
| 14 | Informational / `low-level-calls` | `contracts/secure/EIP1967Proxy.sol:15-27` | **Reviewed design signal.** Constructor initialization uses delegatecall and checks success, reverting with the returned reason on failure. |
| 15 | Informational / `low-level-calls` | `contracts/vulnerable/VulnerableVault.sol:14-23` | **Expected vulnerable fixture.** External value transfer is the interaction that makes the reentrancy demonstration possible. |
| 16 | Informational / `low-level-calls` | `contracts/secure/SecureVault.sol:13-22` | **Reviewed design signal.** External value transfer occurs after the user's balance is zeroed (checks-effects-interactions). |
| 17 | Optimization / `immutable-states` | `contracts/vulnerable/StorageCollisionProxy.sol:5-26` | **Intentionally not applied.** Making the implementation variable immutable would remove the storage slot used by the collision fixture and invalidate the intended demonstration. |

## First-pass summary

- 17 raw results total.
- 1 High, 2 Medium, 4 Low, 9 Informational, 1 Optimization.
- 5 findings are direct unsafe-fixture signals (reentrancy, locked ether, unused return, and two missing-zero-check results); the remaining fixture assembly/low-level/optimization signals are expected implementation details of the same teaching fixtures.
- 2 Low timestamp results and 2 Informational low-level-call results in secure examples are documented design signals, not automatically dismissed findings.
- No result is labelled a confirmed exploitable vulnerability in a production target.

## Follow-up controls

1. Keep vulnerable fixtures isolated to local tests and never deploy them.
2. Preserve regression tests contrasting vulnerable and secure examples.
3. Re-run Slither when Solidity sources or compiler/tool versions change.
4. Revisit each disposition if the source changes; this table is tied to the commit above.
5. For an external customer assessment, generate a separate target-specific report and independently reproduce each candidate issue.
