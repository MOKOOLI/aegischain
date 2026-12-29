# Local EVM Security Fixtures

These fixtures are intentionally vulnerable teaching cases paired with hardened counterparts. They are executed only by the local Foundry test suite; they are not deployment templates.

## Access control

- Vulnerable: `contracts/vulnerable/UnrestrictedTreasury.sol`
- Hardened: `contracts/secure/OwnerTreasury.sol`
- Regression: unauthorized callers can change the vulnerable treasury but are rejected by the owner-gated counterpart.
- Fuzz property: arbitrary non-owner callers cannot modify the secure treasury.

## Proxy initialization and storage layout

- Vulnerable: `StorageCollisionProxy.sol` stores its implementation in slot zero, which collides with the logic contract's first state variable. Its initializer is also unprotected.
- Hardened: `EIP1967Proxy.sol` uses the EIP-1967 implementation/admin slots, performs initialization in the constructor, and restricts upgrades to the configured admin.
- Regression: the vulnerable initializer overwrites the implementation slot; the secure proxy rejects reinitialization and unauthorized upgrades while preserving compatible state through an implementation change.

The secure proxy is a deliberately small educational example, not a production-ready transparent/UUPS proxy. It omits production-grade upgrade validation, rollback tests, admin separation patterns, and comprehensive storage-layout compatibility checks.

## Signature replay and domain separation

- Vulnerable: `ReplayableSignatureLedger.sol` signs a digest without a nonce, expiry, chain binding, or EIP-712 domain.
- Hardened: `EIP712NonceLedger.sol` binds signatures to chain ID and verifying contract, consumes a nonce, checks deadline, and rejects high-s signatures.
- Regression: the vulnerable signature can be replayed; the hardened implementation rejects same-contract replay, cross-contract replay, and expired authorizations.
- Fuzz property: successful signed credits equal the signed amount and consume exactly one nonce.

The ledger credits an internal mapping; it does not transfer funds or interact with a wallet. Test keys are deterministic test-only values and must never be reused for real assets.

## Run locally

```bash
forge test --match-contract EvmSecurityFixturesTest -vvv
forge fmt --check
```

All vulnerable examples are local-only. Do not deploy them to a public chain or use them against third-party systems.
