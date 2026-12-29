# EVM Threat Catalog

This catalog defines the initial local test fixtures and planned verification properties. It is not a claim that the analyzer detects every variant.

| Class | Threat | Local fixture / property | Initial control |
|---|---|---|---|
| Reentrancy | External control transfer before state update | Vulnerable and CEI vault | State effects before interaction; regression test |
| Oracle manipulation / stale data | Consumer trusts stale or invalid answer | Vulnerable and validated price consumer | Positive answer, timestamp freshness, complete round |
| Access control | Privileged function callable by arbitrary account | Planned role-boundary fixture | Explicit authorization and negative tests |
| Arithmetic / precision | Rounding, truncation, unsafe unchecked arithmetic | Planned token/accounting fixtures | Bounds, invariant and differential tests |
| Upgradeability | Uninitialized implementation or unsafe upgrade authority | Planned proxy fixtures | Initialization and upgrade authorization tests |
| Signature replay | Signature reused across chain, contract, or nonce | Planned EIP-712 fixture | Domain separation, nonce, deadline |
| Bridge validation | Message replay or weak validator assumptions | Planned local message-verifier fixture | Domain binding, nonce, threshold and finality assumptions |
| Denial of service | Unbounded loops or reverting external dependency | Planned gas and failure fixtures | Bounded work and pull-based patterns |

## Oracle-specific acceptance properties

- Reject zero and negative answers.
- Reject timestamps equal to zero or in the future.
- Reject stale answers beyond the configured maximum age.
- Reject incomplete rounds.
- Keep feed address and freshness policy explicit.
- Test behavior when the feed reverts or returns malformed data.

## Verification notes

Oracle correctness also depends on feed selection, decimals, heartbeat, deviation thresholds, sequencer status on L2, and protocol-specific economic assumptions. The simple fixture validates only a subset of those properties.
