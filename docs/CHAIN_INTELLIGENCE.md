# Read-only EVM Chain Intelligence Core

This milestone adds a deterministic local event ledger and explainable risk-signal rules. It is an ingestion core and provider contract, **not a hosted monitoring service or a production RPC integration**.

## Scope and trust boundary

- Chain ID, chain label, contract allowlist, finality depth, and RPC endpoint environment-variable name are explicit configuration.
- Endpoint values and credentials are not stored in manifests, reports, source files, or test fixtures.
- The provider contract exposes only `get_block(block_number)`; no wallet, signing, transaction submission, or state-changing methods exist.
- `ingest_range` bounds each request to a caller-selected interval and refuses ranges larger than `max_blocks`.
- The first supplied block is a caller-provided trust anchor. Subsequent blocks must extend the current tip or a known canonical ancestor.
- Unknown parents are rejected rather than guessed. A known-parent fork removes orphaned descendants and their events before accepting the replacement branch.
- Finality is represented as a configurable depth estimate, not an absolute guarantee. A deeper reorganization can still invalidate previously finalized observations.

## Event provenance

Every normalized event retains:
- chain ID, block number, block hash, and transaction hash;
- transaction and log indexes;
- contract address, topics, and raw data;
- event name and decoder version;
- optional observation timestamp.

Duplicate event identities are rejected within a block batch and duplicate block ingestion is idempotent. Event provenance must match its containing block.

## Risk-signal catalog

The initial deterministic rules cover:
- `OwnershipTransferred`
- `RoleGranted` and `RoleRevoked`
- `Upgraded`, `AdminChanged`, and `BeaconUpgraded`
- `Paused` and `Unpaused`

Signals include a stable identifier, rule ID, severity, explanation, source event reference, and stale-observation flag. Unknown event names do not generate speculative alerts. These rules identify events for review; they do not prove malicious activity.

## Staleness and finality

A block observation is marked stale when its timestamp is older than the configured maximum observation age at ingestion time. Stale signals remain explicitly marked and must not be presented as current alerts. An event is considered finalized only when the observed head is at least `finality_depth` blocks ahead.

## Tests

```bash
python -m pytest python_tests/test_chain_intel.py -q
```

The tests use synthetic local fixtures. No public RPC endpoint or third-party contract is contacted.
