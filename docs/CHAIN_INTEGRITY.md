# Local chain snapshot integrity audit

AegisChain includes a dependency-free local audit for caller-supplied block
header snapshots. It checks ordered heights, parent-hash continuity, overlap
against a previous snapshot, and an operator-configured confirmation-depth
convention.

## API

`audit_chain_snapshot(chain_id, headers, required_confirmations=12, ...)`
accepts a bounded sequence of header objects with exactly:
- `number`: non-negative integer height
- `hash`: 32-byte hexadecimal block hash
- `parent_hash`: 32-byte hexadecimal parent hash
- `timestamp`: non-negative integer timestamp

An optional previous snapshot and its chain ID enable overlap comparison.
The earliest changed overlapping height is reported as the reorganization
start, with a depth relative to the prior snapshot tip.

## CLI

Run the synthetic local fixture without any network access:

```bash
aegis audit-chain-snapshot --input examples/local-chain-snapshot.json
```

Exit code `0` means structurally consistent, `1` means partial coverage or a
reorganization signal requiring review, and `2` means invalid or empty input.
The command rejects duplicate JSON keys, unknown top-level fields, symlinked
input files, and snapshots larger than 5 MB.

## Statuses

- `consistent`: supplied headers are contiguous and parent-linked.
- `partial`: a height gap exists; confirmation-depth status is unknown.
- `invalid`: a parent link is broken or the chain ID changed.
- `reorg_detected`: overlapping prior/current snapshots disagree at one or
  more heights while the current segment remains structurally linked.
- `empty`: no headers were supplied.

Per-header `depth_finalized` means only that the configured number of later
headers is present in a contiguous snapshot. It is an operator convention, not
Ethereum consensus finality or a proof of canonical-chain status. Finality is
withheld while a reorganization signal is under review or the chain ID changed.

## Trust boundaries

- No RPC calls, wallet access, transaction signing, or public-chain interaction.
- Provider labels are informational identifiers only; provider identity and
  authenticity remain unverified.
- Header structure and parent links are checked, but consensus, validator
  signatures, proof-of-work, fork choice, and economic finality are not.
- Reorg detection compares only overlapping heights in the two supplied
  snapshots; it is not a continuous monitor.
- Input is capped at 10,000 headers and rejects duplicate or out-of-order heights.
