# Chain integrity validation

Run the focused unit suite:

```bash
python -m pytest python_tests/test_chain_integrity.py -vv
```

Run the synthetic local CLI fixture:

```bash
aegis audit-chain-snapshot --input examples/local-chain-snapshot.json
```

The example is intentionally synthetic and requires no RPC endpoint, network
connection, wallet, signing key, or external provider. A structurally linked
snapshot exits with code 0. Partial or reorganization states exit with code 1;
invalid or empty input exits with code 2.

The test suite covers parent-link continuity, gaps, reorganization comparison,
chain-ID changes, strict schema and numeric bounds, malformed prior snapshots,
duplicate JSON keys, unknown fields, and fail-closed CLI behavior.
