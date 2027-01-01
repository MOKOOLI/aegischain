# Cryptographic Inventory and PQC Readiness

## Implemented

The `CryptoInventoryAdapter` is registered in the `aegis run-assessment` CLI. It runs only when `cryptography_pqc` is explicitly enabled in the validated manifest. Its output is included in the unified JSON, Markdown, SARIF, and evidence-linked assessment reports.

A bounded local source/config text inventory now emits distinct machine-readable signals for four categories: public-key algorithms/key agreement (`CRYPTO-PQC-001`), transport/token/network protocols (`CRYPTO-PQC-002`), cryptographic libraries/providers (`CRYPTO-PQC-003`), and symmetric/hash/KDF primitives (`CRYPTO-PQC-004`). Each signal includes source path, line, normalized asset name/type, target commit when supplied, usage family, low confidence, and unverified status. Source-line contents are not copied into evidence.

All results are informational and unverified. Protocol and provider references are context signals, not proof of a negotiated cipher suite or runtime use. Symmetric/hash references are tracked separately and are not automatically classified as quantum-vulnerable. A token match does not prove that an algorithm is active, weakly configured, exposed, or exploitable.

## Local interoperability and performance harness

An opt-in, local-only smoke harness is available at `scripts/crypto_interop_bench.py`:

```bash
python scripts/crypto_interop_bench.py --iterations 1000
```

It exercises Ed25519 raw-public-key serialization/signature verification, X25519 shared-secret agreement, and AES-256-GCM authenticated encryption/tamper rejection through the established `cryptography` library. It also reports median local microbenchmark timings for sign, verify, key agreement, encryption, and decryption. The iteration count is bounded.

The harness uses fixed test-only key material for reproducibility. The AES-GCM encryption benchmark allocates a fresh nonce per operation; the fixed nonce is used only for a single local round-trip/decryption fixture. Never reuse test fixtures in production. Benchmark output is host-, provider-, runtime-, and load-dependent; it is not a security certification, constant-time assessment, side-channel test, or substitute for interoperability testing with actual peers. No production keys, certificates, network endpoints, wallets, or external services are accessed.

## Standards context

- **NIST FIPS 203 (ML-KEM):** key-encapsulation mechanism for establishing shared secrets.
- **NIST FIPS 204 (ML-DSA):** post-quantum digital signature standard.
- **NIST FIPS 205 (SLH-DSA):** stateless hash-based digital signature standard.
- **NIST IR 8547:** transition guidance for migration toward post-quantum cryptography.

These standards are reference points for an assessment and migration plan, not automatic drop-in replacements.

## Migration checklist

1. Identify the component, protocol, algorithm role, and library/provider.
2. Establish key sizes, certificate dependencies, peer support, and protocol negotiation.
3. Classify data by confidentiality lifetime and exposure.
4. Identify hardware, HSM, mobile, embedded, and performance constraints.
5. Define hybrid/transition compatibility requirements where standards and ecosystem guidance support them.
6. Pilot in a non-production environment and test interoperability, rollback, observability, and key lifecycle.
7. Track migration status independently from vulnerability severity: `not_assessed`, `planned`, `pilot`, `deployed`, or `exception`.
8. Record an owner, evidence, approval, and review/expiry date for exceptions.

## Evidence-gated migration workbook

A machine-readable template is available at [examples/pqc-migration-workbook.json](../examples/pqc-migration-workbook.json), with the operational [PQC migration playbook](PQC_MIGRATION_PLAYBOOK.md). It records a seven-step evidence-gated workflow, NIST role mapping, compatibility and data-lifetime fields, human approval, and time-bounded exceptions. The template defaults both migration status and severity to `not_assessed`; it does not claim that any particular system is deployed, migrated, or vulnerable.

## Limitations

This release does not parse certificates or private keys, inspect binaries, resolve dependencies, inspect live TLS handshakes, determine actual runtime use, implement cryptographic primitives, or recommend a replacement. No secrets or key material are read intentionally. Text heuristics may miss indirect library/provider use and may produce false positives.
