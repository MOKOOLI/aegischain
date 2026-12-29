# Cryptographic Inventory and PQC Readiness

## Implemented

The `CryptoInventoryAdapter` is registered in the `aegis run-assessment` CLI. It runs only when `cryptography_pqc` is explicitly enabled in the validated manifest. Its output is included in the unified JSON, Markdown, SARIF, and evidence-linked assessment reports.

A bounded local source/config text inventory detects references to public-key algorithms and key-agreement mechanisms such as RSA, DSA, ECDSA, Ed25519, secp256k1, X25519, X448, ECDH, and Diffie-Hellman. Signals are normalized into the shared finding model with source path, line, algorithm name, target commit (when supplied), and explicit low confidence.

All results are informational and unverified. A token match does not prove that the algorithm is active, weakly configured, exposed, or exploitable.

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

## Limitations

This release does not parse certificates or private keys, inspect binaries, resolve dependencies, inspect live TLS handshakes, determine actual runtime use, implement cryptographic primitives, or recommend a replacement. No secrets or key material are read intentionally. Text heuristics may miss indirect library/provider use and may produce false positives.
