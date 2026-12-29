# Evidence provenance manifest

AegisChain emits a deterministic, content-addressed manifest for local evidence
artifacts. Each eligible artifact is read through the descriptor-based workspace
reader (no symlink following), bounded by a configurable byte limit, and
represented by its relative path, byte count, and SHA-256 digest.

## Linked integrity chain

Schema 1.1 adds a deterministic SHA-256 linked list over the sorted artifact
entries. Each entry binds its normalized fields and the previous entry hash;
the manifest exposes the final `chain_root` and a `manifest_digest` covering
the top-level payload. `verify_evidence_manifest` checks entry ordering,
previous-hash links, entry hashes, chain root, and manifest digest. When a
workspace root is supplied, it also re-reads every hashed artifact with
no-follow traversal and checks its current size and SHA-256 digest. Missing,
unavailable, unsafe, or changed files fail workspace verification.

This detects edits, deletions, insertions, and reordering when the expected
chain root or manifest digest is retained independently. The verifier checks
internal consistency only: an attacker able to replace both the manifest and
its unanchored digest can create a new internally consistent manifest. Store
the digest in an independently controlled release record, signed attestation,
or append-only audit system when authenticity is required.

## Guarantees and non-guarantees

- The manifest is stable for the same assessment ID, source commit, references,
  and artifact bytes.
- Duplicate references are collapsed and entries are sorted by path.
- Missing, unsafe, symlinked, non-regular, or oversized artifacts are explicitly
  marked unavailable; they are not silently treated as evidence-free success.
- Evidence bytes are never copied into the provenance manifest.
- SHA-256 identifies bytes; it does not prove who created them, when they were
  created, or whether a finding is true.
- A source commit is recorded only when the caller supplies a full Git object ID;
  the library does not infer a commit from an untrusted environment.
- This is tamper-evident only when the root digest is anchored independently.
  It is not a digital signature, trusted timestamp, or immutable audit log.

Default per-artifact bound: 20 MiB. Maximum references: 100. Only workspace-
relative regular files are eligible.


## Detached signer authentication

An optional Ed25519 layer can sign the manifest's canonical SHA-256 digest.
The detached envelope binds the signature to the manifest digest, algorithm,
schema, and a fingerprint of the DER-encoded public key. Use
`aegis sign-evidence` to create the envelope and
`aegis verify-evidence-signature` to verify it. Install the optional
`signatures` extra to enable these commands.

The signing command first validates the linked manifest and can optionally
rehash all workspace artifacts. It refuses group/world-accessible private-key
files and creates the signature output exclusively with owner-only permissions.
The verification command can also rehash workspace artifacts when given
`--workspace-root`.

A valid signature authenticates the manifest digest to the corresponding
public key. It does not establish who owns that key: the verifier must obtain
the public key through an independently trusted channel. There is no trusted
timestamp, key revocation, certificate authority, or transparency log.
Signatures do not validate the truth or severity of findings. See
[EVIDENCE_SIGNATURES.md](EVIDENCE_SIGNATURES.md) for key handling and examples.
