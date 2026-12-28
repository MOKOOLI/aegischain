# Trusted evidence-signing key registry

AegisChain's detached Ed25519 signature proves that a manifest digest was
signed by the private key corresponding to a public key. It does **not** make
that public key trusted. This optional policy layer lets an offline verifier
pin an independently provisioned public-key fingerprint and reject unknown
or revoked signers.

## Registry format

The registry is strict JSON with exactly two top-level fields:

- `schema`: `aegischain-trusted-evidence-keys-v1`
- `keys`: at most 256 entries, each containing exactly `key_id`, `status`,
  and `purpose`

Each `key_id` is the lowercase SHA-256 fingerprint of the DER-encoded
SubjectPublicKeyInfo public key. `status` is `active` or `revoked`;
`purpose` must be `evidence-signing`. Duplicate JSON properties, duplicate
fingerprints, unknown fields, malformed fingerprints, unsupported purposes,
and oversized registries are rejected.

Example (replace the placeholder with a fingerprint verified out of band):

```json
{
  "schema": "aegischain-trusted-evidence-keys-v1",
  "keys": [
    {
      "key_id": "REPLACE_WITH_64_LOWERCASE_HEX_CHARACTERS",
      "status": "active",
      "purpose": "evidence-signing"
    }
  ]
}
```

## Verification API

The Python API is available from `aegischain.evidence_trust`:

- `load_trusted_key_registry(raw_bytes)` validates and normalizes registry
  bytes.
- `public_key_fingerprint(public_key)` computes the pinned fingerprint.
- `verify_evidence_signature_with_registry(manifest, envelope, public_key,
  registry)` requires an active matching key and then verifies the manifest
  integrity and Ed25519 signature.

The registry must be provisioned through a trusted channel independent of the
manifest and signature. Do not download a registry from the same untrusted
source as the evidence being verified. Protect registry updates with the
operator's existing change-control process.

## Rotation and revocation

For planned rotation, provision the new public-key fingerprint as active
before switching signers. Retain the old key as active only for the period
required by the verification policy, then mark it revoked. For compromise,
mark the fingerprint revoked and distribute the updated registry through the
trusted administrative channel. A revoked key fails verification even when
its mathematical signature is valid.

This implementation intentionally has no implicit clock, remote key lookup,
PKI, certificate authority, trusted timestamp, or automatic key distribution.
Revocation applies relative to the registry snapshot supplied by the verifier;
it cannot retroactively prove when a signature was created. Keep dated,
access-controlled registry snapshots in the organization's audit process if
historical verification is required.

## Limits

- A registry is only as trustworthy as its provisioning and update channel.
- A valid signature plus an active pin authenticates the manifest digest to
  the provisioned key; it does not establish a human identity by itself.
- It does not prove that findings are correct, exploitable, or correctly
  prioritized.
- This module is a Python verification API; it does not yet add a CLI registry
  option or automatically load a registry during normal report generation.
- No key custody service, HSM, PKI, timestamping authority, or transparency
  service is introduced.
