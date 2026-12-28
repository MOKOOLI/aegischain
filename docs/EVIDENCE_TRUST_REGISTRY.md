# Trusted evidence-signing key registry

AegisChain's detached Ed25519 signature proves that a manifest digest was
signed by the private key corresponding to a public key. It does **not** make
that public key trusted. This offline policy layer pins an independently
provisioned public-key fingerprint and rejects unknown or revoked signers.

## Versioned registry format

The registry is strict JSON with exactly three top-level fields:

- `schema`: `aegischain-trusted-evidence-keys-v1`
- `registry_version`: a positive, monotonically increasing integer
- `keys`: at most 256 entries, each containing exactly `key_id`, `status`,
  and `purpose`

Each `key_id` is the lowercase SHA-256 fingerprint of the DER-encoded
SubjectPublicKeyInfo public key. `status` is `active` or `revoked`;
`purpose` must be `evidence-signing`. Duplicate JSON properties, duplicate
fingerprints, unknown fields, malformed fingerprints, unsupported purposes,
invalid versions, and oversized registries are rejected.

Example:

```json
{
  "schema": "aegischain-trusted-evidence-keys-v1",
  "registry_version": 1,
  "keys": [
    {
      "key_id": "REPLACE_WITH_64_LOWERCASE_HEX_CHARACTERS",
      "status": "active",
      "purpose": "evidence-signing"
    }
  ]
}
```

## Verification API and CLI

The Python API is available from `aegischain.evidence_trust`:

- `load_trusted_key_registry(raw_bytes)` validates and normalizes registry
  bytes.
- `public_key_fingerprint(public_key)` computes the pinned fingerprint.
- `trusted_registry_digest(registry)` returns a stable SHA-256 digest of the
  normalized registry; key entries are sorted by fingerprint before hashing, so
  entry order does not change the digest.
- `verify_evidence_signature_with_registry(...)` requires an active matching
  key, a minimum registry version, an optional exact registry digest, and a
  valid manifest integrity chain and Ed25519 signature.

CLI verification requires an independently maintained version floor:

```bash
aegis verify-evidence-trusted \
  --manifest build/report/evidence-manifest.json \
  --signature build/report/evidence-signature.json \
  --public-key /trusted/keys/evidence-signing-public.pem \
  --trusted-keys /trusted/policy/evidence-keys.json \
  --minimum-registry-version 7 \
  --workspace-root .
```

Optionally pin the exact normalized registry snapshot:

```bash
aegis verify-evidence-trusted ... \
  --minimum-registry-version 7 \
  --expected-registry-digest <64-character-lowercase-sha256>
```

The version floor must be retained independently of the evidence bundle and
registry file (for example, in a protected deployment configuration or
operator-controlled record). Update that floor whenever a newer trusted
registry is accepted. An optional exact digest provides stronger pinning of
the expected snapshot. A version floor alone cannot detect tampering that
changes registry contents without decreasing its version; use the exact digest
when that threat is in scope.

The registry must be provisioned through a trusted channel independent of the
manifest and signature. Do not download a registry from the same untrusted
source as the evidence being verified. Protect registry updates and the
version floor with the operator's existing change-control process.

## Rotation, revocation, and rollback

For planned rotation, increment `registry_version`, provision the new
public-key fingerprint as active before switching signers, and retain the old
key only for the required verification period. For compromise, increment the
version, mark the fingerprint revoked, and distribute the updated registry
through the trusted administrative channel. A revoked key fails verification
even when its mathematical signature is valid.

The verifier rejects any registry below `--minimum-registry-version`. Keep
the highest accepted version outside the evidence bundle; otherwise an
attacker able to roll back both the registry and the stored version floor can
also roll back the policy state. Exact digest pinning can bind verification to
one known registry snapshot.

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
- This is an opt-in CLI and Python verification policy; normal report
  generation does not automatically load a registry.
- No key custody service, HSM, PKI, timestamping authority, or transparency
  service is introduced.
