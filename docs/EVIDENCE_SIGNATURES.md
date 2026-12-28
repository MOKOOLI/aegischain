# Detached Ed25519 evidence signatures

AegisChain can produce a detached Ed25519 signature over the SHA-256
`manifest_digest` of an internally valid evidence manifest. This adds
cryptographic signer authentication to the existing content-addressed,
linked SHA-256 evidence chain.

## Optional dependency

Install the optional signing extra:

```bash
python -m pip install -e ".[signatures]"
```

The core package remains dependency-free. The signing module is imported only
when one of the signature commands is invoked.

## Key handling

Generate an Ed25519 key pair with a trusted local OpenSSL installation:

```bash
umask 077
openssl genpkey -algorithm ED25519 -out evidence-signing-private.pem
openssl pkey -in evidence-signing-private.pem -pubout -out evidence-signing-public.pem
chmod 600 evidence-signing-private.pem
chmod 644 evidence-signing-public.pem
```

Keep the private key outside the repository and outside evidence workspaces.
Back it up using an independently managed secure process. The CLI refuses
private-key files that are not regular files with owner-only permissions.
Encrypted private PEM keys are not currently supported by the CLI.

## Sign a manifest

```bash
aegis sign-evidence \
  --manifest build/report/evidence-manifest.json \
  --private-key /secure/path/evidence-signing-private.pem \
  --signature-output build/report/evidence-signature.json \
  --workspace-root .
```

The command verifies the manifest and, when `--workspace-root` is supplied,
re-reads each hashed artifact through no-follow workspace traversal before
signing. The detached output is created exclusively with mode 0600; an existing
destination is never overwritten.

## Verify the signature

```bash
aegis verify-evidence-signature \
  --manifest build/report/evidence-manifest.json \
  --signature build/report/evidence-signature.json \
  --public-key /trusted/keys/evidence-signing-public.pem \
  --workspace-root .
```

Exit code 0 means the manifest's internal integrity and detached Ed25519
signature are valid against the supplied public key. If a workspace root is
provided, artifact bytes are also rehashed. Exit code 2 means verification
failed or the optional dependency is unavailable.

## Trust model and limits

- The signature uses domain-separated Ed25519 over the 32-byte manifest digest.
- The envelope records the algorithm, digest, signature, schema, and SHA-256
  fingerprint of the DER-encoded public key.
- The verifier must obtain and trust the public key independently. A public key
  supplied alongside an untrusted manifest is not a trust anchor.
- The signature proves possession of the corresponding private key at signing
  time; it does not prove a real-world identity unless the key is bound to that
  identity through a separate trusted process.
- There is no trusted timestamp, revocation service, certificate authority,
  remote key custody, or immutable transparency log.
- Ed25519 signatures authenticate the manifest digest, not the truth,
  severity, or exploitability of findings.
- Key rotation and revocation remain operational responsibilities.

Never commit private keys, seed phrases, or signing credentials. The signing
key is distinct from approval HMAC keys and must not be reused for approvals.


## Trusted signer registry

Signature verification against a supplied public key proves only that the
matching private key signed the manifest. For workflows that need an explicit
trust decision, AegisChain also supports a caller-provisioned trusted-key
registry. The registry is a small, bounded JSON document with an exact schema:

```json
{
  "schema": "aegischain-trusted-evidence-keys-v1",
  "registry_version": 1,
  "keys": [
    {
      "key_id": "<64-character lowercase SHA-256 public-key fingerprint>",
      "status": "active",
      "purpose": "evidence-signing"
    }
  ]
}
```

Obtain the fingerprint from the public key using
`public_key_fingerprint` in `aegischain.evidence_trust`. Provision the
registry through a separate trusted administrative channel; do not accept a
registry delivered alongside an untrusted report as proof of trust.

Verify using:

```bash
aegis verify-evidence-trusted \\
  --manifest build/report/evidence-manifest.json \\
  --signature build/report/evidence-signature.json \\
  --public-key /trusted/keys/evidence-signing-public.pem \\
  --trusted-keys /trusted/policy/evidence-keys.json \\
  --minimum-registry-version 7 \\
  --workspace-root .
```

Only an exact fingerprint with purpose `evidence-signing` and status
`active` is accepted. Unknown keys, revoked keys, duplicate entries, duplicate
JSON fields, malformed schemas, and oversized registries fail closed. The
registry is limited to 64 KiB and 256 keys.

Key rotation is performed by adding the replacement public-key fingerprint to
the trusted registry and distributing the updated registry through the
independent trust channel. Revocation is performed by changing the old key's
status to `revoked`; verifiers must receive the updated registry before that
revocation can take effect. This is a local policy mechanism, not a PKI,
transparency service, trusted timestamp, or automatic revocation feed. It
does not establish the real-world identity of a key owner.


### Registry rollback protection

Trusted-key registries carry a monotonically increasing `registry_version`.
The strict CLI requires `--minimum-registry-version`, which must be retained
independently of the evidence bundle and registry file. The verifier rejects
older snapshots. For exact snapshot pinning, pass
`--expected-registry-digest` using the lowercase SHA-256 value returned by
`trusted_registry_digest`.

Increment the version for every policy update, including key addition,
rotation, and revocation. A version floor alone does not detect same-version
content tampering; pin the exact digest when the expected registry snapshot
must be immutable. If an attacker can roll back both the registry and the
independently stored floor, rollback remains possible. The trust anchor is the
operator-controlled floor/digest and the trusted channel used to provision it.
