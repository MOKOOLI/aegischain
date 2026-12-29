"""Detached Ed25519 signatures for independently verifiable evidence manifests.

The signature authenticates the canonical manifest digest to a public key.
Trust in that key must be established out of band by the verifier.
"""
from __future__ import annotations

import base64
import hashlib
import json
from typing import Any, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .evidence_provenance import verify_evidence_manifest

_SCHEMA = "aegischain-evidence-signature-v1"
_DOMAIN = b"AegisChain Evidence Manifest Signature v1\x00"
_MAX_SIGNATURE_BYTES = 16_384


class EvidenceSignatureError(ValueError):
    """An evidence signature or key failed validation."""


def _canonical(value: Mapping[str, Any]) -> bytes:
    try:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeError):
        raise EvidenceSignatureError("signature payload is not canonical JSON") from None


def _public_key_id(public_key: Ed25519PublicKey) -> str:
    encoded = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(encoded).hexdigest()


def _message(manifest_digest: str) -> bytes:
    if (
        not isinstance(manifest_digest, str)
        or len(manifest_digest) != 64
        or any(char not in "0123456789abcdef" for char in manifest_digest)
    ):
        raise EvidenceSignatureError("manifest digest must be lowercase SHA-256 hexadecimal")
    return _DOMAIN + bytes.fromhex(manifest_digest)


def load_ed25519_private_key(pem: bytes) -> Ed25519PrivateKey:
    if not isinstance(pem, bytes) or not 1 <= len(pem) <= _MAX_SIGNATURE_BYTES:
        raise EvidenceSignatureError("private key input exceeds policy")
    try:
        key = serialization.load_pem_private_key(pem, password=None)
    except (TypeError, ValueError):
        raise EvidenceSignatureError("private key must be an unencrypted PEM Ed25519 key") from None
    if not isinstance(key, Ed25519PrivateKey):
        raise EvidenceSignatureError("private key must use Ed25519")
    return key


def load_ed25519_public_key(pem: bytes) -> Ed25519PublicKey:
    if not isinstance(pem, bytes) or not 1 <= len(pem) <= _MAX_SIGNATURE_BYTES:
        raise EvidenceSignatureError("public key input exceeds policy")
    try:
        key = serialization.load_pem_public_key(pem)
    except (TypeError, ValueError):
        raise EvidenceSignatureError("public key must be a PEM Ed25519 key") from None
    if not isinstance(key, Ed25519PublicKey):
        raise EvidenceSignatureError("public key must use Ed25519")
    return key


def sign_evidence_manifest(
    manifest: Mapping[str, Any], private_key: Ed25519PrivateKey
) -> dict[str, object]:
    """Sign a verified manifest digest with an Ed25519 private key."""
    if not isinstance(private_key, Ed25519PrivateKey):
        raise EvidenceSignatureError("an Ed25519 private key is required")
    if not verify_evidence_manifest(manifest):
        raise EvidenceSignatureError("evidence manifest integrity validation failed")
    digest = manifest.get("manifest_digest")
    message = _message(digest)
    public_key = private_key.public_key()
    signature = private_key.sign(message)
    return {
        "schema": _SCHEMA,
        "algorithm": "Ed25519",
        "key_id": _public_key_id(public_key),
        "manifest_digest": digest,
        "signature": base64.b64encode(signature).decode("ascii"),
    }


def verify_evidence_signature(
    manifest: Mapping[str, Any],
    envelope: Mapping[str, Any],
    public_key: Ed25519PublicKey,
) -> bool:
    """Verify manifest integrity and detached signature against a caller-trusted key."""
    if not isinstance(public_key, Ed25519PublicKey):
        return False
    if not verify_evidence_manifest(manifest):
        return False
    required = {"schema", "algorithm", "key_id", "manifest_digest", "signature"}
    if not isinstance(envelope, Mapping) or set(envelope) != required:
        return False
    if envelope.get("schema") != _SCHEMA or envelope.get("algorithm") != "Ed25519":
        return False
    digest = manifest.get("manifest_digest")
    if envelope.get("manifest_digest") != digest:
        return False
    if envelope.get("key_id") != _public_key_id(public_key):
        return False
    encoded = envelope.get("signature")
    if not isinstance(encoded, str) or len(encoded) > 256:
        return False
    try:
        signature = base64.b64decode(encoded, validate=True)
        if len(signature) != 64:
            return False
        public_key.verify(signature, _message(digest))
        return True
    except (ValueError, InvalidSignature, EvidenceSignatureError):
        return False


def serialize_evidence_signature(envelope: Mapping[str, Any]) -> str:
    """Serialize a detached signature envelope deterministically."""
    return _canonical(envelope).decode("utf-8") + "\n"
