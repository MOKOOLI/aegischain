"""Explicit trust policy for detached evidence-signing keys.

A valid Ed25519 signature is not sufficient: the verifier must also consult an
independently provisioned registry and reject unknown or revoked keys.
"""
from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .evidence_signatures import verify_evidence_signature

_SCHEMA = "aegischain-trusted-evidence-keys-v1"
_MAX_REGISTRY_BYTES = 65_536
_MAX_KEYS = 256


class EvidenceTrustPolicyError(ValueError):
    """The trusted-key registry is malformed or violates policy."""


def public_key_fingerprint(public_key: Ed25519PublicKey) -> str:
    """Return the lowercase SHA-256 fingerprint used by signature envelopes."""
    if not isinstance(public_key, Ed25519PublicKey):
        raise EvidenceTrustPolicyError("an Ed25519 public key is required")
    encoded = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(encoded).hexdigest()


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise EvidenceTrustPolicyError("duplicate registry key")
        result[key] = value
    return result


def load_trusted_key_registry(raw: bytes) -> dict[str, Any]:
    """Parse a bounded, duplicate-free registry with explicit key states."""
    if not isinstance(raw, bytes) or not 1 <= len(raw) <= _MAX_REGISTRY_BYTES:
        raise EvidenceTrustPolicyError("registry size is outside policy")
    try:
        registry = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
    except (UnicodeError, json.JSONDecodeError, RecursionError):
        raise EvidenceTrustPolicyError("registry is not valid JSON") from None
    if not isinstance(registry, dict) or set(registry) != {"schema", "keys"}:
        raise EvidenceTrustPolicyError("registry schema is invalid")
    if registry.get("schema") != _SCHEMA or not isinstance(registry.get("keys"), list):
        raise EvidenceTrustPolicyError("registry schema is invalid")
    entries = registry["keys"]
    if len(entries) > _MAX_KEYS:
        raise EvidenceTrustPolicyError("registry exceeds key-count policy")
    seen: set[str] = set()
    normalized: list[dict[str, str]] = []
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {"key_id", "status", "purpose"}:
            raise EvidenceTrustPolicyError("key entry schema is invalid")
        key_id = entry.get("key_id")
        status = entry.get("status")
        purpose = entry.get("purpose")
        if (not isinstance(key_id, str) or len(key_id) != 64
                or any(c not in "0123456789abcdef" for c in key_id)):
            raise EvidenceTrustPolicyError("key fingerprint is invalid")
        if key_id in seen:
            raise EvidenceTrustPolicyError("duplicate key fingerprint")
        if not isinstance(status, str) or status not in {"active", "revoked"}:
            raise EvidenceTrustPolicyError("key status is invalid")
        if purpose != "evidence-signing":
            raise EvidenceTrustPolicyError("key purpose is invalid")
        seen.add(key_id)
        normalized.append({"key_id": key_id, "status": status, "purpose": purpose})
    return {"schema": _SCHEMA, "keys": normalized}


def verify_evidence_signature_with_registry(
    manifest: Mapping[str, Any],
    envelope: Mapping[str, Any],
    public_key: Ed25519PublicKey,
    registry: Mapping[str, Any],
) -> bool:
    """Verify integrity, signature, key pin, purpose, and non-revoked status.

    The registry must be provisioned through a trusted channel. This function
    deliberately accepts no implicit clock or remote lookup; revocation and key
    rotation take effect when the caller supplies an updated trusted registry.
    """
    try:
        parsed = load_trusted_key_registry(
            json.dumps(registry, sort_keys=True, separators=(",", ":")).encode("utf-8")
        )
    except (TypeError, ValueError, UnicodeError, RecursionError):
        return False
    key_id = public_key_fingerprint(public_key)
    matching = [entry for entry in parsed["keys"] if entry["key_id"] == key_id]
    if len(matching) != 1 or matching[0]["status"] != "active":
        return False
    if not isinstance(envelope, Mapping) or envelope.get("key_id") != key_id:
        return False
    return verify_evidence_signature(manifest, envelope, public_key)
