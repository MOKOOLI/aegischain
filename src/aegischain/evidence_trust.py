"""Explicit trust policy for detached evidence-signing keys.

A valid Ed25519 signature is not sufficient: the verifier must also consult an
independently provisioned registry and reject unknown, revoked, or rolled-back
key policy snapshots.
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
_MAX_REGISTRY_VERSION = 2**63 - 1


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


def _canonical_registry_bytes(registry: Mapping[str, Any]) -> bytes:
    return json.dumps(
        registry, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("utf-8")


def trusted_registry_digest(registry: Mapping[str, Any]) -> str:
    """Return a stable SHA-256 digest of a validated, normalized registry."""
    parsed = load_trusted_key_registry(_canonical_registry_bytes(registry))
    return hashlib.sha256(_canonical_registry_bytes(parsed)).hexdigest()


def load_trusted_key_registry(raw: bytes) -> dict[str, Any]:
    """Parse a bounded, duplicate-free, versioned registry."""
    if not isinstance(raw, bytes) or not 1 <= len(raw) <= _MAX_REGISTRY_BYTES:
        raise EvidenceTrustPolicyError("registry size is outside policy")
    try:
        registry = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
    except (UnicodeError, json.JSONDecodeError, RecursionError):
        raise EvidenceTrustPolicyError("registry is not valid JSON") from None
    if not isinstance(registry, dict) or set(registry) != {"schema", "registry_version", "keys"}:
        raise EvidenceTrustPolicyError("registry schema is invalid")
    if registry.get("schema") != _SCHEMA or not isinstance(registry.get("keys"), list):
        raise EvidenceTrustPolicyError("registry schema is invalid")
    version = registry.get("registry_version")
    if (isinstance(version, bool) or not isinstance(version, int)
            or not 1 <= version <= _MAX_REGISTRY_VERSION):
        raise EvidenceTrustPolicyError("registry version is invalid")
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
    normalized.sort(key=lambda item: item["key_id"])
    return {"schema": _SCHEMA, "registry_version": version, "keys": normalized}


def verify_evidence_signature_with_registry(
    manifest: Mapping[str, Any],
    envelope: Mapping[str, Any],
    public_key: Ed25519PublicKey,
    registry: Mapping[str, Any],
    *,
    minimum_registry_version: int = 1,
    expected_registry_digest: str | None = None,
) -> bool:
    """Verify signer trust against a version floor and optional exact digest.

    The registry and the caller's version floor/digest must be provisioned
    independently. Persist the highest accepted version outside the evidence
    bundle; otherwise an attacker able to roll back both files can also roll
    back the policy state. No implicit clock or remote lookup is performed.
    """
    try:
        parsed = load_trusted_key_registry(_canonical_registry_bytes(registry))
    except (TypeError, ValueError, UnicodeError, RecursionError):
        return False
    if (isinstance(minimum_registry_version, bool)
            or not isinstance(minimum_registry_version, int)
            or minimum_registry_version < 1):
        return False
    if parsed["registry_version"] < minimum_registry_version:
        return False
    if expected_registry_digest is not None:
        if (not isinstance(expected_registry_digest, str)
                or len(expected_registry_digest) != 64
                or any(c not in "0123456789abcdef" for c in expected_registry_digest)
                or trusted_registry_digest(parsed) != expected_registry_digest):
            return False
    try:
        key_id = public_key_fingerprint(public_key)
    except EvidenceTrustPolicyError:
        return False
    matching = [entry for entry in parsed["keys"] if entry["key_id"] == key_id]
    if len(matching) != 1 or matching[0]["status"] != "active":
        return False
    if not isinstance(envelope, Mapping) or envelope.get("key_id") != key_id:
        return False
    return verify_evidence_signature(manifest, envelope, public_key)
