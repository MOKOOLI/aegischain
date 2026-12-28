import json

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from aegischain.evidence_provenance import build_evidence_manifest
from aegischain.evidence_signatures import sign_evidence_manifest
from aegischain.evidence_trust import (
    EvidenceTrustPolicyError,
    load_trusted_key_registry,
    public_key_fingerprint,
    verify_evidence_signature_with_registry,
)


SCHEMA = "aegischain-trusted-evidence-keys-v1"


def _fixture(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "proof.json").write_text('{"local":true}', encoding="utf-8")
    manifest = build_evidence_manifest("trust-policy-test", workspace, ["proof.json"])
    private = Ed25519PrivateKey.generate()
    public = private.public_key()
    envelope = sign_evidence_manifest(manifest, private)
    return manifest, public, envelope


def _registry(key_id, status="active"):
    return {"schema": SCHEMA, "keys": [
        {"key_id": key_id, "status": status, "purpose": "evidence-signing"}
    ]}


def test_trusted_active_key_verifies_signature(tmp_path):
    manifest, public, envelope = _fixture(tmp_path)
    registry = _registry(public_key_fingerprint(public))
    assert verify_evidence_signature_with_registry(manifest, envelope, public, registry)


def test_unknown_and_revoked_keys_are_rejected(tmp_path):
    manifest, public, envelope = _fixture(tmp_path)
    key_id = public_key_fingerprint(public)
    assert not verify_evidence_signature_with_registry(
        manifest, envelope, public, _registry("0" * 64)
    )
    assert not verify_evidence_signature_with_registry(
        manifest, envelope, public, _registry(key_id, "revoked")
    )


def test_registry_rejects_duplicate_keys_and_unknown_fields():
    key_id = "a" * 64
    duplicate = {"schema": SCHEMA, "keys": [
        {"key_id": key_id, "status": "active", "purpose": "evidence-signing"},
        {"key_id": key_id, "status": "revoked", "purpose": "evidence-signing"},
    ]}
    with pytest.raises(EvidenceTrustPolicyError, match="duplicate"):
        load_trusted_key_registry(json.dumps(duplicate).encode())
    with pytest.raises(EvidenceTrustPolicyError, match="schema"):
        load_trusted_key_registry(json.dumps({"schema": SCHEMA, "keys": [], "extra": 1}).encode())


def test_registry_rejects_duplicate_json_fields_and_oversized_input():
    with pytest.raises(EvidenceTrustPolicyError, match="duplicate"):
        load_trusted_key_registry(
            b'{"schema":"aegischain-trusted-evidence-keys-v1","schema":"other","keys":[]}'
        )
    with pytest.raises(EvidenceTrustPolicyError, match="size"):
        load_trusted_key_registry(b"x" * 65_537)


def test_registry_rejects_invalid_status_and_purpose():
    key_id = "b" * 64
    with pytest.raises(EvidenceTrustPolicyError, match="status"):
        load_trusted_key_registry(json.dumps(_registry(key_id, ["active"])).encode())
    wrong_purpose = {"schema": SCHEMA, "keys": [
        {"key_id": key_id, "status": "active", "purpose": "approval-hmac"}
    ]}
    with pytest.raises(EvidenceTrustPolicyError, match="purpose"):
        load_trusted_key_registry(json.dumps(wrong_purpose).encode())
