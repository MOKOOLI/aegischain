import json
import os

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key

from aegischain.cli import main as cli_main
from aegischain.evidence_provenance import build_evidence_manifest, serialize_evidence_manifest
from aegischain.evidence_signatures import (
    EvidenceSignatureError,
    load_ed25519_private_key,
    load_ed25519_public_key,
    serialize_evidence_signature,
    sign_evidence_manifest,
    verify_evidence_signature,
)


def _key_pair():
    private = Ed25519PrivateKey.generate()
    private_pem = private.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    public_pem = private.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return private, private_pem, private.public_key(), public_pem


def _manifest(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "evidence.json").write_text('{"fixture":"local"}', encoding="utf-8")
    return workspace, build_evidence_manifest("signed-fixture", workspace, ["evidence.json"])


def test_ed25519_sign_and_verify_manifest(tmp_path):
    _, manifest = _manifest(tmp_path)
    private, _, public, _ = _key_pair()
    envelope = sign_evidence_manifest(manifest, private)

    assert envelope["algorithm"] == "Ed25519"
    assert envelope["manifest_digest"] == manifest["manifest_digest"]
    assert verify_evidence_signature(manifest, envelope, public) is True
    assert serialize_evidence_signature(envelope).endswith("\n")


def test_signature_rejects_modified_manifest_wrong_key_and_tampered_envelope(tmp_path):
    _, manifest = _manifest(tmp_path)
    private, _, public, _ = _key_pair()
    _, _, other_public, _ = _key_pair()
    envelope = sign_evidence_manifest(manifest, private)

    altered_manifest = dict(manifest)
    altered_manifest["assessment_id"] = "different-assessment"
    assert verify_evidence_signature(altered_manifest, envelope, public) is False
    assert verify_evidence_signature(manifest, envelope, other_public) is False

    altered_envelope = dict(envelope)
    altered_envelope["manifest_digest"] = "0" * 64
    assert verify_evidence_signature(manifest, altered_envelope, public) is False

    altered_envelope = dict(envelope)
    altered_envelope["signature"] = "not-base64!"
    assert verify_evidence_signature(manifest, altered_envelope, public) is False


def test_signer_refuses_internally_invalid_manifest(tmp_path):
    _, manifest = _manifest(tmp_path)
    private, _, _, _ = _key_pair()
    manifest["chain_root"] = "0" * 64
    with pytest.raises(EvidenceSignatureError, match="integrity"):
        sign_evidence_manifest(manifest, private)


def test_key_loaders_reject_wrong_algorithm_and_oversized_input():
    rsa_key = generate_private_key(public_exponent=65537, key_size=2048)
    rsa_pem = rsa_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    with pytest.raises(EvidenceSignatureError, match="Ed25519"):
        load_ed25519_private_key(rsa_pem)
    with pytest.raises(EvidenceSignatureError, match="policy"):
        load_ed25519_public_key(b"x" * 16_385)
    with pytest.raises(EvidenceSignatureError):
        load_ed25519_public_key(b"not a PEM key")


def test_cli_signs_and_verifies_detached_signature_without_overwriting(tmp_path, monkeypatch, capsys):
    workspace, manifest = _manifest(tmp_path)
    _, private_pem, _, public_pem = _key_pair()
    manifest_path = tmp_path / "evidence-manifest.json"
    manifest_path.write_text(serialize_evidence_manifest(manifest), encoding="utf-8")
    private_path = tmp_path / "private.pem"
    private_path.write_bytes(private_pem)
    private_path.chmod(0o600)
    public_path = tmp_path / "public.pem"
    public_path.write_bytes(public_pem)
    signature_path = tmp_path / "evidence-signature.json"

    monkeypatch.setattr(
        "sys.argv",
        [
            "aegis", "sign-evidence",
            "--manifest", str(manifest_path),
            "--private-key", str(private_path),
            "--signature-output", str(signature_path),
            "--workspace-root", str(workspace),
        ],
    )
    assert cli_main() == 0
    assert json.loads(capsys.readouterr().out)["signature_created"] is True
    assert signature_path.stat().st_mode & 0o777 == 0o600

    assert cli_main() == 2
    assert "output path" in capsys.readouterr().err

    monkeypatch.setattr(
        "sys.argv",
        [
            "aegis", "verify-evidence-signature",
            "--manifest", str(manifest_path),
            "--signature", str(signature_path),
            "--public-key", str(public_path),
            "--workspace-root", str(workspace),
        ],
    )
    assert cli_main() == 0
    assert json.loads(capsys.readouterr().out)["signature_verified"] is True

    signature_path.write_text('{"tampered":true}', encoding="utf-8")
    assert cli_main() == 2
    assert json.loads(capsys.readouterr().out)["signature_verified"] is False


def test_cli_refuses_insecure_private_key_permissions(tmp_path, monkeypatch, capsys):
    _, manifest = _manifest(tmp_path)
    _, private_pem, _, _ = _key_pair()
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(serialize_evidence_manifest(manifest), encoding="utf-8")
    private_path = tmp_path / "private.pem"
    private_path.write_bytes(private_pem)
    private_path.chmod(0o644)

    monkeypatch.setattr(
        "sys.argv",
        [
            "aegis", "sign-evidence",
            "--manifest", str(manifest_path),
            "--private-key", str(private_path),
            "--signature-output", str(tmp_path / "signature.json"),
        ],
    )
    assert cli_main() == 2
    assert "evidence signing failed" in capsys.readouterr().err
