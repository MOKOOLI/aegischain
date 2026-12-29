import hashlib
import json

import pytest

from aegischain.adapter import AdapterStatus
from aegischain.execution import AdapterExecution, AssessmentResult, write_assessment_result
from aegischain.cli import main as cli_main
from aegischain.evidence_provenance import (
    build_evidence_manifest,
    serialize_evidence_manifest,
    verify_evidence_manifest,
)


def test_hashes_artifact_without_copying_content(tmp_path):
    root = tmp_path / "workspace"
    root.mkdir()
    content = b"synthetic evidence only"
    (root / "trace.json").write_bytes(content)

    result = build_evidence_manifest(
        "assessment-1", root, ["trace.json"], source_commit="a" * 40
    )

    assert result["artifact_count"] == 1
    artifact = result["artifacts"][0]
    assert {key: artifact[key] for key in ("path", "status", "sha256", "size_bytes")} == {
        "path": "trace.json",
        "status": "hashed",
        "sha256": hashlib.sha256(content).hexdigest(),
        "size_bytes": len(content),
    }
    assert artifact["previous_entry_hash"] == "0" * 64
    assert verify_evidence_manifest(result, workspace_root=root) is True
    assert "synthetic evidence only" not in serialize_evidence_manifest(result)


def test_manifest_is_deterministic_and_deduplicates_refs(tmp_path):
    root = tmp_path / "workspace"
    root.mkdir()
    (root / "b.txt").write_text("b", encoding="utf-8")
    (root / "a.txt").write_text("a", encoding="utf-8")

    first = build_evidence_manifest("a", root, ["b.txt", "a.txt", "b.txt"])
    second = build_evidence_manifest("a", root, ["a.txt", "b.txt"])

    assert first == second
    assert serialize_evidence_manifest(first) == serialize_evidence_manifest(second)
    assert [item["path"] for item in first["artifacts"]] == ["a.txt", "b.txt"]
    assert verify_evidence_manifest(first) is True


def test_unavailable_artifact_is_explicit(tmp_path):
    root = tmp_path / "workspace"
    root.mkdir()

    result = build_evidence_manifest("a", root, ["missing.json"])

    artifact = result["artifacts"][0]
    assert artifact["path"] == "missing.json"
    assert artifact["status"] == "unavailable"
    assert artifact["reason"] == "unreadable_or_out_of_policy"
    assert verify_evidence_manifest(result) is True


def test_symlink_artifact_is_not_followed(tmp_path):
    root = tmp_path / "workspace"
    root.mkdir()
    outside = tmp_path / "secret.txt"
    outside.write_text("not evidence", encoding="utf-8")
    (root / "link.txt").symlink_to(outside)

    result = build_evidence_manifest("a", root, ["link.txt"])

    assert result["artifacts"][0]["status"] == "unavailable"
    assert "sha256" not in result["artifacts"][0]


@pytest.mark.parametrize("ref", ["../outside", "/etc/passwd", "folder/../../secret"])
def test_rejects_unsafe_artifact_reference(tmp_path, ref):
    root = tmp_path / "workspace"
    root.mkdir()

    result = build_evidence_manifest("a", root, [ref])

    assert result["artifacts"][0]["status"] == "unavailable"
    assert result["artifacts"][0]["reason"] == "unsafe_reference"


def test_rejects_invalid_commit_and_limits(tmp_path):
    root = tmp_path / "workspace"
    root.mkdir()
    with pytest.raises(ValueError, match="source_commit"):
        build_evidence_manifest("a", root, [], source_commit="not-a-commit")
    with pytest.raises(ValueError, match="max_artifact_bytes"):
        build_evidence_manifest("a", root, [], max_artifact_bytes=True)


def test_assessment_writer_emits_evidence_manifest(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "trace.json").write_text('{"event":"synthetic"}', encoding="utf-8")
    result = AssessmentResult(
        assessment_id="assessment-writer",
        scope_description="Synthetic local fixture",
        target_count=1,
        target_kinds=("artifact",),
        execution_status="completed",
        coverage={},
        executions=(
            AdapterExecution(
                domain="data_science_ml",
                adapter_name="fixture-adapter",
                adapter_version="1.0",
                status=AdapterStatus.COMPLETED,
                evidence_artifacts=("trace.json",),
            ),
        ),
        findings=(),
    )

    outputs = write_assessment_result(
        result, tmp_path / "reports", evidence_root=workspace, source_commit="b" * 40
    )

    assert "evidence-manifest.json" in outputs
    manifest = json.loads((tmp_path / "reports" / "evidence-manifest.json").read_text())
    assert manifest["source_commit"] == "b" * 40
    assert manifest["artifacts"][0]["status"] == "hashed"
    assert manifest["artifacts"][0]["path"] == "trace.json"



def test_verifier_detects_artifact_entry_tampering(tmp_path):
    root = tmp_path / "workspace"
    root.mkdir()
    (root / "trace.json").write_text('{"safe":true}', encoding="utf-8")
    manifest = build_evidence_manifest("chain-test", root, ["trace.json"])
    assert verify_evidence_manifest(manifest) is True

    tampered = json.loads(serialize_evidence_manifest(manifest))
    tampered["artifacts"][0]["sha256"] = "0" * 64
    assert verify_evidence_manifest(tampered) is False


def test_verifier_detects_chain_reordering_and_root_tampering(tmp_path):
    root = tmp_path / "workspace"
    root.mkdir()
    (root / "a.txt").write_text("a", encoding="utf-8")
    (root / "b.txt").write_text("b", encoding="utf-8")
    manifest = build_evidence_manifest("chain-test", root, ["a.txt", "b.txt"])

    reordered = json.loads(serialize_evidence_manifest(manifest))
    reordered["artifacts"].reverse()
    assert verify_evidence_manifest(reordered) is False

    wrong_root = json.loads(serialize_evidence_manifest(manifest))
    wrong_root["chain_root"] = "f" * 64
    assert verify_evidence_manifest(wrong_root) is False


def test_verifier_accepts_empty_chain_and_rejects_manifest_digest_tampering(tmp_path):
    root = tmp_path / "workspace"
    root.mkdir()
    manifest = build_evidence_manifest("empty-chain", root, [])
    assert manifest["chain_root"] == "0" * 64
    assert verify_evidence_manifest(manifest) is True

    tampered = dict(manifest)
    tampered["assessment_id"] = "other-assessment"
    assert verify_evidence_manifest(tampered) is False



def test_cli_verifies_valid_evidence_manifest_and_rejects_tampering(tmp_path, monkeypatch, capsys):
    root = tmp_path / "workspace"
    root.mkdir()
    (root / "trace.json").write_text('{"event":"fixture"}', encoding="utf-8")
    manifest = build_evidence_manifest("cli-verify", root, ["trace.json"])
    path = tmp_path / "evidence-manifest.json"
    path.write_text(serialize_evidence_manifest(manifest), encoding="utf-8")

    monkeypatch.setattr("sys.argv", ["aegis", "verify-evidence", "--manifest", str(path), "--workspace-root", str(root)])
    assert cli_main() == 0
    assert json.loads(capsys.readouterr().out)["integrity_verified"] is True

    (root / "trace.json").write_text('{"event":"modified"}', encoding="utf-8")
    assert cli_main() == 2
    assert json.loads(capsys.readouterr().out)["integrity_verified"] is False
    (root / "trace.json").write_text('{"event":"fixture"}', encoding="utf-8")

    altered = json.loads(path.read_text(encoding="utf-8"))
    altered["artifacts"][0]["size_bytes"] += 1
    path.write_text(json.dumps(altered), encoding="utf-8")
    assert cli_main() == 2
    assert json.loads(capsys.readouterr().out)["integrity_verified"] is False


def test_cli_rejects_duplicate_keys_and_symlinked_evidence_manifest(tmp_path, monkeypatch, capsys):
    path = tmp_path / "duplicate.json"
    path.write_text('{"schema_version":"1.1","schema_version":"1.1"}', encoding="utf-8")
    monkeypatch.setattr("sys.argv", ["aegis", "verify-evidence", "--manifest", str(path)])
    assert cli_main() == 2
    assert json.loads(capsys.readouterr().out)["integrity_verified"] is False

    target = tmp_path / "target.json"
    target.write_text("{}", encoding="utf-8")
    link = tmp_path / "link.json"
    link.symlink_to(target)
    monkeypatch.setattr("sys.argv", ["aegis", "verify-evidence", "--manifest", str(link)])
    assert cli_main() == 2
    assert json.loads(capsys.readouterr().out)["integrity_verified"] is False



def test_verifier_rehashes_current_workspace_artifact_bytes(tmp_path):
    root = tmp_path / "workspace"
    root.mkdir()
    artifact = root / "trace.json"
    artifact.write_text("original evidence", encoding="utf-8")
    manifest = build_evidence_manifest("rehash-test", root, ["trace.json"])
    assert verify_evidence_manifest(manifest, workspace_root=root) is True

    artifact.write_text("modified evidence", encoding="utf-8")
    assert verify_evidence_manifest(manifest, workspace_root=root) is False


def test_verifier_rejects_unavailable_artifact_when_workspace_verification_requested(tmp_path):
    root = tmp_path / "workspace"
    root.mkdir()
    manifest = build_evidence_manifest("missing-test", root, ["missing.json"])
    assert verify_evidence_manifest(manifest) is True
    assert verify_evidence_manifest(manifest, workspace_root=root) is False



def test_verifier_rejects_malformed_schema_types_and_entry_shapes(tmp_path):
    root = tmp_path / "workspace"
    root.mkdir()
    (root / "trace.txt").write_text("evidence", encoding="utf-8")
    manifest = build_evidence_manifest("schema-test", root, ["trace.txt"])

    invalid_count = dict(manifest)
    invalid_count["artifact_count"] = True
    assert verify_evidence_manifest(invalid_count) is False

    invalid_commit = dict(manifest)
    invalid_commit["source_commit"] = "not-a-full-commit"
    assert verify_evidence_manifest(invalid_commit) is False

    invalid_entry = json.loads(serialize_evidence_manifest(manifest))
    invalid_entry["artifacts"][0]["unexpected"] = "extra"
    assert verify_evidence_manifest(invalid_entry) is False
