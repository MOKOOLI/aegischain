import hashlib
import json

import pytest

from aegischain.adapter import AdapterStatus
from aegischain.execution import AdapterExecution, AssessmentResult, write_assessment_result
from aegischain.evidence_provenance import (
    build_evidence_manifest,
    serialize_evidence_manifest,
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
    assert artifact == {
        "path": "trace.json",
        "status": "hashed",
        "sha256": hashlib.sha256(content).hexdigest(),
        "size_bytes": len(content),
    }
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


def test_unavailable_artifact_is_explicit(tmp_path):
    root = tmp_path / "workspace"
    root.mkdir()

    result = build_evidence_manifest("a", root, ["missing.json"])

    assert result["artifacts"] == [{
        "path": "missing.json",
        "status": "unavailable",
        "reason": "unreadable_or_out_of_policy",
    }]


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
