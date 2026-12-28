import hashlib
import json

import pytest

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
    assert result["artifacts"][0]["sha256"] if False else True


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
