"""Deterministic, content-addressed provenance for local assessment evidence.

Only hashes and bounded metadata are emitted; evidence bytes are never copied
into the manifest. Reads use descriptor-relative O_NOFOLLOW traversal.
"""
from __future__ import annotations

from hashlib import sha256
import json
from pathlib import Path
import re
from typing import Iterable

from .secure_io import SecureIOError, read_workspace_file

MAX_EVIDENCE_ITEMS = 100
DEFAULT_MAX_ARTIFACT_BYTES = 20 * 1024 * 1024
_COMMIT_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")


def build_evidence_manifest(
    assessment_id: str,
    workspace_root: str | Path,
    artifact_refs: Iterable[str],
    *,
    source_commit: str | None = None,
    max_artifact_bytes: int = DEFAULT_MAX_ARTIFACT_BYTES,
) -> dict[str, object]:
    """Build a stable manifest for workspace-relative evidence references.

    Missing, unsafe, oversized, or non-regular artifacts are recorded as
    unavailable. They are never silently omitted or followed through symlinks.
    """
    if not isinstance(assessment_id, str) or not assessment_id.strip():
        raise ValueError("assessment_id must be a non-empty string")
    if source_commit is not None and (
        not isinstance(source_commit, str) or not _COMMIT_RE.fullmatch(source_commit)
    ):
        raise ValueError("source_commit must be a full 40- or 64-character hexadecimal SHA")
    if isinstance(max_artifact_bytes, bool) or not isinstance(max_artifact_bytes, int) or max_artifact_bytes < 0:
        raise ValueError("max_artifact_bytes must be a non-negative integer")

    refs = list(artifact_refs)
    if len(refs) > MAX_EVIDENCE_ITEMS:
        raise ValueError("evidence artifact count exceeds policy limit")
    if any(not isinstance(ref, str) or not ref.strip() for ref in refs):
        raise ValueError("evidence references must be non-empty strings")

    entries: list[dict[str, object]] = []
    for ref in sorted(set(refs)):
        candidate = Path(ref)
        if candidate.is_absolute() or not candidate.parts or any(
            part in {"", ".", ".."} for part in candidate.parts
        ) or any(ord(char) < 32 for char in ref):
            entries.append({"path": ref[:512], "status": "unavailable", "reason": "unsafe_reference"})
            continue
        try:
            content = read_workspace_file(
                ref, workspace_root, max_bytes=max_artifact_bytes
            )
        except (SecureIOError, OSError, ValueError):
            entries.append({"path": ref, "status": "unavailable", "reason": "unreadable_or_out_of_policy"})
            continue
        entries.append({
            "path": ref,
            "status": "hashed",
            "sha256": sha256(content).hexdigest(),
            "size_bytes": len(content),
        })

    return {
        "schema_version": "1.0",
        "assessment_id": assessment_id,
        "source_commit": source_commit,
        "hash_algorithm": "sha256",
        "artifact_count": len(entries),
        "artifacts": entries,
        "integrity_note": (
            "Hashes identify the bytes read at manifest-generation time; they do not "
            "prove who created the artifact, when it was created, or whether its claims are true."
        ),
    }


def serialize_evidence_manifest(payload: dict[str, object]) -> str:
    """Serialize provenance deterministically for stable diffs and signatures."""
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ) + "\n"
