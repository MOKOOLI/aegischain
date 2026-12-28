"""Deterministic, content-addressed and tamper-evident provenance for local evidence.

Only hashes and bounded metadata are emitted; evidence bytes are never copied.
The linked hash chain detects accidental or malicious edits to the manifest,
but authenticity requires anchoring the final digest in an independently
controlled system.
"""
from __future__ import annotations

from hashlib import sha256
import json
from pathlib import Path
import re
from typing import Iterable, Mapping, Any

from .secure_io import SecureIOError, read_workspace_file

MAX_EVIDENCE_ITEMS = 100
DEFAULT_MAX_ARTIFACT_BYTES = 20 * 1024 * 1024
_COMMIT_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
_ZERO_HASH = "0" * 64
_ENTRY_CHAIN = "sha256-linked-list-v1"


def _canonical_bytes(payload: Mapping[str, Any]) -> bytes:
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def _digest(payload: Mapping[str, Any]) -> str:
    return sha256(_canonical_bytes(payload)).hexdigest()


def _chain_entries(entries: list[dict[str, object]]) -> tuple[list[dict[str, object]], str]:
    chained: list[dict[str, object]] = []
    previous = _ZERO_HASH
    for entry in entries:
        entry_hash = _digest({"previous_entry_hash": previous, "entry": entry})
        chained.append({**entry, "previous_entry_hash": previous, "entry_hash": entry_hash})
        previous = entry_hash
    return chained, previous


def build_evidence_manifest(
    assessment_id: str,
    workspace_root: str | Path,
    artifact_refs: Iterable[str],
    *,
    source_commit: str | None = None,
    max_artifact_bytes: int = DEFAULT_MAX_ARTIFACT_BYTES,
) -> dict[str, object]:
    """Build a stable, linked manifest for workspace-relative evidence references."""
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
            content = read_workspace_file(ref, workspace_root, max_bytes=max_artifact_bytes)
        except (SecureIOError, OSError, ValueError):
            entries.append({"path": ref, "status": "unavailable", "reason": "unreadable_or_out_of_policy"})
            continue
        entries.append({
            "path": ref,
            "status": "hashed",
            "sha256": sha256(content).hexdigest(),
            "size_bytes": len(content),
        })

    chained, chain_root = _chain_entries(entries)
    payload: dict[str, object] = {
        "schema_version": "1.1",
        "assessment_id": assessment_id,
        "source_commit": source_commit,
        "hash_algorithm": "sha256",
        "artifact_count": len(chained),
        "artifacts": chained,
        "chain_algorithm": _ENTRY_CHAIN,
        "chain_root": chain_root,
        "integrity_note": (
            "The linked hashes detect manifest edits when verified against a trusted chain root. "
            "They do not prove artifact authorship, trustworthy time, or whether claims are true. "
            "Anchor chain_root or manifest_digest independently to establish tamper evidence."
        ),
    }
    payload["manifest_digest"] = _digest(payload)
    return payload


def verify_evidence_manifest(
    payload: Mapping[str, Any], workspace_root: str | Path | None = None
) -> bool:
    """Verify entry ordering, per-entry links, chain root, and manifest digest.

    When workspace_root is supplied, every hashed artifact is re-read through
    no-follow descriptor traversal and its bytes are checked against the digest.
    Internal consistency alone does not authenticate the manifest; callers must
    also compare its root or digest with an independently trusted anchor.
    """
    if not isinstance(payload, Mapping):
        return False
    required = {
        "schema_version", "assessment_id", "source_commit", "hash_algorithm",
        "artifact_count", "artifacts", "chain_algorithm", "chain_root",
        "integrity_note", "manifest_digest",
    }
    if set(payload) != required:
        return False
    if payload.get("schema_version") != "1.1" or payload.get("hash_algorithm") != "sha256":
        return False
    if payload.get("chain_algorithm") != _ENTRY_CHAIN:
        return False
    assessment_id = payload.get("assessment_id")
    source_commit = payload.get("source_commit")
    if not isinstance(assessment_id, str) or not assessment_id.strip():
        return False
    if source_commit is not None and (
        not isinstance(source_commit, str) or not _COMMIT_RE.fullmatch(source_commit)
    ):
        return False
    if not isinstance(payload.get("integrity_note"), str):
        return False
    for hash_field in ("chain_root", "manifest_digest"):
        if not isinstance(payload.get(hash_field), str) or not re.fullmatch(r"[0-9a-f]{64}", payload[hash_field]):
            return False
    artifacts = payload.get("artifacts")
    if not isinstance(artifacts, list) or len(artifacts) > MAX_EVIDENCE_ITEMS:
        return False
    if type(payload.get("artifact_count")) is not int or payload.get("artifact_count") != len(artifacts):
        return False
    previous = _ZERO_HASH
    previous_path = ""
    for item in artifacts:
        if not isinstance(item, dict):
            return False
        entry_hash = item.get("entry_hash")
        previous_hash = item.get("previous_entry_hash")
        entry = {key: value for key, value in item.items() if key not in {"entry_hash", "previous_entry_hash"}}
        if not isinstance(entry_hash, str) or not re.fullmatch(r"[0-9a-f]{64}", entry_hash):
            return False
        if previous_hash != previous:
            return False
        path = entry.get("path")
        if not isinstance(path, str) or path <= previous_path:
            return False
        if entry.get("status") == "hashed":
            if set(entry) != {"path", "status", "sha256", "size_bytes"}:
                return False
            candidate = Path(path)
            if candidate.is_absolute() or any(part in {"", ".", ".."} for part in candidate.parts):
                return False
            if any(ord(char) < 32 for char in path):
                return False
            if not isinstance(entry.get("sha256"), str) or not re.fullmatch(r"[0-9a-f]{64}", entry["sha256"]):
                return False
            if type(entry.get("size_bytes")) is not int or entry["size_bytes"] < 0:
                return False
        elif entry.get("status") == "unavailable":
            if set(entry) != {"path", "status", "reason"}:
                return False
            if entry.get("reason") not in {"unsafe_reference", "unreadable_or_out_of_policy"}:
                return False
        else:
            return False
        calculated = _digest({"previous_entry_hash": previous, "entry": entry})
        if calculated != entry_hash:
            return False
        previous = entry_hash
        previous_path = path
    if payload.get("chain_root") != previous:
        return False
    unsigned = {key: value for key, value in payload.items() if key != "manifest_digest"}
    try:
        if payload.get("manifest_digest") != _digest(unsigned):
            return False
        if workspace_root is not None:
            for item in artifacts:
                if item.get("status") != "hashed":
                    return False
                content = read_workspace_file(
                    item["path"], workspace_root, max_bytes=DEFAULT_MAX_ARTIFACT_BYTES
                )
                if len(content) != item["size_bytes"] or sha256(content).hexdigest() != item["sha256"]:
                    return False
        return True
    except (SecureIOError, OSError, TypeError, ValueError, RecursionError):
        return False


def serialize_evidence_manifest(payload: dict[str, object]) -> str:
    """Serialize provenance deterministically for stable diffs and signatures."""
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ) + "\n"
