#!/usr/bin/env python3
"""Verify a SHA-256 evidence bundle without trusting paths from its manifest.

The expected manifest format is the output of GNU sha256sum. The manifest itself
is excluded from its own checksum set. By default, every other regular file in
the bundle must be listed, and symlinks are rejected.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path, PurePosixPath


MANIFEST_NAME = "SHA256SUMS.txt"
ENTRY_RE = re.compile(r"^([0-9a-fA-F]{64}) [ *](.+)$")


class EvidenceValidationError(ValueError):
    """Raised when an evidence bundle is incomplete or inconsistent."""


def _safe_manifest_path(root: Path, raw_name: str) -> Path:
    if not raw_name or "\x00" in raw_name or "\\" in raw_name:
        raise EvidenceValidationError(f"invalid manifest path: {raw_name!r}")
    relative = PurePosixPath(raw_name)
    if (relative.is_absolute()
            or relative.as_posix() != raw_name
            or any(part in {"", ".", ".."} for part in relative.parts)):
        raise EvidenceValidationError(f"unsafe manifest path: {raw_name!r}")
    candidate = root.joinpath(*relative.parts)
    try:
        resolved = candidate.resolve(strict=True)
    except FileNotFoundError:
        raise EvidenceValidationError(f"missing evidence file: {raw_name}") from None
    if not resolved.is_relative_to(root):
        raise EvidenceValidationError(f"evidence path escapes bundle: {raw_name}")
    cursor = candidate
    while cursor != root:
        if cursor.is_symlink():
            raise EvidenceValidationError(f"symlink is not allowed in evidence path: {raw_name}")
        cursor = cursor.parent
    if not resolved.is_file():
        raise EvidenceValidationError(f"evidence entry is not a regular file: {raw_name}")
    return resolved


def verify_bundle(directory: str | Path, *, reject_unlisted: bool = True) -> dict:
    root = Path(directory).resolve(strict=True)
    if not root.is_dir():
        raise EvidenceValidationError("evidence bundle path is not a directory")
    manifest = root / MANIFEST_NAME
    if manifest.is_symlink() or not manifest.is_file():
        raise EvidenceValidationError(f"required manifest {MANIFEST_NAME} is missing or unsafe")

    entries: dict[str, str] = {}
    for number, line in enumerate(manifest.read_text(encoding="utf-8").splitlines(), 1):
        if not line:
            continue
        match = ENTRY_RE.fullmatch(line)
        if not match:
            raise EvidenceValidationError(f"malformed checksum entry at line {number}")
        digest, raw_name = match.groups()
        if raw_name == MANIFEST_NAME:
            raise EvidenceValidationError("manifest must not attempt to checksum itself")
        if raw_name in entries:
            raise EvidenceValidationError(f"duplicate manifest entry: {raw_name}")
        entries[raw_name] = digest.lower()

    if not entries:
        raise EvidenceValidationError("checksum manifest contains no evidence entries")

    verified = []
    for raw_name, expected in sorted(entries.items()):
        path = _safe_manifest_path(root, raw_name)
        actual = hashlib.sha256(path.read_bytes()).hexdigest()
        if actual != expected:
            raise EvidenceValidationError(
                f"checksum mismatch for {raw_name}: expected {expected}, got {actual}"
            )
        verified.append({"path": raw_name, "sha256": actual, "size_bytes": path.stat().st_size})

    if reject_unlisted:
        discovered: set[str] = set()
        for path in root.rglob("*"):
            if path.is_symlink():
                raise EvidenceValidationError(f"symlink is not allowed in evidence bundle: {path.relative_to(root)}")
            if path.is_file() and path.relative_to(root).as_posix() != MANIFEST_NAME:
                discovered.add(path.relative_to(root).as_posix())
        unlisted = sorted(discovered - set(entries))
        if unlisted:
            raise EvidenceValidationError("unlisted evidence files: " + ", ".join(unlisted))

    return {
        "status": "verified",
        "manifest": MANIFEST_NAME,
        "verified_files": len(verified),
        "total_bytes": sum(item["size_bytes"] for item in verified),
        "files": verified,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="directory containing SHA256SUMS.txt")
    parser.add_argument("--allow-unlisted", action="store_true",
                        help="do not fail when regular files are absent from the manifest")
    args = parser.parse_args(argv)
    try:
        report = verify_bundle(args.directory, reject_unlisted=not args.allow_unlisted)
    except (EvidenceValidationError, OSError, UnicodeError, RuntimeError) as exc:
        print(json.dumps({"status": "failed", "error": str(exc)}, sort_keys=True), file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
