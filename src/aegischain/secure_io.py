"""Descriptor-based, no-follow reads for files inside a trusted workspace.

On POSIX, every path component is opened relative to an already-open directory
descriptor with O_NOFOLLOW. This prevents symlink substitution between path
validation and file opening. Unsupported platforms fail closed rather than
silently claiming equivalent guarantees.
"""
from __future__ import annotations

import os
import stat
from pathlib import Path


class SecureIOError(ValueError):
    """A workspace file could not be opened within the declared security bounds."""


def _require_posix_primitives() -> None:
    required = ("O_NOFOLLOW", "O_DIRECTORY")
    if os.name != "posix" or any(not hasattr(os, item) for item in required):
        raise SecureIOError("descriptor-safe no-follow file access is unsupported on this platform")


def _read_fd(fd: int, max_bytes: int) -> bytes:
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode):
        raise SecureIOError("workspace input must be a regular file")
    if info.st_size > max_bytes:
        raise SecureIOError("workspace input exceeds byte limit")
    chunks: list[bytes] = []
    remaining = max_bytes + 1
    while remaining:
        chunk = os.read(fd, min(65_536, remaining))
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    data = b"".join(chunks)
    if len(data) > max_bytes:
        raise SecureIOError("workspace input exceeds byte limit")
    return data


def read_regular_file_nofollow(path: str | Path, *, max_bytes: int) -> bytes:
    """Read one regular file without following a final-component symlink."""
    _require_posix_primitives()
    if max_bytes < 0:
        raise ValueError("max_bytes must be non-negative")
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(Path(path), flags)
    except OSError:
        raise SecureIOError("file cannot be opened without following symlinks") from None
    try:
        return _read_fd(fd, max_bytes)
    finally:
        os.close(fd)


def read_workspace_file(
    path: str | Path,
    workspace_root: str | Path,
    *,
    max_bytes: int,
) -> bytes:
    """Read a workspace-relative file using no-follow descriptor traversal.

    The workspace root itself must be a real directory. Every intermediate
    component is opened as a directory relative to its parent descriptor, and
    the final component must be a regular file. No path component may be a
    symlink, including components that were safe during earlier validation.
    """
    _require_posix_primitives()
    if max_bytes < 0:
        raise ValueError("max_bytes must be non-negative")
    root = Path(workspace_root).resolve(strict=True)
    candidate = Path(path)
    try:
        relative = candidate.relative_to(root) if candidate.is_absolute() else candidate
    except ValueError:
        raise SecureIOError("workspace input is outside the workspace") from None
    parts = relative.parts
    if not parts or any(part in {"", ".", ".."} for part in parts):
        raise SecureIOError("workspace input path is invalid")
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    file_flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    descriptors: list[int] = []
    try:
        current = os.open(root, directory_flags)
        descriptors.append(current)
        for component in parts[:-1]:
            current = os.open(component, directory_flags, dir_fd=current)
            descriptors.append(current)
        final_fd = os.open(parts[-1], file_flags, dir_fd=current)
        descriptors.append(final_fd)
        return _read_fd(final_fd, max_bytes)
    except OSError:
        raise SecureIOError("workspace path contains a symlink or cannot be safely opened") from None
    finally:
        for descriptor in reversed(descriptors):
            os.close(descriptor)
