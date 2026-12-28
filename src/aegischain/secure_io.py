"""Descriptor-based no-follow reads for trusted workspace boundaries.

Every path component is opened relative to an already-open directory descriptor
with O_NOFOLLOW. This prevents symlink substitution in both parent and final
components between validation and the actual file read.
"""
from __future__ import annotations

import os
import stat
from pathlib import Path


class SecureIOError(ValueError):
    """A file could not be opened within the declared security bounds."""


def _require_posix_primitives() -> None:
    required = ("O_NOFOLLOW", "O_DIRECTORY")
    if os.name != "posix" or any(not hasattr(os, item) for item in required):
        raise SecureIOError("descriptor-safe no-follow file access is unsupported on this platform")


def _validate_limit(max_bytes: int) -> None:
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 0:
        raise ValueError("max_bytes must be a non-negative integer")


def _absolute_path_without_parent_traversal(path: str | Path) -> Path:
    raw = Path(path)
    if ".." in raw.parts:
        raise SecureIOError("parent traversal is not allowed in secure file paths")
    absolute = raw if raw.is_absolute() else Path.cwd() / raw
    return Path(os.path.abspath(absolute))


def _open_directory_path(path: Path) -> int:
    """Open an absolute directory by walking from / without following symlinks."""
    if not path.is_absolute():
        raise SecureIOError("directory path must be absolute")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    try:
        current = os.open("/", flags)
    except OSError:
        raise SecureIOError("filesystem root cannot be safely opened") from None
    try:
        for component in path.parts[1:]:
            next_fd = os.open(component, flags, dir_fd=current)
            os.close(current)
            current = next_fd
        return current
    except OSError:
        os.close(current)
        raise SecureIOError("directory path contains a symlink or cannot be safely opened") from None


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
    """Read a regular file without following symlinks in any path component."""
    _require_posix_primitives()
    _validate_limit(max_bytes)
    absolute = _absolute_path_without_parent_traversal(path)
    if not absolute.name:
        raise SecureIOError("file path must identify a regular file")
    parent_fd = _open_directory_path(absolute.parent)
    file_flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    try:
        try:
            fd = os.open(absolute.name, file_flags, dir_fd=parent_fd)
        except OSError:
            raise SecureIOError("file cannot be opened without following symlinks") from None
        try:
            return _read_fd(fd, max_bytes)
        finally:
            os.close(fd)
    finally:
        os.close(parent_fd)


def read_workspace_file(
    path: str | Path,
    workspace_root: str | Path,
    *,
    max_bytes: int,
) -> bytes:
    """Read a workspace-relative file using no-follow descriptor traversal.

    The workspace root and every ancestor must be real directories, not
    symlinks. Each child component is opened relative to its already-open
    parent descriptor. The final component must be a regular file.
    """
    _require_posix_primitives()
    _validate_limit(max_bytes)
    root = _absolute_path_without_parent_traversal(workspace_root)
    candidate = Path(path)
    if ".." in candidate.parts:
        raise SecureIOError("parent traversal is not allowed in workspace paths")
    if candidate.is_absolute():
        try:
            relative = candidate.relative_to(root)
        except ValueError:
            raise SecureIOError("workspace input is outside the workspace") from None
    else:
        relative = candidate
    parts = relative.parts
    if not parts or any(part in {"", ".", ".."} for part in parts):
        raise SecureIOError("workspace input path is invalid")

    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    file_flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    current = _open_directory_path(root)
    try:
        for component in parts[:-1]:
            try:
                next_fd = os.open(component, directory_flags, dir_fd=current)
            except OSError:
                raise SecureIOError("workspace path contains a symlink or unsafe directory") from None
            os.close(current)
            current = next_fd
        try:
            final_fd = os.open(parts[-1], file_flags, dir_fd=current)
        except OSError:
            raise SecureIOError("workspace path contains a symlink or unsafe file") from None
        try:
            return _read_fd(final_fd, max_bytes)
        finally:
            os.close(final_fd)
    finally:
        os.close(current)


def write_regular_file_exclusive_nofollow(
    path: str | Path,
    content: bytes,
    *,
    mode: int = 0o600,
) -> None:
    """Create a new regular file without following symlinks or overwriting data.

    Parent directories are traversed from / with O_NOFOLLOW. The destination
    must not already exist. Data is fsynced before the descriptor is closed.
    """
    _require_posix_primitives()
    if not isinstance(content, bytes):
        raise ValueError("file content must be bytes")
    if isinstance(mode, bool) or not isinstance(mode, int) or mode & ~0o777:
        raise ValueError("file mode is invalid")
    absolute = _absolute_path_without_parent_traversal(path)
    if not absolute.name:
        raise SecureIOError("file path must identify a regular file")
    parent_fd = _open_directory_path(absolute.parent)
    flags = (
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = None
    try:
        try:
            fd = os.open(absolute.name, flags, mode, dir_fd=parent_fd)
        except OSError:
            raise SecureIOError("destination exists or cannot be safely created") from None
        view = memoryview(content)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise SecureIOError("file write did not make progress")
            view = view[written:]
        os.fsync(fd)
    except Exception:
        if fd is not None:
            try:
                os.unlink(absolute.name, dir_fd=parent_fd)
            except OSError:
                pass
        raise
    finally:
        if fd is not None:
            os.close(fd)
        os.close(parent_fd)
