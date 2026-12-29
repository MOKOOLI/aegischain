import os

import pytest

from aegischain.secure_io import (
    SecureIOError,
    read_regular_file_nofollow,
    read_workspace_file,
    write_regular_file_exclusive_nofollow,
)


pytestmark = pytest.mark.skipif(os.name != "posix", reason="requires POSIX O_NOFOLLOW and dir_fd")


def test_reads_workspace_file_by_descriptor(tmp_path):
    root = tmp_path / "workspace"
    root.mkdir()
    target = root / "input.txt"
    target.write_bytes(b"safe")
    assert read_workspace_file(target, root, max_bytes=4) == b"safe"


def test_rejects_final_symlink(tmp_path):
    root = tmp_path / "workspace"
    root.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_bytes(b"secret")
    link = root / "linked.txt"
    link.symlink_to(outside)
    with pytest.raises(SecureIOError):
        read_workspace_file(link, root, max_bytes=100)


def test_rejects_intermediate_symlink(tmp_path):
    root = tmp_path / "workspace"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "input.txt").write_bytes(b"secret")
    (root / "alias").symlink_to(outside, target_is_directory=True)
    with pytest.raises(SecureIOError):
        read_workspace_file(root / "alias" / "input.txt", root, max_bytes=100)


def test_rejects_workspace_escape(tmp_path):
    root = tmp_path / "workspace"
    root.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_bytes(b"secret")
    with pytest.raises(SecureIOError):
        read_workspace_file(outside, root, max_bytes=100)


def test_enforces_byte_limit(tmp_path):
    root = tmp_path / "workspace"
    root.mkdir()
    target = root / "input.txt"
    target.write_bytes(b"12345")
    with pytest.raises(SecureIOError, match="byte limit"):
        read_workspace_file(target, root, max_bytes=4)


def test_regular_file_reader_rejects_final_symlink(tmp_path):
    target = tmp_path / "target.txt"
    target.write_text("data", encoding="utf-8")
    link = tmp_path / "link.txt"
    link.symlink_to(target)
    with pytest.raises(SecureIOError):
        read_regular_file_nofollow(link, max_bytes=20)


def test_rejects_symlinked_workspace_root(tmp_path):
    actual = tmp_path / "actual-workspace"
    actual.mkdir()
    (actual / "input.txt").write_text("safe", encoding="utf-8")
    link = tmp_path / "workspace-link"
    link.symlink_to(actual, target_is_directory=True)
    with pytest.raises(SecureIOError, match="symlink"):
        read_workspace_file("input.txt", link, max_bytes=100)


def test_regular_reader_rejects_symlinked_parent_directory(tmp_path):
    actual = tmp_path / "actual"
    actual.mkdir()
    (actual / "input.txt").write_text("secret", encoding="utf-8")
    link = tmp_path / "linked-parent"
    link.symlink_to(actual, target_is_directory=True)
    with pytest.raises(SecureIOError, match="symlink"):
        read_regular_file_nofollow(link / "input.txt", max_bytes=100)


def test_rejects_parent_directory_traversal(tmp_path):
    root = tmp_path / "workspace"
    root.mkdir()
    (tmp_path / "outside.txt").write_text("secret", encoding="utf-8")
    with pytest.raises(SecureIOError, match="parent traversal"):
        read_workspace_file("../outside.txt", root, max_bytes=100)


def test_exclusive_writer_creates_owner_only_file_and_refuses_overwrite(tmp_path):
    destination = tmp_path / "signature.json"
    write_regular_file_exclusive_nofollow(destination, b"signature")
    assert destination.read_bytes() == b"signature"
    assert destination.stat().st_mode & 0o777 == 0o600
    with pytest.raises(SecureIOError, match="exists"):
        write_regular_file_exclusive_nofollow(destination, b"replacement")
    assert destination.read_bytes() == b"signature"


def test_exclusive_writer_refuses_symlink_destination(tmp_path):
    target = tmp_path / "target.txt"
    target.write_text("unchanged", encoding="utf-8")
    link = tmp_path / "signature.json"
    link.symlink_to(target)
    with pytest.raises(SecureIOError):
        write_regular_file_exclusive_nofollow(link, b"attacker")
    assert target.read_text(encoding="utf-8") == "unchanged"


def test_exclusive_writer_refuses_symlinked_parent(tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "alias"
    link.symlink_to(real, target_is_directory=True)
    with pytest.raises(SecureIOError, match="symlink"):
        write_regular_file_exclusive_nofollow(link / "signature.json", b"data")
