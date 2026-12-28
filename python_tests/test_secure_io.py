import os

import pytest

from aegischain.secure_io import SecureIOError, read_regular_file_nofollow, read_workspace_file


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
