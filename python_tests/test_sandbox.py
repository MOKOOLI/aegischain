import os
from pathlib import Path

import pytest

from aegischain.sandbox import (
    SandboxError,
    SandboxPolicy,
    build_bubblewrap_argv,
    run_sandboxed,
)


pytestmark = pytest.mark.skipif(os.name != "posix", reason="strict sandbox requires POSIX")


def setup_paths(tmp_path):
    runtime = tmp_path / "runtime"
    runtime.mkdir()
    executable = runtime / "tool"
    executable.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    executable.chmod(0o755)
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    bwrap = tmp_path / "bwrap"
    bwrap.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    bwrap.chmod(0o755)
    return runtime, executable, workspace, bwrap


def test_policy_bounds_are_validated():
    with pytest.raises(ValueError):
        SandboxPolicy(timeout_seconds=0)
    with pytest.raises(ValueError):
        SandboxPolicy(memory_bytes=1024)


def test_builds_networkless_read_only_namespace(tmp_path):
    runtime, executable, workspace, bwrap = setup_paths(tmp_path)
    argv = build_bubblewrap_argv(
        bwrap_path=bwrap,
        command=[str(executable), "--version"],
        workspace_root=workspace,
        runtime_roots=[runtime],
    )
    assert "--unshare-net" in argv
    assert "--unshare-all" in argv
    assert "--cap-drop" in argv
    assert "--ro-bind" in argv
    assert str(workspace.resolve()) in argv
    assert "--clearenv" in argv
    assert "--" in argv
    assert argv[-1] == "--version"


def test_rejects_relative_executable(tmp_path):
    runtime, _, workspace, bwrap = setup_paths(tmp_path)
    with pytest.raises(SandboxError, match="absolute"):
        build_bubblewrap_argv(
            bwrap_path=bwrap, command=["tool"], workspace_root=workspace, runtime_roots=[runtime]
        )


def test_rejects_executable_outside_explicit_runtime_mount(tmp_path):
    runtime, executable, workspace, bwrap = setup_paths(tmp_path)
    outside = tmp_path / "outside"
    outside.write_text("x", encoding="utf-8")
    outside.chmod(0o755)
    with pytest.raises(SandboxError, match="inside an explicit runtime"):
        build_bubblewrap_argv(
            bwrap_path=bwrap, command=[str(outside)], workspace_root=workspace, runtime_roots=[runtime]
        )


def test_rejects_symlinked_workspace(tmp_path):
    runtime, executable, workspace, bwrap = setup_paths(tmp_path)
    link = tmp_path / "workspace-link"
    link.symlink_to(workspace, target_is_directory=True)
    with pytest.raises(SandboxError, match="workspace must not be a symlink"):
        build_bubblewrap_argv(
            bwrap_path=bwrap, command=[str(executable)], workspace_root=link, runtime_roots=[runtime]
        )


def test_rejects_overlapping_runtime_mounts(tmp_path):
    runtime, executable, workspace, bwrap = setup_paths(tmp_path)
    nested = runtime / "nested"
    nested.mkdir()
    with pytest.raises(SandboxError, match="must not overlap"):
        build_bubblewrap_argv(
            bwrap_path=bwrap,
            command=[str(executable)],
            workspace_root=workspace,
            runtime_roots=[runtime, nested],
        )


def test_rejects_symlinked_executable(tmp_path):
    runtime, executable, workspace, bwrap = setup_paths(tmp_path)
    link = runtime / "linked-tool"
    link.symlink_to(executable)
    with pytest.raises(SandboxError, match="executable must not be a symlink"):
        build_bubblewrap_argv(
            bwrap_path=bwrap, command=[str(link)], workspace_root=workspace, runtime_roots=[runtime]
        )


def test_missing_bwrap_fails_closed(tmp_path, monkeypatch):
    runtime, executable, workspace, _ = setup_paths(tmp_path)
    monkeypatch.setattr("aegischain.sandbox.shutil.which", lambda _: None)
    with pytest.raises(SandboxError, match="refusing unsandboxed execution"):
        run_sandboxed(
            [str(executable)],
            workspace_root=workspace,
            runtime_roots=[runtime],
        )


def test_rejects_nul_in_argument(tmp_path):
    runtime, executable, workspace, bwrap = setup_paths(tmp_path)
    with pytest.raises(SandboxError, match="NUL"):
        build_bubblewrap_argv(
            bwrap_path=bwrap,
            command=[str(executable), "bad\x00arg"],
            workspace_root=workspace,
            runtime_roots=[runtime],
        )
