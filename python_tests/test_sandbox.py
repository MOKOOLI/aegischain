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


def test_runner_uses_scrubbed_environment_and_bounded_output(tmp_path, monkeypatch):
    import subprocess

    runtime, executable, workspace, bwrap = setup_paths(tmp_path)
    captured = {}

    class FakeProcess:
        pid = 123456

        def __init__(self, argv, **kwargs):
            captured["argv"] = argv
            captured["env"] = kwargs["env"]
            kwargs["stdout"].write(b"runner-ok")
            kwargs["stderr"].write(b"")

        def wait(self, timeout=None):
            return 0

    monkeypatch.setattr("aegischain.sandbox.subprocess.Popen", FakeProcess)
    result = run_sandboxed(
        [str(executable), "--check"],
        workspace_root=workspace,
        runtime_roots=[runtime],
        bwrap_path=bwrap,
    )
    assert result.returncode == 0
    assert result.stdout == "runner-ok"
    assert result.timed_out is False
    assert "PATH" in captured["env"]
    assert "HOME" in captured["env"]
    assert "AWS_SECRET_ACCESS_KEY" not in captured["env"]
    assert captured["argv"][0] == str(bwrap)


def test_runner_kills_process_group_on_timeout(tmp_path, monkeypatch):
    import signal
    import subprocess

    runtime, executable, workspace, bwrap = setup_paths(tmp_path)
    killed = []

    class FakeProcess:
        pid = 123457
        calls = 0

        def __init__(self, argv, **kwargs):
            pass

        def wait(self, timeout=None):
            self.calls += 1
            if self.calls == 1:
                raise subprocess.TimeoutExpired("sandbox", timeout)
            return -signal.SIGKILL

    monkeypatch.setattr("aegischain.sandbox.subprocess.Popen", FakeProcess)
    monkeypatch.setattr("aegischain.sandbox.os.killpg", lambda pid, sig: killed.append((pid, sig)))
    result = run_sandboxed(
        [str(executable)],
        workspace_root=workspace,
        runtime_roots=[runtime],
        policy=SandboxPolicy(timeout_seconds=1),
        bwrap_path=bwrap,
    )
    assert result.timed_out is True
    assert killed == [(123457, signal.SIGKILL)]


def test_rejects_host_root_runtime_mount(tmp_path):
    _, executable, workspace, bwrap = setup_paths(tmp_path)
    with pytest.raises(SandboxError, match="host root or home"):
        build_bubblewrap_argv(
            bwrap_path=bwrap,
            command=[str(executable)],
            workspace_root=workspace,
            runtime_roots=["/"],
        )


def test_rejects_sensitive_etc_runtime_mount(tmp_path):
    _, executable, workspace, bwrap = setup_paths(tmp_path)
    with pytest.raises(SandboxError, match="sensitive host state"):
        build_bubblewrap_argv(
            bwrap_path=bwrap,
            command=[str(executable)],
            workspace_root=workspace,
            runtime_roots=["/etc"],
        )


def test_rejects_oversized_protocol_stdin(tmp_path):
    runtime, executable, workspace, bwrap = setup_paths(tmp_path)
    with pytest.raises(SandboxError, match="input limit"):
        run_sandboxed(
            [str(executable)],
            workspace_root=workspace,
            runtime_roots=[runtime],
            policy=SandboxPolicy(input_bytes=1024),
            bwrap_path=bwrap,
            stdin_bytes=b"x" * 1025,
        )


def test_rejects_runtime_mount_nested_inside_home(tmp_path, monkeypatch):
    from pathlib import Path

    home = tmp_path / "home"
    nested = home / ".config"
    nested.mkdir(parents=True)
    runtime = nested / "runtime"
    runtime.mkdir()
    executable = runtime / "tool"
    executable.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    executable.chmod(0o755)
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    bwrap = tmp_path / "bwrap"
    bwrap.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    bwrap.chmod(0o755)
    monkeypatch.setattr(Path, "home", lambda: home)
    with pytest.raises(SandboxError, match="host root or home"):
        build_bubblewrap_argv(
            bwrap_path=bwrap,
            command=[str(executable)],
            workspace_root=workspace,
            runtime_roots=[runtime],
        )


def test_rejects_runtime_mount_nested_inside_etc(tmp_path):
    _, executable, workspace, bwrap = setup_paths(tmp_path)
    # /etc/ssl/certs is a typical credential/trust configuration subtree.
    candidate = Path("/etc/ssl")
    if candidate.is_dir() and not candidate.is_symlink():
        with pytest.raises(SandboxError, match="sensitive host state"):
            build_bubblewrap_argv(
                bwrap_path=bwrap,
                command=[str(executable)],
                workspace_root=workspace,
                runtime_roots=[candidate],
            )
