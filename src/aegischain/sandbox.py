"""Linux bubblewrap sandbox for explicitly trusted adapter commands.

This is a defense-in-depth execution boundary, not a VM. It requires Linux,
bubblewrap, user namespaces, and operator-selected read-only runtime mounts.
No shell is involved; networking is disabled inside the namespace.
"""
from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import shutil
import signal
import subprocess
import tempfile
import time
from typing import Sequence

try:
    import resource
except ImportError:  # pragma: no cover - non-POSIX platforms fail closed
    resource = None  # type: ignore[assignment]


class SandboxError(RuntimeError):
    """The requested isolated execution could not be established safely."""


@dataclass(frozen=True, slots=True)
class SandboxPolicy:
    timeout_seconds: int = 20
    cpu_seconds: int = 10
    memory_bytes: int = 512 * 1024 * 1024
    output_bytes: int = 1 * 1024 * 1024
    input_bytes: int = 1 * 1024 * 1024
    open_files: int = 64
    process_count: int = 32

    def __post_init__(self) -> None:
        bounds = {
            "timeout_seconds": (1, 300),
            "cpu_seconds": (1, 300),
            "memory_bytes": (32 * 1024 * 1024, 8 * 1024 * 1024 * 1024),
            "output_bytes": (1024, 16 * 1024 * 1024),
            "input_bytes": (1024, 4 * 1024 * 1024),
            "open_files": (16, 1024),
            "process_count": (1, 256),
        }
        for field, (minimum, maximum) in bounds.items():
            value = getattr(self, field)
            if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
                raise ValueError(f"{field} must be between {minimum} and {maximum}")


@dataclass(frozen=True, slots=True)
class SandboxResult:
    returncode: int
    stdout: str
    stderr: str
    duration_seconds: float
    timed_out: bool
    output_limited: bool


def _real_directory(path: str | Path, label: str) -> Path:
    raw = Path(path)
    if raw.is_symlink():
        raise SandboxError(f"{label} must not be a symlink")
    try:
        resolved = raw.resolve(strict=True)
    except OSError:
        raise SandboxError(f"{label} does not exist") from None
    if not resolved.is_dir():
        raise SandboxError(f"{label} must be a directory")
    return resolved


def _runtime_mounts(runtime_roots: Sequence[str | Path]) -> tuple[Path, ...]:
    if not runtime_roots:
        raise SandboxError("at least one explicit read-only runtime mount is required")
    roots = tuple(sorted({_real_directory(item, "runtime mount") for item in runtime_roots}))
    sensitive = {
        Path("/etc"), Path("/run"), Path("/var/run"), Path("/proc"),
        Path("/sys"), Path("/dev"), Path("/var/lib/docker"),
        Path("/var/lib/containerd"),
    }
    home = Path.home().resolve()
    for root in roots:
        if root == Path("/") or root == home or root in home.parents or home in root.parents:
            raise SandboxError("runtime mount would expose the host root or home directory")
        if any(root == item or root in item.parents or item in root.parents for item in sensitive):
            raise SandboxError("runtime mount would expose sensitive host state")
    for index, root in enumerate(roots):
        for other in roots[index + 1:]:
            if root in other.parents or other in root.parents:
                raise SandboxError("runtime mounts must not overlap")
    return roots


def build_bubblewrap_argv(
    *,
    bwrap_path: str | Path,
    command: Sequence[str],
    workspace_root: str | Path,
    runtime_roots: Sequence[str | Path],
) -> list[str]:
    """Build a no-network, read-only-workspace bubblewrap invocation."""
    if os.name != "posix" or not Path("/proc").exists():
        raise SandboxError("the strict adapter sandbox requires Linux/POSIX")
    if not command or not all(isinstance(item, str) and item and "\x00" not in item for item in command):
        raise SandboxError("command must be a non-empty argv sequence without NUL bytes")
    if not Path(command[0]).is_absolute():
        raise SandboxError("the executable path must be absolute; shell lookup is disabled")
    executable = Path(command[0])
    if executable.is_symlink():
        raise SandboxError("the executable must not be a symlink")
    try:
        executable = executable.resolve(strict=True)
    except OSError:
        raise SandboxError("the executable does not exist") from None
    if not executable.is_file() or not os.access(executable, os.X_OK):
        raise SandboxError("the executable must be a regular executable file")

    workspace = _real_directory(workspace_root, "workspace")
    mounts = _runtime_mounts(runtime_roots)
    if not any(executable == root or root in executable.parents for root in mounts):
        raise SandboxError("the executable must be inside an explicit runtime mount")

    bwrap = Path(bwrap_path)
    if not bwrap.is_absolute() or bwrap.is_symlink() or not bwrap.is_file() or not os.access(bwrap, os.X_OK):
        raise SandboxError("bubblewrap executable is unavailable or unsafe")

    argv = [
        str(bwrap),
        "--die-with-parent",
        "--new-session",
        "--unshare-all",
        "--unshare-net",
        "--cap-drop", "ALL",
        "--clearenv",
        "--setenv", "PATH", "/usr/bin:/bin",
        "--setenv", "HOME", "/tmp",
        "--setenv", "TMPDIR", "/tmp",
        "--setenv", "LANG", "C.UTF-8",
        "--proc", "/proc",
        "--dev", "/dev",
        "--tmpfs", "/tmp",
    ]
    # Prepare nested destination paths after the private /tmp is created.
    # This is required for explicit runtime roots under /tmp (e.g. isolated CI
    # package copies) and for interpreter prefixes outside /usr.
    mount_dirs: set[Path] = set()
    for root in mounts:
        mount_dirs.add(root)
        mount_dirs.update(parent for parent in root.parents if parent not in {Path("/"), Path("/tmp")})
    for directory in sorted(mount_dirs, key=lambda item: (len(item.parts), str(item))):
        argv.extend(["--dir", str(directory)])
    for root in mounts:
        argv.extend(["--ro-bind", str(root), str(root)])
    # Common FHS compatibility aliases for a mounted /usr runtime. These are
    # created only inside the empty sandbox root and never alter the host.
    if Path("/usr") in mounts:
        for alias, target in (("/bin", "usr/bin"), ("/lib", "usr/lib"), ("/lib64", "usr/lib64")):
            if alias not in {str(root) for root in mounts} and (Path("/usr") / target.removeprefix("usr/")).exists():
                argv.extend(["--symlink", target, alias])
    argv.extend([
        "--dir", "/workspace",
        "--ro-bind", str(workspace), "/workspace",
        "--chdir", "/workspace",
        "--",
        str(executable),
        *command[1:],
    ])
    return argv


def _set_resource_limits(policy: SandboxPolicy) -> None:
    if resource is None:
        raise SandboxError("POSIX resource limits are unavailable")
    resource.setrlimit(resource.RLIMIT_CPU, (policy.cpu_seconds, policy.cpu_seconds))
    resource.setrlimit(resource.RLIMIT_AS, (policy.memory_bytes, policy.memory_bytes))
    resource.setrlimit(resource.RLIMIT_FSIZE, (policy.output_bytes, policy.output_bytes))
    resource.setrlimit(resource.RLIMIT_NOFILE, (policy.open_files, policy.open_files))
    resource.setrlimit(resource.RLIMIT_NPROC, (policy.process_count, policy.process_count))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def _read_bounded(stream, limit: int) -> tuple[str, bool]:
    stream.flush()
    stream.seek(0, os.SEEK_END)
    size = stream.tell()
    stream.seek(0)
    data = stream.read(limit)
    return data.decode("utf-8", errors="strict"), size >= limit


def run_sandboxed(
    command: Sequence[str],
    *,
    workspace_root: str | Path,
    runtime_roots: Sequence[str | Path],
    policy: SandboxPolicy = SandboxPolicy(),
    bwrap_path: str | Path | None = None,
    stdin_bytes: bytes = b"",
) -> SandboxResult:
    """Run one argv command in a networkless bubblewrap namespace.

    Only explicitly mounted runtime roots and the read-only workspace are
    visible. /tmp is private and ephemeral. Resource limits apply to the
    bubblewrap process and are inherited by its descendants. Missing bwrap or
    namespace support is an error; execution never falls back to host mode.
    """
    if os.name != "posix" or resource is None:
        raise SandboxError("strict sandbox execution is unsupported on this platform")
    if not isinstance(stdin_bytes, bytes) or len(stdin_bytes) > policy.input_bytes:
        raise SandboxError("sandbox input must be bytes within the configured input limit")
    selected_bwrap = str(bwrap_path) if bwrap_path is not None else shutil.which("bwrap")
    if not selected_bwrap:
        raise SandboxError("bubblewrap is not installed; refusing unsandboxed execution")
    argv = build_bubblewrap_argv(
        bwrap_path=selected_bwrap,
        command=command,
        workspace_root=workspace_root,
        runtime_roots=runtime_roots,
    )

    started = time.monotonic()
    timed_out = False
    with tempfile.TemporaryFile() as stdin_file, tempfile.TemporaryFile() as stdout_file, tempfile.TemporaryFile() as stderr_file:
        stdin_file.write(stdin_bytes)
        stdin_file.seek(0)
        try:
            process = subprocess.Popen(
                argv,
                stdin=stdin_file,
                stdout=stdout_file,
                stderr=stderr_file,
                close_fds=True,
                start_new_session=True,
                env={
                    "PATH": "/usr/bin:/bin",
                    "HOME": "/tmp",
                    "TMPDIR": "/tmp",
                    "LANG": "C.UTF-8",
                    "LC_ALL": "C.UTF-8",
                },
                preexec_fn=lambda: _set_resource_limits(policy),
            )
        except OSError:
            raise SandboxError("sandbox process could not be started") from None
        try:
            returncode = process.wait(timeout=policy.timeout_seconds)
        except subprocess.TimeoutExpired:
            timed_out = True
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            returncode = process.wait()

        stdout, stdout_limited = _read_bounded(stdout_file, policy.output_bytes)
        stderr, stderr_limited = _read_bounded(stderr_file, policy.output_bytes)
    return SandboxResult(
        returncode=returncode,
        stdout=stdout,
        stderr=stderr,
        duration_seconds=round(time.monotonic() - started, 6),
        timed_out=timed_out,
        output_limited=stdout_limited or stderr_limited,
    )
