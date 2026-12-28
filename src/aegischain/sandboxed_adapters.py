"""Factories for opt-in isolated execution of built-in specialist adapters."""
from __future__ import annotations

from pathlib import Path
from typing import Sequence

from .adapter import SecurityAdapter
from .sandbox_adapter import SandboxedJSONAdapter


def model_robustness_sandbox_adapter(
    *,
    python_executable: str | Path,
    runtime_roots: Sequence[str | Path],
    package_root: str | Path,
    bwrap_path: str | Path | None = None,
) -> SecurityAdapter:
    """Create the model-robustness specialist as a fail-closed subprocess.

    Runtime roots are operator-selected, read-only directories containing the
    Python executable, standard library, the directory containing the installed
    AegisChain package, and required native libraries. No in-process fallback
    is configured.
    """
    executable = Path(python_executable)
    if not executable.is_absolute():
        raise ValueError("sandbox Python executable must be an absolute path")
    if not runtime_roots:
        raise ValueError("at least one explicit sandbox runtime root is required")
    package = Path(package_root)
    if not package.is_absolute() or package.is_symlink() or not package.is_dir():
        raise ValueError("sandbox package root must be an absolute real directory")
    resolved_package = package.resolve(strict=True)
    resolved_roots = tuple(Path(root).resolve(strict=True) for root in runtime_roots)
    if not any(resolved_package == root or root in resolved_package.parents for root in resolved_roots):
        raise ValueError("sandbox package root must be contained in an explicit runtime root")
    worker_code = (
        "import sys; "
        f"sys.path.insert(0, {str(resolved_package)!r}); "
        "from aegischain.sandbox_worker import main; "
        "raise SystemExit(main())"
    )
    return SandboxedJSONAdapter(
        name="model-robustness",
        version="0.1.0",
        domain="data_science_ml",
        supported_target_kinds=frozenset({"repository", "source", "config", "artifact"}),
        command=(str(executable), "-c", worker_code),
        runtime_roots=runtime_roots,
        bwrap_path=bwrap_path,
    )


def model_evaluation_sandbox_adapter(
    *,
    python_executable: str | Path,
    runtime_roots: Sequence[str | Path],
    package_root: str | Path,
    bwrap_path: str | Path | None = None,
) -> SecurityAdapter:
    """Create the model-evaluation specialist as a fail-closed subprocess."""
    executable = Path(python_executable)
    if not executable.is_absolute():
        raise ValueError("sandbox Python executable must be an absolute path")
    if not runtime_roots:
        raise ValueError("at least one explicit sandbox runtime root is required")
    package = Path(package_root)
    if not package.is_absolute() or package.is_symlink() or not package.is_dir():
        raise ValueError("sandbox package root must be an absolute real directory")
    resolved_package = package.resolve(strict=True)
    resolved_roots = tuple(Path(root).resolve(strict=True) for root in runtime_roots)
    if not any(resolved_package == root or root in resolved_package.parents for root in resolved_roots):
        raise ValueError("sandbox package root must be contained in an explicit runtime root")
    worker_code = (
        "import sys; "
        f"sys.path.insert(0, {str(resolved_package)!r}); "
        "from aegischain.sandbox_worker import main; "
        "raise SystemExit(main())"
    )
    return SandboxedJSONAdapter(
        name="model-evaluation",
        version="0.1.0",
        domain="data_science_ml",
        supported_target_kinds=frozenset({"repository", "source", "config", "artifact"}),
        command=(str(executable), "-c", worker_code),
        runtime_roots=runtime_roots,
        bwrap_path=bwrap_path,
    )


def data_intelligence_sandbox_adapter(
    *,
    python_executable: str | Path,
    runtime_roots: Sequence[str | Path],
    package_root: str | Path,
    bwrap_path: str | Path | None = None,
) -> SecurityAdapter:
    """Create the local data-intelligence specialist as a fail-closed subprocess."""
    return _domain_sandbox_adapter(
        name="data-intelligence",
        domain="data_science_ml",
        python_executable=python_executable,
        runtime_roots=runtime_roots,
        package_root=package_root,
        bwrap_path=bwrap_path,
    )


def graph_intelligence_sandbox_adapter(
    *,
    python_executable: str | Path,
    runtime_roots: Sequence[str | Path],
    package_root: str | Path,
    bwrap_path: str | Path | None = None,
) -> SecurityAdapter:
    """Create the local graph-intelligence specialist as a fail-closed subprocess."""
    return _domain_sandbox_adapter(
        name="graph-intelligence",
        domain="graph_intelligence",
        python_executable=python_executable,
        runtime_roots=runtime_roots,
        package_root=package_root,
        bwrap_path=bwrap_path,
    )


def _domain_sandbox_adapter(
    *,
    name: str,
    domain: str,
    python_executable: str | Path,
    runtime_roots: Sequence[str | Path],
    package_root: str | Path,
    bwrap_path: str | Path | None,
) -> SecurityAdapter:
    executable = Path(python_executable)
    if not executable.is_absolute():
        raise ValueError("sandbox Python executable must be an absolute path")
    if not runtime_roots:
        raise ValueError("at least one explicit sandbox runtime root is required")
    package = Path(package_root)
    if not package.is_absolute() or package.is_symlink() or not package.is_dir():
        raise ValueError("sandbox package root must be an absolute real directory")
    resolved_package = package.resolve(strict=True)
    resolved_roots = tuple(Path(root).resolve(strict=True) for root in runtime_roots)
    if not any(resolved_package == root or root in resolved_package.parents for root in resolved_roots):
        raise ValueError("sandbox package root must be contained in an explicit runtime root")
    worker_code = (
        "import sys; "
        f"sys.path.insert(0, {str(resolved_package)!r}); "
        "from aegischain.sandbox_worker import main; "
        "raise SystemExit(main())"
    )
    return SandboxedJSONAdapter(
        name=name,
        version="0.1.0",
        domain=domain,
        supported_target_kinds=frozenset({"repository", "source", "config", "artifact"}),
        command=(str(executable), "-c", worker_code),
        runtime_roots=runtime_roots,
        bwrap_path=bwrap_path,
    )
