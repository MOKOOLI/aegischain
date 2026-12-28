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
    bwrap_path: str | Path | None = None,
) -> SecurityAdapter:
    """Create the model-robustness specialist as a fail-closed subprocess.

    Runtime roots are operator-selected, read-only directories containing the
    Python executable, standard library, installed AegisChain package, and
    required native libraries. No in-process fallback is configured.
    """
    executable = Path(python_executable)
    if not executable.is_absolute():
        raise ValueError("sandbox Python executable must be an absolute path")
    if not runtime_roots:
        raise ValueError("at least one explicit sandbox runtime root is required")
    return SandboxedJSONAdapter(
        name="model-robustness",
        version="0.1.0",
        domain="data_science_ml",
        supported_target_kinds=frozenset({"repository", "source", "config", "artifact"}),
        command=(str(executable), "-m", "aegischain.sandbox_worker"),
        runtime_roots=runtime_roots,
        bwrap_path=bwrap_path,
    )
