from pathlib import Path

import pytest

from aegischain.sandbox_adapter import SandboxedJSONAdapter
from aegischain.sandboxed_adapters import model_robustness_sandbox_adapter


def test_model_robustness_factory_creates_explicit_sandbox_command(tmp_path):
    python = tmp_path / "python"
    python.write_bytes(b"fixture")
    runtime = tmp_path / "runtime"
    runtime.mkdir()

    adapter = model_robustness_sandbox_adapter(
        python_executable=python,
        runtime_roots=[runtime],
    )

    assert isinstance(adapter, SandboxedJSONAdapter)
    assert adapter.name == "model-robustness"
    assert adapter.domain == "data_science_ml"
    assert adapter.command == (str(python), "-m", "aegischain.sandbox_worker")
    assert adapter.runtime_roots == (runtime,)


def test_model_robustness_factory_requires_absolute_python(tmp_path):
    runtime = tmp_path / "runtime"
    runtime.mkdir()
    with pytest.raises(ValueError, match="absolute"):
        model_robustness_sandbox_adapter(
            python_executable="python3",
            runtime_roots=[runtime],
        )


def test_model_robustness_factory_requires_explicit_runtime_roots(tmp_path):
    python = tmp_path / "python"
    python.write_bytes(b"fixture")
    with pytest.raises(ValueError, match="runtime root"):
        model_robustness_sandbox_adapter(
            python_executable=python,
            runtime_roots=[],
        )
