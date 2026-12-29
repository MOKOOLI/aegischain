from pathlib import Path

import pytest

from aegischain.sandbox_adapter import SandboxedJSONAdapter
from aegischain.sandboxed_adapters import model_evaluation_sandbox_adapter, model_robustness_sandbox_adapter


def test_model_robustness_factory_creates_explicit_sandbox_command(tmp_path):
    python = tmp_path / "python"
    python.write_bytes(b"fixture")
    runtime = tmp_path / "runtime"
    runtime.mkdir()
    package = runtime / "site-packages"
    package.mkdir()

    adapter = model_robustness_sandbox_adapter(
        python_executable=python,
        runtime_roots=[runtime],
        package_root=package,
    )

    assert isinstance(adapter, SandboxedJSONAdapter)
    assert adapter.name == "model-robustness"
    assert adapter.domain == "data_science_ml"
    assert adapter.command[:2] == (str(python), "-c")
    assert "aegischain.sandbox_worker" in adapter.command[2]
    assert adapter.runtime_roots == (runtime,)


def test_model_robustness_factory_requires_absolute_python(tmp_path):
    runtime = tmp_path / "runtime"
    runtime.mkdir()
    with pytest.raises(ValueError, match="absolute"):
        model_robustness_sandbox_adapter(
            python_executable="python3",
            runtime_roots=[runtime],
            package_root=runtime,
        )


def test_model_robustness_factory_requires_explicit_runtime_roots(tmp_path):
    python = tmp_path / "python"
    python.write_bytes(b"fixture")
    with pytest.raises(ValueError, match="runtime root"):
        model_robustness_sandbox_adapter(
            python_executable=python,
            runtime_roots=[],
            package_root=tmp_path,
        )


def test_model_robustness_factory_requires_package_inside_runtime_root(tmp_path):
    python = tmp_path / "python"
    python.write_bytes(b"fixture")
    runtime = tmp_path / "runtime"
    runtime.mkdir()
    external_package = tmp_path / "package"
    external_package.mkdir()
    with pytest.raises(ValueError, match="contained"):
        model_robustness_sandbox_adapter(
            python_executable=python,
            runtime_roots=[runtime],
            package_root=external_package,
        )



def test_model_evaluation_factory_creates_explicit_sandbox_command(tmp_path):
    python = tmp_path / "python"
    python.write_bytes(b"fixture")
    runtime = tmp_path / "runtime"
    runtime.mkdir()
    package = runtime / "site-packages"
    package.mkdir()

    adapter = model_evaluation_sandbox_adapter(
        python_executable=python,
        runtime_roots=[runtime],
        package_root=package,
    )

    assert isinstance(adapter, SandboxedJSONAdapter)
    assert adapter.name == "model-evaluation"
    assert adapter.domain == "data_science_ml"
    assert "aegischain.sandbox_worker" in adapter.command[2]
    assert adapter.runtime_roots == (runtime,)


def test_data_intelligence_factory_creates_domain_scoped_sandbox(tmp_path):
    from aegischain.sandboxed_adapters import data_intelligence_sandbox_adapter

    python = tmp_path / "python"
    python.write_bytes(b"fixture")
    runtime = tmp_path / "runtime"
    runtime.mkdir()
    package = runtime / "site-packages"
    package.mkdir()
    adapter = data_intelligence_sandbox_adapter(
        python_executable=python,
        runtime_roots=[runtime],
        package_root=package,
    )
    assert isinstance(adapter, SandboxedJSONAdapter)
    assert adapter.name == "data-intelligence"
    assert adapter.domain == "data_science_ml"
    assert adapter.runtime_roots == (runtime,)


def test_graph_intelligence_factory_creates_domain_scoped_sandbox(tmp_path):
    from aegischain.sandboxed_adapters import graph_intelligence_sandbox_adapter

    python = tmp_path / "python"
    python.write_bytes(b"fixture")
    runtime = tmp_path / "runtime"
    runtime.mkdir()
    package = runtime / "site-packages"
    package.mkdir()
    adapter = graph_intelligence_sandbox_adapter(
        python_executable=python,
        runtime_roots=[runtime],
        package_root=package,
    )
    assert isinstance(adapter, SandboxedJSONAdapter)
    assert adapter.name == "graph-intelligence"
    assert adapter.domain == "graph_intelligence"
    assert adapter.runtime_roots == (runtime,)


@pytest.mark.parametrize("factory_name", ["data_intelligence_sandbox_adapter", "graph_intelligence_sandbox_adapter"])
def test_new_sandbox_factories_fail_closed_on_missing_runtime_roots(tmp_path, factory_name):
    from aegischain import sandboxed_adapters

    factory = getattr(sandboxed_adapters, factory_name)
    python = tmp_path / "python"
    python.write_bytes(b"fixture")
    with pytest.raises(ValueError, match="runtime root"):
        factory(
            python_executable=python,
            runtime_roots=[],
            package_root=tmp_path,
        )
