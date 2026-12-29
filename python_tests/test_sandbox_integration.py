"""Live Linux integration: execute the real specialist or prove fail-closed behavior."""
from __future__ import annotations

import csv
import json
from pathlib import Path
import shutil
import sys

import pytest

from aegischain.adapter import AdapterContext, AdapterStatus
from aegischain.sandboxed_adapters import (
    data_intelligence_sandbox_adapter,
    graph_intelligence_sandbox_adapter,
    model_evaluation_sandbox_adapter,
    model_robustness_sandbox_adapter,
)


pytestmark = pytest.mark.skipif(
    sys.platform != "linux" or shutil.which("bwrap") is None,
    reason="requires Linux and bubblewrap; dedicated CI job installs bubblewrap",
)


def _runtime_roots(package_root: Path) -> list[Path]:
    executable = Path(sys.executable).resolve(strict=True)
    candidates = [Path("/usr").resolve(strict=True), Path(sys.prefix).resolve(strict=True)]
    roots: list[Path] = [package_root]
    for candidate in candidates:
        if candidate == executable or candidate in executable.parents:
            if not any(candidate == root or candidate in root.parents or root in candidate.parents for root in roots):
                roots.append(candidate)
    if not any(root == executable or root in executable.parents for root in roots):
        raise AssertionError("Python executable is not contained in a safe runtime root")
    return roots


def test_bubblewrap_runs_adapter_or_fails_closed_when_host_disables_namespaces(tmp_path, monkeypatch):
    source_package = Path(__file__).parents[1] / "src" / "aegischain"
    runtime_root = tmp_path / "runtime"
    package_root = runtime_root / "site-packages"
    package_root.mkdir(parents=True)
    shutil.copytree(source_package, package_root / "aegischain")

    workspace = tmp_path / "workspace"
    datasets = workspace / "datasets"
    datasets.mkdir(parents=True)
    with (datasets / "model.robustness.csv").open("w", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(["y_true", "clean_score", "perturbed_score"])
        writer.writerows([
            [0, 0.1, 0.1],
            [0, 0.2, 0.7],
            [1, 0.8, 0.4],
            [1, 0.9, 0.9],
        ])

    manifest = {
        "schema_version": "1.0",
        "assessment_id": "bubblewrap-live-integration",
        "authorization": {
            "authorized": True,
            "scope_description": "Synthetic local fixture; no external targets",
        },
        "targets": [{"kind": "repository", "path": "datasets"}],
        "modules": {"data_science_ml": True},
    }
    context = AdapterContext.from_manifest(manifest, workspace)
    roots = _runtime_roots(runtime_root)
    python = Path(sys.executable).resolve(strict=True)
    bwrap = Path(shutil.which("bwrap")).resolve(strict=True)
    adapter = model_robustness_sandbox_adapter(
        python_executable=python,
        runtime_roots=roots,
        package_root=package_root,
        bwrap_path=bwrap,
    )

    from aegischain import sandbox_adapter as sandbox_module
    original_runner = sandbox_module.run_sandboxed
    captured = {}

    def diagnostic_runner(*args, **kwargs):
        execution = original_runner(*args, **kwargs)
        captured["execution"] = execution
        return execution

    monkeypatch.setattr(sandbox_module, "run_sandboxed", diagnostic_runner)
    result = adapter.execute(context)
    diagnostic = captured.get("execution")

    if result.status is AdapterStatus.FAILED:
        print("model-robustness: expected fail-closed path; host denied namespace creation")
        # Some hosted CI environments deny namespace creation at the kernel/
        # container boundary. This is an expected fail-closed outcome, not a
        # reason to retry the adapter outside the sandbox.
        assert diagnostic is not None
        assert diagnostic.returncode != 0
        assert "Creating new namespace failed" in diagnostic.stderr
        assert result.findings == ()
        assert result.execution_metadata == {}
        return

    print("model-robustness: positive isolated execution path")
    assert result.status is AdapterStatus.COMPLETED, result.limitations
    assert result.execution_metadata["robustness_flip_rate"] == "0.500000"
    assert result.execution_metadata["network"] == "disabled"

    probe_code = (
        "import json, pathlib, socket; "
        "p=pathlib.Path('/workspace/.sandbox-write-probe'); "
        "ro=False; "
        "\ntry: p.write_text('x')\nexcept OSError: ro=True\n"
        "print(json.dumps({'interfaces':[n for _,n in socket.if_nameindex()], 'workspace_read_only':ro}))"
    )
    probe = original_runner(
        (str(python), "-c", probe_code),
        workspace_root=workspace,
        runtime_roots=roots,
        bwrap_path=bwrap,
    )
    assert probe.returncode == 0, probe.stderr[-2000:]
    observed = json.loads(probe.stdout)
    assert observed["interfaces"] == ["lo"]
    assert observed["workspace_read_only"] is True



def test_bubblewrap_runs_model_evaluation_or_fails_closed_when_host_disables_namespaces(tmp_path, monkeypatch):
    source_package = Path(__file__).parents[1] / "src" / "aegischain"
    runtime_root = tmp_path / "runtime"
    package_root = runtime_root / "site-packages"
    package_root.mkdir(parents=True)
    shutil.copytree(source_package, package_root / "aegischain")

    workspace = tmp_path / "workspace"
    datasets = workspace / "datasets"
    datasets.mkdir(parents=True)
    with (datasets / "classifier.evaluation.csv").open("w", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(["y_true", "y_score"])
        writer.writerows([[0, 0.05], [0, 0.20], [1, 0.80], [1, 0.95]])

    manifest = {
        "schema_version": "1.0",
        "assessment_id": "bubblewrap-model-evaluation-integration",
        "authorization": {
            "authorized": True,
            "scope_description": "Synthetic local model-evaluation fixture",
        },
        "targets": [{"kind": "repository", "path": "datasets"}],
        "modules": {"data_science_ml": True},
    }
    context = AdapterContext.from_manifest(manifest, workspace)
    roots = _runtime_roots(runtime_root)
    python = Path(sys.executable).resolve(strict=True)
    bwrap = Path(shutil.which("bwrap")).resolve(strict=True)
    adapter = model_evaluation_sandbox_adapter(
        python_executable=python,
        runtime_roots=roots,
        package_root=package_root,
        bwrap_path=bwrap,
    )

    from aegischain import sandbox_adapter as sandbox_module
    original_runner = sandbox_module.run_sandboxed
    captured = {}

    def diagnostic_runner(*args, **kwargs):
        execution = original_runner(*args, **kwargs)
        captured["execution"] = execution
        return execution

    monkeypatch.setattr(sandbox_module, "run_sandboxed", diagnostic_runner)
    result = adapter.execute(context)
    diagnostic = captured.get("execution")

    if result.status is AdapterStatus.FAILED:
        print("model-evaluation: expected fail-closed path; host denied namespace creation")
        assert diagnostic is not None
        assert diagnostic.returncode != 0
        assert "Creating new namespace failed" in diagnostic.stderr
        assert result.findings == ()
        assert result.execution_metadata == {}
        return

    print("model-evaluation: positive isolated execution path")
    assert result.status is AdapterStatus.COMPLETED, result.limitations
    assert result.execution_metadata["evaluation_roc_auc"] == "1.000000"
    assert result.execution_metadata["evaluation_samples"] == "4"
    assert result.execution_metadata["network"] == "disabled"
    assert result.evidence_artifacts == ("datasets/classifier.evaluation.csv",)


def _run_new_specialist_integration(tmp_path, monkeypatch, *, adapter_name, factory, domain, fixture_name, fixture_content):
    source_package = Path(__file__).parents[1] / "src" / "aegischain"
    runtime_root = tmp_path / "runtime"
    package_root = runtime_root / "site-packages"
    package_root.mkdir(parents=True)
    shutil.copytree(source_package, package_root / "aegischain")

    workspace = tmp_path / "workspace"
    datasets = workspace / "datasets"
    datasets.mkdir(parents=True)
    (datasets / fixture_name).write_text(fixture_content, encoding="utf-8")

    manifest = {
        "schema_version": "1.0",
        "assessment_id": f"bubblewrap-{adapter_name}-integration",
        "authorization": {
            "authorized": True,
            "scope_description": "Synthetic local fixture; no external targets",
        },
        "targets": [{"kind": "repository", "path": "datasets"}],
        "modules": {domain: True},
    }
    context = AdapterContext.from_manifest(manifest, workspace)
    roots = _runtime_roots(runtime_root)
    python = Path(sys.executable).resolve(strict=True)
    bwrap = Path(shutil.which("bwrap")).resolve(strict=True)
    adapter = factory(
        python_executable=python,
        runtime_roots=roots,
        package_root=package_root,
        bwrap_path=bwrap,
    )

    from aegischain import sandbox_adapter as sandbox_module
    original_runner = sandbox_module.run_sandboxed
    captured = {}

    def diagnostic_runner(*args, **kwargs):
        execution = original_runner(*args, **kwargs)
        captured["execution"] = execution
        return execution

    monkeypatch.setattr(sandbox_module, "run_sandboxed", diagnostic_runner)
    result = adapter.execute(context)
    diagnostic = captured.get("execution")

    if result.status is AdapterStatus.FAILED:
        print(f"{adapter_name}: expected fail-closed path; host denied namespace creation")
        assert diagnostic is not None
        assert diagnostic.returncode != 0
        assert "Creating new namespace failed" in diagnostic.stderr
        assert result.findings == ()
        assert result.execution_metadata == {}
        return

    print(f"{adapter_name}: positive isolated execution path")
    assert result.status is AdapterStatus.COMPLETED, result.limitations
    assert result.execution_metadata["network"] == "disabled"
    assert result.execution_metadata["datasets_considered"] == "1"


def test_bubblewrap_runs_data_intelligence_or_fails_closed_when_host_disables_namespaces(tmp_path, monkeypatch):
    _run_new_specialist_integration(
        tmp_path,
        monkeypatch,
        adapter_name="data-intelligence",
        factory=data_intelligence_sandbox_adapter,
        domain="data_science_ml",
        fixture_name="quality.csv",
        fixture_content="feature,email\n1,a@example.test\n2,b@example.test\n3,c@example.test\n4,d@example.test\n",
    )


def test_bubblewrap_runs_graph_intelligence_or_fails_closed_when_host_disables_namespaces(tmp_path, monkeypatch):
    _run_new_specialist_integration(
        tmp_path,
        monkeypatch,
        adapter_name="graph-intelligence",
        factory=graph_intelligence_sandbox_adapter,
        domain="graph_intelligence",
        fixture_name="network.edges.csv",
        fixture_content="source,target\nhub,leaf-1\nhub,leaf-2\nleaf-1,peer-1\nleaf-2,peer-2\n",
    )


def test_sandbox_doctor_reports_real_host_isolation_capability(tmp_path, monkeypatch, capsys):
    from aegischain import cli

    runtime_root = tmp_path / "runtime"
    package_root = runtime_root / "site-packages"
    package_root.mkdir(parents=True)
    python = Path(sys.executable).resolve(strict=True)
    roots = _runtime_roots(package_root)
    bwrap = Path(shutil.which("bwrap")).resolve(strict=True)
    monkeypatch.setattr(
        "sys.argv",
        [
            "aegis", "sandbox-doctor",
            "--sandbox-python", str(python),
            *sum((["--sandbox-runtime-root", str(root)] for root in roots), []),
            "--sandbox-bwrap", str(bwrap),
        ],
    )
    exit_code = cli.main()
    output = capsys.readouterr().out
    result = json.loads(output)
    if result["sandbox_status"] == "available":
        print("sandbox-doctor: positive namespace, loopback-only, read-only workspace probe")
        assert exit_code == 0
        assert result["network_isolated"] is True
        assert result["workspace_read_only"] is True
    else:
        print("sandbox-doctor: host denied namespace creation; doctor reported unavailable")
        assert exit_code == 2
        assert result["sandbox_status"] == "unavailable"
