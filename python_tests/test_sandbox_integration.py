"""Live Linux integration test: execute the real specialist in bubblewrap."""
from __future__ import annotations

import csv
from pathlib import Path
import shutil
import sys

import pytest

from aegischain.adapter import AdapterContext, AdapterStatus
from aegischain.sandboxed_adapters import model_robustness_sandbox_adapter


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


def test_model_robustness_runs_in_live_networkless_bubblewrap(tmp_path, monkeypatch):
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
    adapter = model_robustness_sandbox_adapter(
        python_executable=Path(sys.executable).resolve(strict=True),
        runtime_roots=roots,
        package_root=package_root,
        bwrap_path=Path(shutil.which("bwrap")).resolve(strict=True),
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
    assert result.status is AdapterStatus.COMPLETED, (
        result.limitations,
        None if diagnostic is None else {
            "returncode": diagnostic.returncode,
            "stderr": diagnostic.stderr[-2000:],
            "timed_out": diagnostic.timed_out,
            "output_limited": diagnostic.output_limited,
        },
    )
    assert result.execution_metadata["robustness_flip_rate"] == "0.500000"
    assert result.execution_metadata["network"] == "disabled"
