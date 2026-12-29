import json
from types import SimpleNamespace

import pytest

from aegischain import cli
from aegischain.sandbox_adapter import SandboxedJSONAdapter


def _manifest(path):
    payload = {
        "schema_version": "1.0",
        "assessment_id": "cli-sandbox-selection",
        "authorization": {
            "authorized": True,
            "scope_description": "Owned local synthetic fixtures",
        },
        "targets": [{"kind": "repository", "path": "."}],
        "modules": {
            "data_science_ml": True,
            "graph_intelligence": True,
        },
    }
    path.write_text(json.dumps(payload), encoding="utf-8")
    return payload


@pytest.mark.parametrize(
    ("flag", "adapter_name"),
    [
        ("--sandbox-data-intelligence", "data-intelligence"),
        ("--sandbox-graph-intelligence", "graph-intelligence"),
        ("--sandbox-model-evaluation", "model-evaluation"),
        ("--sandbox-model-robustness", "model-robustness"),
    ],
)
def test_cli_selects_only_explicitly_requested_sandbox_adapter(
    tmp_path, monkeypatch, flag, adapter_name, capsys
):
    manifest_path = tmp_path / "manifest.json"
    _manifest(manifest_path)
    runtime = tmp_path / "runtime"
    runtime.mkdir()
    package = runtime / "site-packages"
    package.mkdir()
    python = tmp_path / "python"
    python.write_bytes(b"synthetic executable placeholder")
    captured = {}

    def fake_run(manifest, workspace_root, adapters):
        captured["adapters"] = adapters
        return SimpleNamespace(
            assessment_id="cli-sandbox-selection",
            execution_status="completed",
            coverage={},
            findings=(),
        )

    monkeypatch.setattr(cli, "run_assessment", fake_run)
    monkeypatch.setattr(cli, "write_assessment_result", lambda *args, **kwargs: {})
    monkeypatch.setattr(
        "sys.argv",
        [
            "aegis", "run-assessment",
            "--manifest", str(manifest_path),
            "--workspace-root", str(tmp_path),
            "--output-dir", str(tmp_path / "out"),
            flag,
            "--sandbox-python", str(python),
            "--sandbox-package-root", str(package),
            "--sandbox-runtime-root", str(runtime),
        ],
    )
    assert cli.main() == 0
    assert len(captured["adapters"]) == 8
    assert {item.name for item in captured["adapters"] if not isinstance(item, SandboxedJSONAdapter)}.issuperset({
        "aegischain-api-security",
        "aegischain-local-appsec",
        "aegischain-ci-security",
        "aegischain-crypto-inventory",
    })
    selected = [item.name for item in captured["adapters"] if isinstance(item, SandboxedJSONAdapter)]
    assert selected == [adapter_name]
    capsys.readouterr()


def test_cli_rejects_sandbox_runtime_options_without_adapter_selection(tmp_path, monkeypatch, capsys):
    manifest_path = tmp_path / "manifest.json"
    _manifest(manifest_path)
    runtime = tmp_path / "runtime"
    runtime.mkdir()
    package = runtime / "site-packages"
    package.mkdir()
    python = tmp_path / "python"
    python.write_bytes(b"synthetic executable placeholder")
    monkeypatch.setattr(
        "sys.argv",
        [
            "aegis", "run-assessment",
            "--manifest", str(manifest_path),
            "--workspace-root", str(tmp_path),
            "--output-dir", str(tmp_path / "out"),
            "--sandbox-python", str(python),
            "--sandbox-package-root", str(package),
            "--sandbox-runtime-root", str(runtime),
        ],
    )
    assert cli.main() == 2
    assert "require at least one --sandbox-" in capsys.readouterr().err


def test_cli_sandbox_all_selects_every_builtin_specialist(tmp_path, monkeypatch, capsys):
    manifest_path = tmp_path / "manifest.json"
    _manifest(manifest_path)
    runtime = tmp_path / "runtime"
    runtime.mkdir()
    package = runtime / "site-packages"
    package.mkdir()
    python = tmp_path / "python"
    python.write_bytes(b"synthetic executable placeholder")
    captured = {}

    def fake_run(manifest, workspace_root, adapters):
        captured["adapters"] = adapters
        return SimpleNamespace(
            assessment_id="cli-sandbox-selection",
            execution_status="partial",
            coverage={},
            findings=(),
        )

    monkeypatch.setattr(cli, "run_assessment", fake_run)
    monkeypatch.setattr(cli, "write_assessment_result", lambda *args, **kwargs: {})
    monkeypatch.setattr(
        "sys.argv",
        [
            "aegis", "run-assessment",
            "--manifest", str(manifest_path),
            "--workspace-root", str(tmp_path),
            "--output-dir", str(tmp_path / "out"),
            "--sandbox-all",
            "--sandbox-python", str(python),
            "--sandbox-package-root", str(package),
            "--sandbox-runtime-root", str(runtime),
        ],
    )
    assert cli.main() == 0
    selected = [item.name for item in captured["adapters"] if isinstance(item, SandboxedJSONAdapter)]
    assert selected == [
        "data-intelligence",
        "graph-intelligence",
        "model-evaluation",
        "model-robustness",
    ]
    assert len(captured["adapters"]) == 8
    assert {item.name for item in captured["adapters"] if not isinstance(item, SandboxedJSONAdapter)}.issuperset({
        "aegischain-api-security",
        "aegischain-local-appsec",
        "aegischain-ci-security",
        "aegischain-crypto-inventory",
    })
    capsys.readouterr()


def test_cli_sandbox_all_requires_explicit_runtime(tmp_path, monkeypatch, capsys):
    manifest_path = tmp_path / "manifest.json"
    _manifest(manifest_path)
    monkeypatch.setattr(
        "sys.argv",
        [
            "aegis", "run-assessment",
            "--manifest", str(manifest_path),
            "--workspace-root", str(tmp_path),
            "--output-dir", str(tmp_path / "out"),
            "--sandbox-all",
        ],
    )
    assert cli.main() == 2
    assert "requires --sandbox-python" in capsys.readouterr().err
