import csv
import json

from aegischain.cli import main


def test_run_assessment_cli_writes_unified_artifacts(tmp_path, monkeypatch, capsys):
    workspace = tmp_path / "workspace"
    datasets = workspace / "datasets"
    datasets.mkdir(parents=True)
    with (datasets / "telemetry.csv").open("w", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(["metric_a", "metric_b"])
        for index in range(39):
            writer.writerow([index, index * 2])
        writer.writerow([40, 100_000])

    manifest = workspace / "assessment.json"
    manifest.write_text(json.dumps({
        "schema_version": "1.0",
        "assessment_id": "cli-data-assessment",
        "authorization": {
            "authorized": True,
            "scope_description": "Owned synthetic CLI dataset",
        },
        "targets": [{"kind": "repository", "path": "datasets"}],
        "modules": {"data_science_ml": True},
    }), encoding="utf-8")
    output = workspace / "build" / "report"

    monkeypatch.setattr("sys.argv", [
        "aegis", "run-assessment",
        "--manifest", str(manifest),
        "--workspace-root", str(workspace),
        "--output-dir", str(output),
    ])

    assert main() == 0
    response = json.loads(capsys.readouterr().out)
    assert response["assessment_id"] == "cli-data-assessment"
    assert response["coverage"]["data_science_ml"] == "completed"
    assert set(response["outputs"]) == {
        "assessment.json", "assessment.md", "assessment.sarif", "evidence-manifest.json"
    }
    assert all((output / name).is_file() for name in response["outputs"])
    report = json.loads((output / "assessment.json").read_text(encoding="utf-8"))
    assert report["authorization"]["authorized"] is True
    assert report["execution_status"] == "completed"



def test_run_assessment_cli_supports_graph_intelligence(tmp_path, monkeypatch, capsys):
    import csv

    workspace = tmp_path / "workspace"
    datasets = workspace / "datasets"
    datasets.mkdir(parents=True)
    with (datasets / "network.edges.csv").open("w", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(["source", "target"])
        for index in range(20):
            writer.writerow(["hub", f"node-{index}"])
            writer.writerow([f"node-{index}", f"peer-{index}"])

    manifest = workspace / "graph-assessment.json"
    manifest.write_text(json.dumps({
        "schema_version": "1.0",
        "assessment_id": "cli-graph-assessment",
        "authorization": {
            "authorized": True,
            "scope_description": "Owned synthetic graph edge list",
        },
        "targets": [{"kind": "repository", "path": "datasets"}],
        "modules": {"graph_intelligence": True},
    }), encoding="utf-8")
    output = workspace / "build" / "graph-report"

    monkeypatch.setattr("sys.argv", [
        "aegis", "run-assessment",
        "--manifest", str(manifest),
        "--workspace-root", str(workspace),
        "--output-dir", str(output),
    ])

    assert main() == 0
    response = json.loads(capsys.readouterr().out)
    assert response["assessment_id"] == "cli-graph-assessment"
    assert response["coverage"]["graph_intelligence"] == "completed"
    report = json.loads((output / "assessment.json").read_text(encoding="utf-8"))
    assert report["executions"][0]["adapter_name"] == "graph-intelligence"



def test_run_assessment_cli_includes_model_evaluation_metrics(tmp_path, monkeypatch, capsys):
    workspace = tmp_path / "workspace"
    datasets = workspace / "datasets"
    datasets.mkdir(parents=True)
    with (datasets / "classifier.evaluation.csv").open("w", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(["y_true", "y_score"])
        writer.writerows([[0, 0.05], [0, 0.20], [1, 0.80], [1, 0.95]])

    manifest = workspace / "assessment.json"
    manifest.write_text(json.dumps({
        "schema_version": "1.0",
        "assessment_id": "cli-model-evaluation",
        "authorization": {
            "authorized": True,
            "scope_description": "Owned synthetic model evaluation fixture",
        },
        "targets": [{"kind": "repository", "path": "datasets"}],
        "modules": {"data_science_ml": True},
    }), encoding="utf-8")
    output = workspace / "build" / "model-report"

    monkeypatch.setattr("sys.argv", [
        "aegis", "run-assessment",
        "--manifest", str(manifest),
        "--workspace-root", str(workspace),
        "--output-dir", str(output),
    ])

    assert main() == 0
    response = json.loads(capsys.readouterr().out)
    assert response["coverage"]["data_science_ml"] == "completed"
    report = json.loads((output / "assessment.json").read_text(encoding="utf-8"))
    model = next(
        item for item in report["executions"]
        if item["adapter_name"] == "model-evaluation"
    )
    assert model["execution_metadata"]["evaluation_samples"] == "4"
    assert model["execution_metadata"]["evaluation_roc_auc"] == "1.000000"
    assert model["execution_metadata"]["evaluation_f1"] == "1.000000"
    provenance = json.loads((output / "evidence-manifest.json").read_text(encoding="utf-8"))
    assert provenance["artifacts"][0]["path"] == "datasets/classifier.evaluation.csv"
    assert provenance["artifacts"][0]["status"] == "hashed"



def test_run_assessment_cli_includes_model_robustness_metrics(tmp_path, monkeypatch, capsys):
    workspace = tmp_path / "workspace"
    datasets = workspace / "datasets"
    datasets.mkdir(parents=True)
    with (datasets / "classifier.robustness.csv").open("w", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(["y_true", "clean_score", "perturbed_score"])
        writer.writerows([
            [0, 0.1, 0.1], [0, 0.2, 0.7],
            [1, 0.8, 0.4], [1, 0.9, 0.9],
        ])

    manifest = workspace / "assessment.json"
    manifest.write_text(json.dumps({
        "schema_version": "1.0",
        "assessment_id": "cli-model-robustness",
        "authorization": {
            "authorized": True,
            "scope_description": "Owned synthetic paired model scores",
        },
        "targets": [{"kind": "repository", "path": "datasets"}],
        "modules": {"data_science_ml": True},
    }), encoding="utf-8")
    output = workspace / "build" / "robustness-report"

    monkeypatch.setattr("sys.argv", [
        "aegis", "run-assessment",
        "--manifest", str(manifest),
        "--workspace-root", str(workspace),
        "--output-dir", str(output),
    ])

    assert main() == 0
    response = json.loads(capsys.readouterr().out)
    assert response["coverage"]["data_science_ml"] == "completed"
    report = json.loads((output / "assessment.json").read_text(encoding="utf-8"))
    model = next(
        item for item in report["executions"]
        if item["adapter_name"] == "model-robustness"
    )
    assert model["execution_metadata"]["robustness_flip_rate"] == "0.500000"
    assert model["execution_metadata"]["robustness_auc_delta"] == "-0.250000"
    provenance = json.loads((output / "evidence-manifest.json").read_text(encoding="utf-8"))
    assert provenance["artifacts"][0]["path"] == "datasets/classifier.robustness.csv"
    assert provenance["artifacts"][0]["status"] == "hashed"

def test_cli_can_select_fail_closed_sandboxed_robustness_adapter(tmp_path, monkeypatch, capsys):
    from types import SimpleNamespace
    from aegischain import cli
    from aegischain.sandbox_adapter import SandboxedJSONAdapter

    captured = {}
    runtime = tmp_path / "python-runtime"
    package_root = runtime / "site-packages"
    package_root.mkdir(parents=True)
    manifest = {
        "schema_version": "1.0",
        "assessment_id": "sandbox-cli",
        "authorization": {
            "authorized": True,
            "scope_description": "Owned local fixture",
        },
        "targets": [{"kind": "repository", "path": "datasets"}],
        "modules": {"data_science_ml": True},
    }
    monkeypatch.setattr(cli, "load_manifest", lambda path: manifest)

    def fake_run(payload, workspace_root, adapters):
        captured["adapters"] = adapters
        return SimpleNamespace(
            assessment_id="sandbox-cli",
            execution_status="partial",
            coverage={"data_science_ml": "failed"},
            findings=(),
        )

    monkeypatch.setattr(cli, "run_assessment", fake_run)
    monkeypatch.setattr(cli, "write_assessment_result", lambda *args, **kwargs: {})
    monkeypatch.setattr("sys.argv", [
        "aegis", "run-assessment",
        "--manifest", str(tmp_path / "manifest.json"),
        "--workspace-root", str(tmp_path),
        "--output-dir", str(tmp_path / "report"),
        "--sandbox-model-robustness",
        "--sandbox-python", "/usr/bin/python3",
        "--sandbox-package-root", str(package_root),
        "--sandbox-runtime-root", "/usr",
        "--sandbox-runtime-root", str(runtime),
    ])

    assert cli.main() == 0
    capsys.readouterr()
    selected = next(item for item in captured["adapters"] if item.domain == "data_science_ml" and item.name == "model-robustness")
    assert isinstance(selected, SandboxedJSONAdapter)
    assert selected.command[:2] == ("/usr/bin/python3", "-c")
    assert "aegischain.sandbox_worker" in selected.command[2]
    assert selected.runtime_roots == ("/usr", str(runtime))


def test_cli_rejects_partial_sandbox_configuration(tmp_path, monkeypatch, capsys):
    from aegischain import cli

    monkeypatch.setattr(cli, "load_manifest", lambda path: {})
    monkeypatch.setattr("sys.argv", [
        "aegis", "run-assessment",
        "--manifest", str(tmp_path / "manifest.json"),
        "--workspace-root", str(tmp_path),
        "--output-dir", str(tmp_path / "report"),
        "--sandbox-model-robustness",
        "--sandbox-python", "/usr/bin/python3",
    ])
    assert cli.main() == 2
    assert "requires" in capsys.readouterr().err



def test_cli_can_select_fail_closed_sandboxed_model_evaluation_adapter(tmp_path, monkeypatch, capsys):
    from types import SimpleNamespace
    from aegischain import cli
    from aegischain.sandbox_adapter import SandboxedJSONAdapter

    captured = {}
    runtime = tmp_path / "python-runtime"
    package_root = runtime / "site-packages"
    package_root.mkdir(parents=True)
    manifest = {
        "schema_version": "1.0",
        "assessment_id": "sandbox-evaluation-cli",
        "authorization": {"authorized": True, "scope_description": "Owned local fixture"},
        "targets": [{"kind": "repository", "path": "datasets"}],
        "modules": {"data_science_ml": True},
    }
    monkeypatch.setattr(cli, "load_manifest", lambda path: manifest)

    def fake_run(payload, workspace_root, adapters):
        captured["adapters"] = adapters
        return SimpleNamespace(
            assessment_id="sandbox-evaluation-cli",
            execution_status="partial",
            coverage={"data_science_ml": "failed"},
            findings=(),
        )

    monkeypatch.setattr(cli, "run_assessment", fake_run)
    monkeypatch.setattr(cli, "write_assessment_result", lambda *args, **kwargs: {})
    monkeypatch.setattr("sys.argv", [
        "aegis", "run-assessment",
        "--manifest", str(tmp_path / "manifest.json"),
        "--workspace-root", str(tmp_path),
        "--output-dir", str(tmp_path / "report"),
        "--sandbox-model-evaluation",
        "--sandbox-python", "/usr/bin/python3",
        "--sandbox-package-root", str(package_root),
        "--sandbox-runtime-root", "/usr",
        "--sandbox-runtime-root", str(runtime),
    ])

    assert cli.main() == 0
    capsys.readouterr()
    selected = next(item for item in captured["adapters"] if item.name == "model-evaluation")
    assert isinstance(selected, SandboxedJSONAdapter)



def test_cli_registers_local_static_api_supply_chain_and_crypto_adapters(tmp_path, monkeypatch, capsys):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "openapi.json").write_text(json.dumps({
        "openapi": "3.0.3",
        "paths": {"/health": {"get": {"responses": {"200": {"description": "ok"}}}}},
    }), encoding="utf-8")
    (workspace / "crypto.py").write_text("SIGNATURE_ALGORITHM = ECDSA\\n", encoding="utf-8")
    workflow_dir = workspace / ".github" / "workflows"
    workflow_dir.mkdir(parents=True)
    (workflow_dir / "ci.yml").write_text(
        "name: local-test\\non: [push]\\njobs:\\n  test:\\n    runs-on: ubuntu-latest\\n    steps:\\n      - uses: actions/checkout@main\\n",
        encoding="utf-8",
    )
    manifest = workspace / "assessment.json"
    manifest.write_text(json.dumps({
        "schema_version": "1.0",
        "assessment_id": "cli-static-specialists",
        "authorization": {
            "authorized": True,
            "scope_description": "Owned synthetic API, workflow, and crypto source fixtures",
        },
        "targets": [{"kind": "repository", "path": "."}],
        "modules": {
            "web_api_appsec": True,
            "software_supply_chain": True,
            "cryptography_pqc": True,
        },
    }), encoding="utf-8")
    output = workspace / "build" / "report"
    monkeypatch.setattr("sys.argv", [
        "aegis", "run-assessment",
        "--manifest", str(manifest),
        "--workspace-root", str(workspace),
        "--output-dir", str(output),
    ])

    assert main() == 0
    response = json.loads(capsys.readouterr().out)
    assert response["coverage"]["web_api_appsec"] == "completed"
    assert response["coverage"]["software_supply_chain"] == "completed"
    assert response["coverage"]["cryptography_pqc"] == "completed"
    report = json.loads((output / "assessment.json").read_text(encoding="utf-8"))
    names = {item["adapter_name"] for item in report["executions"]}
    assert names == {
        "aegischain-api-security",
        "aegischain-local-appsec",
        "aegischain-ci-security",
        "aegischain-crypto-inventory",
    }
    assert any(item["rule_id"] == "API-AUTH-001" for item in report["findings"])
    assert any(item["rule_id"] == "CRYPTO-PQC-001" for item in report["findings"])
    assert all(item["verification"] == "unverified" for item in report["findings"])
