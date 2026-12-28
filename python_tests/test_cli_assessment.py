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
        "assessment.json", "assessment.md", "assessment.sarif"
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
