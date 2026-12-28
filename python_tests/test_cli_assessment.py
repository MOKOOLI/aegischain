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
