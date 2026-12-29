import csv

from aegischain.adapter import AdapterContext, AdapterStatus
from aegischain.model_robustness_adapter import ModelRobustnessAdapter


def robustness_manifest():
    return {
        "schema_version": "1.0",
        "assessment_id": "model-robustness-test",
        "authorization": {
            "authorized": True,
            "scope_description": "Owned local synthetic paired model scores",
        },
        "targets": [{"kind": "repository", "path": "."}],
        "modules": {"data_science_ml": True},
    }


def test_robustness_adapter_reports_paired_score_sensitivity(tmp_path):
    path = tmp_path / "model.robustness.csv"
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(["y_true", "clean_score", "perturbed_score"])
        writer.writerows([
            [0, 0.1, 0.1], [0, 0.2, 0.7],
            [1, 0.8, 0.4], [1, 0.9, 0.9],
        ])
    context = AdapterContext.from_manifest(robustness_manifest(), tmp_path)
    result = ModelRobustnessAdapter().execute(context)

    assert result.status is AdapterStatus.COMPLETED
    assert result.execution_metadata["robustness_flip_rate"] == "0.500000"
    assert result.execution_metadata["robustness_auc_delta"] == "-0.250000"
    assert result.findings == ()
    assert result.evidence_artifacts == ("model.robustness.csv",)


def test_robustness_adapter_skips_unrelated_csv(tmp_path):
    (tmp_path / "ordinary.csv").write_text("a,b\n1,2\n", encoding="utf-8")
    context = AdapterContext.from_manifest(robustness_manifest(), tmp_path)
    result = ModelRobustnessAdapter().execute(context)
    assert result.status is AdapterStatus.SKIPPED


def test_robustness_adapter_marks_invalid_score_partial(tmp_path):
    (tmp_path / "broken.robustness.csv").write_text(
        "y_true,clean_score,perturbed_score\n1,0.8,nan\n",
        encoding="utf-8",
    )
    context = AdapterContext.from_manifest(robustness_manifest(), tmp_path)
    result = ModelRobustnessAdapter().execute(context)
    assert result.status is AdapterStatus.PARTIAL
    assert result.execution_metadata["robustness_status"] == "invalid_input"
