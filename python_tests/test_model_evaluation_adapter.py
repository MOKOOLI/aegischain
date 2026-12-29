import csv

from aegischain.adapter import AdapterContext, AdapterStatus
from aegischain.model_evaluation_adapter import ModelEvaluationAdapter


def evaluation_manifest():
    return {
        "schema_version": "1.0",
        "assessment_id": "model-evaluation-test",
        "authorization": {
            "authorized": True,
            "scope_description": "Owned local synthetic classifier evaluation data",
        },
        "targets": [{"kind": "repository", "path": "."}],
        "modules": {"data_science_ml": True},
    }


def write_scores(path, rows):
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(["y_true", "y_score"])
        writer.writerows(rows)
    return path


def test_model_evaluation_adapter_exposes_metrics_in_unified_result(tmp_path):
    write_scores(tmp_path / "classifier.evaluation.csv", [
        [0, 0.05], [0, 0.20], [1, 0.80], [1, 0.95],
    ])
    context = AdapterContext.from_manifest(evaluation_manifest(), tmp_path)
    result = ModelEvaluationAdapter().execute(context)

    assert result.status is AdapterStatus.COMPLETED
    assert result.execution_metadata["evaluation_status"] == "evaluated"
    assert result.execution_metadata["evaluation_samples"] == "4"
    assert result.execution_metadata["evaluation_roc_auc"] == "1.000000"
    assert result.execution_metadata["evaluation_f1"] == "1.000000"
    assert result.findings == ()


def test_model_evaluation_adapter_skips_unrelated_csv(tmp_path):
    path = tmp_path / "ordinary.csv"
    path.write_text("source,target\na,b\n", encoding="utf-8")
    context = AdapterContext.from_manifest(evaluation_manifest(), tmp_path)
    result = ModelEvaluationAdapter().execute(context)
    assert result.status is AdapterStatus.SKIPPED


def test_model_evaluation_adapter_marks_invalid_evaluation_partial(tmp_path):
    path = tmp_path / "broken.evaluation.csv"
    path.write_text("y_true,y_score\n1,not-a-number\n", encoding="utf-8")
    context = AdapterContext.from_manifest(evaluation_manifest(), tmp_path)
    result = ModelEvaluationAdapter().execute(context)
    assert result.status is AdapterStatus.PARTIAL
    assert result.execution_metadata["evaluation_status"] == "invalid_input"


def test_model_evaluation_adapter_marks_multiple_evaluation_files_partial(tmp_path):
    write_scores(tmp_path / "a.evaluation.csv", [[0, 0.1], [1, 0.9]])
    write_scores(tmp_path / "b.evaluation.csv", [[0, 0.2], [1, 0.8]])
    context = AdapterContext.from_manifest(evaluation_manifest(), tmp_path)
    result = ModelEvaluationAdapter().execute(context)
    assert result.status is AdapterStatus.PARTIAL
    assert result.execution_metadata["evaluation_dataset_count"] == "2"
    assert any("first eligible" in item for item in result.limitations)
