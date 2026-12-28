import csv
import json

import pytest

from aegischain.adapter import AdapterContext, AdapterStatus
from aegischain.data_intelligence import (
    DataIntelligenceAdapter,
    DatasetInputError,
    _population_stability_index,
    _read_csv,
    _robust_scores,
)


def write_csv(path, headers, rows):
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(headers)
        writer.writerows(rows)
    return path


def manifest():
    return {
        "schema_version": "1.0",
        "assessment_id": "data-intelligence-test",
        "authorization": {
            "authorized": True,
            "scope_description": "Owned local synthetic dataset fixtures",
        },
        "targets": [{"kind": "repository", "path": "."}],
        "modules": {"data_science_ml": True},
    }


def test_robust_mad_scores_extreme_values():
    scores = _robust_scores([10.0, 10.1, 9.9, 10.0, 10.2, 500.0])
    assert abs(scores[-1]) >= 3.5


def test_population_stability_index_detects_distribution_shift():
    reference = [float(value) for value in range(20)]
    current = [float(value + 100) for value in range(20)]
    assert _population_stability_index(reference, current) > 0.20


def test_csv_parser_rejects_duplicate_headers(tmp_path):
    path = tmp_path / "duplicate.csv"
    path.write_text("amount,amount\n1,2\n", encoding="utf-8")
    with pytest.raises(DatasetInputError, match="duplicated"):
        _read_csv(path)


def test_csv_parser_rejects_extra_columns(tmp_path):
    path = tmp_path / "extra.csv"
    path.write_text("a,b\n1,2,3\n", encoding="utf-8")
    with pytest.raises(DatasetInputError, match="extra columns"):
        _read_csv(path)


def test_csv_parser_rejects_oversized_cell(tmp_path):
    path = tmp_path / "large-cell.csv"
    write_csv(path, ["value"], [["x" * 4100]])
    with pytest.raises(DatasetInputError, match="cell exceeds"):
        _read_csv(path)


def test_adapter_profiles_dataset_and_does_not_leak_raw_values(tmp_path):
    rows = []
    for index in range(40):
        rows.append([index + 1, index * 1.5, "SENSITIVE_VALUE_DO_NOT_EXPORT"])
    for index in range(15):
        rows[index][1] = ""
    path = write_csv(tmp_path / "events.csv", ["event_id", "amount", "api_token"], rows)
    context = AdapterContext.from_manifest(manifest(), tmp_path)
    result = DataIntelligenceAdapter().execute(context)

    assert result.status is AdapterStatus.COMPLETED
    assert result.execution_metadata["datasets_considered"] == "1"
    assert result.execution_metadata["rows_analyzed"] == "40"
    assert any(item.rule_id == "DATA-GOVERNANCE-SENSITIVE-COLUMN-NAME" for item in result.findings)
    assert any(item.rule_id == "DATA-QUALITY-MISSINGNESS" for item in result.findings)
    serialized = json.dumps([item.to_dict() for item in result.findings])
    assert "SENSITIVE_VALUE_DO_NOT_EXPORT" not in serialized
    assert "api_token" not in serialized


def test_adapter_runs_isolation_forest_when_optional_extra_is_installed(tmp_path):
    sklearn = pytest.importorskip("sklearn")
    rows = []
    for index in range(39):
        rows.append([index, index * 0.75 + (index % 3) * 0.01])
    rows.append([40, 100_000])
    write_csv(tmp_path / "measurements.csv", ["x", "y"], rows)
    context = AdapterContext.from_manifest(manifest(), tmp_path)
    result = DataIntelligenceAdapter().execute(context)

    assert result.status is AdapterStatus.COMPLETED
    assert result.execution_metadata["anomaly_method"] == "isolation_forest"
    assert any(item.rule_id == "ML-UNSUPERVISED-ANOMALY" for item in result.findings)


def test_adapter_skips_when_no_csv_datasets_exist(tmp_path):
    (tmp_path / "notes.txt").write_text("no dataset", encoding="utf-8")
    context = AdapterContext.from_manifest(manifest(), tmp_path)
    result = DataIntelligenceAdapter().execute(context)
    assert result.status is AdapterStatus.SKIPPED
    assert result.execution_metadata["datasets_considered"] == "0"


def test_adapter_reports_partial_coverage_for_malformed_csv(tmp_path):
    (tmp_path / "broken.csv").write_text("a,a\n1,2\n", encoding="utf-8")
    context = AdapterContext.from_manifest(manifest(), tmp_path)
    result = DataIntelligenceAdapter().execute(context)
    assert result.status is AdapterStatus.PARTIAL
    assert any("malformed" in item for item in result.limitations)


def test_all_model_findings_remain_unverified(tmp_path):
    rows = [[index, index] for index in range(39)] + [[40, 99999]]
    write_csv(tmp_path / "outliers.csv", ["x", "y"], rows)
    context = AdapterContext.from_manifest(manifest(), tmp_path)
    result = DataIntelligenceAdapter().execute(context)
    assert all(item.verification == "unverified" for item in result.findings)


def test_workspace_csv_reader_rejects_symlinked_parent(tmp_path):
    from aegischain.data_intelligence import DatasetInputError, _read_csv

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    actual = workspace / "actual"
    actual.mkdir()
    (actual / "fixture.csv").write_text("metric\n1\n", encoding="utf-8")
    (workspace / "alias").symlink_to(actual, target_is_directory=True)

    try:
        _read_csv(workspace / "alias" / "fixture.csv", workspace_root=workspace)
    except DatasetInputError:
        pass
    else:
        raise AssertionError("descriptor-safe CSV reader followed a symlinked parent")
