import io
import json

from aegischain.adapter import AdapterContext
from aegischain.sandbox_worker import main


class _Input:
    def __init__(self, payload: bytes):
        self.buffer = io.BytesIO(payload)


def _manifest():
    return {
        "schema_version": "1.0",
        "assessment_id": "worker-test",
        "authorization": {
            "authorized": True,
            "scope_description": "Owned synthetic model robustness fixture",
        },
        "targets": [{"kind": "repository", "path": "datasets"}],
        "modules": {"data_science_ml": True},
    }


def test_worker_executes_only_its_allowlisted_adapter(tmp_path, monkeypatch, capsys):
    datasets = tmp_path / "datasets"
    datasets.mkdir()
    (datasets / "model.robustness.csv").write_text(
        "y_true,clean_score,perturbed_score\n0,0.1,0.1\n0,0.2,0.7\n1,0.8,0.4\n1,0.9,0.9\n",
        encoding="utf-8",
    )
    manifest = _manifest()
    context = AdapterContext.from_manifest(manifest, tmp_path)
    monkeypatch.setattr(
        AdapterContext,
        "from_manifest",
        classmethod(lambda cls, payload, workspace: context),
    )
    request = {
        "protocol_version": "1.0",
        "assessment_id": "worker-test",
        "adapter_name": "model-robustness",
        "target_scope": [{"kind": "repository", "path": "datasets"}],
        "manifest": manifest,
    }
    monkeypatch.setattr("sys.stdin", _Input(json.dumps(request).encode()))
    assert main() == 0
    response = json.loads(capsys.readouterr().out)
    assert response["protocol_version"] == "1.0"
    assert response["status"] == "completed"
    assert response["execution_metadata"]["robustness_flip_rate"] == "0.500000"
    assert response["evidence_artifacts"] == ["datasets/model.robustness.csv"]


def test_worker_rejects_target_scope_mismatch_without_leaking_details(tmp_path, monkeypatch, capsys):
    from aegischain.adapter import AdapterContext
    (tmp_path / "datasets").mkdir()
    context = AdapterContext.from_manifest(_manifest(), tmp_path)
    monkeypatch.setattr(
        AdapterContext,
        "from_manifest",
        classmethod(lambda cls, payload, workspace: context),
    )
    request = {
        "protocol_version": "1.0",
        "assessment_id": "worker-test",
        "adapter_name": "model-robustness",
        "target_scope": [{"kind": "repository", "path": "../outside"}],
        "manifest": _manifest(),
    }
    monkeypatch.setattr("sys.stdin", _Input(json.dumps(request).encode()))
    assert main() == 2
    output = capsys.readouterr().out
    response = json.loads(output)
    assert response["status"] == "failed"
    assert "../outside" not in output
    assert "traceback" not in output.lower()


def test_worker_rejects_duplicate_json_keys(monkeypatch, capsys):
    monkeypatch.setattr(
        "sys.stdin",
        _Input(b'{"protocol_version":"1.0","protocol_version":"1.0"}'),
    )
    assert main() == 2
    response = json.loads(capsys.readouterr().out)
    assert response["status"] == "failed"



def test_worker_executes_allowlisted_model_evaluation_adapter(tmp_path, monkeypatch, capsys):
    from aegischain.adapter import AdapterContext

    datasets = tmp_path / "datasets"
    datasets.mkdir()
    (datasets / "classifier.evaluation.csv").write_text(
        "y_true,y_score\n0,0.05\n0,0.20\n1,0.80\n1,0.95\n",
        encoding="utf-8",
    )
    manifest = _manifest()
    context = AdapterContext.from_manifest(manifest, tmp_path)
    monkeypatch.setattr(
        AdapterContext,
        "from_manifest",
        classmethod(lambda cls, payload, workspace: context),
    )
    request = {
        "protocol_version": "1.0",
        "assessment_id": "worker-test",
        "adapter_name": "model-evaluation",
        "target_scope": [{"kind": "repository", "path": "datasets"}],
        "manifest": manifest,
    }
    monkeypatch.setattr("sys.stdin", _Input(json.dumps(request).encode()))
    assert main() == 0
    response = json.loads(capsys.readouterr().out)
    assert response["status"] == "completed"
    assert response["execution_metadata"]["evaluation_roc_auc"] == "1.000000"
    assert response["evidence_artifacts"] == ["datasets/classifier.evaluation.csv"]


def test_worker_rejects_non_allowlisted_adapter(tmp_path, monkeypatch, capsys):
    request = {
        "protocol_version": "1.0",
        "assessment_id": "worker-test",
        "adapter_name": "arbitrary-plugin",
        "target_scope": [{"kind": "repository", "path": "datasets"}],
        "manifest": _manifest(),
    }
    monkeypatch.setattr("sys.stdin", _Input(json.dumps(request).encode()))
    assert main() == 2
    response = json.loads(capsys.readouterr().out)
    assert response["status"] == "failed"


def test_worker_executes_allowlisted_data_intelligence_adapter(tmp_path, monkeypatch, capsys):
    datasets = tmp_path / "datasets"
    datasets.mkdir()
    (datasets / "quality.csv").write_text(
        "feature,email\n1,a@example.test\n2,b@example.test\n3,c@example.test\n4,d@example.test\n",
        encoding="utf-8",
    )
    manifest = _manifest()
    context = AdapterContext.from_manifest(manifest, tmp_path)
    monkeypatch.setattr(
        AdapterContext,
        "from_manifest",
        classmethod(lambda cls, payload, workspace: context),
    )
    request = {
        "protocol_version": "1.0",
        "assessment_id": "worker-test",
        "adapter_name": "data-intelligence",
        "target_scope": [{"kind": "repository", "path": "datasets"}],
        "manifest": manifest,
    }
    monkeypatch.setattr("sys.stdin", _Input(json.dumps(request).encode()))
    assert main() == 0
    response = json.loads(capsys.readouterr().out)
    assert response["status"] == "completed"
    assert response["execution_metadata"]["datasets_considered"] == "1"
    assert all(item["verification"] == "unverified" for item in response["findings"])


def test_worker_executes_allowlisted_graph_intelligence_adapter(tmp_path, monkeypatch, capsys):
    datasets = tmp_path / "datasets"
    datasets.mkdir()
    (datasets / "network.edges.csv").write_text(
        "source,target\nhub,leaf-1\nhub,leaf-2\nleaf-1,peer-1\nleaf-2,peer-2\n",
        encoding="utf-8",
    )
    manifest = {
        **_manifest(),
        "modules": {"graph_intelligence": True},
    }
    context = AdapterContext.from_manifest(manifest, tmp_path)
    monkeypatch.setattr(
        AdapterContext,
        "from_manifest",
        classmethod(lambda cls, payload, workspace: context),
    )
    request = {
        "protocol_version": "1.0",
        "assessment_id": "worker-test",
        "adapter_name": "graph-intelligence",
        "target_scope": [{"kind": "repository", "path": "datasets"}],
        "manifest": manifest,
    }
    monkeypatch.setattr("sys.stdin", _Input(json.dumps(request).encode()))
    assert main() == 0
    response = json.loads(capsys.readouterr().out)
    assert response["status"] == "completed"
    assert response["execution_metadata"]["edges_analyzed"] == "4"
    assert all(item["verification"] == "unverified" for item in response["findings"])


def test_worker_rejects_non_finite_json_numbers(monkeypatch, capsys):
    for token in (b"NaN", b"Infinity", b"-Infinity"):
        payload = b'{"protocol_version":"1.0","value":' + token + b"}"
        monkeypatch.setattr("sys.stdin", _Input(payload))
        assert main() == 2
        output = capsys.readouterr().out
        assert token.decode() not in output
        assert json.loads(output)["status"] == "failed"
