import json

import pytest

from aegischain.adapter import AdapterContext, AdapterStatus
from aegischain.sandbox import SandboxPolicy, SandboxResult
from aegischain.sandbox_adapter import SandboxedJSONAdapter


def make_manifest():
    modules = {
        "evm_smart_contract": False,
        "blockchain_protocol": False,
        "ai_agent_llm": False,
        "web_api_appsec": True,
        "cloud_container": False,
        "software_supply_chain": False,
        "cryptography_pqc": False,
        "data_privacy_governance": False,
        "operational_resilience": False,
    }
    return {
        "schema_version": "1.0",
        "assessment_id": "sandbox-adapter-test",
        "authorization": {
            "authorized": True,
            "scope_description": "Owned local sandbox adapter fixture",
        },
        "targets": [{"kind": "repository", "path": "target"}],
        "modules": modules,
    }


def make_adapter():
    return SandboxedJSONAdapter(
        name="sandbox-fixture",
        version="1.0",
        domain="web_api_appsec",
        supported_target_kinds=frozenset({"repository"}),
        command=["/runtime/fixture"],
        runtime_roots=["/runtime"],
        policy=SandboxPolicy(),
        bwrap_path="/runtime/bwrap",
    )


def response(**overrides):
    payload = {
        "protocol_version": "1.0",
        "status": "completed",
        "findings": [],
        "evidence_artifacts": [],
        "limitations": [],
        "execution_metadata": {"mode": "in-process", "network": "enabled"},
    }
    payload.update(overrides)
    return json.dumps(payload)


def test_adapter_sends_relative_target_paths_and_parses_response(tmp_path, monkeypatch):
    from aegischain import sandbox_adapter

    workspace = tmp_path / "workspace"
    target = workspace / "target"
    target.mkdir(parents=True)
    (target / "sample.txt").write_text("fixture", encoding="utf-8")
    context = AdapterContext.from_manifest(make_manifest(), workspace)
    captured = {}

    def fake_run(command, **kwargs):
        captured["stdin"] = json.loads(kwargs["stdin_bytes"])
        return SandboxResult(0, response(), "", 0.01, False, False)

    monkeypatch.setattr(sandbox_adapter, "run_sandboxed", fake_run)
    result = make_adapter().execute(context)
    assert result.status is AdapterStatus.COMPLETED
    assert result.execution_metadata["mode"] == "bubblewrap"
    assert result.execution_metadata["network"] == "disabled"
    assert captured["stdin"]["target_scope"] == [{"kind": "repository", "path": "target"}]
    assert str(workspace) not in json.dumps(captured["stdin"])


def test_adapter_rejects_confirmed_subprocess_findings(tmp_path, monkeypatch):
    from aegischain import sandbox_adapter

    workspace = tmp_path / "workspace"
    (workspace / "target").mkdir(parents=True)
    context = AdapterContext.from_manifest(make_manifest(), workspace)
    finding = {
        "schema_version": "1.0",
        "fingerprint": "f" * 64,
        "analyzer": "sandbox-fixture",
        "analyzer_version": "1.0",
        "rule_id": "FIXTURE-1",
        "title": "Synthetic finding",
        "description": "Fixture only.",
        "severity": "low",
        "confidence": "medium",
        "verification": "confirmed",
        "locations": [],
        "evidence": ["synthetic evidence"],
    }
    monkeypatch.setattr(
        sandbox_adapter,
        "run_sandboxed",
        lambda *args, **kwargs: SandboxResult(
            0, response(findings=[finding]), "", 0.01, False, False
        ),
    )
    result = make_adapter().execute(context)
    assert result.status is AdapterStatus.FAILED
    assert "invalid response" in result.limitations[0]


@pytest.mark.parametrize(
    "stdout",
    [
        '{"protocol_version":"1.0","protocol_version":"1.0"}',
        '{"protocol_version":"2.0"}',
        '[]',
        'not-json',
    ],
)
def test_adapter_rejects_malformed_protocol_response(tmp_path, monkeypatch, stdout):
    from aegischain import sandbox_adapter

    workspace = tmp_path / "workspace"
    (workspace / "target").mkdir(parents=True)
    context = AdapterContext.from_manifest(make_manifest(), workspace)
    monkeypatch.setattr(
        sandbox_adapter,
        "run_sandboxed",
        lambda *args, **kwargs: SandboxResult(0, stdout, "", 0.01, False, False),
    )
    result = make_adapter().execute(context)
    assert result.status is AdapterStatus.FAILED


def test_adapter_reports_timeout_without_leaking_stderr(tmp_path, monkeypatch):
    from aegischain import sandbox_adapter

    workspace = tmp_path / "workspace"
    (workspace / "target").mkdir(parents=True)
    context = AdapterContext.from_manifest(make_manifest(), workspace)
    monkeypatch.setattr(
        sandbox_adapter,
        "run_sandboxed",
        lambda *args, **kwargs: SandboxResult(-9, "", "secret-token", 1.0, True, False),
    )
    result = make_adapter().execute(context)
    assert result.status is AdapterStatus.FAILED
    assert "secret-token" not in str(result)


def test_adapter_rejects_nonzero_process_exit(tmp_path, monkeypatch):
    from aegischain import sandbox_adapter

    workspace = tmp_path / "workspace"
    (workspace / "target").mkdir(parents=True)
    context = AdapterContext.from_manifest(make_manifest(), workspace)
    monkeypatch.setattr(
        sandbox_adapter,
        "run_sandboxed",
        lambda *args, **kwargs: SandboxResult(3, response(), "failure details", 0.1, False, False),
    )
    result = make_adapter().execute(context)
    assert result.status is AdapterStatus.FAILED
    assert "failure details" not in str(result)


def test_adapter_accepts_only_normalized_unverified_findings(tmp_path, monkeypatch):
    from aegischain import sandbox_adapter

    workspace = tmp_path / "workspace"
    (workspace / "target").mkdir(parents=True)
    context = AdapterContext.from_manifest(make_manifest(), workspace)
    finding = {
        "schema_version": "1.0",
        "fingerprint": "a" * 64,
        "analyzer": "sandbox-fixture",
        "analyzer_version": "1.0",
        "rule_id": "FIXTURE-2",
        "title": "Synthetic unverified signal",
        "description": "A test-only signal.",
        "severity": "low",
        "confidence": "medium",
        "verification": "unverified",
        "locations": [{"source_file": "target/sample.txt", "start_line": 1}],
        "evidence": ["Synthetic fixture output."],
    }
    monkeypatch.setattr(
        sandbox_adapter,
        "run_sandboxed",
        lambda *args, **kwargs: SandboxResult(
            0, response(findings=[finding]), "", 0.01, False, False
        ),
    )
    result = make_adapter().execute(context)
    assert result.status is AdapterStatus.COMPLETED
    assert len(result.findings) == 1
    assert result.findings[0].verification == "unverified"


def test_adapter_rejects_output_limited_response(tmp_path, monkeypatch):
    from aegischain import sandbox_adapter

    workspace = tmp_path / "workspace"
    (workspace / "target").mkdir(parents=True)
    context = AdapterContext.from_manifest(make_manifest(), workspace)
    monkeypatch.setattr(
        sandbox_adapter,
        "run_sandboxed",
        lambda *args, **kwargs: SandboxResult(
            0, response(), "", 0.01, False, True
        ),
    )
    result = make_adapter().execute(context)
    assert result.status is AdapterStatus.FAILED
    assert "output limit" in result.limitations[0]



def test_parent_execution_metadata_overrides_child_claims(tmp_path, monkeypatch):
    from aegischain import sandbox_adapter

    workspace = tmp_path / "workspace"
    (workspace / "target").mkdir(parents=True)
    context = AdapterContext.from_manifest(make_manifest(), workspace)
    monkeypatch.setattr(
        sandbox_adapter,
        "run_sandboxed",
        lambda *args, **kwargs: SandboxResult(
            0,
            response(execution_metadata={"mode": "host", "network": "enabled"}),
            "",
            0.01,
            False,
            False,
        ),
    )
    result = make_adapter().execute(context)
    assert result.status is AdapterStatus.COMPLETED
    assert result.execution_metadata["mode"] == "bubblewrap"
    assert result.execution_metadata["network"] == "disabled"


@pytest.mark.parametrize(
    "stdout",
    [
        '{"protocol_version":"1.0","status":NaN}',
        '{"protocol_version":"1.0","status":Infinity}',
        '{"protocol_version":"1.0","status":-Infinity}',
    ],
)
def test_adapter_rejects_non_finite_json_numbers(tmp_path, monkeypatch, stdout):
    from aegischain import sandbox_adapter

    workspace = tmp_path / "workspace"
    (workspace / "target").mkdir(parents=True)
    context = AdapterContext.from_manifest(make_manifest(), workspace)
    monkeypatch.setattr(
        sandbox_adapter,
        "run_sandboxed",
        lambda *args, **kwargs: SandboxResult(0, stdout, "", 0.01, False, False),
    )
    result = make_adapter().execute(context)
    assert result.status is AdapterStatus.FAILED


def test_adapter_rejects_lone_surrogate_response(tmp_path, monkeypatch):
    from aegischain import sandbox_adapter

    workspace = tmp_path / "workspace"
    (workspace / "target").mkdir(parents=True)
    context = AdapterContext.from_manifest(make_manifest(), workspace)
    monkeypatch.setattr(
        sandbox_adapter,
        "run_sandboxed",
        lambda *args, **kwargs: SandboxResult(
            0, '{"protocol_version":"1.0","status":"\\ud800"}', "", 0.01, False, False
        ),
    )
    result = make_adapter().execute(context)
    assert result.status is AdapterStatus.FAILED
