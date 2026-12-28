import json

import pytest

from aegischain.adapter import AdapterResult, AdapterStatus, SecurityAdapter
from aegischain.execution import AdapterExecution, AssessmentResult, run_assessment, write_assessment_result
from aegischain.risk_correlation import correlate_cross_domain_findings
from aegischain.report import render_markdown
from aegischain.finding import EvidenceLocation, Finding, stable_fingerprint


def manifest(*, authorized=True, enabled=None, kind="repository"):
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
    if enabled is not None:
        modules = enabled
    return {
        "schema_version": "1.0",
        "assessment_id": "execution-test-001",
        "authorization": {
            "authorized": authorized,
            "scope_description": "Owned local fixture for orchestrator tests",
        },
        "targets": [{"kind": kind, "path": "."}],
        "modules": modules,
    }


def sample_finding(analyzer="fixture"):
    location = EvidenceLocation(source_file="fixture.json", element_type="test")
    return Finding(
        schema_version="1.0",
        fingerprint=stable_fingerprint(analyzer, "TEST-001", "Fixture signal", (location,)),
        analyzer=analyzer,
        analyzer_version="1.0",
        rule_id="TEST-001",
        title="Fixture signal",
        description="A deterministic test finding.",
        severity="low",
        confidence="medium",
        verification="unverified",
        locations=(location,),
        evidence=("Synthetic fixture only.",),
    )


class FixtureAdapter(SecurityAdapter):
    domain = "web_api_appsec"
    supported_target_kinds = frozenset({"repository", "source", "config"})

    def __init__(self, name, status=AdapterStatus.COMPLETED, findings=(), limitations=(), metadata=None):
        self.name = name
        self.version = "1.0"
        self.result_status = status
        self.result_findings = tuple(findings)
        self.result_limitations = tuple(limitations)
        self.metadata = metadata or {}
        self.calls = 0

    def analyze(self, context):
        self.calls += 1
        return AdapterResult(
            adapter_name=self.name,
            adapter_version=self.version,
            domain=self.domain,
            status=self.result_status,
            findings=self.result_findings,
            limitations=self.result_limitations,
            execution_metadata=self.metadata,
        )


def test_runs_only_registered_adapters_for_enabled_domains(tmp_path):
    adapter = FixtureAdapter("api-fixture", findings=(sample_finding(),))
    result = run_assessment(manifest(), tmp_path, [adapter])
    assert adapter.calls == 1
    assert result.execution_status == "completed"
    assert result.coverage["web_api_appsec"] == "completed"
    assert result.coverage["cloud_container"] == "not_selected"
    payload = result.to_dict()
    assert payload["authorization"]["authorized"] is True
    assert payload["authorization"]["scope_description"] == "Owned local fixture for orchestrator tests"
    assert payload["target_scope"] == {"target_count": 1, "target_kinds": ["repository"]}
    assert len(result.findings) == 1


def test_missing_enabled_domain_adapter_is_explicitly_unsupported(tmp_path):
    modules = manifest()["modules"]
    modules["cloud_container"] = True
    result = run_assessment(manifest(enabled=modules), tmp_path, [])
    assert result.execution_status == "partial"
    assert result.coverage["web_api_appsec"] == "unsupported"
    assert result.coverage["cloud_container"] == "unsupported"
    assert all(item.status is AdapterStatus.UNSUPPORTED for item in result.executions)


def test_multiple_adapters_can_share_one_domain(tmp_path):
    first = FixtureAdapter("api-schema", findings=(sample_finding("schema"),))
    second = FixtureAdapter("cors-config", findings=(sample_finding("cors"),))
    result = run_assessment(manifest(), tmp_path, [second, first])
    assert first.calls == second.calls == 1
    assert len(result.executions) == 2
    assert len(result.findings) == 2
    assert [item.adapter_name for item in result.executions] == ["api-schema", "cors-config"]


def test_adapter_failure_is_isolated_and_secret_exception_text_is_not_reported(tmp_path):
    class BrokenAdapter(FixtureAdapter):
        def analyze(self, context):
            raise RuntimeError("token=super-secret-value")

    broken = BrokenAdapter("broken")
    healthy = FixtureAdapter("healthy", findings=(sample_finding("healthy"),))
    result = run_assessment(manifest(), tmp_path, [broken, healthy])
    assert result.execution_status == "partial"
    assert result.coverage["web_api_appsec"] == "partial"
    assert len(result.findings) == 1
    serialized = json.dumps(result.to_dict())
    assert "super-secret-value" not in serialized
    assert "RuntimeError" in serialized


def test_unsupported_target_kind_does_not_invoke_adapter(tmp_path):
    adapter = FixtureAdapter("repository-only")
    result = run_assessment(manifest(kind="artifact"), tmp_path, [adapter])
    assert adapter.calls == 0
    assert result.coverage["web_api_appsec"] == "unsupported"


def test_disabled_adapter_is_not_invoked(tmp_path):
    modules = manifest()["modules"]
    modules["web_api_appsec"] = False
    modules["evm_smart_contract"] = True
    adapter = FixtureAdapter("disabled-api")
    result = run_assessment(manifest(enabled=modules), tmp_path, [adapter])
    assert adapter.calls == 0
    assert result.coverage["web_api_appsec"] == "not_selected"
    assert result.coverage["evm_smart_contract"] == "unsupported"


def test_untrusted_or_missing_authorization_prevents_every_adapter_call(tmp_path):
    adapter = FixtureAdapter("must-not-run")
    payload = manifest(authorized=False)
    with pytest.raises(ValueError, match="explicit authorization"):
        run_assessment(payload, tmp_path, [adapter])
    assert adapter.calls == 0


def test_duplicate_adapter_identity_is_rejected(tmp_path):
    first = FixtureAdapter("same")
    second = FixtureAdapter("same")
    with pytest.raises(ValueError, match="duplicate adapter"):
        run_assessment(manifest(), tmp_path, [first, second])


def test_result_is_deterministic_for_adapter_registration_order(tmp_path):
    first = FixtureAdapter("alpha", findings=(sample_finding("alpha"),))
    second = FixtureAdapter("beta", findings=(sample_finding("beta"),))
    forward = run_assessment(manifest(), tmp_path, [first, second]).to_dict()
    reverse = run_assessment(manifest(), tmp_path, [second, first]).to_dict()
    assert forward == reverse


def test_execution_metadata_is_allowlisted_and_bounded(tmp_path):
    adapter = FixtureAdapter(
        "metadata",
        metadata={
            "mode": "local_static_only",
            "network": "disabled",
            "files_considered": "12",
            "secret_token": "must-not-appear",
            "rpc_url": "https://user:password@example.invalid",
            "long_value": "x" * 300,
        },
    )
    result = run_assessment(manifest(), tmp_path, [adapter])
    metadata = result.to_dict()["executions"][0]["execution_metadata"]
    assert metadata["files_considered"] == "12"
    assert metadata["mode"] == "in_process_trusted"
    assert metadata["network"] == "not_enforced"
    assert metadata["execution_boundary"] == "in_process_trusted"
    assert metadata["isolation_status"] == "not_isolated"
    assert len(metadata["invocation_digest"]) == 64
    assert len(metadata["manifest_digest"]) == 64
    assert "secret_token" not in metadata
    assert "rpc_url" not in metadata
    assert "long_value" not in metadata


def test_write_assessment_result_creates_three_deterministic_artifacts(tmp_path):
    adapter = FixtureAdapter("writer", findings=(sample_finding(),))
    result = run_assessment(manifest(), tmp_path, [adapter])
    paths = write_assessment_result(result, tmp_path / "out")
    assert set(paths) == {"assessment.json", "assessment.md", "assessment.sarif"}
    payload = json.loads((tmp_path / "out" / "assessment.json").read_text(encoding="utf-8"))
    assert payload["execution_status"] == "completed"
    assert json.loads((tmp_path / "out" / "assessment.sarif").read_text(encoding="utf-8"))["version"] == "2.1.0"



def test_data_science_adapter_runs_through_unified_orchestrator(tmp_path):
    import csv
    from aegischain.data_intelligence import DataIntelligenceAdapter

    dataset = tmp_path / "events.csv"
    with dataset.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(["value", "signal"])
        for index in range(39):
            writer.writerow([index, index * 2])
        writer.writerow([40, 100_000])

    modules = {name: False for name in manifest()["modules"]}
    modules["data_science_ml"] = True
    payload = manifest(enabled=modules)
    result = run_assessment(payload, tmp_path, [DataIntelligenceAdapter()])

    assert result.coverage["data_science_ml"] == "completed"
    assert result.executions[0].adapter_name == "data-intelligence"
    assert result.executions[0].status is AdapterStatus.COMPLETED
    assert result.to_dict()["target_scope"]["target_kinds"] == ["repository"]



def test_graph_intelligence_adapter_runs_through_unified_orchestrator(tmp_path):
    import csv
    from aegischain.graph_intelligence import GraphIntelligenceAdapter

    graph = tmp_path / "synthetic.edges.csv"
    with graph.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(["source", "target"])
        for index in range(20):
            writer.writerow(["hub", f"node-{index}"])
            writer.writerow([f"node-{index}", f"peer-{index}"])

    modules = {name: False for name in manifest()["modules"]}
    modules["graph_intelligence"] = True
    payload = manifest(enabled=modules)
    result = run_assessment(payload, tmp_path, [GraphIntelligenceAdapter()])

    assert result.coverage["graph_intelligence"] == "completed"
    assert result.executions[0].adapter_name == "graph-intelligence"
    assert result.executions[0].status is AdapterStatus.COMPLETED
    assert result.to_dict()["target_scope"]["target_kinds"] == ["repository"]



def test_skipped_specialist_does_not_degrade_completed_domain_coverage(tmp_path):
    completed = FixtureAdapter("applicable")
    skipped = FixtureAdapter("not-applicable", status=AdapterStatus.SKIPPED)
    result = run_assessment(manifest(), tmp_path, [skipped, completed])
    assert result.coverage["web_api_appsec"] == "completed"
    assert {item.status for item in result.executions} == {
        AdapterStatus.COMPLETED,
        AdapterStatus.SKIPPED,
    }


def test_domain_is_skipped_when_all_registered_specialists_skip(tmp_path):
    first = FixtureAdapter("no-input-a", status=AdapterStatus.SKIPPED)
    second = FixtureAdapter("no-input-b", status=AdapterStatus.SKIPPED)
    result = run_assessment(manifest(), tmp_path, [first, second])
    assert result.coverage["web_api_appsec"] == "skipped"



def test_cross_domain_correlation_is_deterministic_and_does_not_escalate_findings():
    executions = (
        AdapterExecution(
            domain="web_api_appsec",
            adapter_name="api-scanner",
            adapter_version="1.0",
            status=AdapterStatus.COMPLETED,
        ),
        AdapterExecution(
            domain="cloud_container",
            adapter_name="container-scanner",
            adapter_version="2.0",
            status=AdapterStatus.COMPLETED,
        ),
    )
    findings = (
        sample_finding("api-scanner"),
        sample_finding("container-scanner"),
    )
    result = AssessmentResult(
        assessment_id="correlation-test",
        scope_description="Synthetic local fixture",
        target_count=1,
        target_kinds=("repository",),
        execution_status="completed",
        coverage={"web_api_appsec": "completed", "cloud_container": "completed"},
        executions=executions,
        findings=findings,
    )

    payload = result.to_dict()
    correlations = payload["cross_domain_correlations"]
    assert len(correlations) == 1
    item = correlations[0]
    assert item["correlation_type"] == "shared_source_location"
    assert item["correlation_status"] == "hypothesis"
    assert item["confidence"] == "low"
    assert item["domains"] == ["cloud_container", "web_api_appsec"]
    assert item["source_file"] == "fixture.json"
    assert item["source_commit_binding"] == "unbound"
    assert item["finding_count"] == 2
    assert payload["summary"]["confirmed_count"] == 0
    assert payload["summary"]["verification"]["unverified"] == 2
    markdown = render_markdown(payload)
    assert "Cross-domain correlations" in markdown
    assert "hypothesis (low confidence)" in markdown
    assert "do not establish common cause" in markdown

    reversed_correlations = correlate_cross_domain_findings(
        tuple(reversed(executions)), tuple(reversed(findings))
    )
    assert reversed_correlations == correlations


def test_cross_domain_correlation_rejects_ambiguous_adapters_and_unsafe_paths():
    from dataclasses import replace

    executions = (
        AdapterExecution(
            domain="web_api_appsec",
            adapter_name="shared-adapter",
            adapter_version="1.0",
            status=AdapterStatus.COMPLETED,
        ),
        AdapterExecution(
            domain="cloud_container",
            adapter_name="shared-adapter",
            adapter_version="1.0",
            status=AdapterStatus.COMPLETED,
        ),
        AdapterExecution(
            domain="software_supply_chain",
            adapter_name="supply-chain-scanner",
            adapter_version="1.0",
            status=AdapterStatus.COMPLETED,
        ),
    )
    ambiguous = sample_finding("shared-adapter")
    unsafe = replace(
        sample_finding("supply-chain-scanner"),
        locations=(EvidenceLocation(source_file="../outside.txt"),),
    )
    absolute = replace(
        sample_finding("supply-chain-scanner"),
        fingerprint="absolute-path-fingerprint",
        locations=(EvidenceLocation(source_file="/etc/passwd"),),
    )

    assert correlate_cross_domain_findings(executions, (ambiguous, unsafe, absolute)) == []



def test_cross_domain_correlation_binds_only_full_commit_ids():
    from dataclasses import replace

    executions = (
        AdapterExecution(
            domain="web_api_appsec",
            adapter_name="api-scanner",
            adapter_version="1.0",
            status=AdapterStatus.COMPLETED,
        ),
        AdapterExecution(
            domain="cloud_container",
            adapter_name="container-scanner",
            adapter_version="1.0",
            status=AdapterStatus.COMPLETED,
        ),
    )
    commit = "a" * 40
    findings = (
        replace(sample_finding("api-scanner"), target_commit=commit),
        replace(sample_finding("container-scanner"), target_commit=commit),
    )
    result = correlate_cross_domain_findings(executions, findings)
    assert len(result) == 1
    assert result[0]["source_commit"] == commit
    assert result[0]["source_commit_binding"] == "bound"

    malformed = (
        replace(sample_finding("api-scanner"), target_commit="main"),
        replace(sample_finding("container-scanner"), target_commit="main"),
    )
    unbound = correlate_cross_domain_findings(executions, malformed)
    assert len(unbound) == 1
    assert unbound[0]["source_commit"] is None
    assert unbound[0]["source_commit_binding"] == "unbound"



def test_cross_domain_correlation_applies_group_and_fingerprint_bounds():
    from dataclasses import replace

    executions = (
        AdapterExecution(
            domain="web_api_appsec",
            adapter_name="api-scanner",
            adapter_version="1.0",
            status=AdapterStatus.COMPLETED,
        ),
        AdapterExecution(
            domain="cloud_container",
            adapter_name="container-scanner",
            adapter_version="1.0",
            status=AdapterStatus.COMPLETED,
        ),
    )
    findings = []
    for index in range(60):
        findings.append(replace(
            sample_finding("api-scanner"),
            fingerprint=f"api-fingerprint-{index:03d}",
        ))
        findings.append(replace(
            sample_finding("container-scanner"),
            fingerprint=f"container-fingerprint-{index:03d}",
        ))
    one_group = correlate_cross_domain_findings(executions, findings)
    assert len(one_group) == 1
    assert one_group[0]["finding_count"] == 120
    assert len(one_group[0]["finding_fingerprints"]) == 50
    assert one_group[0]["truncated"] is True

    many_findings = []
    for index in range(101):
        many_findings.append(replace(
            sample_finding("api-scanner"),
            fingerprint=f"api-{index:03d}",
            locations=(EvidenceLocation(source_file=f"src/module-{index:03d}.py"),),
        ))
        many_findings.append(replace(
            sample_finding("container-scanner"),
            fingerprint=f"container-{index:03d}",
            locations=(EvidenceLocation(source_file=f"src/module-{index:03d}.py"),),
        ))
    many_groups = correlate_cross_domain_findings(executions, many_findings)
    assert len(many_groups) == 100



def test_cross_domain_correlation_preserves_fingerprint_collisions_across_domains():
    from dataclasses import replace

    executions = (
        AdapterExecution(
            domain="web_api_appsec",
            adapter_name="api-scanner",
            adapter_version="1.0",
            status=AdapterStatus.COMPLETED,
        ),
        AdapterExecution(
            domain="cloud_container",
            adapter_name="container-scanner",
            adapter_version="1.0",
            status=AdapterStatus.COMPLETED,
        ),
    )
    findings = (
        replace(sample_finding("api-scanner"), fingerprint="same-fingerprint"),
        replace(sample_finding("container-scanner"), fingerprint="same-fingerprint"),
    )
    result = correlate_cross_domain_findings(executions, findings)
    assert len(result) == 1
    assert result[0]["finding_count"] == 2
    assert result[0]["finding_fingerprints"] == ["same-fingerprint", "same-fingerprint"]


def test_parent_attests_successful_bubblewrap_execution_and_runtime_config_digest(tmp_path, monkeypatch):
    from aegischain.sandbox_adapter import SandboxedJSONAdapter
    from aegischain.sandbox import SandboxResult
    from aegischain import sandbox_adapter

    runtime = tmp_path / "runtime"
    runtime.mkdir()
    executable = runtime / "python"
    executable.write_text("fixture", encoding="utf-8")
    executable.chmod(0o755)
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    adapter = SandboxedJSONAdapter(
        name="sandbox-fixture",
        version="1.0",
        domain="web_api_appsec",
        supported_target_kinds=frozenset({"repository"}),
        command=(str(executable), "-c", "worker"),
        runtime_roots=(runtime,),
    )
    monkeypatch.setattr(
        sandbox_adapter,
        "run_sandboxed",
        lambda *args, **kwargs: SandboxResult(
            0,
            json.dumps({
                "protocol_version": "1.0",
                "status": "completed",
                "findings": [],
                "evidence_artifacts": [],
                "limitations": [],
                "execution_metadata": {
                    "mode": "child-spoofed",
                    "network": "enabled",
                    "secret": "must-not-appear",
                },
            }),
            "",
            0.01,
            False,
            False,
        ),
    )
    result = run_assessment(manifest(), workspace, [adapter])
    metadata = result.to_dict()["executions"][0]["execution_metadata"]
    assert metadata["mode"] == "bubblewrap"
    assert metadata["network"] == "disabled"
    assert metadata["execution_boundary"] == "bubblewrap"
    assert metadata["isolation_status"] == "established"
    assert len(metadata["invocation_digest"]) == 64
    assert len(metadata["runtime_config_digest"]) == 64
    assert len(metadata["manifest_digest"]) == 64
    assert "secret" not in metadata


def test_parent_marks_unavailable_bubblewrap_as_failed_closed(tmp_path, monkeypatch):
    from aegischain.sandbox_adapter import SandboxedJSONAdapter
    from aegischain.sandbox import SandboxError
    from aegischain import sandbox_adapter

    runtime = tmp_path / "runtime"
    runtime.mkdir()
    executable = runtime / "python"
    executable.write_text("fixture", encoding="utf-8")
    executable.chmod(0o755)
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    adapter = SandboxedJSONAdapter(
        name="sandbox-fixture",
        version="1.0",
        domain="web_api_appsec",
        supported_target_kinds=frozenset({"repository"}),
        command=(str(executable), "-c", "worker"),
        runtime_roots=(runtime,),
    )
    monkeypatch.setattr(
        sandbox_adapter,
        "run_sandboxed",
        lambda *args, **kwargs: (_ for _ in ()).throw(SandboxError("host detail")),
    )
    result = run_assessment(manifest(), workspace, [adapter])
    metadata = result.to_dict()["executions"][0]["execution_metadata"]
    assert result.executions[0].status is AdapterStatus.FAILED
    assert metadata["mode"] == "bubblewrap_failed_closed"
    assert metadata["network"] == "not_established"
    assert metadata["execution_boundary"] == "bubblewrap"
    assert metadata["isolation_status"] == "failed_closed"
    assert len(metadata["runtime_config_digest"]) == 64
    assert "host detail" not in json.dumps(result.to_dict())


def test_parent_invocation_digest_is_deterministic_for_same_scope(tmp_path):
    first = run_assessment(manifest(), tmp_path, [FixtureAdapter("stable")])
    second = run_assessment(manifest(), tmp_path, [FixtureAdapter("stable")])
    first_metadata = first.to_dict()["executions"][0]["execution_metadata"]
    second_metadata = second.to_dict()["executions"][0]["execution_metadata"]
    assert first_metadata["invocation_digest"] == second_metadata["invocation_digest"]


def test_markdown_report_exposes_execution_boundary_and_digests(tmp_path):
    result = run_assessment(manifest(), tmp_path, [FixtureAdapter("ledger")])
    markdown = render_markdown(result.to_dict())
    assert "## Execution ledger" in markdown
    assert "in\\_process\\_trusted" in markdown
    assert "not\\_isolated" in markdown
    assert "not\\_enforced" in markdown
    assert "Invocation digest:" in markdown


def test_runtime_config_digest_changes_when_sandbox_policy_changes(tmp_path, monkeypatch):
    from aegischain.sandbox_adapter import SandboxedJSONAdapter
    from aegischain.sandbox import SandboxPolicy, SandboxResult
    from aegischain import sandbox_adapter

    runtime = tmp_path / "runtime"
    runtime.mkdir()
    executable = runtime / "python"
    executable.write_text("fixture", encoding="utf-8")
    executable.chmod(0o755)
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    monkeypatch.setattr(
        sandbox_adapter,
        "run_sandboxed",
        lambda *args, **kwargs: SandboxResult(
            0,
            json.dumps({
                "protocol_version": "1.0",
                "status": "completed",
                "findings": [],
                "evidence_artifacts": [],
                "limitations": [],
                "execution_metadata": {"mode": "bubblewrap", "network": "disabled"},
            }),
            "",
            0.01,
            False,
            False,
        ),
    )
    def adapter(timeout):
        return SandboxedJSONAdapter(
            name="sandbox-config",
            version="1.0",
            domain="web_api_appsec",
            supported_target_kinds=frozenset({"repository"}),
            command=(str(executable), "-c", "worker"),
            runtime_roots=(runtime,),
            policy=SandboxPolicy(timeout_seconds=timeout),
        )
    first = run_assessment(manifest(), workspace, [adapter(10)])
    second = run_assessment(manifest(), workspace, [adapter(11)])
    first_meta = first.to_dict()["executions"][0]["execution_metadata"]
    second_meta = second.to_dict()["executions"][0]["execution_metadata"]
    assert first_meta["runtime_config_digest"] != second_meta["runtime_config_digest"]
    assert first_meta["invocation_digest"] != second_meta["invocation_digest"]


def test_invocation_digest_changes_when_validated_manifest_changes(tmp_path):
    first_manifest = manifest()
    second_manifest = manifest()
    second_manifest["authorization"]["scope_description"] = "Different authorized local fixture"
    first = run_assessment(first_manifest, tmp_path, [FixtureAdapter("manifest-bound")])
    second = run_assessment(second_manifest, tmp_path, [FixtureAdapter("manifest-bound")])
    first_meta = first.to_dict()["executions"][0]["execution_metadata"]
    second_meta = second.to_dict()["executions"][0]["execution_metadata"]
    assert first_meta["manifest_digest"] != second_meta["manifest_digest"]
    assert first_meta["invocation_digest"] != second_meta["invocation_digest"]
