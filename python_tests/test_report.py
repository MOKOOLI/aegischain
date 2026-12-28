import json

import pytest

from aegischain.report import build_report, finding_from_dict, render_markdown, write_report
from aegischain.finding import EvidenceLocation, Finding


def manifest():
    return {
        "schema_version": "1.0",
        "assessment_id": "report-test",
        "authorization": {"authorized": True, "scope_description": "Local owned repository"},
        "targets": [{"kind": "repository", "path": "."}],
        "modules": {"evm_smart_contract": True, "ai_agent_llm": False},
    }


def finding_payload(**overrides):
    payload = {
        "schema_version": "1.0",
        "fingerprint": "fp-001",
        "analyzer": "unit-test",
        "analyzer_version": "1.0",
        "rule_id": "TEST-001",
        "title": "Example finding",
        "description": "A test-only issue.",
        "severity": "medium",
        "confidence": "high",
        "verification": "unverified",
        "locations": [{"source_file": "src/example.py", "start_line": 2, "end_line": 3}],
        "evidence": ["Fixture evidence only."],
        "remediation": "Use a safe implementation.",
        "target_commit": "abc123",
    }
    payload.update(overrides)
    return payload


def test_finding_parser_rejects_confirmed_without_evidence():
    with pytest.raises(ValueError, match="require evidence"):
        finding_from_dict(finding_payload(verification="confirmed", evidence=[]))


def test_finding_parser_rejects_invalid_line_ranges():
    with pytest.raises(ValueError, match="cannot precede"):
        finding_from_dict(finding_payload(locations=[{"source_file": "a.py", "start_line": 9, "end_line": 2}]))


def test_report_is_deterministic_and_does_not_claim_execution():
    finding = finding_from_dict(finding_payload())
    first = build_report(manifest(), [finding])
    second = build_report(manifest(), [finding])
    assert first == second
    assert first["execution_status"] == "report_only_no_scanner_execution"
    assert first["coverage"]["evm_smart_contract"] == "configured_not_executed"
    assert first["summary"]["confirmed_count"] == 0


def test_markdown_warns_that_empty_findings_do_not_prove_security():
    report = build_report(manifest(), [])
    markdown = render_markdown(report)
    assert "does not establish security" in markdown
    assert "No normalized findings" in markdown


def test_write_report_creates_three_artifacts(tmp_path):
    manifest_path = tmp_path / "manifest.json"
    findings_path = tmp_path / "findings.json"
    output = tmp_path / "out"
    manifest_path.write_text(json.dumps(manifest()), encoding="utf-8")
    findings_path.write_text(json.dumps([finding_payload()]), encoding="utf-8")
    paths = write_report(manifest_path, findings_path, output)
    assert set(paths) == {"report.json", "report.md", "report.sarif"}
    assert json.loads((output / "report.sarif").read_text(encoding="utf-8"))["version"] == "2.1.0"


def test_rejects_non_array_findings_input(tmp_path):
    manifest_path = tmp_path / "manifest.json"
    findings_path = tmp_path / "findings.json"
    manifest_path.write_text(json.dumps(manifest()), encoding="utf-8")
    findings_path.write_text("{}", encoding="utf-8")
    with pytest.raises(ValueError, match="JSON array"):
        write_report(manifest_path, findings_path, tmp_path / "out")


def test_markdown_escapes_untrusted_analyzer_text():
    payload = finding_payload(
        title="# injected heading [link](https://evil.invalid)",
        description="![image](https://evil.invalid/x)",
        evidence=["<script>alert(1)</script>"],
    )
    markdown = render_markdown(build_report(manifest(), [finding_from_dict(payload)]))
    assert "\\#" in markdown
    assert "\\[" in markdown
    assert "\\!" in markdown
    assert "\\<" in markdown


def test_report_order_is_independent_of_input_order_for_tied_identity():
    first_payload = finding_payload(analyzer="analyzer-b", evidence=["evidence-b"])
    second_payload = finding_payload(analyzer="analyzer-a", evidence=["evidence-a"])
    first = finding_from_dict(first_payload)
    second = finding_from_dict(second_payload)

    forward = build_report(manifest(), [first, second])
    reverse = build_report(manifest(), [second, first])

    assert forward == reverse


def test_report_sort_includes_location_metadata_and_remediation():
    first_payload = finding_payload(
        locations=[{"source_file": "z.py", "start_line": 4, "end_line": 4, "element_name": "z"}],
        remediation="z remediation",
    )
    second_payload = finding_payload(
        locations=[{"source_file": "a.py", "start_line": 2, "end_line": 2, "element_name": "a"}],
        remediation="a remediation",
    )
    first = finding_from_dict(first_payload)
    second = finding_from_dict(second_payload)

    assert build_report(manifest(), [first, second]) == build_report(manifest(), [second, first])
