""""Deterministic multi-domain assessment report generation."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

from .finding import EvidenceLocation, Finding
from .manifest import SUPPORTED_MODULES, validate_manifest
from .sarif import to_sarif

_SEVERITIES = {"critical", "high", "medium", "low", "informational", "unknown"}
_CONFIDENCES = {"high", "medium", "low", "unknown"}
_VERIFICATIONS = {"unverified", "reproduced", "confirmed", "rejected"}


def finding_from_dict(payload: Any) -> Finding:
    """Parse untrusted normalized finding JSON with strict field/type checks."""
    if not isinstance(payload, dict):
        raise ValueError("each finding must be an object")
    required = {
        "schema_version", "fingerprint", "analyzer", "rule_id", "title",
        "description", "severity", "confidence", "verification",
        "locations", "evidence",
    }
    missing = required.difference(payload)
    if missing:
        raise ValueError(f"finding missing fields: {', '.join(sorted(missing))}")
    if payload["schema_version"] != "1.0":
        raise ValueError("unsupported finding schema_version")
    for field in ("fingerprint", "analyzer", "rule_id", "title", "description"):
        if not isinstance(payload[field], str) or not payload[field].strip():
            raise ValueError(f"finding {field} must be a non-empty string")
    if payload["severity"] not in _SEVERITIES:
        raise ValueError("invalid finding severity")
    if payload["confidence"] not in _CONFIDENCES:
        raise ValueError("invalid finding confidence")
    if payload["verification"] not in _VERIFICATIONS:
        raise ValueError("invalid finding verification")
    if not isinstance(payload["locations"], list) or not isinstance(payload["evidence"], list):
        raise ValueError("finding locations and evidence must be arrays")
    if payload["verification"] == "confirmed" and not payload["evidence"]:
        raise ValueError("confirmed findings require evidence")

    locations = []
    for item in payload["locations"]:
        if not isinstance(item, dict):
            raise ValueError("finding location must be an object")
        source_file = item.get("source_file")
        start_line = item.get("start_line")
        end_line = item.get("end_line")
        if source_file is not None and not isinstance(source_file, str):
            raise ValueError("location source_file must be a string")
        for label, line in (("start_line", start_line), ("end_line", end_line)):
            if line is not None and (type(line) is not int or line < 1):
                raise ValueError(f"location {label} must be a positive integer")
        if start_line is not None and end_line is not None and end_line < start_line:
            raise ValueError("location end_line cannot precede start_line")
        element_type = item.get("element_type")
        element_name = item.get("element_name")
        if element_type is not None and not isinstance(element_type, str):
            raise ValueError("location element_type must be a string")
        if element_name is not None and not isinstance(element_name, str):
            raise ValueError("location element_name must be a string")
        locations.append(EvidenceLocation(
            source_file=source_file,
            start_line=start_line,
            end_line=end_line,
            element_type=element_type,
            element_name=element_name,
        ))

    if not all(isinstance(item, str) and item.strip() for item in payload["evidence"]):
        raise ValueError("evidence entries must be non-empty strings")
    analyzer_version = payload.get("analyzer_version")
    remediation = payload.get("remediation")
    target_commit = payload.get("target_commit")
    for label, value in (("analyzer_version", analyzer_version), ("remediation", remediation), ("target_commit", target_commit)):
        if value is not None and not isinstance(value, str):
            raise ValueError(f"{label} must be a string or null")

    return Finding(
        schema_version=payload["schema_version"],
        fingerprint=payload["fingerprint"],
        analyzer=payload["analyzer"],
        analyzer_version=analyzer_version,
        rule_id=payload["rule_id"],
        title=payload["title"],
        description=payload["description"],
        severity=payload["severity"],
        confidence=payload["confidence"],
        verification=payload["verification"],
        locations=tuple(locations),
        evidence=tuple(payload["evidence"]),
        remediation=remediation,
        target_commit=target_commit,
    )


def _finding_sort_key(item: Finding) -> tuple[Any, ...]:
    """Order every serialized field so output is independent of input ordering."""
    locations = tuple(sorted((
        location.source_file or "",
        location.start_line or 0,
        location.end_line or 0,
        location.element_type or "",
        location.element_name or "",
    ) for location in item.locations))
    return (
        item.fingerprint, item.rule_id, item.title, item.analyzer,
        item.analyzer_version or "", item.severity, item.confidence,
        item.verification, item.description, locations,
        tuple(sorted(item.evidence)), item.remediation or "", item.target_commit or "",
    )


def build_report(manifest: dict[str, Any], findings: list[Finding]) -> dict[str, Any]:
    """Build a stable report; configured modules are not misrepresented as executed."""
    validate_manifest(manifest)
    enabled = sorted(name for name, value in manifest["modules"].items() if value)
    coverage = {
        module: ("configured_not_executed" if module in enabled else "not_selected")
        for module in sorted(SUPPORTED_MODULES)
    }
    ordered = sorted(findings, key=_finding_sort_key)
    severity_counts = Counter(item.severity for item in ordered)
    verification_counts = Counter(item.verification for item in ordered)
    return {
        "schema_version": "1.0",
        "product": "AegisChain",
        "assessment_id": manifest["assessment_id"],
        "authorization": {
            "authorized": True,
            "scope_description": manifest["authorization"]["scope_description"],
        },
        "execution_status": "report_only_no_scanner_execution",
        "coverage": coverage,
        "summary": {
            "finding_count": len(ordered),
            "severity": {key: severity_counts.get(key, 0) for key in sorted(_SEVERITIES)},
            "verification": {key: verification_counts.get(key, 0) for key in sorted(_VERIFICATIONS)},
            "confirmed_count": verification_counts.get("confirmed", 0),
        },
        "findings": [item.to_dict() for item in ordered],
    }


def _escape_markdown(value: str) -> str:
    """Escape untrusted analyzer/manifest text before placing it in Markdown."""
    escaped = value.replace(chr(92), chr(92) * 2)
    for character in ("&", "<", ">", chr(96), "*", "_", "{", "}", "[", "]", "(", ")", "#", "+", "-", ".", "!", "|"):
        escaped = escaped.replace(character, chr(92) + character)
    return escaped


def render_markdown(report: dict[str, Any]) -> str:
    """Render a concise deterministic report with untrusted text escaped."""

    summary = report["summary"]
    lines = [
        f"# AegisChain Assessment: {_escape_markdown(report['assessment_id'])}",
        "",
        f"- Execution status: {_escape_markdown(report['execution_status'])}",
        "- Authorization: explicitly declared in manifest",
        f"- Findings: **{summary['finding_count']}**",
        f"- Confirmed findings: **{summary['confirmed_count']}**",
        "",
        "## Severity",
        "",
    ]
    for severity, count in summary["severity"].items():
        lines.append(f"- {severity}: {count}")
    lines.extend(["", "## Domain coverage", ""])
    for module, status in report["coverage"].items():
        lines.append(f"- {_escape_markdown(module)}: {_escape_markdown(status)}")
    executions = report.get("executions")
    if executions is not None:
        lines.extend(["", "## Execution ledger", ""])
        if not executions:
            lines.append("No adapter execution records were supplied.")
            lines.append("")
        for execution in executions:
            metadata = execution.get("execution_metadata") or {}
            identity = execution.get("adapter_name") or "no adapter registered"
            version = execution.get("adapter_version") or "n/a"
            lines.extend([
                f"### {_escape_markdown(str(identity))} ({_escape_markdown(str(version))})",
                "",
                f"- Domain: {_escape_markdown(str(execution.get('domain', 'unknown')))}",
                f"- Status: {_escape_markdown(str(execution.get('status', 'unknown')))}",
                f"- Boundary: {_escape_markdown(str(metadata.get('execution_boundary', 'not_recorded')))}",
                f"- Isolation: {_escape_markdown(str(metadata.get('isolation_status', 'not_recorded')))}",
                f"- Network: {_escape_markdown(str(metadata.get('network', 'not_recorded')))}",
                f"- Invocation digest: {_escape_markdown(str(metadata.get('invocation_digest', 'not_recorded')))}",
            ])
            if metadata.get("runtime_config_digest"):
                lines.append(
                    f"- Runtime config digest: {_escape_markdown(str(metadata['runtime_config_digest']))}"
                )
            if execution.get("limitations"):
                lines.append("- Limitations:")
                lines.extend(
                    f"  - {_escape_markdown(str(item))}" for item in execution["limitations"]
                )
            lines.append("")
    lines.extend(["", "## Findings", ""])
    if not report["findings"]:
        lines.append("No normalized findings were supplied. This is not evidence that the target is secure.")
    for item in report["findings"]:
        lines.extend([
            f"### [{_escape_markdown(item['severity'].upper())}] {_escape_markdown(item['title'])}",
            "",
            f"- Rule: {_escape_markdown(item['rule_id'])}",
            f"- Verification: {_escape_markdown(item['verification'])}",
            f"- Confidence: {_escape_markdown(item['confidence'])}",
            f"- Fingerprint: {_escape_markdown(item['fingerprint'])}",
            "",
            _escape_markdown(item["description"]),
            "",
        ])
        if item.get("evidence"):
            lines.append("Evidence:")
            lines.extend(f"- {_escape_markdown(entry)}" for entry in item["evidence"])
            lines.append("")
        if item.get("remediation"):
            lines.extend(["Remediation:", "", _escape_markdown(item["remediation"]), ""])
    correlations = report.get("cross_domain_correlations", [])
    lines.extend(["## Cross-domain correlations", ""])
    if not correlations:
        lines.append("No cross-domain correlation hypotheses were produced.")
        lines.append("")
    else:
        for item in correlations:
            lines.extend([
                "### Shared source location — hypothesis (low confidence)",
                "",
                f"- Source file: {_escape_markdown(str(item.get('source_file', 'unknown')))}",
                f"- Domains: {_escape_markdown(', '.join(item.get('domains', [])))}",
                f"- Related findings: {_escape_markdown(str(item.get('finding_count', 0)))}",
                f"- Commit binding: {_escape_markdown(str(item.get('source_commit_binding', 'unbound')))}",
                f"- Correlation ID: {_escape_markdown(str(item.get('correlation_id', '')))}",
                "",
            ])
            for limitation in item.get("limitations", []):
                lines.append(f"- {_escape_markdown(str(limitation))}")
            lines.append("")
    lines.extend([
        "## Interpretation",
        "",
        "This report only summarizes supplied normalized findings. Configured modules are not evidence of scanner execution. Findings remain unverified unless their verification state says otherwise. Cross-domain associations are low-confidence hypotheses and do not establish common cause, exploitability, or increased severity. Absence of findings does not establish security.",
        "",
    ])
    return "\n".join(lines)


def write_report(manifest_path: str | Path, findings_path: str | Path, output_dir: str | Path) -> dict[str, str]:
    """Write deterministic JSON, Markdown, and SARIF artifacts to a local directory."""
    manifest = json.loads(Path(manifest_path).read_text(encoding="utf-8"))
    validate_manifest(manifest)
    raw_findings = json.loads(Path(findings_path).read_text(encoding="utf-8"))
    if not isinstance(raw_findings, list):
        raise ValueError("findings input must be a JSON array")
    findings = [finding_from_dict(item) for item in raw_findings]
    findings = sorted(findings, key=_finding_sort_key)
    report = build_report(manifest, findings)
    destination = Path(output_dir)
    destination.mkdir(parents=True, exist_ok=True)
    outputs = {
        "report.json": json.dumps(report, sort_keys=True, indent=2, ensure_ascii=False) + "\n",
        "report.md": render_markdown(report),
        "report.sarif": json.dumps(to_sarif(findings), sort_keys=True, indent=2, ensure_ascii=False) + "\n",
    }
    paths = {}
    for filename, content in outputs.items():
        path = destination / filename
        path.write_text(content, encoding="utf-8")
        paths[filename] = str(path)
    return paths
