"""Export normalized findings as SARIF 2.1.0."""

from __future__ import annotations

from typing import Any

from .finding import Finding

_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "informational": "note",
    "unknown": "warning",
}


def to_sarif(findings: list[Finding], *, tool_name: str = "AegisChain") -> dict[str, Any]:
    """Build a SARIF 2.1.0 document without upgrading verification status."""
    rules: dict[str, dict[str, str]] = {}
    results: list[dict[str, Any]] = []

    for finding in findings:
        rules.setdefault(
            finding.rule_id,
            {
                "id": finding.rule_id,
                "name": finding.title[:512],
                "shortDescription": {"text": finding.title[:512]},
            },
        )

        result: dict[str, Any] = {
            "ruleId": finding.rule_id,
            "level": _LEVEL.get(finding.severity, "warning"),
            "message": {
                "text": (
                    f"{finding.description}\n"
                    f"Verification: {finding.verification}; "
                    f"confidence: {finding.confidence}; "
                    f"fingerprint: {finding.fingerprint}"
                )[:20_000]
            },
            "properties": {
                "aegischain/verification": finding.verification,
                "aegischain/confidence": finding.confidence,
                "aegischain/fingerprint": finding.fingerprint,
                "aegischain/analyzer": finding.analyzer,
                "aegischain/analyzerVersion": finding.analyzer_version,
                "aegischain/targetCommit": finding.target_commit,
            },
        }

        locations = []
        for location in finding.locations:
            if not location.source_file:
                continue
            physical: dict[str, Any] = {
                "artifactLocation": {"uri": location.source_file}
            }
            if location.start_line is not None:
                region: dict[str, int] = {"startLine": location.start_line}
                if location.end_line is not None:
                    region["endLine"] = location.end_line
                physical["region"] = region
            locations.append({"physicalLocation": physical})

        if locations:
            result["locations"] = locations
        results.append(result)

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": tool_name,
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }
