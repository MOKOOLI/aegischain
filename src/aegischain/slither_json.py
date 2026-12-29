"""Normalize Slither JSON into AegisChain's evidence-first finding model.

This module parses analyzer output as untrusted data. It does not execute source
code, invoke Slither, or claim that a detector result is a confirmed vulnerability.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

from .finding import EvidenceLocation, Finding, stable_fingerprint

MAX_INPUT_BYTES = 10 * 1024 * 1024

_IMPACT = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "low": "low",
    "informational": "informational",
    "optimization": "informational",
}

_CONFIDENCE = {"high": "high", "medium": "medium", "low": "low"}


def _safe_text(value: Any, limit: int = 20_000) -> str:
    if not isinstance(value, str):
        return ""
    return value[:limit]


def _positive_line(value: Any) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool) and value > 0:
        return value
    return None


def normalize_slither(document: dict[str, Any]) -> list[Finding]:
    """Convert Slither's results.detectors into unverified normalized findings."""
    if not isinstance(document, dict):
        raise ValueError("Slither document must be a JSON object")

    results = document.get("results")
    if not isinstance(results, dict):
        raise ValueError("missing or invalid results object")

    detectors = results.get("detectors", [])
    if not isinstance(detectors, list):
        raise ValueError("results.detectors must be an array")

    findings: list[Finding] = []
    for detector in detectors:
        if not isinstance(detector, dict):
            continue

        rule_id = _safe_text(detector.get("check"), 256) or "unknown-rule"
        title = _safe_text(detector.get("check"), 512) or "Unnamed detector"
        description = _safe_text(detector.get("description"), 20_000)
        impact = _safe_text(detector.get("impact"), 32).lower()
        confidence = _safe_text(detector.get("confidence"), 32).lower()

        raw_elements = detector.get("elements", [])
        locations: list[EvidenceLocation] = []
        if isinstance(raw_elements, list):
            for element in raw_elements[:100]:
                if not isinstance(element, dict):
                    continue
                mapping = element.get("source_mapping")
                if not isinstance(mapping, dict):
                    mapping = {}
                filename = _safe_text(mapping.get("filename_relative"), 1024) or None
                lines = mapping.get("lines")
                valid_lines = (
                    [line for line in lines if _positive_line(line) is not None][:100]
                    if isinstance(lines, list)
                    else []
                )
                start_line = min(valid_lines) if valid_lines else None
                end_line = max(valid_lines) if valid_lines else None
                locations.append(
                    EvidenceLocation(
                        source_file=filename,
                        start_line=start_line,
                        end_line=end_line,
                        element_type=_safe_text(element.get("type"), 128) or None,
                        element_name=_safe_text(element.get("name"), 512) or None,
                    )
                )

        location_tuple = tuple(locations)
        fingerprint = stable_fingerprint("slither", rule_id, title, location_tuple)
        findings.append(
            Finding(
                schema_version="1.0",
                fingerprint=fingerprint,
                analyzer="slither",
                analyzer_version=None,
                rule_id=rule_id,
                title=title,
                description=description,
                severity=_IMPACT.get(impact, "unknown"),
                confidence=_CONFIDENCE.get(confidence, "unknown"),
                verification="unverified",
                locations=location_tuple,
                evidence=(
                    "Imported from Slither JSON; independently reproduce before confirmation.",
                ),
            )
        )
    return findings


def main() -> int:
    parser = argparse.ArgumentParser(description="Normalize Slither JSON for AegisChain.")
    parser.add_argument("input", type=Path, help="Path to Slither JSON output")
    args = parser.parse_args()

    try:
        if args.input.stat().st_size > MAX_INPUT_BYTES:
            raise ValueError(f"input exceeds {MAX_INPUT_BYTES} bytes")
        document = json.loads(args.input.read_text(encoding="utf-8"))
        findings = normalize_slither(document)
        print(json.dumps([item.to_dict() for item in findings], indent=2))
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as error:
        print(f"aegischain: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
