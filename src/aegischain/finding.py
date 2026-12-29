"""Versioned, evidence-oriented finding model shared by analyzers."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from hashlib import sha256
import json
from typing import Any, Literal

Severity = Literal["critical", "high", "medium", "low", "informational", "unknown"]
Confidence = Literal["high", "medium", "low", "unknown"]
Verification = Literal["unverified", "reproduced", "confirmed", "rejected"]


@dataclass(frozen=True, slots=True)
class EvidenceLocation:
    source_file: str | None = None
    start_line: int | None = None
    end_line: int | None = None
    element_type: str | None = None
    element_name: str | None = None


@dataclass(frozen=True, slots=True)
class Finding:
    schema_version: str
    fingerprint: str
    analyzer: str
    analyzer_version: str | None
    rule_id: str
    title: str
    description: str
    severity: Severity
    confidence: Confidence
    verification: Verification
    locations: tuple[EvidenceLocation, ...] = field(default_factory=tuple)
    evidence: tuple[str, ...] = field(default_factory=tuple)
    remediation: str | None = None
    target_commit: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation with stable field names."""
        result = asdict(self)
        result["locations"] = [asdict(location) for location in self.locations]
        result["evidence"] = list(self.evidence)
        return result


def stable_fingerprint(
    analyzer: str,
    rule_id: str,
    title: str,
    locations: tuple[EvidenceLocation, ...],
) -> str:
    """Create a deterministic identity; do not include mutable severity or prose."""
    payload = {
        "analyzer": analyzer.strip().lower(),
        "rule_id": rule_id.strip(),
        "title": " ".join(title.split()).lower(),
        "locations": [
            {
                "source_file": item.source_file,
                "start_line": item.start_line,
                "end_line": item.end_line,
            }
            for item in locations
        ],
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return sha256(encoded).hexdigest()


def validate_finding_payload(payload: dict[str, Any]) -> None:
    """Reject malformed or over-claimed findings at the normalization boundary."""
    required = {
        "schema_version",
        "fingerprint",
        "analyzer",
        "rule_id",
        "title",
        "description",
        "severity",
        "confidence",
        "verification",
        "locations",
        "evidence",
    }
    missing = required.difference(payload)
    if missing:
        raise ValueError(f"missing finding fields: {', '.join(sorted(missing))}")
    if payload["verification"] not in {"unverified", "reproduced", "confirmed", "rejected"}:
        raise ValueError("invalid verification state")
    if payload["verification"] == "confirmed" and not payload["evidence"]:
        raise ValueError("confirmed findings require evidence")
