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

    def __post_init__(self) -> None:
        """Enforce the normalized finding contract at every in-process boundary."""
        if self.schema_version != "1.0":
            raise ValueError("unsupported finding schema_version")
        for label, value in (
            ("fingerprint", self.fingerprint),
            ("analyzer", self.analyzer),
            ("rule_id", self.rule_id),
            ("title", self.title),
            ("description", self.description),
        ):
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"finding {label} must be a non-empty string")
        if self.analyzer_version is not None and not isinstance(self.analyzer_version, str):
            raise ValueError("finding analyzer_version must be a string or null")
        if not isinstance(self.severity, str) or self.severity not in {"critical", "high", "medium", "low", "informational", "unknown"}:
            raise ValueError("invalid finding severity")
        if not isinstance(self.confidence, str) or self.confidence not in {"high", "medium", "low", "unknown"}:
            raise ValueError("invalid finding confidence")
        if not isinstance(self.verification, str) or self.verification not in {"unverified", "reproduced", "confirmed", "rejected"}:
            raise ValueError("invalid finding verification")
        if not isinstance(self.locations, tuple) or not all(
            isinstance(item, EvidenceLocation) for item in self.locations
        ):
            raise ValueError("finding locations must be a tuple of EvidenceLocation objects")
        if not isinstance(self.evidence, tuple) or not all(
            isinstance(item, str) and item.strip() for item in self.evidence
        ):
            raise ValueError("finding evidence must be a tuple of non-empty strings")
        if self.verification == "confirmed" and not self.evidence:
            raise ValueError("confirmed findings require evidence")
        for location in self.locations:
            if location.source_file is not None and not isinstance(location.source_file, str):
                raise ValueError("location source_file must be a string or null")
            for label, line in (("start_line", location.start_line), ("end_line", location.end_line)):
                if line is not None and (type(line) is not int or line < 1):
                    raise ValueError(f"location {label} must be a positive integer")
            if (
                location.start_line is not None and location.end_line is not None
                and location.end_line < location.start_line
            ):
                raise ValueError("location end_line cannot precede start_line")
            for label, value in (
                ("element_type", location.element_type),
                ("element_name", location.element_name),
            ):
                if value is not None and not isinstance(value, str):
                    raise ValueError(f"location {label} must be a string or null")
        for label, value in (("remediation", self.remediation), ("target_commit", self.target_commit)):
            if value is not None and not isinstance(value, str):
                raise ValueError(f"finding {label} must be a string or null")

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
