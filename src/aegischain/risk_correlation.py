"""Deterministic, conservative cross-domain finding associations.

A shared relative source location is a correlation hint, not proof of a common
root cause, exploitability, causation, or increased severity.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import PurePosixPath
import re
from typing import Iterable, Any

from .finding import Finding

MAX_CORRELATION_GROUPS = 100
MAX_FINDINGS_PER_GROUP = 50
_MAX_PATH_CHARS = 512
_ZERO_COMMIT = "unbound"
_COMMIT_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")


def _safe_source_path(value: str | None) -> str | None:
    if not isinstance(value, str) or not value.strip() or len(value) > _MAX_PATH_CHARS:
        return None
    if any(ord(char) < 32 for char in value):
        return None
    normalized = value.replace("\\", "/")
    if normalized.startswith("/") or re.match(r"^[A-Za-z]:", normalized):
        return None
    path = PurePosixPath(normalized)
    if not path.parts or any(part in {"", ".", ".."} for part in path.parts):
        return None
    return path.as_posix()


def _canonical_digest(payload: dict[str, Any]) -> str:
    encoded = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")
    return sha256(encoded).hexdigest()


def correlate_cross_domain_findings(
    executions: Iterable[Any],
    findings: Iterable[Finding],
) -> list[dict[str, Any]]:
    """Associate findings from distinct domains that reference the same source path.

    Adapter identity must map unambiguously to exactly one execution domain.
    Only relative paths are eligible. Correlations remain low-confidence
    hypotheses and never modify finding severity or verification state.
    """
    domains_by_analyzer: dict[str, set[str]] = defaultdict(set)
    for execution in executions:
        name = getattr(execution, "adapter_name", None)
        domain = getattr(execution, "domain", None)
        if isinstance(name, str) and name.strip() and isinstance(domain, str) and domain.strip():
            domains_by_analyzer[name].add(domain)

    grouped: dict[tuple[str, str], dict[tuple[str, str], tuple[Finding, str]]] = defaultdict(dict)
    for finding in findings:
        domains = domains_by_analyzer.get(finding.analyzer, set())
        if len(domains) != 1:
            continue
        domain = next(iter(domains))
        commit = finding.target_commit if isinstance(finding.target_commit, str) and _COMMIT_RE.fullmatch(finding.target_commit) else _ZERO_COMMIT
        for location in finding.locations:
            path = _safe_source_path(location.source_file)
            if path is not None:
                grouped[(commit, path)][(finding.fingerprint, domain)] = (finding, domain)

    candidates: list[dict[str, Any]] = []
    for (commit, path), members in grouped.items():
        distinct_domains = sorted({domain for _, domain in members.values()})
        if len(distinct_domains) < 2:
            continue
        ordered = sorted(members.items())
        severity = Counter(item.severity for item, _ in members.values())
        confidence = Counter(item.confidence for item, _ in members.values())
        verification = Counter(item.verification for item, _ in members.values())
        identity = {
            "source_commit": None if commit == _ZERO_COMMIT else commit,
            "source_file": path,
            "domains": distinct_domains,
            "finding_fingerprints": [
                {"fingerprint": fingerprint, "domain": domain}
                for (fingerprint, domain), _ in ordered
            ],
        }
        candidates.append({
            "correlation_id": _canonical_digest(identity),
            "correlation_type": "shared_source_location",
            "correlation_status": "hypothesis",
            "confidence": "low",
            "source_commit": identity["source_commit"],
            "source_commit_binding": "unbound" if commit == _ZERO_COMMIT else "bound",
            "source_file": path,
            "domains": distinct_domains,
            "finding_count": len(ordered),
            "finding_fingerprints": [
                fingerprint for (fingerprint, _), _ in ordered[:MAX_FINDINGS_PER_GROUP]
            ],
            "truncated": len(ordered) > MAX_FINDINGS_PER_GROUP,
            "severity_distribution": {
                key: severity.get(key, 0)
                for key in ("critical", "high", "medium", "low", "informational", "unknown")
            },
            "confidence_distribution": {
                key: confidence.get(key, 0) for key in ("high", "medium", "low", "unknown")
            },
            "verification_distribution": {
                key: verification.get(key, 0)
                for key in ("unverified", "reproduced", "confirmed", "rejected")
            },
            "limitations": [
                "Shared source location is a heuristic association, not proof of common cause or exploitability.",
                "No severity is aggregated or escalated; each finding retains its original verification state.",
                "Correlations without a target commit are marked unbound and may span different source revisions.",
            ],
        })

    candidates.sort(key=lambda item: item["correlation_id"])
    return candidates[:MAX_CORRELATION_GROUPS]
