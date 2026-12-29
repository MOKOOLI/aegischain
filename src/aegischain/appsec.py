"""Local-only AppSec configuration checks and bounded SBOM inventory ingestion.

This module never performs DAST, dependency resolution, network access, or code execution.
"""
from __future__ import annotations

import json
import re
from hashlib import sha256
from pathlib import Path
from typing import Any, Iterable

from .adapter import AdapterContext, AdapterResult, AdapterStatus, SecurityAdapter
from .finding import EvidenceLocation, Finding, stable_fingerprint

ANALYZER = "aegischain-local-appsec"
VERSION = "0.1.0"
MAX_FILES = 2_000
MAX_FILE_BYTES = 1_000_000
MAX_SBOM_BYTES = 5_000_000
CONFIG_NAMES = {"Dockerfile", "dockerfile"}
CONFIG_SUFFIXES = {".yaml", ".yml", ".tf", ".dockerfile"}


def _finding(path: Path, line: int, rule: str, title: str, description: str,
             severity: str, remediation: str, target_commit: str | None) -> Finding:
    locations = (EvidenceLocation(source_file=path.as_posix(), start_line=line,
                                  end_line=line, element_type="configuration"),)
    return Finding(
        schema_version="1.0",
        fingerprint=stable_fingerprint(ANALYZER, rule, title, locations),
        analyzer=ANALYZER,
        analyzer_version=VERSION,
        rule_id=rule,
        title=title,
        description=description,
        severity=severity,  # type: ignore[arg-type]
        confidence="medium",
        verification="unverified",
        locations=locations,
        evidence=(f"Static rule matched at {path.as_posix()}:{line}; source value redacted.",),
        remediation=remediation,
        target_commit=target_commit,
    )


def _read_bounded(path: Path) -> str:
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"refusing non-regular or symlink file: {path}")
    if path.stat().st_size > MAX_FILE_BYTES:
        raise ValueError(f"file exceeds {MAX_FILE_BYTES} byte limit: {path}")
    return path.read_text(encoding="utf-8", errors="replace")


def inspect_configuration_file(path: Path, *, target_commit: str | None = None) -> list[Finding]:
    """Apply conservative, deterministic text rules to one local config file."""
    text = _read_bounded(path)
    lines = text.splitlines()
    findings: list[Finding] = []
    name = path.name.lower()

    if name in CONFIG_NAMES or path.suffix.lower() == ".dockerfile":
        has_user = any(re.match(r"^\s*USER\s+\S+", line, re.I) for line in lines)
        for number, line in enumerate(lines, 1):
            stripped = line.strip()
            if re.match(r"^FROM\s+\S+:latest(?:\s|$)", stripped, re.I):
                findings.append(_finding(path, number, "APPSEC-DOCKER-001",
                    "Floating latest container image tag",
                    "The image uses a mutable latest tag, reducing build reproducibility and provenance.",
                    "medium", "Pin the base image to an immutable digest and update it through a reviewed process.", target_commit))
            if re.match(r"^ADD\s+https?://", stripped, re.I):
                findings.append(_finding(path, number, "APPSEC-DOCKER-002",
                    "Remote URL used by Docker ADD",
                    "A remote URL is fetched during image build, creating an unpinned external input.",
                    "medium", "Fetch and verify artifacts in a controlled step, then COPY a checksum-verified local artifact.", target_commit))
            if re.search(r"\b(curl|wget)\b[^\n]*\|\s*(sh|bash)\b", stripped, re.I):
                findings.append(_finding(path, number, "APPSEC-DOCKER-003",
                    "Remote content piped directly to a shell",
                    "A build instruction appears to execute downloaded content without an integrity gate.",
                    "high", "Pin and verify the downloaded artifact before execution; prefer reviewed, immutable build inputs.", target_commit))
            if re.match(r"^(ENV|ARG)\s+[^=]*(TOKEN|PASSWORD|SECRET|API_KEY|PRIVATE_KEY)[^=]*=", stripped, re.I):
                findings.append(_finding(path, number, "APPSEC-DOCKER-004",
                    "Secret-like variable declared in image build instructions",
                    "A secret-like variable name appears in ENV or ARG. The value is intentionally not captured.",
                    "high", "Use a dedicated build secret mechanism and ensure credentials are not persisted in image layers or build arguments.", target_commit))
        if not has_user:
            findings.append(_finding(path, max(1, len(lines)), "APPSEC-DOCKER-005",
                "Container image does not declare a non-root runtime user",
                "No USER instruction was detected; the resulting image may run as root by default.",
                "low", "Create a dedicated unprivileged user and set USER explicitly after privileged setup.", target_commit))

    if path.suffix.lower() in {".yaml", ".yml"}:
        for number, line in enumerate(lines, 1):
            stripped = line.strip()
            if re.match(r"^privileged:\s*true\s*(#.*)?$", stripped, re.I):
                findings.append(_finding(path, number, "APPSEC-K8S-001",
                    "Privileged container enabled",
                    "A Kubernetes-style configuration sets privileged=true.",
                    "high", "Remove privileged mode and grant only the specific Linux capabilities required.", target_commit))
            if re.match(r"^hostNetwork:\s*true\s*(#.*)?$", stripped, re.I):
                findings.append(_finding(path, number, "APPSEC-K8S-002",
                    "Pod uses the host network namespace",
                    "A workload is configured to share the node network namespace.",
                    "medium", "Disable host networking unless a documented, reviewed requirement exists.", target_commit))
            if re.match(r"^runAsNonRoot:\s*false\s*(#.*)?$", stripped, re.I):
                findings.append(_finding(path, number, "APPSEC-K8S-003",
                    "Workload explicitly permits root execution",
                    "A pod security context explicitly sets runAsNonRoot=false.",
                    "medium", "Set runAsNonRoot=true and define a non-zero runAsUser where supported.", target_commit))
    return findings


def scan_local_configuration(paths: Iterable[Path], *, target_commit: str | None = None) -> tuple[Finding, ...]:
    """Scan only explicitly supplied local files; never recurse or access a network."""
    candidates = sorted({Path(item) for item in paths}, key=lambda item: item.as_posix())
    if len(candidates) > MAX_FILES:
        raise ValueError(f"file count exceeds {MAX_FILES} limit")
    findings: list[Finding] = []
    for path in candidates:
        if path.name.lower() not in CONFIG_NAMES and path.suffix.lower() not in CONFIG_SUFFIXES:
            continue
        findings.extend(inspect_configuration_file(path, target_commit=target_commit))
    return tuple(sorted(findings, key=lambda item: (item.fingerprint, item.rule_id, item.locations)))


def inspect_sbom_json(path: Path) -> dict[str, Any]:
    """Validate a bounded CycloneDX or SPDX JSON SBOM and return inventory metadata only.

    This is inventory parsing, not vulnerability matching, provenance verification, or
    license compliance analysis. Raw package fields and possible secrets are not echoed.
    """
    if path.is_symlink() or not path.is_file():
        raise ValueError("SBOM must be a regular, non-symlink file")
    raw = path.read_bytes()
    if len(raw) > MAX_SBOM_BYTES:
        raise ValueError("SBOM exceeds size limit")
    digest = sha256(raw).hexdigest()
    try:
        payload = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("SBOM must be valid UTF-8 JSON") from exc
    if not isinstance(payload, dict):
        raise ValueError("SBOM root must be an object")

    if payload.get("bomFormat") == "CycloneDX":
        components = payload.get("components", [])
        format_name = "CycloneDX"
        version = payload.get("specVersion")
    elif "spdxVersion" in payload:
        components = payload.get("packages", [])
        format_name = "SPDX"
        version = payload.get("spdxVersion")
    else:
        raise ValueError("unsupported SBOM format; expected CycloneDX or SPDX JSON")
    if not isinstance(components, list) or len(components) > 100_000:
        raise ValueError("SBOM component inventory is invalid or too large")
    if not all(isinstance(component, dict) for component in components):
        raise ValueError("SBOM components must be objects")
    return {
        "format": format_name,
        "version": version if isinstance(version, str) else None,
        "component_count": len(components),
        "raw_sha256": digest,
        "vulnerability_matching": "not_performed",
        "provenance_verification": "not_performed",
        "license_compliance": "not_performed",
    }


class LocalAppSecAdapter(SecurityAdapter):
    name = ANALYZER
    version = VERSION
    domain = "web_api_appsec"
    supported_target_kinds = frozenset({"repository", "source", "config"})

    def analyze(self, context: AdapterContext) -> AdapterResult:
        files: list[Path] = []
        for root in context.target_paths:
            if root.is_file():
                files.append(root)
            elif root.is_dir():
                for path in root.rglob("*"):
                    if path.is_symlink():
                        continue
                    if path.is_file() and (path.name.lower() in CONFIG_NAMES or path.suffix.lower() in CONFIG_SUFFIXES):
                        files.append(path)
                        if len(files) > MAX_FILES:
                            return AdapterResult(self.name, self.version, self.domain, AdapterStatus.PARTIAL,
                                limitations=(f"File scan capped at {MAX_FILES} configuration files.",),
                                execution_metadata={"mode": "local_static_only", "network": "disabled"})
        findings = scan_local_configuration(files)
        return AdapterResult(
            adapter_name=self.name,
            adapter_version=self.version,
            domain=self.domain,
            status=AdapterStatus.COMPLETED,
            findings=findings,
            limitations=(
                "Static heuristic checks only; false positives and false negatives are possible.",
                "No DAST, API probing, dependency resolution, vulnerability feed, or cloud API access.",
                "SBOM parsing is a separate inventory function; it does not perform vulnerability matching.",
            ),
            execution_metadata={"mode": "local_static_only", "network": "disabled",
                                 "files_considered": str(len(files))},
        )
