"""Deterministic orchestration for explicitly enabled specialist adapters.

The orchestrator validates the authorization manifest once, invokes only
injected adapter implementations for selected domains, and reports unsupported
coverage instead of implying that a configured module actually ran.

This is orchestration, not a sandbox: adapter code must remain trusted,
bounded, read-only, and compliant with the project's execution policy.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
import hashlib
import json
import shutil
from pathlib import Path
from typing import Any, Iterable, Mapping

from .adapter import AdapterContext, AdapterResult, AdapterStatus, SecurityAdapter
from .finding import Finding
from .evidence_provenance import build_evidence_manifest, serialize_evidence_manifest
from .manifest import SUPPORTED_MODULES
from .report import render_markdown
from .sarif import to_sarif
from .risk_correlation import correlate_cross_domain_findings
from .sandbox_adapter import SandboxedJSONAdapter

_METADATA_ALLOWLIST = frozenset({
    "mode", "network", "files_considered", "migration_status",
    "pqc_reference", "target_commit", "tool_version", "config_digest",
    "invocation_digest", "manifest_digest", "runtime_config_digest", "execution_boundary", "isolation_status", "blocks_considered", "components_considered", "model", "anomaly_method",
    "datasets_considered", "rows_analyzed", "features_analyzed", "model_version",
    "nodes_analyzed", "edges_analyzed", "components_analyzed", "graph_model", "temporal_analysis",
    "evaluation_status", "evaluation_dataset_count", "evaluation_samples", "evaluation_threshold",
    "evaluation_precision", "evaluation_recall", "evaluation_specificity", "evaluation_f1",
    "evaluation_balanced_accuracy", "evaluation_roc_auc", "evaluation_brier_score",
    "robustness_status", "robustness_dataset_count", "robustness_samples", "robustness_flip_count",
    "robustness_flip_rate", "robustness_mean_score_shift", "robustness_max_score_shift",
    "robustness_clean_accuracy", "robustness_perturbed_accuracy", "robustness_accuracy_delta",
    "robustness_clean_auc", "robustness_perturbed_auc", "robustness_auc_delta",
})
_MAX_ARTIFACT_REFS = 100
_MAX_ARTIFACT_REF_CHARS = 512
_MAX_LIMITATION_CHARS = 1_000


@dataclass(frozen=True, slots=True)
class AdapterExecution:
    """One truthful adapter attempt or one explicit unsupported outcome."""

    domain: str
    adapter_name: str | None
    adapter_version: str | None
    status: AdapterStatus
    findings_count: int = 0
    evidence_artifacts: tuple[str, ...] = ()
    limitations: tuple[str, ...] = ()
    execution_metadata: Mapping[str, str] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "domain": self.domain,
            "adapter_name": self.adapter_name,
            "adapter_version": self.adapter_version,
            "status": self.status.value,
            "findings_count": self.findings_count,
            "evidence_artifacts": list(self.evidence_artifacts),
            "limitations": list(self.limitations),
            "execution_metadata": dict(sorted((self.execution_metadata or {}).items())),
        }


@dataclass(frozen=True, slots=True)
class AssessmentResult:
    """Immutable aggregate; contains no wall-clock fields, so serialization is stable."""

    assessment_id: str
    scope_description: str
    target_count: int
    target_kinds: tuple[str, ...]
    execution_status: str
    coverage: Mapping[str, str]
    executions: tuple[AdapterExecution, ...]
    findings: tuple[Finding, ...]

    def to_dict(self) -> dict[str, Any]:
        severity = Counter(item.severity for item in self.findings)
        confidence = Counter(item.confidence for item in self.findings)
        verification = Counter(item.verification for item in self.findings)
        return {
            "schema_version": "1.0",
            "product": "AegisChain",
            "assessment_id": self.assessment_id,
            "authorization": {
                "authorized": True,
                "scope_description": self.scope_description,
            },
            "target_scope": {
                "target_count": self.target_count,
                "target_kinds": list(self.target_kinds),
            },
            "execution_status": self.execution_status,
            "coverage": dict(sorted(self.coverage.items())),
            "executions": [item.to_dict() for item in self.executions],
            "summary": {
                "finding_count": len(self.findings),
                "severity": {key: severity.get(key, 0) for key in (
                    "critical", "high", "medium", "low", "informational", "unknown"
                )},
                "confidence": {key: confidence.get(key, 0) for key in (
                    "high", "medium", "low", "unknown"
                )},
                "verification": {key: verification.get(key, 0) for key in (
                    "unverified", "reproduced", "confirmed", "rejected"
                )},
                "confirmed_count": verification.get("confirmed", 0),
            },
            "findings": [item.to_dict() for item in self.findings],
            "cross_domain_correlations": correlate_cross_domain_findings(self.executions, self.findings),
            "interpretation": (
                "Only returned adapter results count as executed. Unsupported, "
                "skipped, partial, and failed coverage remains visible. Automated "
                "results do not establish that a target is secure."
            ),
        }


def _finding_sort_key(item: Finding) -> str:
    return json.dumps(item.to_dict(), sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _safe_metadata(metadata: Mapping[str, str]) -> dict[str, str]:
    """Expose only documented non-secret execution metadata fields."""
    safe: dict[str, str] = {}
    for key, value in metadata.items():
        if key in _METADATA_ALLOWLIST and isinstance(value, str):
            normalized = value.strip()
            if normalized and len(normalized) <= 256 and not any(ord(ch) < 32 for ch in normalized):
                safe[key] = normalized
    return safe


def _execution_attestation(
    adapter: SecurityAdapter,
    context: AdapterContext,
    result: AdapterResult | None,
) -> dict[str, str]:
    """Create parent-owned, deterministic execution metadata.

    Only the exact built-in sandbox bridge can be labeled as Bubblewrap. A
    child-provided metadata field never decides the execution boundary.
    """
    sandboxed = type(adapter) is SandboxedJSONAdapter
    config_digest: str | None = None
    if sandboxed:
        sandbox_config = {
            "command": list(adapter.command),
            "runtime_roots": [str(item) for item in adapter.runtime_roots],
            "bwrap_path": str(adapter.bwrap_path) if adapter.bwrap_path is not None else (shutil.which("bwrap") or "unavailable"),
            "policy": asdict(adapter.policy),
        }
        config_digest = hashlib.sha256(
            json.dumps(sandbox_config, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
        ).hexdigest()

    target_scope = [
        {"kind": kind, "path": path.relative_to(context.workspace_root).as_posix()}
        for kind, path in zip(context.target_kinds, context.target_paths, strict=True)
    ]
    manifest_digest = hashlib.sha256(
        json.dumps(
            context.manifest, sort_keys=True, separators=(",", ":"),
            ensure_ascii=True, allow_nan=False,
        ).encode("ascii")
    ).hexdigest()
    invocation = {
        "assessment_id": context.assessment_id,
        "manifest_digest": manifest_digest,
        "adapter": {"name": adapter.name, "version": adapter.version, "domain": adapter.domain},
        "target_scope": target_scope,
        "runtime_config_digest": config_digest,
    }
    invocation_digest = hashlib.sha256(
        json.dumps(invocation, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    ).hexdigest()

    child_boundary_confirmed = (
        sandboxed
        and result is not None
        and result.execution_metadata.get("mode") == "bubblewrap"
        and result.execution_metadata.get("network") == "disabled"
    )
    if child_boundary_confirmed:
        mode = "bubblewrap"
        network = "disabled"
        isolation = "established"
    elif sandboxed:
        mode = "bubblewrap_failed_closed"
        network = "not_established"
        isolation = "failed_closed"
    else:
        mode = "in_process_trusted"
        network = "not_enforced"
        isolation = "not_isolated"

    metadata = {
        "mode": mode,
        "network": network,
        "execution_boundary": "bubblewrap" if sandboxed else "in_process_trusted",
        "isolation_status": isolation,
        "invocation_digest": invocation_digest,
        "manifest_digest": manifest_digest,
    }
    if config_digest is not None:
        metadata["runtime_config_digest"] = config_digest
    return metadata


def _safe_artifacts(artifacts: tuple[str, ...]) -> tuple[str, ...]:
    """Retain bounded opaque evidence references; never dereference them here."""
    return tuple(
        value for value in artifacts[:_MAX_ARTIFACT_REFS]
        if isinstance(value, str)
        and 0 < len(value) <= _MAX_ARTIFACT_REF_CHARS
        and not any(ord(ch) < 32 for ch in value)
    )


def _domain_status(statuses: list[AdapterStatus]) -> str:
    if not statuses:
        return AdapterStatus.UNSUPPORTED.value
    # SKIPPED means an adapter had no applicable input, not that an executed
    # specialist failed. Ignore it when other adapters provide domain coverage.
    applicable = [status for status in statuses if status is not AdapterStatus.SKIPPED]
    if not applicable:
        return AdapterStatus.SKIPPED.value
    statuses = applicable
    if all(status is AdapterStatus.COMPLETED for status in statuses):
        return AdapterStatus.COMPLETED.value
    if all(status is AdapterStatus.FAILED for status in statuses):
        return AdapterStatus.FAILED.value
    if all(status is AdapterStatus.UNSUPPORTED for status in statuses):
        return AdapterStatus.UNSUPPORTED.value
    if all(status is AdapterStatus.SKIPPED for status in statuses):
        return AdapterStatus.SKIPPED.value
    return AdapterStatus.PARTIAL.value


def run_assessment(
    manifest: Mapping[str, Any],
    workspace_root: str | Path,
    adapters: Iterable[SecurityAdapter],
) -> AssessmentResult:
    """Execute every supplied adapter for enabled domains, failing closed.

    Multiple adapters may share a domain (for example API schema analysis and
    local container/configuration checks). An adapter registered for a disabled
    domain is ignored. Missing adapters are explicitly reported as unsupported.
    Adapter exceptions are isolated so one specialist failure does not suppress
    results from other domains; exception messages are intentionally not exposed.
    """
    context = AdapterContext.from_manifest(manifest, workspace_root)
    enabled = sorted(context.enabled_modules)
    grouped: dict[str, list[SecurityAdapter]] = defaultdict(list)
    identities: set[tuple[str, str]] = set()

    for adapter in adapters:
        if not isinstance(adapter, SecurityAdapter):
            raise TypeError("all registered adapters must implement SecurityAdapter")
        domain = getattr(adapter, "domain", None)
        name = getattr(adapter, "name", None)
        version = getattr(adapter, "version", None)
        if domain not in SUPPORTED_MODULES:
            raise ValueError("adapter declares an unsupported domain")
        if not isinstance(name, str) or not name.strip():
            raise ValueError("adapter name must be a non-empty string")
        if not isinstance(version, str) or not version.strip():
            raise ValueError("adapter version must be a non-empty string")
        identity = (domain, name)
        if identity in identities:
            raise ValueError(f"duplicate adapter registration: {domain}/{name}")
        identities.add(identity)
        if domain in context.enabled_modules:
            grouped[domain].append(adapter)

    executions: list[AdapterExecution] = []
    domain_statuses: dict[str, list[AdapterStatus]] = defaultdict(list)
    findings: list[Finding] = []

    for domain in enabled:
        selected = sorted(grouped.get(domain, []), key=lambda item: (item.name, item.version))
        if not selected:
            execution = AdapterExecution(
                domain=domain,
                adapter_name=None,
                adapter_version=None,
                status=AdapterStatus.UNSUPPORTED,
                limitations=("No adapter implementation is registered for this enabled domain.",),
            )
            executions.append(execution)
            domain_statuses[domain].append(execution.status)
            continue

        for adapter in selected:
            unsupported_kinds = set(context.target_kinds).difference(adapter.supported_target_kinds)
            if unsupported_kinds:
                execution = AdapterExecution(
                    domain=domain,
                    adapter_name=adapter.name,
                    adapter_version=adapter.version,
                    status=AdapterStatus.UNSUPPORTED,
                    limitations=(
                        "Adapter does not support target kinds: "
                        + ", ".join(sorted(unsupported_kinds)),
                    ),
                )
            else:
                try:
                    result = adapter.execute(context)
                    execution = AdapterExecution(
                        domain=domain,
                        adapter_name=result.adapter_name,
                        adapter_version=result.adapter_version,
                        status=result.status,
                        findings_count=len(result.findings),
                        evidence_artifacts=_safe_artifacts(result.evidence_artifacts),
                        limitations=tuple(
                            item[:_MAX_LIMITATION_CHARS] for item in result.limitations
                        ),
                        execution_metadata={
                            **_safe_metadata(result.execution_metadata),
                            **_execution_attestation(adapter, context, result),
                        },
                    )
                    findings.extend(result.findings)
                except Exception as exc:
                    execution = AdapterExecution(
                        domain=domain,
                        adapter_name=adapter.name,
                        adapter_version=adapter.version,
                        status=AdapterStatus.FAILED,
                        limitations=(
                            "Adapter execution failed; exception details were suppressed. "
                            f"Failure type: {type(exc).__name__}.",
                        ),
                        execution_metadata=_execution_attestation(adapter, context, None),
                    )
            executions.append(execution)
            domain_statuses[domain].append(execution.status)

    coverage = {
        module: (
            _domain_status(domain_statuses[module])
            if module in context.enabled_modules
            else "not_selected"
        )
        for module in sorted(SUPPORTED_MODULES)
    }
    selected_statuses = [coverage[module] for module in enabled]
    if all(status == AdapterStatus.COMPLETED.value for status in selected_statuses):
        overall = "completed"
    elif all(status == AdapterStatus.FAILED.value for status in selected_statuses):
        overall = "failed"
    else:
        overall = "partial"

    ordered_findings = tuple(sorted(findings, key=_finding_sort_key))
    ordered_executions = tuple(sorted(executions, key=lambda item: (
        item.domain, item.adapter_name or "", item.adapter_version or "", item.status.value
    )))
    return AssessmentResult(
        assessment_id=context.assessment_id,
        scope_description=context.manifest["authorization"]["scope_description"],
        target_count=len(context.target_paths),
        target_kinds=tuple(sorted(set(context.target_kinds))),
        execution_status=overall,
        coverage=coverage,
        executions=ordered_executions,
        findings=ordered_findings,
    )


def write_assessment_result(
    result: AssessmentResult,
    output_dir: str | Path,
    *,
    evidence_root: str | Path | None = None,
    source_commit: str | None = None,
) -> dict[str, str]:
    """Write deterministic reports and, optionally, a hash-only evidence manifest."""
    destination = Path(output_dir)
    destination.mkdir(parents=True, exist_ok=True)
    payload = result.to_dict()
    outputs = {
        "assessment.json": json.dumps(payload, sort_keys=True, indent=2, ensure_ascii=False) + "\n",
        "assessment.md": render_markdown(payload),
        "assessment.sarif": json.dumps(
            to_sarif(result.findings), sort_keys=True, indent=2, ensure_ascii=False
        ) + "\n",
    }
    if evidence_root is not None:
        artifact_refs = (
            reference
            for execution in result.executions
            for reference in execution.evidence_artifacts
        )
        provenance = build_evidence_manifest(
            result.assessment_id, evidence_root, artifact_refs, source_commit=source_commit
        )
        outputs["evidence-manifest.json"] = serialize_evidence_manifest(provenance)
    paths: dict[str, str] = {}
    for filename, content in outputs.items():
        path = destination / filename
        path.write_text(content, encoding="utf-8")
        paths[filename] = str(path)
    return paths
